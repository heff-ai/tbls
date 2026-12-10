//! glibc 2.39's configuration as `getaddrinfo` reads it: `/etc/resolv.conf` with
//! `LOCALDOMAIN` and `RES_OPTIONS` (`res_init.c`), `/etc/host.conf` (`res_hconf.c`),
//! `/etc/nsswitch.conf` (`nss_database.c`, `nss_action_parse.c`) and which NSS modules
//! `dlopen` would find.

use std::collections::HashMap;

use super::text::{inet_aton_exact, inet_pton6, isspace, strtol_int, strtoul};
use crate::conf::{FileState, System};
use crate::{Result, unsupported};

/// `RES_*` option bits (`resolv.h`).
pub mod opt {
    /// `RES_USEVC`.
    pub const USEVC: u32 = 0x0000_0008;
    /// `RES_IGNTC`.
    pub const IGNTC: u32 = 0x0000_0020;
    /// `RES_RECURSE`.
    pub const RECURSE: u32 = 0x0000_0040;
    /// `RES_DEFNAMES`.
    pub const DEFNAMES: u32 = 0x0000_0080;
    /// `RES_DNSRCH`.
    pub const DNSRCH: u32 = 0x0000_0200;
    /// `RES_NOALIASES`.
    pub const NOALIASES: u32 = 0x0000_1000;
    /// `RES_ROTATE`.
    pub const ROTATE: u32 = 0x0000_4000;
    /// `RES_USE_EDNS0`.
    pub const USE_EDNS0: u32 = 0x0010_0000;
    /// `RES_SNGLKUP`.
    pub const SNGLKUP: u32 = 0x0020_0000;
    /// `RES_SNGLKUPREOP`.
    pub const SNGLKUPREOP: u32 = 0x0040_0000;
    /// `RES_USE_DNSSEC`.
    pub const USE_DNSSEC: u32 = 0x0080_0000;
    /// `RES_NOTLDQUERY`.
    pub const NOTLDQUERY: u32 = 0x0100_0000;
    /// `RES_NORELOAD`.
    pub const NORELOAD: u32 = 0x0200_0000;
    /// `RES_TRUSTAD`.
    pub const TRUSTAD: u32 = 0x0400_0000;
    /// `RES_NOAAAA`.
    pub const NOAAAA: u32 = 0x0800_0000;
    /// `RES_DEFAULT | RES_INIT`.
    pub const DEFAULT: u32 = RECURSE | DEFNAMES | DNSRCH | 1;
}

/// A name server address from `resolv.conf` (port 53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsAddr {
    /// IPv4.
    V4([u8; 4]),
    /// IPv6 with its scope id.
    V6([u8; 16], u32),
}

impl NsAddr {
    /// The socket address (port 53).
    pub fn sockaddr(&self) -> std::net::SocketAddr {
        match *self {
            NsAddr::V4(a) => std::net::SocketAddr::from((a, 53)),
            NsAddr::V6(a, scope) => std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::from(a),
                53,
                0,
                scope,
            )),
        }
    }

    /// The `host:port` text the pure-Go resolver would use for the same server (the key of
    /// [`crate::dns::Transport::server_map`]).
    pub fn go_key(&self) -> String {
        match *self {
            NsAddr::V4([a, b, c, d]) => format!("{a}.{b}.{c}.{d}:53"),
            NsAddr::V6(a, _) => format!("[{}]:53", crate::ip::string6(&a)),
        }
    }
}

/// `struct resolv_conf` (and the `res_state` fields derived from it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResConf {
    /// All parsed name servers (`res_send` uses the first [`MAXNS`]).
    pub nameservers: Vec<NsAddr>,
    /// The search list.
    pub search: Vec<Vec<u8>>,
    /// `sortlist` entries `(addr, mask)` in network order.
    pub sortlist: Vec<([u8; 4], [u8; 4])>,
    /// `ndots` as `res_state` holds it (4 bits).
    pub ndots: u32,
    /// `retrans` as `res_state` holds it (`int`).
    pub retrans: i32,
    /// `retry` as `res_state` holds it (`int`).
    pub retry: i32,
    /// Option bits.
    pub options: u32,
}

/// `MAXNS`.
pub const MAXNS: usize = 3;

/// How `/etc/resolv.conf` opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvFile {
    /// Its bytes.
    Data(Vec<u8>),
    /// `fopen` failed with an error glibc ignores (`ENOENT`, `EACCES`, ...).
    Ignored,
}

/// `__resolv_conf_load` (`res_vinit_1`): `None` when glibc's loading fails (an
/// unreadable file other than the ignored errors).
pub fn res_conf(sys: &System) -> Result<ResConf> {
    let file = match &sys.resolv_conf {
        FileState::Data(d) => ResolvFile::Data(d.clone()),
        FileState::NotExist | FileState::Permission => ResolvFile::Ignored,
        FileState::Other(e) => return Err(unsupported(format!("resolv.conf: {e}"))),
    };
    if sys.resolv_conf_is_dir {
        return Err(unsupported("resolv.conf is a directory"));
    }
    Ok(parse_res_conf(
        &file,
        sys.env_bytes("LOCALDOMAIN").as_deref(),
        sys.env_bytes("RES_OPTIONS").as_deref(),
        sys.hostname.as_deref(),
    ))
}

/// `getline` lines, each with its newline (the last one may lack it).
fn getlines(d: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, &b) in d.iter().enumerate() {
        if b == b'\n' {
            out.push(d.get(start..=i).unwrap_or_default());
            start = i + 1;
        }
    }
    if start < d.len() {
        out.push(d.get(start..).unwrap_or_default());
    }
    out
}

/// The bytes up to the first NUL (C string view).
fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&b| b == 0) {
        Some(i) => s.get(..i).unwrap_or_default(),
        None => s,
    }
}

/// Split a search list string at blanks (`' '`, `'\t'`) the way `res_vinit_1` does: the
/// first entry always, then one per run after blanks.
fn split_search(cp: &[u8], stop_at_newline: bool) -> Vec<Vec<u8>> {
    let mut list: Vec<Vec<u8>> = vec![Vec::new()];
    let mut in_name = true;
    for &c in cp {
        if stop_at_newline && c == b'\n' {
            break;
        }
        if c == b' ' || c == b'\t' {
            in_name = false;
        } else if !in_name {
            list.push(vec![c]);
            in_name = true;
        } else if let Some(last) = list.last_mut() {
            last.push(c);
        }
    }
    list
}

/// `res_vinit_1` on given inputs.
pub fn parse_res_conf(
    file: &ResolvFile,
    localdomain: Option<&[u8]>,
    res_options: Option<&[u8]>,
    hostname: Option<&str>,
) -> ResConf {
    let mut c = ResConf {
        nameservers: Vec::new(),
        search: Vec::new(),
        sortlist: Vec::new(),
        ndots: 1,
        retrans: 5,
        retry: 2,
        options: opt::DEFAULT,
    };
    let mut haveenv = false;
    if let Some(ld) = localdomain {
        haveenv = true;
        c.search = split_search(cstr(ld), true);
    }
    let matches = |line: &[u8], name: &[u8]| {
        line.starts_with(name) && matches!(line.get(name.len()), Some(b' ' | b'\t'))
    };
    let skip_blanks = |s: &[u8]| -> usize {
        s.iter()
            .position(|&b| b != b' ' && b != b'\t')
            .unwrap_or(s.len())
    };
    if let ResolvFile::Data(d) = file {
        for line in getlines(d) {
            // getline keeps NULs, but C string functions stop at the first one.
            let line = cstr(line);
            if matches!(line.first(), Some(b';' | b'#')) {
                continue;
            }
            if matches(line, b"domain") {
                if haveenv {
                    continue;
                }
                let rest = line.get(6..).unwrap_or_default();
                let cp = rest.get(skip_blanks(rest)..).unwrap_or_default();
                if matches!(cp.first(), None | Some(b'\n')) {
                    continue;
                }
                let end = cp
                    .iter()
                    .position(|&b| b == b' ' || b == b'\t' || b == b'\n')
                    .unwrap_or(cp.len());
                c.search = vec![cp.get(..end).unwrap_or_default().to_vec()];
                continue;
            }
            if matches(line, b"search") {
                if haveenv {
                    continue;
                }
                let rest = line.get(6..).unwrap_or_default();
                let cp = rest.get(skip_blanks(rest)..).unwrap_or_default();
                if matches!(cp.first(), None | Some(b'\n')) {
                    continue;
                }
                c.search = split_search(cp, true);
                continue;
            }
            if matches(line, b"nameserver") {
                let rest = line.get(10..).unwrap_or_default();
                let cp = rest.get(skip_blanks(rest)..).unwrap_or_default();
                let end = cp
                    .iter()
                    .position(|&b| b == b' ' || b == b'\t' || b == b'\n')
                    .unwrap_or(cp.len());
                let cp = cp.get(..end).unwrap_or_default();
                if !cp.is_empty()
                    && let Some(a) = inet_aton_exact(cp)
                {
                    c.nameservers.push(NsAddr::V4(a));
                } else {
                    let (addr, scope) = match cp.iter().position(|&b| b == b'%') {
                        Some(i) => (cp.get(..i).unwrap_or_default(), cp.get(i + 1..)),
                        None => (cp, None),
                    };
                    if !addr.is_empty()
                        && let Some(a6) = inet_pton6(addr)
                    {
                        let sid = scope.and_then(|s| scopeid_pton(&a6, s)).unwrap_or(0);
                        c.nameservers.push(NsAddr::V6(a6, sid));
                    }
                }
                continue;
            }
            if matches(line, b"sortlist") {
                parse_sortlist(line.get(8..).unwrap_or_default(), &mut c.sortlist);
                continue;
            }
            if matches(line, b"options") {
                setoptions(&mut c, line.get(7..).unwrap_or_default());
                continue;
            }
        }
    }
    if c.nameservers.is_empty() {
        c.nameservers.push(NsAddr::V4([127, 0, 0, 1]));
    }
    if c.search.is_empty()
        && let Some(hn) = hostname
    {
        // gethostname into a 256-byte buffer.
        let hn = hn.as_bytes();
        let hn = hn.get(..hn.len().min(255)).unwrap_or_default();
        if let Some(i) = hn.iter().position(|&b| b == b'.') {
            c.search = vec![hn.get(i + 1..).unwrap_or_default().to_vec()];
        }
    }
    if let Some(o) = res_options {
        setoptions(&mut c, cstr(o));
    }
    c
}

fn is_sort_mask(c: u8) -> bool {
    c == b'/' || c == b'&'
}

/// The `sortlist` line (`res_vinit_1`).
fn parse_sortlist(s: &[u8], out: &mut Vec<([u8; 4], [u8; 4])>) {
    let mut i = 0;
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    loop {
        while at(i) == b' ' || at(i) == b'\t' {
            i += 1;
        }
        if matches!(at(i), 0 | b'\n' | b';') {
            break;
        }
        let net_start = i;
        while at(i) != 0
            && !is_sort_mask(at(i))
            && at(i) != b';'
            && at(i).is_ascii()
            && !isspace(at(i))
        {
            i += 1;
        }
        let net = s.get(net_start..i).unwrap_or_default();
        let separator = at(i);
        if let Some(a) = inet_aton_exact(net) {
            let mut mask = net_mask(a);
            if is_sort_mask(separator) {
                i += 1;
                let m_start = i;
                while at(i) != 0 && at(i) != b';' && at(i).is_ascii() && !isspace(at(i)) {
                    i += 1;
                }
                if let Some(m) = inet_aton_exact(s.get(m_start..i).unwrap_or_default()) {
                    mask = m;
                }
            }
            out.push((a, mask));
        } else if separator == 0 {
            break;
        }
        if at(i) == 0 {
            break;
        }
        if i == net_start {
            // A character that is neither part of a network nor a terminator (non-ASCII):
            // glibc writes a NUL over it and stops at the restored byte again; skip it.
            i += 1;
        }
    }
}

/// `net_mask`: the classful mask of an address.
fn net_mask(a: [u8; 4]) -> [u8; 4] {
    let i = u32::from_be_bytes(a);
    let m: u32 = if i & 0x8000_0000 == 0 {
        0xff00_0000
    } else if i & 0xc000_0000 == 0x8000_0000 {
        0xffff_0000
    } else {
        0xffff_ff00
    };
    m.to_be_bytes()
}

/// `res_setoptions`.
fn setoptions(c: &mut ResConf, options: &[u8]) {
    let mut i = 0;
    let at = |i: usize| options.get(i).copied().unwrap_or(0);
    while at(i) != 0 {
        while at(i) == b' ' || at(i) == b'\t' {
            i += 1;
        }
        let cp = options.get(i..).unwrap_or_default();
        if let Some(v) = cp.strip_prefix(b"ndots:") {
            let n = strtol_int(v);
            c.ndots = if n <= 15 { (n as u32) & 0xf } else { 15 };
        } else if let Some(v) = cp.strip_prefix(b"timeout:") {
            let n = strtol_int(v);
            c.retrans = if n <= 30 { n } else { 30 };
        } else if let Some(v) = cp.strip_prefix(b"attempts:") {
            let n = strtol_int(v);
            c.retry = if n <= 5 { n } else { 5 };
        } else {
            const OPTIONS: [(&[u8], u32); 10] = [
                (b"rotate", opt::ROTATE),
                (b"edns0", opt::USE_EDNS0),
                (b"single-request-reopen", opt::SNGLKUPREOP),
                (b"single-request", opt::SNGLKUP),
                (b"no_tld_query", opt::NOTLDQUERY),
                (b"no-tld-query", opt::NOTLDQUERY),
                (b"no-reload", opt::NORELOAD),
                (b"use-vc", opt::USEVC),
                (b"trust-ad", opt::TRUSTAD),
                (b"no-aaaa", opt::NOAAAA),
            ];
            if let Some((_, f)) = OPTIONS.iter().find(|(s, _)| cp.starts_with(s)) {
                c.options |= f;
            }
        }
        while at(i) != 0 && at(i) != b' ' && at(i) != b'\t' {
            i += 1;
        }
    }
}

/// `__inet6_scopeid_pton`.
pub fn scopeid_pton(addr: &[u8; 16], scope: &[u8]) -> Option<u32> {
    let linklocal = addr.first() == Some(&0xfe) && addr.get(1).is_some_and(|b| b & 0xc0 == 0x80);
    let mc_nodelocal = addr.first() == Some(&0xff) && addr.get(1).is_some_and(|b| b & 0x0f == 1);
    let mc_linklocal = addr.first() == Some(&0xff) && addr.get(1).is_some_and(|b| b & 0x0f == 2);
    if (linklocal || mc_nodelocal || mc_linklocal)
        && let Some(n) = if_nametoindex(scope)
    {
        return Some(n);
    }
    if scope.first().is_some_and(u8::is_ascii_digit) {
        let n = strtoul(scope, 10);
        if n.len == scope.len() && !n.overflow && n.value <= u64::from(u32::MAX) {
            return Some(n.value as u32);
        }
    }
    None
}

/// `if_nametoindex` (`SIOCGIFINDEX`), from sysfs.
pub fn if_nametoindex(name: &[u8]) -> Option<u32> {
    if name.is_empty() || name.len() >= 16 || name.contains(&b'/') || name == b"." || name == b".."
    {
        return None;
    }
    let name = std::str::from_utf8(name).ok()?;
    let s = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).ok()?;
    s.trim().parse::<u32>().ok().filter(|&n| n != 0)
}

/// `/etc/host.conf` and the `RESOLV_*` variables (`res_hconf.c`): whether `multi` is on.
/// Lines glibc would warn about on stderr (the Go original prints them) are declined.
pub fn host_conf_multi(sys: &System) -> Result<bool> {
    let mut multi = false;
    let mut warnings: Vec<Vec<u8>> = Vec::new();
    let name = sys
        .env_bytes("RESOLV_HOST_CONF")
        .map(|v| String::from_utf8_lossy(&v).into_owned())
        .unwrap_or_else(|| "/etc/host.conf".to_string());
    match &sys.host_conf {
        FileState::Data(d) => {
            // fgets into a 256-byte buffer: longer lines are read in pieces.
            let mut pieces: Vec<&[u8]> = Vec::new();
            for line in getlines(d) {
                let mut rest = line;
                while rest.len() > 255 {
                    pieces.push(rest.get(..255).unwrap_or_default());
                    rest = rest.get(255..).unwrap_or_default();
                }
                pieces.push(rest);
            }
            for (n, p) in pieces.into_iter().enumerate() {
                let p = cstr(p);
                let p = match p.iter().position(|&b| b == b'\n') {
                    Some(i) => p.get(..i).unwrap_or_default(),
                    None => p,
                };
                hconf_line(&name, n + 1, p, &mut multi, &mut warnings)?;
            }
        }
        FileState::NotExist | FileState::Permission => {}
        FileState::Other(e) => return Err(unsupported(format!("host.conf: {e}"))),
    }
    for (var, flag_multi) in [("RESOLV_MULTI", true), ("RESOLV_REORDER", false)] {
        if let Some(v) = sys.env_bytes(var) {
            let mut dummy = false;
            let target = if flag_multi { &mut multi } else { &mut dummy };
            arg_bool(var, 1, cstr(&v), target, &mut warnings);
        }
    }
    for var in ["RESOLV_ADD_TRIM_DOMAINS", "RESOLV_OVERRIDE_TRIM_DOMAINS"] {
        if sys.env_bytes(var).is_some() {
            return Err(unsupported(format!("{var} (trim domains)")));
        }
    }
    print_once(&warnings);
    Ok(multi)
}

/// glibc reads `/etc/host.conf` once per process and prints its complaints to stderr then.
fn print_once(warnings: &[Vec<u8>]) {
    use std::io::Write;
    static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if warnings.is_empty() || DONE.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    goslog::prelude::flush();
    let mut e = std::io::stderr().lock();
    for w in warnings {
        let _ = e.write_all(w);
    }
    let _ = e.flush();
}

/// `arg_bool`: the bytes consumed, or `None` after a warning.
fn arg_bool(
    fname: &str,
    line: usize,
    args: &[u8],
    flag: &mut bool,
    warnings: &mut Vec<Vec<u8>>,
) -> Option<usize> {
    let lower = |n: usize| args.get(..n).map(<[u8]>::to_ascii_lowercase);
    if lower(2).as_deref() == Some(b"on") {
        *flag = true;
        Some(2)
    } else if lower(3).as_deref() == Some(b"off") {
        *flag = false;
        Some(3)
    } else {
        let mut w = format!("{fname}: line {line}: expected `on' or `off', found `").into_bytes();
        w.extend_from_slice(args);
        w.extend_from_slice(b"'\n");
        warnings.push(w);
        None
    }
}

/// `parse_line` of `res_hconf.c`.
fn hconf_line(
    fname: &str,
    line: usize,
    s: &[u8],
    multi: &mut bool,
    warnings: &mut Vec<Vec<u8>>,
) -> Result<()> {
    let mut i = 0;
    while s.get(i).is_some_and(|&b| isspace(b)) {
        i += 1;
    }
    if matches!(s.get(i), None | Some(b'#')) {
        return Ok(());
    }
    let start = i;
    while s.get(i).is_some_and(|&b| !isspace(b)) {
        i += 1;
    }
    let cmd = s.get(start..i).unwrap_or_default().to_ascii_lowercase();
    while s.get(i).is_some_and(|&b| isspace(b)) {
        i += 1;
    }
    let args = s.get(i..).unwrap_or_default();
    let consumed = match cmd.as_slice() {
        b"order" => return Ok(()),
        b"trim" => {
            if args.is_empty() {
                // An empty trim list is accepted silently.
                0
            } else {
                return Err(unsupported("host.conf trim"));
            }
        }
        b"multi" => match arg_bool(fname, line, args, multi, warnings) {
            Some(n) => n,
            None => return Ok(()),
        },
        b"reorder" => {
            let mut dummy = false;
            match arg_bool(fname, line, args, &mut dummy, warnings) {
                Some(n) => n,
                None => return Ok(()),
            }
        }
        _ => {
            let mut w = format!("{fname}: line {line}: bad command `").into_bytes();
            w.extend_from_slice(s.get(start..).unwrap_or_default());
            w.extend_from_slice(b"'\n");
            warnings.push(w);
            return Ok(());
        }
    };
    let rest = args.get(consumed..).unwrap_or_default();
    for (k, &b) in rest.iter().enumerate() {
        if !isspace(b) {
            if b != b'#' {
                let mut w =
                    format!("{fname}: line {line}: ignoring trailing garbage `").into_bytes();
                w.extend_from_slice(rest.get(k..).unwrap_or_default());
                w.extend_from_slice(b"'\n");
                warnings.push(w);
            }
            break;
        }
    }
    Ok(())
}

/// What an NSS status maps to (`[STATUS=ACTION]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// `continue`.
    Continue,
    /// `return`.
    Return,
    /// `merge`.
    Merge,
}

/// `enum nss_status` (the four a criterion can name, plus `RETURN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `NSS_STATUS_TRYAGAIN` (-2).
    TryAgain,
    /// `NSS_STATUS_UNAVAIL` (-1).
    Unavail,
    /// `NSS_STATUS_NOTFOUND` (0).
    NotFound,
    /// `NSS_STATUS_SUCCESS` (1).
    Success,
}

/// One `nsswitch.conf` source with its actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NssAction {
    /// The module name.
    pub module: Vec<u8>,
    /// Actions for TRYAGAIN, UNAVAIL, NOTFOUND, SUCCESS.
    pub actions: [Action; 4],
}

impl NssAction {
    fn new(module: &[u8]) -> NssAction {
        NssAction {
            module: module.to_vec(),
            actions: [
                Action::Continue,
                Action::Continue,
                Action::Continue,
                Action::Return,
            ],
        }
    }

    /// `nss_next_action`.
    pub fn next(&self, s: Status) -> Action {
        let i = match s {
            Status::TryAgain => 0,
            Status::Unavail => 1,
            Status::NotFound => 2,
            Status::Success => 3,
        };
        self.actions.get(i).copied().unwrap_or(Action::Continue)
    }
}

/// `__nss_action_parse`: `None` on a parse error.
pub fn action_parse(line: &[u8]) -> Option<Vec<NssAction>> {
    let mut out = Vec::new();
    let mut i = 0;
    let at = |i: usize| line.get(i).copied().unwrap_or(0);
    loop {
        while isspace(at(i)) {
            i += 1;
        }
        if at(i) == 0 {
            return Some(out);
        }
        let start = i;
        while at(i) != 0 && !isspace(at(i)) && at(i) != b'[' {
            i += 1;
        }
        if i == start {
            return Some(out);
        }
        let mut a = NssAction::new(line.get(start..i).unwrap_or_default());
        while isspace(at(i)) {
            i += 1;
        }
        if at(i) == b'[' {
            i += 1;
            while isspace(at(i)) {
                i += 1;
            }
            loop {
                let not = at(i) == b'!';
                if not {
                    i += 1;
                }
                let ns = i;
                while at(i) != 0 && !isspace(at(i)) && at(i) != b'=' && at(i) != b']' {
                    i += 1;
                }
                let name = line.get(ns..i).unwrap_or_default().to_ascii_uppercase();
                let status = match name.as_slice() {
                    b"SUCCESS" => 3,
                    b"UNAVAIL" => 1,
                    b"NOTFOUND" => 2,
                    b"TRYAGAIN" => 0,
                    _ => return None,
                };
                while isspace(at(i)) {
                    i += 1;
                }
                if at(i) != b'=' {
                    return None;
                }
                i += 1;
                while isspace(at(i)) {
                    i += 1;
                }
                let vs = i;
                while at(i) != 0 && !isspace(at(i)) && at(i) != b'=' && at(i) != b']' {
                    i += 1;
                }
                let action = match line
                    .get(vs..i)
                    .unwrap_or_default()
                    .to_ascii_uppercase()
                    .as_slice()
                {
                    b"RETURN" => Action::Return,
                    b"CONTINUE" => Action::Continue,
                    b"MERGE" => Action::Merge,
                    _ => return None,
                };
                if not {
                    let save = *a.actions.get(status)?;
                    a.actions = [action; 4];
                    *a.actions.get_mut(status)? = save;
                } else {
                    *a.actions.get_mut(status)? = action;
                }
                while isspace(at(i)) {
                    i += 1;
                }
                if at(i) == b']' {
                    break;
                }
                if at(i) == 0 {
                    // `do ... while (line[0] != ']')` would read past the end.
                    return None;
                }
            }
            i += 1;
        }
        out.push(a);
    }
}

/// The databases glibc knows (`databases.def`).
const DATABASES: [&[u8]; 17] = [
    b"aliases",
    b"ethers",
    b"group",
    b"group_compat",
    b"gshadow",
    b"hosts",
    b"initgroups",
    b"netgroup",
    b"networks",
    b"passwd",
    b"passwd_compat",
    b"protocols",
    b"publickey",
    b"rpc",
    b"services",
    b"shadow",
    b"shadow_compat",
];

/// The parsed `nsswitch.conf` for the databases name resolution uses, or `None` when the
/// reload fails (a parse error in any known database's line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsswitch {
    /// `hosts` (default `files dns`).
    pub hosts: Vec<NssAction>,
    /// `services` (default `files`).
    pub services: Vec<NssAction>,
}

/// `nss_database_reload`: `Ok(None)` when glibc's reload fails.
pub fn nsswitch(sys: &System) -> Result<Option<Nsswitch>> {
    let mut found: HashMap<Vec<u8>, Vec<NssAction>> = HashMap::new();
    match &sys.nsswitch_conf {
        FileState::Data(d) => {
            if sys.nsswitch_conf_is_dir {
                return Err(unsupported("nsswitch.conf is a directory"));
            }
            for line in getlines(d) {
                let line = cstr(line);
                let mut i = 0;
                while line.get(i).is_some_and(|&b| isspace(b)) {
                    i += 1;
                }
                let ns = i;
                while line.get(i).is_some_and(|&b| !isspace(b) && b != b':') {
                    i += 1;
                }
                if i >= line.len() || i == ns {
                    continue;
                }
                let name = line.get(ns..i).unwrap_or_default();
                while line.get(i).is_some_and(|&b| isspace(b) || b == b':') {
                    i += 1;
                }
                if !DATABASES.contains(&name) {
                    continue;
                }
                match action_parse(line.get(i..).unwrap_or_default()) {
                    Some(a) => {
                        found.insert(name.to_vec(), a);
                    }
                    None => return Ok(None),
                }
            }
        }
        FileState::NotExist | FileState::Permission => {}
        FileState::Other(e) => return Err(unsupported(format!("nsswitch.conf: {e}"))),
    }
    let default = |s: &[u8]| action_parse(s).unwrap_or_default();
    Ok(Some(Nsswitch {
        hosts: found
            .remove(b"hosts".as_slice())
            .unwrap_or_else(|| default(b"files dns")),
        services: found
            .remove(b"services".as_slice())
            .unwrap_or_else(|| default(b"files")),
    }))
}

/// Where an NSS module's functions come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Module {
    /// Built into libc (`files`, `dns`).
    Builtin,
    /// `dlopen("libnss_<name>.so.2")` would fail: every lookup is `UNAVAIL` with
    /// `NETDB_INTERNAL`/`EBUSY`.
    Absent,
    /// A shared library glibc would load.
    Present,
}

/// Whether `dlopen("libnss_<name>.so.2")` finds a file: `LD_LIBRARY_PATH`, then
/// `/etc/ld.so.cache`, then the default directories.
pub fn find_module(name: &[u8], ld_library_path: Option<&[u8]>) -> Module {
    if name == b"files" || name == b"dns" {
        return Module::Builtin;
    }
    if name.contains(&b'/') || name.contains(&0) {
        return Module::Absent;
    }
    let Ok(name) = std::str::from_utf8(name) else {
        return Module::Absent;
    };
    let file = format!("libnss_{name}.so.2");
    let exists = |dir: &str| {
        let d = if dir.is_empty() { "." } else { dir };
        std::path::Path::new(d).join(&file).is_file()
    };
    if let Some(p) = ld_library_path {
        for dir in String::from_utf8_lossy(p).split([':', ';']) {
            if exists(dir) {
                return Module::Present;
            }
        }
    }
    if let Ok(cache) = std::fs::read("/etc/ld.so.cache")
        && ld_cache_has(&cache, file.as_bytes())
    {
        return Module::Present;
    }
    for dir in [
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib64",
        "/usr/lib64",
        "/lib",
        "/usr/lib",
    ] {
        if exists(dir) {
            return Module::Present;
        }
    }
    Module::Absent
}

/// Whether the `glibc-ld.so.cache1.1` format cache lists `file` (whose path exists).
fn ld_cache_has(cache: &[u8], file: &[u8]) -> bool {
    const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
    let Some(start) = cache.windows(MAGIC.len()).position(|w| w == MAGIC) else {
        return false;
    };
    let u32_at = |o: usize| {
        cache
            .get(o..o + 4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_le_bytes)
    };
    let Some(nlibs) = u32_at(start + 20) else {
        return false;
    };
    // Header: magic (20), nlibs, len_strings, flags/padding to 48 bytes, then 24-byte
    // entries (flags, key, value, osversion, hwcap). Offsets are relative to `start`.
    let entries = start + 48;
    for k in 0..nlibs as usize {
        let e = entries + k * 24;
        let (Some(key), Some(value)) = (u32_at(e + 4), u32_at(e + 8)) else {
            return false;
        };
        let s = |o: u32| -> &[u8] {
            let o = start + o as usize;
            let rest = cache.get(o..).unwrap_or_default();
            rest.get(..rest.iter().position(|&b| b == 0).unwrap_or(rest.len()))
                .unwrap_or_default()
        };
        if s(key) == file {
            let path = String::from_utf8_lossy(s(value)).into_owned();
            if std::path::Path::new(&path).is_file() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_and_lists() {
        let c = parse_res_conf(
            &ResolvFile::Data(
                b"nameserver 127.0.0.2 x\nsearch a.b\tc\noptions ndots:3 timeout:40 attempts:0 rotatex\n"
                    .to_vec(),
            ),
            None,
            Some(b"use-vc"),
            Some("host.example"),
        );
        assert_eq!(c.nameservers, vec![NsAddr::V4([127, 0, 0, 2])]);
        assert_eq!(c.search, vec![b"a.b".to_vec(), b"c".to_vec()]);
        assert_eq!((c.ndots, c.retrans, c.retry), (3, 30, 0));
        assert_ne!(c.options & opt::ROTATE, 0);
        assert_ne!(c.options & opt::USEVC, 0);
        let d = parse_res_conf(&ResolvFile::Ignored, Some(b""), None, Some("h.x"));
        assert_eq!(d.search, vec![Vec::<u8>::new()]);
        assert_eq!(d.nameservers, vec![NsAddr::V4([127, 0, 0, 1])]);
    }

    #[test]
    fn nss_actions() {
        let a = action_parse(b"files mdns4_minimal [NOTFOUND=return] dns\n").unwrap_or_default();
        assert_eq!(a.len(), 3);
        assert_eq!(
            a.get(1).map(|x| x.next(Status::NotFound)),
            Some(Action::Return)
        );
        let b = action_parse(b"files resolve [!UNAVAIL=return] dns").unwrap_or_default();
        assert_eq!(
            b.get(1).map(|x| x.next(Status::NotFound)),
            Some(Action::Return)
        );
        assert_eq!(
            b.get(1).map(|x| x.next(Status::Unavail)),
            Some(Action::Continue)
        );
        assert!(action_parse(b"files [bogus=return]").is_none());
    }
}
