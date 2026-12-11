//! The configuration Go's resolver reads, and the resolver it chooses (`conf.go`,
//! `dnsconfig_unix.go`, `nss.go`, `hosts.go`, `parse.go`).
//!
//! [`System`] holds the inputs (file contents, environment, host name) so that every
//! decision can be tested with given contents; [`System::load`] reads the real ones.

use std::collections::HashMap;

use crate::ip::{Ip, join_host_port, parse_addr};

/// The outcome of opening and reading a configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileState {
    /// The bytes Go reads.
    Data(Vec<u8>),
    /// `fs.ErrNotExist`.
    NotExist,
    /// `fs.ErrPermission`.
    Permission,
    /// Any other open error.
    Other(String),
}

impl FileState {
    /// Read `path` the way Go's `open` + `readLine` see it.
    pub fn read(path: &str) -> FileState {
        match std::fs::read(path) {
            Ok(d) => FileState::Data(d),
            Err(e) => match e.kind() {
                std::io::ErrorKind::NotFound => FileState::NotExist,
                std::io::ErrorKind::PermissionDenied => FileState::Permission,
                // A directory opens in Go; its reads fail, so no line is read.
                _ if e.raw_os_error() == Some(crate::errno::consts::EISDIR) => {
                    FileState::Data(Vec::new())
                }
                _ => FileState::Other(e.to_string()),
            },
        }
    }

    /// From text (tests).
    pub fn text(s: &str) -> FileState {
        FileState::Data(s.as_bytes().to_vec())
    }
}

/// The outcome of `os.Stat` on a path whose existence matters (`/etc/mdns.allow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatState {
    /// It exists.
    Exists,
    /// `fs.ErrNotExist`.
    NotExist,
    /// Another error.
    Other,
}

/// Everything Go's resolver reads from the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct System {
    /// `/etc/resolv.conf`.
    pub resolv_conf: FileState,
    /// `/etc/nsswitch.conf`.
    pub nsswitch_conf: FileState,
    /// `/etc/hosts`.
    pub hosts: FileState,
    /// `os.Stat("/etc/mdns.allow")`.
    pub mdns_allow: StatState,
    /// `os.Hostname()` (`None`: it failed).
    pub hostname: Option<String>,
    /// `LOCALDOMAIN` is set (even empty; read only with [`System::cgo_resolver`]).
    pub localdomain_defined: bool,
    /// `RES_OPTIONS`.
    pub res_options: String,
    /// `HOSTALIASES`.
    pub hostaliases: String,
    /// `/etc/resolv.conf` is a directory (glibc fails to read it).
    pub resolv_conf_is_dir: bool,
    /// `/etc/nsswitch.conf` is a directory.
    pub nsswitch_conf_is_dir: bool,
    /// `/etc/host.conf` (or `$RESOLV_HOST_CONF`), read by glibc.
    pub host_conf: FileState,
    /// `/etc/gai.conf`, read by glibc's `getaddrinfo` sorting.
    pub gai_conf: FileState,
    /// `/etc/services`.
    pub services: FileState,
    /// The file `$HOSTALIASES` names (`None`: the variable is unset).
    pub hostaliases_file: Option<FileState>,
    /// `/etc/mdns.allow` (nss-mdns reads it; `None`: it cannot be opened).
    pub mdns_allow_file: Option<FileState>,
    /// `/var/run/nscd/socket` exists (glibc would ask nscd first).
    pub nscd_socket: bool,
    /// The environment variables glibc's resolver reads (name, raw bytes).
    pub env: Vec<(String, Vec<u8>)>,
    /// NSS module availability decided by the caller (tests) instead of a library search.
    pub module_override: Vec<(Vec<u8>, crate::glibc::conf::Module)>,
    /// Non-default switch (Linux): behave as a `go build` with cgo and without the `netgo`
    /// tag, which sends some lookups to glibc's `getaddrinfo` (reproduced by
    /// [`crate::glibc`]). `false` (the default) is tbls' released Linux binaries
    /// (goreleaser: `-tags netgo`, ADR-021): Go's own resolver and service table for every
    /// lookup. darwin always takes the system resolver (its releases are cgo without
    /// `netgo`), whatever this says.
    pub cgo_resolver: bool,
}

/// The environment variables glibc's resolver and NSS read.
const GLIBC_ENV: [&str; 10] = [
    "LOCALDOMAIN",
    "RES_OPTIONS",
    "HOSTALIASES",
    "RESOLV_HOST_CONF",
    "RESOLV_MULTI",
    "RESOLV_REORDER",
    "RESOLV_ADD_TRIM_DOMAINS",
    "RESOLV_OVERRIDE_TRIM_DOMAINS",
    "LD_LIBRARY_PATH",
    "LOCPATH",
];

impl System {
    /// The running system's files and environment.
    pub fn load() -> System {
        let var = |k: &str| {
            std::env::var_os(k)
                .map(|v| v.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        let mdns_allow = match std::fs::metadata("/etc/mdns.allow") {
            Ok(_) => StatState::Exists,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StatState::NotExist,
            Err(_) => StatState::Other,
        };
        let env: Vec<(String, Vec<u8>)> = GLIBC_ENV
            .iter()
            .filter_map(|k| std::env::var_os(k).map(|v| (k.to_string(), os_bytes(v))))
            .collect();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let host_conf_path = get("RESOLV_HOST_CONF")
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_else(|| "/etc/host.conf".to_string());
        let is_dir = |p: &str| std::fs::metadata(p).is_ok_and(|m| m.is_dir());
        System {
            resolv_conf: FileState::read("/etc/resolv.conf"),
            nsswitch_conf: FileState::read("/etc/nsswitch.conf"),
            hosts: FileState::read(&hosts_path()),
            mdns_allow,
            hostname: os_hostname(),
            localdomain_defined: std::env::var_os("LOCALDOMAIN").is_some(),
            res_options: var("RES_OPTIONS"),
            hostaliases: var("HOSTALIASES"),
            resolv_conf_is_dir: is_dir("/etc/resolv.conf"),
            nsswitch_conf_is_dir: is_dir("/etc/nsswitch.conf"),
            host_conf: FileState::read(&host_conf_path),
            gai_conf: FileState::read("/etc/gai.conf"),
            services: FileState::read("/etc/services"),
            hostaliases_file: get("HOSTALIASES")
                .map(|p| FileState::read(&String::from_utf8_lossy(&p))),
            mdns_allow_file: match FileState::read("/etc/mdns.allow") {
                FileState::Data(d) => Some(FileState::Data(d)),
                _ => None,
            },
            nscd_socket: std::fs::symlink_metadata("/var/run/nscd/socket").is_ok(),
            env,
            module_override: Vec::new(),
            cgo_resolver: false,
        }
    }

    /// A system with the given files, no special environment and host name `host`
    /// (tests).
    pub fn with_files(resolv_conf: &str, nsswitch_conf: &str, hosts: &str) -> System {
        System {
            resolv_conf: FileState::text(resolv_conf),
            nsswitch_conf: FileState::text(nsswitch_conf),
            hosts: FileState::text(hosts),
            mdns_allow: StatState::NotExist,
            hostname: Some("host".into()),
            localdomain_defined: false,
            res_options: String::new(),
            hostaliases: String::new(),
            resolv_conf_is_dir: false,
            nsswitch_conf_is_dir: false,
            host_conf: FileState::text("multi on\n"),
            gai_conf: FileState::NotExist,
            services: FileState::NotExist,
            hostaliases_file: None,
            mdns_allow_file: None,
            nscd_socket: false,
            env: Vec::new(),
            module_override: Vec::new(),
            cgo_resolver: false,
        }
    }

    /// The raw value of an environment variable glibc reads.
    pub fn env_bytes(&self, name: &str) -> Option<Vec<u8>> {
        self.env
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    }
}

/// `os.Hostname()` on Linux: `/proc/sys/kernel/hostname` without its newline.
fn os_hostname() -> Option<String> {
    let s = std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    Some(s.strip_suffix('\n').unwrap_or(&s).to_string())
}

/// The lines Go's `file.readLine` returns for `data`: it reads through a 64 KiB buffer and
/// stops at the first line that does not fit (no newline in a full buffer).
pub fn go_lines(data: &[u8]) -> Vec<&[u8]> {
    const CAP: usize = 64 * 1024;
    let mut lines = Vec::new();
    let (mut start, mut end, mut at_eof) = (0usize, 0usize, false);
    let get_line = |start: &mut usize, end: usize, at_eof: bool| -> Option<(usize, usize)> {
        let buf = data.get(*start..end)?;
        if let Some(i) = buf.iter().position(|&b| b == b'\n') {
            let r = (*start, *start + i);
            *start += i + 1;
            return Some(r);
        }
        if at_eof && !buf.is_empty() {
            let r = (*start, end);
            *start = end;
            return Some(r);
        }
        None
    };
    loop {
        let mut got = get_line(&mut start, end, at_eof);
        if got.is_none() {
            let len = end - start;
            if len < CAP {
                let request = CAP - len;
                let avail = data.len() - end;
                end += request.min(avail);
                if avail < request {
                    at_eof = true;
                }
            }
            got = get_line(&mut start, end, at_eof);
        }
        match got.and_then(|(a, b)| data.get(a..b)) {
            Some(l) => lines.push(l),
            None => return lines,
        }
    }
}

/// `getFields`: split at spaces, `\r`, tabs and newlines.
pub fn get_fields(s: &[u8]) -> Vec<&[u8]> {
    s.split(|c| b" \r\t\n".contains(c))
        .filter(|f| !f.is_empty())
        .collect()
}

/// `dtoi`: the decimal number at the start of `s` (0 without digits, `0xFFFFFF` on
/// overflow).
pub fn dtoi(s: &[u8]) -> i64 {
    const BIG: i64 = 0xFF_FFFF;
    let mut n = 0i64;
    for &c in s {
        if !c.is_ascii_digit() {
            break;
        }
        n = n * 10 + i64::from(c - b'0');
        if n >= BIG {
            return BIG;
        }
    }
    n
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn trim_space(mut x: &[u8]) -> &[u8] {
    while let [f, rest @ ..] = x {
        if !is_space(*f) {
            break;
        }
        x = rest;
    }
    while let [rest @ .., l] = x {
        if !is_space(*l) {
            break;
        }
        x = rest;
    }
    x
}

fn ensure_rooted(s: &[u8]) -> String {
    let mut s = String::from_utf8_lossy(s).into_owned();
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}

/// Why `dnsReadConfig` could not open the file (`dnsConfig.err`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfErr {
    /// `fs.ErrNotExist`.
    NotExist,
    /// `fs.ErrPermission`.
    Permission,
    /// Another error.
    Other,
}

/// `dnsConfig`: the parsed `/etc/resolv.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    /// Server addresses (`host:port`).
    pub servers: Vec<String>,
    /// Whether `servers` is Go's `defaultNS`.
    pub default_ns: bool,
    /// Rooted search suffixes.
    pub search: Vec<String>,
    /// `ndots`.
    pub ndots: i64,
    /// `timeout`, in seconds.
    pub timeout_secs: i64,
    /// `attempts`.
    pub attempts: i64,
    /// `rotate`.
    pub rotate: bool,
    /// Anything unknown was encountered.
    pub unknown_opt: bool,
    /// OpenBSD `lookup` (unused on Linux).
    pub lookup: Vec<String>,
    /// The open error.
    pub err: Option<ConfErr>,
    /// `single-request`.
    pub single_request: bool,
    /// `use-vc`.
    pub use_tcp: bool,
    /// `trust-ad`.
    pub trust_ad: bool,
    /// `no-reload`.
    pub no_reload: bool,
}

/// `dnsReadConfig`.
pub fn dns_read_config(f: &FileState, hostname: Option<&str>) -> DnsConfig {
    let mut c = DnsConfig {
        servers: Vec::new(),
        default_ns: false,
        search: Vec::new(),
        ndots: 1,
        timeout_secs: 5,
        attempts: 2,
        rotate: false,
        unknown_opt: false,
        lookup: Vec::new(),
        err: None,
        single_request: false,
        use_tcp: false,
        trust_ad: false,
        no_reload: false,
    };
    let data = match f {
        FileState::Data(d) => d,
        other => {
            c.servers = default_ns();
            c.default_ns = true;
            c.search = dns_default_search(hostname);
            c.err = Some(match other {
                FileState::NotExist => ConfErr::NotExist,
                FileState::Permission => ConfErr::Permission,
                _ => ConfErr::Other,
            });
            return c;
        }
    };
    for line in go_lines(data) {
        if matches!(line.first(), Some(b';' | b'#')) {
            continue;
        }
        let f = get_fields(line);
        let Some(&key) = f.first() else {
            continue;
        };
        match key {
            b"nameserver" => {
                if let Some(&a) = f.get(1)
                    && c.servers.len() < 3
                {
                    let a = String::from_utf8_lossy(a);
                    if parse_addr(&a).is_some() {
                        c.servers.push(join_host_port(&a, "53"));
                    }
                }
            }
            b"domain" => {
                if let Some(&d) = f.get(1) {
                    c.search = vec![ensure_rooted(d)];
                }
            }
            b"search" => {
                c.search = f
                    .iter()
                    .skip(1)
                    .map(|s| ensure_rooted(s))
                    .filter(|n| n != ".")
                    .collect();
            }
            b"options" => {
                for &s in f.iter().skip(1) {
                    if let Some(v) = s.strip_prefix(b"ndots:") {
                        c.ndots = dtoi(v).clamp(0, 15);
                    } else if let Some(v) = s.strip_prefix(b"timeout:") {
                        c.timeout_secs = dtoi(v).max(1);
                    } else if let Some(v) = s.strip_prefix(b"attempts:") {
                        c.attempts = dtoi(v).max(1);
                    } else {
                        match s {
                            b"rotate" => c.rotate = true,
                            b"single-request" | b"single-request-reopen" => {
                                c.single_request = true;
                            }
                            b"use-vc" | b"usevc" | b"tcp" => c.use_tcp = true,
                            b"trust-ad" => c.trust_ad = true,
                            b"edns0" => {}
                            b"no-reload" => c.no_reload = true,
                            _ => c.unknown_opt = true,
                        }
                    }
                }
            }
            b"lookup" => {
                c.lookup = f
                    .iter()
                    .skip(1)
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect();
            }
            _ => c.unknown_opt = true,
        }
    }
    if c.servers.is_empty() {
        c.servers = default_ns();
        c.default_ns = true;
    }
    if c.search.is_empty() {
        c.search = dns_default_search(hostname);
    }
    c
}

fn default_ns() -> Vec<String> {
    vec!["127.0.0.1:53".into(), "[::1]:53".into()]
}

/// `dnsDefaultSearch`: the host name's domain.
fn dns_default_search(hostname: Option<&str>) -> Vec<String> {
    let Some(hn) = hostname else {
        return Vec::new();
    };
    match hn.find('.') {
        Some(i) if i < hn.len() - 1 => {
            vec![ensure_rooted(hn.get(i + 1..).unwrap_or("").as_bytes())]
        }
        _ => Vec::new(),
    }
}

impl DnsConfig {
    /// `dnsConfig.nameList`.
    pub fn name_list(&self, name: &str) -> Vec<String> {
        let rooted = name.ends_with('.');
        if name.len() > 254 || (name.len() == 254 && !rooted) {
            return Vec::new();
        }
        if rooted {
            if avoid_dns(name) {
                return Vec::new();
            }
            return vec![name.to_string()];
        }
        let has_ndots = i64::try_from(name.bytes().filter(|&b| b == b'.').count())
            .unwrap_or(i64::MAX)
            >= self.ndots;
        let name = format!("{name}.");
        let mut names = Vec::new();
        if has_ndots && !avoid_dns(&name) {
            names.push(name.clone());
        }
        for suffix in &self.search {
            let fqdn = format!("{name}{suffix}");
            if !avoid_dns(&fqdn) && fqdn.len() <= 254 {
                names.push(fqdn);
            }
        }
        if !has_ndots && !avoid_dns(&name) {
            names.push(name);
        }
        names
    }
}

/// `avoidDNS`: `.onion` names (and the empty name).
fn avoid_dns(name: &str) -> bool {
    if name.is_empty() {
        return true;
    }
    let n = name.strip_suffix('.').unwrap_or(name);
    has_suffix_fold(n, ".onion")
}

fn has_suffix_fold(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()
            .get(s.len() - suffix.len()..)
            .is_some_and(|t| t.eq_ignore_ascii_case(suffix.as_bytes()))
}

/// One `[status=action]` criterion: `(negate, status, action)`, lower-cased.
pub type Criterion = (bool, Vec<u8>, Vec<u8>);

/// One `nsswitch.conf` source with its `[status=action]` criteria.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NssSource {
    /// e.g. `files`.
    pub source: Vec<u8>,
    /// `(negate, status, action)`, lower-cased.
    pub criteria: Vec<Criterion>,
}

impl NssSource {
    /// `nssSource.standardCriteria`.
    fn standard_criteria(&self) -> bool {
        let n = self.criteria.len();
        self.criteria
            .iter()
            .enumerate()
            .all(|(i, (neg, status, action))| {
                if *neg {
                    return false;
                }
                let def: &[u8] = match status.as_slice() {
                    b"success" => b"return",
                    b"notfound" | b"unavail" | b"tryagain" => b"continue",
                    _ => return false,
                };
                if i == n - 1 && action == b"return" {
                    return true;
                }
                action == def
            })
    }
}

/// `nssConf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NssConf {
    /// The open or parse error (`Some(true)`: `fs.ErrNotExist`).
    pub err: Option<bool>,
    /// Sources by database.
    pub sources: HashMap<Vec<u8>, Vec<NssSource>>,
}

/// `parseNSSConfFile`.
pub fn parse_nss_conf(f: &FileState) -> NssConf {
    let mut conf = NssConf {
        err: None,
        sources: HashMap::new(),
    };
    let data = match f {
        FileState::Data(d) => d,
        FileState::NotExist => {
            conf.err = Some(true);
            return conf;
        }
        _ => {
            conf.err = Some(false);
            return conf;
        }
    };
    for line in go_lines(data) {
        let line = match line.iter().position(|&b| b == b'#') {
            Some(i) => line.get(..i).unwrap_or_default(),
            None => line,
        };
        let line = trim_space(line);
        if line.is_empty() {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            conf.err = Some(false);
            return conf;
        };
        let db = trim_space(line.get(..colon).unwrap_or_default()).to_vec();
        let mut srcs = line.get(colon + 1..).unwrap_or_default();
        loop {
            srcs = trim_space(srcs);
            if srcs.is_empty() {
                break;
            }
            let src;
            match srcs.iter().position(|&b| b == b' ') {
                None => {
                    src = srcs;
                    srcs = &[];
                }
                Some(sp) => {
                    src = srcs.get(..sp).unwrap_or_default();
                    srcs = trim_space(srcs.get(sp + 1..).unwrap_or_default());
                }
            }
            let mut criteria = Vec::new();
            if srcs.first() == Some(&b'[') {
                let Some(bclose) = srcs.iter().position(|&b| b == b']') else {
                    conf.err = Some(false);
                    return conf;
                };
                match parse_criteria(srcs.get(1..bclose).unwrap_or_default()) {
                    Some(c) => criteria = c,
                    None => {
                        conf.err = Some(false);
                        return conf;
                    }
                }
                srcs = srcs.get(bclose + 1..).unwrap_or_default();
            }
            conf.sources.entry(db.clone()).or_default().push(NssSource {
                source: src.to_vec(),
                criteria,
            });
        }
    }
    conf
}

/// `parseCriteria` (`foreachField` over `foo=bar !foo=bar`).
fn parse_criteria(x: &[u8]) -> Option<Vec<Criterion>> {
    let mut out = Vec::new();
    let mut field = |f: &[u8]| -> Option<()> {
        let (not, f) = match f.strip_prefix(b"!") {
            Some(r) => (true, r),
            None => (false, f),
        };
        if f.len() < 3 {
            return None;
        }
        let eq = f.iter().position(|&b| b == b'=')?;
        let f = f.to_ascii_lowercase();
        out.push((
            not,
            f.get(..eq).unwrap_or_default().to_vec(),
            f.get(eq + 1..).unwrap_or_default().to_vec(),
        ));
        Some(())
    };
    let mut x = trim_space(x);
    while !x.is_empty() {
        match x.iter().position(|&b| b == b' ') {
            None => {
                field(x)?;
                break;
            }
            Some(sp) => {
                let f = trim_space(x.get(..sp).unwrap_or_default());
                if !f.is_empty() {
                    field(f)?;
                }
                x = trim_space(x.get(sp + 1..).unwrap_or_default());
            }
        }
    }
    Some(out)
}

/// Where Go reads the hosts file (`hostsFilePath`): `/etc/hosts`, on windows
/// `GetSystemDirectory() + "/Drivers/etc/hosts"`.
pub fn hosts_path() -> String {
    #[cfg(windows)]
    {
        crate::windows::hosts_path()
    }
    #[cfg(not(windows))]
    {
        "/etc/hosts".to_string()
    }
}

/// The bytes of an environment value (Unix: raw; elsewhere its UTF-8, lossily).
fn os_bytes(v: std::ffi::OsString) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        v.into_vec()
    }
    #[cfg(not(unix))]
    {
        v.to_string_lossy().into_owned().into_bytes()
    }
}

/// `hostLookupOrder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// The cgo resolver (`getaddrinfo`), reproduced by [`crate::glibc`].
    Cgo,
    /// `/etc/hosts`, then DNS.
    FilesDns,
    /// DNS, then `/etc/hosts`.
    DnsFiles,
    /// `/etc/hosts` only.
    Files,
    /// DNS only.
    Dns,
}

/// The resolver configuration of one lookup.
#[derive(Debug, Clone)]
pub struct Resolv {
    /// `hostLookupOrder` result.
    pub order: Order,
    /// The DNS configuration.
    pub dns: DnsConfig,
    /// `/etc/hosts` by lower-cased, `absDomainName`d name.
    pub hosts: Hosts,
    /// The inputs (for the cgo resolver).
    pub sys: System,
}

/// `conf.lookupOrder` with a nil `*Resolver` (drivers use the default resolver), for tbls'
/// released binaries: on Linux a `netgo` build (`cgoAvailable` false, so
/// `mustUseGoResolver`), on darwin a cgo build (`goosPrefersCgo`). `GODEBUG` is not read
/// (D6: `netdns=go|cgo|<n>` and `netedns0` are ignored, as with `GODEBUG` unset). With
/// [`System::cgo_resolver`] it is a cgo build on Linux instead.
// windows returns before reading resolv.conf.
#[cfg_attr(windows, allow(unreachable_code))]
pub fn lookup_order(sys: &System, hostname: &str) -> (Order, DnsConfig) {
    #[cfg(windows)]
    {
        // windows `netgo`: `lookupOrder` returns the fallback order `files,dns` before
        // reading any configuration; `dnsReadConfig` asks `GetAdaptersAddresses`.
        let _ = (sys, hostname);
        return (Order::FilesDns, crate::windows::dns_read_config());
    }
    let dns = dns_read_config(&sys.resolv_conf, sys.hostname.as_deref());
    if cfg!(target_os = "macos") {
        // darwin always prefers the system resolver (`goosPrefersCgo`).
        return (Order::Cgo, dns);
    }
    let can_use_cgo;
    let fallback;
    if !sys.cgo_resolver {
        fallback = Order::FilesDns;
        can_use_cgo = false;
    } else {
        let prefer_cgo =
            sys.localdomain_defined || !sys.res_options.is_empty() || !sys.hostaliases.is_empty();
        if prefer_cgo || hostname.contains('\\') || hostname.contains('%') {
            return (Order::Cgo, dns);
        }
        fallback = Order::Cgo;
        can_use_cgo = true;
    }
    if can_use_cgo && matches!(dns.err, Some(ConfErr::Other)) {
        return (Order::Cgo, dns);
    }
    if can_use_cgo && dns.unknown_opt {
        return (Order::Cgo, dns);
    }
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    let nss = parse_nss_conf(&sys.nsswitch_conf);
    let empty = Vec::new();
    let srcs = nss.sources.get(b"hosts".as_slice()).unwrap_or(&empty);
    if nss.err == Some(true) || (nss.err.is_none() && srcs.is_empty()) {
        return (Order::FilesDns, dns);
    }
    if nss.err.is_some() {
        return (fallback, dns);
    }
    let (mut has_dns_source, mut has_dns_source_checked) = (false, false);
    let (mut files_source, mut dns_source) = (false, false);
    let mut first: &[u8] = b"";
    for (i, src) in srcs.iter().enumerate() {
        let s = src.source.as_slice();
        if s == b"files" || s == b"dns" {
            if can_use_cgo && !src.standard_criteria() {
                return (Order::Cgo, dns);
            }
            if s == b"files" {
                files_source = true;
            } else {
                has_dns_source = true;
                has_dns_source_checked = true;
                dns_source = true;
            }
            if first.is_empty() {
                first = s;
            }
            continue;
        }
        if can_use_cgo {
            if !hostname.is_empty() && s == b"myhostname" {
                if is_localhost(hostname)
                    || hostname.eq_ignore_ascii_case("_gateway")
                    || hostname.eq_ignore_ascii_case("_outbound")
                {
                    return (Order::Cgo, dns);
                }
                match &sys.hostname {
                    Some(hn) if !hostname.eq_ignore_ascii_case(hn) => {}
                    _ => return (Order::Cgo, dns),
                }
                continue;
            } else if !hostname.is_empty() && s.starts_with(b"mdns") {
                if has_suffix_fold(hostname, ".local") {
                    return (Order::Cgo, dns);
                }
                match sys.mdns_allow {
                    StatState::NotExist => {}
                    StatState::Exists | StatState::Other => return (Order::Cgo, dns),
                }
                continue;
            } else {
                return (Order::Cgo, dns);
            }
        }
        if !has_dns_source_checked {
            has_dns_source_checked = true;
            has_dns_source = srcs
                .iter()
                .skip(i + 1)
                .any(|v| v.source.as_slice() == b"dns");
        }
        if !has_dns_source {
            dns_source = true;
            if first.is_empty() {
                first = b"dns";
            }
        }
    }
    let order = match (files_source, dns_source) {
        (true, true) if first == b"files" => Order::FilesDns,
        (true, true) => Order::DnsFiles,
        (true, false) => Order::Files,
        (false, true) => Order::Dns,
        (false, false) => fallback,
    };
    (order, dns)
}

fn is_localhost(h: &str) -> bool {
    h.eq_ignore_ascii_case("localhost")
        || h.eq_ignore_ascii_case("localhost.localdomain")
        || has_suffix_fold(h, ".localhost")
        || has_suffix_fold(h, ".localhost.localdomain")
}

/// One `/etc/hosts` address: the IP and its zone.
pub type HostAddr = (Ip, String);

/// `/etc/hosts` by name (`hosts.byName`).
#[derive(Debug, Clone, Default)]
pub struct Hosts {
    by_name: HashMap<Vec<u8>, Vec<HostAddr>>,
}

/// `absDomainName`: add a trailing dot to names that hold a dot.
fn abs_domain_name(s: &[u8]) -> Vec<u8> {
    let mut s = s.to_vec();
    if s.contains(&b'.') && s.last() != Some(&b'.') {
        s.push(b'.');
    }
    s
}

/// `readHosts`.
pub fn read_hosts(f: &FileState) -> Hosts {
    let mut h = Hosts::default();
    let FileState::Data(data) = f else {
        return h;
    };
    for line in go_lines(data) {
        let line = match line.iter().position(|&b| b == b'#') {
            Some(i) => line.get(..i).unwrap_or_default(),
            None => line,
        };
        let f = get_fields(line);
        if f.len() < 2 {
            continue;
        }
        let Some(addr) = f
            .first()
            .and_then(|a| std::str::from_utf8(a).ok())
            .and_then(parse_addr)
        else {
            continue;
        };
        for name in f.iter().skip(1) {
            let key = abs_domain_name(&name.to_ascii_lowercase());
            h.by_name.entry(key).or_default().push(addr.clone());
        }
    }
    h
}

impl Hosts {
    /// `lookupStaticHost`: the addresses `/etc/hosts` gives `host`.
    pub fn lookup(&self, host: &str) -> Vec<HostAddr> {
        let key = abs_domain_name(&host.as_bytes().to_ascii_lowercase());
        self.by_name.get(&key).cloned().unwrap_or_default()
    }
}

/// The resolver configuration for looking up `host` on `sys`.
pub fn resolv(sys: &System, host: &str) -> Resolv {
    let (order, dns) = lookup_order(sys, host);
    Resolv {
        order,
        dns,
        hosts: read_hosts(&sys.hosts),
        sys: sys.clone(),
    }
}

// Linux resolver files and texts: only meaningful where Go reads them (linux).
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    const NSS: &str = "hosts: files dns\n";

    #[test]
    fn this_machine_shape() {
        let sys = System::with_files(
            "nameserver 203.0.113.53\nnameserver 10.255.255.53\noptions timeout:2 attempts:3\n",
            NSS,
            "127.0.0.1 localhost\n127.0.0.1 runsc\n",
        );
        let r = resolv(&sys, "hostname");
        assert_eq!(r.order, Order::FilesDns);
        assert_eq!(r.dns.servers, vec!["203.0.113.53:53", "10.255.255.53:53"]);
        assert_eq!((r.dns.timeout_secs, r.dns.attempts), (2, 3));
        assert_eq!(r.dns.name_list("hostname"), vec!["hostname."]);
        assert_eq!(
            r.hosts.lookup("LOCALHOST"),
            vec![(Ip::V4([127, 0, 0, 1]), String::new())]
        );
    }

    #[test]
    fn orders() {
        // tbls' released Linux binaries (`netgo`): Go's resolver for every name; sources
        // other than files and dns count as dns when no dns source follows them.
        let o = |rc: &str, nss: &str, host: &str| {
            lookup_order(&System::with_files(rc, nss, ""), host).0
        };
        assert_eq!(o("", NSS, "x"), Order::FilesDns);
        assert_eq!(o("", "hosts: dns files\n", "x"), Order::DnsFiles);
        assert_eq!(o("", "hosts: files\n", "x"), Order::Files);
        assert_eq!(o("", "hosts: dns\n", "x"), Order::Dns);
        assert_eq!(o("", "passwd: files\n", "x"), Order::FilesDns);
        assert_eq!(o("options foo\n", NSS, "x"), Order::FilesDns);
        assert_eq!(
            o("", "hosts: files mdns4_minimal dns\n", "x.local"),
            Order::FilesDns
        );
        assert_eq!(
            o("", "hosts: files myhostname dns\n", "localhost"),
            Order::FilesDns
        );
        assert_eq!(o("", "hosts: files resolve dns\n", "db"), Order::FilesDns);
        assert_eq!(o("", "hosts: files resolve\n", "db"), Order::FilesDns);
        assert_eq!(o("", "hosts: resolve\n", "db"), Order::Dns);
        assert_eq!(
            o("", "hosts: files dns [!UNAVAIL=return]\n", "db"),
            Order::FilesDns
        );
        assert_eq!(o("", "hosts files dns\n", "db"), Order::FilesDns);
        assert_eq!(o("", NSS, "a%b"), Order::FilesDns);
        let mut env = System::with_files("", NSS, "");
        env.localdomain_defined = true;
        env.res_options = "ndots:3".into();
        env.hostaliases = "/tmp/aliases".into();
        assert_eq!(lookup_order(&env, "db").0, Order::FilesDns);
    }

    #[test]
    fn orders_cgo_build() {
        // The non-default switch: a cgo build without `netgo`.
        let o = |rc: &str, nss: &str, host: &str| {
            let mut sys = System::with_files(rc, nss, "");
            sys.cgo_resolver = true;
            lookup_order(&sys, host).0
        };
        assert_eq!(o("", NSS, "x"), Order::FilesDns);
        assert_eq!(o("", "hosts: dns files\n", "x"), Order::DnsFiles);
        assert_eq!(o("", "hosts: files\n", "x"), Order::Files);
        assert_eq!(o("", "hosts: dns\n", "x"), Order::Dns);
        assert_eq!(o("", "passwd: files\n", "x"), Order::FilesDns);
        assert_eq!(o("options foo\n", NSS, "x"), Order::Cgo);
        // Criteria count only for files and dns.
        assert_eq!(
            o(
                "",
                "hosts: files mdns4_minimal [NOTFOUND=return] dns\n",
                "x"
            ),
            Order::FilesDns
        );
        assert_eq!(
            o("", "hosts: files mdns4_minimal dns\n", "x"),
            Order::FilesDns
        );
        assert_eq!(
            o("", "hosts: files mdns4_minimal dns\n", "x.local"),
            Order::Cgo
        );
        assert_eq!(
            o("", "hosts: files myhostname dns\n", "localhost"),
            Order::Cgo
        );
        assert_eq!(o("", "hosts: files myhostname dns\n", "HOST"), Order::Cgo);
        assert_eq!(
            o("", "hosts: files myhostname dns\n", "db"),
            Order::FilesDns
        );
        assert_eq!(o("", "hosts: files resolve dns\n", "db"), Order::Cgo);
        assert_eq!(
            o("", "hosts: files dns [!UNAVAIL=return]\n", "db"),
            Order::Cgo
        );
        assert_eq!(
            o("", "hosts: files [SUCCESS=return] dns\n", "db"),
            Order::FilesDns
        );
        assert_eq!(o("", "hosts files dns\n", "db"), Order::Cgo);
        assert_eq!(o("", NSS, "a%b"), Order::Cgo);
    }

    #[test]
    fn name_lists() {
        let c = dns_read_config(
            &FileState::text("search example.com. corp\noptions ndots:2\n"),
            None,
        );
        assert_eq!(
            c.name_list("db"),
            vec!["db.example.com.", "db.corp.", "db."]
        );
        assert_eq!(
            c.name_list("a.b.c"),
            vec!["a.b.c.", "a.b.c.example.com.", "a.b.c.corp."]
        );
        assert_eq!(c.name_list("x.onion."), Vec::<String>::new());
        assert_eq!(
            c.name_list("x.onion"),
            vec!["x.onion.example.com.", "x.onion.corp."]
        );
        let d = dns_read_config(&FileState::NotExist, Some("vm.example.org"));
        assert_eq!(d.servers, vec!["127.0.0.1:53", "[::1]:53"]);
        assert_eq!(d.search, vec!["example.org."]);
    }

    #[test]
    fn long_lines_stop_reading() {
        let mut data = b"a\n".to_vec();
        data.extend(std::iter::repeat_n(b'x', 70_000));
        data.extend(b"\nb\n");
        assert_eq!(go_lines(&data), vec![b"a".as_slice()]);
        assert_eq!(go_lines(b"a\nb"), vec![b"a".as_slice(), b"b".as_slice()]);
    }
}
