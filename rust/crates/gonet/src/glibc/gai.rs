//! glibc 2.39's `getaddrinfo` (`nss/getaddrinfo.c`) for the calls Go's cgo resolver makes:
//! host lookups (`AI_CANONNAME|AI_V4MAPPED|AI_ALL`, `SOCK_STREAM`) and service lookups
//! (`getaddrinfo(NULL, service, {SOCK_STREAM, IPPROTO_TCP})`), with RFC 3484 sorting
//! (`/etc/gai.conf`).

use std::net::{SocketAddr, UdpSocket};

use super::conf::{self as gconf, Action, Module, Status, find_module, host_conf_multi};
use super::netlink::{In6AddrInfo, check_native, check_pf};
use super::nss::{
    AF_INET, AF_INET6, AF_UNSPEC, Called, Tuple, check_module, dns_gethostbyname3,
    dns_gethostbyname4, files_hosts, missing_module,
};
use super::res::{Res, errno, herr};
use super::text::{inet_aton_exact, inet_pton4, inet_pton6, isspace, strtoul};
use crate::conf::{FileState, System};
use crate::dns::Transport;
use crate::{Result, unsupported};

/// `EAI_*` codes (negative, as glibc defines them).
pub mod eai {
    /// `EAI_NONAME`.
    pub const NONAME: i32 = -2;
    /// `EAI_AGAIN`.
    pub const AGAIN: i32 = -3;
    /// `EAI_FAIL`.
    pub const FAIL: i32 = -4;
    /// `EAI_NODATA`.
    pub const NODATA: i32 = -5;
    /// `EAI_FAMILY`.
    pub const FAMILY: i32 = -6;
    /// `EAI_SOCKTYPE`.
    pub const SOCKTYPE: i32 = -7;
    /// `EAI_SERVICE`.
    pub const SERVICE: i32 = -8;
    /// `EAI_ADDRFAMILY`.
    pub const ADDRFAMILY: i32 = -9;
    /// `EAI_MEMORY`.
    pub const MEMORY: i32 = -10;
    /// `EAI_SYSTEM`.
    pub const SYSTEM: i32 = -11;
}

/// `gai_strerror` (C locale).
pub fn gai_strerror(code: i32) -> String {
    match code {
        0 => "Success",
        -9 => "Address family for hostname not supported",
        -3 => "Temporary failure in name resolution",
        -1 => "Bad value for ai_flags",
        -4 => "Non-recoverable failure in name resolution",
        -6 => "ai_family not supported",
        -10 => "Memory allocation failure",
        -5 => "No address associated with hostname",
        -2 => "Name or service not known",
        -8 => "Servname not supported for ai_socktype",
        -7 => "ai_socktype not supported",
        -11 => "System error",
        -100 => "Processing request in progress",
        -101 => "Request canceled",
        -102 => "Request not canceled",
        -103 => "All requests done",
        -104 => "Interrupted by a signal",
        -105 => "Parameter string not correctly encoded",
        -12 => "Result too large for supplied buffer",
        _ => "Unknown error",
    }
    .to_string()
}

/// A failed `getaddrinfo`: the `EAI_*` code and `errno` after the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GaiError {
    /// The code.
    pub code: i32,
    /// `errno` (meaningful for `EAI_SYSTEM`).
    pub errno: i32,
}

/// One result address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ai {
    /// `AF_INET` or `AF_INET6`.
    pub family: i32,
    /// 4 or 16 bytes.
    pub addr: Vec<u8>,
    /// `sin6_scope_id`.
    pub scopeid: u32,
    /// The port (network order value as a number).
    pub port: u16,
}

/// The mutable C state threaded through a call: `errno`, `h_errno`.
struct CState {
    errno: i32,
    h_errno: i32,
}

impl CState {
    fn apply(&mut self, c: &Called) {
        if let Some(h) = c.h_errno {
            self.h_errno = h;
        }
        if let Some(e) = c.errno {
            self.errno = e;
        }
    }
}

/// The inputs of one host lookup.
pub struct Ctx<'a> {
    /// The system.
    pub sys: &'a System,
    /// DNS transport (tests).
    pub transport: &'a Transport,
}

/// `getaddrinfo (name, NULL, {AI_CANONNAME|AI_V4MAPPED|AI_ALL, family, SOCK_STREAM})`.
pub fn getaddrinfo_host(
    ctx: &Ctx<'_>,
    name: &[u8],
    family: i32,
) -> Result<std::result::Result<Vec<Ai>, GaiError>> {
    let mut st = CState {
        errno: 0,
        h_errno: 0,
    };
    let tuples = match gaih_inet_host(ctx, name, family, &mut st)? {
        Ok(t) => t,
        Err(code) => {
            return Ok(Err(GaiError {
                code,
                errno: st.errno,
            }));
        }
    };
    let ais: Vec<Ai> = tuples
        .into_iter()
        .map(|t| Ai {
            family: t.family,
            addr: t.addr,
            scopeid: t.scopeid,
            port: 0,
        })
        .collect();
    if ais.len() > 1 {
        return Ok(Ok(rfc3484_sort(ctx.sys, ais)?));
    }
    Ok(Ok(ais))
}

/// `gaih_inet` for a host name: the tuples or an `EAI_*` code.
fn gaih_inet_host(
    ctx: &Ctx<'_>,
    name: &[u8],
    family: i32,
    st: &mut CState,
) -> Result<std::result::Result<Vec<Tuple>, i32>> {
    // text_to_binary_address
    if let Some(a) = inet_aton_exact(name) {
        if family == AF_UNSPEC || family == AF_INET {
            return Ok(Ok(vec![Tuple {
                family: AF_INET,
                addr: a.to_vec(),
                scopeid: 0,
            }]));
        }
        // AF_INET6 with AI_V4MAPPED.
        let mut m = vec![0u8; 10];
        m.extend_from_slice(&[0xff, 0xff]);
        m.extend_from_slice(&a);
        return Ok(Ok(vec![Tuple {
            family: AF_INET6,
            addr: m,
            scopeid: 0,
        }]));
    }
    let (addr_part, scope) = match name.iter().position(|&b| b == b'%') {
        Some(i) => (
            name.get(..i).unwrap_or_default(),
            Some(name.get(i + 1..).unwrap_or_default()),
        ),
        None => (name, None),
    };
    if let Some(a6) = inet_pton6(addr_part) {
        let mut t = if family == AF_UNSPEC || family == AF_INET6 {
            Tuple {
                family: AF_INET6,
                addr: a6.to_vec(),
                scopeid: 0,
            }
        } else if a6.get(..12) == Some(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]) {
            Tuple {
                family: AF_INET,
                addr: a6.get(12..).unwrap_or_default().to_vec(),
                scopeid: 0,
            }
        } else {
            return Ok(Err(eai::ADDRFAMILY));
        };
        if let Some(s) = scope {
            match gconf::scopeid_pton(&a6, s) {
                Some(id) => t.scopeid = id,
                None => {
                    st.errno = 22;
                    return Ok(Err(eai::NONAME));
                }
            }
        }
        return Ok(Ok(vec![t]));
    }
    // try_simple_gethostbyname is skipped (AI_CANONNAME). nscd:
    if ctx.sys.nscd_socket {
        return Err(unsupported(
            "nscd is running (its hosts cache answers getaddrinfo)",
        ));
    }
    get_nss_addresses(ctx, name, family, st)
}

/// `get_nss_addresses`.
fn get_nss_addresses(
    ctx: &Ctx<'_>,
    name: &[u8],
    family: i32,
    st: &mut CState,
) -> Result<std::result::Result<Vec<Tuple>, i32>> {
    let nss = gconf::nsswitch(ctx.sys)?;
    if let Some(n) = &nss
        && n.hosts.is_empty()
    {
        return Err(unsupported("an nsswitch.conf hosts line without sources"));
    }
    // __resolv_context_get: loads /etc/host.conf and /etc/resolv.conf.
    let multi = host_conf_multi(ctx.sys)?;
    let rc = gconf::res_conf(ctx.sys)?;
    let hostaliases = ctx.sys.hostaliases_file.as_ref();
    let mut res = Res::new(rc, ctx.transport, hostaliases);
    let mut no_data: i32 = 0;
    let mut no_inet6_data: i32 = 0;
    let mut inet6_status = Status::Unavail;
    let mut status = Status::Unavail;
    let mut do_merge = false;
    let mut at: Vec<Tuple> = Vec::new();
    let ld = ctx.sys.env_bytes("LD_LIBRARY_PATH");
    let empty = Vec::new();
    let list = nss.as_ref().map_or(&empty, |n| &n.hosts);
    for nip in list {
        at.clear();
        let mut got_ipv6 = false;
        if do_merge {
            st.h_errno = herr::NETDB_INTERNAL;
            st.errno = errno::EBUSY;
            break;
        }
        no_data = 0;
        let module = ctx
            .sys
            .module_override
            .iter()
            .find(|(n, _)| *n == nip.module)
            .map(|(_, m)| *m)
            .unwrap_or_else(|| find_module(&nip.module, ld.as_deref()));
        let emulated = module == Module::Present && super::modules::is_emulated(&nip.module);
        if !emulated {
            check_module(module, &nip.module)?;
        }
        let is_files = nip.module == b"files";
        let available = module == Module::Builtin || emulated;
        let modname = nip.module.clone();
        // Keep the resolver's errno/h_errno in step with the caller's.
        let mut call = |af: i32, st: &mut CState| -> Result<Called> {
            res.errno = st.errno;
            res.h_errno = st.h_errno;
            let c = if is_files {
                files_hosts(&ctx.sys.hosts, name, af, multi)?
            } else if emulated {
                if modname == b"myhostname" {
                    super::modules::myhostname(ctx.sys, name, af)?
                } else {
                    super::modules::mdns(ctx.sys, ctx.transport, &modname, name, af)?
                }
            } else if af == AF_UNSPEC {
                dns_gethostbyname4(&mut res, name)?
            } else {
                dns_gethostbyname3(&mut res, name, af)?
            };
            if !is_files && !emulated {
                st.errno = res.errno;
                st.h_errno = res.h_errno;
            }
            st.apply(&c);
            Ok(c)
        };
        if !available {
            let c = missing_module();
            st.apply(&c);
            status = c.status;
        } else if family == AF_UNSPEC {
            let c = call(AF_UNSPEC, st)?;
            status = c.status;
            if status == Status::Success {
                no_data = 1;
                for t in c.tuples {
                    // AF_UNSPEC keeps every family.
                    at.push(t);
                    no_data = 0;
                }
            } else if st.h_errno == herr::TRY_AGAIN {
                no_data = eai::AGAIN;
            } else {
                no_data = i32::from(st.h_errno == herr::NO_DATA);
            }
            no_inet6_data = no_data;
        } else {
            if family == AF_INET6 {
                let (s, nd) = gethosts(&mut call, AF_INET6, family, st, &mut at, &mut got_ipv6)?;
                let Some(nd) = nd else {
                    return Ok(Err(eai::SYSTEM));
                };
                status = s;
                no_data = nd;
                no_inet6_data = no_data;
                inet6_status = status;
            }
            if family == AF_INET || family == AF_INET6 {
                // AF_INET6: AI_V4MAPPED with AI_ALL always asks for IPv4 too.
                let (s, nd) = gethosts(&mut call, AF_INET, family, st, &mut at, &mut got_ipv6)?;
                let Some(nd) = nd else {
                    return Ok(Err(eai::SYSTEM));
                };
                status = s;
                no_data = nd;
                if family == AF_INET {
                    no_inet6_data = no_data;
                    inet6_status = status;
                }
            }
            if inet6_status == Status::Success || status == Status::Success {
                status = Status::Success;
            } else if inet6_status == Status::TryAgain {
                status = Status::TryAgain;
            } else if status == Status::Unavail && inet6_status != Status::Unavail {
                status = inet6_status;
            }
        }
        match nip.next(status) {
            Action::Return => break,
            Action::Merge => do_merge = true,
            Action::Continue => {}
        }
    }
    if matches!(status, Status::TryAgain | Status::Unavail) && st.h_errno == herr::NETDB_INTERNAL {
        return Ok(Err(eai::SYSTEM));
    }
    if no_data != 0 && no_inet6_data != 0 {
        if no_data == eai::AGAIN && no_inet6_data == eai::AGAIN {
            return Ok(Err(eai::AGAIN));
        }
        return Ok(Err(eai::NODATA));
    }
    if at.is_empty() {
        return Ok(Err(eai::NONAME));
    }
    Ok(Ok(at))
}

/// The `gethosts` macro-function: `(status, Some(no_data))`, or `None` for `EAI_SYSTEM`.
fn gethosts(
    call: &mut impl FnMut(i32, &mut CState) -> Result<Called>,
    af: i32,
    req_family: i32,
    st: &mut CState,
    at: &mut Vec<Tuple>,
    got_ipv6: &mut bool,
) -> Result<(Status, Option<i32>)> {
    let c = call(af, st)?;
    let mut no_data = 0;
    match c.status {
        Status::NotFound | Status::TryAgain | Status::Unavail => {
            if st.h_errno == herr::NETDB_INTERNAL {
                return Ok((c.status, None));
            }
            no_data = if st.h_errno == herr::TRY_AGAIN {
                eai::AGAIN
            } else {
                i32::from(st.h_errno == herr::NO_DATA)
            };
        }
        Status::Success => {
            if !c.tuples.is_empty() {
                *got_ipv6 = af == AF_INET6;
                for t in c.tuples {
                    if af == AF_INET && req_family == AF_INET6 {
                        let mut m = vec![0u8; 10];
                        m.extend_from_slice(&[0xff, 0xff]);
                        m.extend_from_slice(&t.addr);
                        at.push(Tuple {
                            family: AF_INET6,
                            addr: m,
                            scopeid: 0,
                        });
                    } else {
                        at.push(Tuple {
                            family: af,
                            addr: t.addr,
                            scopeid: 0,
                        });
                    }
                }
            }
        }
    }
    Ok((c.status, Some(no_data)))
}

// ---- RFC 3484 sorting ----

#[derive(Debug, Clone)]
struct PrefixEntry {
    prefix: [u8; 16],
    bits: u32,
    val: i32,
}

#[derive(Debug, Clone)]
struct ScopeEntry {
    addr: [u8; 4],
    netmask: [u8; 4],
    scope: i32,
}

struct GaiConf {
    labels: Vec<PrefixEntry>,
    precedence: Vec<PrefixEntry>,
    scopes: Vec<ScopeEntry>,
}

fn p6(b: &[u8]) -> [u8; 16] {
    let mut a = [0u8; 16];
    for (d, s) in a.iter_mut().zip(b) {
        *d = *s;
    }
    a
}

fn default_labels() -> Vec<PrefixEntry> {
    let e = |p: &[u8], bits, val| PrefixEntry {
        prefix: p6(p),
        bits,
        val,
    };
    let one: [u8; 16] = std::net::Ipv6Addr::LOCALHOST.octets();
    vec![
        e(&one, 128, 0),
        e(&[0x20, 0x02], 16, 2),
        e(&[], 96, 3),
        e(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff], 96, 4),
        e(&[0xfe, 0xc0], 10, 5),
        e(&[0xfc, 0x00], 7, 6),
        e(&[0x20, 0x01, 0, 0], 32, 7),
        e(&[], 0, 1),
    ]
}

fn default_precedence() -> Vec<PrefixEntry> {
    let e = |p: &[u8], bits, val| PrefixEntry {
        prefix: p6(p),
        bits,
        val,
    };
    let one: [u8; 16] = std::net::Ipv6Addr::LOCALHOST.octets();
    vec![
        e(&one, 128, 50),
        e(&[0x20, 0x02], 16, 30),
        e(&[], 96, 20),
        e(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff], 96, 10),
        e(&[], 0, 40),
    ]
}

fn default_scopes() -> Vec<ScopeEntry> {
    vec![
        ScopeEntry {
            addr: [169, 254, 0, 0],
            netmask: [255, 255, 0, 0],
            scope: 2,
        },
        ScopeEntry {
            addr: [127, 0, 0, 0],
            netmask: [255, 0, 0, 0],
            scope: 2,
        },
        ScopeEntry {
            addr: [0, 0, 0, 0],
            netmask: [0, 0, 0, 0],
            scope: 14,
        },
    ]
}

/// glibc 2.39's `qsort_r`: a stable top-down merge sort (`msort_with_tmp`).
fn msort<T: Clone>(v: &mut [T], cmp: &mut impl FnMut(&T, &T) -> i32) {
    let n = v.len();
    if n <= 1 {
        return;
    }
    let n1 = n / 2;
    {
        let (a, b) = v.split_at_mut(n1);
        msort(a, cmp);
        msort(b, cmp);
    }
    let mut tmp: Vec<T> = Vec::with_capacity(n);
    let (mut i, mut j) = (0usize, n1);
    while i < n1 && j < n {
        let (Some(x), Some(y)) = (v.get(i), v.get(j)) else {
            break;
        };
        if cmp(x, y) <= 0 {
            tmp.push(x.clone());
            i += 1;
        } else {
            tmp.push(y.clone());
            j += 1;
        }
    }
    tmp.extend_from_slice(v.get(i..n1).unwrap_or_default());
    // The rest of the second half is already in place.
    for (k, x) in tmp.into_iter().enumerate() {
        if let Some(d) = v.get_mut(k) {
            *d = x;
        }
    }
}

/// `strtoul (s, &endp, 10)` requiring the whole string, `ULONG_MAX`/`ERANGE` rejected.
fn ul_all(s: &[u8]) -> Option<u64> {
    let n = strtoul(s, 10);
    (n.len == s.len() && !(n.overflow && n.value == u64::MAX)).then_some(n.value)
}

/// `gaiconf_init`.
fn gaiconf(sys: &System) -> Result<GaiConf> {
    let data = match &sys.gai_conf {
        FileState::Data(d) => d,
        FileState::NotExist | FileState::Permission => {
            return Ok(GaiConf {
                labels: default_labels(),
                precedence: default_precedence(),
                scopes: default_scopes(),
            });
        }
        FileState::Other(e) => return Err(unsupported(format!("gai.conf: {e}"))),
    };
    let mut labels: Vec<PrefixEntry> = Vec::new();
    let mut precedence: Vec<PrefixEntry> = Vec::new();
    let mut scopes: Vec<ScopeEntry> = Vec::new();
    let (mut labels_null, mut prec_null, mut scopes_null) = (false, false, false);
    for raw in data.split_inclusive(|&b| b == b'\n') {
        let line = match raw.iter().position(|&b| b == b'#' || b == 0) {
            Some(i) => raw.get(..i).unwrap_or_default(),
            None => raw,
        };
        let mut i = 0;
        let at = |i: usize| line.get(i).copied().unwrap_or(0);
        while isspace(at(i)) {
            i += 1;
        }
        let cs = i;
        while at(i) != 0 && !isspace(at(i)) {
            i += 1;
        }
        let cmd = line.get(cs..i).unwrap_or_default();
        if at(i) != 0 {
            i += 1;
        }
        while isspace(at(i)) {
            i += 1;
        }
        let v1s = i;
        while at(i) != 0 && !isspace(at(i)) {
            i += 1;
        }
        let val1 = line.get(v1s..i).unwrap_or_default();
        // glibc computes `val1len = cp - cmd`, which is never 0 here unless the line is empty.
        if i == cs {
            continue;
        }
        if at(i) != 0 {
            i += 1;
        }
        while isspace(at(i)) {
            i += 1;
        }
        let v2s = i;
        while at(i) != 0 && !isspace(at(i)) {
            i += 1;
        }
        let val2 = line.get(v2s..i).unwrap_or_default();
        let parse_prefix = |val1: &[u8]| -> Result<Option<([u8; 16], u64)>> {
            let (addr, bits) = match val1.iter().position(|&b| b == b'/') {
                Some(k) => (
                    val1.get(..k).unwrap_or_default(),
                    Some(val1.get(k + 1..).unwrap_or_default()),
                ),
                None => (val1, None),
            };
            let Some(p) = inet_pton6(addr) else {
                return Ok(None);
            };
            let Some(bits_s) = bits else {
                return Err(unsupported(
                    "gai.conf prefix without /bits (glibc reads an uninitialized pointer)",
                ));
            };
            Ok(ul_all(bits_s).map(|b| (p, b)))
        };
        match cmd {
            b"label" | b"precedence" => {
                if let Some((prefix, bits)) = parse_prefix(val1)?
                    && bits <= 128
                    && let Some(v) = ul_all(val2)
                    && v <= i32::MAX as u64
                {
                    let e = PrefixEntry {
                        prefix,
                        bits: bits as u32,
                        val: v as i32,
                    };
                    if cmd == b"label" {
                        labels_null |= bits == 0;
                        labels.push(e);
                    } else {
                        prec_null |= bits == 0;
                        precedence.push(e);
                    }
                }
            }
            b"reload" => {}
            b"scopev4" => {
                let (addr, bits) = match val1.iter().position(|&b| b == b'/') {
                    Some(k) => (
                        val1.get(..k).unwrap_or_default(),
                        Some(val1.get(k + 1..).unwrap_or_default()),
                    ),
                    None => (val1, None),
                };
                let (prefix, bits) = if let Some(p) = inet_pton6(addr) {
                    if p.get(..12) != Some(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]) {
                        continue;
                    }
                    let Some(b) = bits else {
                        return Err(unsupported("gai.conf scopev4 without /bits"));
                    };
                    let Some(b) = ul_all(b) else { continue };
                    if !(96..=128).contains(&b) {
                        continue;
                    }
                    (p, b)
                } else if let Some(p4) = inet_pton4(addr) {
                    let Some(b) = bits else {
                        return Err(unsupported("gai.conf scopev4 without /bits"));
                    };
                    let Some(b) = ul_all(b) else { continue };
                    if b > 32 {
                        continue;
                    }
                    let mut p = [0u8; 16];
                    for (d, s) in p.iter_mut().skip(12).zip(p4) {
                        *d = s;
                    }
                    (p, b + 96)
                } else {
                    continue;
                };
                let Some(v) = ul_all(val2).filter(|&v| v <= i32::MAX as u64) else {
                    continue;
                };
                let mask: u32 = if bits != 96 {
                    (0xffff_ffff_u64 << (128 - bits)) as u32
                } else {
                    0
                };
                let mask = mask.to_be_bytes();
                let a4 = [
                    prefix[12] & mask[0],
                    prefix[13] & mask[1],
                    prefix[14] & mask[2],
                    prefix[15] & mask[3],
                ];
                scopes_null |= bits == 96;
                scopes.push(ScopeEntry {
                    addr: a4,
                    netmask: mask,
                    scope: v as i32,
                });
            }
            _ => {}
        }
    }
    let finish = |mut l: Vec<PrefixEntry>, null: bool, def_val: i32, def: Vec<PrefixEntry>| {
        if l.is_empty() {
            return def;
        }
        if !null {
            l.push(PrefixEntry {
                prefix: [0; 16],
                bits: 0,
                val: def_val,
            });
        }
        msort(&mut l, &mut |a: &PrefixEntry, b: &PrefixEntry| {
            if a.bits < b.bits {
                1
            } else if a.bits == b.bits {
                0
            } else {
                -1
            }
        });
        l
    };
    let labels = finish(labels, labels_null, 1, default_labels());
    let precedence = finish(precedence, prec_null, 40, default_precedence());
    let scopes = if scopes.is_empty() {
        default_scopes()
    } else {
        if !scopes_null {
            scopes.push(ScopeEntry {
                addr: [0; 4],
                netmask: [0; 4],
                scope: 14,
            });
        }
        // scopecmp compares the network-order masks as host (little-endian) integers.
        let key = |s: &ScopeEntry| u32::from_le_bytes(s.netmask);
        msort(&mut scopes, &mut |a: &ScopeEntry, b: &ScopeEntry| {
            if key(a) > key(b) {
                -1
            } else if key(a) == key(b) {
                0
            } else {
                1
            }
        });
        scopes
    };
    Ok(GaiConf {
        labels,
        precedence,
        scopes,
    })
}

/// A sockaddr as the sort sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sa {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Sa {
    fn mapped(&self) -> [u8; 16] {
        match *self {
            Sa::V4(a) => p6(&[
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a[0], a[1], a[2], a[3],
            ]),
            Sa::V6(a) => a,
        }
    }
}

#[derive(Debug, Clone)]
struct SortResult {
    dest: Sa,
    source: Option<Sa>,
    source_flags: u8,
    prefixlen: u8,
    index: u32,
    native: i32,
}

fn get_scope(c: &GaiConf, a: &Sa) -> i32 {
    match *a {
        Sa::V6(b) => {
            if b[0] != 0xff {
                let linklocal = b[0] == 0xfe && (b[1] & 0xc0) == 0x80;
                let loopback = b == std::net::Ipv6Addr::LOCALHOST.octets();
                let sitelocal = b[0] == 0xfe && (b[1] & 0xc0) == 0xc0;
                if linklocal || loopback {
                    2
                } else if sitelocal {
                    5
                } else {
                    14
                }
            } else {
                i32::from(b[1] & 0xf)
            }
        }
        Sa::V4(a4) => {
            for s in &c.scopes {
                let m = s.netmask;
                if [a4[0] & m[0], a4[1] & m[1], a4[2] & m[2], a4[3] & m[3]] == s.addr {
                    return s.scope;
                }
            }
            14
        }
    }
}

fn match_prefix(a: &Sa, list: &[PrefixEntry], default: i32) -> i32 {
    let v = a.mapped();
    'entries: for e in list {
        let mut bits = e.bits;
        let mut k = 0usize;
        while bits >= 8 {
            if e.prefix.get(k) != v.get(k) {
                continue 'entries;
            }
            k += 1;
            bits -= 8;
        }
        // The top `bits` bits of the next byte (none for 0; past the address both
        // sides read as 0 under the mask).
        let mask: u32 = (0xff00u32 >> bits) & 0xff;
        let pm = u32::from(e.prefix.get(k).copied().unwrap_or(0));
        let vm = u32::from(v.get(k).copied().unwrap_or(0));
        if (pm & mask) == (vm & mask) {
            return e.val;
        }
    }
    default
}

fn fls(a: u32) -> i32 {
    a.leading_zeros() as i32
}

/// `rfc3484_sort` (with `__check_native` filling `native` as a side effect).
fn compare(c: &GaiConf, rs: &mut [SortResult], i1: usize, i2: usize) -> i32 {
    let (Some(a1), Some(a2)) = (rs.get(i1).cloned(), rs.get(i2).cloned()) else {
        return 0;
    };
    // Rule 1.
    match (a1.source.is_some(), a2.source.is_some()) {
        (true, false) => return -1,
        (false, true) => return 1,
        _ => {}
    }
    let got = a1.source.is_some();
    let a1_dst_scope = get_scope(c, &a1.dest);
    let a2_dst_scope = get_scope(c, &a2.dest);
    if let (Some(s1), Some(s2)) = (a1.source, a2.source) {
        // Rule 2.
        let a1_src_scope = get_scope(c, &s1);
        let a2_src_scope = get_scope(c, &s2);
        if a1_dst_scope == a1_src_scope && a2_dst_scope != a2_src_scope {
            return -1;
        }
        if a1_dst_scope != a1_src_scope && a2_dst_scope == a2_src_scope {
            return 1;
        }
        // Rule 3.
        let dep = |r: &SortResult| r.source_flags & 1 != 0;
        if !dep(&a1) && dep(&a2) {
            return -1;
        }
        if dep(&a1) && !dep(&a2) {
            return 1;
        }
        // Rule 4.
        let home = |r: &SortResult| r.source_flags & 2 != 0;
        if !home(&a1) && home(&a2) {
            return 1;
        }
        if home(&a1) && !home(&a2) {
            return -1;
        }
        // Rule 5.
        let l1d = match_prefix(&a1.dest, &c.labels, i32::MAX);
        let l1s = match_prefix(&s1, &c.labels, i32::MAX);
        let l2d = match_prefix(&a2.dest, &c.labels, i32::MAX);
        let l2s = match_prefix(&s2, &c.labels, i32::MAX);
        if l1d == l1s && l2d != l2s {
            return -1;
        }
        if l1d != l1s && l2d == l2s {
            return 1;
        }
    }
    // Rule 6.
    let p1 = match_prefix(&a1.dest, &c.precedence, 0);
    let p2 = match_prefix(&a2.dest, &c.precedence, 0);
    if p1 > p2 {
        return -1;
    }
    if p1 < p2 {
        return 1;
    }
    // Rule 7.
    if got && a1.index != a2.index {
        let mut n1 = a1.native;
        let mut n2 = a2.native;
        if n1 == -1 || n2 == -1 {
            let idx1 = if n1 == -1 {
                n1 = 0;
                a1.index
            } else {
                u32::MAX
            };
            let idx2 = if n2 == -1 {
                n2 = 0;
                a2.index
            } else {
                u32::MAX
            };
            let (f1, f2) = check_native(idx1, idx2);
            if let Some(v) = f1 {
                n1 = i32::from(v);
            }
            if let Some(v) = f2 {
                n2 = i32::from(v);
            }
            for r in rs.iter_mut() {
                if idx1 != u32::MAX && r.index == idx1 {
                    r.native = n1;
                } else if idx2 != u32::MAX && r.index == idx2 {
                    r.native = n2;
                }
            }
        }
        if n1 != 0 && n2 == 0 {
            return -1;
        }
        if n1 == 0 && n2 != 0 {
            return 1;
        }
    }
    // Rule 8.
    if a1_dst_scope < a2_dst_scope {
        return -1;
    }
    if a1_dst_scope > a2_dst_scope {
        return 1;
    }
    // Rule 9.
    if let (Some(s1), Some(s2)) = (a1.source, a2.source) {
        let mut bit1 = 0;
        let mut bit2 = 0;
        match (a1.dest, a2.dest, s1, s2) {
            (Sa::V4(d1), Sa::V4(d2), Sa::V4(s1), Sa::V4(s2)) => {
                let d1 = u32::from_be_bytes(d1);
                let s1 = u32::from_be_bytes(s1);
                let m1 = 0xffff_ffffu32.wrapping_shl(32u32.wrapping_sub(u32::from(a1.prefixlen)));
                if s1 & m1 == d1 & m1 {
                    bit1 = fls(d1 ^ s1);
                }
                let d2 = u32::from_be_bytes(d2);
                let s2 = u32::from_be_bytes(s2);
                let m2 = 0xffff_ffffu32.wrapping_shl(32u32.wrapping_sub(u32::from(a2.prefixlen)));
                if s2 & m2 == d2 & m2 {
                    bit2 = fls(d2 ^ s2);
                }
                if bit1 > bit2 {
                    return -1;
                }
                if bit1 < bit2 {
                    return 1;
                }
            }
            (Sa::V6(d1), Sa::V6(d2), Sa::V6(s1), Sa::V6(s2)) => {
                let w = |a: &[u8; 16], i: usize| {
                    a.get(4 * i..4 * i + 4)
                        .and_then(|b| <[u8; 4]>::try_from(b).ok())
                        .map_or(0, u32::from_be_bytes)
                };
                for i in 0..4 {
                    if w(&d1, i) != w(&s1, i) || w(&d2, i) != w(&s2, i) {
                        bit1 = fls(w(&d1, i) ^ w(&s1, i));
                        bit2 = fls(w(&d2, i) ^ w(&s2, i));
                        break;
                    }
                }
                if bit1 > bit2 {
                    return -1;
                }
                if bit1 < bit2 {
                    return 1;
                }
            }
            _ => {}
        }
    }
    // Rule 10.
    if i1 < i2 { -1 } else { 1 }
}

/// glibc `bsearch` over `in6ai` sorted by address.
fn in6ai_find(list: &[In6AddrInfo], key: &[u8; 16]) -> Option<In6AddrInfo> {
    let (mut l, mut u) = (0usize, list.len());
    while l < u {
        let idx = (l + u) / 2;
        let e = list.get(idx)?;
        match key.cmp(&e.addr) {
            std::cmp::Ordering::Less => u = idx,
            std::cmp::Ordering::Greater => l = idx + 1,
            std::cmp::Ordering::Equal => return Some(*e),
        }
    }
    None
}

/// The source address `connect` on a UDP socket picks for `dest` (`try_connect`).
fn source_for(dest: &Sa, port: u16, scopeid: u32) -> Option<Sa> {
    let (bind, to): (SocketAddr, SocketAddr) = match *dest {
        Sa::V4(a) => (
            SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::from((a, port)),
        ),
        Sa::V6(a) => (
            SocketAddr::from(([0u16; 8], 0)),
            SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::from(a),
                port,
                0,
                scopeid,
            )),
        ),
    };
    let s = UdpSocket::bind(bind).ok()?;
    s.connect(to).ok()?;
    match s.local_addr().ok()? {
        SocketAddr::V4(v) => Some(Sa::V4(v.ip().octets())),
        SocketAddr::V6(v) => match Sa::V6(v.ip().octets()) {
            Sa::V6(b) if b.get(..12) == Some(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]) => {
                Some(Sa::V4([b[12], b[13], b[14], b[15]]))
            }
            x => Some(x),
        },
    }
}

/// The sorting part of `getaddrinfo` (`naddrs > 1`).
fn rfc3484_sort(sys: &System, ais: Vec<Ai>) -> Result<Vec<Ai>> {
    let c = gaiconf(sys)?;
    let mut in6ai = check_pf().map(|p| p.in6ai).unwrap_or_default();
    msort(
        &mut in6ai,
        &mut |a: &In6AddrInfo, b: &In6AddrInfo| match a.addr.cmp(&b.addr) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        },
    );
    let mut rs: Vec<SortResult> = Vec::with_capacity(ais.len());
    for ai in &ais {
        let dest = if ai.family == AF_INET {
            Sa::V4([
                ai.addr.first().copied().unwrap_or(0),
                ai.addr.get(1).copied().unwrap_or(0),
                ai.addr.get(2).copied().unwrap_or(0),
                ai.addr.get(3).copied().unwrap_or(0),
            ])
        } else {
            Sa::V6(p6(&ai.addr))
        };
        let source = source_for(&dest, ai.port, ai.scopeid);
        let mut r = SortResult {
            dest,
            source,
            source_flags: 0,
            prefixlen: 0,
            index: u32::MAX,
            native: -1,
        };
        if let Some(s) = source {
            let key = match (ai.family, s) {
                (AF_INET, Sa::V4(a)) => {
                    if a[0] == 127 {
                        p6(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1])
                    } else {
                        s.mapped()
                    }
                }
                _ => s.mapped(),
            };
            if let Some(f) = in6ai_find(&in6ai, &key) {
                r.source_flags = f.flags;
                r.prefixlen = f.prefixlen;
                r.index = f.index;
            }
        }
        rs.push(r);
    }
    let mut order: Vec<usize> = (0..ais.len()).collect();
    msort(&mut order, &mut |&x: &usize, &y: &usize| {
        compare(&c, &mut rs, x, y)
    });
    Ok(order
        .into_iter()
        .filter_map(|i| ais.get(i).cloned())
        .collect())
}

/// `getaddrinfo (NULL, service, {SOCK_STREAM, IPPROTO_TCP, family})`: the port, or the
/// `EAI_*` code (`EAI_SERVICE` when the service is unknown).
pub fn getaddrinfo_service(sys: &System, service: &[u8]) -> Result<std::result::Result<u16, i32>> {
    if service == b"*" {
        // name NULL and service NULL.
        return Ok(Err(eai::NONAME));
    }
    if service.is_empty() {
        return Ok(Ok(0));
    }
    let n = strtoul(service, 10);
    if n.len == service.len() && (n.value as i32) >= 0 {
        // A numeric service: htons (num) of the int.
        return Ok(Ok(n.value as u16));
    }
    match getservbyname_tcp(sys, service)? {
        Some(p) => Ok(Ok(p)),
        None => Ok(Err(eai::SERVICE)),
    }
}

/// `getservbyname_r (name, "tcp")` through the NSS `services` database.
fn getservbyname_tcp(sys: &System, name: &[u8]) -> Result<Option<u16>> {
    let Some(nss) = gconf::nsswitch(sys)? else {
        return Ok(None);
    };
    let ld = sys.env_bytes("LD_LIBRARY_PATH");
    for nip in &nss.services {
        let module = sys
            .module_override
            .iter()
            .find(|(n, _)| *n == nip.module)
            .map(|(_, m)| *m)
            .unwrap_or_else(|| find_module(&nip.module, ld.as_deref()));
        let status = if nip.module == b"files" {
            match files_service(&sys.services, name)? {
                Some(p) => return Ok(Some(p)),
                None => Status::NotFound,
            }
        } else if nip.module == b"dns" {
            // libc has no dns services functions.
            Status::Unavail
        } else {
            check_module(module, &nip.module)?;
            Status::Unavail
        };
        match nip.next(status) {
            Action::Return => break,
            Action::Merge => return Err(unsupported("nsswitch.conf services merge")),
            Action::Continue => {}
        }
    }
    Ok(None)
}

/// `_nss_files_getservbyname_r (name, "tcp")`.
pub fn files_service(f: &FileState, name: &[u8]) -> Result<Option<u16>> {
    let data = match f {
        FileState::Data(d) => d,
        FileState::NotExist | FileState::Permission => return Ok(None),
        FileState::Other(e) => return Err(unsupported(format!("/etc/services: {e}"))),
    };
    for raw in super::nss::nss_lines(data) {
        let line = match raw.iter().position(|&b| b == b'#' || b == b'\n') {
            Some(i) => raw.get(..i).unwrap_or_default(),
            None => &raw,
        };
        let mut i = 0;
        let at = |i: usize| line.get(i).copied().unwrap_or(0);
        // STRING_FIELD (s_name, isspace, 1)
        let ns = i;
        while at(i) != 0 && !isspace(at(i)) {
            i += 1;
        }
        let sname = line.get(ns..i).unwrap_or_default();
        if at(i) != 0 {
            i += 1;
            while isspace(at(i)) {
                i += 1;
            }
        }
        // INT_FIELD (s_port, ISSLASH, 10, 0, htons): swallow 10, base 0. The system's
        // glibc 2.39 (Ubuntu 2.39-0ubuntu8) rejects a line whose number exceeds 32 bits
        // (`-1` included), as `getent services` shows.
        let num = strtoul(line.get(i..).unwrap_or_default(), 0);
        if num.len == 0 || num.overflow || num.value > 0xffff_ffff {
            continue;
        }
        let port = num.value as u32 as u16;
        i += num.len;
        if at(i) == b'/' {
            while at(i) == b'/' {
                i += 1;
            }
        } else if at(i) != 0 {
            continue;
        }
        // STRING_FIELD (s_proto, isspace, 1)
        let ps = i;
        while at(i) != 0 && !isspace(at(i)) {
            i += 1;
        }
        let proto = line.get(ps..i).unwrap_or_default();
        let aliases: Vec<&[u8]> = line
            .get(i..)
            .unwrap_or_default()
            .split(|&b| isspace(b))
            .filter(|s| !s.is_empty())
            .collect();
        if proto == b"tcp" && (sname == name || aliases.contains(&name)) {
            return Ok(Some(port));
        }
    }
    Ok(None)
}
