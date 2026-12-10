//! NSS modules outside glibc that `hosts` lines commonly name, reproduced from their
//! sources: `myhostname` (systemd 255, `nss-myhostname.c`, `local-addresses.c`) and the
//! nss-mdns 0.15.1 family (`mdns`, `mdns4`, `mdns6`, `mdns_minimal`, `mdns4_minimal`,
//! `mdns6_minimal`), which asks avahi-daemon over its "simple protocol" socket.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use super::nss::{AF_INET, AF_INET6, AF_UNSPEC, Called, Status, Tuple};
use super::res::{Ans1, Answers, Res, herr};
use super::text::{inet_pton4, inet_pton6, strtoul};
use crate::conf::System;
use crate::dns::Transport;
use crate::{Result, unsupported};

/// The modules emulated here.
pub fn is_emulated(module: &[u8]) -> bool {
    module == b"myhostname" || mdns_variant(module).is_some()
}

/// `socket_ipv6_is_enabled` (systemd).
fn ipv6_enabled() -> bool {
    if std::fs::metadata("/proc/net/if_inet6").is_err() {
        return false;
    }
    match std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6") {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "yes" | "y" | "true" | "t" | "on"
        ),
        Err(_) => true,
    }
}

fn is_localhost(n: &[u8]) -> bool {
    let l = n.to_ascii_lowercase();
    matches!(
        l.as_slice(),
        b"localhost" | b"localhost." | b"localhost.localdomain" | b"localhost.localdomain."
    ) || [
        b".localhost".as_slice(),
        b".localhost.",
        b".localhost.localdomain",
        b".localhost.localdomain.",
    ]
    .iter()
    .any(|s| l.ends_with(s))
}

/// One `struct local_address` (addresses only: metric 0).
#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalAddress {
    family: i32,
    scope: u8,
    ifindex: u32,
    addr: Vec<u8>,
}

/// `local_addresses (NULL, 0, af, ...)`: sorted, deduplicated.
fn local_addresses(af: i32) -> Result<Vec<LocalAddress>> {
    let Some(raw) = super::netlink::addresses() else {
        return Err(unsupported("netlink address dump failed (myhostname)"));
    };
    let mut list: Vec<LocalAddress> = Vec::new();
    for a in raw {
        if af != AF_UNSPEC && af != i32::from(a.family) {
            continue;
        }
        if a.flags & 0x20 != 0 {
            continue;
        }
        if a.scope == 254 || a.scope == 255 {
            continue;
        }
        let Some(addr) = a.local.or(a.address) else {
            continue;
        };
        list.push(LocalAddress {
            family: i32::from(a.family),
            scope: a.scope,
            ifindex: a.index,
            addr,
        });
    }
    let cmp = |a: &LocalAddress, b: &LocalAddress| {
        let fam = |x: &LocalAddress| if x.family == AF_INET { 0 } else { 1 };
        fam(a)
            .cmp(&fam(b))
            .then(a.scope.cmp(&b.scope))
            .then(a.ifindex.cmp(&b.ifindex))
            .then(a.addr.cmp(&b.addr))
    };
    // typesafe_qsort (glibc's merge sort is stable; equal elements are duplicates).
    list.sort_by(cmp);
    list.dedup_by(|b, a| cmp(a, b) == std::cmp::Ordering::Equal);
    Ok(list)
}

/// `local_gateways (NULL, 0, af, ...)`: sorted (metric matters), deduplicated.
fn local_gateways(af: i32) -> Result<Vec<LocalAddress>> {
    let Some(raw) = super::netlink::default_gateways() else {
        return Err(unsupported(
            "a route dump systemd would not read (myhostname _gateway)",
        ));
    };
    let mut list: Vec<(LocalAddress, u32)> = raw
        .into_iter()
        .filter(|(f, ..)| af == AF_UNSPEC || af == i32::from(*f))
        .map(|(f, addr, ifindex, metric)| {
            (
                LocalAddress {
                    family: i32::from(f),
                    scope: 0,
                    ifindex,
                    addr,
                },
                metric,
            )
        })
        .collect();
    let cmp = |a: &(LocalAddress, u32), b: &(LocalAddress, u32)| {
        let fam = |x: &LocalAddress| if x.family == AF_INET { 0 } else { 1 };
        fam(&a.0)
            .cmp(&fam(&b.0))
            .then(a.0.scope.cmp(&b.0.scope))
            .then(a.1.cmp(&b.1))
            .then(a.0.ifindex.cmp(&b.0.ifindex))
            .then(a.0.addr.cmp(&b.0.addr))
    };
    list.sort_by(cmp);
    list.dedup_by(|b, a| cmp(a, b) == std::cmp::Ordering::Equal);
    Ok(list.into_iter().map(|(a, _)| a).collect())
}

/// The host name systemd uses (`gethostname_malloc`).
fn hostname(sys: &System) -> Result<Vec<u8>> {
    match &sys.hostname {
        Some(h) if !h.is_empty() && h != "(none)" => Ok(h.as_bytes().to_vec()),
        _ => Err(unsupported(
            "myhostname with an unset host name (systemd's fallback name)",
        )),
    }
}

/// `_nss_myhostname_gethostbyname4_r` (`af` `AF_UNSPEC`) or `..._gethostbyname3_r`.
pub fn myhostname(sys: &System, name: &[u8], af: i32) -> Result<Called> {
    let not_found = || {
        Ok(Called {
            status: Status::NotFound,
            tuples: Vec::new(),
            h_errno: Some(herr::HOST_NOT_FOUND),
            errno: None,
        })
    };
    let af3 = if af == AF_UNSPEC { None } else { Some(af) };
    if af3 == Some(AF_INET6) && !ipv6_enabled() {
        return not_found();
    }
    let lower = name.to_ascii_lowercase();
    if lower == b"_outbound" || lower == b"_outbound." {
        return Err(unsupported(
            "myhostname _outbound (interface-bound sockets)",
        ));
    }
    let (addresses, local_v4): (Vec<LocalAddress>, [u8; 4]) = if is_localhost(name) {
        (Vec::new(), [127, 0, 0, 1])
    } else if lower == b"_gateway" || lower == b"_gateway." {
        let gws = local_gateways(af3.unwrap_or(AF_UNSPEC))?;
        if gws.is_empty() {
            return not_found();
        }
        (gws, [0; 4])
    } else {
        let hn = hostname(sys)?;
        let mut dotted = hn.clone();
        dotted.push(b'.');
        if name != hn.as_slice() && name != dotted.as_slice() {
            return not_found();
        }
        (local_addresses(af3.unwrap_or(AF_UNSPEC))?, [127, 0, 0, 2])
    };
    let mut tuples: Vec<Tuple> = Vec::new();
    match af3 {
        None => {
            for a in &addresses {
                let link_local = a.family == AF_INET6
                    && a.addr.first() == Some(&0xfe)
                    && a.addr.get(1).is_some_and(|b| b & 0xc0 == 0x80);
                tuples.push(Tuple {
                    family: a.family,
                    addr: a.addr.clone(),
                    scopeid: if link_local { a.ifindex } else { 0 },
                });
            }
            if addresses.is_empty() {
                tuples.push(Tuple {
                    family: AF_INET,
                    addr: local_v4.to_vec(),
                    scopeid: 0,
                });
                if ipv6_enabled() {
                    tuples.push(Tuple {
                        family: AF_INET6,
                        addr: std::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
                        scopeid: 0,
                    });
                }
            }
        }
        Some(f) => {
            for a in addresses.iter().filter(|a| a.family == f) {
                tuples.push(Tuple {
                    family: f,
                    addr: a.addr.clone(),
                    scopeid: 0,
                });
            }
            if tuples.is_empty() {
                if f == AF_INET {
                    tuples.push(Tuple {
                        family: AF_INET,
                        addr: local_v4.to_vec(),
                        scopeid: 0,
                    });
                } else if ipv6_enabled() {
                    tuples.push(Tuple {
                        family: AF_INET6,
                        addr: std::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
                        scopeid: 0,
                    });
                }
            }
        }
    }
    Ok(Called {
        status: Status::Success,
        tuples,
        h_errno: Some(herr::NETDB_SUCCESS),
        errno: None,
    })
}

/// An nss-mdns variant: (minimal, IPv4 only, IPv6 only).
fn mdns_variant(module: &[u8]) -> Option<(bool, bool, bool)> {
    Some(match module {
        b"mdns" => (false, false, false),
        b"mdns4" => (false, true, false),
        b"mdns6" => (false, false, true),
        b"mdns_minimal" => (true, false, false),
        b"mdns4_minimal" => (true, true, false),
        b"mdns6_minimal" => (true, false, true),
        _ => return None,
    })
}

const AVAHI_SOCKET: &str = "/run/avahi-daemon/socket";

/// `avahi_resolve_name`: `Ok(Some(addr, scope))`, `Ok(None)` not found, `Err(())` unavailable.
fn avahi_resolve(af: i32, name: &[u8]) -> std::result::Result<Option<(Vec<u8>, u32)>, ()> {
    let mut s = UnixStream::connect(AVAHI_SOCKET).map_err(|_| ())?;
    let mut req = if af == AF_INET {
        b"RESOLVE-HOSTNAME-IPV4 ".to_vec()
    } else {
        b"RESOLVE-HOSTNAME-IPV6 ".to_vec()
    };
    req.extend_from_slice(name);
    req.push(b'\n');
    let _ = s.write_all(&req);
    // fgets (ln, 256, f).
    let mut r = BufReader::new(s);
    let mut ln: Vec<u8> = Vec::new();
    while let Ok(buf) = r.fill_buf() {
        if buf.is_empty() {
            break;
        }
        let room = 255 - ln.len();
        let take = match buf.iter().take(room).position(|&b| b == b'\n') {
            Some(i) => i + 1,
            None => buf.len().min(room),
        };
        ln.extend_from_slice(buf.get(..take).unwrap_or_default());
        r.consume(take);
        if ln.last() == Some(&b'\n') || ln.len() >= 255 {
            break;
        }
    }
    if ln.is_empty() {
        return Err(());
    }
    let ln = match ln.iter().position(|&b| b == 0) {
        Some(i) => ln.get(..i).unwrap_or_default().to_vec(),
        None => ln,
    };
    if ln.first() != Some(&b'+') {
        return Ok(None);
    }
    let ws = |b: u8| b == b' ' || b == b'\t';
    let mut p = 1;
    let at = |i: usize| ln.get(i).copied().unwrap_or(0);
    while ws(at(p)) {
        p += 1;
    }
    let iface = strtoul(ln.get(p..).unwrap_or_default(), 0);
    // (uint32_t) strtol: the low 32 bits.
    let scope = iface.value as u32;
    for _ in 0..3 {
        while at(p) != 0 && !ws(at(p)) {
            p += 1;
        }
        while ws(at(p)) {
            p += 1;
        }
    }
    let end = (p..ln.len())
        .find(|&i| matches!(at(i), b'\n' | b'\r' | b'\t' | b' ' | 0))
        .unwrap_or(ln.len());
    let text = ln.get(p..end).unwrap_or_default();
    let addr = if af == AF_INET {
        inet_pton4(text).map(|a| a.to_vec())
    } else {
        inet_pton6(text).map(|a| a.to_vec())
    };
    match addr {
        Some(a) => Ok(Some((a, scope))),
        None => Err(()),
    }
}

/// `local_soa`: a `res_nquery` for `local. SOA` succeeds.
fn local_soa(sys: &System, t: &Transport) -> Result<bool> {
    let conf = super::conf::res_conf(sys)?;
    let mut res = Res::new(conf, t, sys.hostaliases_file.as_ref());
    let mut a = Answers {
        a1: Ans1::new(65535),
        a2: None,
        resplen2: 0,
        pair: false,
    };
    Ok(res.query(b"local", 6, &mut a)? > 0)
}

/// `_nss_mdns*_gethostbyname4_r` (`af` `AF_UNSPEC`) or `..._gethostbyname3_r` (`af`
/// `AF_INET`/`AF_INET6`).
pub fn mdns(sys: &System, t: &Transport, module: &[u8], name: &[u8], af: i32) -> Result<Called> {
    let Some((minimal, v4only, v6only)) = mdns_variant(module) else {
        return Err(unsupported("not an mdns module"));
    };
    let unavail = |errno: i32| Called {
        status: Status::Unavail,
        tuples: Vec::new(),
        h_errno: Some(herr::NO_RECOVERY),
        errno: Some(errno),
    };
    let four = af == AF_UNSPEC;
    let mut af = af;
    if af == AF_UNSPEC && v4only {
        af = AF_INET;
    }
    if af == AF_UNSPEC && v6only {
        af = AF_INET6;
    }
    let ok_family = if v4only {
        af == AF_INET
    } else if v6only {
        af == AF_INET6
    } else {
        af == AF_INET || af == AF_INET6 || af == AF_UNSPEC
    };
    if !ok_family {
        return Ok(unavail(22));
    }
    // verify_name_allowed_with_soa
    let file = if minimal {
        None
    } else {
        match &sys.mdns_allow_file {
            Some(crate::conf::FileState::Data(d)) => Some(d),
            _ => None,
        }
    };
    let allowed = if let Some(d) = file {
        mdns_allow(d, name)
    } else {
        let n = name;
        let ends = ends_with(n, b".local") || ends_with(n, b".local.");
        let labels = 1 + n
            .iter()
            .enumerate()
            .filter(|&(i, &b)| b == b'.' && i != n.len() - 1)
            .count();
        if ends && labels == 2 {
            !local_soa(sys, t)?
        } else {
            false
        }
    };
    if !allowed {
        return Ok(unavail(22));
    }
    let mut tuples: Vec<Tuple> = Vec::new();
    for fam in [AF_INET, AF_INET6] {
        if af != fam && af != AF_UNSPEC {
            continue;
        }
        match avahi_resolve(fam, name) {
            Ok(Some((addr, scope))) => tuples.push(Tuple {
                family: fam,
                addr,
                scopeid: scope,
            }),
            Ok(None) => {}
            Err(()) => {
                return Ok(Called {
                    status: Status::Unavail,
                    tuples: Vec::new(),
                    h_errno: Some(herr::NO_RECOVERY),
                    errno: Some(110),
                });
            }
        }
    }
    if tuples.is_empty() {
        return Ok(Called {
            status: Status::NotFound,
            tuples,
            h_errno: Some(herr::HOST_NOT_FOUND),
            errno: Some(110),
        });
    }
    if !four {
        // gethostbyname3: one family; hostent carries no scope id.
        for t in &mut tuples {
            t.scopeid = 0;
        }
    }
    Ok(Called {
        status: Status::Success,
        tuples,
        h_errno: None,
        errno: None,
    })
}

/// `verify_name_allowed` with `/etc/mdns.allow`.
fn mdns_allow(d: &[u8], name: &[u8]) -> bool {
    // fgets with a 128-byte buffer.
    let mut rest: &[u8] = d;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |i| i + 1)
            .min(127);
        let ln = rest.get(..end).unwrap_or_default();
        rest = rest.get(end..).unwrap_or_default();
        let cut = ln
            .iter()
            .position(|&b| matches!(b, b'#' | b'\t' | b'\n' | b'\r' | b' ' | 0))
            .unwrap_or(ln.len());
        let ln = ln.get(..cut).unwrap_or_default();
        if ln.is_empty() {
            continue;
        }
        if ln == b"*" {
            return true;
        }
        let mut t = ln.to_vec();
        if t.first() != Some(&b'.') {
            t.insert(0, b'.');
        }
        // ends_with: case-insensitive suffix with an optional trailing dot on the name.
        if ends_with(name, &t) {
            return true;
        }
    }
    false
}

/// nss-mdns `ends_with` (`strcasecmp` of the tail).
fn ends_with(name: &[u8], suffix: &[u8]) -> bool {
    name.len() >= suffix.len()
        && name
            .get(name.len() - suffix.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}
