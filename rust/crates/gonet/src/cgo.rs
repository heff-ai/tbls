//! Go's cgo resolver (`cgo_unix.go`, `lookup_unix.go`, `port_unix.go`): what Go makes of
//! glibc's `getaddrinfo`, which [`crate::glibc`] reproduces without calling it, and Go's
//! own service-port lookup.

use crate::conf::{HostAddr, System, get_fields, go_lines};
use crate::dns::{DnsError, LookupError, Transport};
use crate::errno::errno_text;
#[cfg(target_os = "linux")]
use crate::glibc::gai::{self, Ctx, eai, gai_strerror};
#[cfg(target_os = "linux")]
use crate::glibc::nss::{AF_INET, AF_INET6, AF_UNSPEC};
#[cfg(target_os = "linux")]
use crate::ip::{Ip, zone_name};

/// `ipVersion(network)`.
#[cfg(target_os = "linux")]
fn ip_version(network: &str) -> u8 {
    match network.as_bytes().last() {
        Some(b'4') => b'4',
        Some(b'6') => b'6',
        _ => 0,
    }
}

/// `cgoLookupIP` off Linux: glibc is not there (darwin has its own path, `darwin.rs`).
#[cfg(not(target_os = "linux"))]
pub fn cgo_lookup_ip(
    _sys: &System,
    _t: &Transport,
    _network: &str,
    name: &str,
) -> std::result::Result<Vec<HostAddr>, LookupError> {
    Err(LookupError::Unsupported(format!(
        "glibc's getaddrinfo off linux (lookup {name})"
    )))
}

/// `cgoLookupIP(ctx, network, name)` (no deadline: the caller bounds it).
#[cfg(target_os = "linux")]
pub fn cgo_lookup_ip(
    sys: &System,
    t: &Transport,
    network: &str,
    name: &str,
) -> std::result::Result<Vec<HostAddr>, LookupError> {
    let dns_err = |e: String| LookupError::Dns(DnsError::new(e, name, ""));
    if name.contains('\0') {
        return Err(dns_err(errno_text(crate::errno::consts::EINVAL)));
    }
    let family = match ip_version(network) {
        b'4' => AF_INET,
        b'6' => AF_INET6,
        _ => AF_UNSPEC,
    };
    let ctx = Ctx { sys, transport: t };
    let r = gai::getaddrinfo_host(&ctx, name.as_bytes(), family).map_err(|e| match e {
        crate::Error::Go(s) | crate::Error::Unsupported(s) => LookupError::Unsupported(s),
    })?;
    match r {
        Err(e) => Err(dns_err(match e.code {
            eai::SYSTEM => errno_text(if e.errno == 0 {
                crate::errno::consts::EMFILE
            } else {
                e.errno
            }),
            eai::NONAME | eai::NODATA => "no such host".to_string(),
            code => gai_strerror(code),
        })),
        Ok(ais) => Ok(ais
            .into_iter()
            .filter_map(|ai| {
                if ai.family == AF_INET {
                    let a: [u8; 4] = ai.addr.get(..4)?.try_into().ok()?;
                    Some((Ip::V4(a), String::new()))
                } else {
                    let a: [u8; 16] = ai.addr.get(..16)?.try_into().ok()?;
                    Some((Ip::from16(a), zone_name(ai.scopeid)))
                }
            })
            .collect()),
    }
}

/// `parsePort`: the port and whether it needs a service lookup.
pub fn parse_port(service: &str) -> (i64, bool) {
    if service.is_empty() {
        return (0, false);
    }
    const MAX: u32 = u32::MAX;
    const CUTOFF: u32 = 1 << 30;
    let (neg, s) = match service.as_bytes().first() {
        Some(b'+') => (false, service.get(1..).unwrap_or_default()),
        Some(b'-') => (true, service.get(1..).unwrap_or_default()),
        _ => (false, service),
    };
    let mut n: u32 = 0;
    for d in s.chars() {
        let Some(d) = d.to_digit(10).filter(|_| d.is_ascii_digit()) else {
            return (0, true);
        };
        if n >= CUTOFF {
            n = MAX;
            break;
        }
        n *= 10;
        let nn = n.wrapping_add(d);
        if nn < n {
            n = MAX;
            break;
        }
        n = nn;
    }
    let port = if !neg && n >= CUTOFF {
        i64::from(CUTOFF - 1)
    } else if neg && n > CUTOFF {
        i64::from(CUTOFF)
    } else {
        i64::from(n)
    };
    (if neg { -port } else { port }, false)
}

/// Go's built-in `services` table for TCP.
const GO_TCP_SERVICES: [(&str, i64); 14] = [
    ("ftp", 21),
    ("ftps", 990),
    ("gopher", 70),
    ("http", 80),
    ("https", 443),
    ("imap2", 143),
    ("imap3", 220),
    ("imaps", 993),
    ("pop3", 110),
    ("pop3s", 995),
    ("smtp", 25),
    ("submissions", 465),
    ("ssh", 22),
    ("telnet", 23),
];

/// `goLookupPort(network, service)` for a TCP network: `/etc/services` read by Go over its
/// built-in table (later lines win), the name looked up lower-cased.
fn go_lookup_port(sys: &System, service: &str) -> std::result::Result<i64, String> {
    let mut m: std::collections::HashMap<Vec<u8>, i64> = GO_TCP_SERVICES
        .iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), *v))
        .collect();
    if let crate::conf::FileState::Data(d) = &sys.services {
        for line in go_lines(d) {
            let line = match line.iter().position(|&b| b == b'#') {
                Some(i) => line.get(..i).unwrap_or_default(),
                None => line,
            };
            let f = get_fields(line);
            if f.len() < 2 {
                continue;
            }
            let Some(&portnet) = f.get(1) else { continue };
            let (port, j, ok) = go_dtoi(portnet);
            if !ok || port <= 0 || j >= portnet.len() || portnet.get(j) != Some(&b'/') {
                continue;
            }
            if portnet.get(j + 1..) != Some(b"tcp".as_slice()) {
                continue;
            }
            for (i, name) in f.iter().enumerate() {
                if i != 1 {
                    m.insert(name.to_vec(), port);
                }
            }
        }
    }
    const MAX_PORT_BUF: usize = "mobility-header".len() + 10;
    let b = service.as_bytes();
    let n = b.len().min(MAX_PORT_BUF);
    let lower = b.get(..n).unwrap_or_default().to_ascii_lowercase();
    match m.get(&lower) {
        Some(p) if n == b.len() => Ok(*p),
        _ => Err(format!("lookup tcp/{service}: unknown port")),
    }
}

/// Go's `dtoi`: (value, digits consumed, ok).
fn go_dtoi(s: &[u8]) -> (i64, usize, bool) {
    const BIG: i64 = 0xFF_FFFF;
    let mut n = 0i64;
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        if !c.is_ascii_digit() {
            break;
        }
        n = n * 10 + i64::from(c - b'0');
        if n >= BIG {
            return (BIG, i, false);
        }
        i += 1;
    }
    if i == 0 {
        return (0, 0, false);
    }
    (n, i, true)
}

/// `Resolver.LookupPort(ctx, network, service)` for `tcp`, `tcp4` and `tcp6`: the port or
/// Go's error text (`lookup tcp/x: unknown port`, `address x: invalid port`).
pub fn lookup_port(
    sys: &System,
    network: &str,
    service: &str,
) -> crate::Result<std::result::Result<u16, String>> {
    let (mut port, needs_lookup) = parse_port(service);
    if needs_lookup && !cfg!(target_os = "linux") {
        return Err(crate::unsupported(format!(
            "lookup of the named port {network}/{service} off linux"
        )));
    }
    if needs_lookup {
        // tbls' released Linux binaries are `netgo` builds (`mustUseGoResolver`): Go's own
        // service table only; the cgo build (non-default) asks libc first.
        if !sys.cgo_resolver {
            match go_lookup_port(sys, service) {
                Ok(p) => port = p,
                Err(e) => return Ok(Err(e)),
            }
        } else {
            let cgo = cgo_lookup_port(sys, network, service)?;
            match cgo {
                Ok(p) => port = i64::from(p),
                Err(e) => match go_lookup_port(sys, service) {
                    Ok(p) => port = p,
                    Err(_) => return Ok(Err(e)),
                },
            }
        }
    }
    match u16::try_from(port) {
        Ok(p) => Ok(Ok(p)),
        Err(_) => Ok(Err(format!("address {service}: invalid port"))),
    }
}

/// `cgoLookupPort` off Linux: declined by [`lookup_port`] before it gets here.
#[cfg(not(target_os = "linux"))]
fn cgo_lookup_port(
    _sys: &System,
    network: &str,
    service: &str,
) -> crate::Result<std::result::Result<u16, String>> {
    Err(crate::unsupported(format!(
        "lookup of the named port {network}/{service} off linux"
    )))
}

/// `cgoLookupPort` for a TCP network.
#[cfg(target_os = "linux")]
fn cgo_lookup_port(
    sys: &System,
    network: &str,
    service: &str,
) -> crate::Result<std::result::Result<u16, String>> {
    let name = format!("{network}/{service}");
    if service.contains('\0') {
        return Ok(Err(format!(
            "lookup {name}: {}",
            errno_text(crate::errno::consts::EINVAL)
        )));
    }
    let lower = service.as_bytes().to_ascii_lowercase();
    Ok(match gai::getaddrinfo_service(sys, &lower)? {
        Ok(p) => Ok(p),
        Err(eai::SERVICE | eai::NONAME) => Err(format!("lookup {name}: unknown port")),
        Err(code) => Err(format!("lookup {name}: {}", gai_strerror(code))),
    })
}
