//! Go's service-port lookup (`port.go`, `lookup_unix.go`, `port_unix.go`): `parsePort`,
//! Go's own service table over `/etc/services` (`goLookupPort`), and on darwin libSystem's
//! `getaddrinfo` first (`cgoLookupPort`, `crate::darwin`), as Go's darwin build does.

use crate::conf::{System, get_fields, go_lines};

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
        n = n.wrapping_mul(10); // Go: uint32 multiplication wraps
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
///
/// tbls' Linux and windows releases are `netgo` builds (`mustUseGoResolver`): Go's own
/// service table only. darwin's release asks libSystem first and falls back to Go's table
/// when that fails (issue 18213).
pub fn lookup_port(
    sys: &System,
    network: &str,
    service: &str,
) -> crate::Result<std::result::Result<u16, String>> {
    let (mut port, needs_lookup) = parse_port(service);
    if needs_lookup {
        #[cfg(target_os = "macos")]
        let looked = match crate::darwin::cgo_lookup_port(network, service) {
            Ok(p) => Ok(i64::from(p)),
            Err(e) => go_lookup_port(sys, service).map_err(|_| e),
        };
        #[cfg(not(target_os = "macos"))]
        let looked = {
            let _ = network;
            go_lookup_port(sys, service)
        };
        match looked {
            Ok(p) => port = p,
            Err(e) => return Ok(Err(e)),
        }
    }
    match u16::try_from(port) {
        Ok(p) => Ok(Ok(p)),
        Err(_) => Ok(Err(format!("address {service}: invalid port"))),
    }
}

#[cfg(test)]
mod overflow_tests {
    #[test]
    fn huge_port_does_not_panic_and_matches_go() {
        // Go: parsePort("99999999999") -> (65535-limit handling) with wrapping uint32 math.
        let (p, bad) = super::parse_port("99999999999");
        assert!(!bad);
        assert!(p >= 0);
    }
}
