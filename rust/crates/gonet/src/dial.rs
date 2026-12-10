//! `net.Dialer.DialContext` for TCP (`dial.go`, `ipsock.go`, `tcpsock_posix.go`,
//! `fd_unix.go`) with Go's `net.OpError` texts.

use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::conf::{HostAddr, System, parse_godebug, resolv};
use crate::dns::{LookupError, Transport, lookup_ip_addr};
use crate::errno::errno_text;
use crate::ip::{Ip, addr_string, parse_addr, socket_addr};
use crate::{Error, Result, unsupported};

/// `net.SplitHostPort`, with Go's `AddrError` text on failure.
pub fn split_host_port(hostport: &str) -> std::result::Result<(String, String), String> {
    let err = |why: &str| Err(format!("address {hostport}: {why}"));
    let b = hostport.as_bytes();
    let Some(i) = hostport.rfind(':') else {
        return err("missing port in address");
    };
    let (host, j, k);
    if b.first() == Some(&b'[') {
        let Some(end) = hostport.find(']') else {
            return err("missing ']' in address");
        };
        if end + 1 == b.len() {
            return err("missing port in address");
        } else if end + 1 != i {
            if b.get(end + 1) == Some(&b':') {
                return err("too many colons in address");
            }
            return err("missing port in address");
        }
        host = hostport.get(1..end).unwrap_or_default();
        j = 1;
        k = end + 1;
    } else {
        host = hostport.get(..i).unwrap_or_default();
        if host.contains(':') {
            return err("too many colons in address");
        }
        j = 0;
        k = 0;
    }
    if hostport.get(j..).is_some_and(|s| s.contains('[')) {
        return err("unexpected '[' in address");
    }
    if hostport.get(k..).is_some_and(|s| s.contains(']')) {
        return err("unexpected ']' in address");
    }
    Ok((
        host.to_string(),
        hostport.get(i + 1..).unwrap_or_default().to_string(),
    ))
}

/// `parsePort`: the port and whether it needs a service lookup.
fn parse_port(service: &str) -> (i64, bool) {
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

/// What a failed socket operation reports inside the `OpError` (`connect: ...`,
/// `socket: ...`, `i/o timeout`); `None` when the failure is not one Go shows this way.
fn connect_err_text(e: &std::io::Error) -> Option<String> {
    match e.raw_os_error() {
        // socket(2) failures (std does not say which call failed; these come only from it).
        Some(n @ (23 | 24 | 93 | 94 | 97)) => Some(format!("socket: {}", errno_text(n))),
        Some(n) => Some(format!("connect: {}", errno_text(n))),
        None if e.kind() == std::io::ErrorKind::TimedOut => Some("i/o timeout".to_string()),
        None => None,
    }
}

/// A `dial` whose outcome is Go's error text (`Ok(Err(text))`) or a connection.
pub(crate) type Dialed<T> = Result<std::result::Result<T, String>>;

/// `dialSingle` for TCP to `ra` (printed as `ra_text`) until `deadline`.
fn dial_single(ra: SocketAddr, ra_text: &str, deadline: Option<Instant>) -> Dialed<TcpStream> {
    let r = match deadline {
        Some(d) => {
            let now = Instant::now();
            if d <= now {
                return Ok(Err(format!("dial tcp {ra_text}: i/o timeout")));
            }
            TcpStream::connect_timeout(&ra, d - now)
        }
        None => TcpStream::connect(ra),
    };
    match r {
        Ok(s) => {
            let _ = s.set_nodelay(true);
            Ok(Ok(s))
        }
        Err(e) => match connect_err_text(&e) {
            Some(t) => Ok(Err(format!("dial tcp {ra_text}: {t}"))),
            None => Err(unsupported(format!("dial tcp {ra_text}: {e}"))),
        },
    }
}

/// `Dialer.DialContext("tcp", server)` to an IP literal address (the resolver's TCP
/// fallback).
pub(crate) fn dial_tcp_addr(
    text: &str,
    addr: SocketAddr,
    deadline: Option<Instant>,
) -> Dialed<TcpStream> {
    dial_single(addr, text, deadline)
}

/// `Dialer.DialContext("udp", server)` to an IP literal address: socket + connect.
pub(crate) fn dial_udp(text: &str, addr: SocketAddr, deadline: Instant) -> Dialed<UdpSocket> {
    if Instant::now() >= deadline {
        return Ok(Err(format!("dial udp {text}: i/o timeout")));
    }
    let bind = match addr {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let s = match UdpSocket::bind(bind) {
        Ok(s) => s,
        Err(e) => {
            return match e.raw_os_error() {
                Some(n @ (23 | 24 | 93 | 94 | 97)) => {
                    Ok(Err(format!("dial udp {text}: socket: {}", errno_text(n))))
                }
                _ => Err(unsupported(format!("dial udp {text}: {e}"))),
            };
        }
    };
    match s.connect(addr) {
        Ok(()) => Ok(Ok(s)),
        Err(e) => match e.raw_os_error() {
            Some(n) => Ok(Err(format!("dial udp {text}: connect: {}", errno_text(n)))),
            None => Err(unsupported(format!("dial udp {text}: {e}"))),
        },
    }
}

/// `partialDeadline`.
fn partial_deadline(now: Instant, deadline: Instant, addrs_remaining: usize) -> Option<Instant> {
    if deadline <= now {
        return None;
    }
    let time_remaining = deadline - now;
    let n = u32::try_from(addrs_remaining.max(1)).unwrap_or(u32::MAX);
    let mut timeout = time_remaining / n;
    let sane_minimum = Duration::from_secs(2);
    if timeout < sane_minimum {
        timeout = time_remaining.min(sane_minimum);
    }
    Some(now + timeout)
}

/// `dialSerial`.
fn dial_serial(ras: &[(SocketAddr, String)], deadline: Option<Instant>) -> Dialed<TcpStream> {
    let mut first_err: Option<String> = None;
    for (i, (ra, text)) in ras.iter().enumerate() {
        let mut dl = deadline;
        if let Some(d) = deadline {
            let now = Instant::now();
            if d <= now {
                return Ok(Err(format!("dial tcp {text}: i/o timeout")));
            }
            match partial_deadline(now, d, ras.len() - i) {
                None => {
                    if first_err.is_none() {
                        first_err = Some(format!("dial tcp {text}: i/o timeout"));
                    }
                    break;
                }
                Some(p) if p < d => dl = Some(p),
                Some(_) => {}
            }
        }
        match dial_single(*ra, text, dl)? {
            Ok(s) => return Ok(Ok(s)),
            Err(t) => {
                if first_err.is_none() {
                    first_err = Some(t);
                }
            }
        }
    }
    Ok(Err(first_err.unwrap_or_else(|| {
        "dial tcp: missing address".to_string()
    })))
}

/// `dialParallel`: primaries now, fallbacks after `fallback_delay` or once the
/// primaries failed; the first connection wins, else the primaries' error.
fn dial_parallel(
    primaries: Vec<(SocketAddr, String)>,
    fallbacks: Vec<(SocketAddr, String)>,
    deadline: Option<Instant>,
    fallback_delay: Duration,
) -> Dialed<TcpStream> {
    if fallbacks.is_empty() {
        return dial_serial(&primaries, deadline);
    }
    let (tx, rx) = mpsc::channel::<(bool, Dialed<TcpStream>)>();
    let start = |primary: bool, ras: Vec<(SocketAddr, String)>| {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((primary, dial_serial(&ras, deadline)));
        });
    };
    start(true, primaries);
    let fallback_at = Instant::now() + fallback_delay;
    let mut fallbacks = Some(fallbacks);
    let (mut primary_err, mut fallback_done) = (None::<String>, false);
    loop {
        let got = if fallbacks.is_some() {
            match rx.recv_timeout(fallback_at.saturating_duration_since(Instant::now())) {
                Ok(x) => Some(x),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(unsupported("dial thread died"));
                }
            }
        } else {
            match rx.recv() {
                Ok(x) => Some(x),
                Err(_) => return Err(unsupported("dial thread died")),
            }
        };
        let Some((primary, res)) = got else {
            if let Some(f) = fallbacks.take() {
                start(false, f);
            }
            continue;
        };
        match res? {
            Ok(s) => return Ok(Ok(s)),
            Err(t) => {
                if primary {
                    primary_err = Some(t);
                } else {
                    fallback_done = true;
                }
            }
        }
        if let (Some(e), true) = (&primary_err, fallback_done) {
            return Ok(Err(e.clone()));
        }
        if primary && let Some(f) = fallbacks.take() {
            start(false, f);
        }
    }
}

/// A `net.Dialer` (zero value, or with `Timeout`) on a given system configuration.
#[derive(Debug, Clone)]
pub struct Dialer {
    /// `Dialer.Timeout` (or the dial context's deadline).
    pub timeout: Option<Duration>,
    /// The resolver inputs (`None`: the running system's, read at dial time).
    pub system: Option<System>,
    /// Where DNS queries go (tests).
    pub transport: Transport,
    /// `Dialer.FallbackDelay` (Go's default 300 ms).
    pub fallback_delay: Duration,
}

impl Default for Dialer {
    fn default() -> Dialer {
        Dialer {
            timeout: None,
            system: None,
            transport: Transport::default(),
            fallback_delay: Duration::from_millis(300),
        }
    }
}

impl Dialer {
    /// `Resolver.LookupIP` (`net.LookupIP(host)`): network `ip`, no deadline.
    pub fn lookup_ip(&self, host: &str) -> Result<Vec<Ip>> {
        let sys = self.system.clone().unwrap_or_else(System::load);
        check_godebug(&sys)?;
        if host.is_empty() {
            return Err(Error::Go("lookup : no such host".into()));
        }
        if let Some((ip, _)) = parse_addr(host) {
            return Ok(vec![ip]);
        }
        let r = Arc::new(resolv(&sys, host));
        let ips = lookup_ip_addr(r, &self.transport, "ip", host, None).map_err(Error::from)?;
        Ok(ips.into_iter().map(|(ip, _)| ip).collect())
    }

    /// `Dialer.DialContext(ctx, network, address)` for `tcp`, `tcp4` and `tcp6`.
    pub fn dial(&self, network: &str, address: &str) -> Result<TcpStream> {
        if !matches!(network, "tcp" | "tcp4" | "tcp6") {
            return Err(unsupported(format!("network {network}")));
        }
        let deadline = self.timeout.map(|t| Instant::now() + t);
        let op = |e: String| Error::Go(format!("dial {network}: {e}"));
        if address.is_empty() {
            return Err(op("missing address".into()));
        }
        let (host, port) = split_host_port(address).map_err(op)?;
        let (port, needs_lookup) = parse_port(&port);
        if needs_lookup {
            return Err(unsupported("named port (service lookup)"));
        }
        let Ok(port) = u16::try_from(port) else {
            let (_, p) = split_host_port(address).map_err(op)?;
            return Err(op(format!("address {p}: invalid port")));
        };
        if host.is_empty() {
            return Err(unsupported("dial to an empty host (local system)"));
        }
        let mut ips: Vec<HostAddr> = match parse_addr(&host) {
            Some(a) => vec![a],
            None => {
                let sys = self.system.clone().unwrap_or_else(System::load);
                check_godebug(&sys)?;
                let r = Arc::new(resolv(&sys, &host));
                lookup_ip_addr(r, &self.transport, network, &host, deadline).map_err(
                    |e| match e {
                        LookupError::Dns(d) => op(d.text()),
                        LookupError::Unsupported(s) => Error::Unsupported(s),
                    },
                )?
            }
        };
        if ips.len() == 1 && ips.first().is_some_and(|(ip, _)| ip.is_v6_unspecified()) {
            ips.push((Ip::V4([0; 4]), String::new()));
        }
        let filtered: Vec<(SocketAddr, String)> = ips
            .iter()
            .filter(|(ip, _)| match network {
                "tcp4" => ip.is4(),
                "tcp6" => !ip.is4(),
                _ => true,
            })
            .map(|(ip, z)| (socket_addr(ip, z, port), addr_string(ip, z, port)))
            .collect();
        if filtered.is_empty() {
            return Err(op(format!("address {host}: no suitable address found")));
        }
        let (mut primaries, mut fallbacks) = (Vec::new(), Vec::new());
        if network == "tcp" {
            let first4 = filtered.first().is_some_and(|(a, _)| a.is_ipv4());
            for a in filtered {
                if a.0.is_ipv4() == first4 {
                    primaries.push(a);
                } else {
                    fallbacks.push(a);
                }
            }
        } else {
            primaries = filtered;
        }
        match dial_parallel(primaries, fallbacks, deadline, self.fallback_delay)? {
            Ok(s) => Ok(s),
            Err(t) => Err(Error::Go(t.replacen(
                "dial tcp",
                &format!("dial {network}"),
                1,
            ))),
        }
    }
}

/// `GODEBUG=netdns=<n>` with a debug level prints to stderr: not reproduced.
fn check_godebug(sys: &System) -> Result<()> {
    if parse_godebug(&sys.godebug).debug_level > 0 {
        return Err(unsupported("GODEBUG netdns debug output"));
    }
    Ok(())
}

/// `net.Dialer{}.DialContext(ctx, "tcp", address)` on the running system, with
/// `Dialer.Timeout` (or a context deadline) `timeout`.
pub fn dial_tcp(address: &str, timeout: Option<Duration>) -> Result<TcpStream> {
    Dialer {
        timeout,
        ..Dialer::default()
    }
    .dial("tcp", address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port() {
        assert_eq!(
            split_host_port("[::1]:5432"),
            Ok(("::1".to_string(), "5432".to_string()))
        );
        assert_eq!(
            split_host_port("foo"),
            Err("address foo: missing port in address".to_string())
        );
        assert_eq!(
            split_host_port("a:b:c"),
            Err("address a:b:c: too many colons in address".to_string())
        );
        assert_eq!(parse_port("99999"), (99999, false));
        assert_eq!(parse_port("http"), (0, true));
        assert_eq!(parse_port(""), (0, false));
    }
}
