//! `net.Dialer.DialContext` for TCP (`dial.go`, `ipsock.go`, `tcpsock_posix.go`,
//! `fd_unix.go`) with Go's `net.OpError` texts.

use std::net::{SocketAddr, TcpStream, UdpSocket};
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

#[cfg(unix)]
use nix::errno::Errno;
#[cfg(unix)]
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
#[cfg(unix)]
use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, SockaddrStorage, connect, getsockopt, setsockopt, socket,
    sockopt,
};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::conf::{HostAddr, System, resolv};
use crate::dns::{LookupError, Transport, lookup_ip_addr};
#[cfg(unix)]
use crate::errno::errno_text;
use crate::ip::{Ip, addr_string, parse_addr, socket_addr};
use crate::{Error, Result};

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

/// The `OpError` text of an errno from the named system call (`connect: ...`).
#[cfg(unix)]
fn syscall_text(call: &str, e: nix::errno::Errno) -> String {
    format!("{call}: {}", errno_text(e as i32))
}

/// A dial outcome: Go's error text (`Ok(Err(text))`) or a connection.
pub(crate) type Dialed<T> = Result<std::result::Result<T, String>>;

/// `sysSocket` + `setDefaultSockopts` for a stream or datagram socket to `ra`: the socket,
/// or the failing call's text. Linux (`sock_cloexec.go`) opens it with `SOCK_NONBLOCK |
/// SOCK_CLOEXEC`; darwin (`sys_cloexec.go`) sets close-on-exec (errors ignored) and then
/// non-blocking mode (`setnonblock: ...`), and ignores an `IPV6_V6ONLY` failure
/// (`sockopt_bsd.go`).
#[cfg(unix)]
fn go_socket(
    ra: &SocketAddr,
    stream: bool,
    ipv6only: bool,
) -> std::result::Result<OwnedFd, String> {
    let family = match ra {
        SocketAddr::V4(_) => AddressFamily::Inet,
        SocketAddr::V6(_) => AddressFamily::Inet6,
    };
    let ty = if stream {
        SockType::Stream
    } else {
        SockType::Datagram
    };
    #[cfg(not(target_os = "macos"))]
    let fd = socket(
        family,
        ty,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(|e| syscall_text("socket", e))?;
    #[cfg(target_os = "macos")]
    let fd = {
        use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
        let fd =
            socket(family, ty, SockFlag::empty(), None).map_err(|e| syscall_text("socket", e))?;
        let _ = fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC));
        let flags = fcntl(&fd, FcntlArg::F_GETFL).map_err(|e| syscall_text("setnonblock", e))?;
        fcntl(
            &fd,
            FcntlArg::F_SETFL(OFlag::from_bits_retain(flags) | OFlag::O_NONBLOCK),
        )
        .map_err(|e| syscall_text("setnonblock", e))?;
        fd
    };
    if ra.is_ipv6() {
        let set = setsockopt(&fd, sockopt::Ipv6V6Only, &ipv6only);
        if cfg!(target_os = "linux") {
            set.map_err(|e| syscall_text("setsockopt", e))?;
        }
    }
    if !stream && ra.is_ipv4() {
        setsockopt(&fd, sockopt::Broadcast, &true).map_err(|e| syscall_text("setsockopt", e))?;
    }
    Ok(fd)
}

/// `netFD.connect`: a non-blocking `connect`, then waiting for writability until
/// `deadline` and reading `SO_ERROR`.
#[cfg(unix)]
fn go_connect(
    fd: &OwnedFd,
    ra: &SocketAddr,
    deadline: Option<Instant>,
) -> std::result::Result<(), String> {
    let sa = SockaddrStorage::from(*ra);
    match connect(fd.as_raw_fd(), &sa) {
        Ok(()) | Err(Errno::EISCONN) => return Ok(()),
        Err(Errno::EINPROGRESS | Errno::EALREADY | Errno::EINTR) => {}
        Err(e) => return Err(syscall_text("connect", e)),
    }
    loop {
        let wait = match deadline {
            Some(d) => {
                let now = Instant::now();
                if d <= now {
                    return Err("i/o timeout".to_string());
                }
                let ms = (d - now).as_micros().div_ceil(1000).min(i32::MAX as u128) as u32;
                PollTimeout::try_from(ms).unwrap_or(PollTimeout::MAX)
            }
            None => PollTimeout::NONE,
        };
        let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLOUT)];
        match poll(&mut fds, wait) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(syscall_text("poll", e)),
        }
        match getsockopt(fd, sockopt::SocketError) {
            Ok(0) => {
                if nix::sys::socket::getpeername::<SockaddrStorage>(fd.as_raw_fd()).is_ok() {
                    return Ok(());
                }
            }
            Ok(n) => match Errno::from_raw(n) {
                Errno::EINPROGRESS | Errno::EALREADY | Errno::EINTR => {}
                Errno::EISCONN => return Ok(()),
                e => return Err(syscall_text("connect", e)),
            },
            Err(e) => return Err(syscall_text("getsockopt", e)),
        }
    }
}

/// `dialSingle` for TCP on windows (`crate::windows`: `WSASocketW`, `bind`, `ConnectEx`).
#[cfg(windows)]
fn dial_single(
    ra: SocketAddr,
    ra_text: &str,
    deadline: Option<Instant>,
    ipv6only: bool,
) -> Dialed<TcpStream> {
    if let Some(d) = deadline
        && d <= Instant::now()
    {
        return Ok(Err(format!("dial tcp {ra_text}: i/o timeout")));
    }
    Ok(crate::windows::dial_tcp(&ra, deadline, ipv6only)?
        .map_err(|t| format!("dial tcp {ra_text}: {t}")))
}

/// `dialSingle` for TCP to `ra` (printed as `ra_text`) until `deadline`.
#[cfg(unix)]
fn dial_single(
    ra: SocketAddr,
    ra_text: &str,
    deadline: Option<Instant>,
    ipv6only: bool,
) -> Dialed<TcpStream> {
    if let Some(d) = deadline
        && d <= Instant::now()
    {
        return Ok(Err(format!("dial tcp {ra_text}: i/o timeout")));
    }
    let fd = match go_socket(&ra, true, ipv6only) {
        Ok(fd) => fd,
        Err(t) => return Ok(Err(format!("dial tcp {ra_text}: {t}"))),
    };
    if let Err(t) = go_connect(&fd, &ra, deadline) {
        return Ok(Err(format!("dial tcp {ra_text}: {t}")));
    }
    let s = TcpStream::from(fd);
    if let Err(e) = s.set_nonblocking(false) {
        // `fcntl(F_SETFL)` on the socket just connected (Go keeps it non-blocking and has
        // no such step): reported as that system call's error.
        return Ok(Err(format!(
            "dial tcp {ra_text}: {}",
            io_syscall_text("fcntl", &e)
        )));
    }
    let _ = s.set_nodelay(true);
    Ok(Ok(s))
}

/// `Dialer.DialContext("tcp", server)` to an IP literal address (the resolver's TCP
/// fallback).
pub(crate) fn dial_tcp_addr(
    text: &str,
    addr: SocketAddr,
    deadline: Option<Instant>,
) -> Dialed<TcpStream> {
    dial_single(addr, text, deadline, false)
}

/// `Dialer.DialContext("udp", server)` on windows (`crate::windows`).
#[cfg(windows)]
pub(crate) fn dial_udp(text: &str, addr: SocketAddr, deadline: Instant) -> Dialed<UdpSocket> {
    if Instant::now() >= deadline {
        return Ok(Err(format!("dial udp {text}: i/o timeout")));
    }
    Ok(crate::windows::dial_udp(&addr)?.map_err(|t| format!("dial udp {text}: {t}")))
}

/// `Dialer.DialContext("udp", server)` to an IP literal address: socket + connect.
#[cfg(unix)]
pub(crate) fn dial_udp(text: &str, addr: SocketAddr, deadline: Instant) -> Dialed<UdpSocket> {
    if Instant::now() >= deadline {
        return Ok(Err(format!("dial udp {text}: i/o timeout")));
    }
    let fd = match go_socket(&addr, false, false) {
        Ok(fd) => fd,
        Err(t) => return Ok(Err(format!("dial udp {text}: {t}"))),
    };
    let sa = SockaddrStorage::from(addr);
    if let Err(e) = connect(fd.as_raw_fd(), &sa) {
        return Ok(Err(format!(
            "dial udp {text}: {}",
            syscall_text("connect", e)
        )));
    }
    let s = UdpSocket::from(fd);
    if let Err(e) = s.set_nonblocking(false) {
        return Ok(Err(format!(
            "dial udp {text}: {}",
            io_syscall_text("fcntl", &e)
        )));
    }
    Ok(Ok(s))
}

/// `os.SyscallError` text of a failed system call `call` from Rust's I/O error.
#[cfg(unix)]
fn io_syscall_text(call: &str, e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => format!("{call}: {}", crate::errno::errno_text(n)),
        None => format!("{call}: {e}"),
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
fn dial_serial(
    ras: &[(SocketAddr, String)],
    deadline: Option<Instant>,
    ipv6only: bool,
) -> Dialed<TcpStream> {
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
        match dial_single(*ra, text, dl, ipv6only)? {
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
    ipv6only: bool,
) -> Dialed<TcpStream> {
    if fallbacks.is_empty() {
        return dial_serial(&primaries, deadline, ipv6only);
    }
    let (tx, rx) = mpsc::channel::<(bool, Dialed<TcpStream>)>();
    let start = |primary: bool, ras: Vec<(SocketAddr, String)>| {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((primary, dial_serial(&ras, deadline, ipv6only)));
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
                    crate::thread_died();
                }
            }
        } else {
            match rx.recv() {
                Ok(x) => Some(x),
                Err(_) => crate::thread_died(),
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
            // This dialer returns TCP streams: every caller passes a TCP network (unix
            // sockets go through `crate::unix`). Any other name gets Go's text for a
            // network it does not know.
            return Err(Error::Go(format!(
                "dial {network}: unknown network {network}"
            )));
        }
        let deadline = self.timeout.map(|t| Instant::now() + t);
        let op = |e: String| Error::Go(format!("dial {network}: {e}"));
        if address.is_empty() {
            return Err(op("missing address".into()));
        }
        let (host, port) = split_host_port(address).map_err(op)?;
        let (_, needs_lookup) = crate::port::parse_port(&port);
        let sys_for_port = if needs_lookup {
            Some(self.system.clone().unwrap_or_else(System::load))
        } else {
            None
        };
        let port = match &sys_for_port {
            Some(sys) => crate::port::lookup_port(sys, network, &port)?,
            None => crate::port::lookup_port(&System::with_files("", "", ""), network, &port)?,
        }
        .map_err(op)?;
        if host.is_empty() {
            // An empty host is the local system: Go dials a nil IP, which `ipToSockaddr`
            // makes the unspecified address of the family `favoriteAddrFamily` picks (IPv6
            // for `tcp6`, IPv4 otherwise); windows dials the loopback address instead
            // (`toLocal`). The error names the address as `:port`.
            let six = network == "tcp6";
            let ip = match (six, cfg!(windows)) {
                (true, false) => std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                (true, true) => std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                (false, false) => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                (false, true) => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            };
            let ra = (SocketAddr::new(ip, port), format!(":{port}"));
            return match dial_parallel(vec![ra], Vec::new(), deadline, self.fallback_delay, six)? {
                Ok(s) => Ok(s),
                Err(t) => Err(Error::Go(t.replacen(
                    "dial tcp",
                    &format!("dial {network}"),
                    1,
                ))),
            };
        }
        let mut ips: Vec<HostAddr> = match parse_addr(&host) {
            Some(a) => vec![a],
            None => {
                let sys = self.system.clone().unwrap_or_else(System::load);
                let r = Arc::new(resolv(&sys, &host));
                lookup_ip_addr(r, &self.transport, network, &host, deadline).map_err(
                    |e| match e {
                        LookupError::Dns(d) => op(d.text()),
                        LookupError::Unsupported(s) => op(s),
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
        match dial_parallel(
            primaries,
            fallbacks,
            deadline,
            self.fallback_delay,
            network == "tcp6",
        )? {
            Ok(s) => Ok(s),
            Err(t) => Err(Error::Go(t.replacen(
                "dial tcp",
                &format!("dial {network}"),
                1,
            ))),
        }
    }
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

// Linux resolver files and texts: only meaningful where Go reads them (linux).
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// `net.Dial("tcp", ":port")` dials the local system (Go: a nil IP, `0.0.0.0` for
    /// `tcp`/`tcp4`); errors name the address `:port` (checked against Go 1.27.3 netgo:
    /// `dial tcp :1: connect: connection refused`, `dial tcp4 :1: ...`).
    #[test]
    #[allow(clippy::expect_used)]
    fn empty_host_is_the_local_system() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
        let port = l.local_addr().expect("addr").port();
        let d = Dialer::default();
        for net in ["tcp", "tcp4"] {
            let s = d.dial(net, &format!(":{port}")).expect("dial");
            assert_eq!(s.peer_addr().expect("peer").port(), port);
        }
        drop(l);
        assert_eq!(
            d.dial("tcp", &format!(":{port}")).map(|_| ()),
            Err(Error::Go(format!(
                "dial tcp :{port}: connect: connection refused"
            )))
        );
        assert_eq!(
            d.dial("tcp4", &format!(":{port}")).map(|_| ()),
            Err(Error::Go(format!(
                "dial tcp4 :{port}: connect: connection refused"
            )))
        );
    }

    /// A network this TCP dialer does not serve: Go's `unknown network` text.
    #[test]
    fn other_networks() {
        assert_eq!(
            Dialer::default().dial("sctp", "127.0.0.1:1").map(|_| ()),
            Err(Error::Go("dial sctp: unknown network sctp".into()))
        );
    }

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
        use crate::port::parse_port;
        assert_eq!(parse_port("99999"), (99999, false));
        assert_eq!(parse_port("http"), (0, true));
        assert_eq!(parse_port(""), (0, false));
    }
}
