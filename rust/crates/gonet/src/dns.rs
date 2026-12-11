//! Go's pure-Go DNS client (`dnsclient_unix.go`) and `goLookupIPCNAMEOrder`, with Go's
//! `DNSError` texts.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::conf::{DnsConfig, HostAddr, Order, Resolv, System, dns_read_config};
use crate::dnsmsg::{
    PErr, Parser, RCODE_NAME_ERROR, RCODE_SERVER_FAILURE, RCODE_SUCCESS, Srv, TYPE_A, TYPE_AAAA,
    TYPE_CNAME, TYPE_OPT, TYPE_SRV, TYPE_TXT, build_query,
};
use crate::ip::{Ip, parse_addr, sockaddr_string};
use crate::{Error, Result, addrselect, unsupported};

/// `net.DNSError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsError {
    /// `Err`.
    pub err: String,
    /// `Name`.
    pub name: String,
    /// `Server`.
    pub server: String,
}

impl DnsError {
    pub(crate) fn new(err: impl Into<String>, name: &str, server: &str) -> DnsError {
        DnsError {
            err: err.into(),
            name: name.to_string(),
            server: server.to_string(),
        }
    }

    /// `DNSError.Error()`.
    pub fn text(&self) -> String {
        let mut s = format!("lookup {}", self.name);
        if !self.server.is_empty() {
            s.push_str(" on ");
            s.push_str(&self.server);
        }
        s.push_str(": ");
        s.push_str(&self.err);
        s
    }
}

/// A lookup that ended with an error: Go's text, or not reproduced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupError {
    /// A `*net.DNSError`.
    Dns(DnsError),
    /// Not reproduced.
    Unsupported(String),
}

impl From<LookupError> for Error {
    fn from(e: LookupError) -> Error {
        match e {
            LookupError::Dns(d) => Error::Go(d.text()),
            LookupError::Unsupported(s) => Error::Unsupported(s),
        }
    }
}

pub(crate) const NO_SUCH_HOST: &str = "no such host";
const CANNOT_UNMARSHAL: &str = "cannot unmarshal DNS message";
const SERVER_MISBEHAVING: &str = "server misbehaving";
const I_O_TIMEOUT: &str = "i/o timeout";
const MAX_DNS_PACKET_SIZE: usize = 1232;

/// Where DNS packets go: the configured servers, or (tests) other addresses standing in for
/// them while the texts still name the configured server (`127.0.0.2:53` -> a local test
/// server). The read/write texts name the socket's peer, as Go's do.
#[derive(Debug, Clone, Default)]
pub struct Transport {
    /// Configured server (`host:port` as in `resolv.conf`) -> address to use instead.
    pub server_map: Vec<(String, SocketAddr)>,
}

/// `isDomainName`.
pub fn is_domain_name(s: &str) -> bool {
    if s == "." {
        return true;
    }
    let b = s.as_bytes();
    let l = b.len();
    if l == 0 || l > 254 || (l == 254 && b.last() != Some(&b'.')) {
        return false;
    }
    let mut last = b'.';
    let mut non_numeric = false;
    let mut partlen = 0;
    for &c in b {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                non_numeric = true;
                partlen += 1;
            }
            b'0'..=b'9' => partlen += 1,
            b'-' => {
                if last == b'.' {
                    return false;
                }
                partlen += 1;
                non_numeric = true;
            }
            b'.' => {
                if last == b'.' || last == b'-' {
                    return false;
                }
                if partlen > 63 || partlen == 0 {
                    return false;
                }
                partlen = 0;
            }
            _ => return false,
        }
        last = c;
    }
    if last == b'-' || partlen > 63 {
        return false;
    }
    non_numeric
}

pub(crate) fn random_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.finish() as u16
}

/// A server address (`host:port` from `resolv.conf`) as a socket address, and as Go's
/// `UDPAddr`/`TCPAddr` prints it.
fn server_sockaddr(server: &str, t: &Transport) -> Result<(SocketAddr, String)> {
    if let Some((_, a)) = t.server_map.iter().find(|(s, _)| s == server) {
        return Ok((*a, sockaddr_string(a)));
    }
    let (host, port) = crate::dial::split_host_port(server)
        .map_err(|_| unsupported(format!("DNS server address {server:?}")))?;
    let port: u16 = port
        .parse()
        .map_err(|_| unsupported(format!("DNS server port {server:?}")))?;
    match parse_addr(&host) {
        Some((ip, zone)) => Ok((
            crate::ip::socket_addr(&ip, &zone, port),
            crate::ip::addr_string(&ip, &zone, port),
        )),
        None => Err(unsupported(format!("DNS server {server:?}"))),
    }
}

fn remaining(d: Instant) -> Option<Duration> {
    let now = Instant::now();
    (d > now).then(|| d - now)
}

/// The text of a socket I/O error inside a `net.OpError` (`read: ...`, `i/o timeout`).
fn io_text(op: &str, e: &std::io::Error, timed_out: bool) -> Option<String> {
    if timed_out {
        return Some(I_O_TIMEOUT.to_string());
    }
    e.raw_os_error()
        .map(|n| format!("{}: {}", crate::io_syscall(op), crate::errno::errno_text(n)))
}

/// One exchange outcome: the response, or the error text for `DNSError.Err`.
type Exchange = std::result::Result<Vec<u8>, String>;

/// `checkResponse` on a parsed header and first question.
fn check_response(id: u16, name: &str, qtype: u16, msg: &[u8]) -> bool {
    let Ok((mut p, h)) = Parser::start(msg) else {
        return false;
    };
    let Ok(q) = p.question() else {
        return false;
    };
    h.response
        && h.id == id
        && q.qtype == qtype
        && q.class == crate::dnsmsg::CLASS_INET
        && q.name.eq_ignore_ascii_case(name.as_bytes())
}

/// `dnsPacketRoundTrip` on a connected UDP socket.
fn udp_round_trip(
    s: &UdpSocket,
    id: u16,
    name: &str,
    qtype: u16,
    req: &[u8],
    deadline: Instant,
) -> Result<Exchange> {
    let ends = |s: &UdpSocket| -> Result<String> {
        let l = s.local_addr().map_err(|e| unsupported(e.to_string()))?;
        let r = s.peer_addr().map_err(|e| unsupported(e.to_string()))?;
        Ok(format!(
            "udp {}->{}",
            sockaddr_string(&l),
            sockaddr_string(&r)
        ))
    };
    if remaining(deadline).is_none() {
        return Ok(Err(format!("write {}: {I_O_TIMEOUT}", ends(s)?)));
    }
    if let Err(e) = s.send(req) {
        return match io_text("write", &e, false) {
            Some(t) => Ok(Err(format!("write {}: {t}", ends(s)?))),
            None => Err(unsupported(format!("DNS write: {e}"))),
        };
    }
    let mut b = vec![0u8; MAX_DNS_PACKET_SIZE];
    loop {
        let Some(left) = remaining(deadline) else {
            return Ok(Err(format!("read {}: {I_O_TIMEOUT}", ends(s)?)));
        };
        s.set_read_timeout(Some(left))
            .map_err(|e| unsupported(e.to_string()))?;
        match s.recv(&mut b) {
            Ok(n) => {
                let m = b.get(..n).unwrap_or_default();
                if check_response(id, name, qtype, m) {
                    return Ok(Ok(m.to_vec()));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                return match io_text("read", &e, false) {
                    Some(t) => Ok(Err(format!("read {}: {t}", ends(s)?))),
                    None => Err(unsupported(format!("DNS read: {e}"))),
                };
            }
        }
    }
}

/// `io.ReadFull` on a TCP stream with a deadline: `Ok(Err(text))` for Go's error text.
fn read_full(
    s: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
    ends: &str,
) -> Result<std::result::Result<(), String>> {
    let mut got = 0;
    while got < buf.len() {
        let Some(left) = remaining(deadline) else {
            return Ok(Err(format!("read {ends}: {I_O_TIMEOUT}")));
        };
        s.set_read_timeout(Some(left))
            .map_err(|e| unsupported(e.to_string()))?;
        let Some(rest) = buf.get_mut(got..) else {
            break;
        };
        match s.read(rest) {
            Ok(0) => {
                return Ok(Err(
                    if got == 0 { "EOF" } else { "unexpected EOF" }.to_string()
                ));
            }
            Ok(n) => got += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => {
                return match io_text("read", &e, false) {
                    Some(t) => Ok(Err(format!("read {ends}: {t}"))),
                    None => Err(unsupported(format!("DNS read: {e}"))),
                };
            }
        }
    }
    Ok(Ok(()))
}

/// `dnsStreamRoundTrip`.
fn tcp_round_trip(
    s: &mut TcpStream,
    id: u16,
    name: &str,
    qtype: u16,
    req: &[u8],
    deadline: Instant,
) -> Result<Exchange> {
    let l = s.local_addr().map_err(|e| unsupported(e.to_string()))?;
    let r = s.peer_addr().map_err(|e| unsupported(e.to_string()))?;
    let ends = format!("tcp {}->{}", sockaddr_string(&l), sockaddr_string(&r));
    let mut framed = Vec::with_capacity(req.len() + 2);
    framed.extend_from_slice(&u16::try_from(req.len()).unwrap_or(0).to_be_bytes());
    framed.extend_from_slice(req);
    let Some(left) = remaining(deadline) else {
        return Ok(Err(format!("write {ends}: {I_O_TIMEOUT}")));
    };
    s.set_write_timeout(Some(left))
        .map_err(|e| unsupported(e.to_string()))?;
    if let Err(e) = s.write_all(&framed) {
        let timed_out = matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        );
        return match io_text("write", &e, timed_out) {
            Some(t) => Ok(Err(format!("write {ends}: {t}"))),
            None => Err(unsupported(format!("DNS write: {e}"))),
        };
    }
    let mut lb = [0u8; 2];
    if let Err(t) = read_full(s, &mut lb, deadline, &ends)? {
        return Ok(Err(t));
    }
    let l = usize::from(u16::from_be_bytes(lb));
    let mut b = vec![0u8; l];
    if let Err(t) = read_full(s, &mut b, deadline, &ends)? {
        return Ok(Err(t));
    }
    let Ok((mut p, _)) = Parser::start(&b) else {
        return Ok(Err(CANNOT_UNMARSHAL.into()));
    };
    if p.question().is_err() {
        return Ok(Err(CANNOT_UNMARSHAL.into()));
    }
    if !check_response(id, name, qtype, &b) {
        return Ok(Err("invalid DNS response".into()));
    }
    Ok(Ok(b))
}

/// `Resolver.exchange`.
#[allow(clippy::too_many_arguments)]
fn exchange(
    t: &Transport,
    server: &str,
    name: &str,
    qtype: u16,
    timeout: Duration,
    use_tcp: bool,
    ad: bool,
    edns0: bool,
    ctx_deadline: Option<Instant>,
) -> Result<Exchange> {
    let id = random_id();
    let Some(req) = build_query(id, name, qtype, ad, edns0) else {
        return Ok(Err("cannot marshal DNS message".into()));
    };
    let (addr, addr_text) = server_sockaddr(server, t)?;
    let networks: &[&str] = if use_tcp { &["tcp"] } else { &["udp", "tcp"] };
    for &network in networks {
        let mut deadline = Instant::now() + timeout;
        if let Some(c) = ctx_deadline
            && c < deadline
        {
            deadline = c;
        }
        let msg = if network == "udp" {
            let s = match crate::dial::dial_udp(&addr_text, addr, deadline)? {
                Ok(s) => s,
                Err(text) => return Ok(Err(text)),
            };
            match udp_round_trip(&s, id, name, qtype, &req, deadline)? {
                Ok(m) => m,
                Err(text) => return Ok(Err(text)),
            }
        } else {
            let mut s = match crate::dial::dial_tcp_addr(&addr_text, addr, Some(deadline))? {
                Ok(s) => s,
                Err(text) => return Ok(Err(text)),
            };
            match tcp_round_trip(&mut s, id, name, qtype, &req, deadline)? {
                Ok(m) => m,
                Err(text) => return Ok(Err(text)),
            }
        };
        let Ok((mut p, h)) = Parser::start(&msg) else {
            return Ok(Err("invalid DNS response".into()));
        };
        let _ = p.question();
        if p.skip_question() != Err(PErr::SectionDone) {
            return Ok(Err("invalid DNS response".into()));
        }
        if h.truncated && network == "udp" {
            continue;
        }
        return Ok(Ok(msg));
    }
    Ok(Err("no answer from DNS server".into()))
}

/// A parser positioned after the (single) question.
fn after_question(msg: &[u8]) -> Option<(Parser<'_>, crate::dnsmsg::Header)> {
    let (mut p, h) = Parser::start(msg).ok()?;
    p.question().ok()?;
    match p.skip_question() {
        Err(PErr::SectionDone) => Some((p, h)),
        _ => None,
    }
}

/// `extractExtendedRCode`.
fn extract_extended_rcode(mut p: Parser<'_>, rcode: u16) -> (u16, bool) {
    let _ = p.skip_all_answers();
    let _ = p.skip_all_authorities();
    let mut has_add = false;
    loop {
        let Ok(a) = p.additional_header() else {
            return (rcode, has_add);
        };
        has_add = true;
        if a.rtype == TYPE_OPT {
            return (a.extended_rcode(rcode), has_add);
        }
        if p.skip_additional().is_err() {
            return (rcode, has_add);
        }
    }
}

/// `checkHeader` then `skipToAnswer`: the error text, if any (`no such host` ends the
/// lookup of this name).
fn check_and_skip(
    p: &mut Parser<'_>,
    h: &crate::dnsmsg::Header,
    qtype: u16,
) -> Option<&'static str> {
    let (rcode, has_add) = extract_extended_rcode(p.clone(), h.rcode);
    if rcode == RCODE_NAME_ERROR {
        return Some(NO_SUCH_HOST);
    }
    let first = p.answer_header();
    let done = first == Err(PErr::SectionDone);
    if matches!(first, Err(e) if e != PErr::SectionDone) {
        return Some(CANNOT_UNMARSHAL);
    }
    if rcode == RCODE_SUCCESS && !h.authoritative && !h.recursion_available && done && !has_add {
        return Some("lame referral");
    }
    if rcode != RCODE_SUCCESS && rcode != RCODE_NAME_ERROR {
        // RCodeServerFailure is errServerTemporarilyMisbehaving: same text.
        let _ = RCODE_SERVER_FAILURE;
        return Some(SERVER_MISBEHAVING);
    }
    // skipToAnswer
    loop {
        match p.answer_header() {
            Err(PErr::SectionDone) => return Some(NO_SUCH_HOST),
            Err(_) => return Some(CANNOT_UNMARSHAL),
            Ok(a) if a.rtype == qtype => return None,
            Ok(_) => {
                if p.skip_answer().is_err() {
                    return Some(CANNOT_UNMARSHAL);
                }
            }
        }
    }
}

/// The result of `tryOneName`: the response and the server that gave it.
type OneName = std::result::Result<(Vec<u8>, String), DnsError>;

/// `Resolver.tryOneName`.
fn try_one_name(
    t: &Transport,
    cfg: &DnsConfig,
    edns0: bool,
    name: &str,
    qtype: u16,
    deadline: Option<Instant>,
    offset: u32,
) -> Result<OneName> {
    if name.len() > 255 {
        return Ok(Err(DnsError::new("cannot marshal DNS message", name, "")));
    }
    let mut last_err: Option<DnsError> = None;
    let timeout = Duration::from_secs(u64::try_from(cfg.timeout_secs).unwrap_or(5));
    let n = cfg.servers.len();
    for _ in 0..cfg.attempts.max(0) {
        for j in 0..n {
            let Some(server) = cfg.servers.get((offset as usize + j) % n.max(1)) else {
                continue;
            };
            let msg = match exchange(
                t,
                server,
                name,
                qtype,
                timeout,
                cfg.use_tcp,
                cfg.trust_ad,
                edns0,
                deadline,
            )? {
                Ok(m) => m,
                Err(text) => {
                    last_err = Some(DnsError::new(text, name, server));
                    continue;
                }
            };
            let Some((mut p, h)) = after_question(&msg) else {
                last_err = Some(DnsError::new(CANNOT_UNMARSHAL, name, server));
                continue;
            };
            match check_and_skip(&mut p, &h, qtype) {
                Some(NO_SUCH_HOST) => {
                    return Ok(Err(DnsError::new(NO_SUCH_HOST, name, server)));
                }
                Some(e) => {
                    last_err = Some(DnsError::new(e, name, server));
                    continue;
                }
                None => return Ok(Ok((msg, server.clone()))),
            }
        }
    }
    match last_err {
        Some(e) => Ok(Err(e)),
        None => Err(unsupported("tryOneName without servers")),
    }
}

/// `dnsConfig.soffset`: Go keeps it in the cached configuration, i.e. per process while
/// `resolv.conf` does not change.
static SOFFSET: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// `dnsConfig.serverOffset`.
fn server_offset(cfg: &DnsConfig) -> u32 {
    if cfg.rotate {
        SOFFSET.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    } else {
        0
    }
}

/// Addresses from a response accepted by [`try_one_name`], and the parse error Go records.
fn read_answers(msg: &[u8], qtype: u16, name: &str, server: &str) -> (Vec<Ip>, Option<DnsError>) {
    let mut addrs = Vec::new();
    let mut err = None;
    let Some((mut p, h)) = after_question(msg) else {
        return (addrs, Some(DnsError::new(CANNOT_UNMARSHAL, name, server)));
    };
    if check_and_skip(&mut p, &h, qtype).is_some() {
        return (addrs, Some(DnsError::new(CANNOT_UNMARSHAL, name, server)));
    }
    let bad = || Some(DnsError::new(CANNOT_UNMARSHAL, name, server));
    loop {
        let hdr = match p.answer_header() {
            Ok(h) => h,
            Err(PErr::SectionDone) => break,
            Err(_) => {
                err = bad();
                break;
            }
        };
        match hdr.rtype {
            TYPE_A => match p.a_resource() {
                Ok(a) => addrs.push(Ip::V4(a)),
                Err(_) => {
                    err = bad();
                    break;
                }
            },
            TYPE_AAAA => match p.aaaa_resource() {
                Ok(a) => addrs.push(Ip::from16(a)),
                Err(_) => {
                    err = bad();
                    break;
                }
            },
            TYPE_CNAME => {
                if p.cname_resource().is_err() {
                    err = bad();
                    break;
                }
            }
            _ => {
                if p.skip_answer().is_err() {
                    err = bad();
                    break;
                }
            }
        }
    }
    (addrs, err)
}

/// `goLookupIPFiles`: `/etc/hosts` addresses, sorted.
fn lookup_files(r: &Resolv, name: &str) -> Vec<HostAddr> {
    let mut addrs = r.hosts.lookup(name);
    addrselect::sort(&mut addrs);
    addrs
}

/// `goLookupIPCNAMEOrder` for `network` (`ip`, `tcp`, `tcp4`, ...).
pub fn go_lookup_ip(
    r: &Arc<Resolv>,
    t: &Transport,
    network: &str,
    name: &str,
    deadline: Option<Instant>,
) -> std::result::Result<Vec<HostAddr>, LookupError> {
    // darwin: Go prefers libSystem's getaddrinfo (`goosPrefersCgo`; `GODEBUG=netdns=go` is
    // ignored, D6), so the order is always cgo there. Other OSes than linux and darwin
    // decline.
    #[cfg(target_os = "macos")]
    {
        let _ = (t, deadline);
        if r.order == Order::Cgo {
            return crate::darwin::cgo_lookup_ip(network, name);
        }
        return Err(LookupError::Unsupported(
            "Go's own resolver on darwin is not reproduced".into(),
        ));
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (t, deadline);
        return Err(LookupError::Unsupported(format!(
            "Go's resolver on this OS is not reproduced (lookup {name}, {:?})",
            r.order
        )));
    }
    #[cfg(any(target_os = "linux", windows))]
    go_lookup_ip_linux(r, t, network, name, deadline)
}

/// [`go_lookup_ip`] on Linux (and windows, whose `netgo` build runs the same code with
/// windows' inputs).
#[cfg(any(target_os = "linux", windows))]
fn go_lookup_ip_linux(
    r: &Arc<Resolv>,
    t: &Transport,
    network: &str,
    name: &str,
    deadline: Option<Instant>,
) -> std::result::Result<Vec<HostAddr>, LookupError> {
    let order = r.order;
    if matches!(order, Order::FilesDns | Order::Files) {
        let addrs = lookup_files(r, name);
        if !addrs.is_empty() {
            return Ok(addrs);
        }
        if order == Order::Files {
            return Err(LookupError::Dns(DnsError::new(NO_SUCH_HOST, name, "")));
        }
    }
    if order == Order::Cgo {
        return crate::cgo::cgo_lookup_ip(&r.sys, t, network, name);
    }
    if !is_domain_name(name) {
        return Err(LookupError::Dns(DnsError::new(NO_SUCH_HOST, name, "")));
    }
    let qtypes: Vec<u16> = match network.as_bytes().last() {
        Some(b'4') => vec![TYPE_A],
        Some(b'6') => vec![TYPE_AAAA],
        _ => vec![TYPE_A, TYPE_AAAA],
    };
    // `GODEBUG=netedns0=0` is ignored (D6): EDNS(0) as with `GODEBUG` unset.
    let edns0 = true;
    let mut addrs: Vec<Ip> = Vec::new();
    let mut last_err: Option<DnsError> = None;
    let rooted = format!("{name}.");
    for fqdn in r.dns.name_list(name) {
        // Results in the order Go's goroutines deliver them on `lane`.
        let mut results: Vec<(u16, Result<OneName>)> = Vec::new();
        if r.dns.single_request {
            for &q in &qtypes {
                let off = server_offset(&r.dns);
                results.push((q, try_one_name(t, &r.dns, edns0, &fqdn, q, deadline, off)));
            }
        } else {
            // Go starts one goroutine per type; the last one started runs first (it takes
            // the scheduler's `runnext` slot), so it draws the first server offset and
            // usually answers first.
            let (tx, rx) = mpsc::channel();
            for &q in qtypes.iter().rev() {
                let off = server_offset(&r.dns);
                let (tx, r, t, fqdn) = (tx.clone(), Arc::clone(r), t.clone(), fqdn.clone());
                std::thread::spawn(move || {
                    let res = try_one_name(&t, &r.dns, edns0, &fqdn, q, deadline, off);
                    let _ = tx.send((q, res));
                });
            }
            drop(tx);
            let mut got: Vec<(Instant, (u16, Result<OneName>))> = Vec::new();
            for _ in &qtypes {
                match rx.recv() {
                    Ok(x) => got.push((Instant::now(), x)),
                    Err(_) => return Err(LookupError::Unsupported("DNS query thread died".into())),
                }
            }
            // Arrival order decides which error is kept. Answers that arrive close together
            // arrive in Go in start order (the goroutine started last runs first).
            if let [(t1, (q1, _)), (t2, _)] = got.as_slice()
                && t2.saturating_duration_since(*t1) < Duration::from_millis(50)
                && Some(q1) != qtypes.last()
            {
                got.swap(0, 1);
            }
            results.extend(got.into_iter().map(|(_, x)| x));
        }
        for (q, res) in results {
            let res = res.map_err(|e| match e {
                Error::Go(s) | Error::Unsupported(s) => LookupError::Unsupported(s),
            })?;
            match res {
                Err(e) => {
                    if last_err.is_none() || fqdn == rooted {
                        last_err = Some(e);
                    }
                }
                Ok((msg, server)) => {
                    let (a, e) = read_answers(&msg, q, name, &server);
                    addrs.extend(a);
                    if e.is_some() {
                        last_err = e;
                    }
                }
            }
        }
        if !addrs.is_empty() {
            break;
        }
    }
    if let Some(e) = &mut last_err {
        e.name = name.to_string();
    }
    let mut out: Vec<HostAddr> = addrs.into_iter().map(|ip| (ip, String::new())).collect();
    addrselect::sort(&mut out);
    if out.is_empty() {
        if order == Order::DnsFiles {
            let f = lookup_files(r, name);
            if !f.is_empty() {
                return Ok(f);
            }
        }
        if let Some(e) = last_err {
            return Err(LookupError::Dns(e));
        }
    }
    Ok(out)
}

/// `Resolver.lookupIPAddr` for a host that is not an IP literal: the lookup, bounded by
/// the dial's deadline (`lookup <host>: i/o timeout` when it passes first).
pub fn lookup_ip_addr(
    r: Arc<Resolv>,
    t: &Transport,
    network: &str,
    host: &str,
    deadline: Option<Instant>,
) -> std::result::Result<Vec<HostAddr>, LookupError> {
    let Some(d) = deadline else {
        return go_lookup_ip(&r, t, network, host, None);
    };
    let (tx, rx) = mpsc::channel();
    let (t2, n2, h2) = (t.clone(), network.to_string(), host.to_string());
    std::thread::spawn(move || {
        let _ = tx.send(go_lookup_ip(&r, &t2, &n2, &h2, Some(d)));
    });
    let wait = d.saturating_duration_since(Instant::now());
    match rx.recv_timeout(wait) {
        Ok(res) => res,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            Err(LookupError::Dns(DnsError::new(I_O_TIMEOUT, host, "")))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(LookupError::Unsupported("DNS lookup thread died".into()))
        }
    }
}

/// `Resolver.lookup(ctx, name, qtype, nil)` on the system's `dnsConfig` (`getSystemDNSConfig`,
/// the search list, every name tried, `StrictErrors` off): the accepted response and the
/// server that gave it. The error names `name`, as Go's does.
pub fn lookup(
    sys: &System,
    t: &Transport,
    name: &str,
    qtype: u16,
) -> std::result::Result<(Vec<u8>, String), LookupError> {
    if !cfg!(target_os = "linux") {
        // darwin answers SRV/TXT through libresolv's res_nsearch (cgoResSearch): not
        // reproduced; windows through DnsQuery.
        return Err(LookupError::Unsupported(format!(
            "DNS {qtype} lookup of {name} off linux is not reproduced"
        )));
    }
    if !is_domain_name(name) {
        return Err(LookupError::Dns(DnsError::new(NO_SUCH_HOST, name, "")));
    }
    // `GODEBUG` (`netdns=<n>` debug output, `netedns0=0`) is ignored (D6).
    let cfg = dns_read_config(&sys.resolv_conf, sys.hostname.as_deref());
    let edns0 = true;
    let mut last: Option<DnsError> = None;
    for fqdn in cfg.name_list(name) {
        match try_one_name(t, &cfg, edns0, &fqdn, qtype, None, server_offset(&cfg)) {
            Ok(Ok(found)) => return Ok(found),
            Ok(Err(e)) => last = Some(e),
            Err(Error::Go(s) | Error::Unsupported(s)) => return Err(LookupError::Unsupported(s)),
        }
    }
    match last {
        Some(mut e) => {
            e.name = name.to_string();
            Err(LookupError::Dns(e))
        }
        // An empty name list: Go's `lookup` returns a nil error with an empty parser, whose
        // first AnswerHeader call fails (ErrNotStarted).
        None => Err(LookupError::Dns(DnsError::new(CANNOT_UNMARSHAL, name, ""))),
    }
}

/// `Resolver.LookupSRV(ctx, service, proto, name)` (Go 1.27 always uses its own resolver
/// for SRV): the owner name of the first SRV answer and the records, sorted by priority and
/// shuffled by weight (`byPriorityWeight.sort`).
pub fn lookup_srv(
    sys: &System,
    t: &Transport,
    service: &str,
    proto: &str,
    name: &str,
) -> std::result::Result<(String, Vec<Srv>), LookupError> {
    let target = if service.is_empty() && proto.is_empty() {
        name.to_string()
    } else {
        format!("_{service}._{proto}.{name}")
    };
    let (msg, server) = lookup(sys, t, &target, TYPE_SRV)?;
    let bad = || LookupError::Dns(DnsError::new(CANNOT_UNMARSHAL, name, &server));
    let Some((mut p, h)) = after_question(&msg) else {
        return Err(bad());
    };
    if check_and_skip(&mut p, &h, TYPE_SRV).is_some() {
        return Err(bad());
    }
    let mut cname: Vec<u8> = Vec::new();
    let mut srvs = Vec::new();
    loop {
        let hdr = match p.answer_header() {
            Ok(h) => h,
            Err(PErr::SectionDone) => break,
            Err(_) => return Err(bad()),
        };
        if hdr.rtype != TYPE_SRV {
            if p.skip_answer().is_err() {
                return Err(bad());
            }
            continue;
        }
        if cname.is_empty() && !hdr.name.is_empty() {
            cname = hdr.name.clone();
        }
        srvs.push(p.srv_resource().map_err(|_| bad())?);
    }
    sort_by_priority_weight(&mut srvs)?;
    let cname = String::from_utf8_lossy(&cname).into_owned();
    // LookupSRV's validation of the names.
    if !cname.is_empty() && !is_domain_name(&cname) {
        return Err(LookupError::Dns(DnsError::new(
            "SRV header name is invalid",
            name,
            "",
        )));
    }
    if srvs
        .iter()
        .any(|s| !is_domain_name(&String::from_utf8_lossy(&s.target)))
    {
        return Err(LookupError::Dns(DnsError::new(
            "DNS response contained records which contain invalid names",
            name,
            "",
        )));
    }
    Ok((cname, srvs))
}

/// `byPriorityWeight.sort`: `sort.Sort` by (priority, weight), then each priority group
/// shuffled by weight. `sort.Sort` is an insertion sort up to 12 elements (stable); beyond
/// that Go's pdqsort may reorder equal keys, which is not reproduced.
fn sort_by_priority_weight(srvs: &mut [Srv]) -> std::result::Result<(), LookupError> {
    let key = |s: &Srv| (s.priority, s.weight);
    if srvs.len() > 12 {
        let mut keys: Vec<_> = srvs.iter().map(key).collect();
        keys.sort_unstable();
        if keys.windows(2).any(|w| w.first() == w.get(1)) {
            return Err(LookupError::Unsupported(
                "more than 12 SRV records with equal priority and weight (pdqsort order)".into(),
            ));
        }
    }
    // Insertion sort (stable), as sort.Sort does for small inputs; with distinct keys any
    // correct sort gives the same order.
    for i in 1..srvs.len() {
        let mut j = i;
        while j > 0 && srvs.get(j).map(key) < srvs.get(j - 1).map(key) {
            srvs.swap(j, j - 1);
            j -= 1;
        }
    }
    let mut i = 0;
    for j in 1..srvs.len() {
        if srvs.get(i).map(|s| s.priority) != srvs.get(j).map(|s| s.priority) {
            if let Some(g) = srvs.get_mut(i..j) {
                shuffle_by_weight(g);
            }
            i = j;
        }
    }
    if let Some(rest) = srvs.get_mut(i..) {
        shuffle_by_weight(rest);
    }
    Ok(())
}

/// `byPriorityWeight.shuffleByWeight` (Go draws from its runtime random source).
fn shuffle_by_weight(addrs: &mut [Srv]) {
    let mut sum: u64 = addrs.iter().map(|a| u64::from(a.weight)).sum();
    let mut start = 0;
    while sum > 0 && addrs.len() - start > 1 {
        let n = random_u64() % sum;
        let mut s = 0u64;
        for i in start..addrs.len() {
            s += addrs.get(i).map_or(0, |a| u64::from(a.weight));
            if s > n {
                if i > start {
                    addrs.swap(start, i);
                }
                break;
            }
        }
        sum -= addrs.get(start).map_or(0, |a| u64::from(a.weight));
        start += 1;
    }
}

fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.finish()
}

/// `Resolver.LookupTXT(ctx, name)`: one string per TXT record, its character-strings
/// concatenated.
pub fn lookup_txt(
    sys: &System,
    t: &Transport,
    name: &str,
) -> std::result::Result<Vec<String>, LookupError> {
    let (msg, server) = lookup(sys, t, name, TYPE_TXT)?;
    let bad = || LookupError::Dns(DnsError::new(CANNOT_UNMARSHAL, name, &server));
    let Some((mut p, h)) = after_question(&msg) else {
        return Err(bad());
    };
    if check_and_skip(&mut p, &h, TYPE_TXT).is_some() {
        return Err(bad());
    }
    let mut txts = Vec::new();
    loop {
        let hdr = match p.answer_header() {
            Ok(h) => h,
            Err(PErr::SectionDone) => break,
            Err(_) => return Err(bad()),
        };
        if hdr.rtype != TYPE_TXT {
            if p.skip_answer().is_err() {
                return Err(bad());
            }
            continue;
        }
        let parts = p.txt_resource().map_err(|_| bad())?;
        let joined: Vec<u8> = parts.concat();
        // Go's string(bytes) keeps invalid UTF-8; such text is not reproduced.
        match String::from_utf8(joined) {
            Ok(s) => txts.push(s),
            Err(_) => {
                return Err(LookupError::Unsupported(
                    "a TXT record that is not UTF-8".into(),
                ));
            }
        }
    }
    Ok(txts)
}

// Linux resolver files and texts: only meaningful where Go reads them (linux).
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn srv(priority: u16, weight: u16, t: &str) -> Srv {
        Srv {
            priority,
            weight,
            port: 27017,
            target: t.as_bytes().to_vec(),
        }
    }

    #[test]
    fn srv_sort_zero_weights_is_stable() {
        let mut v = vec![
            srv(1, 0, "c."),
            srv(0, 0, "b."),
            srv(0, 0, "a."),
            srv(1, 0, "d."),
        ];
        assert!(sort_by_priority_weight(&mut v).is_ok());
        let names: Vec<_> = v.iter().map(|s| s.target.clone()).collect();
        assert_eq!(
            names,
            vec![
                b"b.".to_vec(),
                b"a.".to_vec(),
                b"c.".to_vec(),
                b"d.".to_vec()
            ]
        );
    }

    #[test]
    fn domain_names() {
        assert!(is_domain_name("hostname"));
        assert!(is_domain_name("a-b.c_d."));
        assert!(!is_domain_name("héllo"));
        assert!(!is_domain_name("123"));
        assert!(!is_domain_name("-a"));
        assert!(!is_domain_name("a..b"));
        assert!(!is_domain_name(""));
    }
}
