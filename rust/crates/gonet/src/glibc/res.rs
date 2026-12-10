//! glibc 2.39's stub resolver: `__res_context_search`, `__res_context_query`,
//! `__res_context_send` with `send_dg` and `send_vc` (`res_query.c`, `res_send.c`), as
//! `nss_dns` drives it, transliterated with its quirks (which buffer a response lands in,
//! which `rcode` the search loop looks at, `errno` and `h_errno`).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, setsockopt, socket, sockopt};

use super::conf::{MAXNS, NsAddr, ResConf, opt};
use super::text::{name_pton, name_unpack, samename};
use crate::conf::FileState;
use crate::dns::Transport;
use crate::{Result, unsupported};

/// `h_errno` values.
pub mod herr {
    /// `NETDB_INTERNAL`.
    pub const NETDB_INTERNAL: i32 = -1;
    /// `NETDB_SUCCESS`.
    pub const NETDB_SUCCESS: i32 = 0;
    /// `HOST_NOT_FOUND`.
    pub const HOST_NOT_FOUND: i32 = 1;
    /// `TRY_AGAIN`.
    pub const TRY_AGAIN: i32 = 2;
    /// `NO_RECOVERY`.
    pub const NO_RECOVERY: i32 = 3;
    /// `NO_DATA`.
    pub const NO_DATA: i32 = 4;
}

/// errno values used by the resolver.
pub mod errno {
    /// `ENOENT`.
    pub const ENOENT: i32 = 2;
    /// `EINTR`.
    pub const EINTR: i32 = 4;
    /// `EAGAIN`.
    pub const EAGAIN: i32 = 11;
    /// `EBUSY`.
    pub const EBUSY: i32 = 16;
    /// `ENFILE`.
    pub const ENFILE: i32 = 23;
    /// `EMFILE`.
    pub const EMFILE: i32 = 24;
    /// `ESRCH`.
    pub const ESRCH: i32 = 3;
    /// `EMSGSIZE`.
    pub const EMSGSIZE: i32 = 90;
    /// `EAFNOSUPPORT`.
    pub const EAFNOSUPPORT: i32 = 97;
    /// `ECONNRESET`.
    pub const ECONNRESET: i32 = 104;
    /// `ETIMEDOUT`.
    pub const ETIMEDOUT: i32 = 110;
    /// `ECONNREFUSED`.
    pub const ECONNREFUSED: i32 = 111;
}

/// DNS types.
pub const T_A: u16 = 1;
/// `T_AAAA`.
pub const T_AAAA: u16 = 28;
/// `T_CNAME`.
pub const T_CNAME: u16 = 5;
const T_OPT: u16 = 41;
const C_IN: u16 = 1;
const HFIXEDSZ: usize = 12;
const MAXPACKET: usize = 65536;
const NOERROR: u8 = 0;
const FORMERR: u8 = 1;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;
const NOTIMP: u8 = 4;
const REFUSED: u8 = 5;

fn rcode(m: &[u8]) -> u8 {
    m.get(3).map_or(0, |b| b & 0x0f)
}
fn ancount(m: &[u8]) -> u16 {
    u16::from_be_bytes([
        m.get(6).copied().unwrap_or(0),
        m.get(7).copied().unwrap_or(0),
    ])
}
fn arcount(m: &[u8]) -> u16 {
    u16::from_be_bytes([
        m.get(10).copied().unwrap_or(0),
        m.get(11).copied().unwrap_or(0),
    ])
}
fn id(m: &[u8]) -> u16 {
    u16::from_be_bytes([
        m.first().copied().unwrap_or(0),
        m.get(1).copied().unwrap_or(0),
    ])
}

/// The first answer buffer of `nss_dns`: the caller's stack buffer, replaced by a heap
/// buffer once a response does not fit (`*answerp` reallocation).
#[derive(Debug, Clone)]
pub struct Ans1 {
    stack_cap: usize,
    /// The stack buffer's bytes (only the written prefix is meaningful).
    stack: Vec<u8>,
    /// The heap buffer, once allocated.
    heap: Option<Vec<u8>>,
}

impl Ans1 {
    /// A stack buffer of `cap` bytes (`dns_packet_buffer`).
    pub fn new(cap: usize) -> Ans1 {
        Ans1 {
            stack_cap: cap,
            stack: vec![0; HFIXEDSZ],
            heap: None,
        }
    }

    /// `*answerp`.
    pub fn current(&self) -> &[u8] {
        self.heap.as_deref().unwrap_or(&self.stack)
    }

    fn cap(&self) -> usize {
        if self.heap.is_some() {
            MAXPACKET
        } else {
            self.stack_cap
        }
    }

    /// Store a received message (reallocating like `send_dg`/`send_vc` when it does not
    /// fit; a heap buffer holds any DNS message).
    fn store(&mut self, m: &[u8]) {
        if m.len() > self.cap() || self.heap.is_some() {
            self.heap = Some(m.to_vec());
        } else {
            let mut s = m.to_vec();
            if s.len() < HFIXEDSZ {
                s.extend(self.stack.get(s.len()..HFIXEDSZ).unwrap_or_default());
            }
            self.stack = s;
        }
    }

    /// Whether the heap buffer exists.
    pub fn reallocated(&self) -> bool {
        self.heap.is_some()
    }

    /// The stack buffer's `rcode` (what `res_search` reads through its stale `hp`).
    fn stack_rcode(&self) -> u8 {
        rcode(&self.stack)
    }

    /// `hp->rcode = NOERROR` on the buffer `res_search` currently passes as `answer`.
    fn reset_rcode(&mut self, heap: bool) {
        let b = if heap {
            self.heap.as_mut()
        } else {
            Some(&mut self.stack)
        };
        if let Some(b) = b
            && let Some(x) = b.get_mut(3)
        {
            *x &= 0xf0;
        }
    }
}

/// The answers of one search: buffer 1, and buffer 2 for the A+AAAA pair.
#[derive(Debug, Clone)]
pub struct Answers {
    /// Buffer 1.
    pub a1: Ans1,
    /// Buffer 2 (`*answerp2`), `None` while NULL.
    pub a2: Option<Vec<u8>>,
    /// `*resplen2`.
    pub resplen2: i32,
    /// Whether the caller passed `resplen2` (the A+AAAA path).
    pub pair: bool,
}

/// The per-lookup resolver state (`struct __res_state` with its sockets).
pub struct Res<'a> {
    /// The configuration (with `options` updated by `send_dg`).
    pub conf: ResConf,
    nsaddrs: Vec<NsAddr>,
    transport: &'a Transport,
    hostaliases: Option<&'a FileState>,
    nssocks: Vec<Option<UdpSocket>>,
    vcsock: Option<(TcpStream, usize)>,
    ipv6_unavail: bool,
    /// `errno`.
    pub errno: i32,
    /// `h_errno`.
    pub h_errno: i32,
}

/// The outcome of a poll in `send_dg`.
enum Polled {
    Timeout,
    Err(i32),
    Ready(PollFlags),
}

fn os_errno(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

impl<'a> Res<'a> {
    /// The state `__resolv_context_get` gives a fresh thread.
    pub fn new(
        conf: ResConf,
        transport: &'a Transport,
        hostaliases: Option<&'a FileState>,
    ) -> Res<'a> {
        let nsaddrs: Vec<NsAddr> = conf.nameservers.iter().take(MAXNS).copied().collect();
        let n = nsaddrs.len();
        Res {
            conf,
            nsaddrs,
            transport,
            hostaliases,
            nssocks: (0..n).map(|_| None).collect(),
            vcsock: None,
            ipv6_unavail: false,
            errno: 0,
            h_errno: 0,
        }
    }

    fn server(&self, ns: usize) -> Option<SocketAddr> {
        let a = self.nsaddrs.get(ns)?;
        let key = a.go_key();
        match self.transport.server_map.iter().find(|(k, _)| *k == key) {
            Some((_, m)) => Some(*m),
            None => Some(a.sockaddr()),
        }
    }

    /// `__res_iclose (statp, false)`.
    fn iclose(&mut self) {
        for s in &mut self.nssocks {
            *s = None;
        }
        self.vcsock = None;
    }

    fn close_and_return_error(&mut self, a: &mut Answers) -> i32 {
        self.iclose();
        if a.pair {
            a.resplen2 = 0;
        }
        0
    }

    /// `reopen`: 1 when the socket is ready, 0 to try the next server, -1 on failure.
    fn reopen(&mut self, terrno: &mut i32, ns: usize) -> i32 {
        if self.nssocks.get(ns).is_some_and(Option::is_some) {
            return 1;
        }
        let Some(addr) = self.server(ns) else {
            return -1;
        };
        let fd: Option<OwnedFd> = match addr {
            SocketAddr::V6(_) if !self.ipv6_unavail => {
                match socket(
                    AddressFamily::Inet6,
                    SockType::Datagram,
                    SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
                    None,
                ) {
                    Ok(fd) => Some(fd),
                    Err(e) => {
                        self.errno = e as i32;
                        self.ipv6_unavail = e as i32 == errno::EAFNOSUPPORT;
                        None
                    }
                }
            }
            SocketAddr::V4(_) => match socket(
                AddressFamily::Inet,
                SockType::Datagram,
                SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
                None,
            ) {
                Ok(fd) => Some(fd),
                Err(e) => {
                    self.errno = e as i32;
                    None
                }
            },
            SocketAddr::V6(_) => None,
        };
        let Some(fd) = fd else {
            *terrno = self.errno;
            return -1;
        };
        let r = match addr {
            SocketAddr::V4(_) => setsockopt(&fd, sockopt::Ipv4RecvErr, &true),
            SocketAddr::V6(_) => setsockopt(&fd, sockopt::Ipv6RecvErr, &true),
        };
        if let Err(e) = r {
            self.iclose();
            self.errno = e as i32;
            *terrno = e as i32;
            return -1;
        }
        let sock = UdpSocket::from(fd);
        if let Err(e) = sock.connect(addr) {
            self.errno = os_errno(&e);
            self.iclose();
            return 0;
        }
        if let Some(slot) = self.nssocks.get_mut(ns) {
            *slot = Some(sock);
        }
        1
    }

    fn poll_ns(&mut self, ns: usize, events: PollFlags, ms: i64) -> Polled {
        let Some(Some(sock)) = self.nssocks.get(ns) else {
            return Polled::Err(9);
        };
        let mut fds = [PollFd::new(sock.as_fd(), events)];
        let t = PollTimeout::try_from(ms.clamp(0, i64::from(i32::MAX)) as u64)
            .unwrap_or(PollTimeout::MAX);
        match poll(&mut fds, t) {
            Ok(0) => Polled::Timeout,
            Ok(_) => Polled::Ready(
                fds.first()
                    .and_then(PollFd::revents)
                    .unwrap_or(PollFlags::empty()),
            ),
            Err(e) => Polled::Err(e as i32),
        }
    }

    /// `send_dg`.
    #[allow(clippy::too_many_arguments)]
    fn send_dg(
        &mut self,
        q1: &[u8],
        q2: Option<&[u8]>,
        a: &mut Answers,
        terrno: &mut i32,
        ns: usize,
        v_circuit: &mut bool,
        gotsomewhere: &mut bool,
    ) -> Result<i32> {
        let nscount = self.nsaddrs.len() as i32;
        let mut seconds = self.conf.retrans.wrapping_shl(ns as u32);
        if ns > 0 {
            seconds /= nscount.max(1);
        }
        if seconds <= 0 {
            seconds = 1;
        }
        let mut single_request_reopen = self.conf.options & opt::SNGLKUPREOP != 0;
        let mut single_request = self.conf.options & opt::SNGLKUP != 0 || single_request_reopen;
        let save_gotsomewhere = *gotsomewhere;
        let mut resplen: i32 = 0;
        'retry_reopen: loop {
            let rv = self.reopen(terrno, ns);
            if rv <= 0 {
                if a.pair {
                    a.resplen2 = 0;
                }
                return Ok(rv);
            }
            'retry: loop {
                let finish = Instant::now() + Duration::from_secs(seconds as u64);
                let mut timeout = Duration::from_secs(seconds as u64);
                let mut need_recompute = false;
                let mut nwritten = 0;
                let mut recvresp1 = false;
                let mut recvresp2 = q2.is_none();
                let mut events = PollFlags::POLLOUT;
                loop {
                    // wait:
                    if need_recompute {
                        let now = Instant::now();
                        if finish <= now {
                            return Ok(self.close_and_return_error(a));
                        }
                        timeout = finish - now;
                        need_recompute = false;
                    }
                    let ptimeout = timeout.as_millis() as i64;
                    let mut polled = Polled::Timeout;
                    if nwritten == 0 {
                        polled = self.poll_ns(ns, events, 0);
                    }
                    if matches!(polled, Polled::Timeout) {
                        polled = self.poll_ns(ns, events, ptimeout);
                        need_recompute = true;
                    }
                    let revents = match polled {
                        Polled::Timeout => {
                            if resplen > 1 && (recvresp1 || (q2.is_some() && recvresp2)) {
                                if !single_request {
                                    self.conf.options |= opt::SNGLKUP;
                                    single_request = true;
                                    *gotsomewhere = save_gotsomewhere;
                                    continue 'retry;
                                } else if !single_request_reopen {
                                    self.conf.options |= opt::SNGLKUPREOP;
                                    single_request_reopen = true;
                                    *gotsomewhere = save_gotsomewhere;
                                    self.iclose();
                                    continue 'retry_reopen;
                                }
                                a.resplen2 = 1;
                                return Ok(resplen);
                            }
                            *gotsomewhere = true;
                            if a.pair {
                                a.resplen2 = 0;
                            }
                            return Ok(0);
                        }
                        Polled::Err(e) => {
                            self.errno = e;
                            if e == errno::EINTR {
                                need_recompute = true;
                                continue;
                            }
                            return Ok(self.close_and_return_error(a));
                        }
                        Polled::Ready(r) => r,
                    };
                    self.errno = 0;
                    if revents.contains(PollFlags::POLLOUT) {
                        let (which, data) = if nwritten != 0 {
                            (2, q2.unwrap_or_default())
                        } else {
                            (1, q1)
                        };
                        if nwritten == 0 && q2.is_some() && !single_request {
                            // sendmmsg of both queries.
                            let r1 = self.send_ns(ns, q1);
                            match r1 {
                                Ok(n) if n == q1.len() => {
                                    match self.send_ns(ns, q2.unwrap_or_default()) {
                                        Ok(n2) if n2 == q2.map_or(0, <[u8]>::len) => {
                                            events = PollFlags::POLLIN;
                                            nwritten += 2;
                                        }
                                        Ok(_) => return Ok(self.close_and_return_error(a)),
                                        Err(_) => {
                                            // ndg == 1: only the first was sent.
                                            events = PollFlags::POLLIN | PollFlags::POLLOUT;
                                            nwritten += 1;
                                        }
                                    }
                                }
                                Ok(_) => return Ok(self.close_and_return_error(a)),
                                Err(e) => {
                                    self.errno = e;
                                    if e == errno::EINTR || e == errno::EAGAIN {
                                        need_recompute = true;
                                        continue;
                                    }
                                    return Ok(self.close_and_return_error(a));
                                }
                            }
                        } else {
                            let _ = which;
                            match self.send_ns(ns, data) {
                                Ok(n) if n == data.len() => {
                                    if nwritten != 0 || q2.is_none() || single_request {
                                        events = PollFlags::POLLIN;
                                    } else {
                                        events = PollFlags::POLLIN | PollFlags::POLLOUT;
                                    }
                                    nwritten += 1;
                                }
                                Ok(_) => return Ok(self.close_and_return_error(a)),
                                Err(e) => {
                                    self.errno = e;
                                    if e == errno::EINTR || e == errno::EAGAIN {
                                        need_recompute = true;
                                        continue;
                                    }
                                    return Ok(self.close_and_return_error(a));
                                }
                            }
                        }
                        continue;
                    } else if revents.contains(PollFlags::POLLIN) {
                        let to_first = (!recvresp1 && !recvresp2) || q2.is_none();
                        let msg = match self.recv_ns(ns) {
                            Ok(m) if !m.is_empty() => m,
                            Ok(_) => return Ok(self.close_and_return_error(a)),
                            Err(e) => {
                                self.errno = e;
                                if e == errno::EINTR || e == errno::EAGAIN {
                                    need_recompute = true;
                                    continue;
                                }
                                return Ok(self.close_and_return_error(a));
                            }
                        };
                        let len = msg.len() as i32;
                        if to_first {
                            a.a1.store(&msg);
                            resplen = len;
                        } else {
                            a.a2 = Some(msg.clone());
                            a.resplen2 = len;
                        }
                        *gotsomewhere = true;
                        if msg.len() < HFIXEDSZ {
                            *terrno = errno::EMSGSIZE;
                            return Ok(self.close_and_return_error(a));
                        }
                        let mut matching = 0;
                        if !recvresp1 && id(&msg) == id(q1) && queries_match(q1, &msg)? {
                            matching = 1;
                        }
                        if let Some(q2) = q2
                            && !recvresp2
                            && id(&msg) == id(q2)
                            && queries_match(q2, &msg)?
                        {
                            matching = 2;
                        }
                        if matching == 0 {
                            need_recompute = true;
                            continue;
                        }
                        let rc = rcode(&msg);
                        let flags = msg.get(2).copied().unwrap_or(0);
                        let flags2 = msg.get(3).copied().unwrap_or(0);
                        let (aa, tc) = (flags & 0x04 != 0, flags & 0x02 != 0);
                        let ra = flags2 & 0x80 != 0;
                        let lame =
                            rc == NOERROR && ancount(&msg) == 0 && !aa && !ra && arcount(&msg) == 0;
                        if rc == SERVFAIL || rc == NOTIMP || rc == REFUSED || lame {
                            // next_ns:
                            if recvresp1 || (q2.is_some() && recvresp2) {
                                a.resplen2 = 0;
                                return Ok(resplen);
                            }
                            if q2.is_some() {
                                resplen = 0;
                                if matching == 1 {
                                    recvresp1 = true;
                                } else {
                                    recvresp2 = true;
                                }
                                continue;
                            }
                            return Ok(self.close_and_return_error(a));
                        }
                        if self.conf.options & opt::IGNTC == 0 && tc {
                            *v_circuit = true;
                            self.iclose();
                            if a.pair {
                                a.resplen2 = 0;
                            }
                            return Ok(1);
                        }
                        if matching == 1 {
                            recvresp1 = true;
                        } else {
                            recvresp2 = true;
                        }
                        if !(recvresp1 && recvresp2) {
                            if single_request {
                                events = PollFlags::POLLOUT;
                                if single_request_reopen {
                                    self.iclose();
                                    let rv = self.reopen(terrno, ns);
                                    if rv <= 0 {
                                        if a.pair {
                                            a.resplen2 = 0;
                                        }
                                        return Ok(rv);
                                    }
                                }
                            }
                            continue;
                        }
                        return Ok(resplen);
                    } else {
                        return Ok(self.close_and_return_error(a));
                    }
                }
            }
        }
    }

    fn send_ns(&mut self, ns: usize, data: &[u8]) -> std::result::Result<usize, i32> {
        let Some(Some(sock)) = self.nssocks.get(ns) else {
            return Err(9);
        };
        sock.send(data).map_err(|e| os_errno(&e))
    }

    fn recv_ns(&mut self, ns: usize) -> std::result::Result<Vec<u8>, i32> {
        let Some(Some(sock)) = self.nssocks.get(ns) else {
            return Err(9);
        };
        let mut b = vec![0u8; MAXPACKET];
        match sock.recv(&mut b) {
            Ok(n) => {
                b.truncate(n);
                Ok(b)
            }
            Err(e) => Err(os_errno(&e)),
        }
    }

    /// `send_vc`.
    fn send_vc(
        &mut self,
        q1: &[u8],
        q2: Option<&[u8]>,
        a: &mut Answers,
        terrno: &mut i32,
        ns: usize,
    ) -> Result<i32> {
        let Some(addr) = self.server(ns) else {
            return Ok(-1);
        };
        let mut connreset = false;
        'same_ns: loop {
            if let Some((_, cur)) = &self.vcsock
                && *cur != ns
            {
                self.iclose();
            }
            if self.vcsock.is_none() {
                let fam = match addr {
                    SocketAddr::V4(_) => AddressFamily::Inet,
                    SocketAddr::V6(_) => AddressFamily::Inet6,
                };
                let fd = match socket(fam, SockType::Stream, SockFlag::SOCK_CLOEXEC, None) {
                    Ok(fd) => fd,
                    Err(e) => {
                        self.errno = e as i32;
                        *terrno = e as i32;
                        if a.pair {
                            a.resplen2 = 0;
                        }
                        return Ok(-1);
                    }
                };
                self.errno = 0;
                let sa: nix::sys::socket::SockaddrStorage = addr.into();
                if let Err(e) = nix::sys::socket::connect(fd.as_raw_fd(), &sa) {
                    self.errno = e as i32;
                    *terrno = e as i32;
                    return Ok(self.close_and_return_error(a));
                }
                self.vcsock = Some((TcpStream::from(fd), ns));
            }
            let mut framed: Vec<u8> = Vec::new();
            for q in [Some(q1), q2].into_iter().flatten() {
                framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
                framed.extend_from_slice(q);
            }
            let wrote = match &mut self.vcsock {
                Some((s, _)) => s.write(&framed).map_err(|e| os_errno(&e)),
                None => Err(9),
            };
            match wrote {
                Ok(n) if n == framed.len() => {}
                Ok(_) => {
                    *terrno = self.errno;
                    return Ok(self.close_and_return_error(a));
                }
                Err(e) => {
                    self.errno = e;
                    *terrno = e;
                    return Ok(self.close_and_return_error(a));
                }
            }
            let mut recvresp1 = false;
            let mut recvresp2 = q2.is_none();
            let mut resplen: i32 = 0;
            loop {
                // read_len:
                let mut lb = [0u8; 2];
                match self.read_full(&mut lb) {
                    Ok(()) => {}
                    Err(e) => {
                        *terrno = e;
                        if e == errno::ECONNRESET && !connreset {
                            self.iclose();
                            connreset = true;
                            continue 'same_ns;
                        }
                        return Ok(self.close_and_return_error(a));
                    }
                }
                let rlen = usize::from(u16::from_be_bytes(lb));
                let first = !recvresp1 && !recvresp2 || q2.is_none();
                if rlen < HFIXEDSZ {
                    *terrno = errno::EMSGSIZE;
                    return Ok(self.close_and_return_error(a));
                }
                let mut body = vec![0u8; rlen];
                if let Err(e) = self.read_full(&mut body) {
                    *terrno = e;
                    return Ok(self.close_and_return_error(a));
                }
                if first {
                    a.a1.store(&body);
                    resplen = rlen as i32;
                } else {
                    a.a2 = Some(body.clone());
                    a.resplen2 = rlen as i32;
                }
                let rid = id(&body);
                let not1 = recvresp1 || id(q1) != rid;
                let not2 = recvresp2 || q2.is_none_or(|q| id(q) != rid);
                if not1 && not2 {
                    continue;
                }
                if !recvresp1 && id(q1) == rid {
                    recvresp1 = true;
                } else {
                    recvresp2 = true;
                }
                if !(recvresp1 && recvresp2) {
                    continue;
                }
                return Ok(resplen);
            }
        }
    }

    /// Read exactly `buf.len()` bytes from the VC socket: `Err(errno)` (0 at EOF) on
    /// failure.
    fn read_full(&mut self, buf: &mut [u8]) -> std::result::Result<(), i32> {
        let Some((s, _)) = &mut self.vcsock else {
            return Err(9);
        };
        let mut got = 0;
        while got < buf.len() {
            match s.read(buf.get_mut(got..).unwrap_or_default()) {
                Ok(0) => return Err(self.errno),
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.errno = os_errno(&e);
                    return Err(self.errno);
                }
            }
        }
        Ok(())
    }

    /// `__res_context_send`.
    fn res_send(&mut self, q1: &[u8], q2: Option<&[u8]>, a: &mut Answers) -> Result<i32> {
        let nscount = self.nsaddrs.len();
        if nscount == 0 {
            self.errno = errno::ESRCH;
            return Ok(-1);
        }
        let mut v_circuit = self.conf.options & opt::USEVC != 0
            || q1.len() > 512
            || q2.is_some_and(|q| q.len() > 512);
        let mut gotsomewhere = false;
        let mut terrno = errno::ETIMEDOUT;
        let ns_offset = nameserver_offset(&self.conf, nscount);
        let mut tries = 0;
        while tries < self.conf.retry {
            for ns_shift in 0..nscount {
                let mut ns = ns_shift + ns_offset;
                if ns >= nscount {
                    ns -= nscount;
                }
                loop {
                    // same_ns:
                    let n;
                    if v_circuit {
                        tries = self.conf.retry;
                        n = self.send_vc(q1, q2, a, &mut terrno, ns)?;
                        if n < 0 {
                            return Ok(-1);
                        }
                        if n == 0 && (q2.is_none() || a.resplen2 == 0) {
                            break;
                        }
                    } else {
                        n = self.send_dg(
                            q1,
                            q2,
                            a,
                            &mut terrno,
                            ns,
                            &mut v_circuit,
                            &mut gotsomewhere,
                        )?;
                        if n < 0 {
                            return Ok(-1);
                        }
                        if n == 0 && (q2.is_none() || a.resplen2 == 0) {
                            break;
                        }
                        if v_circuit {
                            continue;
                        }
                    }
                    self.iclose();
                    return Ok(n);
                }
            }
            tries += 1;
        }
        self.iclose();
        self.errno = if !v_circuit {
            if gotsomewhere {
                errno::ETIMEDOUT
            } else {
                errno::ECONNREFUSED
            }
        } else {
            terrno
        };
        Ok(-1)
    }

    /// `__res_context_mkquery` (+ `__res_nopt`): `None` when the name cannot be encoded
    /// (`errno` `EMSGSIZE`).
    fn mkquery(&mut self, name: &[u8], qtype: u16) -> Option<Vec<u8>> {
        let Some(wire) = name_pton(name) else {
            self.errno = errno::EMSGSIZE;
            return None;
        };
        let mut q = Vec::with_capacity(HFIXEDSZ + wire.len() + 4 + 11);
        q.extend_from_slice(&crate::dns::random_id().to_be_bytes());
        let mut f1 = 0u8;
        if self.conf.options & opt::RECURSE != 0 {
            f1 |= 0x01;
        }
        let f2 = if self.conf.options & opt::TRUSTAD != 0 {
            0x20
        } else {
            0
        };
        q.extend_from_slice(&[f1, f2, 0, 1, 0, 0, 0, 0, 0, 0]);
        q.extend_from_slice(&wire);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&C_IN.to_be_bytes());
        if self.conf.options & (opt::USE_EDNS0 | opt::USE_DNSSEC) != 0 {
            q.push(0);
            q.extend_from_slice(&T_OPT.to_be_bytes());
            q.extend_from_slice(&1200u16.to_be_bytes());
            q.extend_from_slice(&[NOERROR, 0]);
            let flags: u16 = if self.conf.options & opt::USE_DNSSEC != 0 {
                0x8000
            } else {
                0
            };
            q.extend_from_slice(&flags.to_be_bytes());
            q.extend_from_slice(&[0, 0]);
            if let Some(x) = q.get_mut(11) {
                *x = 1;
            }
        }
        Some(q)
    }

    /// `__res_context_query`: the response length (n), or -1 with `h_errno` set. `qtype`
    /// `None` is `T_QUERY_A_AND_AAAA`.
    fn res_query(
        &mut self,
        name: &[u8],
        qtype: Option<u16>,
        a: &mut Answers,
        answer_heap: bool,
    ) -> Result<i32> {
        a.a1.reset_rcode(answer_heap);
        let (q1, q2) = match qtype {
            None => {
                let q1 = self.mkquery(name, T_A);
                let q2 = if q1.is_some() {
                    self.mkquery(name, T_AAAA)
                } else {
                    None
                };
                (q1, q2)
            }
            Some(t) => {
                if t == T_AAAA && self.conf.options & opt::NOAAAA != 0 {
                    return Err(unsupported("resolv.conf no-aaaa with an AAAA query"));
                }
                (self.mkquery(name, t), None)
            }
        };
        let Some(q1) = q1 else {
            self.h_errno = herr::NO_RECOVERY;
            return Ok(-1);
        };
        if qtype.is_none() && q2.is_none() {
            // The AAAA query could not be built after the A one: n is -1 from mkquery.
            self.h_errno = herr::NO_RECOVERY;
            return Ok(-1);
        }
        let n = self.res_send(&q1, q2.as_deref(), a)?;
        if n < 0 {
            self.h_errno = herr::TRY_AGAIN;
            return Ok(n);
        }
        let hp1: Vec<u8> = a.a1.current().get(..HFIXEDSZ).unwrap_or_default().to_vec();
        let (hp, hp2): (Vec<u8>, Vec<u8>) = if !a.pair || a.resplen2 < HFIXEDSZ as i32 {
            (hp1.clone(), hp1)
        } else {
            let h2: Vec<u8> =
                a.a2.as_deref()
                    .and_then(|b| b.get(..HFIXEDSZ))
                    .unwrap_or_default()
                    .to_vec();
            if n < HFIXEDSZ as i32 {
                (h2.clone(), h2)
            } else {
                (hp1, h2)
            }
        };
        let ok = |h: &[u8]| rcode(h) == NOERROR && ancount(h) != 0;
        if (rcode(&hp) != NOERROR || ancount(&hp) == 0)
            && (rcode(&hp2) != NOERROR || ancount(&hp2) == 0)
        {
            let rc = if rcode(&hp) == NOERROR {
                rcode(&hp2)
            } else {
                rcode(&hp)
            };
            match rc {
                NXDOMAIN => {
                    if ok(&hp) || ok(&hp2) {
                        return Ok(n);
                    }
                    self.h_errno = herr::HOST_NOT_FOUND;
                }
                SERVFAIL => self.h_errno = herr::TRY_AGAIN,
                NOERROR => {
                    if ancount(&hp) != 0 || ancount(&hp2) != 0 {
                        return Ok(n);
                    }
                    self.h_errno = herr::NO_DATA;
                }
                FORMERR | NOTIMP => {
                    if ok(&hp) || ok(&hp2) {
                        return Ok(n);
                    }
                    self.h_errno = herr::NO_RECOVERY;
                }
                _ => self.h_errno = herr::NO_RECOVERY,
            }
            return Ok(-1);
        }
        Ok(n)
    }

    /// `res_nquery (statp, name, C_IN, qtype, answer, anslen)`.
    pub fn query(&mut self, name: &[u8], qtype: u16, a: &mut Answers) -> Result<i32> {
        self.res_query(name, Some(qtype), a, false)
    }

    /// `__res_context_querydomain`.
    fn querydomain(
        &mut self,
        name: &[u8],
        domain: Option<&[u8]>,
        qtype: Option<u16>,
        a: &mut Answers,
        answer_heap: bool,
    ) -> Result<i32> {
        const MAXDNAME: usize = 1025;
        let longname = match domain {
            None => {
                let n = name.len().wrapping_sub(1);
                if n >= MAXDNAME - 1 {
                    self.h_errno = herr::NO_RECOVERY;
                    return Ok(-1);
                }
                name.to_vec()
            }
            Some(d) => {
                if name.len() + d.len() + 1 >= MAXDNAME {
                    self.h_errno = herr::NO_RECOVERY;
                    return Ok(-1);
                }
                let mut v = name.to_vec();
                v.push(b'.');
                v.extend_from_slice(d);
                v
            }
        };
        self.res_query(&longname, qtype, a, answer_heap)
    }

    /// `__res_context_hostalias`: the alias `HOSTALIASES` gives `name`.
    pub fn hostalias(&mut self, name: &[u8]) -> Option<Vec<u8>> {
        if self.conf.options & opt::NOALIASES != 0 {
            return None;
        }
        let f = self.hostaliases?;
        let data = match f {
            FileState::Data(d) => d,
            FileState::NotExist => {
                self.errno = errno::ENOENT;
                return None;
            }
            FileState::Permission => {
                self.errno = 13;
                return None;
            }
            FileState::Other(_) => return None,
        };
        // fgets with an 8192-byte buffer.
        let mut lines: Vec<&[u8]> = Vec::new();
        let mut rest: &[u8] = data;
        while !rest.is_empty() {
            let end = rest
                .iter()
                .position(|&b| b == b'\n')
                .map_or(rest.len(), |i| i + 1)
                .min(8191);
            lines.push(rest.get(..end).unwrap_or_default());
            rest = rest.get(end..).unwrap_or_default();
        }
        for line in lines {
            let line = match line.iter().position(|&b| b == 0) {
                Some(i) => line.get(..i).unwrap_or_default(),
                None => line,
            };
            let Some(sp) = line.iter().position(|&b| super::text::isspace(b)) else {
                break;
            };
            let alias = line.get(..sp).unwrap_or_default();
            if samename(alias, name) {
                let mut i = sp + 1;
                while line.get(i).is_some_and(|&b| super::text::isspace(b)) {
                    i += 1;
                }
                if i >= line.len() {
                    break;
                }
                let mut j = i + 1;
                while line.get(j).is_some_and(|&b| !super::text::isspace(b)) {
                    j += 1;
                }
                let t = line.get(i..j).unwrap_or_default();
                return Some(t.get(..t.len().min(1024)).unwrap_or_default().to_vec());
            }
        }
        None
    }

    /// `__res_context_search`: the response length or -1 (`h_errno`, `errno` set).
    pub fn search(&mut self, name: &[u8], qtype: Option<u16>, a: &mut Answers) -> Result<i32> {
        self.errno = 0;
        self.h_errno = herr::HOST_NOT_FOUND;
        let dots = name.iter().filter(|&&b| b == b'.').count() as u32;
        let trailing_dot = name.last() == Some(&b'.');
        let mut answer_heap = false;
        if dots == 0
            && let Some(alias) = self.hostalias(name)
        {
            return self.res_query(&alias, qtype, a, answer_heap);
        }
        let mut saved_herrno = -1;
        let mut tried_as_is = false;
        let (mut got_nodata, mut got_servfail, mut root_on_list) = (false, false, false);
        let mut searched = false;
        // `free (*answerp2); *answerp2 = NULL;` (`*resplen2` is left as it was).
        let reset_a2 = |a: &mut Answers| a.a2 = None;
        if dots >= self.conf.ndots || trailing_dot {
            let ret = self.querydomain(name, None, qtype, a, answer_heap)?;
            if ret > 0 || trailing_dot || (ret == 0 && a.pair && a.resplen2 > 0) {
                return Ok(ret);
            }
            saved_herrno = self.h_errno;
            tried_as_is = true;
            answer_heap = a.a1.reallocated();
            reset_a2(a);
        }
        let opts = self.conf.options;
        if (dots == 0 && opts & opt::DEFNAMES != 0)
            || (dots > 0 && !trailing_dot && opts & opt::DNSRCH != 0)
        {
            let search = self.conf.search.clone();
            for dname in &search {
                searched = true;
                let mut d: &[u8] = dname;
                if d.first() == Some(&b'.') {
                    d = d.get(1..).unwrap_or_default();
                }
                if d.is_empty() {
                    root_on_list = true;
                }
                let ret = self.querydomain(name, Some(d), qtype, a, answer_heap)?;
                if ret > 0 || (ret == 0 && a.pair && a.resplen2 > 0) {
                    return Ok(ret);
                }
                answer_heap = a.a1.reallocated();
                reset_a2(a);
                if self.errno == errno::ECONNREFUSED {
                    self.h_errno = herr::TRY_AGAIN;
                    return Ok(-1);
                }
                let mut done = false;
                match self.h_errno {
                    herr::NO_DATA => got_nodata = true,
                    herr::HOST_NOT_FOUND => {}
                    herr::TRY_AGAIN if a.a1.stack_rcode() == SERVFAIL => got_servfail = true,
                    _ => done = true,
                }
                if opts & opt::DNSRCH == 0 {
                    done = true;
                }
                if done {
                    break;
                }
            }
        }
        if (dots > 0 || !searched || opts & opt::NOTLDQUERY == 0) && !(tried_as_is || root_on_list)
        {
            let ret = self.querydomain(name, None, qtype, a, answer_heap)?;
            if ret > 0 || (ret == 0 && a.pair && a.resplen2 > 0) {
                return Ok(ret);
            }
        }
        reset_a2(a);
        if saved_herrno != -1 {
            self.h_errno = saved_herrno;
        } else if got_nodata {
            self.h_errno = herr::NO_DATA;
        } else if got_servfail {
            self.h_errno = herr::TRY_AGAIN;
        }
        Ok(-1)
    }
}

/// `nameserver_offset`: a random start for `rotate` (glibc seeds a global counter randomly).
fn nameserver_offset(conf: &ResConf, nscount: usize) -> usize {
    if nscount <= 1 || conf.options & opt::ROTATE == 0 {
        return 0;
    }
    usize::from(crate::dns::random_id()) % nscount
}

/// A question: name (wire), type, class.
type Question = (Vec<u8>, u16, u16);

/// A big-endian `u16` from the first two bytes (0 when short).
fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([
        b.first().copied().unwrap_or(0),
        b.get(1).copied().unwrap_or(0),
    ])
}

/// `__libc_res_queriesmatch(buf1, ..., buf2, ...)`: every question of the query is in the
/// response, with the same question count.
fn queries_match(q: &[u8], r: &[u8]) -> Result<bool> {
    let qd = |m: &[u8]| (m.get(4).copied(), m.get(5).copied());
    // Dynamic update packets match on the header alone.
    let opcode = |m: &[u8]| m.get(2).map(|b| (b >> 3) & 0x0f);
    if opcode(q) == Some(5) && opcode(r) == Some(5) {
        return Ok(true);
    }
    if qd(q) != qd(r) {
        return Ok(false);
    }
    let count = u16::from_be_bytes([
        q.get(4).copied().unwrap_or(0),
        q.get(5).copied().unwrap_or(0),
    ]);
    let questions = |m: &[u8]| -> Result<Option<Vec<Question>>> {
        let mut out = Vec::new();
        let mut p = HFIXEDSZ;
        for _ in 0..count {
            let (name, n) = match name_unpack(m, p) {
                Ok(x) => x,
                Err(super::text::NameErr::Bad) => return Ok(None),
                Err(super::text::NameErr::Undefined) => {
                    return Err(unsupported("DNS response question past its end"));
                }
            };
            p += n;
            let (Some(t), Some(c)) = (m.get(p..p + 2), m.get(p + 2..p + 4)) else {
                return Err(unsupported("DNS response question past its end"));
            };
            out.push((name, be16(t), be16(c)));
            p += 4;
        }
        Ok(Some(out))
    };
    let Some(qs) = questions(q)? else {
        return Ok(false);
    };
    let Some(rs) = questions(r)? else {
        return Ok(false);
    };
    Ok(qs.iter().all(|(n, t, c)| {
        rs.iter()
            .any(|(n2, t2, c2)| t == t2 && c == c2 && n.eq_ignore_ascii_case(n2))
    }))
}
