//! Go's `net` package on windows, as tbls' windows releases build it (goreleaser
//! `-tags netgo`, so `mustUseGoResolver` holds for every lookup):
//!
//! - resolver inputs: the hosts file at `GetSystemDirectory() + "/Drivers/etc/hosts"`
//!   (`hook_windows.go`) and `dnsReadConfig` from `GetAdaptersAddresses`
//!   (`dnsconfig_windows.go`: adapters that are up and have a gateway, their DNS servers
//!   except `fec0::/10`, `ndots:1 timeout:5 attempts:2`, no search list, Go's `defaultNS`
//!   when none); the lookup order is `files,dns` (`conf.lookupOrder` returns the fallback
//!   order on windows) and the rest is the pure-Go client shared with Linux;
//! - the dialer (`sock_windows.go`, `fd_windows.go`): `WSASocketW` with
//!   `WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT` (`socket: ...`), `IPV6_V6ONLY`
//!   (errors ignored, `sockopt_windows.go`), TCP: bind to the wildcard address (`bind: ...`)
//!   and `ConnectEx` (`connectex: ...`; emulated by a non-blocking `connect` and `select`,
//!   which report the same Winsock error code), UDP: `SIO_UDP_CONNRESET` and
//!   `SIO_UDP_NETRESET` off (`wsaioctl: ...`) and `connect` (`connect: ...`); unix sockets
//!   (`AF_UNIX`, `@` or NUL for abstract names) with `connect`. Error texts are
//!   `FormatMessageW`'s, as Go's `syscall.Errno.Error()` (`gosys`).
//!
//! `unsafe` is confined to this module: Winsock and IP Helper calls with the arguments Go
//! passes.
#![allow(unsafe_code)]

use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::windows::io::{FromRawSocket, RawSocket};
use std::sync::OnceLock;
use std::time::Instant;

use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNIX, AF_UNSPEC, FD_SET, FIONBIO, INVALID_SOCKET, IPPROTO_IPV6,
    IPV6_V6ONLY, SIO_UDP_CONNRESET, SIO_UDP_NETRESET, SO_ERROR, SOCK_DGRAM, SOCK_STREAM, SOCKADDR,
    SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_UN, SOCKET, SOCKET_ERROR, SOL_SOCKET, TIMEVAL,
    WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSADATA, WSAEWOULDBLOCK, WSAGetLastError,
    WSAIoctl, WSASocketW, WSAStartup, bind, closesocket, connect, getsockopt, ioctlsocket, select,
    setsockopt,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::Result;
use crate::conf::DnsConfig;
use crate::ip::{Ip, join_host_port};

/// `WSAStartup(2.2)` once (Go's `net` package does it at init and reports a failure as
/// `wsastartup: ...` on the first socket operation).
fn startup() -> std::result::Result<(), String> {
    static DONE: OnceLock<i32> = OnceLock::new();
    let r = *DONE.get_or_init(|| {
        // SAFETY: `d` is a writable WSADATA.
        let mut d: WSADATA = unsafe { std::mem::zeroed() };
        unsafe { WSAStartup(0x0202, &mut d) }
    });
    if r == 0 {
        Ok(())
    } else {
        Err(syscall_text("wsastartup", r))
    }
}

/// `syscall.Errno(code).Error()` after the system call's name (`connectex: ...`).
fn syscall_text(call: &str, code: i32) -> String {
    format!(
        "{call}: {}",
        gosys::errno::errno_text(i64::from(code)).unwrap_or_else(|| format!("errno {code}"))
    )
}

fn last_error() -> i32 {
    // SAFETY: no preconditions.
    unsafe { WSAGetLastError() }
}

/// An open socket, closed on drop unless taken.
struct Sock(SOCKET);

impl Drop for Sock {
    fn drop(&mut self) {
        if self.0 != INVALID_SOCKET {
            // SAFETY: the socket is open and owned here.
            unsafe { closesocket(self.0) };
        }
    }
}

impl Sock {
    fn take(mut self) -> SOCKET {
        std::mem::replace(&mut self.0, INVALID_SOCKET)
    }
}

/// `sysSocket(family, sotype, 0)`.
fn sys_socket(family: u16, sotype: i32) -> std::result::Result<Sock, String> {
    // SAFETY: no protocol info pointer; flags as Go's.
    let s = unsafe {
        WSASocketW(
            i32::from(family),
            sotype,
            0,
            std::ptr::null(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if s == INVALID_SOCKET {
        return Err(syscall_text("socket", last_error()));
    }
    Ok(Sock(s))
}

/// A `SOCKADDR_IN`/`SOCKADDR_IN6` for `a` (the bytes Go's `Sockaddr.sockaddr()` writes).
fn raw_addr(a: &SocketAddr) -> (Vec<u8>, i32) {
    match a {
        SocketAddr::V4(v4) => {
            // SAFETY: an all-zero SOCKADDR_IN is valid.
            let mut sa: SOCKADDR_IN = unsafe { std::mem::zeroed() };
            sa.sin_family = AF_INET;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.ip().octets());
            let n = std::mem::size_of::<SOCKADDR_IN>();
            // SAFETY: reading the bytes of a plain C struct.
            let b = unsafe { std::slice::from_raw_parts((&sa as *const SOCKADDR_IN).cast(), n) };
            (b.to_vec(), n as i32)
        }
        SocketAddr::V6(v6) => {
            // SAFETY: an all-zero SOCKADDR_IN6 is valid.
            let mut sa: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = AF_INET6;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_addr.u.Byte = v6.ip().octets();
            sa.Anonymous.sin6_scope_id = v6.scope_id();
            let n = std::mem::size_of::<SOCKADDR_IN6>();
            // SAFETY: reading the bytes of a plain C struct.
            let b = unsafe { std::slice::from_raw_parts((&sa as *const SOCKADDR_IN6).cast(), n) };
            (b.to_vec(), n as i32)
        }
    }
}

fn family(a: &SocketAddr) -> u16 {
    match a {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    }
}

/// `setDefaultSockopts`: `IPV6_V6ONLY` for IPv6 sockets, its error ignored. (Broadcast is
/// for IPv4 datagram sockets, which tbls never sends to a broadcast address; Go sets it and
/// reports `setsockopt: ...` on failure.)
fn default_sockopts(
    s: SOCKET,
    a: &SocketAddr,
    ipv6only: bool,
    dgram: bool,
) -> std::result::Result<(), String> {
    if a.is_ipv6() {
        let v: i32 = i32::from(ipv6only);
        // SAFETY: `v` is an i32 option value of the given size.
        unsafe { setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (&v as *const i32).cast(), 4) };
    }
    if dgram && a.is_ipv4() {
        let v: i32 = 1;
        // SAFETY: as above.
        let r = unsafe {
            setsockopt(
                s,
                SOL_SOCKET,
                windows_sys::Win32::Networking::WinSock::SO_BROADCAST,
                (&v as *const i32).cast(),
                4,
            )
        };
        if r == SOCKET_ERROR {
            return Err(syscall_text("setsockopt", last_error()));
        }
    }
    Ok(())
}

fn set_nonblocking(s: SOCKET, on: bool) -> std::result::Result<(), String> {
    let mut v: u32 = u32::from(on);
    // SAFETY: FIONBIO takes a u32 argument.
    if unsafe { ioctlsocket(s, FIONBIO, &mut v) } == SOCKET_ERROR {
        return Err(syscall_text("ioctlsocket", last_error()));
    }
    Ok(())
}

/// `select` for writability or failure of a connecting socket until `deadline`:
/// `Ok(true)` when done, `Ok(false)` on timeout.
fn wait_connect(s: SOCKET, deadline: Option<Instant>) -> std::result::Result<bool, String> {
    loop {
        let mut w = FD_SET {
            fd_count: 1,
            fd_array: [0; 64],
        };
        w.fd_array[0] = s;
        let mut e = FD_SET {
            fd_count: 1,
            fd_array: [0; 64],
        };
        e.fd_array[0] = s;
        let tv;
        let tvp = match deadline {
            Some(d) => {
                let now = Instant::now();
                if d <= now {
                    return Ok(false);
                }
                let left = (d - now).min(std::time::Duration::from_secs(1));
                tv = TIMEVAL {
                    tv_sec: 0,
                    tv_usec: left.as_micros().clamp(1, 999_999) as i32,
                };
                &tv as *const TIMEVAL
            }
            None => std::ptr::null(),
        };
        // SAFETY: the sets hold one open socket; `tvp` is null or points to `tv`.
        let n = unsafe { select(0, std::ptr::null_mut(), &mut w, &mut e, tvp) };
        if n == SOCKET_ERROR {
            return Err(syscall_text("select", last_error()));
        }
        if n > 0 {
            return Ok(true);
        }
    }
}

fn so_error(s: SOCKET) -> std::result::Result<i32, String> {
    let mut v: i32 = 0;
    let mut len: i32 = 4;
    // SAFETY: `v` is a 4-byte buffer and `len` its size.
    if unsafe {
        getsockopt(
            s,
            SOL_SOCKET,
            SO_ERROR,
            (&mut v as *mut i32).cast(),
            &mut len,
        )
    } == SOCKET_ERROR
    {
        return Err(syscall_text("getsockopt", last_error()));
    }
    Ok(v)
}

/// `dialSingle` for TCP on windows: the stream, or Go's text after `dial tcp <addr>: `.
pub(crate) fn dial_tcp(
    ra: &SocketAddr,
    deadline: Option<Instant>,
    ipv6only: bool,
) -> Result<std::result::Result<TcpStream, String>> {
    if let Err(t) = startup() {
        return Ok(Err(t));
    }
    let s = match sys_socket(family(ra), SOCK_STREAM) {
        Ok(s) => s,
        Err(t) => return Ok(Err(t)),
    };
    if let Err(t) = default_sockopts(s.0, ra, ipv6only, false) {
        return Ok(Err(t));
    }
    // ConnectEx needs a bound socket: Go binds to the wildcard address of the family.
    let wildcard: SocketAddr = match ra {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let (la, la_len) = raw_addr(&wildcard);
    // SAFETY: `la` holds a socket address of `la_len` bytes.
    if unsafe { bind(s.0, la.as_ptr().cast::<SOCKADDR>(), la_len) } == SOCKET_ERROR {
        return Ok(Err(syscall_text("bind", last_error())));
    }
    if let Err(t) = set_nonblocking(s.0, true) {
        return Ok(Err(t));
    }
    let (sa, sa_len) = raw_addr(ra);
    // SAFETY: `sa` holds a socket address of `sa_len` bytes.
    if unsafe { connect(s.0, sa.as_ptr().cast::<SOCKADDR>(), sa_len) } == SOCKET_ERROR {
        let code = last_error();
        if code != WSAEWOULDBLOCK {
            return Ok(Err(syscall_text("connectex", code)));
        }
        match wait_connect(s.0, deadline) {
            Ok(true) => {}
            Ok(false) => return Ok(Err("i/o timeout".into())),
            Err(t) => return Ok(Err(t)),
        }
        let code = match so_error(s.0) {
            Ok(c) => c,
            Err(t) => return Ok(Err(t)),
        };
        if code != 0 {
            return Ok(Err(syscall_text("connectex", code)));
        }
    }
    if let Err(t) = set_nonblocking(s.0, false) {
        return Ok(Err(t));
    }
    // SAFETY: the socket is open and connected; the stream takes ownership.
    let stream = unsafe { TcpStream::from_raw_socket(s.take() as RawSocket) };
    let _ = stream.set_nodelay(true);
    Ok(Ok(stream))
}

/// `WSAIoctl(code, 0)` as `netFD.init` does for UDP sockets.
fn wsa_ioctl_off(s: SOCKET, code: u32) -> std::result::Result<(), String> {
    let flag: u32 = 0;
    let mut ret: u32 = 0;
    // SAFETY: a 4-byte input buffer, no output buffer, no overlapped I/O.
    let r = unsafe {
        WSAIoctl(
            s,
            code,
            (&flag as *const u32).cast(),
            4,
            std::ptr::null_mut(),
            0,
            &mut ret,
            std::ptr::null_mut(),
            None,
        )
    };
    if r == SOCKET_ERROR {
        return Err(syscall_text("wsaioctl", last_error()));
    }
    Ok(())
}

/// `Dialer.DialContext("udp", addr)` on windows: the socket, or Go's text after
/// `dial udp <addr>: `.
pub(crate) fn dial_udp(ra: &SocketAddr) -> Result<std::result::Result<UdpSocket, String>> {
    if let Err(t) = startup() {
        return Ok(Err(t));
    }
    let s = match sys_socket(family(ra), SOCK_DGRAM) {
        Ok(s) => s,
        Err(t) => return Ok(Err(t)),
    };
    if let Err(t) = default_sockopts(s.0, ra, false, true) {
        return Ok(Err(t));
    }
    for code in [SIO_UDP_CONNRESET, SIO_UDP_NETRESET] {
        if let Err(t) = wsa_ioctl_off(s.0, code) {
            return Ok(Err(t));
        }
    }
    let (sa, sa_len) = raw_addr(ra);
    // SAFETY: `sa` holds a socket address of `sa_len` bytes.
    if unsafe { connect(s.0, sa.as_ptr().cast::<SOCKADDR>(), sa_len) } == SOCKET_ERROR {
        return Ok(Err(syscall_text("connect", last_error())));
    }
    // SAFETY: the socket is open; the UdpSocket takes ownership.
    Ok(Ok(unsafe {
        UdpSocket::from_raw_socket(s.take() as RawSocket)
    }))
}

/// `net.Dial("unix", name)` on windows (`AF_UNIX`, `syscall_windows.go` `SockaddrUnix`): the
/// connected socket as a [`TcpStream`] (reads and writes are `recv`/`send` on it), or Go's
/// text after `dial unix <name>: `.
pub(crate) fn dial_unix(name: &str) -> Result<std::result::Result<TcpStream, String>> {
    let b = name.as_bytes();
    let n = b.len();
    let abstract_ = n > 0 && matches!(b.first(), Some(b'@' | 0));
    let einval = || {
        Ok(Err(format!(
            "connect: {}",
            gosys::errno::errno_text(gosys::errno::consts::EINVAL).unwrap_or_default()
        )))
    };
    // SAFETY: an all-zero SOCKADDR_UN is valid.
    let mut sa: SOCKADDR_UN = unsafe { std::mem::zeroed() };
    // Go: `n == len(sa.raw.Path) && name[0] != '@'` (a leading NUL does not count here).
    if n > sa.sun_path.len() || (n == sa.sun_path.len() && b.first() != Some(&b'@')) {
        return einval();
    }
    if let Err(t) = startup() {
        return Ok(Err(t));
    }
    let s = match sys_socket(AF_UNIX, SOCK_STREAM) {
        Ok(s) => s,
        Err(t) => return Ok(Err(t)),
    };
    sa.sun_family = AF_UNIX;
    for (d, c) in sa.sun_path.iter_mut().zip(b) {
        *d = *c as i8;
    }
    let mut len = 2 + n as i32;
    if abstract_ {
        sa.sun_path[0] = 0;
    } else if n > 0 {
        len += 1;
    }
    // SAFETY: `sa` is a SOCKADDR_UN and `len` does not exceed its size.
    if unsafe { connect(s.0, (&sa as *const SOCKADDR_UN).cast::<SOCKADDR>(), len) } == SOCKET_ERROR
    {
        return Ok(Err(syscall_text("connect", last_error())));
    }
    // SAFETY: the socket is open and connected; the stream takes ownership.
    Ok(Ok(unsafe {
        TcpStream::from_raw_socket(s.take() as RawSocket)
    }))
}

/// `windows.GetSystemDirectory() + "/Drivers/etc/hosts"` (`hook_windows.go`).
pub(crate) fn hosts_path() -> String {
    let mut buf = [0u16; 260];
    // SAFETY: `buf` holds 260 writable units.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let dir = gosys::user::utf16_to_string(buf.get(..n.min(buf.len())).unwrap_or_default());
    format!("{dir}/Drivers/etc/hosts")
}

/// `adapterAddresses()` (`interface_windows.go`): the adapters, or `None` when the call
/// fails (`dnsReadConfig` then keeps no servers).
fn with_adapters<T>(f: impl FnOnce(*const IP_ADAPTER_ADDRESSES_LH) -> T) -> Option<T> {
    let mut l: u32 = 15000;
    loop {
        // u64 elements keep the buffer aligned for the structure.
        let mut b = vec![0u64; (l as usize).div_ceil(8)];
        let p = b.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `b` holds at least `l` writable bytes.
        let r = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS,
                std::ptr::null(),
                p,
                &mut l,
            )
        };
        if r == 0 {
            if l == 0 {
                return Some(f(std::ptr::null()));
            }
            return Some(f(p));
        }
        const ERROR_BUFFER_OVERFLOW: u32 = 111;
        if r != ERROR_BUFFER_OVERFLOW || l as usize <= b.len() * 8 {
            return None;
        }
    }
}

/// `dnsReadConfig` on windows.
pub(crate) fn dns_read_config() -> DnsConfig {
    let mut servers = Vec::new();
    with_adapters(|mut aa| {
        while !aa.is_null() {
            // SAFETY: `aa` points into the buffer GetAdaptersAddresses filled.
            let a = unsafe { &*aa };
            aa = a.Next;
            if a.OperStatus != IfOperStatusUp || a.FirstGatewayAddress.is_null() {
                continue;
            }
            let mut d = a.FirstDnsServerAddress;
            while !d.is_null() {
                // SAFETY: as above.
                let dns = unsafe { &*d };
                d = dns.Next;
                let sa = dns.Address.lpSockaddr;
                if sa.is_null() {
                    continue;
                }
                // SAFETY: `sa` points to a socket address of the length the list gives.
                let fam = unsafe { (*sa).sa_family };
                let ip = if fam == AF_INET && dns.Address.iSockaddrLength >= 16 {
                    // SAFETY: an AF_INET address is a SOCKADDR_IN.
                    let v4 = unsafe { &*sa.cast::<SOCKADDR_IN>() };
                    // SAFETY: reading the union's address bytes.
                    Ip::V4(unsafe { v4.sin_addr.S_un.S_addr }.to_ne_bytes())
                } else if fam == AF_INET6 && dns.Address.iSockaddrLength >= 28 {
                    // SAFETY: an AF_INET6 address is a SOCKADDR_IN6.
                    let v6 = unsafe { &*sa.cast::<SOCKADDR_IN6>() };
                    // SAFETY: reading the union's address bytes.
                    let b = unsafe { v6.sin6_addr.u.Byte };
                    if b[0] == 0xfe && b[1] == 0xc0 {
                        continue;
                    }
                    Ip::from16(b)
                } else {
                    continue;
                };
                servers.push(join_host_port(&ip.go_string(), "53"));
            }
        }
    });
    let default_ns = servers.is_empty();
    if default_ns {
        servers = vec!["127.0.0.1:53".into(), "[::1]:53".into()];
    }
    DnsConfig {
        servers,
        default_ns,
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_is_connectex_text() {
        // A port nothing listens on: Windows answers with WSAECONNREFUSED after its SYN
        // retries; Go prints FormatMessageW's text after `connectex: `.
        let l = std::net::TcpListener::bind("127.0.0.1:0");
        let Ok(l) = l else { return };
        let Ok(a) = l.local_addr() else { return };
        drop(l);
        let r = dial_tcp(
            &a,
            Some(Instant::now() + std::time::Duration::from_secs(20)),
            false,
        );
        let text = match r {
            Ok(Err(t)) => t,
            other => format!("{other:?}"),
        };
        assert!(
            text == "connectex: No connection could be made because the target machine actively refused it."
                || text == "i/o timeout",
            "{text}"
        );
    }

    #[test]
    fn connects_and_reports_config() {
        let Ok(l) = std::net::TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(a) = l.local_addr() else { return };
        assert!(matches!(dial_tcp(&a, None, false), Ok(Ok(_))));
        let c = dns_read_config();
        assert!(!c.servers.is_empty());
        assert_eq!((c.ndots, c.timeout_secs, c.attempts), (1, 5, 2));
        assert!(hosts_path().ends_with("/Drivers/etc/hosts"));
    }

    #[test]
    fn unix_name_too_long_is_einval() {
        let long = "x".repeat(108);
        assert!(matches!(dial_unix(&long), Ok(Err(t)) if t == "connect: invalid argument"));
    }
}
