//! Go's darwin resolver (`cgo_unix.go` over `cgo_unix_syscall.go`): on darwin Go prefers
//! the system resolver (`goosPrefersCgo`), libSystem's `getaddrinfo`, which it calls without
//! cgo through `internal/syscall/unix`. This module makes the same call with the same hints
//! and turns the result into the same addresses and `*net.DNSError` texts:
//!
//! - hints: `AI_CANONNAME` (`(AI_CANONNAME | AI_V4MAPPED | AI_ALL) & AI_MASK`),
//!   `SOCK_STREAM`, `AF_UNSPEC` / `AF_INET` / `AF_INET6` for `tcp` / `tcp4` / `tcp6`;
//! - a name with a NUL byte: `lookup <name>: invalid argument` before the call;
//! - `EAI_NONAME`, `EAI_NODATA`: `no such host`;
//! - `EAI_SYSTEM`: Go's `syscall6` only reads `errno` when the call returns -1, which
//!   `getaddrinfo` never does, so Go always substitutes `EMFILE`: `too many open files`;
//! - any other code: `gai_strerror(code)` of the same libSystem;
//! - results: `SOCK_STREAM` entries in `getaddrinfo`'s order (no RFC 6724 sort on this path);
//!   an IPv6 scope id becomes its interface name (`zoneCache.name`: `if_indextoname`, the
//!   decimal index when no interface has it);
//! - named ports (`cgoLookupPort`): `getaddrinfo(NULL, service)` with the TCP hints, the
//!   service name lower-cased; `EAI_SERVICE`/`EAI_NONAME`: `unknown port`.
//!
//! Not verifiable without a Mac (README): the call is the one Go makes, but it was only
//! type-checked here (`cargo check --target {x86_64,aarch64}-apple-darwin`).
#![allow(unsafe_code)]

use std::ffi::{CStr, CString};

use crate::conf::HostAddr;
use crate::dns::{DnsError, LookupError};
use crate::ip::Ip;

/// `cgoLookupHostIP(network, name)` on darwin.
pub(crate) fn cgo_lookup_ip(
    network: &str,
    name: &str,
) -> std::result::Result<Vec<HostAddr>, LookupError> {
    let dns_err = |e: String| LookupError::Dns(DnsError::new(e, name, ""));
    let Ok(cname) = CString::new(name) else {
        return Err(dns_err(crate::errno::errno_text(
            crate::errno::consts::EINVAL,
        )));
    };
    // SAFETY: an all-zero `addrinfo` is the C idiom for empty hints (null pointers, zero
    // lengths); only the fields Go sets are then written.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_flags = libc::AI_CANONNAME;
    hints.ai_socktype = libc::SOCK_STREAM;
    hints.ai_family = match network.as_bytes().last() {
        Some(b'4') => libc::AF_INET,
        Some(b'6') => libc::AF_INET6,
        _ => libc::AF_UNSPEC,
    };
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: `cname` is a NUL-terminated string that outlives the call, `hints` is a valid
    // `addrinfo`, `res` receives a list that is freed below with `freeaddrinfo`.
    let gerrno = unsafe { libc::getaddrinfo(cname.as_ptr(), std::ptr::null(), &hints, &mut res) };
    if gerrno != 0 {
        let text = match gerrno {
            libc::EAI_SYSTEM => crate::errno::errno_text(crate::errno::consts::EMFILE),
            libc::EAI_NONAME | libc::EAI_NODATA => crate::dns::NO_SUCH_HOST.to_string(),
            code => {
                // SAFETY: gai_strerror returns a pointer to a static NUL-terminated string.
                let p = unsafe { libc::gai_strerror(code) };
                c_text(p)
            }
        };
        return Err(dns_err(text));
    }
    let mut out: Vec<HostAddr> = Vec::new();
    let mut r = res;
    while !r.is_null() {
        // SAFETY: `r` is a node of the list getaddrinfo returned, not yet freed.
        let ai = unsafe { &*r };
        r = ai.ai_next;
        if ai.ai_socktype != libc::SOCK_STREAM || ai.ai_addr.is_null() {
            continue;
        }
        match ai.ai_family {
            libc::AF_INET => {
                // SAFETY: an AF_INET entry's address is a `sockaddr_in`.
                let sa = unsafe { &*(ai.ai_addr as *const libc::sockaddr_in) };
                out.push((Ip::V4(sa.sin_addr.s_addr.to_ne_bytes()), String::new()));
            }
            libc::AF_INET6 => {
                // SAFETY: an AF_INET6 entry's address is a `sockaddr_in6`.
                let sa = unsafe { &*(ai.ai_addr as *const libc::sockaddr_in6) };
                out.push((
                    Ip::from16(sa.sin6_addr.s6_addr),
                    zone_name(sa.sin6_scope_id),
                ));
            }
            _ => {}
        }
    }
    if !res.is_null() {
        // SAFETY: `res` is the list getaddrinfo allocated; it is freed exactly once.
        unsafe { libc::freeaddrinfo(res) };
    }
    Ok(out)
}

/// `C.GoString(p)`: the bytes up to the NUL (lossily as UTF-8); a null pointer is `""`.
fn c_text(p: *const libc::c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: `p` is non-null and points at a NUL-terminated C string (gai_strerror's
    // static table, or the buffer `if_indextoname` filled).
    let s = unsafe { CStr::from_ptr(p) };
    String::from_utf8_lossy(s.to_bytes()).into_owned()
}

/// `zoneCache.name(index)`: the interface's name, or the decimal index when no interface
/// has it; index 0 is no zone.
fn zone_name(index: u32) -> String {
    if index == 0 {
        return String::new();
    }
    let mut buf: [libc::c_char; libc::IF_NAMESIZE] = [0; libc::IF_NAMESIZE];
    // SAFETY: `buf` has IF_NAMESIZE bytes, as if_indextoname requires.
    let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if p.is_null() {
        return index.to_string();
    }
    c_text(p)
}

/// `cgoLookupPort(ctx, network, service)` for a TCP network on darwin: the port, or Go's
/// `lookup <network>/<service>: ...` text.
pub(crate) fn cgo_lookup_port(network: &str, service: &str) -> std::result::Result<u16, String> {
    let name = format!("{network}/{service}");
    let Ok(cservice) = CString::new(service.to_ascii_lowercase()) else {
        return Err(format!(
            "lookup {name}: {}",
            crate::errno::errno_text(crate::errno::consts::EINVAL)
        ));
    };
    // SAFETY: all-zero `addrinfo` hints, then the fields Go sets.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_socktype = libc::SOCK_STREAM;
    hints.ai_protocol = libc::IPPROTO_TCP;
    hints.ai_family = match network.as_bytes().last() {
        Some(b'4') => libc::AF_INET,
        Some(b'6') => libc::AF_INET6,
        _ => libc::AF_UNSPEC,
    };
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: a null node, a NUL-terminated service that outlives the call, valid hints;
    // the list is freed below.
    let gerrno =
        unsafe { libc::getaddrinfo(std::ptr::null(), cservice.as_ptr(), &hints, &mut res) };
    if gerrno != 0 {
        let text = match gerrno {
            libc::EAI_SYSTEM => crate::errno::errno_text(crate::errno::consts::EMFILE),
            libc::EAI_SERVICE | libc::EAI_NONAME => "unknown port".to_string(),
            // SAFETY: gai_strerror returns a static string (or null, read as "").
            code => c_text(unsafe { libc::gai_strerror(code) }),
        };
        return Err(format!("lookup {name}: {text}"));
    }
    let mut port = None;
    let mut r = res;
    while !r.is_null() && port.is_none() {
        // SAFETY: `r` is a node of the list getaddrinfo returned, not yet freed.
        let ai = unsafe { &*r };
        r = ai.ai_next;
        if ai.ai_addr.is_null() {
            continue;
        }
        port = match ai.ai_family {
            // SAFETY: an AF_INET entry's address is a `sockaddr_in`.
            libc::AF_INET => Some(u16::from_be(unsafe {
                (*(ai.ai_addr as *const libc::sockaddr_in)).sin_port
            })),
            // SAFETY: an AF_INET6 entry's address is a `sockaddr_in6`.
            libc::AF_INET6 => Some(u16::from_be(unsafe {
                (*(ai.ai_addr as *const libc::sockaddr_in6)).sin6_port
            })),
            _ => None,
        };
    }
    if !res.is_null() {
        // SAFETY: `res` is the list getaddrinfo allocated; it is freed exactly once.
        unsafe { libc::freeaddrinfo(res) };
    }
    port.ok_or_else(|| format!("lookup {name}: unknown port"))
}
