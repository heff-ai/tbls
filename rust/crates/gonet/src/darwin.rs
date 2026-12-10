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
//!   an IPv6 scope id would need the interface name (`zoneCache`): declined.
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
                if p.is_null() {
                    return Err(LookupError::Unsupported(format!(
                        "gai_strerror({code}) returned NULL"
                    )));
                }
                // SAFETY: `p` is non-null and NUL-terminated (above).
                let s = unsafe { CStr::from_ptr(p) };
                String::from_utf8_lossy(s.to_bytes()).into_owned()
            }
        };
        return Err(dns_err(text));
    }
    let mut out: Vec<HostAddr> = Vec::new();
    let mut unsupported: Option<String> = None;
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
                if sa.sin6_scope_id != 0 {
                    unsupported = Some(format!(
                        "lookup {name}: IPv6 scope id {} (interface name) on darwin",
                        sa.sin6_scope_id
                    ));
                }
                out.push((Ip::from16(sa.sin6_addr.s6_addr), String::new()));
            }
            _ => {}
        }
    }
    if !res.is_null() {
        // SAFETY: `res` is the list getaddrinfo allocated; it is freed exactly once.
        unsafe { libc::freeaddrinfo(res) };
    }
    match unsupported {
        Some(reason) => Err(LookupError::Unsupported(reason)),
        None => Ok(out),
    }
}
