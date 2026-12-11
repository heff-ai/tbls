//! Go's `net` package (Go 1.27.3 on Linux, and darwin's resolver path) for connection
//! errors, in Rust.
//!
//! tbls prints the error a database driver's dial returns, so a port has to produce the same
//! text Go does: `dial tcp: lookup db on 10.0.0.2:53: no such host`,
//! `dial tcp: lookup db: Temporary failure in name resolution`,
//! `dial tcp 127.0.0.1:5432: connect: connection refused`, ... That text depends on how Go
//! resolves names and dials addresses, which this crate reproduces:
//!
//! The reference is tbls' released binaries (ADR-021, D4): on Linux a `netgo` build
//! (goreleaser `-tags netgo`), so every lookup goes through Go's own resolver and named ports
//! through Go's service table; on darwin a cgo build (libSystem's resolver). `GODEBUG` is not
//! read (D6: `netdns=go|cgo|<debug level>` and `netedns0=0` behave as with `GODEBUG` unset).
//!
//! - [`conf`]: which resolver Go uses (`conf.go`) and its inputs: `/etc/resolv.conf`
//!   (`dnsconfig_unix.go`), `/etc/nsswitch.conf` (`nss.go`) and the `/etc/hosts` lookup
//!   (`hosts.go`);
//! - [`dns`]: the pure-Go DNS client (`dnsclient_unix.go`) with the subset of
//!   `golang.org/x/net/dns/dnsmessage` it uses ([`dnsmsg`]), including `rotate`;
//! - [`addrselect`]: RFC 6724 destination address sorting (`addrselect.go`);
//! - [`dial`]: `net.Dialer.DialContext` for TCP (`dial.go`, `ipsock.go`): named ports,
//!   address list, primaries and fallbacks, `dialParallel`/`dialSerial`, `socket:` versus
//!   `connect:` errors (separate system calls), `net.OpError` texts;
//! - [`ip`]: `net.IP`/`netip.Addr` parsing and formatting; [`errno`]: `syscall.Errno` texts.
//!
//! Behind the non-default switch [`conf::System::cgo_resolver`] (a `go build` with cgo and
//! without `netgo`, the build the cases were first recorded with): [`cgo`], Go's cgo resolver
//! (`cgo_unix.go`: what Go makes of `getaddrinfo`'s results and `EAI_*` errors, service-port
//! lookups), and [`glibc`], glibc 2.39's `getaddrinfo` reproduced without calling libc's
//! resolver (`resolv.conf` with `LOCALDOMAIN`/`RES_OPTIONS`/`HOSTALIASES`, `host.conf`,
//! `nsswitch.conf` actions, the `files` and `dns` modules, modules `dlopen` cannot find, the
//! `myhostname` and nss-mdns modules, RFC 3484 sorting with `/etc/gai.conf`, `/etc/services`).
//! Nothing in tbls turns it on; its declines (other NSS modules, nscd, `_outbound`, ...) are
//! unreachable in the default build.
//!
//! Whatever this crate cannot reproduce exactly answers [`Error::Unsupported`] (the caller
//! then declines): on Linux in the default build only DNS server addresses or socket
//! failures it cannot express in Go's terms, a dial to an empty host (the local system) and
//! networks other than TCP.
//!
//! Proof (`tests/probes/netgo_probe.py`, 2026-12-11): 554 dials and lookups over 141
//! configurations in mount/UTS namespaces (scripted DNS servers, replaced `/etc` files and
//! directories, host names, environment) against Go 1.27.3's `net` built as tbls' Linux
//! releases (`goprobe.go.txt`, `-tags netgo`, static): 542 identical, 12 approved deviations
//! (`GODEBUG=netdns=<debug level>`: Go prints `go package net: ...` debug lines to stderr, D6),
//! 0 declined, 0 different; the same scenarios end to end (`--e2e`: the netgo tbls build
//! against the front door, `tbls out` with a PostgreSQL DSN) are listed in the crate's
//! entry of DECISIONS.md ADR-021. The scenarios include everything the cgo build left to
//! glibc (`LOCALDOMAIN`, `RES_OPTIONS`, `HOSTALIASES`, unknown `resolv.conf` options, NSS
//! sources such as `resolve`/`myhostname`/`mdns4_minimal`, non-standard criteria, `%` and `\`
//! in names, inet_aton literals, `host.conf`, `gai.conf`, a running nscd, named ports and
//! `GODEBUG=netdns=cgo`). The earlier differential run of the cgo path (1,146 dials and
//! lookups over 241 configurations against the cgo reference build with the real glibc and
//! NSS modules, 0 different) still describes [`glibc`]. Go races its A and AAAA goroutines
//! under `rotate`; there every outcome Go showed in 8 runs counts. `tests/go_texts.rs` keeps
//! Go's texts with given files and a local scripted server, so it runs anywhere (on linux).
//!
//! Platforms (errno texts from the shared `gosys` crate, per GOOS/GOARCH):
//!
//! - linux: everything above.
//! - darwin: Go prefers the system resolver (`goosPrefersCgo`), so names go to libSystem's
//!   `getaddrinfo` with Go's hints and Go's mapping of its result (`darwin.rs`: `no such host`
//!   for `EAI_NONAME`/`EAI_NODATA`, `too many open files` for `EAI_SYSTEM` because Go never
//!   reads errno there, `gai_strerror` otherwise); the dialer is the linux one with darwin's
//!   socket setup (`setnonblock`, `IPV6_V6ONLY` errors ignored) and darwin's errno texts.
//!   Declined: named ports, SRV/TXT lookups
//!   (`res_nsearch`), IPv6 results with a scope id. Type-checked only (`cargo clippy --target
//!   {x86_64,aarch64}-apple-darwin`); a run on a Mac is still needed.
//! - windows (`windows.rs`): tbls' windows releases are `netgo` builds, so lookups take Go's
//!   own resolver with windows' inputs (the hosts file under `GetSystemDirectory()`, DNS
//!   servers from `GetAdaptersAddresses`, `files,dns`), and the dialer is Go's Winsock one
//!   (`WSASocketW`, `bind` + `ConnectEx` texts `connectex: ...`, UDP `SIO_UDP_CONNRESET` off,
//!   `wsarecv`/`wsasend` in I/O errors) with `FormatMessageW` texts. Type-checked only; the
//!   tests in `windows.rs` still need a run on a windows machine (no CI, amended D11).
//! - [`unix`]: `net.Dial("unix", name)` on all three (abstract names on linux and windows).

// Off Linux most of the crate (glibc's resolver, the pure-Go resolver's DNS client) is
// compiled but unreachable: darwin takes libSystem's resolver, other OSes decline.
#![cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, unused_imports, unused_variables, clippy::needless_return)
)]

pub mod addrselect;
pub mod conf;
#[cfg(target_os = "macos")]
mod darwin;
pub mod dial;
pub mod dns;
pub mod dnsmsg;
pub mod errno;
pub mod gosort;
pub mod port;

pub mod ip;
pub mod unix;
#[cfg(windows)]
mod windows;

pub use dial::{Dialer, dial_tcp};

/// The outcome of an operation that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Go returns an error whose `Error()` text is this, exactly.
    Go(String),
    /// Go's behavior here is not reproduced (the caller should decline).
    Unsupported(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Go(s) => f.write_str(s),
            Error::Unsupported(s) => write!(f, "unsupported: {s}"),
        }
    }
}

impl std::error::Error for Error {}

/// Result with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

// Go's dialer and resolver are reproduced for the platforms tbls is released for (linux and
// darwin on amd64/arm64, windows on amd64; arm64 windows shares its code): elsewhere the
// crate does not build, so no dial or lookup can meet an unreproduced platform.
#[cfg(not(all(
    any(target_os = "linux", target_os = "macos", windows),
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
compile_error!(
    "gonet reproduces Go's net package for linux, darwin and windows on amd64/arm64 only"
);

/// A helper thread of a dial or lookup ended without an answer: it panicked (the panic
/// message is already printed). Re-raise that panic in the caller, as if the work had run
/// on the caller's thread.
pub(crate) fn thread_died() -> ! {
    std::panic::resume_unwind(Box::new("gonet: a dial or lookup thread panicked"))
}

/// The system call names Go's `net.OpError` gives socket reads and writes
/// (`readSyscallName`/`writeSyscallName`: `read`/`write`, windows `wsarecv`/`wsasend`).
pub const READ_SYSCALL: &str = if cfg!(windows) { "wsarecv" } else { "read" };
/// See [`READ_SYSCALL`].
pub const WRITE_SYSCALL: &str = if cfg!(windows) { "wsasend" } else { "write" };

/// The system call name inside a socket I/O error for the operation `op` (`read`, `write`).
pub fn io_syscall(op: &str) -> &str {
    match op {
        "read" => READ_SYSCALL,
        "write" => WRITE_SYSCALL,
        o => o,
    }
}

/// Whether a socket read or write failed because its deadline (a Rust timeout) passed: Go's
/// `i/o timeout`. Unix reports `EAGAIN`/`EWOULDBLOCK` for `SO_RCVTIMEO`, windows
/// `WSAETIMEDOUT`; errors without an OS code count when their kind says so.
pub fn is_deadline_error(e: &std::io::Error) -> bool {
    if !matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ) {
        return false;
    }
    match e.raw_os_error() {
        None => true,
        Some(n) => {
            let n = i64::from(n);
            if cfg!(windows) {
                n == 10060 || n == 10035
            } else {
                n == gosys::errno::consts::EAGAIN || n == gosys::errno::consts::EWOULDBLOCK
            }
        }
    }
}
