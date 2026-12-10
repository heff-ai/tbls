//! Go's `net` package (Go 1.27.3 on Linux) for connection errors, in pure Rust.
//!
//! tbls prints the error a database driver's dial returns, so a port has to produce the same
//! text Go does: `dial tcp: lookup db on 10.0.0.2:53: no such host`,
//! `dial tcp 127.0.0.1:5432: connect: connection refused`, ... That text depends on how Go
//! resolves names and dials addresses, which this crate reproduces:
//!
//! - [`conf`]: which resolver Go uses (`conf.go`: the pure-Go one, or cgo's `getaddrinfo`,
//!   which this crate does not reproduce), from `GODEBUG`, the environment,
//!   `/etc/resolv.conf` (`dnsconfig_unix.go`) and `/etc/nsswitch.conf` (`nss.go`), and the
//!   `/etc/hosts` lookup (`hosts.go`);
//! - [`dns`]: the pure-Go DNS client (`dnsclient_unix.go`) with the subset of
//!   `golang.org/x/net/dns/dnsmessage` it uses ([`dnsmsg`]);
//! - [`addrselect`]: RFC 6724 destination address sorting (`addrselect.go`);
//! - [`dial`]: `net.Dialer.DialContext` for TCP (`dial.go`, `ipsock.go`): address list,
//!   primaries and fallbacks, `dialParallel`/`dialSerial`, `net.OpError` texts;
//! - [`ip`]: `net.IP`/`netip.Addr` parsing and formatting; [`errno`]: `syscall.Errno` texts.
//!
//! Whatever this crate cannot reproduce exactly answers [`Error::Unsupported`] (the caller
//! then declines, and the Go original runs): the cgo resolver, named ports, IPv6 zones,
//! `rotate` with several name servers, debug output (`GODEBUG=netdns=1`), ...
//!
//! Proof: a differential run against Go 1.27.3 (a cgo-enabled `net` probe, like tbls)
//! with the same `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, host name,
//! environment and scripted DNS servers in mount/UTS namespaces (`examples/probe.rs` is
//! the Rust side): 189 dials and lookups over 66 configurations (rcodes, lame referrals,
//! EDNS, truncation and TCP, timeouts, search lists, ndots, hosts entries, nsswitch
//! orders, address forms, dual-stack and multi-address dials), 180 identical and 9
//! declined, none different. `tests/go_texts.rs` keeps Go's texts with given files and a
//! local scripted server, so it runs anywhere.

pub mod addrselect;
pub mod conf;
pub mod dial;
pub mod dns;
pub mod dnsmsg;
pub mod errno;
pub mod ip;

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

pub(crate) fn unsupported(s: impl Into<String>) -> Error {
    Error::Unsupported(s.into())
}
