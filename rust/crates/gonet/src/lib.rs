//! Go's `net` package (Go 1.27.3 on Linux) for connection errors, in pure Rust.
//!
//! tbls prints the error a database driver's dial returns, so a port has to produce the same
//! text Go does: `dial tcp: lookup db on 10.0.0.2:53: no such host`,
//! `dial tcp: lookup db: Temporary failure in name resolution`,
//! `dial tcp 127.0.0.1:5432: connect: connection refused`, ... That text depends on how Go
//! resolves names and dials addresses, which this crate reproduces:
//!
//! - [`conf`]: which resolver Go uses (`conf.go`: the pure-Go one, or cgo's `getaddrinfo`),
//!   from `GODEBUG`, the environment, `/etc/resolv.conf` (`dnsconfig_unix.go`) and
//!   `/etc/nsswitch.conf` (`nss.go`), and the `/etc/hosts` lookup (`hosts.go`);
//! - [`dns`]: the pure-Go DNS client (`dnsclient_unix.go`) with the subset of
//!   `golang.org/x/net/dns/dnsmessage` it uses ([`dnsmsg`]), including `rotate`;
//! - [`cgo`]: Go's cgo resolver (`cgo_unix.go`): what Go makes of `getaddrinfo`'s results
//!   and `EAI_*` errors, and service-port lookups (`lookupPort`, `goLookupPort`);
//! - [`glibc`]: glibc 2.39's `getaddrinfo` reproduced without calling libc's resolver:
//!   `resolv.conf` with `LOCALDOMAIN`/`RES_OPTIONS`/`HOSTALIASES`, `host.conf`,
//!   `nsswitch.conf` actions, the `files` and `dns` modules (`res_send`'s UDP/TCP state
//!   machine, search lists, `errno`/`h_errno` mapping), modules `dlopen` cannot find, the
//!   `myhostname` and nss-mdns modules, RFC 3484 sorting with `/etc/gai.conf`, and
//!   `/etc/services`;
//! - [`addrselect`]: RFC 6724 destination address sorting (`addrselect.go`);
//! - [`dial`]: `net.Dialer.DialContext` for TCP (`dial.go`, `ipsock.go`): named ports,
//!   address list, primaries and fallbacks, `dialParallel`/`dialSerial`, `socket:` versus
//!   `connect:` errors (separate system calls), `net.OpError` texts;
//! - [`ip`]: `net.IP`/`netip.Addr` parsing and formatting; [`errno`]: `syscall.Errno` texts.
//!
//! Whatever this crate cannot reproduce exactly answers [`Error::Unsupported`] (the caller
//! then declines, and the Go original runs): NSS modules glibc would load other than
//! `myhostname` and nss-mdns (`resolve`, `sss`, `winbind`, `ldap`, ...), a running nscd,
//! `myhostname`'s `_outbound`, multipath default routes for `_gateway`, `host.conf` `trim`,
//! `resolv.conf` `no-aaaa` with an AAAA query, `gai.conf` prefixes without `/bits` (glibc
//! reads an uninitialized pointer), debug output (`GODEBUG=netdns=1`), IPv6 zones in a few
//! places, configuration files that are directories, and responses glibc would read past
//! their end.
//!
//! Proof: a differential run against Go 1.27.3 (a cgo-enabled `net` probe, like tbls, on
//! Ubuntu's glibc 2.39) with the same `/etc` files, host name, environment, NSS modules
//! (`LD_LIBRARY_PATH`), scripted DNS servers and a scripted avahi-daemon socket in
//! mount/UTS namespaces (`examples/probe.rs` is the Rust side): 1,146 dials and lookups
//! over 241 configurations against the reference build (pure-Go and cgo paths: every pure-Go
//! scenario again under `netdns=cgo`, glibc-only literals, `nsswitch.conf` actions and
//! missing modules, `host.conf`, `LOCALDOMAIN`/`RES_OPTIONS`/`HOSTALIASES`, resolv.conf
//! options, response quirks, `sortlist`/`gai.conf` sorting, named ports, `rotate`,
//! `myhostname` and the six nss-mdns modules), 1,141 identical, 5 declined, none different;
//! and 164 against a `netgo` build with `System::netgo`, all identical. Go races its A and
//! AAAA goroutines under `rotate`; there every outcome Go showed in 8 runs counts.
//! `tests/go_texts.rs` keeps Go's texts with given files and a local scripted server, so it
//! runs anywhere.

pub mod addrselect;
pub mod cgo;
pub mod conf;
pub mod dial;
pub mod dns;
pub mod dnsmsg;
pub mod errno;
pub mod glibc;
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
