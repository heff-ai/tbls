//! Go's TLS, X.509 and HTTP client (Go 1.27.3 on Linux) in pure Rust, with Go's error texts.
//!
//! See the crate README for the API other crates code against and the proof. Nothing in
//! this crate returns [`Error::Internal`] (W12 pre-lift audit); the variant stays for
//! the callers' matches.

pub mod h2;
pub mod http;
pub mod kx;
pub mod ocsp;
pub mod pem;
pub mod proxy;
pub mod tls;
pub mod url;
pub mod x509;

mod constraints;
#[cfg(target_os = "macos")]
mod darwinverify;
mod goasn1;
pub mod gotime;
mod policies;
mod verify;
#[cfg(windows)]
mod winverify;

/// The outcome of an operation that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Go returns an error whose `Error()` text is this, exactly.
    Go(String),
    /// A port bug: not produced by this crate (kept for the callers' matches; gonet's
    /// variant, which is never produced either, converts to it). Never a fallback.
    Internal(String),
}

impl Error {
    pub(crate) fn go(msg: impl Into<String>) -> Self {
        Error::Go(msg.into())
    }

    /// Whether this is [`Error::Internal`].
    pub fn is_internal(&self) -> bool {
        matches!(self, Error::Internal(_))
    }

    /// Prefixes a Go text (`prefix + text`); an unsupported error is kept as is.
    pub fn wrap(self, prefix: &str) -> Error {
        match self {
            Error::Go(s) => Error::Go(format!("{prefix}{s}")),
            u => u,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Go(s) => f.write_str(s),
            Error::Internal(s) => write!(f, "internal error: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<gonet::Error> for Error {
    fn from(e: gonet::Error) -> Error {
        match e {
            gonet::Error::Go(s) => Error::Go(s),
            gonet::Error::Internal(s) => Error::Internal(s),
        }
    }
}

/// Result with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// `GODEBUG` is ignored (D6: Go runtime knobs; the port behaves as Go with `GODEBUG`
/// unset: `http2client`, `http2debug`, `tlsmlkem`, `tlssecpmlkem`, ... have no effect). The
/// one setting still read is `fips140`, a security policy (ADR-027 option a): in FIPS 140-3
/// mode the TLS client offers exactly Go's FIPS-approved set (no X25519, AES-GCM suites
/// only), so TLS is never weaker than asked.
///
/// True when `GODEBUG` turns FIPS 140-3 mode on as `crypto/internal/fips140`'s `init` does:
/// `on`, `only` and `debug` all set `fips140.Enabled` (`debug` also prints self-test lines).
/// Other values (`off`, empty, unknown: Go panics at start-up) leave it off here.
pub fn fips140_enabled() -> bool {
    std::env::var_os("GODEBUG")
        .is_some_and(|env| fips140_mode_of(&env.to_string_lossy()).is_some_and(fips140_on))
}

/// The `fips140` mode `GODEBUG` selects (`on`, `only` or `debug`), `None` when FIPS 140-3
/// mode is off: for drivers that apply Go's FIPS rules themselves.
pub fn fips140_mode() -> Option<String> {
    let env = std::env::var_os("GODEBUG")?;
    let env = env.to_string_lossy();
    fips140_mode_of(&env)
        .filter(|v| fips140_on(v))
        .map(str::to_string)
}

/// The `fips140` value of a `GODEBUG` string, as `internal/godebug` parses it: `k=v` pairs
/// separated by commas, the last setting wins, the name is everything before the first
/// `=` and matches exactly, `#` starts a bisect pattern.
pub(crate) fn fips140_mode_of(godebug: &str) -> Option<&str> {
    godebug.split(',').rev().find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == "fips140").then(|| v.split('#').next().unwrap_or_default())
    })
}

/// `fips140.Enabled` for a `fips140` value (`crypto/internal/fips140`'s `init`).
pub(crate) fn fips140_on(v: &str) -> bool {
    matches!(v, "on" | "only" | "debug")
}

#[cfg(test)]
mod fips140_tests {
    use super::{fips140_mode_of, fips140_on};

    /// `GODEBUG` strings and whether Go 1.27.3 runs in FIPS 140-3 mode under them (checked
    /// with the release build: `on`, `only` and `debug` enable it, `debug` also prints the
    /// self-test lines; an unknown value panics at start-up, which the port ignores, D6).
    #[test]
    fn godebug_fips140_parsing() {
        for (godebug, on) in [
            ("fips140=on", true),
            ("fips140=only", true),
            ("fips140=debug", true),
            ("fips140=off", false),
            ("fips140=", false),
            ("fips140=bogus", false),
            ("fips140=ON", false),
            ("netdns=go,fips140=on", true),
            ("fips140=on,netdns=go", true),
            ("fips140=on,fips140=off", false),
            ("fips140=off,fips140=debug", true),
            ("fips140=on,fips140=", false),
            ("fips140=on#y", true),
            ("fips140=only=x", false),
            (" fips140=on", false),
            ("xfips140=on", false),
            ("", false),
        ] {
            assert_eq!(
                fips140_mode_of(godebug).is_some_and(fips140_on),
                on,
                "GODEBUG={godebug:?}"
            );
        }
    }
}
