//! Go's TLS, X.509 and HTTP client (Go 1.27.3 on Linux) in pure Rust, with Go's error texts.
//!
//! See the crate README for the API other crates code against, the proof and what is
//! declined with [`Error::Unsupported`].

pub mod h2;
pub mod http;
pub mod kx;
pub mod ocsp;
pub mod pem;
pub mod proxy;
pub mod tls;
pub mod url;
pub mod x509;

pub mod gotime;
mod verify;
#[cfg(windows)]
mod winverify;

/// The outcome of an operation that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Go returns an error whose `Error()` text is this, exactly.
    Go(String),
    /// Go's behavior here is not reproduced (the caller should decline).
    Unsupported(String),
}

impl Error {
    pub(crate) fn go(msg: impl Into<String>) -> Self {
        Error::Go(msg.into())
    }

    pub(crate) fn unsupported(reason: impl Into<String>) -> Self {
        Error::Unsupported(reason.into())
    }

    /// Whether this is [`Error::Unsupported`].
    pub fn is_unsupported(&self) -> bool {
        matches!(self, Error::Unsupported(_))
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
            Error::Unsupported(s) => write!(f, "unsupported: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<gonet::Error> for Error {
    fn from(e: gonet::Error) -> Error {
        match e {
            gonet::Error::Go(s) => Error::Go(s),
            gonet::Error::Unsupported(s) => Error::Unsupported(s),
        }
    }
}

/// Result with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn unsupported(s: impl Into<String>) -> Error {
    Error::Unsupported(s.into())
}

/// `GODEBUG` is ignored (D6: Go runtime knobs; the port behaves as Go with `GODEBUG`
/// unset: `http2client`, `http2debug`, `tlsmlkem`, `tlssecpmlkem`, ... have no effect). The
/// one setting still read is `fips140=on|only`, a security policy the user asked for: it is
/// declined rather than silently ignored (TLS must never be weaker than asked; see
/// DECISIONS.md, D6). `internal/godebug` parsing: `k=v` pairs separated by commas, the last
/// setting wins, names match exactly, `#` starts a bisect pattern.
pub(crate) fn godebug_fips140() -> Option<String> {
    let env = std::env::var_os("GODEBUG")?;
    let env = env.to_string_lossy();
    env.split(',').rev().find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == "fips140").then(|| v.split('#').next().unwrap_or_default().to_string())
    })
}
