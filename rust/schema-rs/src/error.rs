//! Errors returned by the port.

use std::fmt;

/// An error from the schema port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// An error the Go original returns too. `Display` is exactly Go's `err.Error()`.
    Go(String),
    /// The Go original dies here (a panic or fatal error, recorded with `godiag::crash`:
    /// the front door prints Go's first line and exits 2, D7). schema-rs produces it only
    /// for such crashes; other crates still use it for their own stops (the app lift
    /// renames it).
    Unsupported(String),
}

impl Error {
    pub(crate) fn go(msg: impl Into<String>) -> Self {
        Error::Go(msg.into())
    }

    pub(crate) fn unsupported(reason: impl Into<String>) -> Self {
        Error::Unsupported(reason.into())
    }

    /// Wrap like Go's `fmt.Errorf("<prefix>: %w", err)`. `Unsupported` stays unsupported.
    pub(crate) fn wrap(self, prefix: &str) -> Self {
        match self {
            Error::Go(m) => Error::Go(format!("{prefix}: {m}")),
            u @ Error::Unsupported(_) => u,
        }
    }

    /// True for [`Error::Unsupported`].
    pub fn is_unsupported(&self) -> bool {
        matches!(self, Error::Unsupported(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Go(m) => f.write_str(m),
            Error::Unsupported(r) => write!(f, "unsupported: {r}"),
        }
    }
}

impl std::error::Error for Error {}

/// Result alias of this crate.
pub type Result<T> = std::result::Result<T, Error>;
