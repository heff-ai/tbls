//! Errors returned by the port.

use std::fmt;

/// An error from the datasource port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// An error the Go original returns too. `Display` is exactly Go's `err.Error()`.
    Go(String),
    /// Behavior this crate does not reproduce faithfully (the Go original would print a
    /// message this crate cannot reproduce, would panic, or needs the network). The
    /// caller must fall back to the Go original.
    Unsupported(String),
}

impl Error {
    pub(crate) fn go(msg: impl Into<String>) -> Self {
        Error::Go(msg.into())
    }

    pub(crate) fn unsupported(reason: impl Into<String>) -> Self {
        Error::Unsupported(reason.into())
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

impl From<schema_rs::Error> for Error {
    fn from(e: schema_rs::Error) -> Self {
        match e {
            schema_rs::Error::Go(m) => Error::Go(m),
            schema_rs::Error::Unsupported(r) => Error::Unsupported(r),
        }
    }
}

/// Result alias of this crate.
pub type Result<T> = std::result::Result<T, Error>;
