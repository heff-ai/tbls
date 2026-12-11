//! Errors: the same type as `schema-rs` (`Error::Go(msg)` displays exactly Go's
//! `err.Error()`; `Error::Unsupported(reason)` means "fall back to the Go original").

pub use schema_rs::{Error, Result};

/// An error the Go original returns too, with Go's exact message.
pub(crate) fn go_err(msg: impl Into<String>) -> Error {
    let msg = msg.into();
    // DEBUG=1: where the error was raised (ADR-025; a no-op otherwise).
    godiag::debug::raised(&msg);
    Error::Go(msg)
}

/// Behavior this crate does not reproduce.
pub(crate) fn unsupported(reason: impl Into<String>) -> Error {
    Error::Unsupported(reason.into())
}

/// Go `fmt.Errorf("<prefix>: %w", err)`; `Unsupported` stays unsupported.
pub(crate) trait Wrap {
    fn wrap_prefix(self, prefix: &str) -> Error;
}

impl Wrap for Error {
    fn wrap_prefix(self, prefix: &str) -> Error {
        match self {
            Error::Go(m) => Error::Go(format!("{prefix}: {m}")),
            u => u,
        }
    }
}
