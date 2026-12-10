//! Errors: the same type as `schema-rs` / `config-rs` (`Go(msg)` is exactly Go's
//! `err.Error()`, `Unsupported(reason)` asks the caller to fall back to the Go original).

pub use schema_rs::{Error, Result};
