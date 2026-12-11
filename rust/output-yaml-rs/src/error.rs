//! Errors: the same type as `schema-rs` / `config-rs` (`Go(msg)` is exactly Go's
//! `err.Error()`; `Unsupported` only carries a recorded Go crash, D7).

pub use schema_rs::{Error, Result};
