//! The parts of `github.com/lib/pq` v1.12.3 (and of Go's `database/sql`) that tbls'
//! PostgreSQL driver relies on: DSN parsing (`connector.go`), connecting (`conn.go`
//! `Connector.open`, `ssl`, `startup`, `auth`), the simple and extended query protocols with
//! text-format results, error texts (`error.go`), and `pq.Array` scanning (`array.go`).
//!
//! Written on `std::net` (no async runtime); only the SCRAM-SHA-256 client and the MD5
//! password hash come from the pure-Rust `postgres-protocol` crate.

pub mod array;
pub mod config;
pub mod conn;
pub mod netip;
pub mod scan;
pub mod scram;
pub(crate) mod ssl;
pub(crate) mod strconv;

use schema_rs::{Error, Result};

/// Go `%q` of a string.
pub(crate) fn quote(s: &str) -> Result<String> {
    datasource_rs::goquote::go_quote(s).map_err(|e| Error::Unsupported(format!("go quote: {e}")))
}

pub(crate) fn unsupported(reason: impl Into<String>) -> Error {
    Error::Unsupported(reason.into())
}

pub(crate) fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}
