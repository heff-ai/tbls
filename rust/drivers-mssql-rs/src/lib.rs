//! Rust port of tbls `drivers/mssql` (`mssql.go`): read a SQL Server database's schema into a
//! [`schema_rs::Schema`] exactly as the Go driver does, over a pure-Rust TDS client
//! ([`tds`]) that connects the way go-mssqldb v1.11.2 does, with TLS from rustls and the
//! pure-Rust RustCrypto provider.
//!
//! ```no_run
//! use drivers_mssql_rs::Mssql;
//! // The driver DSN dburl generates for ms://SA:pass@localhost:11433/testdb
//! let driver =
//!     Mssql::open("sqlserver://SA:pass@localhost:11433/testdb?database=testdb")?;
//! let mut s = schema_rs::Schema::new();
//! s.name = "testdb".to_string(); // datasource sets the name
//! driver.analyze(&mut s)?;
//! print!("{}", String::from_utf8_lossy(&s.to_json_output(false)));
//! # Ok::<(), schema_rs::Error>(())
//! ```
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is the Go `err.Error()` (exactly for the
//! common errors). `Unsupported` only carries a recorded Go crash (D7) or what `gonet` /
//! `gohttp` / `azidentity` answer that way.

#![forbid(unsafe_code)]

pub mod azuread;
mod cbt;
mod connect;
mod cp;
/// The `ddl/` port (`rust/ddl-rs/src/port.rs`), compiled here rather than linked through the
/// ddl-rs bridge crate, whose generated FFI symbols would clash with other bridges in one binary.
#[path = "../../ddl-rs/src/port.rs"]
mod ddl;
pub mod dsn;
mod goscan;
mod mssql;
mod ntlm;
mod queries;
pub mod tds;
mod tls;

pub use mssql::Mssql;
pub use schema_rs::{Error, Result};
pub use tds::{Conn, FedAuth, Negotiated, TokenProvider};

/// Go's view of the environment (`os.Getenv` after earlier `os.Setenv` calls).
pub type GoEnv = Box<dyn Fn(&str) -> Option<String>>;
