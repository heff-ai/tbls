//! Rust port of tbls `drivers/clickhouse` (`clickhouse.go`): read a ClickHouse database's
//! schema into a [`schema_rs::Schema`] exactly as the Go driver does, over a pure-Rust port
//! of the parts of clickhouse-go v2.51.0's native TCP protocol it uses.
//!
//! ```no_run
//! use drivers_clickhouse_rs::ClickHouse;
//! let driver = ClickHouse::open("clickhouse://default@localhost:9000/testdb")?;
//! let mut s = schema_rs::Schema::new();
//! s.name = "testdb".to_string();
//! driver.analyze(&mut s)?;
//! print!("{}", String::from_utf8_lossy(&s.to_json_output(false)));
//! # Ok::<(), schema_rs::Error>(())
//! ```
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is the Go `err.Error()` (exactly for the
//! common errors; for obscure wire-level failures a text in Go's form). `Unsupported` only
//! passes on what `gohttp` / `gonet` answer that way (a recorded Go crash, or TLS 1.0/1.1).

#![forbid(unsafe_code)]

mod bind;
mod clickhouse;
mod column;
mod compress;
pub mod dsn;
mod gostrconv;
pub mod http;
pub mod native;
mod slog;
mod wire;

pub use clickhouse::{ClickHouse, Transport, connect};
pub use native::Conn;
pub use schema_rs::{Error, Result};
