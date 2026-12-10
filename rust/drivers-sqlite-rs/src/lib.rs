//! Rust port of tbls `drivers/sqlite` (`sqlite.go`): read a SQLite database's schema into a
//! [`schema_rs::Schema`] exactly as the Go driver does.
//!
//! ```no_run
//! use drivers_sqlite_rs::Sqlite;
//! let driver = Sqlite::open("/path/to/db.sqlite3")?;
//! let mut s = schema_rs::Schema::new();
//! s.name = "db.sqlite3".to_string();
//! driver.analyze(&mut s)?;
//! print!("{}", String::from_utf8_lossy(&s.to_json_output(false)));
//! # Ok::<(), schema_rs::Error>(())
//! ```
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is exactly the Go `err.Error()`, and
//! `Unsupported(reason)` means the caller must fall back to the Go original.

#![forbid(unsafe_code)]

pub mod compat;

/// The `ddl/` port (`rust/ddl-rs/src/port.rs`), compiled here rather than linked through the
/// ddl-rs bridge crate, whose generated FFI symbols would clash with other bridges in one binary.
#[path = "../../ddl-rs/src/port.rs"]
mod ddl;
mod goscan;
mod sqlite;

pub use compat::{GO_COMPILE_OPTIONS, GO_SQLITE_VERSION, linked_sqlite};
pub use rusqlite;
pub use schema_rs::{Error, Result};
pub use sqlite::{Sqlite, shadow_tables};
