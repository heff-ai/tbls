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
//! Errors are [`schema_rs::Error`]: `Go(msg)` is exactly the Go `err.Error()`. Nothing is
//! handed to the Go original: every path answers in Rust.
//!
//! The database is read by [`sqlite_catalog`], a pure-Rust reader of the SQLite file format
//! that answers the driver's statements like SQLite 3.54.1 (the SQLite of the Go build); no C
//! SQLite is linked.

#![forbid(unsafe_code)]

/// The `ddl/` port (`rust/ddl-rs/src/port.rs`), compiled here rather than linked through the
/// ddl-rs bridge crate, whose generated FFI symbols would clash with other bridges in one binary.
#[path = "../../ddl-rs/src/port.rs"]
mod ddl;
mod goscan;
mod open;
mod sqlite;
mod tz;
mod walappend;
mod write;

pub use schema_rs::{Error, Result};

/// `sqlite_version()` of the Go build (go-sqlite3 v1.14.53 bundles SQLite 3.54.1); it is
/// printed as `driver.database_version`.
pub const GO_SQLITE_VERSION: &str = sqlite_catalog::SQLITE_VERSION;
pub use sqlite::{Sqlite, shadow_tables};
