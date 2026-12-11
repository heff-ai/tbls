//! Rust port of tbls `drivers/mysql` (`mysql.go`) and `drivers/mariadb` (`mariadb.go`): read a
//! MySQL or MariaDB database's schema into a [`schema_rs::Schema`] exactly as the Go driver
//! does, over a pure-Rust implementation of the MySQL client protocol ([`proto`]) that
//! connects the way go-sql-driver/mysql v1.10.1 does.
//!
//! ```no_run
//! use drivers_mysql_rs::{Mysql, Options};
//! // The driver DSN dburl generates for my://root:mypass@localhost:33308/testdb
//! let driver = Mysql::open("root:mypass@tcp(localhost:33308)/testdb", Options::default())?;
//! let mut s = schema_rs::Schema::new();
//! s.name = "testdb".to_string(); // datasource sets the name
//! driver.analyze(&mut s)?;
//! print!("{}", String::from_utf8_lossy(&s.to_json_output(false)));
//! # Ok::<(), schema_rs::Error>(())
//! ```
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is exactly the Go `err.Error()`;
//! `Unsupported(reason)` is only returned where Go panics, after the panic was recorded with
//! `godiag::crash` (ADR-024: the front door prints Go's `panic:` line and exits 2), or when
//! another crate (`gohttp`, `gonet`, `gosys`) answers `Unsupported` itself.

#![forbid(unsafe_code)]

mod auth;
mod collations;
/// The `ddl/` port (`rust/ddl-rs/src/port.rs`), compiled here rather than linked through the
/// ddl-rs bridge crate, whose generated FFI symbols would clash with other bridges in one binary.
#[path = "../../ddl-rs/src/port.rs"]
mod ddl;
pub mod dsn;
mod gobytes;
mod golog;
mod goscan;
mod goversion;
mod mysql;
pub mod proto;
mod queries;
pub mod tls;
mod unixsock;

pub use mysql::{Mysql, Options, Support, support};
pub use proto::Conn;
pub use schema_rs::{Error, Result};
pub use tls::register_dsn_tls;
