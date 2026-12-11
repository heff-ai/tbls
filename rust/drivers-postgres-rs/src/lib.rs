//! Rust port of tbls `drivers/postgres` (`postgres.go`) and `drivers/redshift`
//! (`redshift.go`): read a PostgreSQL (or Redshift) database's schema into a
//! [`schema_rs::Schema`] exactly as the Go driver does, over a pure-Rust port of the parts
//! of `github.com/lib/pq` v1.12.3 tbls uses ([`pq`]).
//!
//! ```no_run
//! use drivers_postgres_rs::Postgres;
//! let driver = Postgres::open(
//!     "dbname=testdb host=localhost password=pgpass port=55413 sslmode=disable user=postgres",
//! )?;
//! let mut s = schema_rs::Schema::new();
//! s.name = "testdb".to_string();
//! driver.analyze(&mut s)?;
//! print!("{}", String::from_utf8_lossy(&s.to_json_output(false)));
//! # Ok::<(), schema_rs::Error>(())
//! ```
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is exactly the Go `err.Error()`;
//! `Unsupported(reason)` is only returned where Go panics, after the panic was recorded with
//! `godiag::crash` (ADR-024: the front door prints Go's `panic:` line and exits 2), or when
//! another crate (`gohttp`, `gonet`, `gosys`) answers `Unsupported` itself.

#![deny(unsafe_code)]

/// The `ddl/` port (`rust/ddl-rs/src/port.rs`), compiled here rather than linked through the
/// ddl-rs bridge crate, whose generated FFI symbols would clash with other bridges in one binary.
#[path = "../../ddl-rs/src/port.rs"]
#[allow(dead_code)]
mod ddl;
mod goversion;
mod postgres;
pub mod pq;

pub use postgres::{Postgres, new_redshift};
pub use pq::conn::Conn;
pub use schema_rs::{Error, Result};

/// Go `drivers/redshift`.
pub mod redshift {
    /// Go `redshift.New(db)`: [`crate::Postgres`] with `EnableRsMode`.
    pub fn new(db: crate::Conn) -> crate::Postgres {
        crate::new_redshift(db)
    }
}
