//! Rust port of tbls' DSN layer: `datasource/` (dispatch, `json://`, external drivers,
//! DSN preparation), `internal/dburlscheme` (scheme registrations) and the parts of
//! `github.com/xo/dburl` v0.58.0 and Go's `net/url` that tbls relies on.
//!
//! Database drivers are not ported here: [`analyze`] returns the [`DriverKind`] and the
//! driver DSN / connection parameters ([`Analysis`]), or the loaded schema for
//! `json://`. Anything not reproduced faithfully returns [`Error::Unsupported`] so the
//! caller can fall back to the Go original.

pub mod datasource;
pub mod dburl;
pub mod error;
pub mod gocase;
pub mod gopath;
pub mod goquote;
pub mod netip;
pub mod neturl;

pub use datasource::{
    Analysis, DriverKind, Dsn, MysqlTlsRegister, SqlTarget, Tls, analyze, analyze_json,
    analyze_json_string, analyze_json_string_or_file, analyze_with_ext_driver,
    analyze_with_mysql_tls, analyze_with_path, decode_ext_driver_output, go_exit_status_message,
    prepare_azuresql_url, read_go_file_at,
};
pub use dburl::{DbUrl, Parsed};
pub use error::{Error, Result};
