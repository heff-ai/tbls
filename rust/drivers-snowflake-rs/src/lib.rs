//! Rust port of tbls `drivers/snowflake` together with the parts of gosnowflake v2.4.0
//! (tbls' `go.mod`) that `database/sql` + tbls use: DSN parsing (`config`), login
//! (`auth`, `jwt`), the REST protocol with its retry loop (`rest`), query execution with
//! JSON and Arrow results and result chunks (`conn`, `arrow`), session close and
//! heartbeat, gosnowflake's stderr logging (`log`), and `database/sql`'s pool (`db`).
//!
//! ADR-019: no client telemetry (`/telemetry/send`) and no cloud platform detection; see
//! [`conn`].
//!
//! Errors are `schema_rs::Error`: `Go(text)` is exactly Go's `err.Error()` (or, for a
//! state shown unreachable, `internal error: snowflake driver: ...`). `Unsupported` carries
//! a Go crash (D7: the panic's first line, from `godiag`) or a decline passed through from
//! a shared crate (gohttp, gonet, goexec, awscore, datasource-rs); this crate declines
//! nothing itself.

pub mod arrow;
pub mod auth;
pub mod browser;
pub mod config;
pub mod conn;
pub mod convert;
pub mod credcache;
pub mod crl;
pub mod db;
pub mod diagnosis;
pub mod easylog;
pub mod env;
pub mod errors;
pub mod extbrowser;
pub mod godur;
pub mod gofmt;
pub mod gojson;
pub mod gostrconv;
pub mod gotime;
pub mod htmlentity;
pub mod jwt;
pub mod keyring;
pub mod log;
pub mod oauth;
pub mod ocsp;
pub mod okta;
pub mod responses;
pub mod rest;
pub mod rng;
pub mod snowflake;
pub mod transport;
pub mod tz;
pub mod wif;

use std::sync::Arc;

pub use errors::{Error, Result};
pub use snowflake::Snowflake;
pub use transport::{GoHttp, HttpRequest, HttpResponse, PlainHttp, Transport, TransportError};

/// How a connection is made: the HTTP transport and where gosnowflake's log lines go.
///
/// `transport: None` builds gosnowflake's transport for every connection, as Go does
/// ([`transport::GoHttp`]: HTTP and HTTPS through `crates/gohttp`).
#[derive(Clone, Default)]
pub struct Options {
    pub transport: Option<Arc<dyn Transport>>,
    pub logger: log::Logger,
}

/// `datasource.Analyze` for a Snowflake DSN after `datasource_rs::analyze` returned an
/// `Analysis::Sql` of kind `Snowflake`: open + ping, analyze, close.
pub fn analyze_target(t: &datasource_rs::SqlTarget) -> Result<schema_rs::Schema> {
    let mut s = schema_rs::Schema::new();
    s.name.clone_from(&t.schema_name);
    Snowflake::open_target(t)?.analyze(&mut s)?;
    Ok(s)
}
