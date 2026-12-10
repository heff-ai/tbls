//! Rust port of tbls `drivers/snowflake` together with the parts of gosnowflake v2.4.0
//! (tbls' `go.mod`) that `database/sql` + tbls use: DSN parsing (`config`), login
//! (`auth`, `jwt`), the REST protocol with its retry loop (`rest`), query execution with
//! JSON and Arrow results and result chunks (`conn`, `arrow`), session close, telemetry
//! and heartbeat, gosnowflake's stderr logging (`log`), and `database/sql`'s pool (`db`).
//!
//! Errors are `schema_rs::Error`: `Go(text)` is exactly Go's `err.Error()`,
//! `Unsupported(reason)` marks behavior this port does not reproduce.

pub mod arrow;
pub mod auth;
pub mod config;
pub mod conn;
pub mod db;
pub mod env;
pub mod errors;
pub mod godur;
pub mod gojson;
pub mod gostrconv;
pub mod jwt;
pub mod log;
pub mod platform;
pub mod responses;
pub mod rest;
pub mod rng;
pub mod snowflake;
pub mod transport;
pub mod tz;

use std::sync::Arc;

pub use errors::{Error, Result};
pub use snowflake::Snowflake;
pub use transport::{GoHttp, HttpRequest, HttpResponse, PlainHttp, Transport, TransportError};

/// How a connection is made: the HTTP transport, the `PLATFORM` list (`None`: detected as
/// gosnowflake does), and where gosnowflake's log lines go.
///
/// `transport: None` builds gosnowflake's transport for every connection, as Go does
/// ([`transport::GoHttp`]: HTTP and HTTPS through `crates/gohttp`).
///
/// `skip_telemetry: true` never sends gosnowflake's client telemetry (`/telemetry/send`:
/// connection shape and parameters, `client_sql_exception`), even when the server enables
/// it (ADR-019; the tbls front door sets it). `false` (default) behaves as Go.
#[derive(Clone, Default)]
pub struct Options {
    pub transport: Option<Arc<dyn Transport>>,
    pub platforms: Option<Vec<String>>,
    pub logger: log::Logger,
    pub skip_telemetry: bool,
}

/// `datasource.Analyze` for a Snowflake DSN after `datasource_rs::analyze` returned an
/// `Analysis::Sql` of kind `Snowflake`: open + ping, analyze, close.
pub fn analyze_target(t: &datasource_rs::SqlTarget) -> Result<schema_rs::Schema> {
    let mut s = schema_rs::Schema::new();
    s.name.clone_from(&t.schema_name);
    Snowflake::open_target(t)?.analyze(&mut s)?;
    Ok(s)
}
