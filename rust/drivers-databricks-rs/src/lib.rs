//! Rust port of tbls `drivers/databricks` and `datasource/databricks.go`: read a Databricks
//! Unity Catalog catalog (or one schema of it) into a [`schema_rs::Schema`] exactly as the
//! Go driver does, over pure-Rust ports of the parts of
//! `github.com/databricks/databricks-sql-go` v1.19.0 (TCLIService Thrift binary protocol
//! over HTTP, Arrow IPC results, CloudFetch, PAT and OAuth M2M) and
//! `github.com/databricks/databricks-sdk-go` v0.199.0 (`Tables.Get` for nested types) it
//! uses, and of Go's `database/sql` pool.
//!
//! ```no_run
//! let url = "databricks://dbc-1.cloud.databricks.com:443/sql/1.0/warehouses/abc?catalog=main&schema=default&token=dapi123";
//! let a = datasource_rs::analyze(&datasource_rs::Dsn::new(url)).map_err(drivers_databricks_rs::from_datasource)?;
//! let target = drivers_databricks_rs::Target::from_analysis(&a).expect("databricks:// URL");
//! let s = drivers_databricks_rs::analyze_databricks(&target)?;
//! print!("{}", String::from_utf8_lossy(&s.to_json_output(false)));
//! # Ok::<(), schema_rs::Error>(())
//! ```
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is the Go `err.Error()`. `Unsupported` is
//! only returned where Go panics (the panic is recorded with `godiag::crash`, the front door
//! prints Go's `panic:` line and exits 2); nothing is left to the Go original.

#![forbid(unsafe_code)]

pub mod arrow;
pub mod clitoken;
pub mod driver;
pub mod env;
pub mod gojson;
pub mod google;
pub mod goutil;
pub mod govalue;
pub mod queries;
pub mod sdk;
pub mod sdkauth;
pub mod sdkcfg;
pub mod sqldb;
pub mod sqlgo;
pub mod thrift;
pub mod transport;
pub mod u2m;
mod u2m_html;
pub mod zlog;

use std::sync::Arc;

pub use driver::{Databricks, TablesApi};
pub use env::{ClientKind, Env, HttpRequest, HttpResponse, SystemEnv, TransportError};
pub use schema_rs::{Error, Result, Schema};
pub use sqlgo::TelemetryPolicy;

/// What `datasource.AnalyzeDatabricks` derives from a `databricks://` URL (the fields of
/// `datasource_rs::Analysis::Databricks`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `https://<u.Host>`.
    pub workspace_url: String,
    /// The databricks-sql-go DSN (`buildDatabricksDSN`).
    pub dsn: String,
    pub catalog: String,
    pub schema: String,
    pub token: String,
    pub client_id: String,
    pub client_secret: String,
    /// `s.Name` before Analyze (`catalog` or `catalog.schema`).
    pub schema_name: String,
}

impl Target {
    /// From `datasource_rs::Analysis::Databricks`.
    pub fn from_analysis(a: &datasource_rs::Analysis) -> Option<Target> {
        match a {
            datasource_rs::Analysis::Databricks {
                workspace_url,
                dsn,
                catalog,
                schema,
                token,
                client_id,
                client_secret,
                schema_name,
            } => Some(Target {
                workspace_url: workspace_url.clone(),
                dsn: dsn.clone(),
                catalog: catalog.clone(),
                schema: schema.clone(),
                token: token.clone(),
                client_id: client_id.clone(),
                client_secret: client_secret.clone(),
                schema_name: schema_name.clone(),
            }),
            _ => None,
        }
    }
}

/// Options that are not part of the Go behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// What to do when the server enables databricks-sql-go usage telemetry.
    pub telemetry: TelemetryPolicy,
}

/// A `datasource_rs::Error` as a `schema_rs::Error`.
pub fn from_datasource(e: datasource_rs::Error) -> Error {
    ds_err(e)
}

pub(crate) fn ds_err(e: datasource_rs::Error) -> Error {
    match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(m) => {
            if godiag::crash::raised() {
                Error::Unsupported(m)
            } else {
                Error::Go(m)
            }
        }
    }
}

/// `datasource.AnalyzeDatabricks` with the real environment.
pub fn analyze_databricks(t: &Target) -> Result<Schema> {
    analyze_databricks_with(t, Arc::new(SystemEnv), Options::default())
}

/// `sdkTablesAPIClient`.
struct SdkTables {
    client: sdk::WorkspaceClient,
}

impl TablesApi for SdkTables {
    fn get_table(&mut self, catalog: &str, schema: &str, table: &str) -> Result<sdk::TableInfo> {
        let full = format!("{catalog}.{schema}.{table}");
        self.client.get_table(&full).map_err(|e| match e {
            Error::Go(m) => Error::Go(format!("failed to get table info: {m}")),
            u => u,
        })
    }
}

/// `datasource.AnalyzeDatabricks` in a given environment.
pub fn analyze_databricks_with(t: &Target, env: Arc<dyn Env>, opts: Options) -> Result<Schema> {
    // logger.Logger's level (the package init read DATABRICKS_LOG_LEVEL).
    if !zlog::is_captured() {
        zlog::configure(
            env.getenv("DATABRICKS_LOG_LEVEL")
                .as_deref()
                .map(str::as_bytes),
        );
    }
    zlog::set_ctx("", "");
    let mut s = Schema::new();
    s.name = t.schema_name.clone();
    let creds = if !t.token.is_empty() {
        sdk::SdkCredentials::Pat(t.token.clone())
    } else {
        sdk::SdkCredentials::M2m {
            client_id: t.client_id.clone(),
            client_secret: t.client_secret.clone(),
        }
    };
    let client = match sdk::WorkspaceClient::new(env.clone(), &t.workspace_url, creds) {
        Ok(c) => c,
        Err(Error::Go(m)) => {
            return Err(Error::Go(format!(
                "failed to create Databricks workspace client: {m}"
            )));
        }
        Err(e) => return Err(e),
    };
    // sql.Open("databricks", dsn): OpenConnector parses the DSN.
    let cfg = sqlgo::parse_dsn(&t.dsn)?;
    let connector = sqlgo::Connector::new(cfg, env, opts.telemetry)?;
    let mut api = SdkTables { client };
    let mut d = Databricks {
        db: sqldb::Db::new(connector),
        api: &mut api,
        explicit_schema: !t.schema.is_empty(),
    };
    let r = d.analyze(&mut s);
    let c = d.db.close();
    r?;
    c?;
    Ok(s)
}
