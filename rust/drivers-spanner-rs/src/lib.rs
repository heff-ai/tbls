//! Rust port of tbls `drivers/spanner` (`spanner.go`) with the Spanner part of
//! `datasource/gcp.go` (`AnalyzeSpanner`, `NewSpannerClient`) and the parts of
//! `cloud.google.com/go/spanner` v1.96.1 they use: a multiplexed session (`CreateSession`)
//! and five `Single().Query` calls (`ExecuteStreamingSql`), spoken as gRPC over the pure-Rust
//! HTTP/2 client of `crates/gohttp`, with hand-written protobuf.
//!
//! ```no_run
//! // Analysis::Spanner { db, env, .. } from datasource-rs
//! let s = drivers_spanner_rs::analyze_spanner(
//!     "projects/p/instances/i/databases/d",
//!     &[],
//! )?;
//! print!("{}", String::from_utf8_lossy(&s.to_json_output(false)));
//! # Ok::<(), schema_rs::Error>(())
//! ```
//!
//! Errors are [`schema_rs::Error`]: `Go(msg)` is exactly the Go `err.Error()` (the
//! 16-hex-digit `randIDForProcess` inside a `requestID` is random per process, as in Go), and
//! `Unsupported(first_line)` is a recorded Go crash (ADR-024: the front door prints Go's
//! first panic line and exits 2); nothing declines to Go.

#![forbid(unsafe_code)]

pub mod client;
pub mod env;
pub mod goerr;
pub mod grpc;
pub mod grpclog;
pub mod isprint;
pub mod logging;
pub mod pb;
pub mod proto;
pub mod rows;
pub mod spanner;

use std::sync::Arc;

pub use schema_rs::{Error, Result};

use crate::client::{Client, PerRpcAuth};
use crate::grpc::{Endpoint, H2Transport, Transport};

/// `validDBPattern`.
pub fn valid_database_name(db: &str) -> bool {
    let Some(rest) = db.strip_prefix("projects/") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    matches!(
        parts.as_slice(),
        [p, "instances", i, "databases", d] if !p.is_empty() && !i.is_empty() && !d.is_empty()
    )
}

/// `validDatabaseName`'s error.
pub fn invalid_database_name_error(db: &str) -> Result<Error> {
    Ok(Error::Go(format!(
        "database name {} should conform to pattern {}",
        goerr::quote(db.as_bytes())?,
        goerr::quote(
            br"^projects/(?P<project>[^/]+)/instances/(?P<instance>[^/]+)/databases/(?P<database>[^/]+)$"
        )?
    )))
}

/// Analyzes with an explicit transport, credentials and request-id process value (the seam
/// the tests drive). `s.name` is set to `db` first, as `AnalyzeSpanner` does.
pub fn analyze_with(
    db: &str,
    config: client::Config,
    transport: &mut dyn Transport,
    auth: Option<&dyn PerRpcAuth>,
    rand_id: String,
) -> Result<schema_rs::Schema> {
    let mut s = schema_rs::Schema::new();
    s.name = db.to_string();
    let mut c = Client::new(db, config, transport, auth, rand_id);
    spanner::analyze(&mut c, &mut s)?;
    Ok(s)
}

/// `datasource.AnalyzeSpanner` for `Analysis::Spanner { db, env, .. }` of datasource-rs:
/// `env` holds what Go `os.Setenv`s from the DSN (`GOOGLE_APPLICATION_CREDENTIALS`); it is
/// overlaid on the process environment.
pub fn analyze_spanner(db: &str, env: &[(String, String)]) -> Result<schema_rs::Schema> {
    let penv = gcpauth::ProcessEnv {
        overlay: env.to_vec(),
    };
    let ctx = gcpauth::Ctx {
        http: Arc::new(gcpauth::gohttp_transport::GoHttpTransport::new()),
        env: Arc::new(penv),
        clock: Arc::new(gcpauth::SystemClock),
        process: process_state(),
    };
    analyze_spanner_ctx(db, &ctx)
}

/// The process state of the auth libraries. Where `time.Local` comes from Go's embedded
/// tzdata (a `TZ` zone the system does not have) or an invalid `TZ` (Go: UTC), log-line times
/// are formatted with `tbls_expr::gotime` (Go's `initLocal` with `timetzdata`).
fn process_state() -> Arc<gcpauth::ProcessState> {
    if gcpauth::internallog::local_zone_supported() {
        return gcpauth::ProcessState::global();
    }
    static STATE: std::sync::OnceLock<Arc<gcpauth::ProcessState>> = std::sync::OnceLock::new();
    STATE
        .get_or_init(|| {
            let mut p = gcpauth::ProcessState::new();
            p.log_time = Arc::new(|| {
                use tbls_expr::gotime;
                let tz = std::env::var_os("TZ").map(|v| v.to_string_lossy().into_owned());
                let loc = Arc::new(gotime::local_for_tz(tz.as_deref()));
                String::from_utf8_lossy(
                    &gotime::now().in_(loc).format(b"2006-01-02T15:04:05Z07:00"),
                )
                .into_owned()
            });
            Arc::new(p)
        })
        .clone()
}

/// [`analyze_spanner`] with an explicit gcpauth context.
pub fn analyze_spanner_ctx(db: &str, ctx: &gcpauth::Ctx) -> Result<schema_rs::Schema> {
    let e = env::Settings::from_env(ctx.env.as_ref())?;
    let auth = if valid_database_name(db) {
        gcpauth::client_auth(gcpauth::Service::Spanner, ctx)?
    } else {
        // gcp.go builds GOOGLE_APPLICATION_CREDENTIALS_JSON credentials and the
        // impersonation token source before `cloudspanner.NewClient` validates the name;
        // credential detection comes after it. With the emulator variable forced, gcpauth
        // runs exactly the steps before NewClient.
        let forced = gcpauth::Ctx {
            env: Arc::new(env::Forced {
                inner: ctx.env.clone(),
                key: "SPANNER_EMULATOR_HOST",
                value: "forced-by-drivers-spanner-rs",
            }),
            ..ctx.clone()
        };
        gcpauth::client_auth(gcpauth::Service::Spanner, &forced)?;
        return Err(invalid_database_name_error(db)?);
    };
    let endpoint = match &auth.transport_plan().direct_path {
        // DirectPath: grpc-go's google-c2p channel with google_default credentials.
        Some(dp) => Endpoint::DirectPath(Box::new(grpc::DirectPath::new(dp.clone(), auth.ctx()))),
        None => e.endpoint_with(Some(auth.transport_plan()), Some(auth.ctx().env.clone()))?,
    };
    let rand_id = client::rand_id_for_process()?;
    let mut transport = H2Transport::with_log(endpoint, e.grpc_log);
    let per_rpc: Option<&dyn PerRpcAuth> = if auth.is_no_auth() { None } else { Some(&auth) };
    // GOOGLE_SDK_GO_LOGGING_LEVEL: grpctransport's dial with credentials warns that
    // DirectPath is off (once per process), then the client logs its RPCs.
    let log = gcpauth::internallog::logger(ctx);
    // GOOGLE_SDK_GO_EXPERIMENTAL_LOGGING=true: gax's `gcp.client.request` warning when
    // CreateSession fails for good (`logging::gax_actionable`).
    if per_rpc.is_some() {
        logging::directpath_warning_once(&log, gcpauth::spanner_direct_path(auth.ctx()).1);
    }
    // grpc-go creates the client's four channels in NewClient.
    transport.channels.start();
    if let Some(o) = e.log_client_options {
        // After newSessionManager, before the session's CreateSession (started there in a
        // goroutine; the options line comes first).
        let project = db
            .strip_prefix("projects/")
            .and_then(|r| r.split('/').next())
            .unwrap_or("");
        let line = logging::client_options_line(&(ctx.process.log_time)(), project, o);
        ctx.process.log_sink.write(line.as_bytes());
    }
    let mut s = schema_rs::Schema::new();
    s.name = db.to_string();
    let mut c = Client::new(db, e.client_config(), &mut transport, per_rpc, rand_id);
    c.log = log;
    spanner::analyze(&mut c, &mut s)?;
    Ok(s)
}

/// The endpoint Go dials (exposed for the glue's diagnostics).
pub fn endpoint_for(ctx: &gcpauth::Ctx) -> Result<Endpoint> {
    env::Settings::from_env(ctx.env.as_ref())?.endpoint()
}
