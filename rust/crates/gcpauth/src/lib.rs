//! Google credentials exactly as tbls' Go build obtains them for `bq://` (BigQuery) and
//! `spanner://` (Spanner): `datasource/gcp.go` (`GOOGLE_APPLICATION_CREDENTIALS[_JSON]`,
//! the `creds=` DSN parameter, `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT[_LIFETIME]`) on top of
//! `golang.org/x/oauth2/google` v0.38.0, `cloud.google.com/go/auth` (the new auth library
//! both clients use by default), `google.golang.org/api/impersonate` v0.304.0 and
//! `cloud.google.com/go/compute/metadata` v0.10.0.
//!
//! Entry point: [`client_auth`] (what `bigquery.NewClient` / Spanner's
//! `gtransport.DialPool` do with credentials when tbls builds the client), then
//! [`ClientAuth::authorization`] before every API request (what the auth transport does
//! per request). Anything this crate does not reproduce exactly is
//! `Error::Unsupported`; errors are Go's texts.

pub mod apiimpersonate;
pub mod authlib;
pub mod duration;
pub mod external;
pub mod gofs;
pub mod gojson;
pub mod goquote;
pub mod gotime;
pub mod http;
pub mod internallog;
pub mod keys;
pub mod metadata;
pub mod oauth2lib;
pub mod structs;
pub mod token;

#[cfg(feature = "gohttp")]
pub mod gohttp_transport;

use std::sync::{Arc, Mutex, OnceLock};

pub use gofs::{Env, MapEnv, ProcessEnv};
pub use gotime::{Clock, Instant, SystemClock};
pub use http::{ClientProfile, HttpError, Request, Response, Transport};
pub use schema_rs::error::Error;
pub use token::Token;

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn go(s: impl Into<String>) -> Error {
    Error::Go(s.into())
}

pub(crate) fn unsupported(s: impl Into<String>) -> Error {
    Error::Unsupported(s.into())
}

/// Process-wide state Go keeps in package variables (`metadata.OnGCE`'s `sync.Once`,
/// the cached `project/project-id`). Use [`ProcessState::global`] in the CLI.
pub struct ProcessState {
    pub(crate) on_gce: OnceLock<bool>,
    pub(crate) project_id: Mutex<Option<String>>,
    /// Linux DMI product name file read by `systemInfoSuggestsGCE`.
    pub product_name_path: String,
    /// Where `GOOGLE_SDK_GO_LOGGING_LEVEL` lines go (stderr; tests capture them).
    pub log_sink: goslog::Sink,
    /// The time of a log line (`time.RFC3339`, local zone).
    pub log_time: goslog::internallog::TimeFn,
}

impl ProcessState {
    pub fn new() -> Self {
        ProcessState {
            on_gce: OnceLock::new(),
            project_id: Mutex::new(None),
            product_name_path: "/sys/class/dmi/id/product_name".into(),
            log_sink: goslog::Sink::Stderr,
            log_time: internallog::default_time(),
        }
    }

    /// The one state of this process.
    pub fn global() -> Arc<ProcessState> {
        static G: OnceLock<Arc<ProcessState>> = OnceLock::new();
        G.get_or_init(|| Arc::new(ProcessState::new())).clone()
    }
}

impl Default for ProcessState {
    fn default() -> Self {
        Self::new()
    }
}

/// Everything the libraries take from the process: HTTP/DNS, environment, clock.
#[derive(Clone)]
pub struct Ctx {
    pub http: Arc<dyn Transport>,
    pub env: Arc<dyn Env>,
    pub clock: Arc<dyn Clock>,
    pub process: Arc<ProcessState>,
}

/// Which tbls datasource builds the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// `bq://` — `bigquery.NewClient` (HTTP/JSON API, `cloud.google.com/go/auth/httptransport`).
    Bigquery,
    /// `spanner://` — `cloudspanner.NewClient` (gRPC, `cloud.google.com/go/auth/grpctransport`).
    Spanner,
}

/// `bigquery.Scope`.
pub const BIGQUERY_SCOPE: &str = "https://www.googleapis.com/auth/bigquery";
/// `cloudspanner.Scope`.
pub const SPANNER_SCOPE: &str = "https://www.googleapis.com/auth/spanner.data";

/// The credentials of a built client.
pub struct ClientAuth {
    service: Service,
    creds: Option<authlib::Creds>,
    quota_project: String,
    client_universe: String,
    ctx: Ctx,
}

/// Environment variables read on these paths (checked for non-UTF-8 values).
const ENV_KEYS: &[&str] = &[
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_APPLICATION_CREDENTIALS_JSON",
    "GOOGLE_IMPERSONATE_SERVICE_ACCOUNT",
    "GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "GOOGLE_CLOUD_UNIVERSE_DOMAIN",
    "GOOGLE_API_USE_CLIENT_CERTIFICATE",
    "GOOGLE_API_CERTIFICATE_CONFIG",
    "GOOGLE_API_USE_MTLS_ENDPOINT",
    "GOOGLE_API_USE_MTLS",
    "EXPERIMENTAL_GOOGLE_API_USE_S2A",
    "GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB",
    "GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB",
    "GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED",
    "GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS",
    "SPANNER_EMULATOR_HOST",
    "GCE_METADATA_HOST",
    "HOME",
];

/// Go `strconv.ParseBool` (Ok(None) on a parse error).
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn env_true(ctx: &Ctx, k: &str) -> bool {
    parse_bool(&ctx.env.get(k)) == Some(true)
}

fn file_exists(p: &str) -> bool {
    std::fs::File::open(p).is_ok()
}

/// Client-certificate (mTLS), S2A and transport switches the Go clients honor that this
/// crate does not reproduce.
fn transport_preflight(ctx: &Ctx, service: Service) -> Result<()> {
    if env_true(ctx, "GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB") {
        return Err(unsupported(
            "GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB (old google.golang.org/api auth path)",
        ));
    }
    if env_true(ctx, "EXPERIMENTAL_GOOGLE_API_USE_S2A") {
        return Err(unsupported(
            "EXPERIMENTAL_GOOGLE_API_USE_S2A (S2A transport)",
        ));
    }
    let mtls = {
        let m = ctx.env.get("GOOGLE_API_USE_MTLS_ENDPOINT");
        if m.is_empty() {
            ctx.env.get("GOOGLE_API_USE_MTLS")
        } else {
            m
        }
    };
    if mtls.eq_ignore_ascii_case("always") {
        return Err(unsupported(
            "GOOGLE_API_USE_MTLS_ENDPOINT=always (mTLS endpoint)",
        ));
    }
    let ud = client_universe(ctx);
    let enabled = match ctx.env.lookup("GOOGLE_API_USE_CLIENT_CERTIFICATE") {
        Some(v) => parse_bool(&v) == Some(true),
        None => ud == "googleapis.com",
    };
    if enabled {
        let home = ctx.env.get("HOME");
        let mut cfg = ctx.env.get("GOOGLE_API_CERTIFICATE_CONFIG");
        if cfg.is_empty() {
            cfg = authlib::clean_join(&[&home, ".config/gcloud/certificate_config.json"]);
        }
        let secure_connect =
            authlib::clean_join(&[&home, ".secureConnect", "context_aware_metadata.json"]);
        if file_exists(&cfg) || file_exists(&secure_connect) {
            return Err(unsupported(
                "a client certificate source (certificate_config.json / .secureConnect): Go would use mTLS",
            ));
        }
    }
    if service == Service::Spanner && env_true(ctx, "GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS") {
        return Err(unsupported(
            "GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS (DirectPath/ALTS)",
        ));
    }
    Ok(())
}

fn client_universe(ctx: &Ctx) -> String {
    let v = ctx.env.get("GOOGLE_CLOUD_UNIVERSE_DOMAIN");
    if v.is_empty() {
        "googleapis.com".into()
    } else {
        v
    }
}

/// The impersonation client (`google.golang.org/api/transport/http`, old auth path).
fn impersonation_preflight(ctx: &Ctx) -> Result<()> {
    if env_true(ctx, "GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB") {
        return Err(unsupported(
            "GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB (new auth path for the impersonation client)",
        ));
    }
    if ctx
        .env
        .get("GOOGLE_API_USE_CLIENT_CERTIFICATE")
        .to_lowercase()
        == "true"
    {
        return Err(unsupported(
            "GOOGLE_API_USE_CLIENT_CERTIFICATE=true for the impersonation client (mTLS)",
        ));
    }
    if env_true(ctx, "EXPERIMENTAL_GOOGLE_API_USE_S2A") {
        return Err(unsupported(
            "EXPERIMENTAL_GOOGLE_API_USE_S2A (S2A transport)",
        ));
    }
    Ok(())
}

/// What tbls' `NewBigqueryClient` / `NewSpannerClient` do with credentials, after
/// `setEnvGoogleApplicationCredentials` (pass its result in `ctx.env`, e.g. a
/// [`ProcessEnv`] with the `env` pairs of `datasource_rs::Analysis::{Bigquery,Spanner}`).
///
/// Errors are the texts those functions return: for BigQuery including
/// `bigquery: constructing client: ` where `bigquery.NewClient` adds it; for Spanner the
/// text `gtransport.DialPool` returns (see the README for what `cloudspanner.NewClient`
/// does around it).
pub fn client_auth(service: Service, ctx: &Ctx) -> Result<ClientAuth> {
    for k in ENV_KEYS {
        if ctx.env.non_utf8(k) {
            return Err(unsupported(format!("{k} is not valid UTF-8")));
        }
    }
    let scope = match service {
        Service::Bigquery => BIGQUERY_SCOPE,
        Service::Spanner => SPANNER_SCOPE,
    };
    let gac = ctx.env.get("GOOGLE_APPLICATION_CREDENTIALS");
    let gac_json = ctx.env.get("GOOGLE_APPLICATION_CREDENTIALS_JSON");
    let mut json_creds = None;
    if gac.is_empty() && !gac_json.is_empty() {
        json_creds = Some(oauth2lib::credentials_from_json_with_type_and_params(
            ctx,
            gac_json.as_bytes(),
            "service_account",
            &[scope.to_string()],
        )?);
    }
    let mut imp_ts = None;
    let imp = ctx.env.get("GOOGLE_IMPERSONATE_SERVICE_ACCOUNT");
    if !imp.is_empty() {
        let mut lt = ctx.env.get("GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME");
        if lt.is_empty() {
            lt = "300sec".into();
        }
        let d = duration::parse(&lt).map_err(Error::Go)?;
        impersonation_preflight(ctx)?;
        imp_ts = Some(apiimpersonate::credentials_token_source(ctx, &imp, d)?);
    }

    let emulator = service == Service::Spanner && !ctx.env.get("SPANNER_EMULATOR_HOST").is_empty();
    let build = || -> Result<ClientAuth> {
        if emulator {
            return Ok(ClientAuth {
                service,
                creds: None,
                quota_project: String::new(),
                client_universe: client_universe(ctx),
                ctx: ctx.clone(),
            });
        }
        if json_creds.is_some() && imp_ts.is_some() {
            return Err(go("multiple credential options provided"));
        }
        transport_preflight(ctx, service)?;
        let creds = if let Some(c) = &json_creds {
            authlib::Creds {
                json: Some(c.json.clone()),
                tp: Arc::new(oauth2lib::AuthAdapter(c.ts.clone())),
                universe: authlib::Universe::Static(c.universe_domain.clone()),
            }
        } else if let Some(ts) = &imp_ts {
            authlib::Creds {
                json: None,
                tp: Arc::new(oauth2lib::AuthAdapter(ts.clone())),
                universe: authlib::Universe::Default,
            }
        } else {
            let opts = match service {
                Service::Bigquery => authlib::DetectOptions {
                    scopes: vec![BIGQUERY_SCOPE.into()],
                    audience: String::new(),
                    use_self_signed_jwt: false,
                },
                Service::Spanner => authlib::DetectOptions {
                    scopes: vec![authlib::CLOUD_PLATFORM_SCOPE.into(), SPANNER_SCOPE.into()],
                    audience: String::new(),
                    use_self_signed_jwt: true,
                },
            };
            authlib::detect_default(ctx, &opts)?
        };
        let quota_project = creds.quota_project_id(ctx);
        let creds = match service {
            // httptransport.newTransport wraps the provider in a cache (a no-op for an
            // already cached one).
            Service::Bigquery => authlib::Creds {
                tp: token::auth_cache(creds.tp.clone(), ctx.clock.clone()),
                ..creds
            },
            Service::Spanner => creds,
        };
        Ok(ClientAuth {
            service,
            creds: Some(creds),
            quota_project,
            client_universe: client_universe(ctx),
            ctx: ctx.clone(),
        })
    };
    match (service, build()) {
        (Service::Bigquery, Err(Error::Go(t))) => {
            Err(Error::Go(format!("bigquery: constructing client: {t}")))
        }
        (_, r) => r,
    }
}

impl ClientAuth {
    /// True when Go sends no credentials (Spanner with `SPANNER_EMULATOR_HOST`).
    pub fn is_no_auth(&self) -> bool {
        self.creds.is_none()
    }

    pub fn service(&self) -> Service {
        self.service
    }

    /// The quota project sent with every request (`X-Goog-User-Project` /
    /// gRPC `x-goog-user-project`), if any.
    pub fn quota_project(&self) -> Option<&str> {
        if self.quota_project.is_empty() {
            None
        } else {
            Some(&self.quota_project)
        }
    }

    /// The `Authorization` value for one API request: token (cached/refreshed), then the
    /// universe-domain check (`authTransport.RoundTrip` /
    /// `grpcCredentialsProvider.GetRequestMetadata`). The error is the inner error Go's
    /// transport returns (see the README for how BigQuery and gRPC wrap it). None when
    /// unauthenticated.
    pub fn authorization(&self) -> Result<Option<String>> {
        self.authorization_ex().map_err(|e| e.err)
    }

    /// [`ClientAuth::authorization`] with the error chain classification BigQuery's
    /// retry policy needs ([`token::TokErr::retryable_for_bigquery`]).
    pub fn authorization_ex(&self) -> token::TResult<Option<String>> {
        let Some(creds) = &self.creds else {
            return Ok(None);
        };
        let token = creds.tp.token()?;
        if token.token_source != "compute-metadata" {
            let cud = creds.universe_domain(&self.ctx)?;
            if self.client_universe != cud {
                return Err(go(format!(
                    "the configured universe domain ({}) does not match the universe domain found in the credentials ({}). If you haven't configured the universe domain explicitly, \"googleapis.com\" is the default",
                    authlib::q(&self.client_universe)?,
                    authlib::q(&cud)?
                ))
                .into());
            }
        }
        Ok(Some(token.auth_header()))
    }

    /// The credential headers of one request, in Go's names: BigQuery `Authorization` and
    /// `X-Goog-User-Project`; Spanner gRPC metadata `authorization` and
    /// `x-goog-user-project`.
    pub fn request_headers(&self) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        let Some(a) = self.authorization()? else {
            return Ok(out);
        };
        let (ka, kq) = match self.service {
            Service::Bigquery => ("Authorization", "X-Goog-User-Project"),
            Service::Spanner => ("authorization", "x-goog-user-project"),
        };
        out.push((ka.to_string(), a));
        if let Some(qp) = self.quota_project() {
            out.push((kq.to_string(), qp.to_string()));
        }
        Ok(out)
    }
}
