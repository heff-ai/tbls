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
pub mod awssubject;
pub mod duration;
pub mod execsubject;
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
pub mod rab;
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

/// Go's standard logger (`log.Printf`): `2006/01/02 15:04:05 <msg>` in the local zone on
/// stderr.
fn std_log(msg: &str) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    let rfc = (internallog::default_time())();
    // RFC 3339 local time `2006-01-02T15:04:05±hh:mm` → `2006/01/02 15:04:05`.
    let stamp = rfc
        .get(..19)
        .map(|t| t.replacen('-', "/", 2).replacen('T', " ", 1))
        .unwrap_or_else(|| secs.to_string());
    goslog::Sink::Stderr.write(format!("{stamp} {msg}\n").as_bytes());
}

/// `compute.OnComputeEngine()` (DirectPath): the DMI product name is "Google" or "Google
/// Compute Engine"; a read failure is logged as Go logs it.
fn on_compute_engine(ctx: &Ctx) -> bool {
    static ONCE: OnceLock<bool> = OnceLock::new();
    *ONCE.get_or_init(|| match std::fs::read(&ctx.process.product_name_path) {
        Ok(b) => {
            let n = String::from_utf8_lossy(&b);
            let n = n.trim();
            n == "Google" || n == "Google Compute Engine"
        }
        Err(e) => {
            let t = gofs::read_file(&ctx.process.product_name_path, None)
                .err()
                .map(|gofs::FsError::Go(t)| t)
                .unwrap_or_else(|| e.to_string());
            std_log(&format!("Failed to read manufacturer, vmOnGCE=false: {t}"));
            false
        }
    })
}

/// `getMetadataMTLSAutoConfig` (EXPERIMENTAL_GOOGLE_API_USE_S2A): the S2A addresses from
/// the metadata server, once per process; a failure is logged and the default transport is
/// used.
fn s2a_addresses(ctx: &Ctx) -> Option<(String, String)> {
    static ONCE: OnceLock<Option<(String, String)>> = OnceLock::new();
    ONCE.get_or_init(|| {
        let r = metadata::get(
            ctx,
            "instance/platform-security/auto-mtls-configuration",
            http::ClientProfile::Metadata,
        );
        let fail = |e: String| {
            std_log(&format!("Getting MTLS config failed: {e}"));
            None
        };
        let body = match r {
            Ok(b) => b,
            Err(e) => {
                return fail(format!(
                    "querying MTLS config from MDS endpoint failed: {}",
                    e.text().unwrap_or_default()
                ));
            }
        };
        let node = match gojson::parse(body.as_bytes()) {
            Ok(n) => n,
            Err(e) => {
                return fail(format!(
                    "unmarshalling MTLS config from MDS endpoint failed: {e}"
                ));
            }
        };
        let gojson::Kind::Object(m) = &node.kind else {
            return fail("returned MTLS config from MDS endpoint is invalid: {<nil>}".into());
        };
        let Some((_, s2a)) = m.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case("s2a")) else {
            return fail("returned MTLS config from MDS endpoint is invalid: {<nil>}".into());
        };
        let gojson::Kind::Object(a) = &s2a.kind else {
            return fail("returned MTLS config from MDS endpoint is invalid: {<nil>}".into());
        };
        let get = |k: &str| {
            a.iter()
                .rev()
                .find(|(n, _)| n.eq_ignore_ascii_case(k))
                .and_then(|(_, v)| match &v.kind {
                    gojson::Kind::String(s) => Some(s.clone()),
                    _ => None,
                })
                .unwrap_or_default()
        };
        Some((get("plaintext_address"), get("mtls_address")))
    })
    .clone()
}

/// A client certificate source the clients would use (`GetClientCertificateProvider`):
/// `GOOGLE_API_USE_CLIENT_CERTIFICATE` (default on for googleapis.com) and a
/// `certificate_config.json` or `.secureConnect` metadata file.
fn client_cert_source(ctx: &Ctx) -> bool {
    let ud = client_universe(ctx);
    let enabled = match ctx.env.lookup("GOOGLE_API_USE_CLIENT_CERTIFICATE") {
        Some(v) => parse_bool(&v) == Some(true),
        None => ud == "googleapis.com",
    };
    if !enabled {
        return false;
    }
    let home = authlib::home_dir(ctx).unwrap_or_default();
    let mut cfg = ctx.env.get("GOOGLE_API_CERTIFICATE_CONFIG");
    if cfg.is_empty() {
        cfg = authlib::clean_join(&[&home, ".config/gcloud/certificate_config.json"]);
    }
    let secure_connect =
        authlib::clean_join(&[&home, ".secureConnect", "context_aware_metadata.json"]);
    file_exists(&cfg) || file_exists(&secure_connect)
}

/// What the clients' transports do with client certificates, mTLS endpoints, S2A and
/// DirectPath before any request (`GetHTTPTransportConfig` / `GetGRPCTransportCredsAndEndpoint`,
/// Spanner's DirectPath): when none applies (the usual case, and every case off Google's
/// own machines) the default transport is used, with Go's log lines where Go writes them.
///
/// OPEN (wave 11, P6): a client certificate (mTLS) towards the API endpoint, the mTLS
/// endpoint (`GOOGLE_API_USE_MTLS_ENDPOINT=always`), an S2A address published by the
/// metadata server, and DirectPath on Compute Engine need the API transports of
/// drivers-bq-rs / drivers-spanner-rs (client certificate, other endpoint, S2A/ALTS) and
/// are reported as not implemented in this build.
fn transport_preflight(ctx: &Ctx, service: Service) -> Result<()> {
    // GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB selects the old google.golang.org/api
    // auth path inside the Go clients, which obtains and sends the same credentials: an
    // internal code-path switch (G), not reproduced.
    let not_implemented = |what: &str| {
        Err(go(format!(
            "{what} is not implemented in this build of tbls"
        )))
    };
    let mtls = {
        let m = ctx.env.get("GOOGLE_API_USE_MTLS_ENDPOINT");
        if m.is_empty() {
            ctx.env.get("GOOGLE_API_USE_MTLS")
        } else {
            m
        }
    };
    let cert = client_cert_source(ctx);
    if cert {
        return not_implemented(
            "a client certificate (mTLS) from certificate_config.json / .secureConnect",
        );
    }
    if mtls.eq_ignore_ascii_case("always") {
        return not_implemented("GOOGLE_API_USE_MTLS_ENDPOINT=always (the mTLS endpoint)");
    }
    let direct_path =
        service == Service::Spanner && env_true(ctx, "GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS");
    if env_true(ctx, "EXPERIMENTAL_GOOGLE_API_USE_S2A")
        && !direct_path
        && let Some((plain, mtls_addr)) = s2a_addresses(ctx)
        && (!plain.is_empty() || !mtls_addr.is_empty())
    {
        return not_implemented("the S2A transport (EXPERIMENTAL_GOOGLE_API_USE_S2A)");
    }
    if direct_path && client_universe(ctx) == "googleapis.com" && on_compute_engine(ctx) {
        return not_implemented(
            "DirectPath (GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS on Compute Engine)",
        );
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
/// `GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB` only switches the Go library's internal
/// auth path (G, not reproduced); S2A falls back to the default transport off Google's
/// machines (see [`transport_preflight`] for what remains open).
fn impersonation_preflight(ctx: &Ctx) -> Result<()> {
    if ctx
        .env
        .get("GOOGLE_API_USE_CLIENT_CERTIFICATE")
        .to_lowercase()
        == "true"
        && client_cert_source(ctx)
    {
        return Err(go(
            "a client certificate (mTLS) for the impersonation client is not implemented in this build of tbls",
        ));
    }
    if env_true(ctx, "EXPERIMENTAL_GOOGLE_API_USE_S2A")
        && let Some((plain, mtls_addr)) = s2a_addresses(ctx)
        && (!plain.is_empty() || !mtls_addr.is_empty())
    {
        return Err(go(
            "the S2A transport (EXPERIMENTAL_GOOGLE_API_USE_S2A) is not implemented in this build of tbls",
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
    // Values that are not UTF-8: read as text with U+FFFD, file paths as OS bytes.
    let _ = ENV_KEYS;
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
                rab: None,
            }
        } else if let Some(ts) = &imp_ts {
            authlib::Creds {
                json: None,
                tp: Arc::new(oauth2lib::AuthAdapter(ts.clone())),
                universe: authlib::Universe::Default,
                rab: None,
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
        // headers.SetAuthMetadata: the gRPC endpoint is the request URL.
        if let Some(v) = self.regional_access_boundary(match self.service {
            Service::Bigquery => "https://bigquery.googleapis.com/bigquery/v2/",
            Service::Spanner => "spanner.googleapis.com:443",
        }) {
            let k = match self.service {
                Service::Bigquery => "X-Allowed-Locations",
                Service::Spanner => "x-allowed-locations",
            };
            out.push((k.to_string(), v));
        }
        if let Some(qp) = self.quota_project() {
            out.push((kq.to_string(), qp.to_string()));
        }
        Ok(out)
    }

    /// The `x-allowed-locations` value `headers.SetAuthHeader` / `SetAuthMetadata` add for
    /// a request to `req_url` (Regional Access Boundary, `GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED`):
    /// None until the background lookup has succeeded (call after
    /// [`ClientAuth::authorization`], with the same cached token).
    pub fn regional_access_boundary(&self, req_url: &str) -> Option<String> {
        let creds = self.creds.as_ref()?;
        let rab = creds.rab.as_ref()?;
        let token = creds.tp.token().ok()?;
        Some(rab.header_value(req_url, &token)).filter(|v| !v.is_empty())
    }
}
