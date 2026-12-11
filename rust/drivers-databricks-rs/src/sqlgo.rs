//! Port of the parts of `github.com/databricks/databricks-sql-go` v1.19.0 (Thrift backend,
//! default pure-Go build) that tbls drives through `database/sql`: DSN parsing, the
//! retrying HTTP client with PAT / OAuth M2M authentication, the TCLIService calls
//! (OpenSession, ExecuteStatement with native parameters and direct results,
//! GetOperationStatus polling, GetResultSetMetadata, FetchResults, CloseOperation,
//! CloseSession), the feature-flag fetch that decides telemetry, and the column-based,
//! inline-Arrow and CloudFetch row scanners.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use datasource_rs::neturl;
use schema_rs::{Error, Result};

use crate::arrow;
use crate::env::{ClientKind, Env, HttpRequest, HttpResponse, TransportError};
use crate::gojson::{self, JValue};
use crate::goutil::{atoi, base64_std, go_quote, media_type, url_error};
use crate::thrift::{self, TStruct, TValue, ttype};

pub const DRIVER_NAME: &str = "godatabrickssqlconnector";
pub const DRIVER_VERSION: &str = "1.19.0";

/// SPARK_CLI_SERVICE_PROTOCOL_V1..V8.
const V1: i32 = 42241;
const V3: i32 = 42243;
const V5: i32 = 42245;
const V8: i32 = 42248;

fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}
fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

/// `dbsqlerrint.NewRequestError(ctx, msg, err)` text.
fn request_error(msg: &str, cause: Option<&str>) -> String {
    match cause {
        Some(c) => format!("databricks: request error: {msg}: {c}"),
        None => format!("databricks: request error: {msg}"),
    }
}
fn driver_error(msg: &str, cause: Option<&str>) -> String {
    match cause {
        Some(c) => format!("databricks: driver error: {msg}: {c}"),
        None => format!("databricks: driver error: {msg}"),
    }
}
fn execution_error(msg: &str, cause: &str) -> String {
    format!("databricks: execution error: {msg}: {cause}")
}

// ---------------------------------------------------------------------------------------
// Configuration

/// The authenticator chosen by the DSN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlAuth {
    /// `noop.NoopAuth`: no `Authorization` header.
    None,
    Pat(String),
    M2m {
        client_id: String,
        client_secret: String,
    },
}

/// `config.Config` (the fields the Thrift path reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlConfig {
    pub protocol: String,
    pub host: String,
    pub port: i64,
    pub http_path: String,
    pub catalog: String,
    pub schema: String,
    pub auth: SqlAuth,
    /// `SessionParams` (at most one, see `parse_dsn`).
    pub session_params: Vec<(String, String)>,
    pub max_rows: i64,
    pub query_timeout_secs: i64,
    pub use_cloud_fetch: bool,
    pub max_download_threads: i64,
    pub retry_max: i64,
    pub retry_wait_min: Duration,
    pub retry_wait_max: Duration,
}

/// `config.ParseDSN` + `NewConnector(withUserConfig(...))`.
pub fn parse_dsn(dsn: &str) -> Result<SqlConfig> {
    let full = if dsn.starts_with("https://") || dsn.starts_with("http://") {
        dsn.to_string()
    } else {
        format!("https://{dsn}")
    };
    let u = match neturl::parse(&full) {
        Ok(u) => u,
        Err(datasource_rs::Error::Go(e)) => {
            return Err(go(request_error("invalid DSN: invalid format", Some(&e))));
        }
        Err(datasource_rs::Error::Unsupported(e)) => return Err(unsupported(e)),
    };
    let protocol = u.scheme.clone();
    let host = u.hostname().to_string();
    let port = match atoi(u.port()) {
        Ok(p) => p,
        Err(e) => {
            return Err(go(request_error("invalid DSN: invalid DSN port", Some(&e))));
        }
    };
    let http_path = u.path.clone();
    let mut params: BTreeMap<String, Vec<String>> = u.query().map_err(crate::ds_err)?;

    // extractableParams.extract: exact key, first value, deleted; ok iff value != "".
    fn extract(p: &mut BTreeMap<String, Vec<String>>, key: &str) -> (String, bool) {
        match p.remove(key) {
            Some(v) => {
                let s = v.into_iter().next().unwrap_or_default();
                let ok = !s.is_empty();
                (s, ok)
            }
            None => (String::new(), false),
        }
    }

    // makeAuthenticator
    let auth;
    let username = u.username().to_string();
    if username == "token" {
        let pass = u
            .user
            .as_ref()
            .map(|x| x.password.clone())
            .unwrap_or_default();
        if pass.is_empty() {
            return Err(go(request_error("invalid DSN: empty token", None)));
        }
        auth = SqlAuth::Pat(pass);
    } else if !username.is_empty() {
        return Err(go(request_error(
            "invalid DSN: basic auth not enabled",
            None,
        )));
    } else {
        let (auth_type, _) = extract(&mut params, "authType");
        let (mut client_id, mut has_client_id) = extract(&mut params, "clientId");
        if !has_client_id {
            (client_id, has_client_id) = extract(&mut params, "clientID");
        }
        let (client_secret, has_client_secret) = extract(&mut params, "clientSecret");
        let (access_token, has_access_token) = extract(&mut params, "accessToken");
        let m2m = |id: String, secret: String| -> Result<SqlAuth> {
            if id.is_empty() || secret.is_empty() {
                return Err(go(request_error(
                    "invalid DSN: clientId and clientSecret params required",
                    None,
                )));
            }
            Ok(SqlAuth::M2m {
                client_id: id,
                client_secret: secret,
            })
        };
        let pat = |t: String| -> Result<SqlAuth> {
            if t.is_empty() {
                return Err(go(request_error("invalid DSN: empty token", None)));
            }
            Ok(SqlAuth::Pat(t))
        };
        auth = match auth_type.to_lowercase().as_str() {
            "pat" => pat(access_token)?,
            "oauthm2m" => m2m(client_id, client_secret)?,
            "oauthu2m" => {
                return Err(unsupported(
                    "OAuth U2M (browser login) authentication: launching a browser needs the user's approval",
                ));
            }
            _ => {
                if has_access_token {
                    pat(access_token)?
                } else if has_client_id || has_client_secret {
                    m2m(client_id, client_secret)?
                } else {
                    SqlAuth::None
                }
            }
        };
    }
    let (catalog, _) = extract(&mut params, "catalog");
    let (schema, _) = extract(&mut params, "schema");
    const OPTIONS: &[&str] = &[
        "maxRows",
        "timeout",
        "userAgentEntry",
        "useCloudFetch",
        "maxDownloadThreads",
        "enableMetricViewMetadata",
        "useArrowNativeDecimal",
        "useKernel",
        "warehouseId",
        "tokenCache",
        "enableGeoSpatialSupport",
        "enableTelemetry",
        "telemetry_batch_size",
        "telemetry_flush_interval",
        "telemetry_retry_count",
        "telemetry_retry_delay",
    ];
    if let Some(k) = params.keys().find(|k| OPTIONS.contains(&k.as_str())) {
        return Err(unsupported(format!(
            "databricks-sql-go DSN option {k:?} (driver options are not ported)"
        )));
    }
    // Any other parameter is a session parameter (TOpenSessionReq.configuration). Go
    // writes that map in its random iteration order: more than one is not reproduced.
    if params.len() > 1 {
        return Err(unsupported(
            "several databricks-sql-go session parameters (Go sends them in random map order)",
        ));
    }
    let session_params: Vec<(String, String)> = params
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().next().unwrap_or_default()))
        .collect();
    Ok(SqlConfig {
        protocol,
        host,
        port,
        http_path,
        catalog,
        schema,
        auth,
        session_params,
        max_rows: 100_000,
        query_timeout_secs: 0,
        use_cloud_fetch: true,
        max_download_threads: 10,
        retry_max: 4,
        retry_wait_min: Duration::from_secs(1),
        retry_wait_max: Duration::from_secs(30),
    })
}

/// How to treat a server that enables the Go driver's usage telemetry (feature flag
/// `enableTelemetryForGoDriver`): the Go driver then posts usage metrics to
/// `/telemetry-ext`. That upload is not ported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TelemetryPolicy {
    /// Answer `Unsupported` (the default: nothing differs silently).
    #[default]
    Unsupported,
    /// Go on without sending telemetry (needs the user's approval as a deliberate
    /// difference; it never changes tbls' output). The feature-flag GET that decides it is
    /// still sent.
    Skip,
    /// No telemetry at all: neither the upload nor the feature-flag GET
    /// (`/api/2.0/connector-service/feature-flags/GOLANG/<version>`) whose only use in
    /// databricks-sql-go v1.19.0 is deciding the upload (ADR-019; the tbls front door).
    Off,
}

// ---------------------------------------------------------------------------------------
// User agent

/// `client.BuildUserAgent` (ADR-019): the driver's static name and version. Go also appends
/// `agent/<AI coding agent>` when exactly one agent's environment variable is set
/// (`agent.Detect`), usage analytics the SQL warehouse does not need; not sent.
/// (`userAgentEntry`, the user's own `(<entry>)` suffix, is a driver option the DSN layer
/// declines.)
pub fn build_user_agent(_env: &dyn Env) -> String {
    format!("{DRIVER_NAME}/{DRIVER_VERSION}")
}

// ---------------------------------------------------------------------------------------
// OAuth (databricks-sql-go auth/oauth/m2m + golang.org/x/oauth2 clientcredentials)

#[derive(Debug, Clone)]
struct Token {
    access: String,
    ttype: String,
    /// Unix seconds; None = no expiry.
    expiry: Option<i64>,
}

impl Token {
    fn header(&self) -> String {
        let t = if self.ttype.eq_ignore_ascii_case("bearer") || self.ttype.is_empty() {
            "Bearer".to_string()
        } else if self.ttype.eq_ignore_ascii_case("mac") {
            "MAC".to_string()
        } else if self.ttype.eq_ignore_ascii_case("basic") {
            "Basic".to_string()
        } else {
            self.ttype.clone()
        };
        format!("{t} {}", self.access)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthStyle {
    Header,
    Params,
}

/// A `clientcredentials` token source wrapped in `oauth2.ReuseTokenSource`.
#[derive(Debug)]
pub(crate) struct ClientCredentials {
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Vec<String>,
    /// None = auto-detect (`AuthStyleAutoDetect`), with its per-source cache.
    fixed_style: Option<AuthStyle>,
    style_cache: Option<AuthStyle>,
    token: Option<Token>,
    pub kind: ClientKind,
}

impl ClientCredentials {
    pub(crate) fn new_autodetect(
        token_url: String,
        id: String,
        secret: String,
        scopes: Vec<String>,
        kind: ClientKind,
    ) -> Self {
        ClientCredentials {
            token_url,
            client_id: id,
            client_secret: secret,
            scopes,
            fixed_style: None,
            style_cache: None,
            token: None,
            kind,
        }
    }

    fn valid(&self, env: &dyn Env) -> Option<&Token> {
        let t = self.token.as_ref()?;
        if t.access.is_empty() {
            return None;
        }
        match t.expiry {
            Some(e) if e - 10 < env.now_unix() => None,
            _ => Some(t),
        }
    }

    /// `ReuseTokenSource.Token()`; returns the `Authorization` header value.
    pub(crate) fn authorization(
        &mut self,
        env: &dyn Env,
        send: &mut dyn FnMut(HttpRequest) -> std::result::Result<HttpResponse, String>,
    ) -> Result<String> {
        if let Some(t) = self.valid(env) {
            return Ok(t.header());
        }
        let t = self.retrieve(env, send)?;
        let h = t.header();
        self.token = Some(t);
        Ok(h)
    }

    fn request(&self, style: AuthStyle) -> HttpRequest {
        let mut v: Vec<(String, String)> = vec![("grant_type".into(), "client_credentials".into())];
        if !self.scopes.is_empty() {
            v.push(("scope".into(), self.scopes.join(" ")));
        }
        if style == AuthStyle::Params {
            v.push(("client_id".into(), self.client_id.clone()));
            if !self.client_secret.is_empty() {
                v.push(("client_secret".into(), self.client_secret.clone()));
            }
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        let body = v
            .iter()
            .map(|(k, val)| format!("{}={}", neturl::query_escape(k), neturl::query_escape(val)))
            .collect::<Vec<_>>()
            .join("&");
        let mut req = HttpRequest::new("POST", &self.token_url, self.kind);
        req.body = Some(body.into_bytes());
        req.set_header("Content-Type", "application/x-www-form-urlencoded");
        if style == AuthStyle::Header {
            let creds = format!(
                "{}:{}",
                neturl::query_escape(&self.client_id),
                neturl::query_escape(&self.client_secret)
            );
            req.set_header(
                "Authorization",
                &format!("Basic {}", base64_std(creds.as_bytes())),
            );
        }
        req
    }

    /// `internal.RetrieveToken`.
    fn retrieve(
        &mut self,
        env: &dyn Env,
        send: &mut dyn FnMut(HttpRequest) -> std::result::Result<HttpResponse, String>,
    ) -> Result<Token> {
        let mut style = self.fixed_style.or(self.style_cache);
        let probe = style.is_none();
        let first = style.unwrap_or(AuthStyle::Header);
        style = Some(first);
        let mut res = self.round_trip(env, send, first);
        if res.is_err() && probe {
            style = Some(AuthStyle::Params);
            res = self.round_trip(env, send, AuthStyle::Params);
        }
        if probe && res.is_ok() {
            self.style_cache = style;
        }
        res
    }

    fn round_trip(
        &self,
        env: &dyn Env,
        send: &mut dyn FnMut(HttpRequest) -> std::result::Result<HttpResponse, String>,
        style: AuthStyle,
    ) -> Result<Token> {
        let req = self.request(style);
        let r = send(req).map_err(go)?;
        let (access, ttype, expires) = parse_token_response(&r)?;
        Ok(Token {
            access,
            ttype,
            expiry: (expires > 0).then(|| env.now_unix() + expires),
        })
    }
}

/// golang.org/x/oauth2 `internal.doTokenRoundTrip`'s response handling: (access token,
/// token type, `expires_in`).
pub(crate) fn parse_token_response(r: &HttpResponse) -> Result<(String, String, i64)> {
    let mut body = r.body.clone();
    body.truncate(1 << 20);
    let failure = !(200..=299).contains(&r.status_code);
    let retrieve_error = |code: &str, desc: &str, uri: &str| -> Error {
        if !code.is_empty() {
            let mut s = format!("oauth2: {}", go_quote(code));
            if !desc.is_empty() {
                s.push_str(&format!(" {}", go_quote(desc)));
            }
            if !uri.is_empty() {
                s.push_str(&format!(" {}", go_quote(uri)));
            }
            go(s)
        } else {
            match String::from_utf8(body.clone()) {
                Ok(b) => go(format!(
                    "oauth2: cannot fetch token: {}\nResponse: {b}",
                    r.status
                )),
                Err(_) => unsupported("token response body that is not UTF-8"),
            }
        }
    };
    let content = media_type(r.header("Content-Type")).unwrap_or_default();
    let (access, ttype, expires, code, desc, uri);
    if content == "application/x-www-form-urlencoded" || content == "text/plain" {
        let text = String::from_utf8(body.clone())
            .map_err(|_| unsupported("token response body that is not UTF-8"))?;
        let (vals, err) = neturl::parse_query(&text).map_err(crate::ds_err)?;
        if err.is_some() {
            if failure {
                return Err(retrieve_error("", "", ""));
            }
            return Err(unsupported("unparsable form-encoded token response"));
        }
        let get = |k: &str| neturl::values_get(&vals, k).to_string();
        access = get("access_token");
        ttype = get("token_type");
        expires = atoi(&get("expires_in")).unwrap_or(0);
        code = get("error");
        desc = get("error_description");
        uri = get("error_uri");
    } else {
        let Some(j) = gojson::parse(&body) else {
            if failure {
                return Err(retrieve_error("", "", ""));
            }
            return Err(unsupported(
                "oauth2: cannot parse json (Go's json error text is not reproduced)",
            ));
        };
        let s = |k: &str| -> Result<String> {
            gojson::string_field(&j, k)
                .map(Option::unwrap_or_default)
                .map_err(|_| unsupported("token JSON field of the wrong type"))
        };
        access = s("access_token")?;
        ttype = s("token_type")?;
        code = s("error")?;
        desc = s("error_description")?;
        uri = s("error_uri")?;
        expires = match j.field("expires_in") {
            None | Some(JValue::Null) => 0,
            Some(JValue::Num(n)) => match n.parse::<i64>() {
                Ok(v) => v.min(i64::from(i32::MAX)),
                Err(_) => return Err(unsupported("non-integer expires_in")),
            },
            Some(_) => return Err(unsupported("expires_in that is not a number")),
        };
        if !matches!(j, JValue::Obj(_)) {
            return Err(unsupported("token JSON that is not an object"));
        }
    }
    if failure || !code.is_empty() {
        return Err(retrieve_error(&code, &desc, &uri));
    }
    if access.is_empty() {
        return Err(go("oauth2: server response missing access_token"));
    }
    Ok((access, ttype, expires))
}

/// `oauth.InferCloudFromHost`.
fn infer_cloud(host: &str) -> &'static str {
    for d in [
        ".azuredatabricks.net",
        ".databricks.azure.cn",
        ".databricks.azure.us",
    ] {
        if host.contains(d) {
            return "Azure";
        }
    }
    for d in [
        ".cloud.databricks.com",
        ".cloud.databricks.us",
        ".dev.databricks.com",
    ] {
        if host.contains(d) {
            return "AWS";
        }
    }
    if host.contains(".gcp.databricks.com") {
        return "GCP";
    }
    if host.contains("databricks.com") {
        return "AWS";
    }
    "Unknown"
}

fn is_databricks_host(host: &str) -> bool {
    let h = host.to_lowercase();
    [
        ".databricks.com",
        ".cloud.databricks.us",
        ".azuredatabricks.net",
        ".databricks.azure.us",
        ".databricks.azure.cn",
    ]
    .iter()
    .any(|s| h.ends_with(s))
}

/// Authentication state of one connector (`config.Authenticator`, shared by its conns).
#[derive(Debug)]
enum AuthState {
    None,
    Pat(String),
    M2m {
        host: String,
        client_id: String,
        client_secret: String,
        source: Option<Box<ClientCredentials>>,
    },
}

/// One plain request through a Go `http.Client` without retries: the error is the
/// `*url.Error` text.
fn plain_do(env: &dyn Env, req: HttpRequest) -> std::result::Result<HttpResponse, Error> {
    match env.round_trip(&req) {
        Ok(r) => {
            if (300..400).contains(&r.status_code) && !r.header("Location").is_empty() {
                return Err(unsupported("an HTTP redirect (not followed by this port)"));
            }
            Ok(r)
        }
        Err(TransportError::Go(c)) => Err(go(url_error(&req.method, &req.url, &c))),
        Err(TransportError::Unsupported(m)) => Err(unsupported(m)),
    }
}

impl AuthState {
    /// `Authenticator.Authenticate(req)`: the `Authorization` value to set (None: none).
    fn authenticate(&mut self, env: &dyn Env) -> Result<Option<String>> {
        match self {
            AuthState::None => Ok(None),
            AuthState::Pat(t) => {
                if t.is_empty() {
                    return Err(go("invalid token"));
                }
                Ok(Some(format!("Bearer {t}")))
            }
            AuthState::M2m {
                host,
                client_id,
                client_secret,
                source,
            } => {
                let mut send = |r: HttpRequest| match plain_do(env, r) {
                    Ok(r) => Ok(r),
                    Err(Error::Go(m)) => Err(m),
                    Err(Error::Unsupported(m)) => Err(format!("\u{0}unsupported:{m}")),
                };
                if source.is_none() {
                    let token_url = match m2m_token_url(env, host) {
                        Ok(u) => u,
                        Err(Error::Go(e)) => {
                            return Err(go(format!(
                                "unable to generate clientCredentials.Config: could not lookup provider details: {e}"
                            )));
                        }
                        Err(e) => return Err(e),
                    };
                    *source = Some(Box::new(ClientCredentials::new_autodetect(
                        token_url,
                        client_id.clone(),
                        client_secret.clone(),
                        vec!["all-apis".into()],
                        ClientKind::Default,
                    )));
                }
                let Some(src) = source.as_mut() else {
                    return Err(unsupported("token source"));
                };
                match src.authorization(env, &mut send) {
                    Ok(h) => Ok(Some(h)),
                    Err(Error::Go(m)) if m.starts_with("\u{0}unsupported:") => {
                        Err(unsupported(m.trim_start_matches("\u{0}unsupported:")))
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }
}

/// `oauth.GetEndpoint(ctx, host).TokenURL`.
fn m2m_token_url(env: &dyn Env, host: &str) -> Result<String> {
    match infer_cloud(host) {
        "Unknown" => return Err(go("unsupported cloud type")),
        "Azure" => return Ok(format!("https://{host}/oidc/oauth2/v2.0/token")),
        _ => {}
    }
    // resolveOIDCIssuer
    let fallback = format!("https://{host}/oidc");
    let mut issuer = fallback.clone();
    let cfg_url = format!("https://{host}/.well-known/databricks-config");
    let req = HttpRequest::new("GET", &cfg_url, ClientKind::SqlOAuthDiscovery);
    match plain_do(env, req) {
        Err(Error::Unsupported(m)) => return Err(unsupported(m)),
        Err(_) => {}
        Ok(r) if r.status_code != 200 => {}
        Ok(r) => {
            if let Some(j) = gojson::parse_first(&r.body)
                && matches!(j, JValue::Obj(_) | JValue::Null)
                && let (Ok(oidc), Ok(acct)) = (
                    gojson::string_field(&j, "oidc_endpoint"),
                    gojson::string_field(&j, "account_id"),
                )
            {
                let oidc = oidc.unwrap_or_default();
                let acct = acct.unwrap_or_default();
                if !oidc.is_empty() && !(oidc.contains("{account_id}") && acct.is_empty()) {
                    let cand = oidc.replace("{account_id}", &acct);
                    let valid = !cand.contains("{account_id}")
                        && match neturl::parse(&cand) {
                            Ok(u) => {
                                u.scheme == "https"
                                    && !u.hostname().is_empty()
                                    && is_databricks_host(u.hostname())
                            }
                            Err(_) => false,
                        };
                    if valid {
                        issuer = cand;
                    }
                }
            }
        }
    }
    // oidc.NewProvider (issuer validation skipped: InsecureIssuerURLContext)
    let well_known = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let req = HttpRequest::new("GET", &well_known, ClientKind::SqlOAuthDiscovery);
    let r = plain_do(env, req)?;
    if r.status_code != 200 {
        let body = String::from_utf8(r.body)
            .map_err(|_| unsupported("discovery response body that is not UTF-8"))?;
        return Err(go(format!("{}: {body}", r.status)));
    }
    let Some(j) = gojson::parse(&r.body) else {
        return Err(unsupported(
            "oidc: undecodable discovery document (Go's json error text is not reproduced)",
        ));
    };
    if !matches!(j, JValue::Obj(_)) {
        return Err(unsupported("oidc discovery document that is not an object"));
    }
    match gojson::string_field(&j, "token_endpoint") {
        Ok(t) => Ok(t.unwrap_or_default()),
        Err(_) => Err(unsupported("oidc discovery field of the wrong type")),
    }
}

// ---------------------------------------------------------------------------------------
// The retrying HTTP client (client.RetryableClient)

/// `client.clientMethod`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Unknown,
    OpenSession,
    CloseSession,
    FetchResults,
    GetResultSetMetadata,
    ExecuteStatement,
    GetOperationStatus,
    CloseOperation,
}

impl Method {
    fn non_retryable(self) -> bool {
        matches!(self, Method::ExecuteStatement | Method::Unknown)
    }
    fn request_error_msg(self) -> &'static str {
        match self {
            Method::OpenSession => "open session request error",
            Method::CloseSession => "close session request error",
            Method::FetchResults => "fetch results request error",
            Method::GetResultSetMetadata => "get result set metadata request error",
            Method::ExecuteStatement => "execute statement request error",
            Method::GetOperationStatus => "get operation status request error",
            Method::CloseOperation => "close operation request error",
            Method::Unknown => "",
        }
    }
    fn name(self) -> &'static str {
        match self {
            Method::OpenSession => "OpenSession",
            Method::CloseSession => "CloseSession",
            Method::FetchResults => "FetchResults",
            Method::GetResultSetMetadata => "GetResultSetMetadata",
            Method::ExecuteStatement => "ExecuteStatement",
            Method::GetOperationStatus => "GetOperationStatus",
            Method::CloseOperation => "CloseOperation",
            Method::Unknown => "",
        }
    }
}

/// The connector: configuration, the shared authenticator and the feature-flag cache.
pub struct Connector {
    pub cfg: SqlConfig,
    env: Arc<dyn Env>,
    auth: Mutex<AuthState>,
    flags: Mutex<FlagCache>,
    telemetry: TelemetryPolicy,
    user_agent: String,
    /// A TCLIService call failed with "Invalid SessionHandle" since the last
    /// [`Connector::take_bad_conn`] (`handleClientMethodError` wraps it in a
    /// `BadConnectionError`, which is `driver.ErrBadConn` for `database/sql`).
    bad_conn: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Default)]
struct FlagCache {
    refcount: i64,
    flags: Option<BTreeMap<String, String>>,
}

impl Connector {
    pub fn new(cfg: SqlConfig, env: Arc<dyn Env>, telemetry: TelemetryPolicy) -> Connector {
        let auth = match &cfg.auth {
            SqlAuth::None => AuthState::None,
            SqlAuth::Pat(t) => AuthState::Pat(t.clone()),
            SqlAuth::M2m {
                client_id,
                client_secret,
            } => AuthState::M2m {
                host: cfg.host.clone(),
                client_id: client_id.clone(),
                client_secret: client_secret.clone(),
                source: None,
            },
        };
        let user_agent = build_user_agent(env.as_ref());
        Connector {
            cfg,
            env,
            auth: Mutex::new(auth),
            flags: Mutex::new(FlagCache::default()),
            telemetry,
            user_agent,
            bad_conn: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Whether a call failed with a bad-connection error since the last call (and reset).
    pub fn take_bad_conn(&self) -> bool {
        self.bad_conn
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    pub fn env(&self) -> &dyn Env {
        self.env.as_ref()
    }

    /// The retryablehttp client + `client.Transport` (authentication) + the outer
    /// `http.Client`: the final error is the full Go text.
    fn http_do(
        &self,
        req: HttpRequest,
        method: Method,
        skip_transient: bool,
    ) -> Result<HttpResponse> {
        let env = self.env.as_ref();
        let mut attempt = 0i64;
        let mut i = 0i64;
        let (mut resp, mut do_err, mut check_err, mut should_retry);
        loop {
            attempt += 1;
            resp = None;
            do_err = None;
            // Inner http.Client.Do with client.Transport.
            let auth = {
                let mut a = self
                    .auth
                    .lock()
                    .map_err(|_| unsupported("poisoned authenticator lock"))?;
                a.authenticate(env)
            };
            match auth {
                Err(Error::Go(e)) => do_err = Some(url_error(&req.method, &req.url, &e)),
                Err(u) => return Err(u),
                Ok(h) => {
                    let mut r2 = req.clone();
                    if let Some(h) = h {
                        r2.set_header("Authorization", &h);
                    }
                    match env.round_trip(&r2) {
                        Ok(r) => {
                            if (300..400).contains(&r.status_code)
                                && !r.header("Location").is_empty()
                            {
                                return Err(unsupported(
                                    "an HTTP redirect (not followed by this port)",
                                ));
                            }
                            resp = Some(r);
                        }
                        Err(TransportError::Go(c)) => {
                            do_err = Some(url_error(&req.method, &req.url, &c));
                        }
                        Err(TransportError::Unsupported(m)) => return Err(unsupported(m)),
                    }
                }
            }
            // RetryPolicy
            check_err = None;
            should_retry = false;
            if let Some(e) = &do_err {
                let retryable = !(e.contains("unsupported protocol scheme")
                    || e.contains("certificate is not trusted")
                    || stopped_after_redirects(e));
                if retryable && !method.non_retryable() {
                    should_retry = true;
                } else {
                    check_err = Some(e.clone());
                }
            } else if let Some(r) = &resp
                && r.status_code != 200
            {
                let ce = format!("unexpected HTTP status {}", r.status);
                if r.status_code == 429 || r.status_code == 503 {
                    if !skip_transient {
                        should_retry = true;
                        check_err = Some(format!("databricks: retryableError: {ce}"));
                    }
                } else if !method.non_retryable()
                    && (r.status_code == 0 || (r.status_code >= 500 && r.status_code != 501))
                {
                    should_retry = true;
                    check_err = Some(ce);
                } else {
                    check_err = Some(ce);
                }
            }
            if !should_retry {
                break;
            }
            let remain = self.cfg.retry_max - i;
            if remain <= 0 {
                break;
            }
            let wait = backoff(
                self.cfg.retry_wait_min,
                self.cfg.retry_wait_max,
                i,
                resp.as_ref(),
            );
            env.sleep(wait);
            i += 1;
        }
        if do_err.is_none() && check_err.is_none() && !should_retry {
            return resp.ok_or_else(|| unsupported("no response"));
        }
        let err = check_err.or(do_err);
        // errorHandler
        let msg = format!("request error after {attempt} attempt(s)");
        let mut werr = match &err {
            None => msg,
            Some(e) => format!("{msg}: {e}"),
        };
        if let Some(r) = &resp {
            let reason = r.header("X-Databricks-Reason-Phrase");
            let terr = r.header("X-Thriftserver-Error-Message");
            if !reason.is_empty() {
                werr = format!("{reason}: {werr}");
            } else if !terr.is_empty() {
                werr = format!("{terr}: {werr}");
            }
            if r.status_code == 429 {
                werr = request_error("rate limit exceeded (HTTP 429)", Some(&werr));
            }
            // errorHandler returns the response with the error; the outer http.Client
            // (retryablehttp's StandardClient) logs that through Go's standard logger.
            env.log("RoundTripper returned a response & error; ignoring response");
        }
        Err(go(url_error(&req.method, &req.url, &werr)))
    }

    /// `featureflags.GetCache().GetBool(..., "...enableTelemetryForGoDriver")` as
    /// `isTelemetryEnabled` reads it (errors mean "disabled").
    fn telemetry_enabled(&self) -> Result<bool> {
        let cached = {
            let f = self
                .flags
                .lock()
                .map_err(|_| unsupported("poisoned flag cache"))?;
            f.flags.clone()
        };
        let flags = match cached {
            Some(f) => f,
            None => match self.fetch_flags()? {
                Some(f) => {
                    let mut c = self
                        .flags
                        .lock()
                        .map_err(|_| unsupported("poisoned flag cache"))?;
                    c.flags = Some(f.clone());
                    f
                }
                None => return Ok(false),
            },
        };
        let raw = flags
            .get("databricks.partnerplatform.clientConfigsFeatureFlags.enableTelemetryForGoDriver")
            .cloned()
            .unwrap_or_default();
        if raw.is_empty() || raw.trim() == "null" {
            return Ok(false);
        }
        match gojson::parse(raw.as_bytes()) {
            Some(JValue::Bool(b)) => Ok(b),
            Some(JValue::Null) => Ok(false),
            _ => Ok(false),
        }
    }

    /// `fetchFeatureFlags`; None on any failure (Go then treats telemetry as disabled).
    fn fetch_flags(&self) -> Result<Option<BTreeMap<String, String>>> {
        let host = if self.cfg.host.contains("://") {
            self.cfg.host.clone()
        } else {
            format!("https://{}", self.cfg.host)
        };
        let url = format!(
            "{}/api/2.0/connector-service/feature-flags/GOLANG/{DRIVER_VERSION}",
            host.trim_end_matches('/')
        );
        let mut req = HttpRequest::new("GET", &url, ClientKind::SqlDriver);
        req.set_header("User-Agent", &self.user_agent);
        let r = match self.http_do(req, Method::Unknown, true) {
            Ok(r) => r,
            Err(Error::Go(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if r.status_code != 200 {
            return Ok(None);
        }
        let Some(j) = gojson::parse(&r.body) else {
            return Ok(None);
        };
        let mut flags = BTreeMap::new();
        if let JValue::Obj(_) = j {
            match j.field("flags") {
                None | Some(JValue::Null) => {}
                Some(JValue::Arr(items)) => {
                    for it in items {
                        let (Ok(n), Ok(v)) = (
                            gojson::string_field(it, "name"),
                            gojson::string_field(it, "value"),
                        ) else {
                            return Ok(None);
                        };
                        if !matches!(it, JValue::Obj(_) | JValue::Null) {
                            return Ok(None);
                        }
                        flags.insert(n.unwrap_or_default(), v.unwrap_or_default());
                    }
                }
                Some(_) => return Ok(None),
            }
        } else if j != JValue::Null {
            return Ok(None);
        }
        Ok(Some(flags))
    }

    /// `connector.Connect`.
    pub fn connect(&self) -> Result<Conn> {
        {
            let mut f = self
                .flags
                .lock()
                .map_err(|_| unsupported("poisoned flag cache"))?;
            f.refcount += 1;
        }
        let r = self.connect_inner();
        if r.is_err() {
            self.release_flags();
        }
        r
    }

    fn release_flags(&self) {
        if let Ok(mut f) = self.flags.lock() {
            f.refcount -= 1;
            if f.refcount <= 0 {
                *f = FlagCache::default();
            }
        }
    }

    fn endpoint(&self) -> Result<String> {
        let c = &self.cfg;
        if c.host.is_empty() {
            return Err(go(driver_error(
                "error initializing thrift client",
                Some("databricks: missing Hostname"),
            )));
        }
        if c.port == 0 {
            return Err(go(driver_error(
                "error initializing thrift client",
                Some("databricks: missing Port"),
            )));
        }
        if c.http_path.is_empty() && c.host != "localhost" {
            return Err(go(driver_error(
                "error initializing thrift client",
                Some("databricks: missing HTTP Path"),
            )));
        }
        if c.host.contains(':') || c.host.contains('%') {
            return Err(unsupported("an IPv6 or unusual host in the endpoint URL"));
        }
        let raw = format!("{}://{}:{}{}", c.protocol, c.host, c.port, c.http_path);
        match neturl::parse(&raw) {
            Ok(u) => Ok(u.string()),
            Err(datasource_rs::Error::Go(e)) => Err(go(request_error("invalid URL", Some(&e)))),
            Err(datasource_rs::Error::Unsupported(m)) => Err(unsupported(m)),
        }
    }

    fn connect_inner(&self) -> Result<Conn> {
        let endpoint = self.endpoint()?;
        let mut conn = Conn {
            endpoint,
            seq: 0,
            session: None,
            server_protocol: 0,
            session_ok: false,
        };
        // OpenSession
        let mut ns = TStruct::new();
        if !self.cfg.catalog.is_empty() {
            ns.push(1, TValue::str(&self.cfg.catalog));
        }
        if !self.cfg.schema.is_empty() {
            ns.push(2, TValue::str(&self.cfg.schema));
        }
        let req = TStruct::new()
            .with(1, TValue::I32(0))
            .with(4, TValue::string_map(&self.cfg.session_params))
            .with(1282, TValue::I64(i64::from(V8)))
            .with(1284, TValue::Struct(ns))
            .with(1285, TValue::Bool(true));
        let resp = match self.call(&mut conn, Method::OpenSession, req) {
            Ok(r) => r,
            Err(Error::Go(e)) => {
                return Err(go(request_error(
                    &format!(
                        "error connecting: host={} port={}, httpPath={}",
                        self.cfg.host, self.cfg.port, self.cfg.http_path
                    ),
                    Some(&e),
                )));
            }
            Err(e) => return Err(e),
        };
        let status = status_of(&resp)?;
        if status.code == 3 && status.sql_state == "KP001" {
            return Err(unsupported(
                "a Reyden/Real-Time warehouse that rejects Thrift (the kernel backend is not ported)",
            ));
        }
        if let Some(e) = status.check() {
            return Err(go(request_error(
                &format!(
                    "error connecting: host={} port={}, httpPath={}",
                    self.cfg.host, self.cfg.port, self.cfg.http_path
                ),
                Some(&e),
            )));
        }
        let Some(proto) = resp.get_i32(2) else {
            return Err(unsupported(
                "OpenSession response without serverProtocolVersion",
            ));
        };
        conn.server_protocol = proto;
        conn.session_ok = status.code == 0;
        conn.session = resp.get_struct(3).map(session_handle).transpose()?;
        // telemetry.InitializeForConnection
        if self.telemetry != TelemetryPolicy::Off
            && self.telemetry_enabled()?
            && self.telemetry == TelemetryPolicy::Unsupported
        {
            return Err(unsupported(
                "the server enables databricks-sql-go usage telemetry (uploads to /telemetry-ext are not ported)",
            ));
        }
        Ok(conn)
    }

    /// One TCLIService call: Thrift over HTTP POST, `handleClientMethodError` on
    /// transport errors. The response struct is returned undecoded.
    fn call(&self, conn: &mut Conn, method: Method, req: TStruct) -> Result<TStruct> {
        conn.seq = conn.seq.wrapping_add(1);
        let seq = conn.seq;
        let body = thrift::encode_call(method.name(), seq, req);
        let mut hr = HttpRequest::new("POST", &conn.endpoint, ClientKind::SqlDriver);
        hr.set_header("Content-Type", "application/x-thrift");
        hr.add_header("User-Agent", &self.user_agent);
        hr.body = Some(body);
        let r = match self.http_do(hr, method, false) {
            Ok(r) => r,
            Err(Error::Go(e)) => {
                if e.contains("Invalid SessionHandle") {
                    self.bad_conn
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                return Err(go(request_error(method.request_error_msg(), Some(&e))));
            }
            Err(e) => return Err(e),
        };
        let msg = thrift::decode_message(&r.body).map_err(|_| {
            unsupported("malformed Thrift response (Go's protocol error text is not reproduced)")
        })?;
        if msg.name != method.name() || msg.seq_id != seq {
            return Err(unsupported(
                "Thrift response with a wrong method name or sequence id",
            ));
        }
        if msg.mtype == thrift::EXCEPTION {
            return Err(unsupported(format!(
                "Thrift application exception: {}",
                thrift::application_exception_text(&msg.body)
            )));
        }
        if msg.mtype != thrift::REPLY {
            return Err(unsupported("Thrift response with an invalid message type"));
        }
        match msg.body.get_struct(0) {
            Some(s) => {
                // Required TStatus.
                if s.get_struct(1).is_none() {
                    return Err(unsupported("Thrift response without the required status"));
                }
                Ok(s.clone())
            }
            None => Err(unsupported(format!(
                "{} failed: unknown result",
                method.name()
            ))),
        }
    }

    /// `backend.Execute` + `conn.QueryContext` up to the Rows: run `query` with positional
    /// string parameters.
    pub fn query(&self, conn: &mut Conn, query: &str, args: &[&str]) -> Result<Rows> {
        let Some(session) = conn.session.clone() else {
            return Err(unsupported(
                "query on a connection without a session handle",
            ));
        };
        let mut req = TStruct::new()
            .with(1, TValue::Struct(session))
            .with(2, TValue::str(query))
            .with(4, TValue::Bool(true));
        if self.cfg.query_timeout_secs != 0 {
            req.push(5, TValue::I64(self.cfg.query_timeout_secs));
        }
        let p = conn.server_protocol;
        if p >= V1 {
            req.push(
                1281,
                TValue::Struct(TStruct::new().with(1, TValue::I64(self.cfg.max_rows))),
            );
        }
        if p >= V5 {
            req.push(1282, TValue::Bool(true));
        }
        if p >= V3 && self.cfg.use_cloud_fetch {
            req.push(1283, TValue::Bool(true));
        }
        if p >= V5 {
            req.push(
                1286,
                TValue::Struct(
                    TStruct::new()
                        .with(1, TValue::Bool(true))
                        .with(2, TValue::Bool(false))
                        .with(3, TValue::Bool(true))
                        .with(4, TValue::Bool(false)),
                ),
            );
        }
        if p >= V8 && !args.is_empty() {
            let params = args
                .iter()
                .map(|a| {
                    TValue::Struct(
                        TStruct::new()
                            .with(3, TValue::str("STRING"))
                            .with(4, TValue::Struct(TStruct::new().with(1, TValue::str(a)))),
                    )
                })
                .collect();
            req.push(1288, TValue::List(ttype::STRUCT, params));
        }
        let resp = match self.call(conn, Method::ExecuteStatement, req) {
            Ok(r) => r,
            Err(Error::Go(e)) => return Err(go(execution_error("failed to execute query", &e))),
            Err(e) => return Err(e),
        };
        let st = status_of(&resp)?;
        let op_handle = resp.get_struct(2).map(op_handle).transpose()?;
        let exec_err = |cause: String| go(execution_error("failed to execute query", &cause));
        if let Some(e) = st.check() {
            // The statement failed at execute time; the operation is closed if a handle
            // came back (conn.QueryContext -> op.ExecutionError; no Close for a query).
            return Err(exec_err(e));
        }
        let direct = resp.get_struct(1281).cloned();
        let terminal = |s: &TStruct| -> Result<()> {
            let state = s.get_i32(2);
            match state {
                Some(2) => Ok(()),
                Some(3) | Some(4) | Some(5) | Some(8) => {
                    let display = s.get_string(1281)?.unwrap_or_default();
                    Err(exec_err(format!(
                        "unexpected operation state {}: {display}",
                        state_name(state)
                    )))
                }
                _ => Err(exec_err(driver_error(
                    &format!(
                        "invalid operation state {}. This should not have happened",
                        state_name(state)
                    ),
                    None,
                ))),
            }
        };
        let op_status: Option<TStruct>;
        match &direct {
            Some(d) => {
                let os = d.get_struct(1).cloned().unwrap_or_default();
                match os.get_i32(2) {
                    Some(0) | Some(7) | Some(1) => {
                        let polled = self.poll(conn, op_handle.as_ref())?;
                        terminal(&polled)?;
                        op_status = Some(polled);
                    }
                    _ => {
                        terminal(&os)?;
                        op_status = Some(os);
                    }
                }
            }
            None => {
                let polled = self.poll(conn, op_handle.as_ref())?;
                terminal(&polled)?;
                op_status = Some(polled);
            }
        }
        let _ = op_status;
        Rows::new(self, conn, op_handle, direct)
    }

    fn poll(&self, conn: &mut Conn, h: Option<&TStruct>) -> Result<TStruct> {
        let Some(h) = h else {
            return Err(unsupported("polling an operation without a handle"));
        };
        loop {
            self.env.sleep(Duration::from_secs(1));
            let req = TStruct::new().with(1, TValue::Struct(h.clone()));
            let resp = match self.call(conn, Method::GetOperationStatus, req) {
                Ok(r) => r,
                Err(Error::Go(e)) => {
                    return Err(go(execution_error("failed to execute query", &e)));
                }
                Err(e) => return Err(e),
            };
            if let Some(e) = status_of(&resp)?.check() {
                return Err(go(execution_error("failed to execute query", &e)));
            }
            match resp.get_i32(2) {
                Some(0) | Some(7) | Some(1) => continue,
                _ => return Ok(resp),
            }
        }
    }

    fn close_operation(&self, conn: &mut Conn, h: &TStruct) -> Result<()> {
        let req = TStruct::new().with(1, TValue::Struct(h.clone()));
        let resp = self.call(conn, Method::CloseOperation, req)?;
        if let Some(e) = status_of(&resp)?.check() {
            return Err(go(e));
        }
        Ok(())
    }

    fn fetch(&self, conn: &mut Conn, h: &TStruct) -> Result<TStruct> {
        let req = TStruct::new()
            .with(1, TValue::Struct(h.clone()))
            .with(2, TValue::I32(0))
            .with(3, TValue::I64(self.cfg.max_rows))
            .with(1283, TValue::Bool(true));
        let resp = self.call(conn, Method::FetchResults, req)?;
        if let Some(e) = status_of(&resp)?.check() {
            return Err(go(e));
        }
        Ok(resp)
    }

    /// `conn.Close`: CloseSession. Its errors are dropped by database/sql's `db.Close`
    /// caller (tbls ignores them), so only `Unsupported` comes back.
    pub fn close(&self, conn: &mut Conn) -> Result<()> {
        let r = match conn.session.clone() {
            None => Ok(()),
            Some(s) => {
                let req = TStruct::new().with(1, TValue::Struct(s));
                match self.call(conn, Method::CloseSession, req) {
                    Ok(_) | Err(Error::Go(_)) => Ok(()),
                    Err(e) => Err(e),
                }
            }
        };
        self.release_flags();
        r
    }
}

fn stopped_after_redirects(e: &str) -> bool {
    // `stopped after \d+ redirects\z`
    let Some(i) = e.rfind("stopped after ") else {
        return false;
    };
    let rest = &e[i + "stopped after ".len()..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    !digits.is_empty() && rest[digits.len()..] == *" redirects"
}

/// The retryablehttp `Backoff` of databricks-sql-go.
fn backoff(min: Duration, max: Duration, attempt: i64, resp: Option<&HttpResponse>) -> Duration {
    if let Some(r) = resp
        && r.has_header("Retry-After")
        && let Ok(s) = r.header("Retry-After").parse::<i64>()
    {
        return Duration::from_secs(u64::try_from(s).unwrap_or(0));
    }
    let mult = 2f64.powi(i32::try_from(attempt).unwrap_or(30)) * min.as_nanos() as f64;
    let sleep = Duration::from_nanos(mult.min(u64::MAX as f64) as u64);
    if sleep > max { max } else { sleep }
}

fn state_name(s: Option<i32>) -> &'static str {
    match s {
        Some(0) => "INITIALIZED_STATE",
        Some(1) => "RUNNING_STATE",
        Some(2) => "FINISHED_STATE",
        Some(3) => "CANCELED_STATE",
        Some(4) => "CLOSED_STATE",
        Some(5) => "ERROR_STATE",
        Some(6) => "UKNOWN_STATE",
        Some(7) => "PENDING_STATE",
        Some(8) => "TIMEDOUT_STATE",
        _ => "<UNSET>",
    }
}

struct Status {
    code: i32,
    sql_state: String,
    error_message: String,
}

impl Status {
    /// `client.CheckStatus`.
    fn check(&self) -> Option<String> {
        match self.code {
            3 => Some(self.error_message.clone()),
            4 => Some("thrift: invalid handle".into()),
            _ => None,
        }
    }
}

fn status_of(resp: &TStruct) -> Result<Status> {
    let Some(s) = resp.get_struct(1) else {
        return Err(unsupported("response without status"));
    };
    let Some(code) = s.get_i32(1) else {
        return Err(unsupported("status without statusCode"));
    };
    Ok(Status {
        code,
        sql_state: s.get_string(3)?.unwrap_or_default(),
        error_message: s.get_string(5)?.unwrap_or_default(),
    })
}

/// Re-encode a `THandleIdentifier` as Go's generated code writes it.
fn handle_identifier(s: &TStruct) -> Result<TStruct> {
    let (Some(g), Some(sec)) = (s.get_binary(1), s.get_binary(2)) else {
        return Err(unsupported("handle identifier without guid/secret"));
    };
    Ok(TStruct::new()
        .with(1, TValue::Binary(g.to_vec()))
        .with(2, TValue::Binary(sec.to_vec())))
}

fn session_handle(s: &TStruct) -> Result<TStruct> {
    let Some(id) = s.get_struct(1) else {
        return Err(unsupported("session handle without sessionId"));
    };
    Ok(TStruct::new().with(1, TValue::Struct(handle_identifier(id)?)))
}

fn op_handle(s: &TStruct) -> Result<TStruct> {
    let (Some(id), Some(t), Some(has)) = (s.get_struct(1), s.get_i32(2), s.get_bool(3)) else {
        return Err(unsupported("operation handle missing required fields"));
    };
    let mut h = TStruct::new()
        .with(1, TValue::Struct(handle_identifier(id)?))
        .with(2, TValue::I32(t))
        .with(3, TValue::Bool(has));
    if let Some(d) = s.get_double(4) {
        h.push(4, TValue::Double(d));
    }
    Ok(h)
}

/// One open session (driver conn).
#[derive(Debug)]
pub struct Conn {
    endpoint: String,
    seq: i32,
    session: Option<TStruct>,
    server_protocol: i32,
    /// `IsValid`: the OpenSession status code was SUCCESS.
    session_ok: bool,
}

impl Conn {
    /// `conn.IsValid()`.
    pub fn valid(&self) -> bool {
        self.session_ok
    }
}

// ---------------------------------------------------------------------------------------
// Rows

/// A Thrift column description.
#[derive(Debug, Clone)]
pub struct ColumnDesc {
    pub name: String,
    /// TTypeId of the first type entry.
    pub type_id: i32,
}

fn table_schema(md: &TStruct) -> Result<Option<Vec<ColumnDesc>>> {
    let Some(s) = md.get_struct(2) else {
        return Ok(None);
    };
    let Some((_, cols)) = s.get_list(1) else {
        return Err(unsupported("table schema without columns"));
    };
    let mut out = Vec::new();
    for c in cols {
        let TValue::Struct(c) = c else {
            return Err(unsupported("column description of the wrong type"));
        };
        let name = c
            .get_string(1)?
            .ok_or_else(|| unsupported("column without a name"))?;
        let td = c
            .get_struct(2)
            .ok_or_else(|| unsupported("column without a type"))?;
        // `column.TypeDesc.Types[0].PrimitiveEntry` then `entry.Type`: an empty list and a
        // non-primitive entry are Go panics (ADR-024).
        let entry = match td.get_list(1) {
            None => return Err(Error::Unsupported(godiag::crash::index_out_of_range(0, 0))),
            Some((_, l)) => match l.first() {
                Some(TValue::Struct(e)) => e,
                None => return Err(Error::Unsupported(godiag::crash::index_out_of_range(0, 0))),
                Some(_) => return Err(unsupported("type entry of the wrong type")),
            },
        };
        let prim = entry
            .get_struct(1)
            .ok_or_else(|| Error::Unsupported(godiag::crash::nil_dereference()))?;
        let t = prim
            .get_i32(1)
            .ok_or_else(|| unsupported("primitive type entry without a type"))?;
        out.push(ColumnDesc { name, type_id: t });
    }
    Ok(Some(out))
}

/// The rows of one page, already converted to Go driver values.
struct Page {
    start: i64,
    rows: Vec<Vec<arrow::Value>>,
}

impl Page {
    fn contains(&self, i: i64) -> bool {
        let n = i64::try_from(self.rows.len()).unwrap_or(i64::MAX);
        n > 0 && i >= self.start && i < self.start + n
    }
}

/// `rows` of databricks-sql-go (one per query).
pub struct Rows {
    op_handle: Option<TStruct>,
    metadata: Option<TStruct>,
    schema: Option<Vec<ColumnDesc>>,
    page: Option<Page>,
    /// The result page iterator.
    delim_start: i64,
    delim_count: i64,
    is_finished: bool,
    closed_on_server: bool,
    pending: VecDeque<TStruct>,
    next_row: i64,
    eof: bool,
}

impl Rows {
    fn new(
        c: &Connector,
        conn: &mut Conn,
        op_handle: Option<TStruct>,
        direct: Option<TStruct>,
    ) -> Result<Rows> {
        let mut r = Rows {
            op_handle,
            metadata: None,
            schema: None,
            page: None,
            delim_start: 0,
            delim_count: 0,
            is_finished: false,
            closed_on_server: false,
            pending: VecDeque::new(),
            next_row: 0,
            eof: false,
        };
        if let Some(d) = &direct {
            if let Some(md) = d.get_struct(2) {
                r.metadata = Some(md.clone());
                r.schema = table_schema(md)?;
            }
            // makeRowScanner(directResults.ResultSet): the schema first (an RPC when the
            // direct results carry no metadata), then the rows.
            r.ensure_schema(c, conn)?;
            if let Some(fr) = d.get_struct(3) {
                match fr.get_struct(3) {
                    Some(rs) => r.make_scanner(c, conn, rs)?,
                    None => {
                        return Err(go(driver_error(
                            "databricks: unknown rows representation",
                            None,
                        )));
                    }
                }
            }
            r.closed_on_server = d.get_struct(4).is_some();
        }
        if let Some(p) = &r.page {
            r.delim_start = p.start;
            r.delim_count = i64::try_from(p.rows.len()).unwrap_or(0);
        }
        r.is_finished = r.closed_on_server;
        Ok(r)
    }

    /// `getResultSetSchema`.
    fn ensure_schema(&mut self, c: &Connector, conn: &mut Conn) -> Result<()> {
        if self.schema.is_some() {
            return Ok(());
        }
        let Some(h) = self.op_handle.clone() else {
            return Err(unsupported(
                "result set metadata of an operation without a handle",
            ));
        };
        let req = TStruct::new().with(1, TValue::Struct(h));
        let resp = match c.call(conn, Method::GetResultSetMetadata, req) {
            Ok(r) => r,
            Err(Error::Go(e)) => {
                return Err(go(request_error(
                    "databricks: Rows instance failed to retrieve result set metadata",
                    Some(&e),
                )));
            }
            Err(e) => return Err(e),
        };
        if let Some(e) = status_of(&resp)?.check() {
            return Err(go(request_error(
                "databricks: Rows instance failed to retrieve result set metadata",
                Some(&e),
            )));
        }
        self.schema = table_schema(&resp)?;
        self.metadata = Some(resp);
        if self.schema.is_none() {
            return Err(unsupported(
                "result set metadata without a schema (Go panics)",
            ));
        }
        Ok(())
    }

    /// `rows.Columns()`.
    pub fn columns(&mut self, c: &Connector, conn: &mut Conn) -> Result<Vec<String>> {
        self.ensure_schema(c, conn)?;
        Ok(self
            .schema
            .as_ref()
            .map(|s| s.iter().map(|x| x.name.clone()).collect())
            .unwrap_or_default())
    }

    /// `makeRowScanner(fetchResults)`: convert a TRowSet into driver values.
    fn make_scanner(&mut self, c: &Connector, conn: &mut Conn, rs: &TStruct) -> Result<()> {
        self.ensure_schema(c, conn)?;
        let schema = self.schema.clone().unwrap_or_default();
        let start = rs
            .get_i64(1)
            .ok_or_else(|| unsupported("row set without startRowOffset"))?;
        if rs.get_list(2).is_none() {
            return Err(unsupported("row set without the required rows list"));
        }
        let rows = if let Some((_, cols)) = rs.get_list(3) {
            column_rows(&schema, cols)?
        } else if let Some((_, batches)) = rs.get_list(1281) {
            let md = self.metadata.clone().unwrap_or_default();
            let mut out = Vec::new();
            for b in batches {
                let TValue::Struct(b) = b else {
                    return Err(unsupported("arrow batch of the wrong type"));
                };
                let (Some(bytes), Some(n)) = (b.get_binary(1), b.get_i64(2)) else {
                    return Err(unsupported("arrow batch missing required fields"));
                };
                out.extend(arrow_rows(&schema, &md, bytes, n)?);
            }
            out
        } else if let Some((_, links)) = rs.get_list(1282) {
            let md = self.metadata.clone().unwrap_or_default();
            cloud_fetch_rows(c, &schema, &md, links)?
        } else {
            return Err(go(driver_error(
                "databricks: unknown rows representation",
                None,
            )));
        };
        self.page = Some(Page { start, rows });
        Ok(())
    }

    /// `rows.Next(dest)`: Some(values) or None at the end. Errors are what Go's
    /// `rows.Next` returns (database/sql then stops iterating).
    pub fn next(&mut self, c: &Connector, conn: &mut Conn) -> Result<Option<Vec<arrow::Value>>> {
        if self.eof {
            return Ok(None);
        }
        let in_page = self
            .page
            .as_ref()
            .is_some_and(|p| p.contains(self.next_row));
        if !in_page && !self.fetch_page(c, conn)? {
            self.eof = true;
            return Ok(None);
        }
        let Some(p) = &self.page else {
            return Err(unsupported("no page"));
        };
        let idx = usize::try_from(self.next_row - p.start).unwrap_or(usize::MAX);
        let Some(row) = p.rows.get(idx) else {
            return Err(unsupported("row outside its page"));
        };
        let ncols = self.schema.as_ref().map(Vec::len).unwrap_or(0);
        let mut out = row.clone();
        out.resize(ncols, arrow::Value::Nil);
        self.next_row += 1;
        Ok(Some(out))
    }

    /// `fetchResultPage` through the `resultPageIterator`. Ok(false) = io.EOF.
    fn fetch_page(&mut self, c: &Connector, conn: &mut Conn) -> Result<bool> {
        // HasNext
        if self.pending.is_empty() {
            if self.is_finished {
                return Ok(false);
            }
            match self.next_page(c, conn) {
                Ok(Some(p)) => {
                    let more = p.get_bool(2).unwrap_or(false);
                    self.pending.push_back(p);
                    if !more {
                        self.close_iter(c, conn).ok();
                    }
                }
                Ok(None) => {
                    let _ = self.close_iter(c, conn);
                    self.is_finished = true;
                    return Ok(false);
                }
                Err(e) => {
                    let _ = self.close_iter(c, conn);
                    self.is_finished = true;
                    return Err(e);
                }
            }
        }
        let Some(p) = self.pending.pop_front() else {
            return Ok(false);
        };
        if let Some(md) = p.get_struct(1281) {
            // includeResultSetMetadata: the generated code keeps it on the response; the
            // row scanner reads r.resultSetMetadata, which Go does not replace here.
            let _ = md;
        }
        let Some(rs) = p.get_struct(3) else {
            return Err(unsupported("FetchResults without results (Go panics)"));
        };
        self.make_scanner(c, conn, rs)?;
        if !self
            .page
            .as_ref()
            .is_some_and(|pg| pg.contains(self.next_row))
        {
            return Err(go(driver_error(
                "databricks: row number is in an invalid state",
                None,
            )));
        }
        Ok(true)
    }

    /// `getNextPage`: Ok(None) = io.EOF.
    fn next_page(&mut self, c: &Connector, conn: &mut Conn) -> Result<Option<TStruct>> {
        if self.is_finished {
            return Ok(None);
        }
        let next = self.delim_start + self.delim_count;
        let mut result = None;
        loop {
            let contains = self.delim_count > 0
                && next >= self.delim_start
                && next < self.delim_start + self.delim_count;
            if contains {
                break;
            }
            // direction
            if next < self.delim_start {
                if self.delim_start == 0 {
                    return Err(go(driver_error(
                        "databricks: unable to fetch row page prior to start of results",
                        None,
                    )));
                }
                return Err(unsupported("fetching backwards"));
            }
            if self.is_finished {
                return Ok(None);
            }
            let Some(h) = self.op_handle.clone() else {
                return Err(unsupported(
                    "fetching results of an operation without a handle",
                ));
            };
            let p = match c.fetch(conn, &h) {
                Ok(p) => p,
                Err(Error::Go(e)) => {
                    return Err(go(request_error(
                        "databricks: Rows instance failed to retrieve results",
                        Some(&e),
                    )));
                }
                Err(e) => return Err(e),
            };
            let Some(rs) = p.get_struct(3) else {
                return Err(unsupported("FetchResults without results (Go panics)"));
            };
            self.delim_start = rs
                .get_i64(1)
                .ok_or_else(|| unsupported("row set without startRowOffset"))?;
            self.delim_count = count_rows(rs);
            self.is_finished = !p.get_bool(2).unwrap_or(false);
            result = Some(p);
        }
        Ok(result)
    }

    fn close_iter(&mut self, c: &Connector, conn: &mut Conn) -> Result<()> {
        if !self.closed_on_server {
            self.closed_on_server = true;
            if let Some(h) = self.op_handle.clone() {
                return c.close_operation(conn, &h);
            }
        }
        Ok(())
    }

    /// `rows.Close()`.
    pub fn close(&mut self, c: &Connector, conn: &mut Conn) -> Result<()> {
        match self.close_iter(c, conn) {
            Ok(()) => Ok(()),
            Err(Error::Go(e)) => Err(go(request_error(
                "databricks: Rows instance Close operation failed",
                Some(&e),
            ))),
            Err(e) => Err(e),
        }
    }
}

/// `rowscanner.CountRows`.
fn count_rows(rs: &TStruct) -> i64 {
    if let Some((_, b)) = rs.get_list(1281) {
        return b
            .iter()
            .map(|x| match x {
                TValue::Struct(s) => s.get_i64(2).unwrap_or(0),
                _ => 0,
            })
            .sum();
    }
    if let Some((_, l)) = rs.get_list(1282) {
        return l
            .iter()
            .map(|x| match x {
                TValue::Struct(s) => s.get_i64(4).unwrap_or(0),
                _ => 0,
            })
            .sum();
    }
    if let Some((_, cols)) = rs.get_list(3) {
        for c in cols {
            if let TValue::Struct(c) = c {
                for id in 1..=8 {
                    if let Some(v) = c.get_struct(id)
                        && let Some((_, vals)) = v.get_list(1)
                    {
                        return i64::try_from(vals.len()).unwrap_or(0);
                    }
                }
            }
        }
    }
    0
}

fn is_null(nulls: &[u8], pos: usize) -> bool {
    nulls
        .get(pos / 8)
        .is_some_and(|b| b & (1 << (pos % 8)) != 0)
}

/// `columnRowScanner.ScanRow` for every row of a column-based row set.
fn column_rows(schema: &[ColumnDesc], cols: &[TValue]) -> Result<Vec<Vec<arrow::Value>>> {
    let mut n = 0usize;
    for c in cols {
        if let TValue::Struct(c) = c {
            for id in 1..=8 {
                if let Some(v) = c.get_struct(id)
                    && let Some((_, vals)) = v.get_list(1)
                {
                    n = vals.len();
                    break;
                }
            }
            break;
        }
    }
    if cols.len() < schema.len() {
        return Err(unsupported(
            "fewer result columns than schema columns (Go panics)",
        ));
    }
    let mut rows = Vec::with_capacity(n);
    for r in 0..n {
        let mut row = Vec::with_capacity(schema.len());
        for (i, desc) in schema.iter().enumerate() {
            let Some(TValue::Struct(col)) = cols.get(i) else {
                return Err(unsupported("column of the wrong type"));
            };
            row.push(column_value(col, desc, r)?);
        }
        rows.push(row);
    }
    Ok(rows)
}

fn column_value(col: &TStruct, desc: &ColumnDesc, r: usize) -> Result<arrow::Value> {
    use arrow::Value;
    for id in 1..=8i16 {
        let Some(tv) = col.get_struct(id) else {
            continue;
        };
        let (Some((_, vals)), Some(nulls)) = (tv.get_list(1), tv.get_binary(2)) else {
            return Err(unsupported("typed column missing values/nulls"));
        };
        if is_null(nulls, r) {
            continue;
        }
        let Some(v) = vals.get(r) else {
            return Err(unsupported(
                "row index beyond the column values (Go panics)",
            ));
        };
        return Ok(match (id, v) {
            (7, TValue::Binary(b)) => {
                // DATE / TIMESTAMP strings are parsed into time.Time by Go
                // (rowscanner.HandleDateTime in UTC).
                if desc.type_id == 8 || desc.type_id == 17 {
                    match std::str::from_utf8(b)
                        .ok()
                        .and_then(|s| crate::govalue::parse_datetime_utc(s, desc.type_id == 8))
                    {
                        Some(t) => Value::Time(t),
                        None => Value::Unsupported(
                            "a date/time string Go cannot parse (it returns an error)".into(),
                        ),
                    }
                } else {
                    match String::from_utf8(b.clone()) {
                        Ok(s) => Value::Str(s),
                        Err(_) => Value::Unsupported("a string that is not valid UTF-8".into()),
                    }
                }
            }
            (2, TValue::Byte(x)) => Value::Int(i64::from(*x)),
            (3, TValue::I16(x)) => Value::Int(i64::from(*x)),
            (4, TValue::I32(x)) => Value::Int(i64::from(*x)),
            (5, TValue::I64(x)) => Value::Int(*x),
            (1, TValue::Bool(x)) => Value::Bool(*x),
            (6, TValue::Double(x)) => Value::Float64(*x),
            (8, TValue::Binary(b)) => Value::Bytes(b.clone()),
            _ => return Err(unsupported("column value of an unexpected type")),
        });
    }
    Ok(arrow::Value::Nil)
}

/// The Arrow schema bytes the row scanner uses (`tGetResultSetMetadataRespToArrowSchema`).
fn arrow_schema_bytes(schema: &[ColumnDesc], md: &TStruct) -> Result<Vec<u8>> {
    if let Some(b) = md.get_binary(1283) {
        return Ok(b.to_vec());
    }
    // Go builds an Arrow schema from the Thrift schema; complex types fail.
    for c in schema {
        if matches!(c.type_id, 10..=12) {
            let n = match c.type_id {
                10 => "ARRAY",
                11 => "MAP",
                _ => "STRUCT",
            };
            return Err(go(driver_error(
                "databricks: arrow row scanner failed to convert schema",
                Some(&format!(
                    "databricks: arrow native values for {n} require arrow schema"
                )),
            )));
        }
    }
    Err(unsupported(
        "an Arrow result without an Arrow schema (Go serializes one from the Thrift schema)",
    ))
}

fn arrow_rows(
    schema: &[ColumnDesc],
    md: &TStruct,
    batch: &[u8],
    declared: i64,
) -> Result<Vec<Vec<arrow::Value>>> {
    let sb = arrow_schema_bytes(schema, md)?;
    if md.get_bool(1282).unwrap_or(false) {
        // lz4Compressed: Go only decompresses when it asked for LZ4 (it never does).
    }
    let mut stream = sb.clone();
    stream.extend_from_slice(batch);
    records_to_rows(schema, &stream, declared)
}

fn records_to_rows(
    schema: &[ColumnDesc],
    stream: &[u8],
    declared: i64,
) -> Result<Vec<Vec<arrow::Value>>> {
    let (fields, records) = arrow::read_records(stream)?;
    if fields.len() > schema.len() {
        return Err(unsupported(
            "more Arrow fields than Thrift columns (Go panics)",
        ));
    }
    let total: usize = records.iter().map(|r| r.num_rows).sum();
    if i64::try_from(total).ok() != Some(declared) {
        return Err(unsupported(
            "Arrow batch row count differs from the declared rowCount",
        ));
    }
    let mut rows = Vec::with_capacity(total);
    for rec in &records {
        for i in 0..rec.num_rows {
            let mut row = Vec::with_capacity(schema.len());
            for (ci, desc) in schema.iter().enumerate() {
                match rec.columns.get(ci) {
                    None => row.push(arrow::Value::Nil),
                    Some(col) => row.push(arrow::column_value(col, i, desc.type_id == 8)),
                }
            }
            rows.push(row);
        }
    }
    Ok(rows)
}

/// CloudFetch: download every result link (Go downloads up to `maxDownloadThreads` in
/// parallel; the requests are the same, their order is not deterministic in Go).
fn cloud_fetch_rows(
    c: &Connector,
    schema: &[ColumnDesc],
    md: &TStruct,
    links: &[TValue],
) -> Result<Vec<Vec<arrow::Value>>> {
    let sb = arrow_schema_bytes(schema, md).ok();
    let env = c.env();
    let mut rows = Vec::new();
    for l in links {
        let TValue::Struct(l) = l else {
            return Err(unsupported("result link of the wrong type"));
        };
        let (Some(url), Some(expiry), Some(_start), Some(count), Some(_bytes)) = (
            l.get_string(1)?,
            l.get_i64(2),
            l.get_i64(3),
            l.get_i64(4),
            l.get_i64(5),
        ) else {
            return Err(unsupported("result link missing required fields"));
        };
        let data = cloud_fetch_download(c, &url, expiry, l)?;
        // The downloaded file is a whole IPC stream; Go replaces its schema with the
        // metadata schema when the field counts agree (names only).
        let _ = &sb;
        let (fields, records) = arrow::read_records(&data)?;
        if fields.len() > schema.len() {
            return Err(unsupported(
                "more Arrow fields than Thrift columns (Go panics)",
            ));
        }
        let mut n = 0i64;
        for rec in &records {
            for i in 0..rec.num_rows {
                if n >= count {
                    break;
                }
                let mut row = Vec::with_capacity(schema.len());
                for (ci, desc) in schema.iter().enumerate() {
                    match rec.columns.get(ci) {
                        None => row.push(arrow::Value::Nil),
                        Some(col) => row.push(arrow::column_value(col, i, desc.type_id == 8)),
                    }
                }
                rows.push(row);
                n += 1;
            }
        }
        if n != count {
            return Err(unsupported(
                "CloudFetch file with fewer rows than its link declares",
            ));
        }
    }
    let _ = env;
    Ok(rows)
}

fn cloud_fetch_download(c: &Connector, url: &str, expiry: i64, link: &TStruct) -> Result<Vec<u8>> {
    let env = c.env();
    let retry_max = c.cfg.retry_max.max(0);
    let mut last_status = 0u16;
    let mut last_err: Option<String> = None;
    let mut last_retry_after = String::new();
    for attempt in 0..=retry_max {
        if attempt > 0 {
            env.sleep(staging_backoff(
                env,
                attempt,
                c.cfg.retry_wait_min,
                c.cfg.retry_wait_max,
                &last_retry_after,
            ));
        }
        if expiry < env.now_unix() {
            return Err(unsupported(
                "an expired CloudFetch link (Go's row error text is not reproduced)",
            ));
        }
        let mut req = HttpRequest::new("GET", url, ClientKind::Default);
        if let Some((_, _, hs)) = link.get_map(6) {
            let mut hs: Vec<(String, String)> = hs
                .iter()
                .filter_map(|(k, v)| match (k, v) {
                    (TValue::Binary(k), TValue::Binary(v)) => Some((
                        String::from_utf8_lossy(k).into_owned(),
                        String::from_utf8_lossy(v).into_owned(),
                    )),
                    _ => None,
                })
                .collect();
            hs.sort();
            for (k, v) in hs {
                req.set_header(&k, &v);
            }
        }
        match env.round_trip(&req) {
            Err(TransportError::Unsupported(m)) => return Err(unsupported(m)),
            Err(TransportError::Go(e)) => {
                last_err = Some(url_error("GET", url, &e));
                last_status = 0;
                last_retry_after.clear();
                continue;
            }
            Ok(r) => {
                if r.status_code == 200 {
                    return Ok(r.body);
                }
                if (300..400).contains(&r.status_code) && !r.header("Location").is_empty() {
                    return Err(unsupported("an HTTP redirect (not followed by this port)"));
                }
                last_status = r.status_code;
                last_err = None;
                last_retry_after = r.header("Retry-After").to_string();
                if ![408, 429, 500, 502, 503, 504].contains(&r.status_code) {
                    return Err(unsupported(format!(
                        "a CloudFetch download failure (HTTP {}); Go's row error text is not reproduced",
                        r.status_code
                    )));
                }
            }
        }
    }
    let _ = (last_status, last_err);
    Err(unsupported(
        "CloudFetch download failed after retries (Go's error text is not reproduced)",
    ))
}

/// `retry.Backoff` (jittered).
fn staging_backoff(
    env: &dyn Env,
    attempt: i64,
    min: Duration,
    max: Duration,
    retry_after: &str,
) -> Duration {
    if !retry_after.is_empty()
        && let Ok(s) = retry_after.parse::<i64>()
        && s >= 0
    {
        let d = Duration::from_secs(u64::try_from(s).unwrap_or(0));
        return if d > max { max } else { d };
    }
    let expo = min.as_nanos() as f64 * 2f64.powi(i32::try_from(attempt - 1).unwrap_or(30));
    let base = if expo > max.as_nanos() as f64 {
        max
    } else {
        Duration::from_nanos(expo as u64)
    };
    let half = base / 2;
    if half.is_zero() {
        return base;
    }
    let mut b = [0u8; 8];
    env.random_bytes(&mut b);
    let r = u64::from_le_bytes(b) % u64::try_from(half.as_nanos()).unwrap_or(1).max(1);
    half + Duration::from_nanos(r)
}
