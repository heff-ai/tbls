//! Port of the parts of `github.com/databricks/databricks-sdk-go` v0.199.0 that
//! `datasource.AnalyzeDatabricks` uses: `databricks.NewWorkspaceClient` (config resolution
//! and the host-metadata fetch of `EnsureResolved`), PAT and OAuth M2M credentials, and
//! `Tables.Get` (`GET /api/2.1/unity-catalog/tables/{full_name}`) with its error mapping.
//!
//! Not ported (`Unsupported`): configuration from `DATABRICKS_*` / `ARM_*` / `GOOGLE_*` /
//! `ACTIONS_*` environment variables or `~/.databrickscfg` profiles, the other credential
//! strategies of the default chain (they run when M2M cannot get a token, and include
//! running the Azure CLI), and the SDK's transient-error retries (up to five minutes).

use std::sync::Arc;

use datasource_rs::neturl;
use schema_rs::{Error, Result};

use crate::env::{ClientKind, Env, HttpRequest, HttpResponse, TransportError};
use crate::gojson::{self, JValue};
use crate::goutil::url_error;
use crate::sqlgo::ClientCredentials;

pub const SDK_VERSION: &str = "0.199.0";
/// The Go toolchain the reference binary is built with (`go.mod`: go 1.27.3); the SDK
/// reports it in its `User-Agent` (`go/<version>`).
pub const GO_VERSION: &str = "1.27.3";

fn unsupported(m: impl Into<String>) -> Error {
    Error::Unsupported(m.into())
}

/// Environment variables the SDK reads into its config (`ConfigAttributes`).
const CONFIG_ENV: &[&str] = &[
    "DATABRICKS_HOST",
    "DATABRICKS_CLUSTER_ID",
    "DATABRICKS_WAREHOUSE_ID",
    "DATABRICKS_SERVERLESS_COMPUTE_ID",
    "DATABRICKS_METADATA_SERVICE_URL",
    "DATABRICKS_ACCOUNT_ID",
    "DATABRICKS_WORKSPACE_ID",
    "DATABRICKS_GROUP_ID",
    "DATABRICKS_TOKEN",
    "DATABRICKS_USERNAME",
    "DATABRICKS_PASSWORD",
    "DATABRICKS_CONFIG_PROFILE",
    "DATABRICKS_CONFIG_FILE",
    "DATABRICKS_OAUTH_CALLBACK_PORT",
    "DATABRICKS_GOOGLE_SERVICE_ACCOUNT",
    "GOOGLE_CREDENTIALS",
    "DATABRICKS_AZURE_RESOURCE_ID",
    "ARM_USE_MSI",
    "ARM_CLIENT_SECRET",
    "ARM_CLIENT_ID",
    "ARM_TENANT_ID",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ARM_ENVIRONMENT",
    "DATABRICKS_AZURE_LOGIN_APP_ID",
    "DATABRICKS_CLIENT_ID",
    "DATABRICKS_CLIENT_SECRET",
    "DATABRICKS_DISABLE_OAUTH_REFRESH_TOKEN",
    "DATABRICKS_CLI_PATH",
    "DATABRICKS_AUTH_TYPE",
    "DATABRICKS_OIDC_TOKEN_FILEPATH",
    "DATABRICKS_OIDC_TOKEN_ENV",
    "DATABRICKS_DEBUG_TRUNCATE_BYTES",
    "DATABRICKS_DEBUG_HEADERS",
    "DATABRICKS_RATE_LIMIT",
    "DATABRICKS_CLOUD",
    "DATABRICKS_TOKEN_AUDIENCE",
    "DATABRICKS_DISCOVERY_URL",
];

/// Credentials given to `databricks.Config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdkCredentials {
    Pat(String),
    M2m {
        client_id: String,
        client_secret: String,
    },
}

/// `ColumnInfo` of the driver (what `sdkTablesAPIClient.GetTable` copies).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ColumnInfo {
    pub name: String,
    pub type_name: String,
    pub type_text: String,
    pub type_json: String,
    pub position: i64,
    pub nullable: bool,
}

/// `TableInfo` of the driver.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TableInfo {
    pub full_name: String,
    pub columns: Vec<ColumnInfo>,
}

enum Auth {
    Pat(String),
    M2m {
        client_id: String,
        client_secret: String,
        source: Option<ClientCredentials>,
    },
}

/// `*databricks.WorkspaceClient` (the parts used).
pub struct WorkspaceClient {
    env: Arc<dyn Env>,
    /// Sanitized `cfg.Host` (`scheme://host[:port]`).
    host: String,
    workspace_id: String,
    discovery_url: String,
    /// Host metadata named an account or unified host (M2M then uses account endpoints).
    non_workspace_host: bool,
    auth: Auth,
    /// `cfg.AuthType` once authenticated.
    auth_type: Option<&'static str>,
}

/// `useragent.FromContext` base: product, sdk, go, os, then upstream.
fn base_user_agent(env: &dyn Env) -> String {
    let mut s = format!(
        "unknown/0.0.0 databricks-sdk-go/{SDK_VERSION} go/{GO_VERSION} os/{}",
        std::env::consts::OS
    );
    let up = env.getenv("DATABRICKS_SDK_UPSTREAM").unwrap_or_default();
    let upv = env
        .getenv("DATABRICKS_SDK_UPSTREAM_VERSION")
        .unwrap_or_default();
    if !up.is_empty() && !upv.is_empty() {
        if !alphanum_or_semver(&up) || !alphanum_or_semver(&upv) {
            return s;
        }
        s.push_str(&format!(" upstream/{up} upstream-version/{upv}"));
    }
    s
}

fn alphanum(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
}

fn alphanum_or_semver(s: &str) -> bool {
    // Every semver string is also matched by the alphanumeric pattern except build
    // metadata with characters outside it, which cannot occur ('+' and '.' are allowed).
    alphanum(s)
}

/// `useragent.Sanitize`.
fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn cicd_provider(env: &dyn Env) -> &'static str {
    let set = |k: &str| env.getenv(k).is_some();
    let eq = |k: &str, v: &str| env.getenv(k).as_deref() == Some(v);
    if eq("GITHUB_ACTIONS", "true") {
        "github"
    } else if eq("GITLAB_CI", "true") {
        "gitlab"
    } else if set("JENKINS_URL") {
        "jenkins"
    } else if eq("TF_BUILD", "True") {
        "azure-devops"
    } else if eq("CIRCLECI", "true") {
        "circle"
    } else if eq("TRAVIS", "true") {
        "travis"
    } else if set("BITBUCKET_BUILD_NUMBER") {
        "bitbucket"
    } else if set("PROJECT_ID") && set("BUILD_ID") && set("PROJECT_NUMBER") && set("LOCATION") {
        "google-cloud-build"
    } else if set("CODEBUILD_BUILD_ARN") {
        "aws-code-build"
    } else if set("TFC_RUN_ID") {
        "tf-cloud"
    } else {
        ""
    }
}

fn agent_provider(env: &dyn Env) -> String {
    const AGENTS: &[(&str, &str)] = &[
        ("AMP_CURRENT_THREAD_ID", "amp"),
        ("ANTIGRAVITY_AGENT", "antigravity"),
        ("AUGMENT_AGENT", "augment"),
        ("CLAUDECODE", "claude-code"),
        ("CLINE_ACTIVE", "cline"),
        ("CODEX_CI", "codex"),
        ("COPILOT_CLI", "copilot-cli"),
        ("CURSOR_AGENT", "cursor"),
        ("GEMINI_CLI", "gemini-cli"),
        ("GOOSE_TERMINAL", "goose"),
        ("KIRO", "kiro"),
        ("OPENCLAW_SHELL", "openclaw"),
        ("OPENCODE", "opencode"),
        ("PI_CODING_AGENT", "pi"),
        ("VSCODE_AGENT", "vscode-agent"),
        ("WINDSURF_AGENT", "windsurf"),
    ];
    let m: Vec<&str> = AGENTS
        .iter()
        .filter(|(e, _)| env.getenv(e).is_some())
        .map(|(_, p)| *p)
        .collect();
    match m.len() {
        1 => m[0].to_string(),
        0 => {
            let mut v = env.getenv("AGENT").unwrap_or_default();
            if v.is_empty() {
                v = env.getenv("AI_AGENT").unwrap_or_default();
            }
            let mut v = sanitize(&v);
            v.truncate(64);
            v
        }
        _ => "multiple".into(),
    }
}

fn traceparent(env: &dyn Env) -> String {
    let mut t = [0u8; 16];
    let mut p = [0u8; 8];
    env.random_bytes(&mut t);
    env.random_bytes(&mut p);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!("00-{}-{}-01", hex(&t), hex(&p))
}

/// The outcome of one SDK `ApiClient.Do` attempt.
enum Outcome {
    Ok(HttpResponse),
    /// A non-retriable Go error (full text).
    Err(String),
}

impl WorkspaceClient {
    /// `databricks.NewWorkspaceClient(&databricks.Config{Host, Token | ClientID+Secret})`.
    pub fn new(env: Arc<dyn Env>, host: &str, creds: SdkCredentials) -> Result<WorkspaceClient> {
        for k in CONFIG_ENV {
            if env.getenv(k).is_some_and(|v| !v.is_empty()) {
                return Err(unsupported(format!(
                    "databricks-sdk-go configuration from the environment ({k} is set)"
                )));
            }
        }
        // fixHostIfNeeded
        let u = neturl::parse(host).map_err(crate::ds_err)?;
        if u.host.is_empty() || u.hostname().is_empty() || !u.raw_query.is_empty() {
            return Err(unsupported("an empty or unusual Databricks workspace host"));
        }
        let host = format!("{}://{}", u.scheme, u.host);
        let auth = match creds {
            SdkCredentials::Pat(t) => Auth::Pat(t),
            SdkCredentials::M2m {
                client_id,
                client_secret,
            } => Auth::M2m {
                client_id,
                client_secret,
                source: None,
            },
        };
        let mut c = WorkspaceClient {
            env,
            host,
            workspace_id: String::new(),
            discovery_url: String::new(),
            non_workspace_host: false,
            auth,
            auth_type: None,
        };
        c.resolve_host_metadata()?;
        // The constructor calls cfg.GetTokenSource() (serving data plane), which configures
        // the credentials right away: for M2M that is OIDC discovery and a token request.
        c.authorization()?;
        Ok(c)
    }

    /// One `ApiClient.attempt` without auth (the `refreshClient`).
    fn refresh_do(&self, mut req: HttpRequest) -> Result<Outcome> {
        req.set_header("traceparent", &traceparent(self.env.as_ref()));
        req.set_header("User-Agent", &base_user_agent(self.env.as_ref()));
        self.attempt(req, true)
    }

    /// Perform a request and map errors like `ApiClient.attempt` + `handleError`; a
    /// retriable error is `Unsupported` (the SDK's retry loop is not ported).
    fn attempt(&self, req: HttpRequest, refresh: bool) -> Result<Outcome> {
        let resp = match self.env.round_trip(&req) {
            Err(TransportError::Unsupported(m)) => return Err(unsupported(m)),
            Err(TransportError::Go(c)) => {
                let e = url_error(&req.method, &req.url, &c);
                for t in [
                    "connection reset by peer",
                    "TLS handshake timeout",
                    "connection refused",
                    "Unexpected error",
                    "i/o timeout",
                ] {
                    if e.contains(t) {
                        return Err(unsupported(
                            "a transient network error that databricks-sdk-go retries for up to five minutes",
                        ));
                    }
                }
                if refresh {
                    for t in [
                        "throttled",
                        "too many requests",
                        "429",
                        "request limit exceeded",
                        "rate limit",
                    ] {
                        if e.contains(t) {
                            return Err(unsupported("a retriable SDK error"));
                        }
                    }
                } else if e.contains("REQUEST_LIMIT_EXCEEDED") {
                    return Err(unsupported("a retriable SDK error"));
                }
                return Ok(Outcome::Err(e));
            }
            Ok(r) => r,
        };
        if (300..400).contains(&resp.status_code) && !resp.header("Location").is_empty() {
            return Err(unsupported("an HTTP redirect (not followed by this port)"));
        }
        if resp.status_code < 400 {
            return Ok(Outcome::Ok(resp));
        }
        if refresh {
            // refreshTokenErrorMapper -> tokenError{message: body}
            let msg = String::from_utf8(resp.body.clone())
                .map_err(|_| unsupported("an error body that is not UTF-8"))?;
            if resp.status_code == 429 || resp.status_code == 504 {
                return Err(unsupported("a retriable SDK error"));
            }
            for t in [
                "throttled",
                "too many requests",
                "429",
                "request limit exceeded",
                "rate limit",
            ] {
                if msg.contains(t) {
                    return Err(unsupported("a retriable SDK error"));
                }
            }
            return Ok(Outcome::Err(msg));
        }
        let msg = api_error_message(&resp)?;
        if resp.status_code == 429
            || resp.status_code == 503
            || msg.contains("REQUEST_LIMIT_EXCEEDED")
        {
            return Err(unsupported("a retriable SDK error"));
        }
        let worker_env_not_found = msg.lines().any(|l| {
            l.find("worker env ")
                .is_some_and(|i| l[i + "worker env ".len()..].contains(" not found"))
        });
        if worker_env_not_found || TRANSIENT_MESSAGES.iter().any(|t| msg.contains(t)) {
            return Err(unsupported("a retriable SDK error"));
        }
        Ok(Outcome::Err(msg))
    }

    /// `Config.resolveHostMetadata`.
    fn resolve_host_metadata(&mut self) -> Result<()> {
        let url = format!("{}/.well-known/databricks-config", self.host);
        let mut req = HttpRequest::new("GET", &url, ClientKind::Sdk);
        req.set_header("Accept", "application/json");
        let r = match self.refresh_do(req)? {
            Outcome::Err(e) => {
                self.env.log(&format!(
                    "[WARN] Failed to resolve host metadata: fetching host metadata from {}: {e}. Falling back to user config.",
                    crate::goutil::go_quote(&url)
                ));
                return Ok(());
            }
            Outcome::Ok(r) => r,
        };
        // A document Go cannot decode is logged with httpclient's request/response dump
        // (random traceparent, response headers, indented body): not reproduced.
        let bad_document = || {
            unsupported(
                "a host metadata document databricks-sdk-go cannot decode (it logs a request dump)",
            )
        };
        if r.body.is_empty() {
            // No body: nothing unmarshalled, the zero HostMetadata is used.
            return self.finish_metadata(Some(Default::default()));
        }
        let Some(j) = gojson::parse(&r.body) else {
            return Err(bad_document());
        };
        let get = |k: &str| -> std::result::Result<String, gojson::TypeMismatch> {
            gojson::string_field(&j, k).map(Option::unwrap_or_default)
        };
        let (Ok(oidc), Ok(acct), Ok(ws), Ok(cloud), Ok(host_type)) = (
            get("oidc_endpoint"),
            get("account_id"),
            get("workspace_id"),
            get("cloud"),
            get("host_type"),
        ) else {
            return Err(bad_document());
        };
        if !matches!(j, JValue::Obj(_) | JValue::Null) {
            return Err(bad_document());
        }
        // `cloud` only steers Azure error texts and Azure credential strategies (reached
        // only when M2M fails, which is Unsupported); token federation audiences only feed
        // the OIDC strategies. Both must still decode, or Go ignores the whole document.
        let _ = cloud;
        match j.field("token_federation_default_oidc_audiences") {
            None | Some(JValue::Null) => {}
            Some(JValue::Arr(a))
                if a.iter().all(|x| matches!(x, JValue::Str(_) | JValue::Null)) => {}
            Some(_) => return Err(bad_document()),
        }
        self.non_workspace_host = !matches!(host_type.to_lowercase().as_str(), "" | "workspace");
        self.finish_metadata(Some((oidc, acct, ws)))
    }

    fn finish_metadata(&mut self, meta: Option<(String, String, String)>) -> Result<()> {
        let Some((oidc, acct, ws)) = meta else {
            return Ok(());
        };
        if !ws.is_empty() {
            self.workspace_id = ws;
        }
        // c.DiscoveryURL is always empty here (DATABRICKS_* configuration is Unsupported).
        if oidc.is_empty() {
            self.env.log(
                "[WARN] Host metadata missing oidc_endpoint; skipping discovery URL resolution",
            );
            return Ok(());
        }
        let mut root = oidc;
        if root.contains("{account_id}") {
            if acct.is_empty() {
                self.env.log("[WARN] Host metadata oidc_endpoint contains {account_id} placeholder but account_id is not set; skipping discovery URL resolution");
                return Ok(());
            }
            root = root.replace("{account_id}", &acct);
        }
        self.discovery_url = format!(
            "{}/.well-known/oauth-authorization-server",
            root.trim_end_matches('/')
        );
        Ok(())
    }

    /// `authenticateIfNeeded` + `SetHeaders`: the `Authorization` value.
    fn authorization(&mut self) -> Result<String> {
        let env = self.env.clone();
        match &mut self.auth {
            Auth::Pat(t) => {
                self.auth_type = Some("pat");
                Ok(format!("Bearer {t}"))
            }
            Auth::M2m { .. } => {
                if let Auth::M2m { source: None, .. } = &self.auth {
                    let token_url = self.oidc_token_endpoint()?;
                    if let Auth::M2m {
                        client_id,
                        client_secret,
                        source,
                    } = &mut self.auth
                    {
                        *source = Some(ClientCredentials::new_in_header(
                            token_url,
                            client_id.clone(),
                            client_secret.clone(),
                            vec!["all-apis".into()],
                            ClientKind::Sdk,
                        ));
                    }
                }
                let ua = base_user_agent(env.as_ref());
                let env2 = env.clone();
                let mut send = |mut r: HttpRequest| -> std::result::Result<HttpResponse, String> {
                    // ApiClient.RoundTrip: traceparent and User-Agent added per attempt.
                    r.set_header("traceparent", &traceparent(env2.as_ref()));
                    r.set_header("User-Agent", &ua);
                    r.chunked = true;
                    match env2.round_trip(&r) {
                        Ok(resp) => {
                            if resp.status_code >= 400 {
                                Err("\u{0}unsupported:an OAuth token error in databricks-sdk-go (the default credential chain then tries other strategies)".into())
                            } else {
                                Ok(resp)
                            }
                        }
                        Err(TransportError::Go(_)) => Err(
                            "\u{0}unsupported:an OAuth token request failure in databricks-sdk-go (the default credential chain then tries other strategies)".into(),
                        ),
                        Err(TransportError::Unsupported(m)) => Err(format!("\u{0}unsupported:{m}")),
                    }
                };
                let Auth::M2m {
                    source: Some(src), ..
                } = &mut self.auth
                else {
                    return Err(unsupported("token source"));
                };
                match src.authorization(env.as_ref(), &mut send) {
                    Ok(h) => {
                        self.auth_type = Some("oauth-m2m");
                        Ok(h)
                    }
                    Err(Error::Go(m)) if m.contains("\u{0}unsupported:") => Err(unsupported(
                        m.split("\u{0}unsupported:")
                            .nth(1)
                            .unwrap_or("")
                            .to_string(),
                    )),
                    Err(_) => Err(unsupported(
                        "an OAuth M2M failure in databricks-sdk-go (the default credential chain then tries other strategies, including running the databricks CLI)",
                    )),
                }
            }
        }
    }

    /// `Config.getOidcEndpoints` for a workspace host.
    fn oidc_token_endpoint(&self) -> Result<String> {
        if self.non_workspace_host && self.discovery_url.is_empty() {
            return Err(unsupported(
                "OAuth M2M against an account or unified host (account OIDC endpoints are not ported)",
            ));
        }
        let url = if self.discovery_url.is_empty() {
            format!("{}/oidc/.well-known/oauth-authorization-server", self.host)
        } else {
            self.discovery_url.clone()
        };
        let mut req = HttpRequest::new("GET", &url, ClientKind::Sdk);
        req.set_header("Accept", "application/json");
        let r = match self.refresh_do(req)? {
            Outcome::Ok(r) => r,
            Outcome::Err(_) => {
                return Err(unsupported(
                    "OAuth endpoint discovery failure in databricks-sdk-go (the default credential chain then tries other strategies)",
                ));
            }
        };
        if r.body.is_empty() {
            return Ok(String::new());
        }
        let Some(j) = gojson::parse(&r.body) else {
            return Err(unsupported("undecodable OAuth endpoint discovery document"));
        };
        gojson::string_field(&j, "token_endpoint")
            .map(Option::unwrap_or_default)
            .map_err(|_| unsupported("OAuth endpoint discovery field of the wrong type"))
    }

    /// `w.Tables.Get(ctx, catalog.GetTableRequest{FullName})`; `Err(Go)` texts are the
    /// SDK's `err.Error()`.
    pub fn get_table(&mut self, full_name: &str) -> Result<TableInfo> {
        if full_name.is_empty()
            || !full_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err(unsupported(
                "a table name that needs URL escaping in the Unity Catalog request path",
            ));
        }
        let url = format!("{}/api/2.1/unity-catalog/tables/{full_name}?", self.host);
        let authz = self.authorization()?;
        let env = self.env.as_ref();
        let mut req = HttpRequest::new("GET", &url, ClientKind::Sdk);
        req.set_header("Authorization", &authz);
        req.set_header("Accept", "application/json");
        if !self.workspace_id.is_empty() {
            req.set_header("X-Databricks-Workspace-Id", &self.workspace_id);
        }
        req.set_header("traceparent", &traceparent(env));
        let mut ua = base_user_agent(env);
        if let Some(a) = self.auth_type {
            ua.push_str(&format!(" auth/{a}"));
        }
        let c = cicd_provider(env);
        if !c.is_empty() {
            ua.push_str(&format!(" cicd/{c}"));
        }
        let rt = sanitize(&env.getenv("DATABRICKS_RUNTIME_VERSION").unwrap_or_default());
        if !rt.is_empty() {
            ua.push_str(&format!(" runtime/{rt}"));
        }
        let ag = agent_provider(env);
        if !ag.is_empty() {
            if !alphanum(&ag) {
                return Err(unsupported("an agent name the SDK rejects (Go panics)"));
            }
            ua.push_str(&format!(" agent/{ag}"));
        }
        if env.getenv("OMNIGENT").is_some() {
            ua.push_str(" meta-harness/omnigent");
        }
        req.set_header("User-Agent", &ua);
        let r = match self.attempt(req, false)? {
            Outcome::Ok(r) => r,
            Outcome::Err(e) => return Err(Error::Go(e)),
        };
        if r.body.is_empty() {
            return Ok(TableInfo::default());
        }
        let Some(j) = gojson::parse(&r.body) else {
            return Err(unsupported(
                "failed to unmarshal response body (Go's json error text is not reproduced)",
            ));
        };
        parse_table_info(&j).ok_or_else(|| {
            unsupported("failed to unmarshal response body: a field of the wrong type")
        })
    }
}

/// Messages `apierr` treats as transient.
const TRANSIENT_MESSAGES: &[&str] = &[
    "com.databricks.backend.manager.util.UnknownWorkerEnvironmentException",
    "does not have any associated worker environments",
    "There is no worker environment with id",
    "Unknown worker environment",
    "ClusterNotReadyException",
    "Timed out after ",
    "deadline exceeded",
];

/// `apierr.parseErrorFromResponse(...).Message`.
fn api_error_message(resp: &HttpResponse) -> Result<String> {
    if resp.body.is_empty() {
        return Ok(crate::goutil::status_text(resp.status_code).to_string());
    }
    let text = String::from_utf8(resp.body.clone())
        .map_err(|_| unsupported("an error body that is not UTF-8"))?;
    if let Some(j) = gojson::parse(&resp.body) {
        if !matches!(j, JValue::Obj(_)) {
            if j == JValue::Null {
                return Ok(String::new());
            }
            // json.Unmarshal into a struct fails for non-objects: next parsers.
        } else {
            let s = |k: &str| gojson::string_field(&j, k);
            let (Ok(msg), Ok(api12), Ok(detail), Ok(stype)) =
                (s("message"), s("error"), s("detail"), s("scimType"))
            else {
                return Err(unsupported(
                    "an API error body with fields of the wrong type",
                ));
            };
            let mut message = msg.unwrap_or_default();
            if let Some(e) = api12.filter(|e| !e.is_empty()) {
                message = e;
            }
            if message.is_empty()
                && let Some(d) = detail.filter(|d| !d.is_empty())
            {
                let d = if d == "null" {
                    "SCIM API Internal Error".to_string()
                } else {
                    d
                };
                message = format!("{} {d}", stype.unwrap_or_default())
                    .trim_matches(' ')
                    .to_string();
            }
            return Ok(message);
        }
    }
    // stringErrorParser: ^([A-Z_]+): (.*)$ on the whole body ('.' does not match '\n').
    if let Some((code, rest)) = text.split_once(": ")
        && !code.is_empty()
        && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
        && !rest.contains('\n')
    {
        return Ok(rest.to_string());
    }
    if text.contains("<pre>") {
        return Err(unsupported("an HTML API error page"));
    }
    Ok(text)
}

fn parse_table_info(j: &JValue) -> Option<TableInfo> {
    if *j == JValue::Null {
        return Some(TableInfo::default());
    }
    if !matches!(j, JValue::Obj(_)) {
        return None;
    }
    let mut t = TableInfo {
        full_name: gojson::string_field(j, "full_name")
            .ok()?
            .unwrap_or_default(),
        columns: Vec::new(),
    };
    match j.field("columns") {
        None | Some(JValue::Null) => {}
        Some(JValue::Arr(items)) => {
            for it in items {
                if *it == JValue::Null {
                    t.columns.push(ColumnInfo::default());
                    continue;
                }
                if !matches!(it, JValue::Obj(_)) {
                    return None;
                }
                let s = |k: &str| gojson::string_field(it, k).ok();
                let position = match it.field("position") {
                    None | Some(JValue::Null) => 0,
                    Some(JValue::Num(n)) => n.parse::<i64>().ok()?,
                    Some(_) => return None,
                };
                let nullable = match it.field("nullable") {
                    None | Some(JValue::Null) => false,
                    Some(JValue::Bool(b)) => *b,
                    Some(_) => return None,
                };
                t.columns.push(ColumnInfo {
                    name: s("name")?.unwrap_or_default(),
                    type_name: s("type_name")?.unwrap_or_default(),
                    type_text: s("type_text")?.unwrap_or_default(),
                    type_json: s("type_json")?.unwrap_or_default(),
                    position,
                    nullable,
                });
            }
        }
        Some(_) => return None,
    }
    Some(t)
}
