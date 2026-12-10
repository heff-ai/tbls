//! Port of the parts of `github.com/databricks/databricks-sdk-go` v0.199.0 that
//! `datasource.AnalyzeDatabricks` uses: `databricks.NewWorkspaceClient` (config resolution
//! in `src/sdkcfg.rs`, the host-metadata fetch of `EnsureResolved`, the eager run of the
//! default credential chain in `src/sdkauth.rs`) and `Tables.Get`
//! (`GET /api/2.1/unity-catalog/tables/{full_name}`) with its error mapping and retries.
//!
//! Not ported (`Unsupported`): strategies that run an external program (the databricks and
//! Azure CLIs, when found on `PATH`), the Google strategies, `skip_verify`.

use std::sync::Arc;

use datasource_rs::neturl;
use schema_rs::{Error, Result};

use crate::env::{ClientKind, Env, HttpRequest};
use crate::gojson::{self, JValue};
use crate::sdkauth::{
    ApiClient, Built, Cx, E, Mode, Provider, R, default_credentials, str_field, unmarshal_obj,
};
use crate::sdkcfg::Config;

pub const SDK_VERSION: &str = "0.199.0";
/// The Go toolchain the reference binary is built with (`go.mod`: go 1.27.3); the SDK
/// reports it in its `User-Agent` (`go/<version>`).
pub const GO_VERSION: &str = "1.27.3";

fn unsupported(m: impl Into<String>) -> Error {
    Error::Unsupported(m.into())
}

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

/// `useragent.FromContext` base: product, sdk, go, os, then upstream.
pub(crate) fn base_user_agent(env: &dyn Env) -> String {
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

/// `*databricks.WorkspaceClient` (the parts used): the resolved config, the refresh and
/// workspace `ApiClient`s and the credentials provider (`nil` until a strategy succeeds:
/// Go then retries the chain on every request).
pub struct WorkspaceClient {
    env: Arc<dyn Env>,
    cfg: Config,
    refresh: ApiClient,
    api: ApiClient,
    provider: Option<Provider>,
}

fn go_err(e: E) -> Error {
    e.into_error()
}

impl WorkspaceClient {
    /// `databricks.NewWorkspaceClient(&databricks.Config{Host, Token | ClientID+Secret})`.
    pub fn new(env: Arc<dyn Env>, host: &str, creds: SdkCredentials) -> Result<WorkspaceClient> {
        let e = env.as_ref();
        let mut cfg = Config::default();
        cfg.set("host", host);
        match creds {
            SdkCredentials::Pat(t) => cfg.set("token", &t),
            SdkCredentials::M2m {
                client_id,
                client_secret,
            } => {
                cfg.set("client_id", &client_id);
                cfg.set("client_secret", &client_secret);
            }
        }
        // EnsureResolved: loaders, validate.
        if let Err(m) = cfg.load_env(e) {
            return Err(Error::Go(cfg.wrap_debug(e, format!("resolve: {m}"))));
        }
        match cfg.load_file(e) {
            Ok(()) => {}
            Err(Ok(m)) => return Err(Error::Go(cfg.wrap_debug(e, format!("resolve: {m}")))),
            Err(Err(r)) => return Err(unsupported(r)),
        }
        if let Err(m) = cfg.validate() {
            return Err(Error::Go(cfg.wrap_debug(e, format!("validate: {m}"))));
        }
        if cfg.bool("skip_verify") {
            return Err(unsupported(
                "skip_verify in the Databricks config profile (TLS without verification)",
            ));
        }
        let mut scopes = cfg.scopes();
        scopes.sort();
        scopes.dedup();
        cfg.set("scopes", &scopes.join(","));
        let refresh = ApiClient::new(&cfg).map_err(go_err)?;
        let api = ApiClient::new(&cfg).map_err(go_err)?;
        // fixHostIfNeeded
        let u = neturl::parse(cfg.host()).map_err(crate::ds_err)?;
        if u.host.is_empty() || u.hostname().is_empty() || !u.raw_query.is_empty() {
            return Err(unsupported("an empty or unusual Databricks workspace host"));
        }
        cfg.set("host", &format!("{}://{}", u.scheme, u.host));
        let mut c = WorkspaceClient {
            env,
            cfg,
            refresh,
            api,
            provider: None,
        };
        c.resolve_host_metadata()?;
        // GetTokenSource (serving data plane): authenticateIfNeeded, its error dropped.
        match c.authenticate() {
            Ok(()) | Err(Error::Go(_)) => {}
            Err(u) => return Err(u),
        }
        Ok(c)
    }

    fn cx(&self) -> Cx<'_> {
        Cx {
            env: self.env.as_ref(),
            cfg: &self.cfg,
            refresh: &self.refresh,
            tenant: Default::default(),
        }
    }

    /// `Config.resolveHostMetadata`.
    fn resolve_host_metadata(&mut self) -> Result<()> {
        let url = format!("{}/.well-known/databricks-config", self.cfg.host());
        let r = self
            .cx()
            .refresh_do(
                "GET",
                &url,
                &[("Accept", "application/json".into())],
                None,
                None,
            )
            .and_then(|r| unmarshal_obj(&r.body));
        let j = match r {
            Ok(j) => j,
            Err(E::Go(g)) => {
                self.env.log(&format!(
                    "[WARN] Failed to resolve host metadata: fetching host metadata from {}: {}. Falling back to user config.",
                    crate::goutil::go_quote(&url),
                    g.msg
                ));
                return Ok(());
            }
            Err(E::Unsup(m)) => return Err(unsupported(m)),
        };
        let bad = || {
            unsupported(
                "a host metadata document databricks-sdk-go cannot decode (it logs a request dump)",
            )
        };
        let s = |k: &str| str_field(&j, k).map_err(|_| bad());
        let (oidc, acct, ws, cloud, host_type) = (
            s("oidc_endpoint")?,
            s("account_id")?,
            s("workspace_id")?,
            s("cloud")?,
            s("host_type")?,
        );
        let mut audiences = Vec::new();
        match j
            .as_ref()
            .and_then(|j| j.field("token_federation_default_oidc_audiences"))
        {
            None | Some(JValue::Null) => {}
            Some(JValue::Arr(a)) => {
                for x in a {
                    match x {
                        JValue::Str(v) => audiences.push(v.clone()),
                        JValue::Null => audiences.push(String::new()),
                        _ => return Err(bad()),
                    }
                }
            }
            Some(_) => return Err(bad()),
        }
        let cfg = &mut self.cfg;
        if cfg.get("account_id").is_empty() && !acct.is_empty() {
            cfg.set("account_id", &acct);
        }
        if cfg.get("workspace_id").is_empty() && !ws.is_empty() {
            cfg.set("workspace_id", &ws);
        }
        let cloud = match cloud.to_uppercase().as_str() {
            "AWS" => "AWS".to_string(),
            "AZURE" => "Azure".to_string(),
            "GCP" => "GCP".to_string(),
            _ => cloud,
        };
        if cfg.get("cloud").is_empty() && !cloud.is_empty() {
            cfg.set("cloud", &cloud);
        }
        if cfg.get("cloud").is_empty() {
            let c = cfg.environment().cloud;
            cfg.set("cloud", c);
        }
        let ht = match host_type.to_lowercase().as_str() {
            "workspace" => "WORKSPACE_HOST",
            "account" => "ACCOUNT_HOST",
            "unified" => "UNIFIED_HOST",
            _ => "",
        };
        if cfg.resolved_host_type.is_empty() && !ht.is_empty() {
            cfg.resolved_host_type = ht.to_string();
        }
        if cfg.get("audience").is_empty() && !audiences.is_empty() {
            cfg.set("audience", &audiences[0].clone());
        }
        if cfg.get("audience").is_empty() && ws.is_empty() && !cfg.get("account_id").is_empty() {
            let a = cfg.get("account_id").to_string();
            cfg.set("audience", &a);
        }
        if cfg.get("discovery_url").is_empty() {
            if oidc.is_empty() {
                self.env.log(
                    "[WARN] Host metadata missing oidc_endpoint; skipping discovery URL resolution",
                );
                return Ok(());
            }
            let mut root = oidc;
            if root.contains("{account_id}") {
                if cfg.get("account_id").is_empty() {
                    self.env.log("[WARN] Host metadata oidc_endpoint contains {account_id} placeholder but account_id is not set; skipping discovery URL resolution");
                    return Ok(());
                }
                root = root.replace("{account_id}", cfg.get("account_id"));
            }
            let d = format!(
                "{}/.well-known/oauth-authorization-server",
                root.trim_end_matches('/')
            );
            cfg.set("discovery_url", &d);
        }
        Ok(())
    }

    /// `authenticateIfNeeded`.
    fn authenticate(&mut self) -> Result<()> {
        if self.provider.is_some() {
            return Ok(());
        }
        let cx = self.cx();
        let r = default_credentials(&cx);
        let tenant = cx.tenant.take();
        if let Some(t) = tenant {
            self.cfg.set("azure_tenant_id", &t);
        }
        match r {
            Ok((name, Some(p))) => {
                self.provider = Some(p);
                self.cfg.set("auth_type", name);
                Ok(())
            }
            Ok((name, None)) => Err(Error::Go(
                self.cfg
                    .wrap_debug(self.env.as_ref(), format!("{name} auth: not configured")),
            )),
            Err(E::Go(g)) => Err(Error::Go(
                self.cfg
                    .wrap_debug(self.env.as_ref(), format!("default auth: {}", g.msg)),
            )),
            Err(E::Unsup(m)) => Err(unsupported(m)),
        }
    }

    /// `Config.Authenticate`: the headers the credentials provider sets.
    fn auth_headers(&mut self) -> std::result::Result<Vec<(String, String)>, E> {
        match self.authenticate() {
            Ok(()) => {}
            Err(Error::Go(m)) => return Err(E::go(m)),
            Err(Error::Unsupported(m)) => return Err(E::Unsup(m)),
        }
        let mut p = self
            .provider
            .take()
            .ok_or_else(|| E::Unsup("provider".into()))?;
        let r = p.headers(&self.cx());
        self.provider = Some(p);
        r
    }

    /// The workspace client's `User-Agent` (base, `auth/`, `cicd/`, `runtime/`, `agent/`,
    /// `meta-harness/`).
    fn user_agent(&self) -> Result<String> {
        let env = self.env.as_ref();
        let mut ua = base_user_agent(env);
        let at = self.cfg.get("auth_type");
        if !at.is_empty() {
            ua.push_str(&format!(" auth/{at}"));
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
        Ok(ua)
    }

    /// `w.Tables.Get(ctx, catalog.GetTableRequest{FullName})`; `Err(Go)` texts are the
    /// SDK's `err.Error()`.
    pub fn get_table(&mut self, full_name: &str) -> Result<TableInfo> {
        // http.NewRequestWithContext(ctx, "GET", "/api/2.1/unity-catalog/tables/<name>?").
        let path = format!("/api/2.1/unity-catalog/tables/{full_name}?");
        let target = match neturl::parse(&path) {
            Err(datasource_rs::Error::Go(m)) => {
                return Err(Error::Go(format!("failed creating new request: {m}")));
            }
            Err(datasource_rs::Error::Unsupported(m)) => return Err(unsupported(m)),
            Ok(u) => {
                if path.contains('#') || !u.scheme.is_empty() || !u.host.is_empty() {
                    return Err(unsupported(
                        "a table name with '#' or a URL scheme in the Unity Catalog request path",
                    ));
                }
                let mut t = u.escaped_path();
                if u.force_query || !u.raw_query.is_empty() {
                    t.push('?');
                    t.push_str(&u.raw_query);
                }
                t
            }
        };
        let url = format!("{}{target}", self.cfg.host());
        let ws_id = self.cfg.get("workspace_id").to_string();
        let env = self.env.clone();
        let api = std::mem::replace(&mut self.api, ApiClient::new(&self.cfg).map_err(go_err)?);
        let cfg_snapshot = self.cfg.clone();
        let r = {
            let me = &mut *self;
            let mut build = || -> R<Built> {
                let auth = me.auth_headers()?;
                let mut req = HttpRequest::new("GET", &url, ClientKind::Sdk);
                for (k, v) in auth {
                    req.set_header(&k, &v);
                }
                req.set_header("Accept", "application/json");
                if !ws_id.is_empty() {
                    req.set_header("X-Databricks-Workspace-Id", &ws_id);
                }
                let ua = me.user_agent().map_err(|e| match e {
                    Error::Unsupported(m) => E::Unsup(m),
                    Error::Go(m) => E::go(m),
                })?;
                Ok(Built {
                    req,
                    user_agent: ua,
                })
            };
            api.perform(
                env.as_ref(),
                &cfg_snapshot,
                Mode::Workspace,
                None,
                &mut build,
            )
        };
        self.api = api;
        let r = r.map_err(go_err)?;
        let j = match unmarshal_obj(&r.body) {
            Ok(j) => j,
            Err(e) => return Err(go_err(e)),
        };
        match j {
            None => Ok(TableInfo::default()),
            Some(j) => parse_table_info(&j).ok_or_else(|| {
                unsupported("failed to unmarshal response body: a field of the wrong type")
            }),
        }
    }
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
