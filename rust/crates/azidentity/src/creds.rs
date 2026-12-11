//! azidentity v1.14.1's credentials as go-mssqldb's `azuread` connector creates them, with
//! their error types (`AuthenticationFailedError`, `credentialUnavailableError`) and texts.

use std::collections::BTreeMap;

use crate::cert::{CertCred, Certificate, PrivateKey, client_assertion, new_cred_from_cert};
use crate::devtools::{CRED_AZ, CRED_AZD, CRED_PWSH, Tool, ToolErr};
use crate::mi::{MiClient, MiErr};
use crate::msal::{
    Authority, AuthorityType, Fail, MsalErr, State, new_authority, scope_param, token_request,
    user_realm, uuid4,
};
use crate::pipeline::{DEFAULT_RETRY, Pipeline, Req, Resp};
use crate::{Error, Getenv, Result, getenv};

pub use crate::mi::ManagedId;

const CRED_SECRET: &str = "ClientSecretCredential";
const CRED_CERT: &str = "ClientCertificateCredential";
const CRED_ASSERTION: &str = "ClientAssertionCredential";
const CRED_WORKLOAD: &str = "WorkloadIdentityCredential";
const CRED_USER_PASSWORD: &str = "UsernamePasswordCredential";
const CRED_MANAGED: &str = "ManagedIdentityCredential";
const CRED_ENVIRONMENT: &str = "EnvironmentCredential";
const CRED_BROWSER: &str = "InteractiveBrowserCredential";
const CRED_DEVICE_CODE: &str = "DeviceCodeCredential";
const CRED_OBO: &str = "OnBehalfOfCredential";
const CRED_PIPELINES: &str = "AzurePipelinesCredential";

/// `developerSignOnClientID`.
const DEVELOPER_CLIENT_ID: &str = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";

const ERR_INVALID_TENANT: &str = "invalid tenantID. You can locate your tenantID by following the instructions listed here: https://learn.microsoft.com/partner-center/find-ids-and-domain-names";

fn tsg_anchor(cred: &str) -> Option<&'static str> {
    Some(match cred {
        "AzureCLICredential" => "azure-cli",
        "AzureDeveloperCLICredential" => "azd",
        "AzurePipelinesCredential" => "apc",
        "AzurePowerShellCredential" => "azure-pwsh",
        CRED_CERT => "client-cert",
        CRED_MANAGED => "managed-id",
        CRED_SECRET => "client-secret",
        CRED_WORKLOAD => "workload",
        _ => return None,
    })
}

/// `AuthenticationFailedError.Error()` without a response.
pub(crate) fn auth_failed_text(cred: &str, message: &str) -> String {
    let mut t = format!("{cred}: {message}");
    if let Some(a) = tsg_anchor(cred) {
        t.push_str(if message.ends_with('.') { " " } else { ". " });
        t.push_str(&format!(
            "To troubleshoot, visit https://aka.ms/azsdk/go/identity/troubleshoot#{a}"
        ));
    }
    t
}

/// Credential options from the connection string (`additionallyallowedtenants`,
/// `disableinstancediscovery`, `sendcertificatechain`).
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub additionally_allowed_tenants: Vec<String>,
    pub disable_instance_discovery: bool,
    pub send_certificate_chain: bool,
}

/// A `GetToken` failure.
#[derive(Debug, Clone)]
pub(crate) enum CredErr {
    /// `credentialUnavailableError` (its whole text).
    Unavailable(String),
    /// `AuthenticationFailedError`.
    AuthFailed {
        cred: String,
        message: String,
        resp: Option<Box<Resp>>,
        omit_response: bool,
    },
    /// Any other error (its text, and a `CallErr` response in its chain).
    Other(String, Option<Box<Resp>>),
}

impl CredErr {
    fn text(&self) -> String {
        match self {
            CredErr::Unavailable(t) | CredErr::Other(t, _) => t.clone(),
            CredErr::AuthFailed {
                cred,
                message,
                resp,
                omit_response,
            } => {
                let link = tsg_anchor(cred).map(|a| {
                    format!(
                        "To troubleshoot, visit https://aka.ms/azsdk/go/identity/troubleshoot#{a}"
                    )
                });
                match resp {
                    Some(r) if !omit_response => {
                        let mut msg = format!("{cred} authentication failed. {message}\n");
                        msg.push_str(&format!(
                            "{} {}://{}{}\n",
                            r.method, r.scheme, r.host, r.path
                        ));
                        let line = "--------------------------------------------------------------------------------";
                        msg.push_str(line);
                        msg.push('\n');
                        msg.push_str(&format!("RESPONSE {}: {}\n", r.status_code, r.status));
                        msg.push_str(line);
                        msg.push('\n');
                        if r.body.is_empty() {
                            msg.push_str("Response contained no body");
                        } else {
                            match crate::jsonfmt::indent(&r.body) {
                                Some(t) => msg.push_str(&t),
                                None => msg.push_str(&String::from_utf8_lossy(&r.body)),
                            }
                        }
                        msg.push('\n');
                        msg.push_str(line);
                        if let Some(l) = link {
                            msg.push('\n');
                            msg.push_str(&l);
                        }
                        msg
                    }
                    _ => auth_failed_text(cred, message),
                }
            }
        }
    }

    fn response(&self) -> Option<Box<Resp>> {
        match self {
            CredErr::AuthFailed { resp, .. } | CredErr::Other(_, resp) => resp.clone(),
            CredErr::Unavailable(_) => None,
        }
    }
}

/// `newAuthenticationFailedErrorFromMSAL`.
fn from_msal(cred: &str, f: Fail) -> CredErr {
    match f {
        Fail::Go(MsalErr { text, resp, .. }) => CredErr::AuthFailed {
            cred: cred.to_string(),
            message: if resp.is_some() { String::new() } else { text },
            resp,
            omit_response: false,
        },
    }
}

/// `validTenantID`.
fn valid_tenant(t: &str) -> bool {
    !t.is_empty()
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// `setAuthorityHost` (public cloud default, `AZURE_AUTHORITY_HOST`, or the host given).
fn authority_host(given: Option<&str>, env: Getenv<'_>) -> Result<String> {
    let host = match given {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => {
            let e = getenv(env, "AZURE_AUTHORITY_HOST");
            if e.is_empty() {
                "https://login.microsoftonline.com/".to_string()
            } else {
                e
            }
        }
    };
    let u = gohttp::url::parse(&host)?;
    if u.scheme != "https" {
        return Err(Error::Go(
            "cannot use an authority host without https".into(),
        ));
    }
    Ok(host)
}

/// `runtime.JoinPaths(root, tenant)` (azcore's `exported.JoinPaths`).
fn join_paths(root: &str, tenant: &str) -> String {
    let mut root = root.to_string();
    let mut qps = String::new();
    if root.contains('?') {
        let parts: Vec<&str> = root.split('?').collect();
        qps = parts.get(1).copied().unwrap_or_default().to_string();
        root = parts.first().copied().unwrap_or_default().to_string();
    }
    // path.Join of one element: path.Clean (a valid tenant has no '/').
    let mut p = if tenant.is_empty() {
        ".".to_string()
    } else {
        tenant.to_string()
    };
    if !qps.is_empty() {
        if p.contains('?') {
            p = format!("{p}&{qps}");
        } else {
            p = format!("{p}?{qps}");
        }
    }
    if root.ends_with('/') && p.starts_with('/') {
        root.pop();
    } else if !root.ends_with('/') && !p.starts_with('/') && !p.starts_with('?') {
        p = format!("/{p}");
    }
    format!("{root}{p}")
}

/// `resolveTenant(default, "", ...)`: tbls never requests another tenant.
fn resolve_tenant(default: &str) -> String {
    default.to_string()
}

type AssertionFn = Box<dyn FnMut() -> std::result::Result<String, CredErr>>;

enum ConfCred {
    Secret(String),
    Cert(Box<CertCred>),
    /// `getAssertion`; the error is returned as it is.
    Assertion(AssertionFn),
}

/// azidentity's `confidentialClient` over MSAL's confidential client.
struct Confidential {
    name: &'static str,
    tenant: String,
    client_id: String,
    cred: ConfCred,
    host: String,
    disable_discovery: bool,
    send_x5c: bool,
    /// `AZURE_REGIONAL_AUTHORITY_NAME` (`WithAzureRegion`).
    region: String,
    /// The user assertion of `OnBehalfOfCredential`.
    obo: Option<String>,
    pipeline: Pipeline,
    state: State,
}

impl Confidential {
    fn authority(&self) -> std::result::Result<Authority, CredErr> {
        let tenant = resolve_tenant(&self.tenant);
        let authority = join_paths(&self.host, &tenant);
        // WithInstanceDiscovery(false) also turns authority validation off.
        let disabled = self.disable_discovery || crate::gostr::to_lower(&tenant) == "adfs";
        let mut a = match new_authority(&authority, !disabled, disabled) {
            Ok(a) => a,
            Err(Fail::Go(e)) => return Err(CredErr::Other(e.text, None)),
        };
        a.region = self.region.clone();
        // confidentialClient passes WithTenantID(tenant) to the silent and the token request
        // (MSAL rebuilds the authority when its first path segment is another tenant); the
        // error is the request's.
        crate::msal::with_tenant(a, &tenant).map_err(|f| from_msal(self.name, f))
    }

    fn get_token(&mut self, scope: &str) -> std::result::Result<String, CredErr> {
        let a = self.authority()?;
        let scopes = vec![scope.to_string()];
        let r = self.acquire(&a, &scopes);
        match r {
            Ok(t) => {
                crate::azlog::write(
                    crate::azlog::AUTHENTICATION,
                    &format!(
                        "{}.GetToken() acquired a token for scope {}",
                        self.name,
                        crate::gostr::quote(scope)
                    ),
                );
                Ok(t)
            }
            Err(Ok(f)) => Err(from_msal(self.name, f)),
            Err(Err(e)) => Err(e),
        }
    }

    /// The token, or an MSAL failure (`Ok`) or an assertion callback's own error (`Err`).
    fn acquire(
        &mut self,
        a: &Authority,
        scopes: &[String],
    ) -> std::result::Result<String, std::result::Result<Fail, CredErr>> {
        // AcquireTokenSilent (also before an on-behalf-of request): a cache miss whose only
        // effect is the instance metadata lookup (its error is ignored).
        self.state.cache_read(&self.pipeline, a).map_err(Ok)?;
        let endpoints = self.state.resolve(&self.pipeline, a).map_err(Ok)?;
        let mut qv = BTreeMap::new();
        qv.insert("client_id".to_string(), self.client_id.clone());
        qv.insert("scope".to_string(), scope_param(scopes));
        match &self.obo {
            Some(user) => {
                qv.insert(
                    "grant_type".to_string(),
                    "urn:ietf:params:oauth:grant-type:jwt-bearer".to_string(),
                );
                qv.insert("assertion".to_string(), user.clone());
                qv.insert("client_info".to_string(), "1".to_string());
                qv.insert(
                    "requested_token_use".to_string(),
                    "on_behalf_of".to_string(),
                );
            }
            None => {
                qv.insert("grant_type".to_string(), "client_credentials".to_string());
            }
        }
        let adfs = matches!(a.kind, AuthorityType::Adfs | AuthorityType::Dsts);
        match &mut self.cred {
            ConfCred::Secret(s) => {
                qv.insert("client_secret".to_string(), s.clone());
            }
            ConfCred::Cert(c) => {
                let jwt = client_assertion(
                    c,
                    &self.client_id,
                    &endpoints.token,
                    self.send_x5c,
                    &uuid4(),
                    adfs,
                )
                .map_err(|e| Ok(Fail::from(e)))?;
                assertion_params(&mut qv, jwt, self.obo.is_none());
            }
            ConfCred::Assertion(f) => {
                let jwt = f().map_err(Err)?;
                assertion_params(&mut qv, jwt, self.obo.is_none());
            }
        }
        token_request(&self.pipeline, &endpoints.token, &qv, scopes).map_err(Ok)
    }
}

/// `FromAssertion`'s parameters (`client_info` is set by both grants).
fn assertion_params(qv: &mut BTreeMap<String, String>, jwt: String, client_credentials: bool) {
    qv.insert(
        "client_assertion_type".to_string(),
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_string(),
    );
    qv.insert("client_assertion".to_string(), jwt);
    if client_credentials {
        qv.insert("client_info".to_string(), "1".to_string());
    }
}

/// `newConfidentialClient`.
fn new_confidential(
    tenant: &str,
    client_id: &str,
    name: &'static str,
    cred: ConfCred,
    opts: &Options,
    send_x5c: bool,
    env: Getenv<'_>,
) -> Result<Confidential> {
    if !valid_tenant(tenant) {
        return Err(Error::Go(ERR_INVALID_TENANT.into()));
    }
    let host = authority_host(None, env)?;
    Ok(Confidential {
        name,
        tenant: tenant.to_string(),
        client_id: client_id.to_string(),
        cred,
        host,
        disable_discovery: opts.disable_instance_discovery,
        send_x5c,
        region: getenv(env, "AZURE_REGIONAL_AUTHORITY_NAME"),
        obo: None,
        pipeline: Pipeline::new(DEFAULT_RETRY),
        state: State::default(),
    })
}

/// Which public client flow.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Flow {
    UsernamePassword { username: String, password: String },
    Browser,
    DeviceCode,
}

/// azidentity's `publicClient`.
struct Public {
    name: &'static str,
    tenant: String,
    client_id: String,
    host: String,
    disable_discovery: bool,
    flow: Flow,
    pipeline: Pipeline,
    state: State,
}

impl Public {
    fn get_token(&mut self, scope: &str) -> std::result::Result<String, CredErr> {
        let tenant = resolve_tenant(&self.tenant);
        let authority = join_paths(&self.host, &tenant);
        // WithInstanceDiscovery(false) also turns authority validation off.
        let disabled = self.disable_discovery || crate::gostr::to_lower(&tenant) == "adfs";
        let a = match new_authority(&authority, !disabled, disabled) {
            Ok(a) => a,
            Err(Fail::Go(e)) => return Err(CredErr::Other(e.text, None)),
        };
        // azidentity's publicClient passes no WithTenantID for its own tenant.
        let scopes = vec![scope.to_string()];
        let r = match &self.flow {
            Flow::UsernamePassword { username, password } => {
                self.ropc(&a, &scopes, username, password)
            }
            Flow::Browser => crate::public::interactive(
                &self.pipeline,
                &self.state,
                &a,
                &self.client_id,
                &scopes,
                &crate::public::open_url,
            )
            .map(|t| t.access_token),
            Flow::DeviceCode => crate::public::device_code(
                &self.pipeline,
                &self.state,
                &a,
                &self.client_id,
                &scopes,
                &|m: &str| {
                    gostdio::print(gostdio::Stream::Stdout, format!("{m}\n").as_bytes());
                },
            )
            .map(|t| t.access_token),
        };
        match r {
            Ok(t) => {
                crate::azlog::write(
                    crate::azlog::AUTHENTICATION,
                    &format!(
                        "{}.GetToken() acquired a token for scope {}",
                        self.name,
                        crate::gostr::quote(scope)
                    ),
                );
                Ok(t)
            }
            Err(f) => Err(from_msal(self.name, f)),
        }
    }

    fn ropc(
        &self,
        a: &Authority,
        scopes: &[String],
        username: &str,
        password: &str,
    ) -> std::result::Result<String, Fail> {
        let mut qv = BTreeMap::new();
        if a.kind == AuthorityType::Adfs {
            let endpoints = self.state.resolve(&self.pipeline, a)?;
            qv.insert("grant_type".to_string(), "password".to_string());
            qv.insert("username".to_string(), username.to_string());
            qv.insert("password".to_string(), password.to_string());
            qv.insert("client_id".to_string(), self.client_id.clone());
            qv.insert("client_info".to_string(), "1".to_string());
            qv.insert("scope".to_string(), scope_param(scopes));
            return token_request(&self.pipeline, &endpoints.token, &qv, scopes);
        }
        let endpoints = self.state.resolve(&self.pipeline, a)?;
        let realm = user_realm(&self.pipeline, a, username).map_err(|f| match f {
            Fail::Go(e) => Fail::Go(e.wrap("problem getting user realm from authority: ")),
        })?;
        match realm.account_type.as_str() {
            "Managed" => {}
            "Federated" => {
                return crate::wstrust::federated_token(
                    &self.pipeline,
                    &endpoints.token,
                    &realm,
                    &self.client_id,
                    username,
                    password,
                    scopes,
                );
            }
            _ => return Err(Fail::Go(MsalErr::plain("unknown account type"))),
        }
        qv.insert("grant_type".to_string(), "password".to_string());
        qv.insert("username".to_string(), username.to_string());
        qv.insert("password".to_string(), password.to_string());
        qv.insert("client_id".to_string(), self.client_id.clone());
        qv.insert("client_info".to_string(), "1".to_string());
        qv.insert("scope".to_string(), scope_param(scopes));
        token_request(&self.pipeline, &endpoints.token, &qv, scopes)
    }
}

/// `newPublicClient`.
fn new_public(
    tenant: &str,
    client_id: &str,
    name: &'static str,
    host: Option<&str>,
    disable_discovery: bool,
    flow: Flow,
    env: Getenv<'_>,
) -> Result<Credential> {
    if !valid_tenant(tenant) {
        return Err(Error::Go(ERR_INVALID_TENANT.into()));
    }
    let host = authority_host(host, env)?;
    Ok(Credential {
        kind: Kind::Public(Box::new(Public {
            name,
            tenant: tenant.to_string(),
            client_id: client_id.to_string(),
            host,
            disable_discovery,
            flow,
            pipeline: Pipeline::new(DEFAULT_RETRY),
            state: State::default(),
        })),
    })
}

/// `AzurePipelinesCredential`'s OIDC token request.
struct Pipelines {
    oidc_uri: String,
    connection_id: String,
    system_access_token: String,
}

impl Pipelines {
    /// `getAssertion`.
    fn assertion(&self, p: &Pipeline) -> std::result::Result<String, CredErr> {
        let failed = |m: String, resp: Option<Box<Resp>>| CredErr::AuthFailed {
            cred: CRED_PIPELINES.into(),
            message: m,
            resp,
            omit_response: false,
        };
        let raw = format!(
            "{}?api-version=7.1&serviceConnectionId={}",
            self.oidc_uri, self.connection_id
        );
        // runtime.EncodeQueryParams: the query re-encoded (sorted).
        let url = match gohttp::url::parse(&raw) {
            Ok(mut u) => {
                let (q, _) = gohttp::url::parse_query(&u.raw_query).unwrap_or_default();
                u.raw_query = gohttp::url::values_encode(&q);
                u.string()
            }
            Err(e) => {
                return Err(failed(
                    format!("couldn't encode OIDC URL: {}", Error::from(e)),
                    None,
                ));
            }
        };
        let resp = p
            .send(&Req {
                method: "POST",
                url,
                headers: vec![
                    (
                        "Authorization",
                        format!("Bearer {}", self.system_access_token),
                    ),
                    ("X-Tfs-Fedauthredirect", "Suppress".to_string()),
                ],
                body: None,
            })
            .map_err(|e| failed(format!("couldn't send OIDC token request: {e}"), None))?;
        if resp.status_code != 200 {
            let mut msg = format!(
                "{} response from the OIDC endpoint. Check service connection ID and Pipeline configuration.",
                resp.status
            );
            for h in ["x-msedge-ref", "x-vss-e2eid"] {
                let v = resp.header.get(h);
                if !v.is_empty() {
                    msg.push_str(&format!("\n{h}: {v}"));
                }
            }
            return Err(failed(msg, Some(Box::new(resp))));
        }
        match crate::jsonv::object(
            &resp.body,
            "struct { OIDCToken string \"json:\\\"oidcToken\\\"\" }",
        )
        .and_then(|m| match m {
            Some(m) => crate::jsonv::string(&m, "", "oidcToken"),
            None => Ok(String::new()),
        }) {
            Ok(t) => Ok(t),
            Err(_) => Err(failed(
                "unexpected response from OIDC endpoint".into(),
                None,
            )),
        }
    }
}

enum Kind {
    Confidential(Box<Confidential>),
    Public(Box<Public>),
    Managed(Box<MiClient>),
    /// `defaultCredentialErrorReporter` / a credential that failed to construct.
    Reporter(String),
    /// Azure CLI, Azure Developer CLI, Azure PowerShell (ADR-020).
    Tool(Box<Tool>),
    Chain(Vec<Credential>),
}

/// A token credential (`azcore.TokenCredential`).
pub struct Credential {
    kind: Kind,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credential")
    }
}

/// `extractCredentialName` for the chain's log line.
fn credential_name(c: &Credential) -> &'static str {
    match &c.kind {
        Kind::Confidential(cc) => cc.name,
        Kind::Public(p) => p.name,
        Kind::Managed(_) => CRED_MANAGED,
        Kind::Reporter(_) => "defaultCredentialErrorReporter",
        Kind::Tool(t) => t.cred,
        Kind::Chain(_) => "ChainedTokenCredential",
    }
}

impl Credential {
    /// `GetToken` with the one scope go-mssqldb requests: the access token, or Go's error.
    pub fn get_token(&mut self, scope: &str) -> Result<String> {
        self.get(scope).map_err(|e| Error::Go(e.text()))
    }

    fn get(&mut self, scope: &str) -> std::result::Result<String, CredErr> {
        match &mut self.kind {
            Kind::Confidential(c) => c.get_token(scope),
            Kind::Public(p) => p.get_token(scope),
            Kind::Managed(m) => {
                // ManagedIdentityCredential.GetToken: exactly one scope, "/.default" trimmed.
                let s = scope.strip_suffix("/.default").unwrap_or(scope);
                match crate::mi::get_token(m, s) {
                    Ok(t) => Ok(t),
                    Err(MiErr::Unavailable(t)) => Err(CredErr::Unavailable(t)),
                    Err(MiErr::AuthFailed(message, resp)) => Err(CredErr::AuthFailed {
                        cred: CRED_MANAGED.into(),
                        message,
                        resp,
                        omit_response: false,
                    }),
                    Err(MiErr::Fail(f)) => Err(from_msal(CRED_MANAGED, f)),
                }
            }
            Kind::Reporter(t) => Err(CredErr::Unavailable(t.clone())),
            Kind::Tool(t) => {
                let env = |k: &str| std::env::var(k).ok();
                match crate::devtools::get_token(t, scope, &env) {
                    Ok(tok) => Ok(tok),
                    Err(ToolErr::Unavailable(m)) => Err(CredErr::Unavailable(m)),
                    Err(ToolErr::AuthFailed(m)) => Err(CredErr::AuthFailed {
                        cred: t.cred.to_string(),
                        message: m,
                        resp: None,
                        omit_response: false,
                    }),
                    Err(ToolErr::Other(m)) => Err(CredErr::Other(m, None)),
                }
            }
            Kind::Chain(sources) => {
                let mut errs: Vec<CredErr> = Vec::new();
                for c in sources.iter_mut() {
                    match c.get(scope) {
                        Ok(t) => {
                            crate::azlog::write(
                                crate::azlog::AUTHENTICATION,
                                &format!(
                                    "DefaultAzureCredential authenticated with {}",
                                    credential_name(c)
                                ),
                            );
                            return Ok(t);
                        }
                        Err(e) => {
                            let stop = !matches!(e, CredErr::Unavailable(_));
                            errs.push(e);
                            if stop {
                                break;
                            }
                        }
                    }
                }
                let mut msg = "failed to acquire a token.\nAttempted credentials:".to_string();
                for e in &errs {
                    msg.push_str(&format!("\n\t{}", e.text().replace('\n', "\n\t\t")));
                }
                let name = "DefaultAzureCredential".to_string();
                match errs.last() {
                    Some(CredErr::AuthFailed { resp, .. }) => Err(CredErr::AuthFailed {
                        cred: name,
                        message: msg,
                        resp: resp.clone(),
                        omit_response: true,
                    }),
                    Some(CredErr::Unavailable(_)) | None => {
                        Err(CredErr::Unavailable(format!("{name}: {msg}")))
                    }
                    Some(e) => Err(CredErr::AuthFailed {
                        cred: name,
                        message: msg,
                        resp: e.response(),
                        omit_response: false,
                    }),
                }
            }
        }
    }
}

/// `NewClientSecretCredential`.
pub fn new_client_secret_credential(
    tenant: &str,
    client_id: &str,
    secret: &str,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    if secret.is_empty() {
        return Err(Error::Go("secret can't be empty string".into()));
    }
    let c = new_confidential(
        tenant,
        client_id,
        CRED_SECRET,
        ConfCred::Secret(secret.to_string()),
        opts,
        false,
        env,
    )?;
    Ok(Credential {
        kind: Kind::Confidential(Box::new(c)),
    })
}

/// `NewClientCertificateCredential`.
pub fn new_client_certificate_credential(
    tenant: &str,
    client_id: &str,
    certs: Vec<Certificate>,
    key: PrivateKey,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    if certs.is_empty() {
        return Err(Error::Go("at least one certificate is required".into()));
    }
    let cred = new_cred_from_cert(&certs, &key)?;
    let c = new_confidential(
        tenant,
        client_id,
        CRED_CERT,
        ConfCred::Cert(Box::new(cred)),
        opts,
        opts.send_certificate_chain,
        env,
    )?;
    Ok(Credential {
        kind: Kind::Confidential(Box::new(c)),
    })
}

/// `NewClientAssertionCredential` with a fixed assertion (go-mssqldb's `clientassertion`).
pub fn new_client_assertion_credential(
    tenant: &str,
    client_id: &str,
    assertion: &str,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    let a = assertion.to_string();
    let c = new_confidential(
        tenant,
        client_id,
        CRED_ASSERTION,
        ConfCred::Assertion(Box::new(move || Ok(a.clone()))),
        opts,
        false,
        env,
    )?;
    Ok(Credential {
        kind: Kind::Confidential(Box::new(c)),
    })
}

/// `NewOnBehalfOfCredentialWithSecret`.
pub fn new_on_behalf_of_credential_with_secret(
    tenant: &str,
    client_id: &str,
    user_assertion: &str,
    secret: &str,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    if secret.is_empty() {
        return Err(Error::Go("secret can't be empty string".into()));
    }
    obo(
        tenant,
        client_id,
        user_assertion,
        ConfCred::Secret(secret.to_string()),
        opts,
        false,
        env,
    )
}

/// `NewOnBehalfOfCredentialWithCertificate`.
pub fn new_on_behalf_of_credential_with_certificate(
    tenant: &str,
    client_id: &str,
    user_assertion: &str,
    certs: Vec<Certificate>,
    key: PrivateKey,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    let cred = new_cred_from_cert(&certs, &key)?;
    obo(
        tenant,
        client_id,
        user_assertion,
        ConfCred::Cert(Box::new(cred)),
        opts,
        opts.send_certificate_chain,
        env,
    )
}

/// `NewOnBehalfOfCredentialWithClientAssertions` with a fixed client assertion.
pub fn new_on_behalf_of_credential_with_assertion(
    tenant: &str,
    client_id: &str,
    user_assertion: &str,
    client_assertion: &str,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    let a = client_assertion.to_string();
    obo(
        tenant,
        client_id,
        user_assertion,
        ConfCred::Assertion(Box::new(move || Ok(a.clone()))),
        opts,
        false,
        env,
    )
}

fn obo(
    tenant: &str,
    client_id: &str,
    user_assertion: &str,
    cred: ConfCred,
    opts: &Options,
    send_x5c: bool,
    env: Getenv<'_>,
) -> Result<Credential> {
    let mut c = new_confidential(tenant, client_id, CRED_OBO, cred, opts, send_x5c, env)?;
    c.obo = Some(user_assertion.to_string());
    Ok(Credential {
        kind: Kind::Confidential(Box::new(c)),
    })
}

/// `NewAzurePipelinesCredential` (`SYSTEM_OIDCREQUESTURI`, the service connection's OIDC
/// token as the client assertion).
pub fn new_azure_pipelines_credential(
    tenant: &str,
    client_id: &str,
    service_connection_id: &str,
    system_access_token: &str,
    env: Getenv<'_>,
) -> Result<Credential> {
    if !valid_tenant(tenant) {
        return Err(Error::Go(ERR_INVALID_TENANT.into()));
    }
    if client_id.is_empty() {
        return Err(Error::Go("no client ID specified".into()));
    }
    if service_connection_id.is_empty() {
        return Err(Error::Go("no service connection ID specified".into()));
    }
    if system_access_token.is_empty() {
        return Err(Error::Go("no system access token specified".into()));
    }
    let u = getenv(env, "SYSTEM_OIDCREQUESTURI");
    if u.is_empty() {
        return Err(Error::Go(
            "no value for environment variable SYSTEM_OIDCREQUESTURI. This should be set by Azure Pipelines".into(),
        ));
    }
    let p = Pipelines {
        oidc_uri: u,
        connection_id: service_connection_id.to_string(),
        system_access_token: system_access_token.to_string(),
    };
    let pipeline = Pipeline::new(DEFAULT_RETRY);
    let getter = move || p.assertion(&pipeline);
    let mut c = new_confidential(
        tenant,
        client_id,
        CRED_PIPELINES,
        ConfCred::Assertion(Box::new(getter)),
        &Options::default(),
        false,
        env,
    )?;
    c.name = CRED_PIPELINES;
    Ok(Credential {
        kind: Kind::Confidential(Box::new(c)),
    })
}

/// `NewWorkloadIdentityCredential` (client ID, tenant ID and token file from the options or
/// `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_FEDERATED_TOKEN_FILE`).
pub fn new_workload_identity_credential(
    client_id: &str,
    tenant_id: &str,
    token_file: &str,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    let lookup = |given: &str, var: &str, err: &str| -> Result<String> {
        if !given.is_empty() {
            return Ok(given.to_string());
        }
        env(var).ok_or_else(|| Error::Go(err.to_string()))
    };
    let client_id = lookup(
        client_id,
        "AZURE_CLIENT_ID",
        "no client ID specified. Check pod configuration or set ClientID in the options",
    )?;
    let file = lookup(
        token_file,
        "AZURE_FEDERATED_TOKEN_FILE",
        "no token file specified. Check pod configuration or set TokenFilePath in the options",
    )?;
    let tenant = lookup(
        tenant_id,
        "AZURE_TENANT_ID",
        "no tenant ID specified. Check pod configuration or set TenantID in the options",
    )?;
    let read = move || -> std::result::Result<String, CredErr> {
        match std::fs::read(&file) {
            // string(content): the bytes as they are (invalid UTF-8 kept by the form encoder
            // as percent escapes of the same bytes).
            Ok(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
            Err(e) => Err(CredErr::Other(path_error("open", &file, &e), None)),
        }
    };
    let mut c = new_confidential(
        &tenant,
        &client_id,
        CRED_WORKLOAD,
        ConfCred::Assertion(Box::new(read)),
        opts,
        false,
        env,
    )?;
    c.name = CRED_WORKLOAD;
    Ok(Credential {
        kind: Kind::Confidential(Box::new(c)),
    })
}

/// Go's `*PathError` text for a failed file operation (`os.ReadFile`: a directory fails at
/// the read).
fn path_error(op: &str, path: &str, e: &std::io::Error) -> String {
    if gosys::osfile::is_dir_read_error(e) {
        return gosys::oserror::path_error_text(
            "read",
            path,
            &gosys::errno::io_errno_text(e).unwrap_or_else(|| "is a directory".into()),
        );
    }
    gosys::oserror::path_error_any(op, path, e).unwrap_or_else(|t| t)
}

/// `NewUsernamePasswordCredential`.
pub fn new_username_password_credential(
    tenant: &str,
    client_id: &str,
    username: &str,
    password: &str,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    new_public(
        tenant,
        client_id,
        CRED_USER_PASSWORD,
        None,
        opts.disable_instance_discovery,
        Flow::UsernamePassword {
            username: username.to_string(),
            password: password.to_string(),
        },
        env,
    )
}

/// `NewInteractiveBrowserCredential` as go-mssqldb builds it: the authority host of the
/// server's STS URL, the application client ID (default: the developer sign-on client),
/// tenant `organizations`.
pub fn new_interactive_browser_credential(
    authority_host: &str,
    client_id: &str,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    let client_id = if client_id.is_empty() {
        DEVELOPER_CLIENT_ID
    } else {
        client_id
    };
    new_public(
        "organizations",
        client_id,
        CRED_BROWSER,
        Some(authority_host),
        opts.disable_instance_discovery,
        Flow::Browser,
        env,
    )
}

/// `NewDeviceCodeCredential` (prompt: the message on stdout).
pub fn new_device_code_credential(
    client_id: &str,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    let client_id = if client_id.is_empty() {
        DEVELOPER_CLIENT_ID
    } else {
        client_id
    };
    new_public(
        "organizations",
        client_id,
        CRED_DEVICE_CODE,
        None,
        opts.disable_instance_discovery,
        Flow::DeviceCode,
        env,
    )
}

/// `NewManagedIdentityCredential`.
pub fn new_managed_identity_credential(
    id: Option<ManagedId>,
    env: Getenv<'_>,
) -> Result<Credential> {
    match crate::mi::new_client(id, false, env) {
        Ok(c) => Ok(Credential {
            kind: Kind::Managed(Box::new(c)),
        }),
        Err(f) => Err(crate::msal::to_error(f)),
    }
}

fn tool(cred: &'static str, tenant: &str, in_chain: bool) -> Result<Credential> {
    if !tenant.is_empty() && !valid_tenant(tenant) {
        return Err(Error::Go(ERR_INVALID_TENANT.into()));
    }
    Ok(Credential {
        kind: Kind::Tool(Box::new(Tool {
            cred,
            tenant: tenant.to_string(),
            in_default_chain: in_chain,
            exec: None,
        })),
    })
}

/// `NewAzureCLICredential` (`fedauth=ActiveDirectoryAzCli`: the connection's tenant).
pub fn new_azure_cli_credential(tenant: &str) -> Result<Credential> {
    crate::devtools::check_subscription("").map_err(Error::Go)?;
    tool(CRED_AZ, tenant, false)
}

/// `NewAzureDeveloperCLICredential` (`fedauth=ActiveDirectoryAzureDeveloperCli`).
pub fn new_azure_developer_cli_credential(tenant: &str) -> Result<Credential> {
    tool(CRED_AZD, tenant, false)
}

/// `NewAzurePowerShellCredential`.
pub fn new_azure_powershell_credential(tenant: &str) -> Result<Credential> {
    tool(CRED_PWSH, tenant, false)
}

/// `NewEnvironmentCredential`.
pub fn new_environment_credential(opts: &Options, env: Getenv<'_>) -> Result<Credential> {
    let tenant = getenv(env, "AZURE_TENANT_ID");
    if tenant.is_empty() {
        return Err(Error::Go(
            "missing environment variable AZURE_TENANT_ID".into(),
        ));
    }
    let client_id = getenv(env, "AZURE_CLIENT_ID");
    if client_id.is_empty() {
        return Err(Error::Go(
            "missing environment variable AZURE_CLIENT_ID".into(),
        ));
    }
    let mut opts = opts.clone();
    if opts.additionally_allowed_tenants.is_empty() {
        let t = getenv(env, "AZURE_ADDITIONALLY_ALLOWED_TENANTS");
        if !t.is_empty() {
            opts.additionally_allowed_tenants = t.split(';').map(str::to_string).collect();
        }
    }
    let secret = getenv(env, "AZURE_CLIENT_SECRET");
    if !secret.is_empty() {
        crate::azlog::write(
            crate::azlog::AUTHENTICATION,
            "EnvironmentCredential will authenticate with ClientSecretCredential",
        );
        return new_client_secret_credential(&tenant, &client_id, &secret, &opts, env);
    }
    let cert_path = getenv(env, "AZURE_CLIENT_CERTIFICATE_PATH");
    if !cert_path.is_empty() {
        crate::azlog::write(
            crate::azlog::AUTHENTICATION,
            "EnvironmentCredential will authenticate with ClientCertificateCredential",
        );
        let data = std::fs::read(&cert_path).map_err(|e| {
            Error::Go(format!(
                "failed to read certificate file \"{cert_path}\": {}",
                path_error("open", &cert_path, &e)
            ))
        })?;
        let password = getenv(env, "AZURE_CLIENT_CERTIFICATE_PASSWORD");
        let (certs, key) = parse_certs_for_env(&cert_path, &data, password.as_bytes())?;
        if let Some(v) = env("AZURE_CLIENT_SEND_CERTIFICATE_CHAIN") {
            opts.send_certificate_chain = v == "1" || crate::gostr::to_lower(&v) == "true";
        }
        return new_client_certificate_credential(&tenant, &client_id, certs, key, &opts, env);
    }
    let username = getenv(env, "AZURE_USERNAME");
    if !username.is_empty() {
        let password = getenv(env, "AZURE_PASSWORD");
        if !password.is_empty() {
            crate::azlog::write(
                crate::azlog::AUTHENTICATION,
                "EnvironmentCredential will authenticate with UsernamePasswordCredential",
            );
            return new_username_password_credential(
                &tenant, &client_id, &username, &password, &opts, env,
            );
        }
        return Err(Error::Go("no value for AZURE_PASSWORD".into()));
    }
    Err(Error::Go(
        "incomplete environment variable configuration. Only AZURE_TENANT_ID and AZURE_CLIENT_ID are set".into(),
    ))
}

fn parse_certs_for_env(
    path: &str,
    data: &[u8],
    password: &[u8],
) -> Result<(Vec<Certificate>, PrivateKey)> {
    crate::cert::parse_certificates(data, password).map_err(|e| match e {
        Error::Go(t) | Error::Unsupported(t) => Error::Go(format!(
            "failed to parse {} due to error {}. This may be due to a limitation of this module's certificate loader. Consider calling NewClientCertificateCredential instead",
            crate::gostr::quote(path),
            crate::gostr::quote(&t)
        )),
    })
}

/// A credential that failed to construct inside the default chain
/// (`defaultCredentialErrorReporter`): always `credentialUnavailable`.
fn reporter(name: &str, e: Error) -> Credential {
    match e {
        Error::Go(t) | Error::Unsupported(t) => Credential {
            kind: Kind::Reporter(format!("{name}: {t}")),
        },
    }
}

/// `NewDefaultAzureCredential`: Environment, WorkloadIdentity, ManagedIdentity (with the IMDS
/// probe), Azure CLI, Azure Developer CLI, Azure PowerShell.
pub fn new_default_azure_credential(opts: &Options, env: Getenv<'_>) -> Result<Credential> {
    let (mut use_env, mut use_wi, mut use_mi, mut use_az, mut use_azd, mut use_pwsh) =
        (true, true, true, true, true, true);
    if let Some(atc) = env("AZURE_TOKEN_CREDENTIALS") {
        // strings.EqualFold (KELVIN SIGN and LONG S fold to `k` / `s`).
        let is = |w: &str| crate::gostr::equal_fold_ascii(&atc, w);
        (use_env, use_wi, use_mi, use_az, use_azd, use_pwsh) = match atc.as_str() {
            "dev" => (false, false, false, true, true, true),
            "prod" => (true, true, true, false, false, false),
            _ if is("EnvironmentCredential") => (true, false, false, false, false, false),
            _ if is("WorkloadIdentityCredential") => (false, true, false, false, false, false),
            _ if is("ManagedIdentityCredential") => (false, false, true, false, false, false),
            _ if is("AzureCLICredential") => (false, false, false, true, false, false),
            _ if is("AzureDeveloperCLICredential") => (false, false, false, false, true, false),
            _ if is("AzurePowerShellCredential") => (false, false, false, false, false, true),
            _ => {
                return Err(Error::Go(format!(
                    "invalid AZURE_TOKEN_CREDENTIALS value {}. Valid values are \"dev\", \"prod\", or the name of any credential type in the default chain. See https://aka.ms/azsdk/go/identity/docs#DefaultAzureCredential for more information",
                    crate::gostr::quote(&atc)
                )));
            }
        };
    }
    let mut opts = opts.clone();
    if opts.additionally_allowed_tenants.is_empty() {
        let t = getenv(env, "AZURE_ADDITIONALLY_ALLOWED_TENANTS");
        if !t.is_empty() {
            opts.additionally_allowed_tenants = t.split(';').map(str::to_string).collect();
        }
    }
    let mut sources = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut push = |r: Result<Credential>, name: &str, sources: &mut Vec<Credential>| match r {
        Ok(c) => sources.push(c),
        Err(e) => {
            let t = match &e {
                Error::Go(t) | Error::Unsupported(t) => t.clone(),
            };
            errors.push(format!("{name}: {t}"));
            sources.push(reporter(name, e));
        }
    };
    if use_env {
        push(
            new_environment_credential(&opts, env),
            CRED_ENVIRONMENT,
            &mut sources,
        );
    }
    if use_wi {
        push(
            new_workload_identity_credential("", "", "", &opts, env),
            CRED_WORKLOAD,
            &mut sources,
        );
    }
    if use_mi {
        let id = env("AZURE_CLIENT_ID").map(ManagedId::ClientId);
        let dac = use_env || use_wi || use_az || use_azd || use_pwsh;
        let r = match crate::mi::new_client(id, dac, env) {
            Ok(mut c) => {
                c.chained = true;
                Ok(Credential {
                    kind: Kind::Managed(Box::new(c)),
                })
            }
            Err(f) => Err(crate::msal::to_error(f)),
        };
        push(r, CRED_MANAGED, &mut sources);
    }
    for (on, cred) in [
        (use_az, CRED_AZ),
        (use_azd, CRED_AZD),
        (use_pwsh, CRED_PWSH),
    ] {
        if on {
            push(tool(cred, "", true), cred, &mut sources);
        }
    }
    if !errors.is_empty() {
        crate::azlog::write(
            crate::azlog::AUTHENTICATION,
            &format!(
                "NewDefaultAzureCredential failed to initialize some credentials:\n\t{}",
                errors.join("\n\t")
            ),
        );
    }
    Ok(Credential {
        kind: Kind::Chain(sources),
    })
}

/// `azidentity.NewDefaultAzureCredential` or a chain with one credential, for callers that
/// only need `GetToken`.
pub fn chained_or_default(c: Credential) -> Credential {
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_paths_as_azcore() {
        assert_eq!(join_paths("https://h/", "t"), "https://h/t");
        assert_eq!(join_paths("https://h", "t"), "https://h/t");
        assert_eq!(join_paths("https://h/?x=1", "t"), "https://h/t?x=1");
        assert_eq!(join_paths("https://h/a?x=1?y", "t"), "https://h/a/t?x=1");
    }

    #[test]
    fn default_chain_selection() {
        let env = |k: &str| match k {
            "AZURE_TOKEN_CREDENTIALS" => Some("AzureCLICredential".to_string()),
            _ => None,
        };
        let c = new_default_azure_credential(&Options::default(), &env)
            .unwrap_or_else(|e| panic!("{e}"));
        let Kind::Chain(s) = &c.kind else {
            panic!("not a chain")
        };
        assert_eq!(s.len(), 1);
        assert_eq!(credential_name(&s[0]), CRED_AZ);
        let env = |k: &str| match k {
            "AZURE_TOKEN_CREDENTIALS" => Some("dev".to_string()),
            _ => None,
        };
        let c = new_default_azure_credential(&Options::default(), &env)
            .unwrap_or_else(|e| panic!("{e}"));
        let Kind::Chain(s) = &c.kind else {
            panic!("not a chain")
        };
        let names: Vec<&str> = s.iter().map(credential_name).collect();
        assert_eq!(names, [CRED_AZ, CRED_AZD, CRED_PWSH]);
    }

    #[test]
    fn auth_failed_texts() {
        assert_eq!(
            auth_failed_text(CRED_AZ, "Please run 'az login' to setup account."),
            "AzureCLICredential: Please run 'az login' to setup account. To troubleshoot, visit https://aka.ms/azsdk/go/identity/troubleshoot#azure-cli"
        );
        assert_eq!(auth_failed_text(CRED_OBO, "x"), "OnBehalfOfCredential: x");
    }
}
