//! azidentity v1.14.1's credentials as go-mssqldb's `azuread` connector creates them, with
//! their error types (`AuthenticationFailedError`, `credentialUnavailableError`) and texts.

use std::collections::BTreeMap;

use crate::cert::{Certificate, PrivateKey, b64_std, client_assertion};
use crate::mi::{MiClient, MiErr};
use crate::msal::{
    Authority, Fail, MsalErr, State, new_authority, scope_param, token_request, user_realm, uuid4,
};
use crate::pipeline::{DEFAULT_RETRY, Pipeline, Resp};
use crate::{Error, Getenv, Result, check_logging, getenv, unsupported};

pub use crate::mi::ManagedId;

const CRED_SECRET: &str = "ClientSecretCredential";
const CRED_CERT: &str = "ClientCertificateCredential";
const CRED_ASSERTION: &str = "ClientAssertionCredential";
const CRED_WORKLOAD: &str = "WorkloadIdentityCredential";
const CRED_USER_PASSWORD: &str = "UsernamePasswordCredential";
const CRED_MANAGED: &str = "ManagedIdentityCredential";
const CRED_ENVIRONMENT: &str = "EnvironmentCredential";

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
enum CredErr {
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
    Unsupported(String),
}

impl CredErr {
    fn text(&self) -> Result<String> {
        match self {
            CredErr::Unavailable(t) | CredErr::Other(t, _) => Ok(t.clone()),
            CredErr::Unsupported(t) => unsupported(t.clone()),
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
                            match crate::jsonfmt::indent(&r.body)? {
                                Some(t) => msg.push_str(&t),
                                None => match std::str::from_utf8(&r.body) {
                                    Ok(t) => msg.push_str(t),
                                    Err(_) => return unsupported("a non-UTF-8 response body"),
                                },
                            }
                        }
                        msg.push('\n');
                        msg.push_str(line);
                        if let Some(l) = link {
                            msg.push('\n');
                            msg.push_str(&l);
                        }
                        Ok(msg)
                    }
                    _ => {
                        let mut t = format!("{cred}: {message}");
                        if let Some(l) = link {
                            t.push_str(if message.ends_with('.') { " " } else { ". " });
                            t.push_str(&l);
                        }
                        Ok(t)
                    }
                }
            }
        }
    }

    fn response(&self) -> Option<Box<Resp>> {
        match self {
            CredErr::AuthFailed { resp, .. } | CredErr::Other(_, resp) => resp.clone(),
            _ => None,
        }
    }
}

/// `newAuthenticationFailedErrorFromMSAL`.
fn from_msal(cred: &str, f: Fail) -> CredErr {
    match f {
        Fail::Unsupported(t) => CredErr::Unsupported(t),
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

/// `setAuthorityHost` (public cloud default, `AZURE_AUTHORITY_HOST`).
fn authority_host(env: Getenv<'_>) -> Result<String> {
    let mut host = "https://login.microsoftonline.com/".to_string();
    let e = getenv(env, "AZURE_AUTHORITY_HOST");
    if !e.is_empty() {
        host = e;
    }
    let u = gohttp::url::parse(&host)?;
    if u.scheme != "https" {
        return Err(Error::Go(
            "cannot use an authority host without https".into(),
        ));
    }
    Ok(host)
}

/// `runtime.JoinPaths(root, tenant)` for a valid tenant ID.
fn join_paths(root: &str, tenant: &str) -> Result<String> {
    if tenant == "." || tenant == ".." || root.contains('?') {
        return unsupported("an authority path that path.Join rewrites");
    }
    Ok(if root.ends_with('/') {
        format!("{root}{tenant}")
    } else {
        format!("{root}/{tenant}")
    })
}

/// `resolveAdditionalTenants`.
fn resolve_additional(t: &[String]) -> Vec<String> {
    if t.iter().any(|x| x == "*") {
        return vec!["*".into()];
    }
    t.to_vec()
}

/// `resolveTenant(default, "", ...)`: tbls never requests another tenant.
fn resolve_tenant(default: &str) -> String {
    default.to_string()
}

enum ConfCred {
    Secret(String),
    Cert(Vec<Certificate>, Box<PrivateKey>),
    /// `getAssertion`; the error text is Go's.
    Assertion(Box<dyn FnMut() -> Result<String>>),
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
    pipeline: Pipeline,
    state: State,
}

impl Confidential {
    fn get_token(&mut self, scope: &str) -> std::result::Result<String, CredErr> {
        let tenant = resolve_tenant(&self.tenant);
        let authority = join_paths(&self.host, &tenant).map_err(|e| match e {
            Error::Go(t) => CredErr::Other(t, None),
            Error::Unsupported(t) => CredErr::Unsupported(t),
        })?;
        // WithInstanceDiscovery(false) also turns authority validation off.
        let disabled = self.disable_discovery || crate::gostr::to_lower(&tenant) == "adfs";
        let a = match new_authority(&authority, !disabled, disabled) {
            Ok(a) => a,
            Err(Fail::Go(e)) => return Err(CredErr::Other(e.text, None)),
            Err(Fail::Unsupported(t)) => return Err(CredErr::Unsupported(t)),
        };
        // confidentialClient passes WithTenantID(tenant) to the silent and the token request
        // (MSAL rebuilds the authority when its first path segment is another tenant); the
        // error is the request's.
        let a = match crate::msal::with_tenant(a, &tenant) {
            Ok(a) => a,
            Err(f) => return Err(from_msal(self.name, f)),
        };
        let scopes = vec![scope.to_string()];
        let r = self.acquire(&a, &scopes);
        r.map_err(|f| from_msal(self.name, f))
    }

    fn acquire(&mut self, a: &Authority, scopes: &[String]) -> std::result::Result<String, Fail> {
        // AcquireTokenSilent: a cache miss whose only effect is the instance metadata lookup
        // (its error is ignored).
        match self.state.cache_read(&self.pipeline, a) {
            Ok(()) | Err(Fail::Go(_)) => {}
            Err(u) => return Err(u),
        }
        let endpoints = self.state.resolve(&self.pipeline, a)?;
        let mut qv = BTreeMap::new();
        qv.insert("grant_type".to_string(), "client_credentials".to_string());
        qv.insert("client_id".to_string(), self.client_id.clone());
        qv.insert("scope".to_string(), scope_param(scopes));
        match &mut self.cred {
            ConfCred::Secret(s) => {
                qv.insert("client_secret".to_string(), s.clone());
            }
            ConfCred::Cert(certs, key) => {
                let jwt = client_assertion(
                    certs,
                    key,
                    &self.client_id,
                    &endpoints.token,
                    self.send_x5c,
                    &uuid4(),
                )
                .map_err(Fail::from)?;
                assertion_params(&mut qv, jwt);
            }
            ConfCred::Assertion(f) => {
                let jwt = f().map_err(Fail::from)?;
                assertion_params(&mut qv, jwt);
            }
        }
        token_request(&self.pipeline, &endpoints.token, &qv, scopes)
    }
}

/// `FromAssertion`'s parameters.
fn assertion_params(qv: &mut BTreeMap<String, String>, jwt: String) {
    qv.insert(
        "client_assertion_type".to_string(),
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_string(),
    );
    qv.insert("client_assertion".to_string(), jwt);
    qv.insert("client_info".to_string(), "1".to_string());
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
    let host = authority_host(env)?;
    if !getenv(env, "AZURE_REGIONAL_AUTHORITY_NAME").is_empty() {
        return unsupported("AZURE_REGIONAL_AUTHORITY_NAME (regional authorities)");
    }
    let _ = resolve_additional(&opts.additionally_allowed_tenants);
    Ok(Confidential {
        name,
        tenant: tenant.to_string(),
        client_id: client_id.to_string(),
        cred,
        host,
        disable_discovery: opts.disable_instance_discovery,
        send_x5c,
        pipeline: Pipeline::new(DEFAULT_RETRY),
        state: State::default(),
    })
}

/// azidentity's `publicClient` for `UsernamePasswordCredential`.
struct Public {
    tenant: String,
    client_id: String,
    host: String,
    disable_discovery: bool,
    username: String,
    password: String,
    pipeline: Pipeline,
    state: State,
}

impl Public {
    fn get_token(&mut self, scope: &str) -> std::result::Result<String, CredErr> {
        let tenant = resolve_tenant(&self.tenant);
        let authority = join_paths(&self.host, &tenant).map_err(|e| match e {
            Error::Go(t) => CredErr::Other(t, None),
            Error::Unsupported(t) => CredErr::Unsupported(t),
        })?;
        // WithInstanceDiscovery(false) also turns authority validation off.
        let disabled = self.disable_discovery || crate::gostr::to_lower(&tenant) == "adfs";
        let a = match new_authority(&authority, !disabled, disabled) {
            Ok(a) => a,
            Err(Fail::Go(e)) => return Err(CredErr::Other(e.text, None)),
            Err(Fail::Unsupported(t)) => return Err(CredErr::Unsupported(t)),
        };
        // azidentity's publicClient passes no WithTenantID for its own tenant.
        let scopes = vec![scope.to_string()];
        self.ropc(&a, &scopes)
            .map_err(|f| from_msal(CRED_USER_PASSWORD, f))
    }

    fn ropc(&mut self, a: &Authority, scopes: &[String]) -> std::result::Result<String, Fail> {
        let endpoints = self.state.resolve(&self.pipeline, a)?;
        let account_type = user_realm(&self.pipeline, a, &self.username)?;
        match account_type.as_str() {
            "Managed" => {}
            "Federated" => {
                return Err(Fail::Unsupported(
                    "a federated user realm (WS-Trust)".into(),
                ));
            }
            _ => return Err(Fail::Go(MsalErr::plain("unknown account type"))),
        }
        let mut qv = BTreeMap::new();
        qv.insert("grant_type".to_string(), "password".to_string());
        qv.insert("username".to_string(), self.username.clone());
        qv.insert("password".to_string(), self.password.clone());
        qv.insert("client_id".to_string(), self.client_id.clone());
        qv.insert("client_info".to_string(), "1".to_string());
        qv.insert("scope".to_string(), scope_param(scopes));
        token_request(&self.pipeline, &endpoints.token, &qv, scopes)
    }
}

enum Kind {
    Confidential(Box<Confidential>),
    Public(Box<Public>),
    Managed(Box<MiClient>),
    /// `defaultCredentialErrorReporter` / a credential that failed to construct.
    Reporter(String),
    /// A credential a default chain would reach that runs an external program (ADR-020).
    External(&'static str),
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

impl Credential {
    /// `GetToken` with the one scope go-mssqldb requests: the access token, or Go's error.
    pub fn get_token(&mut self, scope: &str) -> Result<String> {
        self.get(scope).or_else(|e| match e.text()? {
            t if matches!(e, CredErr::Unsupported(_)) => unsupported(t),
            t => Err(Error::Go(t)),
        })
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
            Kind::External(name) => Err(CredErr::Unsupported(format!(
                "{name} runs an external program (ADR-020)"
            ))),
            Kind::Chain(sources) => {
                let mut errs: Vec<CredErr> = Vec::new();
                for c in sources.iter_mut() {
                    match c.get(scope) {
                        Ok(t) => return Ok(t),
                        Err(CredErr::Unsupported(t)) => return Err(CredErr::Unsupported(t)),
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
                    let t = e.text().map_err(|e| CredErr::Unsupported(e.to_string()))?;
                    msg.push_str(&format!("\n\t{}", t.replace('\n', "\n\t\t")));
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
    check_logging(env)?;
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
    check_logging(env)?;
    if certs.is_empty() {
        return Err(Error::Go("at least one certificate is required".into()));
    }
    let c = new_confidential(
        tenant,
        client_id,
        CRED_CERT,
        ConfCred::Cert(certs, Box::new(key)),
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
    check_logging(env)?;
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

/// `NewWorkloadIdentityCredential` (client ID, tenant ID and token file from the options or
/// `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_FEDERATED_TOKEN_FILE`).
pub fn new_workload_identity_credential(
    client_id: &str,
    tenant_id: &str,
    token_file: &str,
    opts: &Options,
    env: Getenv<'_>,
) -> Result<Credential> {
    check_logging(env)?;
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
    let read = move || -> Result<String> {
        match std::fs::read(&file) {
            Ok(b) => String::from_utf8(b)
                .map_err(|_| Error::Unsupported("a token file that is not UTF-8".into())),
            Err(e) => Err(path_error("open", &file, &e)),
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

/// Go's `*PathError` text for a failed file operation.
fn path_error(op: &str, path: &str, e: &std::io::Error) -> Error {
    match e.raw_os_error() {
        Some(21) if op == "open" => Error::Go(format!("read {path}: is a directory")),
        Some(n) => Error::Go(format!("{op} {path}: {}", gohttp_errno(n))),
        None => Error::Unsupported(format!("{op} {path}: {e}")),
    }
}

fn gohttp_errno(n: i32) -> String {
    match n {
        2 => "no such file or directory".into(),
        13 => "permission denied".into(),
        20 => "not a directory".into(),
        _ => format!("errno {n}"),
    }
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
    check_logging(env)?;
    if !valid_tenant(tenant) {
        return Err(Error::Go(ERR_INVALID_TENANT.into()));
    }
    let host = authority_host(env)?;
    Ok(Credential {
        kind: Kind::Public(Box::new(Public {
            tenant: tenant.to_string(),
            client_id: client_id.to_string(),
            host,
            disable_discovery: opts.disable_instance_discovery,
            username: username.to_string(),
            password: password.to_string(),
            pipeline: Pipeline::new(DEFAULT_RETRY),
            state: State::default(),
        })),
    })
}

/// `NewManagedIdentityCredential`.
pub fn new_managed_identity_credential(
    id: Option<ManagedId>,
    env: Getenv<'_>,
) -> Result<Credential> {
    check_logging(env)?;
    match crate::mi::new_client(id, false, env) {
        Ok(c) => Ok(Credential {
            kind: Kind::Managed(Box::new(c)),
        }),
        Err(f) => Err(crate::msal::to_error(f)),
    }
}

/// `NewEnvironmentCredential`.
pub fn new_environment_credential(opts: &Options, env: Getenv<'_>) -> Result<Credential> {
    check_logging(env)?;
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
        return new_client_secret_credential(&tenant, &client_id, &secret, &opts, env);
    }
    let cert_path = getenv(env, "AZURE_CLIENT_CERTIFICATE_PATH");
    if !cert_path.is_empty() {
        let data =
            std::fs::read(&cert_path).map_err(|e| match path_error("open", &cert_path, &e) {
                Error::Go(t) => Error::Go(format!(
                    "failed to read certificate file \"{cert_path}\": {t}"
                )),
                u => u,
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
        Error::Go(t) => Error::Go(format!(
            "failed to parse {} due to error {}. This may be due to a limitation of this module's certificate loader. Consider calling NewClientCertificateCredential instead",
            crate::gostr::quote(path),
            crate::gostr::quote(&t)
        )),
        u => u,
    })
}

/// A credential that failed to construct inside the default chain
/// (`defaultCredentialErrorReporter`): always `credentialUnavailable`.
fn reporter(name: &str, e: Error) -> Result<Credential> {
    match e {
        Error::Go(t) => Ok(Credential {
            kind: Kind::Reporter(format!("{name}: {t}")),
        }),
        u => Err(u),
    }
}

/// `NewDefaultAzureCredential`: Environment, WorkloadIdentity, ManagedIdentity (with the IMDS
/// probe), then the developer tools, which run external programs: reaching them declines.
pub fn new_default_azure_credential(opts: &Options, env: Getenv<'_>) -> Result<Credential> {
    check_logging(env)?;
    let (mut use_env, mut use_wi, mut use_mi, mut tools) = (true, true, true, true);
    if let Some(atc) = env("AZURE_TOKEN_CREDENTIALS") {
        // strings.EqualFold (KELVIN SIGN and LONG S fold to `k` / `s`).
        let is = |w: &str| crate::gostr::equal_fold_ascii(&atc, w);
        (use_env, use_wi, use_mi, tools) = match atc.as_str() {
            "dev" => (false, false, false, true),
            "prod" => (true, true, true, false),
            _ if is("EnvironmentCredential") => (true, false, false, false),
            _ if is("WorkloadIdentityCredential") => (false, true, false, false),
            _ if is("ManagedIdentityCredential") => (false, false, true, false),
            _ if is("AzureCLICredential")
                || is("AzureDeveloperCLICredential")
                || is("AzurePowerShellCredential") =>
            {
                (false, false, false, true)
            }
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
    if use_env {
        match new_environment_credential(&opts, env) {
            Ok(mut c) => {
                // Errors of the wrapped credential are the EnvironmentCredential's.
                if let Kind::Confidential(cc) = &mut c.kind {
                    let _ = cc.name;
                }
                sources.push(c);
            }
            Err(e) => sources.push(reporter(CRED_ENVIRONMENT, e)?),
        }
    }
    if use_wi {
        match new_workload_identity_credential("", "", "", &opts, env) {
            Ok(c) => sources.push(c),
            Err(e) => sources.push(reporter(CRED_WORKLOAD, e)?),
        }
    }
    if use_mi {
        let id = env("AZURE_CLIENT_ID").map(ManagedId::ClientId);
        let dac = use_env || use_wi || tools;
        match crate::mi::new_client(id, dac, env) {
            Ok(mut c) => {
                c.chained = true;
                sources.push(Credential {
                    kind: Kind::Managed(Box::new(c)),
                })
            }
            Err(f) => sources.push(reporter(CRED_MANAGED, crate::msal::to_error(f))?),
        }
    }
    if tools {
        sources.push(Credential {
            kind: Kind::External("AzureCLICredential"),
        });
    }
    let _ = b64_std(&[]);
    Ok(Credential {
        kind: Kind::Chain(sources),
    })
}

/// `azidentity.NewDefaultAzureCredential` or a chain with one credential, for callers that
/// only need `GetToken`.
pub fn chained_or_default(c: Credential) -> Credential {
    c
}
