//! gosnowflake `auth.go`: the login request (`createRequestBody`, `postAuth`,
//! `authenticate`, `authenticateWithConfig`) for the authenticators this port supports.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use datasource_rs::neturl::Values;
use serde_json::Value;

use crate::config::{AuthType, Bool, Config, ocsp_mode};
use crate::env::ClientEnv;
use crate::errors::{
    ERR_CODE_FAILED_TO_CONNECT, ERR_CODE_SERVICE_UNAVAILABLE, ERR_FAILED_TO_AUTH, Error, Result,
    SQL_STATE_CONNECTION_REJECTED, SQL_STATE_CONNECTION_WAS_NOT_ESTABLISHED, SnowflakeError, go,
    unsupported,
};
use crate::gojson::{JsonWriter, field, field_bool, field_i64, field_str};
use crate::responses::{
    AUTH_RESPONSE, AUTH_RESPONSE_MAIN, AUTH_RESPONSE_TYPE, NAME_VALUE_PARAMETER,
};
use crate::rest::{GO_VERSION, LOGIN_REQUEST_PATH, Rest, RetryCfg, get_headers};
use crate::rng::new_uuid;

/// What a successful login returns (`authResponseMain`, the parts used).
#[derive(Debug, Clone, Default)]
pub struct AuthData {
    pub token: String,
    pub master_token: String,
    pub session_id: i64,
    /// `parameters` as (name, value) with Go's `populateSessionParameters` formatting.
    pub parameters: Vec<(String, String)>,
}

/// Format a `nameValueParameter.Value` (`any` from JSON) as `populateSessionParameters`.
pub fn param_value_string(v: &Value) -> String {
    match v {
        Value::Number(n) => n
            .as_f64()
            .map(crate::gojson::format_float_g)
            .unwrap_or_default(),
        Value::Bool(b) => b.to_string(),
        Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

/// `parameters` of a response (`[]nameValueParameter`).
pub fn parameters(list: Option<&Value>) -> Vec<(String, String)> {
    let Some(Value::Array(a)) = list else {
        return Vec::new();
    };
    a.iter()
        .map(|p| {
            let name = field_str(p, &NAME_VALUE_PARAMETER, "name");
            let value = field(p, &NAME_VALUE_PARAMETER, "value")
                .map(param_value_string)
                .unwrap_or_default();
            (name, value)
        })
        .collect()
}

/// The login inputs that do not change between attempts.
pub struct LoginInput<'a> {
    pub cfg: &'a Config,
    pub env: &'a ClientEnv,
    pub application_path: String,
    /// `sc.syncParams` (the DSN's unknown parameters) at login.
    pub sync_params: &'a BTreeMap<String, String>,
    /// `sc.mfaToken` (from the credential cache, USERNAME_PASSWORD_MFA).
    pub mfa_token: String,
    /// The transport tests inject (`Options.transport`): also used for the identity
    /// provider and metadata requests, which otherwise get gosnowflake's own transports.
    pub custom_transport: Option<std::sync::Arc<dyn crate::transport::Transport>>,
    /// The external browser step's ID token, or SAML token and proof key.
    pub browser: crate::extbrowser::BrowserLogin,
}

/// The `CLIENT_ENVIRONMENT` fields that vary per request.
pub struct ClientEnvFields<'a> {
    pub application: &'a str,
    pub application_path: &'a str,
    pub ocsp_mode: &'a str,
    pub oauth_type: &'a str,
    pub cert_revocation_check_mode: &'a str,
    /// `PLATFORM: ["disabled"]` (ADR-019) or absent (`nil`).
    pub platform_disabled: bool,
}

/// `authRequestClientEnvironment` as `json.Marshal` writes it (key and value). ADR-019 keeps
/// `APPLICATION` (the user's `application` DSN parameter), the configuration-derived
/// `OCSP_MODE` / `OAUTH_TYPE` / `CERT_REVOCATION_CHECK_MODE` / `PLATFORM`, and the static
/// `OS` and `GO_VERSION` (not `omitempty` in Go); `APPLICATION_PATH` ([`application_path`])
/// and `OS_VERSION` (`crate::env::OS_VERSION`, Go: the kernel or Windows release) are
/// `unknown`; the dropped fields are listed in `crate::env`.
pub fn write_client_env(w: &mut JsonWriter, env: &ClientEnv, f: &ClientEnvFields) {
    w.key("CLIENT_ENVIRONMENT");
    w.begin_object_value();
    w.key("APPLICATION");
    w.string(f.application);
    w.key("APPLICATION_PATH");
    w.string(f.application_path);
    w.key("OS");
    w.string(&env.os);
    w.key("OS_VERSION");
    w.string(&env.os_version);
    w.key("OCSP_MODE");
    w.string(f.ocsp_mode);
    w.key("GO_VERSION");
    w.string(GO_VERSION);
    if !f.oauth_type.is_empty() {
        w.key("OAUTH_TYPE");
        w.string(f.oauth_type);
    }
    if !f.cert_revocation_check_mode.is_empty() {
        w.key("CERT_REVOCATION_CHECK_MODE");
        w.string(f.cert_revocation_check_mode);
    }
    if f.platform_disabled {
        // ADR-019: no cloud platform detection (metadata probes made only for this list);
        // the value Go sends with SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true.
        w.key("PLATFORM");
        w.begin_array_value();
        w.string("disabled");
        w.end_array();
    }
    // ADR-019: Go goes on with the `omitempty` descriptive fields `CORE_LOAD_ERROR`,
    // `CGO_ENABLED`, `LINKING_MODE`, `LIBC_FAMILY` and `LIBC_VERSION` (and `OS_DETAILS`, `ISA`
    // above); not sent (see `crate::env`).
    w.end_object();
}

/// `APPLICATION_PATH` (ADR-019). Go sends `os.Executable()`, the absolute path of the tbls
/// binary (it often names the user's home directory); the login does not use it, but the key
/// is not `omitempty`, so the port sends `unknown`, the value Go sends when `os.Executable`
/// fails.
pub fn application_path() -> String {
    "unknown".to_string()
}

/// `sfconfig.GetToken`.
pub fn get_token(cfg: &Config) -> Result<String> {
    if cfg.token_file_path.is_empty() {
        return Ok(cfg.token.clone());
    }
    read_token(&cfg.token_file_path)
}

/// Go `os.FileMode(perm).String()` for permission bits.
#[cfg_attr(not(unix), allow(dead_code))]
fn file_mode_string(perm: u32) -> String {
    let mut s = String::from("-");
    for (i, c) in "rwxrwxrwx".chars().enumerate() {
        if perm & (1 << (8 - i)) != 0 {
            s.push(c);
        } else {
            s.push('-');
        }
    }
    s
}

/// `sfconfig.ReadToken` (Unix).
fn read_token(path: &str) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = if path.starts_with('/') {
            path.to_string()
        } else {
            let cwd = std::env::current_dir()
                .map_err(|e| unsupported(format!("current directory: {e}")))?;
            datasource_rs::gopath::clean(&format!("{}/{path}", cwd.to_string_lossy()))
        };
        let md = std::fs::metadata(&p).map_err(|_| {
            unsupported("tokenFilePath that cannot be stat'ed (Go's *PathError text)")
        })?;
        let perm = md.permissions().mode() & 0o777;
        if std::env::var_os("SKIP_WARNING_FOR_READ_PERMISSIONS_ON_CONFIG_FILE").is_none()
            && perm & 0o044 != 0
        {
            // Warn level: not printed at tbls' error level.
        }
        if perm & 0o111 != 0 {
            return Err(SnowflakeError::new(
                260015,
                format!(
                    "file '{p}' is executable — this poses a security risk because the file could be misused as a script or executed unintentionally. Your Permission: {}",
                    file_mode_string(perm)
                ),
            )
            .into());
        }
        if perm & 0o022 != 0 {
            return Err(SnowflakeError::new(
                260015,
                format!(
                    "file '{p}' is writable by group or others — this poses a security risk because it allows unauthorized users to modify sensitive settings. Your Permission: {}",
                    file_mode_string(perm)
                ),
            )
            .into());
        }
        let data = std::fs::read(&p)
            .map_err(|_| unsupported("tokenFilePath that cannot be read (Go's *PathError text)"))?;
        String::from_utf8(data).map_err(|_| unsupported("non-UTF-8 token file"))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(unsupported("tokenFilePath outside Unix"))
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `createRequestBody` (run for every login attempt: a fresh JWT, IdP token or SAML
/// response each time, as in Go).
pub fn create_request_body(rest: &Rest, input: &LoginInput) -> Result<Vec<u8>> {
    let cfg = input.cfg;
    let mut w = JsonWriter::new();
    w.begin_object();
    w.key("data");
    w.begin_object_value();
    w.key("CLIENT_APP_ID");
    w.string("Go");
    w.key("CLIENT_APP_VERSION");
    w.string(crate::rest::SNOWFLAKE_GO_DRIVER_VERSION);
    w.key("SVN_REVISION");
    w.string("");
    w.key("ACCOUNT_NAME");
    w.string(&cfg.account);

    let mut login_name = String::new();
    let mut password = String::new();
    let mut raw_saml = String::new();
    let mut ext_authn = "";
    let mut passcode = String::new();
    let mut authenticator = "";
    let mut token = String::new();
    let mut provider = String::new();
    let mut proof_key = String::new();
    let mut oauth_type = "";
    let passcode_fields = |ext_authn: &mut &str, passcode: &mut String| {
        if cfg.passcode_in_password {
            *ext_authn = "passcode";
        } else if !cfg.passcode.is_empty() {
            *passcode = cfg.passcode.clone();
            *ext_authn = "passcode";
        }
    };
    match cfg.authenticator {
        AuthType::OAuth => {
            login_name = cfg.user.clone();
            authenticator = "OAUTH";
            token = get_token(cfg).map_err(|e| match e {
                Error::Go(m) => go(format!("failed to get OAuth token: {m}")),
                u => u,
            })?;
        }
        AuthType::Okta => {
            let saml = crate::okta::authenticate_by_saml(rest, input)?;
            raw_saml = String::from_utf8(saml).map_err(|_| {
                unsupported("a non-UTF-8 SAML response (json.Marshal of the string)")
            })?;
        }
        AuthType::Jwt => {
            authenticator = "SNOWFLAKE_JWT";
            let Some(der) = cfg.private_key_der.as_deref() else {
                return Err(go(
                    "trying to use keypair authentication, but PrivateKey was not provided in the driver config",
                ));
            };
            token = crate::jwt::prepare_jwt_token(
                der,
                &cfg.account,
                &cfg.user,
                unix_now(),
                cfg.jwt_expire_timeout.as_secs() as i64,
            )?;
        }
        AuthType::Pat => {
            authenticator = "PROGRAMMATIC_ACCESS_TOKEN";
            login_name = cfg.user.clone();
            token = get_token(cfg).map_err(|e| match e {
                Error::Go(m) => go(format!("failed to get PAT token: {m}")),
                u => u,
            })?;
        }
        AuthType::Snowflake => {
            login_name = cfg.user.clone();
            password = cfg.password.clone();
            passcode_fields(&mut ext_authn, &mut passcode);
        }
        AuthType::UsernamePasswordMfa => {
            login_name = cfg.user.clone();
            password = cfg.password.clone();
            if !input.mfa_token.is_empty() {
                token = input.mfa_token.clone();
            } else {
                passcode_fields(&mut ext_authn, &mut passcode);
            }
        }
        AuthType::OAuthClientCredentials => {
            oauth_type = "OAUTH_CLIENT_CREDENTIALS";
            token = crate::oauth::authenticate_by_client_credentials(
                cfg,
                input.custom_transport.as_ref(),
            )?;
            login_name = cfg.user.clone();
        }
        AuthType::ExternalBrowser => {
            login_name = cfg.user.clone();
            if !input.browser.id_token.is_empty() {
                authenticator = "ID_TOKEN";
                token = input.browser.id_token.clone();
            } else {
                proof_key = String::from_utf8(input.browser.proof_key.clone())
                    .map_err(|_| unsupported("a non-UTF-8 proof key"))?;
                token = String::from_utf8(input.browser.saml_response.clone()).map_err(|_| {
                    unsupported("a non-UTF-8 SAML token (json.Marshal of the string)")
                })?;
                authenticator = "EXTERNALBROWSER";
            }
        }
        AuthType::OAuthAuthorizationCode => {
            oauth_type = "OAUTH_AUTHORIZATION_CODE";
            token = crate::oauth::authenticate_by_authorization_code(
                rest,
                cfg,
                input.custom_transport.as_ref(),
            )?;
            login_name = cfg.user.clone();
        }
        AuthType::WorkloadIdentityFederation => {
            let a = crate::wif::get_attestation(
                cfg,
                &crate::wif::Clients {
                    custom: input.custom_transport.clone(),
                    revocation: crate::crl::revocation_hook(cfg, &rest.logger)?,
                },
            )?;
            authenticator = "WORKLOAD_IDENTITY";
            token = a.credential;
            provider = a.provider_type;
        }
        other => {
            return Err(unsupported(format!("authenticator {}", other.as_str())));
        }
    }
    if !login_name.is_empty() {
        w.key("LOGIN_NAME");
        w.string(&login_name);
    }
    if !password.is_empty() {
        w.key("PASSWORD");
        w.string(&password);
    }
    if !raw_saml.is_empty() {
        w.key("RAW_SAML_RESPONSE");
        w.string(&raw_saml);
    }
    if !ext_authn.is_empty() {
        w.key("EXT_AUTHN_DUO_METHOD");
        w.string(ext_authn);
    }
    if !passcode.is_empty() {
        w.key("PASSCODE");
        w.string(&passcode);
    }
    if !authenticator.is_empty() {
        w.key("AUTHENTICATOR");
        w.string(authenticator);
    }

    // SESSION_PARAMETERS: a Go map[string]any, marshaled with sorted keys.
    let mut sp: BTreeMap<String, String> = BTreeMap::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for (k, v) in input.sync_params {
        let up = k.to_uppercase();
        *seen.entry(up.clone()).or_default() += 1;
        sp.insert(up, crate::gojson::go_string(v));
    }
    if seen.values().any(|&n| n > 1) {
        return Err(unsupported(
            "two session parameters that differ only in case (Go keeps one at random)",
        ));
    }
    sp.insert(
        "CLIENT_VALIDATE_DEFAULT_PARAMETERS".to_string(),
        (cfg.validate_default_parameters != Bool::False).to_string(),
    );
    if cfg.client_request_mfa_token == Bool::True {
        sp.insert("CLIENT_REQUEST_MFA_TOKEN".to_string(), "true".to_string());
    }
    if cfg.client_store_temporary_credential == Bool::True {
        sp.insert(
            "CLIENT_STORE_TEMPORARY_CREDENTIAL".to_string(),
            "true".to_string(),
        );
    }
    w.key("SESSION_PARAMETERS");
    w.begin_object_value();
    for (k, v) in &sp {
        w.key(k);
        w.raw(v);
    }
    w.end_object();

    write_client_env(
        &mut w,
        input.env,
        &ClientEnvFields {
            application: &cfg.application,
            application_path: &input.application_path,
            ocsp_mode: ocsp_mode(cfg),
            oauth_type,
            cert_revocation_check_mode: cfg.cert_revocation_check_mode.as_str(),
            platform_disabled: true,
        },
    );

    if !proof_key.is_empty() {
        w.key("PROOF_KEY");
        w.string(&proof_key);
    }
    if !token.is_empty() {
        w.key("TOKEN");
        w.string(&token);
    }
    if !provider.is_empty() {
        w.key("PROVIDER");
        w.string(&provider);
    }
    w.end_object();
    w.end_object();
    Ok(w.finish().into_bytes())
}

/// `authenticate` + `postAuth`: the login request and its answer.
pub fn authenticate(rest: &Rest, input: &LoginInput) -> Result<AuthData> {
    let cfg = input.cfg;
    if std::env::var_os("SNOWFLAKE_RUNNING_INSIDE_SPCS").is_some_and(|v| !v.is_empty()) {
        return Err(unsupported(
            "SNOWFLAKE_RUNNING_INSIDE_SPCS (SPCS token from disk)",
        ));
    }
    let headers = get_headers();
    let mut params = Values::new();
    for (k, v) in [
        ("databaseName", &cfg.database),
        ("schemaName", &cfg.schema),
        ("warehouse", &cfg.warehouse),
        ("roleName", &cfg.role),
    ] {
        if !v.is_empty() {
            params.entry(k.to_string()).or_default().push(v.clone());
        }
    }
    params.insert("requestId".to_string(), vec![new_uuid()]);
    params.insert("request_guid".to_string(), vec![new_uuid()]);
    let full = rest.full_url(LOGIN_REQUEST_PATH, Some(&params));
    let client_timeout = if cfg.authenticator == AuthType::Jwt {
        rest.jwt_client_timeout
    } else {
        rest.client_timeout
    };
    // The body creator runs again for every retry (a fresh JWT each time).
    let resp = rest.execute(
        "POST",
        full.clone(),
        &headers,
        &|| create_request_body(rest, input),
        rest.login_timeout,
        rest.max_retry_count,
        client_timeout,
        RetryCfg::Nil,
    )?;
    let respd = match resp.status {
        200 => match crate::rest::decode_resp(&resp, &AUTH_RESPONSE_TYPE) {
            Ok(v) => v,
            Err(Error::Go(m)) => {
                rest.logger.error(
                    "auth.go:201",
                    &format!("failed to decode JSON. err: {m}"),
                    None,
                );
                return Err(go(m));
            }
            Err(e) => return Err(e),
        },
        502..=504 => {
            return Err(SnowflakeError::with_state(
                ERR_CODE_SERVICE_UNAVAILABLE,
                SQL_STATE_CONNECTION_WAS_NOT_ESTABLISHED,
                format!(
                    "service is unavailable. check your connectivity. you may need a proxy server. HTTP: {}, URL: {}",
                    resp.status,
                    full.string()
                ),
            )
            .into());
        }
        401 | 403 => {
            return Err(SnowflakeError::with_state(
                ERR_CODE_FAILED_TO_CONNECT,
                SQL_STATE_CONNECTION_REJECTED,
                format!(
                    "failed to connect to db. verify account name is correct. HTTP: {}, URL: {}",
                    resp.status,
                    full.string()
                ),
            )
            .into());
        }
        s => {
            rest.read_body_or_log(&resp, "auth.go:226", None)?;
            return Err(SnowflakeError::with_state(
                ERR_FAILED_TO_AUTH,
                SQL_STATE_CONNECTION_REJECTED,
                format!(
                    "failed to auth for unknown reason. HTTP: {s}, URL: {}",
                    full.string()
                ),
            )
            .into());
        }
    };
    if !field_bool(&respd, &AUTH_RESPONSE, "success") {
        rest.logger
            .error("auth.go:338", "Authentication FAILED", None);
        rest.set_tokens("", "", -1);
        if cfg.client_request_mfa_token == Bool::True {
            cache_op(|c| c.delete(&crate::credcache::mfa_token_spec(cfg)))?;
        }
        if cfg.client_store_temporary_credential == Bool::True
            && cfg.authenticator == AuthType::ExternalBrowser
        {
            cache_op(|c| c.delete(&crate::credcache::id_token_spec(cfg)))?;
        }
        if cfg.client_store_temporary_credential == Bool::True
            && matches!(
                cfg.authenticator,
                AuthType::OAuthClientCredentials | AuthType::OAuthAuthorizationCode
            )
        {
            cache_op(|c| c.delete(&crate::credcache::oauth_access_token_spec(cfg)))?;
        }
        let code = field_str(&respd, &AUTH_RESPONSE, "code");
        let n = crate::gostrconv::atoi(&code)?;
        return Err(SnowflakeError::with_state(
            n,
            SQL_STATE_CONNECTION_REJECTED,
            field_str(&respd, &AUTH_RESPONSE, "message"),
        )
        .into());
    }
    let data = field(&respd, &AUTH_RESPONSE, "data")
        .cloned()
        .unwrap_or(Value::Null);
    let auth = AuthData {
        token: field_str(&data, &AUTH_RESPONSE_MAIN, "token"),
        master_token: field_str(&data, &AUTH_RESPONSE_MAIN, "masterToken"),
        session_id: field_i64(&data, &AUTH_RESPONSE_MAIN, "sessionId"),
        parameters: parameters(field(&data, &AUTH_RESPONSE_MAIN, "parameters")),
    };
    rest.set_tokens(&auth.token, &auth.master_token, auth.session_id);
    if cfg.client_request_mfa_token == Bool::True {
        let t = field_str(&data, &AUTH_RESPONSE_MAIN, "mfaToken");
        cache_op(|c| c.set(&crate::credcache::mfa_token_spec(cfg), &t))?;
    }
    if cfg.client_store_temporary_credential == Bool::True {
        let t = field_str(&data, &AUTH_RESPONSE_MAIN, "idToken");
        cache_op(|c| c.set(&crate::credcache::id_token_spec(cfg), &t))?;
    }
    Ok(auth)
}

/// `credentialsStorage.<op>`: the file cache on Linux (a no-op when no cache directory is
/// usable), the OS keychain on macOS and Windows ([`crate::credcache::storage`]).
pub(crate) fn cache_op(op: impl FnOnce(&dyn crate::credcache::Store) -> Result<()>) -> Result<()> {
    match crate::credcache::storage() {
        Some(c) => op(c.as_ref()),
        None => Ok(()),
    }
}

/// `credentialsStorage.getCredential`.
pub(crate) fn cache_get(spec: &crate::credcache::Spec) -> Result<String> {
    match crate::credcache::storage() {
        Some(c) => c.get(spec),
        None => Ok(String::new()),
    }
}

/// gosnowflake's `refreshOAuthTokenErrorCodes`.
const REFRESH_OAUTH_TOKEN_ERROR_CODES: [i64; 3] = [260018, 390303, 390318];

/// `authenticateWithConfig` (the parts after the transport is built): the cached MFA token,
/// the login, and the second login after an OAuth token error code (any authenticator, as
/// in Go; the cached OAuth access token is dropped first).
pub fn authenticate_with_config(rest: &Rest, input: &mut LoginInput) -> Result<AuthData> {
    let cfg = input.cfg;
    if cfg.authenticator == AuthType::UsernamePasswordMfa
        && cfg.client_request_mfa_token == Bool::True
    {
        input.mfa_token = cache_get(&crate::credcache::mfa_token_spec(cfg))?;
    }
    if cfg.authenticator == AuthType::ExternalBrowser {
        if cfg.client_store_temporary_credential == Bool::True {
            input.browser.id_token = cache_get(&crate::credcache::id_token_spec(cfg))?;
        }
        if input.browser.id_token.is_empty() {
            let (saml, proof) = crate::extbrowser::authenticate_by_external_browser(rest, input)?;
            input.browser.saml_response = saml;
            input.browser.proof_key = proof;
        }
    }
    match authenticate(rest, input) {
        Err(Error::Go(m)) => {
            // errors.As(err, &se) with se.Number in refreshOAuthTokenErrorCodes: the text of
            // a *SnowflakeError is `%06d (<state>): ...` or, without a SQL state, `%06d: ...`.
            let number = m.split_once([' ', ':']).and_then(|(n, r)| {
                let ok = (m.as_bytes().get(n.len()) == Some(&b' ') && r.starts_with('('))
                    || (m.as_bytes().get(n.len()) == Some(&b':') && r.starts_with(' '));
                n.parse::<i64>().ok().filter(|_| ok && n.len() >= 6)
            });
            if let Some(n) = number
                && REFRESH_OAUTH_TOKEN_ERROR_CODES.contains(&n)
            {
                cache_op(|c| c.delete(&crate::credcache::oauth_access_token_spec(cfg)))?;
                if cfg.authenticator == AuthType::OAuthAuthorizationCode {
                    crate::oauth::refresh_token(cfg, input.custom_transport.as_ref())?;
                }
                // authenticate(sc.ctx, sc, nil, nil): no SAML token or proof key this time.
                input.browser.saml_response.clear();
                input.browser.proof_key.clear();
                return authenticate(rest, input);
            }
            Err(Error::Go(m))
        }
        r => r,
    }
}

/// The authenticators this port logs in with (every one gosnowflake offers but
/// TOKENACCESSOR, which tbls cannot configure).
pub fn check_supported(cfg: &Config) -> Result<()> {
    match cfg.authenticator {
        AuthType::TokenAccessor => Err(unsupported("TOKENACCESSOR")),
        _ => Ok(()),
    }
}

/// The defaults `authenticateWithConfig` writes into the configuration before logging in:
/// on darwin and windows the credential cache is on unless the DSN says otherwise (ID token
/// / OAuth tokens for the browser and OAuth authenticators, the MFA token for
/// USERNAME_PASSWORD_MFA), and console login is off by default for the browser and OAuth
/// authenticators.
pub fn apply_auth_defaults(cfg: &mut Config) {
    let keychain_os = matches!(crate::rest::goos(), "darwin" | "windows");
    if matches!(
        cfg.authenticator,
        AuthType::ExternalBrowser
            | AuthType::OAuthAuthorizationCode
            | AuthType::OAuthClientCredentials
    ) {
        if keychain_os && cfg.client_store_temporary_credential == Bool::NotSet {
            cfg.client_store_temporary_credential = Bool::True;
        }
        if cfg.disable_console_login == Bool::NotSet {
            cfg.disable_console_login = Bool::True;
        }
    }
    if cfg.authenticator == AuthType::UsernamePasswordMfa
        && keychain_os
        && cfg.client_request_mfa_token == Bool::NotSet
    {
        cfg.client_request_mfa_token = Bool::True;
    }
}
