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

/// `authRequestClientEnvironment` as `json.Marshal` writes it (key and value).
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
    if let Some(d) = &env.os_details {
        w.key("OS_DETAILS");
        w.begin_object_value();
        for (k, v) in d {
            w.key(k);
            w.string(v);
        }
        w.end_object();
    }
    if !env.isa.is_empty() {
        w.key("ISA");
        w.string(&env.isa);
    }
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
    w.key("CORE_LOAD_ERROR");
    w.string("Minicore is disabled at compile time (built with -tags minicore_disabled)");
    w.key("CGO_ENABLED");
    w.bool(true);
    if !env.linking_mode.is_empty() {
        w.key("LINKING_MODE");
        w.string(&env.linking_mode);
    }
    if !env.libc_family.is_empty() {
        w.key("LIBC_FAMILY");
        w.string(&env.libc_family);
    }
    if !env.libc_version.is_empty() {
        w.key("LIBC_VERSION");
        w.string(&env.libc_version);
    }
    w.end_object();
}

/// `os.Executable()` as gosnowflake reports it.
pub fn application_path() -> String {
    match std::env::current_exe() {
        Ok(p) => {
            let s = p.to_string_lossy().into_owned();
            s.strip_suffix(" (deleted)")
                .map(str::to_string)
                .unwrap_or(s)
        }
        Err(_) => "unknown".to_string(),
    }
}

/// `sfconfig.GetToken`.
pub fn get_token(cfg: &Config) -> Result<String> {
    if cfg.token_file_path.is_empty() {
        return Ok(cfg.token.clone());
    }
    read_token(&cfg.token_file_path)
}

/// Go `os.FileMode(perm).String()` for permission bits.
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
            && cfg.authenticator == AuthType::OAuthClientCredentials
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
/// usable), the OS keychain elsewhere (declined).
fn cache_op(op: impl FnOnce(&crate::credcache::FileCache) -> Result<()>) -> Result<()> {
    crate::credcache::supported()?;
    match crate::credcache::FileCache::open() {
        Some(c) => op(&c),
        None => Ok(()),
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
        crate::credcache::supported()?;
        if let Some(c) = crate::credcache::FileCache::open() {
            input.mfa_token = c.get(&crate::credcache::mfa_token_spec(cfg))?;
        }
    }
    match authenticate(rest, input) {
        Err(Error::Go(m)) => {
            let number = m
                .split_once(' ')
                .and_then(|(n, _)| n.parse::<i64>().ok())
                .filter(|_| m.split_once(' ').is_some_and(|(_, r)| r.starts_with('(')));
            if let Some(n) = number
                && REFRESH_OAUTH_TOKEN_ERROR_CODES.contains(&n)
            {
                cache_op(|c| c.delete(&crate::credcache::oauth_access_token_spec(cfg)))?;
                return authenticate(rest, input);
            }
            Err(Error::Go(m))
        }
        r => r,
    }
}

/// The authenticators (and cache settings) this port logs in with.
pub fn check_supported(cfg: &Config) -> Result<()> {
    let linux = crate::rest::goos() == "linux";
    // Outside Linux gosnowflake's credential cache is the OS keychain (not reproduced); on
    // darwin and windows it is on by default for these authenticators.
    let keychain = |on: bool| -> Result<()> {
        if on && !linux {
            crate::credcache::supported()
        } else {
            Ok(())
        }
    };
    keychain(cfg.client_store_temporary_credential == Bool::True)?;
    match cfg.authenticator {
        AuthType::Snowflake
        | AuthType::Jwt
        | AuthType::OAuth
        | AuthType::Pat
        | AuthType::Okta
        | AuthType::WorkloadIdentityFederation => Ok(()),
        AuthType::UsernamePasswordMfa => keychain(cfg.client_request_mfa_token != Bool::False),
        AuthType::OAuthClientCredentials => {
            keychain(cfg.client_store_temporary_credential != Bool::False)
        }
        AuthType::ExternalBrowser => Err(unsupported(
            "authenticator=externalbrowser opens a web browser (an external program): needs the user's approval",
        )),
        AuthType::OAuthAuthorizationCode => Err(unsupported(
            "OAUTH_AUTHORIZATION_CODE opens a web browser (an external program): needs the user's approval",
        )),
        AuthType::TokenAccessor => Err(unsupported("TOKENACCESSOR")),
    }
}
