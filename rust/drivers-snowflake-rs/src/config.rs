//! gosnowflake `internal/config`: `Config`, `ParseDSN`, `FillMissingConfigParameters`,
//! `DetermineAuthenticatorType`, account validation, OCSP mode (v2.4.0).

use std::collections::BTreeMap;

use crate::errors::{
    ERR_CODE_FAILED_TO_PARSE_AUTHENTICATOR, ERR_CODE_FAILED_TO_PARSE_HOST,
    ERR_CODE_FAILED_TO_PARSE_PORT, ERR_CODE_INVALID_ACCOUNT_IDENTIFIER,
    ERR_CODE_MISSING_TLS_CONFIG, ERR_CODE_PRIVATE_KEY_PARSE_ERROR, Error, Result, SnowflakeError,
    err_empty_account, err_empty_oauth_parameters, err_empty_password, err_empty_token,
    err_empty_username, err_host_with_scheme, err_wif_non_snowflake_host,
};
use crate::godur::GoDur;
use crate::gostrconv::{atoi, parse_bool, parse_int};

pub const DEFAULT_CLIENT_TIMEOUT: GoDur = GoDur::secs(900);
pub const DEFAULT_JWT_CLIENT_TIMEOUT: GoDur = GoDur::secs(10);
pub const DEFAULT_LOGIN_TIMEOUT: GoDur = GoDur::secs(300);
pub const DEFAULT_REQUEST_TIMEOUT: GoDur = GoDur::secs(0);
pub const DEFAULT_JWT_TIMEOUT: GoDur = GoDur::secs(60);
pub const DEFAULT_EXTERNAL_BROWSER_TIMEOUT: GoDur = GoDur::secs(120);
const DEFAULT_MAX_RETRY_COUNT: i64 = 7;
pub const DEFAULT_DOMAIN: &str = ".snowflakecomputing.com";
pub const CN_DOMAIN: &str = ".snowflakecomputing.cn";
const TOP_LEVEL_DOMAIN_PREFIX: &str = ".snowflakecomputing.";
pub const CLIENT_TYPE: &str = "Go";

/// gosnowflake `ConfigBool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Bool {
    #[default]
    NotSet,
    True,
    False,
}

impl Bool {
    fn from(b: bool) -> Self {
        if b { Bool::True } else { Bool::False }
    }
}

/// gosnowflake `OCSPFailOpenMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OcspFailOpen {
    #[default]
    NotSet,
    True,
    False,
}

/// gosnowflake `AuthType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthType {
    #[default]
    Snowflake,
    OAuth,
    ExternalBrowser,
    Okta,
    Jwt,
    TokenAccessor,
    UsernamePasswordMfa,
    Pat,
    OAuthAuthorizationCode,
    OAuthClientCredentials,
    WorkloadIdentityFederation,
}

impl AuthType {
    /// `AuthType.String()`.
    pub fn as_str(self) -> &'static str {
        match self {
            AuthType::Snowflake => "SNOWFLAKE",
            AuthType::OAuth => "OAUTH",
            AuthType::ExternalBrowser => "EXTERNALBROWSER",
            AuthType::Okta => "OKTA",
            AuthType::Jwt => "SNOWFLAKE_JWT",
            AuthType::TokenAccessor => "TOKENACCESSOR",
            AuthType::UsernamePasswordMfa => "USERNAME_PASSWORD_MFA",
            AuthType::Pat => "PROGRAMMATIC_ACCESS_TOKEN",
            AuthType::OAuthAuthorizationCode => "OAUTH_AUTHORIZATION_CODE",
            AuthType::OAuthClientCredentials => "OAUTH_CLIENT_CREDENTIALS",
            AuthType::WorkloadIdentityFederation => "WORKLOAD_IDENTITY",
        }
    }
}

/// gosnowflake `CertRevocationCheckMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CertRevocationCheckMode {
    #[default]
    Disabled,
    Advisory,
    Enabled,
}

impl CertRevocationCheckMode {
    pub fn as_str(self) -> &'static str {
        match self {
            CertRevocationCheckMode::Disabled => "DISABLED",
            CertRevocationCheckMode::Advisory => "ADVISORY",
            CertRevocationCheckMode::Enabled => "ENABLED",
        }
    }
}

/// gosnowflake `ConnectionIdentifierShape`: what the DSN provided. Go also reports it in
/// connection-identifier-shape telemetry (not reproduced, ADR-019); `host_provided` decides
/// whether `FillMissingConfigParameters` adds the region to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Shape {
    pub account_provided: bool,
    pub account_with_region: bool,
    pub account_org_provided: bool,
    pub region_provided: bool,
    pub host_provided: bool,
}

/// gosnowflake `Config` (the fields a DSN can set).
#[derive(Debug, Clone, Default)]
pub struct Config {
    pub account: String,
    pub user: String,
    pub password: String,
    pub database: String,
    pub schema: String,
    pub warehouse: String,
    pub role: String,
    pub region: String,
    pub oauth_client_id: String,
    pub oauth_client_secret: String,
    pub oauth_authorization_url: String,
    pub oauth_token_request_url: String,
    pub oauth_redirect_uri: String,
    pub oauth_scope: String,
    pub enable_single_use_refresh_tokens: bool,
    pub validate_default_parameters: Bool,
    /// `Params`: unknown DSN parameters (session parameters), in Go map semantics.
    pub params: BTreeMap<String, String>,
    pub protocol: String,
    pub host: String,
    pub port: i64,
    pub authenticator: AuthType,
    /// The okta URL string (lower-cased, unescaped) when `authenticator` is `Okta`.
    pub okta_url: String,
    pub single_authentication_prompt: Bool,
    pub passcode: String,
    pub passcode_in_password: bool,
    pub login_timeout: GoDur,
    pub request_timeout: GoDur,
    pub jwt_expire_timeout: GoDur,
    pub client_timeout: GoDur,
    pub jwt_client_timeout: GoDur,
    pub external_browser_timeout: GoDur,
    /// `CloudStorageTimeout` in nanoseconds (Go's default is `-1`).
    pub cloud_storage_timeout_ns: i64,
    pub cleanup_timeout: GoDur,
    pub max_retry_count: i64,
    pub application: String,
    pub disable_ocsp_checks: bool,
    pub ocsp_fail_open: OcspFailOpen,
    pub token: String,
    pub token_file_path: String,
    pub server_session_keep_alive: bool,
    /// The PKCS#8 DER of `privateKey` (decoded from URL-safe base64), when set.
    pub private_key_der: Option<Vec<u8>>,
    pub tls_config_name: String,
    pub tracing: String,
    pub log_query_text: bool,
    pub log_query_parameters: bool,
    pub tmp_dir_path: String,
    pub client_request_mfa_token: Bool,
    pub client_store_temporary_credential: Bool,
    pub disable_query_context_cache: bool,
    pub include_retry_reason: Bool,
    pub client_config_file: String,
    pub disable_console_login: Bool,
    pub disable_saml_url_check: Bool,
    pub workload_identity_provider: String,
    pub workload_identity_entra_resource: String,
    pub workload_identity_azure_client_id: String,
    pub workload_identity_impersonation_path: Vec<String>,
    pub workload_identity_aws_use_outbound_token: Bool,
    pub workload_identity_host: String,
    pub cert_revocation_check_mode: CertRevocationCheckMode,
    pub crl_allow_certificates_without_crl_url: Bool,
    pub crl_in_memory_cache_disabled: bool,
    pub crl_on_disk_cache_disabled: bool,
    pub crl_download_max_size: i64,
    pub crl_http_client_timeout: GoDur,
    pub connection_diagnostics_enabled: bool,
    pub connection_diagnostics_allowlist_file: String,
    pub proxy_host: String,
    pub proxy_port: i64,
    pub proxy_user: String,
    pub proxy_password: String,
    pub proxy_protocol: String,
    pub no_proxy: String,
    pub shape: Option<Shape>,
}

fn sub(s: &str, a: usize, b: usize) -> Result<&str> {
    // Every split point of the DSN parser is an ASCII byte, so these are char boundaries;
    // anything else is a bug, reported instead of panicking.
    s.get(a..b)
        .ok_or_else(|| crate::errors::internal(format!("DSN slice {a}..{b} out of range")))
}

/// `url.QueryUnescape`: bytes that are not UTF-8 are kept as `gostr` escapes (Go's string
/// holds them; the login JSON writes each as `\ufffd`, URL parameters as `%XX`, logs as
/// the bytes).
fn query_unescape(s: &str) -> Result<String> {
    datasource_rs::neturl::query_unescape_go(s).map_err(|e| match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(r) => Error::Unsupported(r),
    })
}

fn go_quote(s: &str) -> Result<String> {
    datasource_rs::goquote::go_quote(s).map_err(|e| match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(r) => Error::Unsupported(r),
    })
}

/// `time.Duration(v * int64(time.Second))` (`parseTimeout`; the multiplication wraps as
/// Go's int64 does, and negative values are kept).
fn parse_timeout(value: &str) -> Result<GoDur> {
    Ok(GoDur(parse_int(value)?.wrapping_mul(1_000_000_000)))
}

fn record_account_shape(shape: &mut Option<Shape>, raw: &str) {
    let Some(shape) = shape.as_mut() else {
        return;
    };
    if raw.is_empty() {
        return;
    }
    shape.account_provided = true;
    let mut portion = raw;
    if let Some(i) = raw.find('.')
        && i > 0
    {
        shape.account_with_region = true;
        portion = &raw[..i];
    }
    if portion.contains('-') {
        shape.account_org_provided = true;
    }
}

fn infer_input_shape_if_missing(cfg: &mut Config) {
    if cfg.shape.is_some() {
        return;
    }
    let mut shape = Some(Shape::default());
    if !cfg.account.is_empty() {
        record_account_shape(&mut shape, &cfg.account.clone());
    }
    if let Some(s) = shape.as_mut() {
        if !cfg.region.is_empty() {
            s.region_provided = true;
        }
        if !cfg.host.is_empty() {
            s.host_provided = true;
        }
    }
    cfg.shape = shape;
}

/// gosnowflake `ParseDSN`.
pub fn parse_dsn(dsn: &str) -> Result<Config> {
    let mut cfg = Config {
        authenticator: AuthType::Snowflake,
        shape: Some(Shape::default()),
        ..Default::default()
    };
    let b = dsn.as_bytes();
    let mut found_slash = false;
    let mut second_slash = false;
    let mut pos_question = b.len();
    let mut i = b.len();
    while i > 0 {
        i -= 1;
        match b[i] {
            b'/' => {
                found_slash = true;
                let mut pos_second_slash = i;
                if i > 0 {
                    // j ends at the '@' or at -1.
                    let mut j: isize = i as isize - 1;
                    while j >= 0 {
                        let c = b[j as usize];
                        match c {
                            b'/' => {
                                second_slash = true;
                                pos_second_slash = j as usize;
                            }
                            b'@' => {
                                let (u, p) = parse_user_password(j as usize, dsn)?;
                                cfg.user = u;
                                cfg.password = p;
                            }
                            _ => {}
                        }
                        if c == b'@' {
                            break;
                        }
                        j -= 1;
                    }
                    parse_account_host_port(&mut cfg, j, pos_second_slash, dsn)?;
                }
                parse_params(&mut cfg, i as isize, dsn)?;
                if second_slash {
                    cfg.database = sub(dsn, pos_second_slash + 1, i)?.to_string();
                    cfg.schema = sub(dsn, i + 1, pos_question)?.to_string();
                } else {
                    cfg.database = sub(dsn, pos_second_slash + 1, pos_question)?.to_string();
                }
                break;
            }
            b'?' => pos_question = i,
            _ => {}
        }
    }
    if !found_slash {
        let mut j: isize = b.len() as isize - 1;
        while j >= 0 {
            let c = b[j as usize];
            match c {
                b'@' => {
                    let (u, p) = parse_user_password(j as usize, dsn)?;
                    cfg.user = u;
                    cfg.password = p;
                }
                b'?' => pos_question = j as usize,
                _ => {}
            }
            if c == b'@' {
                break;
            }
            j -= 1;
        }
        parse_account_host_port(&mut cfg, j, pos_question, dsn)?;
        parse_params(&mut cfg, pos_question as isize - 1, dsn)?;
    }
    if let Some(pos) = cfg.account.find('.') {
        cfg.account.truncate(pos);
    }
    fill_missing_config_parameters(&mut cfg)?;
    cfg.user = query_unescape(&cfg.user)?;
    cfg.password = query_unescape(&cfg.password)?;
    cfg.database = query_unescape(&cfg.database)?;
    cfg.schema = query_unescape(&cfg.schema)?;
    cfg.role = query_unescape(&cfg.role)?;
    cfg.warehouse = query_unescape(&cfg.warehouse)?;
    Ok(cfg)
}

fn parse_user_password(pos_at: usize, dsn: &str) -> Result<(String, String)> {
    let b = dsn.as_bytes();
    let mut k = 0;
    let mut password = String::new();
    while k < pos_at {
        if b[k] == b':' {
            password = sub(dsn, k + 1, pos_at)?.to_string();
            break;
        }
        k += 1;
    }
    Ok((sub(dsn, 0, k)?.to_string(), password))
}

fn parse_account_host_port(
    cfg: &mut Config,
    pos_at: isize,
    pos_slash: usize,
    dsn: &str,
) -> Result<()> {
    let b = dsn.as_bytes();
    let start = (pos_at + 1) as usize;
    let mut k = start;
    while k < pos_slash {
        if b[k] == b':' {
            let port = sub(dsn, k + 1, pos_slash)?;
            match atoi(port) {
                Ok(p) => cfg.port = p,
                Err(Error::Unsupported(r)) => return Err(Error::Unsupported(r)),
                Err(Error::Go(_)) => {
                    return Err(SnowflakeError::new(
                        ERR_CODE_FAILED_TO_PARSE_PORT,
                        format!("failed to parse a port number. port: {port}"),
                    )
                    .into());
                }
            }
            break;
        }
        k += 1;
    }
    cfg.host = sub(dsn, start, k)?.to_string();
    if let Some(shape) = cfg.shape.as_mut()
        && !cfg.host.is_empty()
        && (host_includes_top_level_domain(&cfg.host) || cfg.port != 0)
    {
        shape.host_provided = true;
    }
    transform_account_to_host(cfg);
    Ok(())
}

fn transform_account_to_host(cfg: &mut Config) {
    if cfg.port == 0 && !cfg.host.is_empty() && !host_includes_top_level_domain(&cfg.host) {
        cfg.account = cfg.host.clone();
        let acc = cfg.account.clone();
        record_account_shape(&mut cfg.shape, &acc);
        let (mut region, pos_dot) = extract_region_from_account(&cfg.account);
        if region.to_lowercase() == "us-west-2" {
            region = String::new();
            if let Some(p) = pos_dot {
                cfg.account.truncate(p);
            }
        }
        if !region.is_empty() {
            cfg.region = region;
            if let Some(p) = pos_dot {
                cfg.account.truncate(p);
            }
            cfg.host = build_host_from_account_and_region(&cfg.account, &cfg.region);
        } else {
            cfg.host = format!("{}{DEFAULT_DOMAIN}", cfg.account);
        }
        cfg.port = 443;
    }
}

fn parse_params(cfg: &mut Config, pos_question: isize, dsn: &str) -> Result<()> {
    let b = dsn.as_bytes();
    let mut j = (pos_question + 1).max(0) as usize;
    while j < b.len() {
        if b[j] == b'?' {
            return parse_dsn_params(cfg, sub(dsn, j + 1, b.len())?);
        }
        j += 1;
    }
    Ok(())
}

fn url_decode_if_needed(param: &str) -> String {
    query_unescape(param).unwrap_or_else(|_| param.to_string())
}

fn parse_dsn_params(cfg: &mut Config, params: &str) -> Result<()> {
    // Go's named `err`: a few cases assign it without returning; the next parameter's
    // `url.QueryUnescape` resets it, otherwise parseDSNParams returns it.
    let mut pending: Option<Error> = None;
    for v in params.split('&') {
        let Some((key, raw)) = v.split_once('=') else {
            continue;
        };
        let value = query_unescape(raw)?;
        pending = None;
        match key {
            "account" => {
                cfg.account = value.clone();
                record_account_shape(&mut cfg.shape, &value);
            }
            "warehouse" => cfg.warehouse = value,
            "database" => cfg.database = value,
            "schema" => cfg.schema = value,
            "role" => cfg.role = value,
            "region" => {
                cfg.region = value;
                if let Some(s) = cfg.shape.as_mut() {
                    s.region_provided = true;
                }
            }
            "protocol" => cfg.protocol = value,
            "singleAuthenticationPrompt" => {
                cfg.single_authentication_prompt = Bool::from(parse_bool(&value)?)
            }
            "passcode" => cfg.passcode = value,
            "oauthClientId" => cfg.oauth_client_id = value,
            "oauthClientSecret" => cfg.oauth_client_secret = value,
            "oauthAuthorizationUrl" => cfg.oauth_authorization_url = value,
            "oauthTokenRequestUrl" => cfg.oauth_token_request_url = value,
            "oauthRedirectUri" => cfg.oauth_redirect_uri = value,
            "oauthScope" => cfg.oauth_scope = value,
            "enableSingleUseRefreshTokens" => {
                cfg.enable_single_use_refresh_tokens = parse_bool(&value)?
            }
            "passcodeInPassword" => cfg.passcode_in_password = parse_bool(&value)?,
            "clientTimeout" => cfg.client_timeout = parse_timeout(&value)?,
            "jwtClientTimeout" => cfg.jwt_client_timeout = parse_timeout(&value)?,
            "loginTimeout" => cfg.login_timeout = parse_timeout(&value)?,
            "requestTimeout" => cfg.request_timeout = parse_timeout(&value)?,
            "jwtTimeout" => cfg.jwt_expire_timeout = parse_timeout(&value)?,
            "externalBrowserTimeout" => cfg.external_browser_timeout = parse_timeout(&value)?,
            "cloudStorageTimeout" => {
                let v = parse_int(&value)?;
                cfg.cloud_storage_timeout_ns = v.wrapping_mul(1_000_000_000);
            }
            "cleanupTimeout" => cfg.cleanup_timeout = parse_timeout(&value)?,
            "maxRetryCount" => cfg.max_retry_count = atoi(&value)?,
            "serverSessionKeepAlive" => cfg.server_session_keep_alive = parse_bool(&value)?,
            "application" => cfg.application = value,
            "authenticator" => determine_authenticator_type(cfg, &value)?,
            "disableOCSPChecks" => cfg.disable_ocsp_checks = parse_bool(&value)?,
            "ocspFailOpen" => {
                cfg.ocsp_fail_open = if parse_bool(&value)? {
                    OcspFailOpen::True
                } else {
                    OcspFailOpen::False
                }
            }
            "token" => cfg.token = value,
            "tokenFilePath" => cfg.token_file_path = value,
            "tlsConfigName" => cfg.tls_config_name = value,
            "workloadIdentityProvider" => cfg.workload_identity_provider = value,
            "workloadIdentityEntraResource" => cfg.workload_identity_entra_resource = value,
            "workloadIdentityAzureClientId" => cfg.workload_identity_azure_client_id = value,
            "workloadIdentityImpersonationPath" => {
                cfg.workload_identity_impersonation_path =
                    value.split(',').map(str::to_string).collect()
            }
            "workloadIdentityAwsUseOutboundToken" => {
                cfg.workload_identity_aws_use_outbound_token = Bool::from(parse_bool(&value)?)
            }
            "workloadIdentityHost" => cfg.workload_identity_host = value,
            "privateKey" => {
                let block = decode_url_base64(&value).ok_or_else(|| {
                    Error::from(SnowflakeError::new(
                        ERR_CODE_PRIVATE_KEY_PARSE_ERROR,
                        "Base64 decode failed",
                    ))
                })?;
                crate::jwt::check_pkcs8_rsa(&block)?;
                cfg.private_key_der = Some(block);
            }
            "validateDefaultParameters" => {
                cfg.validate_default_parameters = Bool::from(parse_bool(&value)?)
            }
            "clientRequestMfaToken" => {
                cfg.client_request_mfa_token = Bool::from(parse_bool(&value)?)
            }
            "clientStoreTemporaryCredential" => {
                cfg.client_store_temporary_credential = Bool::from(parse_bool(&value)?)
            }
            "tracing" => cfg.tracing = value,
            "logQueryText" => cfg.log_query_text = parse_bool(&value)?,
            "logQueryParameters" => cfg.log_query_parameters = parse_bool(&value)?,
            "tmpDirPath" => cfg.tmp_dir_path = value,
            "disableQueryContextCache" => cfg.disable_query_context_cache = parse_bool(&value)?,
            "includeRetryReason" => cfg.include_retry_reason = Bool::from(parse_bool(&value)?),
            "clientConfigFile" => cfg.client_config_file = value,
            "disableConsoleLogin" => cfg.disable_console_login = Bool::from(parse_bool(&value)?),
            "disableSamlURLCheck" => cfg.disable_saml_url_check = Bool::from(parse_bool(&value)?),
            "certRevocationCheckMode" => {
                cfg.cert_revocation_check_mode = match value.to_lowercase().as_str() {
                    "disabled" => CertRevocationCheckMode::Disabled,
                    "advisory" => CertRevocationCheckMode::Advisory,
                    "enabled" => CertRevocationCheckMode::Enabled,
                    _ => {
                        return Err(Error::Go(format!(
                            "unknown CertRevocationCheckMode: {value}"
                        )));
                    }
                }
            }
            "crlAllowCertificatesWithoutCrlURL" => match parse_bool(&value) {
                Ok(v) => cfg.crl_allow_certificates_without_crl_url = Bool::from(v),
                Err(e) => {
                    cfg.crl_allow_certificates_without_crl_url = Bool::False;
                    pending = Some(e);
                }
            },
            "crlInMemoryCacheDisabled" => cfg.crl_in_memory_cache_disabled = parse_bool(&value)?,
            "crlOnDiskCacheDisabled" => cfg.crl_on_disk_cache_disabled = parse_bool(&value)?,
            "crlDownloadMaxSize" => cfg.crl_download_max_size = atoi(&value)?,
            "crlHttpClientTimeout" => cfg.crl_http_client_timeout = parse_timeout(&value)?,
            "connectionDiagnosticsEnabled" => {
                cfg.connection_diagnostics_enabled = parse_bool(&value)?
            }
            "connectionDiagnosticsAllowlistFile" => {
                cfg.connection_diagnostics_allowlist_file = value
            }
            // These go through parseString/ParseInt, which return their error in `err`
            // without stopping the loop: the next parameter overwrites it.
            "proxyHost" => cfg.proxy_host = value,
            "proxyPort" => match atoi(&value) {
                Ok(p) => cfg.proxy_port = p,
                Err(e) => {
                    // Atoi returns 0 on a syntax error and the clamped value on a range
                    // error.
                    cfg.proxy_port = crate::gostrconv::atoi_value_on_error(&value);
                    pending = Some(e);
                }
            },
            "proxyUser" => cfg.proxy_user = value,
            "proxyPassword" => cfg.proxy_password = value,
            "noProxy" => cfg.no_proxy = value,
            "proxyProtocol" => cfg.proxy_protocol = value,
            _ => {
                cfg.params.insert(url_decode_if_needed(key), value);
            }
        }
    }
    match pending {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Go `base64.URLEncoding.DecodeString` (padded, URL alphabet, strict about trailing bits
/// only in the way Go is: non-zero trailing bits are accepted).
fn decode_url_base64(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    // Go ignores '\r' and '\n' in the input.
    let cleaned: String = s.chars().filter(|&c| c != '\r' && c != '\n').collect();
    let engine = GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
            .with_decode_allow_trailing_bits(true),
    );
    engine.decode(cleaned.as_bytes()).ok()
}

/// gosnowflake `DetermineAuthenticatorType`.
pub fn determine_authenticator_type(cfg: &mut Config, value: &str) -> Result<()> {
    let upper = value.to_uppercase();
    let lower = value.to_lowercase();
    let a = if value.trim_matches(' ').is_empty() || upper == "SNOWFLAKE" {
        AuthType::Snowflake
    } else if upper == "OAUTH" {
        AuthType::OAuth
    } else if upper == "SNOWFLAKE_JWT" {
        AuthType::Jwt
    } else if upper == "EXTERNALBROWSER" {
        AuthType::ExternalBrowser
    } else if upper == "USERNAME_PASSWORD_MFA" {
        AuthType::UsernamePasswordMfa
    } else if upper == "TOKENACCESSOR" {
        AuthType::TokenAccessor
    } else if upper == "PROGRAMMATIC_ACCESS_TOKEN" {
        AuthType::Pat
    } else if upper == "OAUTH_AUTHORIZATION_CODE" {
        AuthType::OAuthAuthorizationCode
    } else if upper == "OAUTH_CLIENT_CREDENTIALS" {
        AuthType::OAuthClientCredentials
    } else if upper == "WORKLOAD_IDENTITY" {
        AuthType::WorkloadIdentityFederation
    } else {
        let fail = |arg: &str| -> Error {
            SnowflakeError::new(
                ERR_CODE_FAILED_TO_PARSE_AUTHENTICATOR,
                format!("failed to parse an authenticator: {arg}"),
            )
            .into()
        };
        let okta = match query_unescape(&lower) {
            Ok(s) => s,
            Err(Error::Go(_)) => return Err(fail(&lower)),
            Err(e) => return Err(e),
        };
        let u = match datasource_rs::neturl::parse(&okta) {
            Ok(u) => u,
            Err(datasource_rs::Error::Go(_)) => return Err(fail(&okta)),
            Err(datasource_rs::Error::Unsupported(r)) => return Err(Error::Unsupported(r)),
        };
        if u.scheme != "https" {
            return Err(fail(&okta));
        }
        cfg.okta_url = u.string();
        AuthType::Okta
    };
    cfg.authenticator = a;
    Ok(())
}

fn is_valid_account_identifier(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label
                .chars()
                .all(|r| r.is_ascii_alphanumeric() || r == '_' || r == '-')
    })
}

fn validate_account_and_region(cfg: &Config) -> Result<()> {
    for (field, v) in [("account", &cfg.account), ("region", &cfg.region)] {
        let t = v.trim_matches(' ');
        if !t.is_empty() && !is_valid_account_identifier(t) {
            let q = go_quote(t)?;
            return Err(SnowflakeError::new(
                ERR_CODE_INVALID_ACCOUNT_IDENTIFIER,
                format!(
                    "invalid {field}: {q} is not usable as a hostname component. It must be a dot-separated list of non-empty labels containing only letters, digits, '_' and '-', for example \"myorg-myaccount\" or \"myaccount.us-east-1\""
                ),
            )
            .into());
        }
    }
    Ok(())
}

fn apply_account_from_host_if_missing(cfg: &mut Config) {
    if !cfg.account.trim().is_empty() {
        return;
    }
    if !host_includes_top_level_domain(&cfg.host) {
        return;
    }
    if let Some(p) = cfg.host.find('.')
        && p > 0
    {
        cfg.account = cfg.host[..p].to_string();
    }
}

fn auth_requires_user(a: AuthType) -> bool {
    !matches!(
        a,
        AuthType::OAuth
            | AuthType::TokenAccessor
            | AuthType::ExternalBrowser
            | AuthType::Pat
            | AuthType::OAuthAuthorizationCode
            | AuthType::OAuthClientCredentials
            | AuthType::WorkloadIdentityFederation
    )
}

fn auth_requires_password(a: AuthType) -> bool {
    !matches!(
        a,
        AuthType::OAuth
            | AuthType::TokenAccessor
            | AuthType::ExternalBrowser
            | AuthType::Jwt
            | AuthType::Pat
            | AuthType::OAuthAuthorizationCode
            | AuthType::OAuthClientCredentials
            | AuthType::WorkloadIdentityFederation
    )
}

/// gosnowflake `FillMissingConfigParameters`.
pub fn fill_missing_config_parameters(cfg: &mut Config) -> Result<()> {
    fill_missing_config_parameters_logged(cfg, &crate::log::global())
}

/// [`fill_missing_config_parameters`] logging to `lg`.
pub fn fill_missing_config_parameters_logged(
    cfg: &mut Config,
    lg: &crate::log::Logger,
) -> Result<()> {
    infer_input_shape_if_missing(cfg);
    validate_account_and_region(cfg)?;
    apply_account_from_host_if_missing(cfg);
    if !cfg.host.is_empty() {
        let lower = cfg.host.to_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return Err(err_host_with_scheme(&cfg.host).into());
        }
    }
    if let Some(pos_dash) = cfg.account.rfind('-')
        && pos_dash > 0
        && cfg.host.to_lowercase().contains(".global.")
    {
        cfg.account.truncate(pos_dash);
    }
    if cfg.account.trim_matches(' ').is_empty() {
        return Err(err_empty_account().into());
    }
    if auth_requires_user(cfg.authenticator) && cfg.user.trim().is_empty() {
        return Err(err_empty_username().into());
    }
    if auth_requires_password(cfg.authenticator) && cfg.password.trim().is_empty() {
        return Err(err_empty_password().into());
    }
    if cfg.authenticator == AuthType::Pat
        && cfg.token.trim().is_empty()
        && cfg.token_file_path.trim().is_empty()
    {
        return Err(err_empty_token().into());
    }
    if cfg.authenticator == AuthType::OAuthAuthorizationCode
        && (cfg.oauth_client_id.trim().is_empty() || cfg.oauth_client_secret.trim().is_empty())
    {
        return Err(err_empty_oauth_parameters().into());
    }
    if cfg.protocol.trim_matches(' ').is_empty() {
        cfg.protocol = "https".to_string();
    }
    if cfg.port == 0 {
        cfg.port = 443;
    }
    cfg.region = cfg.region.trim_matches(' ').to_string();
    let host_provided = cfg.shape.is_some_and(|s| s.host_provided);
    if !cfg.region.is_empty() && !host_provided {
        let (domain, i) = extract_domain_from_host(&cfg.host);
        if let Some(i) = i
            && i >= 1
        {
            let prefix = cfg.host[..i].to_string();
            if !prefix.ends_with(&cfg.region) {
                cfg.host = format!("{prefix}.{}{domain}", cfg.region);
            }
        }
    }
    if cfg.host.is_empty() {
        if !cfg.region.is_empty() {
            cfg.host = format!(
                "{}.{}{}",
                cfg.account,
                cfg.region,
                domain_based_on_region(&cfg.region)
            );
        } else {
            let (region, _) = extract_region_from_account(&cfg.account);
            if !region.is_empty() {
                cfg.host = format!("{}{}", cfg.account, domain_based_on_region(&region));
            } else {
                cfg.host = format!("{}{DEFAULT_DOMAIN}", cfg.account);
            }
        }
    }
    if cfg.authenticator == AuthType::WorkloadIdentityFederation {
        // isSnowflakeHostForWorkloadIdentity also reads SNOWFLAKE_WIF_ALLOWED_HOST_SUFFIXES.
        // isSnowflakeHostForWorkloadIdentity: the Snowflake domains, plus the suffixes of
        // SNOWFLAKE_WIF_ALLOWED_HOST_SUFFIXES (extraWifAllowedHostSuffixesFromEnv; Go logs
        // them at info level only).
        let h = normalize_host(&cfg.host);
        // os.Getenv: Go's bytes (escaped where they are not UTF-8).
        let raw = std::env::var_os("SNOWFLAKE_WIF_ALLOWED_HOST_SUFFIXES")
            .map(|v| schema_rs::gostr::from_go_bytes(v.as_encoded_bytes()).into_owned())
            .unwrap_or_default();
        let extra: Vec<String> = if raw.trim().is_empty() {
            Vec::new()
        } else {
            raw.split(',')
                .map(normalize_host)
                .filter(|s| !s.is_empty())
                .collect()
        };
        if !extra.is_empty() {
            lg.info(
                "dsn.go:829",
                &format!(
                    "WORKLOAD_IDENTITY host allowlist extended via SNOWFLAKE_WIF_ALLOWED_HOST_SUFFIXES with additional suffixes: [{}]",
                    extra.join(" ")
                ),
                None,
            );
        }
        let allowed = !h.is_empty()
            && (is_snowflake_host(&h)
                || extra
                    .iter()
                    .any(|s| h == *s || h.ends_with(&format!(".{s}"))));
        if !allowed {
            return Err(err_wif_non_snowflake_host(&cfg.host).into());
        }
    }
    if cfg.login_timeout.is_zero() {
        cfg.login_timeout = DEFAULT_LOGIN_TIMEOUT;
    }
    if cfg.request_timeout.is_zero() {
        cfg.request_timeout = DEFAULT_REQUEST_TIMEOUT;
    }
    if cfg.jwt_expire_timeout.is_zero() {
        cfg.jwt_expire_timeout = DEFAULT_JWT_TIMEOUT;
    }
    if cfg.client_timeout.is_zero() {
        cfg.client_timeout = DEFAULT_CLIENT_TIMEOUT;
    }
    if cfg.jwt_client_timeout.is_zero() {
        cfg.jwt_client_timeout = DEFAULT_JWT_CLIENT_TIMEOUT;
    }
    if cfg.external_browser_timeout.is_zero() {
        cfg.external_browser_timeout = DEFAULT_EXTERNAL_BROWSER_TIMEOUT;
    }
    if cfg.cloud_storage_timeout_ns == 0 {
        cfg.cloud_storage_timeout_ns = -1;
    }
    if cfg.max_retry_count == 0 {
        cfg.max_retry_count = DEFAULT_MAX_RETRY_COUNT;
    }
    if cfg.application.trim_matches(' ').is_empty() {
        cfg.application = CLIENT_TYPE.to_string();
    }
    if cfg.validate_default_parameters == Bool::NotSet {
        cfg.validate_default_parameters = Bool::True;
    }
    if cfg.include_retry_reason == Bool::NotSet {
        cfg.include_retry_reason = Bool::True;
    }
    if !cfg.proxy_host.is_empty() && cfg.proxy_protocol.is_empty() {
        cfg.proxy_protocol = "http".to_string();
    }
    let (domain, _) = extract_domain_from_host(&cfg.host);
    if cfg.host.len() == domain.len() {
        return Err(SnowflakeError::new(
            ERR_CODE_FAILED_TO_PARSE_HOST,
            format!("failed to parse a host name. host: {}", cfg.host),
        )
        .into());
    }
    if !cfg.tls_config_name.is_empty() {
        // tbls registers no TLS config.
        return Err(SnowflakeError::new(
            ERR_CODE_MISSING_TLS_CONFIG,
            format!("TLS config not found: {}", cfg.tls_config_name),
        )
        .into());
    }
    Ok(())
}

/// `extractDomainFromHost`: the domain and the index of `.snowflakecomputing.` (`None` for
/// Go's `-1`).
fn extract_domain_from_host(host: &str) -> (String, Option<usize>) {
    match host.to_lowercase().rfind(TOP_LEVEL_DOMAIN_PREFIX) {
        Some(i) if i >= 1 => match host.get(i..) {
            Some(d) => (d.to_string(), Some(i)),
            // Lower-casing changed the byte length (non-ASCII host): never a Snowflake host.
            None => (String::new(), None),
        },
        Some(i) => (String::new(), Some(i)),
        None => (String::new(), None),
    }
}

fn domain_based_on_region(region: &str) -> &'static str {
    if region.to_lowercase().starts_with("cn-") {
        CN_DOMAIN
    } else {
        DEFAULT_DOMAIN
    }
}

/// `extractRegionFromAccount`: `(region, posDot)`, `None` when there is no dot.
fn extract_region_from_account(account: &str) -> (String, Option<usize>) {
    match account.to_lowercase().find('.') {
        Some(p) if p > 0 => (account.get(p + 1..).unwrap_or("").to_string(), Some(p)),
        Some(p) => (String::new(), Some(p)),
        None => (String::new(), None),
    }
}

fn host_includes_top_level_domain(host: &str) -> bool {
    host.to_lowercase().contains(TOP_LEVEL_DOMAIN_PREFIX)
}

fn build_host_from_account_and_region(account: &str, region: &str) -> String {
    format!("{account}.{region}{}", domain_based_on_region(region))
}

/// `NormalizeHost`.
pub fn normalize_host(s: &str) -> String {
    let s = s.trim();
    let mut s: String = s.chars().map(|c| c.to_ascii_lowercase()).collect();
    if let Some(i) = s.find(':') {
        s.truncate(i);
    }
    if let Some(t) = s.strip_suffix('.') {
        s = t.to_string();
    }
    s
}

/// `IsLdhHost`.
pub fn is_ldh_host(normalized: &str) -> bool {
    if normalized.is_empty() {
        return false;
    }
    let mut label_len = 0;
    for c in normalized.chars() {
        match c {
            '.' => {
                if label_len == 0 {
                    return false;
                }
                label_len = 0;
            }
            'a'..='z' | '0'..='9' | '-' | '_' => label_len += 1,
            _ => return false,
        }
    }
    label_len > 0
}

/// `IsSnowflakeHost`.
pub fn is_snowflake_host(normalized: &str) -> bool {
    [
        "snowflakecomputing.com",
        "snowflakecomputing.cn",
        "snowflakecomputing.mil",
    ]
    .iter()
    .any(|s| normalized == *s || normalized.ends_with(&format!(".{s}")))
}

/// `ExtractAccountName`.
pub fn extract_account_name(raw: &str) -> String {
    match raw.find('.') {
        Some(p) if p > 0 => raw[..p].to_uppercase(),
        _ => raw.to_uppercase(),
    }
}

/// `envDisableOCSPChecks`.
fn env_disable_ocsp_checks() -> (bool, bool) {
    match std::env::var("SF_DISABLE_OCSP_CHECKS") {
        Ok(v) if !v.is_empty() => match parse_bool(&v) {
            Ok(d) => (d, true),
            Err(_) => (false, false),
        },
        _ => (false, false),
    }
}

/// `OCSPEnabled`.
pub fn ocsp_enabled(c: &Config) -> bool {
    if c.disable_ocsp_checks {
        return false;
    }
    let (env_disable, env_set) = env_disable_ocsp_checks();
    if c.ocsp_fail_open == OcspFailOpen::False {
        return true;
    }
    if env_set && env_disable {
        return false;
    }
    c.ocsp_fail_open == OcspFailOpen::True || env_set
}

/// `OcspMode`.
pub fn ocsp_mode(c: &Config) -> &'static str {
    if !ocsp_enabled(c) {
        return "INSECURE";
    }
    if c.ocsp_fail_open == OcspFailOpen::False {
        return "FAIL_CLOSED";
    }
    "FAIL_OPEN"
}

/// `Config.Validate` (the checks reachable from a DSN).
pub fn validate(c: &Config) -> Result<()> {
    if !c.tmp_dir_path.is_empty() {
        // os.Stat(TmpDirPath): its *PathError.
        if let Err(e) = std::fs::metadata(crate::easylog::go_path(&c.tmp_dir_path)) {
            return Err(Error::Go(crate::easylog::path_error(
                "stat",
                &c.tmp_dir_path,
                &e,
            )));
        }
    }
    if c.workload_identity_provider.eq_ignore_ascii_case("azure")
        && !c.workload_identity_impersonation_path.is_empty()
    {
        return Err(Error::Go(
            "WorkloadIdentityImpersonationPath is not supported for Azure".to_string(),
        ));
    }
    if !c.workload_identity_host.is_empty()
        && !c.workload_identity_provider.is_empty()
        && !c.workload_identity_provider.eq_ignore_ascii_case("aws")
    {
        return Err(Error::Go(
            "WorkloadIdentityHost is supported only for AWS".to_string(),
        ));
    }
    if !c.workload_identity_azure_client_id.is_empty()
        && !c.workload_identity_provider.is_empty()
        && !c.workload_identity_provider.eq_ignore_ascii_case("azure")
    {
        return Err(Error::Go(
            "WorkloadIdentityAzureClientID is supported only for Azure".to_string(),
        ));
    }
    if !c.token.is_empty() && !c.token_file_path.is_empty() {
        return Err(Error::Go(
            "token and tokenFilePath cannot be specified at the same time".to_string(),
        ));
    }
    Ok(())
}

/// `sfconfig.DescribeProxy`.
pub fn describe_proxy(c: &Config) -> String {
    if !c.proxy_host.is_empty() {
        return format!(
            "proxyHost: {}, proxyPort: {} proxyUser: {}, proxyPassword {}, proxyProtocol: {}, noProxy: {}",
            c.proxy_host,
            c.proxy_port,
            c.proxy_user,
            !c.proxy_password.is_empty(),
            c.proxy_protocol,
            c.no_proxy
        );
    }
    "proxy was not configured".to_string()
}

#[cfg(test)]
mod int_tests {
    use super::*;

    /// Integration pass (formerly declined): `%XX` in the DSN that decodes to bytes that are
    /// not UTF-8 keeps Go's bytes (gostr escapes) instead of stopping.
    #[test]
    fn percent_bytes_stay_go_bytes() {
        let c = parse_dsn("u%FF:p@acct/db%FF/sch").unwrap();
        assert_eq!(&*schema_rs::gostr::unescape(&c.user), b"u\xff");
        assert_eq!(&*schema_rs::gostr::unescape(&c.database), b"db\xff");
    }
}
