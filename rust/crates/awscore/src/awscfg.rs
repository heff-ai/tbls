//! aws-sdk-go-v2 `config.LoadDefaultConfig(ctx, config.WithRegion(region))` (config
//! v1.33.18): `NewEnvConfig`, `LoadSharedConfigProfile` (config + credentials files, profile
//! renaming, merging, `source_profile` chains, `sso-session` and `services` sections), and the
//! resolvers that tbls' DynamoDB client depends on, in Go's order and with Go's error texts.
//! The credential chain is resolved into a [`CredSpec`] that `creds` turns into providers.

use std::collections::BTreeMap;

use schema_rs::{Error, Result};

use crate::env::Env;
use crate::ini::{self, Section, Sections};

fn unsupported(m: impl Into<String>) -> Error {
    Error::Go(m.into())
}

fn go(m: impl Into<String>) -> Error {
    Error::Go(m.into())
}

/// `aws.Credentials` (the fields that matter here).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub account_id: String,
    /// `CanExpire` / `Expires` (nanoseconds since the epoch).
    pub expires: Option<i64>,
}

impl Credentials {
    pub fn has_keys(&self) -> bool {
        !self.access_key_id.is_empty() && !self.secret_access_key.is_empty()
    }
}

/// `aws.CredentialSource` values, as their user-agent feature codes.
pub mod src {
    pub const ENV_VARS: &str = "g";
    pub const ENV_VARS_STS_WEB_ID: &str = "h";
    pub const STS_ASSUME_ROLE: &str = "i";
    pub const STS_ASSUME_ROLE_WEB_ID: &str = "k";
    pub const PROFILE: &str = "n";
    pub const PROFILE_SOURCE_PROFILE: &str = "o";
    pub const PROFILE_NAMED_PROVIDER: &str = "p";
    pub const PROFILE_STS_WEB_ID: &str = "q";
    pub const PROFILE_SSO: &str = "r";
    pub const SSO: &str = "s";
    pub const PROFILE_SSO_LEGACY: &str = "t";
    pub const SSO_LEGACY: &str = "u";
    pub const PROFILE_PROCESS: &str = "v";
    pub const PROCESS: &str = "w";
    pub const HTTP: &str = "z";
    pub const IMDS: &str = "0";
    pub const PROFILE_LOGIN: &str = "AC";
    pub const LOGIN: &str = "AD";
}

// ---------------------------------------------------------------------------------------
// env_config.go

#[derive(Debug, Clone, Default)]
pub struct EnvConfig {
    pub credentials: Credentials,
    pub container_credentials_endpoint: String,
    pub container_credentials_relative_path: String,
    pub container_authorization_token: String,
    pub region: String,
    pub shared_config_profile: String,
    pub shared_credentials_file: String,
    pub shared_config_file: String,
    pub custom_ca_bundle: String,
    pub enable_endpoint_discovery: Option<String>,
    pub web_identity_token_file_path: String,
    pub role_arn: String,
    pub role_session_name: String,
    pub ec2_imds_client_enable_state: Option<bool>,
    pub ec2_imds_endpoint_mode: Option<String>,
    pub ec2_imds_endpoint: String,
    pub ec2_imds_v1_disabled: Option<bool>,
    pub use_dual_stack_endpoint: Option<bool>,
    pub use_fips_endpoint: Option<bool>,
    pub defaults_mode: String,
    pub retry_max_attempts: i64,
    pub retry_mode: String,
    pub app_id: String,
    pub ignore_configured_endpoints: Option<bool>,
    pub base_endpoint: String,
    pub disable_clock_skew_correction: Option<bool>,
    pub account_id_endpoint_mode: String,
    pub auth_scheme_preference: Vec<String>,
}

fn first_env(env: &Env, keys: &[&str]) -> String {
    keys.iter()
        .map(|k| env.get(k))
        .find(|v| !v.is_empty())
        .unwrap_or_default()
}

fn env_bool(env: &Env, k: &str) -> Result<Option<bool>> {
    let v = env.get(k);
    if v.is_empty() {
        return Ok(None);
    }
    if v.eq_ignore_ascii_case("false") {
        Ok(Some(false))
    } else if v.eq_ignore_ascii_case("true") {
        Ok(Some(true))
    } else {
        Err(go(format!(
            "invalid value for environment variable, {k}={v}, need true or false"
        )))
    }
}

/// `strconv.Quote` of a string.
pub fn go_quote(s: &str) -> Result<String> {
    Ok(gcpauth::goquote::quote_str(s))
}

/// A `*strconv.NumError` text for `strconv.ParseInt(s, 10, 64)`.
fn parse_int10(s: &str) -> std::result::Result<i64, String> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err("invalid syntax".into());
    }
    s.parse::<i64>().map_err(|_| "value out of range".into())
}

pub fn new_env_config(env: &Env) -> Result<EnvConfig> {
    let mut c = EnvConfig::default();
    let mut creds = Credentials {
        access_key_id: first_env(env, &["AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY"]),
        secret_access_key: first_env(env, &["AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY"]),
        ..Credentials::default()
    };
    if creds.has_keys() {
        creds.account_id = env.get("AWS_ACCOUNT_ID");
        creds.session_token = env.get("AWS_SESSION_TOKEN");
        c.credentials = creds;
    }
    c.container_credentials_endpoint = env.get("AWS_CONTAINER_CREDENTIALS_FULL_URI");
    c.container_credentials_relative_path = env.get("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI");
    c.container_authorization_token = env.get("AWS_CONTAINER_AUTHORIZATION_TOKEN");
    c.region = first_env(env, &["AWS_REGION", "AWS_DEFAULT_REGION"]);
    c.shared_config_profile = first_env(env, &["AWS_PROFILE", "AWS_DEFAULT_PROFILE"]);
    c.shared_credentials_file = env.get("AWS_SHARED_CREDENTIALS_FILE");
    c.shared_config_file = env.get("AWS_CONFIG_FILE");
    c.custom_ca_bundle = env.get("AWS_CA_BUNDLE");
    c.web_identity_token_file_path = env.get("AWS_WEB_IDENTITY_TOKEN_FILE");
    c.role_arn = env.get("AWS_ROLE_ARN");
    c.role_session_name = env.get("AWS_ROLE_SESSION_NAME");
    c.app_id = env.get("AWS_SDK_UA_APP_ID");
    env_bool(env, "AWS_DISABLE_REQUEST_COMPRESSION")?;
    let k = "AWS_REQUEST_MIN_COMPRESSION_SIZE_BYTES";
    let v = env.get(k);
    if !v.is_empty() {
        match parse_int10(&v) {
            Err(_) => {
                return Err(go(format!(
                    "invalid value for env var, {k}={v}, need int64"
                )));
            }
            Ok(n) if !(0..=10_485_760).contains(&n) => {
                return Err(go(format!(
                    "invalid range for env var min request compression size bytes {}, must be within 0 and 10485760 inclusively",
                    go_quote_i64(n)
                )));
            }
            Ok(_) => {}
        }
    }
    c.disable_clock_skew_correction = env_bool(env, "AWS_DISABLE_CLOCK_SKEW_CORRECTION")?;
    let k = "AWS_ENABLE_ENDPOINT_DISCOVERY";
    let v = env.get(k);
    if !v.is_empty() {
        if ["false", "true", "auto"]
            .iter()
            .any(|x| v.eq_ignore_ascii_case(x))
        {
            c.enable_endpoint_discovery = Some(v.to_ascii_lowercase());
        } else {
            return Err(go(format!(
                "invalid value for environment variable, {k}={v}, need true, false or auto"
            )));
        }
    }
    env_bool(env, "AWS_S3_USE_ARN_REGION")?;
    let v = env.get("AWS_EC2_METADATA_DISABLED");
    if v.eq_ignore_ascii_case("true") {
        c.ec2_imds_client_enable_state = Some(false);
    } else if v.eq_ignore_ascii_case("false") {
        c.ec2_imds_client_enable_state = Some(true);
    }
    let k = "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE";
    let v = env.get(k);
    if !v.is_empty() {
        c.ec2_imds_endpoint_mode = Some(imds_endpoint_mode(&v).map_err(|e| {
            go(format!(
                "invalid value for environment variable, {k}={v}, {e}"
            ))
        })?)
        .filter(|m| !m.is_empty());
    }
    c.ec2_imds_endpoint = env.get("AWS_EC2_METADATA_SERVICE_ENDPOINT");
    c.ec2_imds_v1_disabled = env_bool(env, "AWS_EC2_METADATA_V1_DISABLED")?;
    env_bool(env, "AWS_S3_DISABLE_MULTIREGION_ACCESS_POINTS")?;
    for (k, slot) in [
        ("AWS_USE_DUALSTACK_ENDPOINT", &mut c.use_dual_stack_endpoint),
        ("AWS_USE_FIPS_ENDPOINT", &mut c.use_fips_endpoint),
    ] {
        let v = env.get(k);
        if v.is_empty() {
            continue;
        }
        if v.eq_ignore_ascii_case("true") {
            *slot = Some(true);
        } else if v.eq_ignore_ascii_case("false") {
            *slot = Some(false);
        } else {
            return Err(go(format!(
                "invalid value for environment variable, {k}={v}, need true, false"
            )));
        }
    }
    let k = "AWS_DEFAULTS_MODE";
    let v = env.get(k);
    if !v.is_empty() {
        match defaults_mode(&v) {
            Some(m) => c.defaults_mode = m,
            None => return Err(go(format!("invalid {k} value: {v}"))),
        }
    }
    let k = "AWS_MAX_ATTEMPTS";
    let v = env.get(k);
    if !v.is_empty() {
        c.retry_max_attempts = parse_int10(&v).map_err(|e| {
            go(format!(
                "invalid value {k}={v}, strconv.ParseInt: parsing {}: {e}",
                go_quote(&v).unwrap_or_default()
            ))
        })?;
    }
    let k = "AWS_RETRY_MODE";
    let v = env.get(k);
    if !v.is_empty() {
        c.retry_mode = parse_retry_mode(&v).map_err(|e| go(format!("invalid {k} value, {e}")))?;
    }
    c.base_endpoint = env.get("AWS_ENDPOINT_URL");
    c.ignore_configured_endpoints = env_bool(env, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS")?;
    env_bool(env, "AWS_S3_DISABLE_EXPRESS_SESSION_AUTH")?;
    let k = "AWS_ACCOUNT_ID_ENDPOINT_MODE";
    let v = env.get(k);
    if !v.is_empty() {
        match v.as_str() {
            "preferred" | "required" | "disabled" => c.account_id_endpoint_mode = v,
            _ => {
                return Err(go(format!(
                    "invalid value for environment variable, {k}={v}, must be preferred/required/disabled"
                )));
            }
        }
    }
    for k in [
        "AWS_REQUEST_CHECKSUM_CALCULATION",
        "AWS_RESPONSE_CHECKSUM_VALIDATION",
    ] {
        let v = env.get(k);
        if !v.is_empty()
            && !matches!(
                v.to_lowercase().as_str(),
                "when_supported" | "when_required"
            )
        {
            return Err(go(format!(
                "invalid value for environment variable, {k}={v}, must be when_supported/when_required"
            )));
        }
    }
    c.auth_scheme_preference = auth_scheme_preference_list(&env.get("AWS_AUTH_SCHEME_PREFERENCE"));
    let k = "AWS_RESTRICT_FILE_PERMISSIONS";
    let v = env.get(k);
    if !v.is_empty()
        && !matches!(
            v.to_lowercase().as_str(),
            "user_read_write" | "unrestricted"
        )
    {
        return Err(go(format!(
            "invalid value for environment variable, {k}={v}, must be user_read_write/unrestricted"
        )));
    }
    Ok(c)
}

/// `%q` of an int64 (`fmt.Errorf("%q", v)` with an int64 prints a quoted rune literal).
fn go_quote_i64(n: i64) -> String {
    match u32::try_from(n).ok().and_then(char::from_u32) {
        Some(c) if !c.is_control() && c != '\'' && c != '\\' => format!("'{c}'"),
        _ => format!("'\\x{:02x}'", n.max(0)),
    }
}

/// `imds.EndpointModeState.SetFromString`: "" (unset), "IPv4" or "IPv6".
fn imds_endpoint_mode(v: &str) -> std::result::Result<String, String> {
    let t = ini::go_trim_space(v);
    if t.is_empty() {
        Ok(String::new())
    } else if t.eq_ignore_ascii_case("IPv6") {
        Ok("IPv6".into())
    } else if t.eq_ignore_ascii_case("IPv4") {
        Ok("IPv4".into())
    } else {
        Err("unknown EC2 IMDS endpoint mode, must be either IPv6 or IPv4".into())
    }
}

/// `aws.DefaultsMode.SetFromString` (lower-cased canonical names).
pub fn defaults_mode(v: &str) -> Option<String> {
    for m in [
        "auto",
        "cross-region",
        "in-region",
        "legacy",
        "mobile",
        "standard",
    ] {
        if v.eq_ignore_ascii_case(m) {
            return Some(m.to_string());
        }
    }
    if v.is_empty() {
        return Some("legacy".into());
    }
    None
}

/// `aws.ParseRetryMode`.
pub fn parse_retry_mode(v: &str) -> std::result::Result<String, String> {
    match v {
        "standard" | "adaptive" => Ok(v.to_string()),
        _ => Err(format!("unknown RetryMode, {v}")),
    }
}

fn auth_scheme_preference_list(cfg: &str) -> Vec<String> {
    cfg.split(',')
        .map(ini::go_trim_space)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

// ---------------------------------------------------------------------------------------
// shared_config.go

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsoSession {
    pub name: String,
    pub sso_region: String,
    pub sso_start_url: String,
}

#[derive(Debug, Clone, Default)]
pub struct SharedConfig {
    pub profile: String,
    pub credentials: Credentials,
    pub credential_source: String,
    pub credential_process: String,
    pub web_identity_token_file: String,
    pub sso_session_name: String,
    pub sso_session: Option<SsoSession>,
    pub sso_region: String,
    pub sso_start_url: String,
    pub sso_account_id: String,
    pub sso_role_name: String,
    pub role_arn: String,
    pub external_id: String,
    pub mfa_serial: String,
    pub role_session_name: String,
    /// `RoleDurationSeconds` in seconds (`Some(0)` for an unparsable value).
    pub role_duration_seconds: Option<i64>,
    pub source_profile_name: String,
    pub source: Option<Box<SharedConfig>>,
    pub region: String,
    pub enable_endpoint_discovery: Option<String>,
    pub ec2_imds_endpoint_mode: Option<String>,
    pub ec2_imds_endpoint: String,
    pub ec2_imds_v1_disabled: Option<bool>,
    pub use_dual_stack_endpoint: Option<bool>,
    pub use_fips_endpoint: Option<bool>,
    pub defaults_mode: String,
    pub retry_max_attempts: i64,
    pub retry_mode: String,
    pub custom_ca_bundle: String,
    pub app_id: String,
    pub ignore_configured_endpoints: Option<bool>,
    pub base_endpoint: String,
    pub services_section_name: String,
    pub services: Option<BTreeMap<String, BTreeMap<String, String>>>,
    pub disable_clock_skew_correction: Option<bool>,
    pub account_id_endpoint_mode: String,
    pub auth_scheme_preference: Vec<String>,
    pub login_session: String,
}

impl SharedConfig {
    fn has_sso_token_provider_configuration(&self) -> bool {
        !self.sso_session_name.is_empty()
    }

    fn has_legacy_sso_configuration(&self) -> bool {
        !self.sso_region.is_empty()
            || !self.sso_account_id.is_empty()
            || !self.sso_start_url.is_empty()
            || !self.sso_role_name.is_empty()
    }

    pub fn has_sso_configuration(&self) -> bool {
        self.has_sso_token_provider_configuration() || self.has_legacy_sso_configuration()
    }

    pub fn is_legacy_sso(&self) -> bool {
        self.has_legacy_sso_configuration()
    }

    fn has_credentials(&self) -> bool {
        !self.source_profile_name.is_empty()
            || !self.credential_source.is_empty()
            || !self.credential_process.is_empty()
            || !self.web_identity_token_file.is_empty()
            || self.has_sso_configuration()
            || self.credentials.has_keys()
    }

    fn clear_assume_role_options(&mut self) {
        self.role_arn.clear();
        self.external_id.clear();
        self.mfa_serial.clear();
        self.role_session_name.clear();
        self.source_profile_name.clear();
    }

    fn clear_credential_options(&mut self) {
        self.credential_source.clear();
        self.credential_process.clear();
        self.web_identity_token_file.clear();
        self.credentials = Credentials::default();
        self.sso_account_id.clear();
        self.sso_region.clear();
        self.sso_role_name.clear();
        self.sso_start_url.clear();
    }

    /// `validateSSOConfiguration`.
    pub fn validate_sso_configuration(&self) -> Result<()> {
        if self.has_sso_token_provider_configuration() {
            let mut missing = Vec::new();
            if self.sso_session_name.is_empty() {
                missing.push("sso_session");
            }
            match &self.sso_session {
                None => missing.push("sso-session "),
                Some(s) => {
                    if s.sso_region.is_empty() {
                        missing.push("sso_region");
                    }
                    if s.sso_start_url.is_empty() {
                        missing.push("sso_start_url");
                    }
                }
            }
            if !missing.is_empty() {
                return Err(go(format!(
                    "profile {} is configured to use SSO but is missing required configuration: {}",
                    go_quote(&self.profile)?,
                    missing.join(", ")
                )));
            }
            if let Some(s) = &self.sso_session {
                if !self.sso_region.is_empty() && self.sso_region != s.sso_region {
                    return Err(go(format!(
                        "sso_region in profile {} must match sso_region in sso-session ",
                        go_quote(&self.profile)?
                    )));
                }
                if !self.sso_start_url.is_empty() && self.sso_start_url != s.sso_start_url {
                    return Err(go(format!(
                        "sso_start_url in profile {} must match sso_start_url in sso-session ",
                        go_quote(&self.profile)?
                    )));
                }
            }
            return Ok(());
        }
        if self.has_legacy_sso_configuration() {
            let mut missing = Vec::new();
            for (v, k) in [
                (&self.sso_region, "sso_region"),
                (&self.sso_start_url, "sso_start_url"),
                (&self.sso_account_id, "sso_account_id"),
                (&self.sso_role_name, "sso_role_name"),
            ] {
                if v.is_empty() {
                    missing.push(k);
                }
            }
            if !missing.is_empty() {
                return Err(go(format!(
                    "profile {} is configured to use SSO but is missing required configuration: {}",
                    go_quote(&self.profile)?,
                    missing.join(", ")
                )));
            }
        }
        Ok(())
    }

    /// `GetServiceBaseEndpoint` (the `services` section's `endpoint_url`).
    pub fn service_base_endpoint(&self, sdk_id: &str) -> Option<String> {
        let key = sdk_id.to_lowercase().replace(' ', "_");
        self.services
            .as_ref()?
            .get(&key)?
            .get("endpoint_url")
            .cloned()
    }
}

/// Where Go reports a file read error: the `*os.PathError` text for the errnos the file
/// system calls here share with Go's (the running OS's numbers and texts, from `gosys`; on
/// windows every code), Go's `EINVAL` for a NUL byte in the path.
pub fn path_error(op: &str, path: &str, e: &std::io::Error) -> Error {
    let path = &crate::env::shown(path);
    use gosys::errno::consts::{EACCES, EISDIR, ELOOP, ENAMETOOLONG, ENOENT, ENOTDIR};
    if cfg!(windows) {
        // `CreateFileW`/`ReadFile` fail with the same codes for Go and `std` (a directory is
        // handled by `gosys::osfile::read_file`); `FormatMessageW` gives Go's text.
        return go(gosys::oserror::path_error_any(op, path, e).unwrap_or_else(|t| t));
    }
    go(gosys::oserror::path_error(
        op,
        path,
        e,
        &[ENOENT, EACCES, EISDIR, ENOTDIR, ENAMETOOLONG, ELOOP],
    )
    .unwrap_or_else(|t| t))
}

/// `os.ReadFile`.
pub fn read_file(path: &str) -> Result<Vec<u8>> {
    if cfg!(windows) {
        return gosys::osfile::read_file(path).map_err(|e| match e {
            gosys::osfile::FileError::Go(t) => go(t),
            gosys::osfile::FileError::Unsupported(r) => go(r),
        });
    }
    let mut f =
        std::fs::File::open(crate::env::os_path(path)).map_err(|e| path_error("open", path, &e))?;
    let mut b = Vec::new();
    std::io::Read::read_to_end(&mut f, &mut b).map_err(|e| path_error("read", path, &e))?;
    Ok(b)
}

/// `ini.OpenFile`: `Ok(None)` when the file cannot be opened (Go skips it).
fn open_ini(path: &str) -> Result<Option<Sections>> {
    let Ok(mut f) = std::fs::File::open(crate::env::os_path(path)) else {
        return Ok(None);
    };
    let mut b = Vec::new();
    if let Err(e) = std::io::Read::read_to_end(&mut f, &mut b) {
        let inner = match path_error("read", path, &e) {
            Error::Go(t) => t,
            other => return Err(other),
        };
        return Err(go(format!(
            "failed to load shared config file, {path}, read all: {inner}"
        )));
    }
    // Go's ini lexer works on runes: invalid bytes become U+FFFD as here.
    let text = String::from_utf8_lossy(&b);
    ini::parse(&text, path)
        .map(Some)
        // `unquote` of a lone quote slices `s[1:0]`: Go panics (ADR-024).
        .ok_or_else(|| Error::Unsupported(godiag::crash::slice_bounds("[1:0]")))
}

fn load_ini_files(files: &[String]) -> Result<Sections> {
    let mut merged = Sections::default();
    for f in files {
        let Some(s) = open_ini(f)? else { continue };
        merge_sections(&mut merged, s);
    }
    Ok(merged)
}

const MERGE_STRING_KEYS: &[&str] = &[
    "role_arn",
    "source_profile",
    "credential_source",
    "external_id",
    "mfa_serial",
    "role_session_name",
    "region",
    "endpoint_discovery_enabled",
    "credential_process",
    "web_identity_token_file",
    "s3_use_arn_region",
    "s3_disable_multiregion_access_points",
    "ec2_metadata_service_endpoint_mode",
    "ec2_metadata_service_endpoint",
    "ec2_metadata_v1_disabled",
    "use_dualstack_endpoint",
    "use_fips_endpoint",
    "defaults_mode",
    "retry_mode",
    "ca_bundle",
    "duration_seconds",
    "max_attempts",
    "sso_session",
    "sso_account_id",
    "sso_region",
    "sso_role_name",
    "sso_start_url",
    "auth_scheme_preference",
    "login_session",
];

/// `mergeSections`.
fn merge_sections(dst: &mut Sections, src: Sections) {
    for (name, mut s) in src.container {
        let ak = s.has("aws_access_key_id");
        let sk = s.has("aws_secret_access_key");
        if ak != sk {
            s.errors
                .push(format!("partial credentials found for profile {name}"));
        }
        let Some(d) = dst.container.get_mut(&name) else {
            dst.set(&name, s);
            continue;
        };
        d.errors = s.errors.clone();
        let merge_key = |d: &mut Section, k: &str| {
            if let Some(v) = s.values.get(k) {
                d.values.insert(
                    k.to_string(),
                    ini::Value {
                        str: v.str.clone(),
                        map: None,
                    },
                );
                let sf = s.source_file.get(k).cloned().unwrap_or_default();
                d.source_file.insert(k.to_string(), sf);
            }
        };
        if ak && sk {
            for k in ["aws_access_key_id", "aws_secret_access_key"] {
                if let Some(v) = s.values.get(k) {
                    d.values.insert(
                        k.to_string(),
                        ini::Value {
                            str: v.str.clone(),
                            map: None,
                        },
                    );
                }
            }
            merge_key(d, "aws_session_token");
            for k in ["aws_access_key_id", "aws_secret_access_key"] {
                let sf = s.source_file.get(k).cloned().unwrap_or_default();
                d.source_file.insert(k.to_string(), sf);
            }
        }
        for k in MERGE_STRING_KEYS {
            merge_key(d, k);
        }
    }
}

fn process_config_sections(sections: &mut Sections) {
    let mut skip: Vec<String> = Vec::new();
    for name in sections.list() {
        if skip.contains(&name) {
            continue;
        }
        if let Some(rest) = name.strip_prefix("profile ") {
            let Some(mut v) = sections.get(&name).cloned() else {
                continue;
            };
            sections.delete(&name);
            if sections.has(rest) {
                sections.delete(rest);
            }
            v.name = rest.to_string();
            sections.set(rest, v);
            skip.push(rest.to_string());
        } else if name.starts_with("sso-session ")
            || name.starts_with("services ")
            || name.eq_ignore_ascii_case("default")
        {
        } else {
            sections.delete(&name);
        }
    }
}

fn update_string(dst: &mut String, s: &Section, k: &str) {
    if s.has(k) {
        *dst = s.string(k);
    }
}

fn update_bool_opt(dst: &mut Option<bool>, s: &Section, k: &str) {
    if s.has(k) {
        *dst = Some(s.bool(k).unwrap_or(false));
    }
}

/// The error kinds of `setFromIniSections` that callers distinguish.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SharedErr {
    NotExist(String),
    Other(Error),
}

fn set_from_ini_section(c: &mut SharedConfig, profile: &str, s: &Section) -> Result<()> {
    if s.name.is_empty() {
        // Go ranges over a map (random order); sorted here (D8).
        let mut sources: Vec<&str> = s.source_file.values().map(String::as_str).collect();
        sources.sort_unstable();
        return Err(go(format!(
            "parsing error : could not find profile section name after processing files: [{}]",
            sources.join(" ")
        )));
    }
    let wrap = |e: String| {
        go(format!(
            "error fetching config from profile, {profile}, {e}"
        ))
    };
    if let Some(last) = s.errors.last() {
        let n = s.errors.len();
        return Err(wrap(format!("Error using profile: \n {n}, {last}\n")));
    }
    update_string(&mut c.role_arn, s, "role_arn");
    update_string(&mut c.external_id, s, "external_id");
    update_string(&mut c.mfa_serial, s, "mfa_serial");
    update_string(&mut c.role_session_name, s, "role_session_name");
    update_string(&mut c.source_profile_name, s, "source_profile");
    update_string(&mut c.credential_source, s, "credential_source");
    update_string(&mut c.region, s, "region");
    update_string(&mut c.sso_session_name, s, "sso_session");
    update_string(&mut c.sso_region, s, "sso_region");
    update_string(&mut c.sso_start_url, s, "sso_start_url");
    update_string(&mut c.sso_account_id, s, "sso_account_id");
    update_string(&mut c.sso_role_name, s, "sso_role_name");
    if s.has("duration_seconds") {
        c.role_duration_seconds = Some(s.int("duration_seconds").unwrap_or(0));
    }
    update_string(&mut c.credential_process, s, "credential_process");
    update_string(&mut c.web_identity_token_file, s, "web_identity_token_file");
    if s.has("endpoint_discovery_enabled") {
        let v = s.string("endpoint_discovery_enabled");
        if ["false", "true", "auto"]
            .iter()
            .any(|x| v.eq_ignore_ascii_case(x))
        {
            c.enable_endpoint_discovery = Some(v.to_ascii_lowercase());
        }
    }
    if s.has("ec2_metadata_service_endpoint_mode") {
        let v = s.string("ec2_metadata_service_endpoint_mode");
        c.ec2_imds_endpoint_mode = Some(imds_endpoint_mode(&v).map_err(|e| {
            wrap(format!(
                "failed to load ec2_metadata_service_endpoint_mode from shared config, {e}"
            ))
        })?)
        .filter(|m| !m.is_empty());
    }
    update_string(&mut c.ec2_imds_endpoint, s, "ec2_metadata_service_endpoint");
    update_bool_opt(&mut c.ec2_imds_v1_disabled, s, "ec2_metadata_v1_disabled");
    update_bool_opt(&mut c.use_dual_stack_endpoint, s, "use_dualstack_endpoint");
    update_bool_opt(&mut c.use_fips_endpoint, s, "use_fips_endpoint");
    if s.has("defaults_mode") {
        let v = s.string("defaults_mode");
        c.defaults_mode = defaults_mode(&v).ok_or_else(|| {
            wrap(format!(
                "failed to load defaults_mode from shared config, invalid value: {v}"
            ))
        })?;
    }
    if s.has("max_attempts") {
        c.retry_max_attempts = s.int("max_attempts").ok_or_else(|| {
            wrap(format!(
                "failed to load max_attempts from shared config, invalid value max_attempts={}, expect integer",
                s.string("max_attempts")
            ))
        })?;
    }
    if s.has("retry_mode") {
        c.retry_mode = parse_retry_mode(&s.string("retry_mode"))
            .map_err(|e| wrap(format!("failed to load retry_mode from shared config, {e}")))?;
    }
    update_string(&mut c.custom_ca_bundle, s, "ca_bundle");
    update_string(&mut c.app_id, s, "sdk_ua_app_id");
    update_bool_opt(
        &mut c.ignore_configured_endpoints,
        s,
        "ignore_configured_endpoint_urls",
    );
    update_string(&mut c.base_endpoint, s, "endpoint_url");
    for k in [
        "disable_request_compression",
        "disable_clock_skew_correction",
    ] {
        if s.has(k) {
            let v = s.string(k);
            let b = match v.as_str() {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(wrap(format!(
                        "failed to load {k} from shared config, invalid value for shared config profile field, {k}={v}, need true or false"
                    )));
                }
            };
            if k == "disable_clock_skew_correction" {
                c.disable_clock_skew_correction = Some(b);
            }
        }
    }
    let k = "request_min_compression_size_bytes";
    if s.has(k) {
        match s.int(k) {
            None => {
                return Err(wrap(format!(
                    "failed to load {k} from shared config, invalid value for min request compression size bytes {}, need int64",
                    s.string(k)
                )));
            }
            Some(v) if !(0..=10_485_760).contains(&v) => {
                return Err(wrap(format!(
                    "failed to load {k} from shared config, invalid range for min request compression size bytes {v}, must be within 0 and 10485760 inclusively"
                )));
            }
            Some(_) => {}
        }
    }
    let k = "account_id_endpoint_mode";
    if s.has(k) {
        let v = s.string(k);
        match v.as_str() {
            "preferred" | "required" | "disabled" => c.account_id_endpoint_mode = v,
            _ => {
                return Err(wrap(format!(
                    "failed to load {k} from shared config, invalid value for shared config profile field, {k}={v}, must be preferred/required/disabled"
                )));
            }
        }
    }
    for k in [
        "request_checksum_calculation",
        "response_checksum_validation",
    ] {
        if s.has(k) {
            let v = s.string(k);
            if !matches!(
                v.to_lowercase().as_str(),
                "when_supported" | "when_required"
            ) {
                return Err(wrap(format!(
                    "failed to load {k} from shared config, invalid value for shared config profile field, {k}={v}, must be when_supported/when_required"
                )));
            }
        }
    }
    let creds = Credentials {
        access_key_id: s.string("aws_access_key_id"),
        secret_access_key: s.string("aws_secret_access_key"),
        session_token: s.string("aws_session_token"),
        account_id: s.string("aws_account_id"),
        expires: None,
    };
    if creds.has_keys() {
        c.credentials = creds;
    }
    update_string(&mut c.services_section_name, s, "services");
    c.auth_scheme_preference = auth_scheme_preference_list(&s.string("auth_scheme_preference"));
    update_string(&mut c.login_session, s, "login_session");
    Ok(())
}

fn set_from_ini_sections(
    c: &mut SharedConfig,
    profiles: &mut Vec<String>,
    profile: &str,
    sections: &Sections,
) -> std::result::Result<(), SharedErr> {
    c.profile = profile.to_string();
    let Some(section) = sections.get(profile) else {
        return Err(SharedErr::NotExist(profile.to_string()));
    };
    set_from_ini_section(c, profile, section).map_err(SharedErr::Other)?;
    if profiles.iter().any(|p| p == profile) {
        c.clear_assume_role_options();
    } else {
        // validateCredentialsRequireARN
        let cred_source = if !c.source_profile_name.is_empty() {
            "source_profile"
        } else if !c.credential_source.is_empty() {
            "credential_source"
        } else if !c.web_identity_token_file.is_empty() {
            "web_identity_token_file"
        } else {
            ""
        };
        if !cred_source.is_empty() && c.role_arn.is_empty() {
            return Err(SharedErr::Other(go(format!(
                "credential type {cred_source} requires role_arn, profile {profile}"
            ))));
        }
    }
    if !profiles.is_empty() && c.credentials.has_keys() {
        return Ok(());
    }
    profiles.push(profile.to_string());
    let n = [
        !c.source_profile_name.is_empty(),
        !c.credential_source.is_empty(),
        !c.credential_process.is_empty(),
        !c.web_identity_token_file.is_empty(),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if n > 1 {
        return Err(SharedErr::Other(go(
            "only one credential type may be specified per profile: source profile, credential source, credential process, web identity token",
        )));
    }
    if !c.source_profile_name.is_empty() {
        c.clear_credential_options();
        let mut src = SharedConfig::default();
        let src_name = c.source_profile_name.clone();
        let assume_err = |inner: &str| {
            SharedErr::Other(go(format!(
                "failed to load assume role {}, of profile {src_name}, {inner}",
                c.role_arn
            )))
        };
        match set_from_ini_sections(&mut src, profiles, &src_name, sections) {
            Ok(()) => {}
            Err(SharedErr::NotExist(p)) => {
                return Err(assume_err(&format!(
                    "failed to get shared config profile, {p}"
                )));
            }
            Err(e) => return Err(e),
        }
        if !src.has_credentials() {
            return Err(assume_err("<nil>"));
        }
        c.source = Some(Box::new(src));
    }
    if c.has_sso_token_provider_configuration() {
        let key = format!("sso-session {}", ini::go_trim_space(&c.sso_session_name));
        let Some(section) = sections.get(&key) else {
            return Err(SharedErr::Other(go(format!(
                "failed to find SSO session section, {}",
                c.sso_session_name
            ))));
        };
        c.sso_session = Some(SsoSession {
            name: c.sso_session_name.clone(),
            sso_region: section.string("sso_region"),
            sso_start_url: section.string("sso_start_url"),
        });
    }
    if !c.services_section_name.is_empty()
        && let Some(section) = sections.get(&format!("services {}", c.services_section_name))
    {
        let mut m = BTreeMap::new();
        for svc in section.list() {
            m.insert(svc.clone(), section.map(&svc).unwrap_or_default());
        }
        c.services = Some(m);
    }
    Ok(())
}

/// The variable `os.UserHomeDir()` reads (`USERPROFILE` on windows).
const HOME_VAR: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };

/// `os.UserHomeDir()`, then `user.Current().HomeDir` (Linux: from `/etc/passwd`; darwin and
/// windows ask the OS as Go does, `gosys::user::current_home_dir`, and an unknown home is
/// empty, so the shared files are `.aws/...` relative to the working directory, as in Go).
pub fn user_home_dir(env: &Env) -> Result<String> {
    let h = env.get(HOME_VAR);
    if !h.is_empty() {
        return Ok(h);
    }
    if cfg!(any(target_os = "macos", windows)) {
        return Ok(gosys::user::current_home_dir().unwrap_or_default());
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let uid = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|r| r.split_whitespace().next())
        .map(str::to_string);
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    if let Some(uid) = uid {
        for line in passwd.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.get(2) == Some(&uid.as_str())
                && let Some(home) = f.get(5)
            {
                return Ok(home.to_string());
            }
        }
    }
    // Go: an unknown home is empty, so the shared files are `.aws/...` relative to the
    // working directory.
    Ok(String::new())
}

/// `loadSharedConfig` (`strict`: `AWS_PROFILE` set) / `loadSharedConfigIgnoreNotExist`.
pub fn load_shared_config(env: &Env, ec: &EnvConfig) -> Result<SharedConfig> {
    let strict = !env.get("AWS_PROFILE").is_empty();
    let profile = if ec.shared_config_profile.is_empty() {
        "default".to_string()
    } else {
        ec.shared_config_profile.clone()
    };
    // shareddefaults: filepath.Join(UserHomeDir(), ".aws", name).
    let aws_file = |name: &str| -> Result<String> {
        Ok(gosys::filepath::join(&[&user_home_dir(env)?, ".aws", name]))
    };
    let config_files = if ec.shared_config_file.is_empty() {
        vec![aws_file("config")?]
    } else {
        vec![ec.shared_config_file.clone()]
    };
    let cred_files = if ec.shared_credentials_file.is_empty() {
        vec![aws_file("credentials")?]
    } else {
        vec![ec.shared_credentials_file.clone()]
    };
    let mut config_sections = load_ini_files(&config_files)?;
    process_config_sections(&mut config_sections);
    let mut cred_sections = load_ini_files(&cred_files)?;
    for name in cred_sections.list() {
        if name.starts_with("profile ") {
            cred_sections.delete(&name);
        }
    }
    merge_sections(&mut config_sections, cred_sections);
    let mut cfg = SharedConfig::default();
    let mut profiles = Vec::new();
    match set_from_ini_sections(&mut cfg, &mut profiles, &profile, &config_sections) {
        Ok(()) => Ok(cfg),
        Err(SharedErr::NotExist(p)) => {
            if strict {
                Err(go(format!("failed to get shared config profile, {p}")))
            } else {
                Ok(SharedConfig::default())
            }
        }
        Err(SharedErr::Other(e)) => Err(e),
    }
}

// ---------------------------------------------------------------------------------------
// The resolved configuration.

/// How credentials are obtained (`cfg.Credentials`), with the credential sources recorded
/// for the user agent.
#[derive(Debug, Clone)]
pub enum CredSpec {
    /// `credentials.StaticCredentialsProvider`.
    Static {
        creds: Credentials,
        sources: Vec<&'static str>,
    },
    /// `stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), ...)`.
    AssumeRole {
        sts: Box<ClientCfg>,
        role_arn: String,
        role_session_name: String,
        duration_seconds: Option<i64>,
        external_id: Option<String>,
        sources: Vec<&'static str>,
    },
    /// `stscreds.NewWebIdentityRoleProvider`.
    WebIdentity {
        sts: Box<ClientCfg>,
        token_file: String,
        role_arn: String,
        role_session_name: String,
        sources: Vec<&'static str>,
    },
    /// `ssocreds.New`.
    Sso {
        sso: Box<ClientCfg>,
        /// The OIDC client (sso-session profiles).
        oidc: Option<Box<ClientCfg>>,
        account_id: String,
        role_name: String,
        start_url: String,
        /// `StandardCachedTokenFilepath(session or start URL)`.
        cached_token_filepath: String,
        sources: Vec<&'static str>,
    },
    /// `endpointcreds.New(url)` (container credentials).
    Http {
        cfg: Box<ClientCfg>,
        url: String,
        auth_token: String,
        auth_token_file: String,
        sources: Vec<&'static str>,
    },
    /// `ec2rolecreds.New` with `imds.NewFromConfig(cfg)`.
    Imds {
        cfg: Box<ClientCfg>,
        sources: Vec<&'static str>,
    },
    /// `logincreds.New` (AWS sign-in `login_session`): the cached token file.
    Login {
        path: String,
        /// `signin.NewFromConfig(cfg)` (the refresh client).
        signin: Box<ClientCfg>,
        sources: Vec<&'static str>,
    },
    /// `processcreds.NewProvider(credential_process)` (ADR-020): `sh -c <command>`
    /// (`cmd.exe /C` on windows) in the environment `env` (Go's `os.Environ()`).
    Process {
        command: String,
        env: crate::env::Env,
        sources: Vec<&'static str>,
    },
    /// Wrapped in `aws.NewCredentialsCache` (expiry window in seconds).
    Cached {
        inner: Box<CredSpec>,
        expiry_window_secs: i64,
    },
}

/// What a client built with `XXX.NewFromConfig(cfg)` takes from `cfg` at that moment.
#[derive(Debug, Clone, Default)]
pub struct ClientCfg {
    pub region: String,
    pub base_endpoint: Option<String>,
    pub retry_max_attempts: i64,
    pub retry_mode: String,
    pub defaults_mode: String,
    pub app_id: String,
    pub disable_clock_skew_correction: bool,
    pub account_id_endpoint_mode: String,
    pub auth_scheme_preference: Vec<String>,
    /// PEM bytes of the custom CA bundle (`None`: system roots).
    pub ca_bundle: Option<Vec<u8>>,
    pub credentials: Option<Box<CredSpec>>,
    /// `cfg.RuntimeEnvironment` of the `auto` defaults mode: (execution environment id,
    /// environment region, IMDS region).
    pub runtime_env: Option<(String, String, String)>,
    /// The config sources (for `ResolveUseFIPSEndpoint`, service endpoints, IMDS settings).
    pub env: EnvConfig,
    pub shared: SharedConfig,
    pub sources_env: Env,
}

impl ClientCfg {
    /// The client's resolved defaults mode (`setResolvedDefaultsMode`) for `region`.
    pub fn resolved_defaults_mode(&self, region: &str) -> String {
        if self.defaults_mode != "auto" {
            return self.defaults_mode.clone();
        }
        let Some((exec, env_region, imds_region)) = &self.runtime_env else {
            return "standard".into();
        };
        let goos = std::env::consts::OS;
        if goos == "android" || goos == "ios" {
            return "mobile".into();
        }
        let mut current = if exec.is_empty() {
            String::new()
        } else {
            env_region.clone()
        };
        if current.is_empty() && !imds_region.is_empty() {
            current = imds_region.clone();
        }
        if !region.is_empty() && !current.is_empty() {
            if region.eq_ignore_ascii_case(&current) {
                return "in-region".into();
            }
            return "cross-region".into();
        }
        "standard".into()
    }

    /// `internalConfig.ResolveUseFIPSEndpoint` over [env, shared].
    pub fn use_fips(&self) -> Option<bool> {
        self.env.use_fips_endpoint.or(self.shared.use_fips_endpoint)
    }

    pub fn use_dual_stack(&self) -> Option<bool> {
        self.env
            .use_dual_stack_endpoint
            .or(self.shared.use_dual_stack_endpoint)
    }

    /// `ResolveServiceBaseEndpoint(sdkID)` (respecting `ignore_configured_endpoint_urls`).
    pub fn service_base_endpoint(&self, sdk_id: &str) -> Option<String> {
        let ignore = self
            .env
            .ignore_configured_endpoints
            .or(self.shared.ignore_configured_endpoints);
        if ignore == Some(true) {
            return None;
        }
        let key = format!(
            "AWS_ENDPOINT_URL_{}",
            sdk_id.to_uppercase().replace(' ', "_")
        );
        let v = self.sources_env.get(&key);
        if !v.is_empty() {
            return Some(v);
        }
        self.shared.service_base_endpoint(sdk_id)
    }

    /// The generated `resolveBaseEndpoint(cfg, &o)` of a client (service `sdk_id`).
    pub fn client_base_endpoint(&self, sdk_id: &str) -> Option<String> {
        let mut out = self.base_endpoint.clone();
        let g = self.sources_env.lookup("AWS_ENDPOINT_URL").is_some();
        let s = self
            .sources_env
            .lookup(&format!(
                "AWS_ENDPOINT_URL_{}",
                sdk_id.to_uppercase().replace(' ', "_")
            ))
            .is_some();
        if g && !s {
            return out;
        }
        if let Some(v) = self.service_base_endpoint(sdk_id) {
            out = Some(v);
        }
        out
    }
}

fn get_ca_bundle(ec: &EnvConfig, sc: &SharedConfig) -> Result<Option<Vec<u8>>> {
    let path = if !ec.custom_ca_bundle.is_empty() {
        &ec.custom_ca_bundle
    } else if !sc.custom_ca_bundle.is_empty() {
        &sc.custom_ca_bundle
    } else {
        return Ok(None);
    };
    let b = read_file(path)?;
    let mut pool = gohttp::x509::CertPool::new();
    if !pool.append_certs_from_pem(&b) {
        return Err(go("failed to load custom CA bundle PEM file"));
    }
    Ok(Some(b))
}

/// `LoadDefaultConfig(ctx, WithRegion(region))` followed by tbls'
/// `cfg.BaseEndpoint = AWS_ENDPOINT_URL`: the DynamoDB client's configuration.
pub fn load_default_config(region: &str, env: &Env, rt: &crate::rt::Runtime) -> Result<ClientCfg> {
    let ec = new_env_config(env)?;
    let sc = load_shared_config(env, &ec)?;
    let mut cfg = ClientCfg {
        env: ec.clone(),
        shared: sc.clone(),
        sources_env: env.clone(),
        ..ClientCfg::default()
    };
    // resolveCustomCABundle
    cfg.ca_bundle = get_ca_bundle(&ec, &sc)?;
    // resolveRetryer
    cfg.retry_max_attempts = if ec.retry_max_attempts != 0 {
        ec.retry_max_attempts
    } else {
        sc.retry_max_attempts
    };
    cfg.retry_mode = if !ec.retry_mode.is_empty() {
        ec.retry_mode.clone()
    } else {
        sc.retry_mode.clone()
    };
    // resolveRegion
    cfg.region = if !region.is_empty() {
        region.to_string()
    } else if !ec.region.is_empty() {
        ec.region.clone()
    } else {
        sc.region.clone()
    };
    // resolveDefaultsModeOptions
    cfg.defaults_mode = if !ec.defaults_mode.is_empty() {
        ec.defaults_mode.clone()
    } else if !sc.defaults_mode.is_empty() {
        sc.defaults_mode.clone()
    } else {
        "legacy".into()
    };
    if cfg.defaults_mode == "auto" {
        // resolveDefaultsModeRuntimeEnvironment: GetRegion through imds.NewFromConfig(cfg)
        // (errors ignored).
        let spec = CredSpec::Imds {
            cfg: Box::new(cfg.clone()),
            sources: Vec::new(),
        };
        let imds = crate::imds::ImdsProvider::new(&spec).map_err(Error::from)?;
        let imds_region = match imds.get_region(rt) {
            Ok(r) => r,
            Err(crate::client::OpError::Unsupported(u)) => return Err(unsupported(u)),
            Err(crate::client::OpError::Go(_)) => String::new(),
        };
        cfg.runtime_env = Some((env.get("AWS_EXECUTION_ENV"), ec.region.clone(), imds_region));
    }
    // resolveCredentials
    let creds = crate::credchain::resolve_credential_chain(&cfg)?;
    cfg.credentials = Some(Box::new(creds));
    // resolveAppID
    cfg.app_id = if !ec.app_id.is_empty() {
        ec.app_id.clone()
    } else {
        sc.app_id.clone()
    };
    // resolveBaseEndpoint
    let ignore = ec
        .ignore_configured_endpoints
        .or(sc.ignore_configured_endpoints);
    cfg.base_endpoint = if ignore == Some(true) {
        None
    } else if !ec.base_endpoint.is_empty() {
        Some(ec.base_endpoint.clone())
    } else if !sc.base_endpoint.is_empty() {
        Some(sc.base_endpoint.clone())
    } else {
        None
    };
    cfg.disable_clock_skew_correction = ec
        .disable_clock_skew_correction
        .or(sc.disable_clock_skew_correction)
        .unwrap_or(false);
    cfg.account_id_endpoint_mode = if !ec.account_id_endpoint_mode.is_empty() {
        ec.account_id_endpoint_mode.clone()
    } else if !sc.account_id_endpoint_mode.is_empty() {
        sc.account_id_endpoint_mode.clone()
    } else {
        "preferred".into()
    };
    cfg.auth_scheme_preference = if !ec.auth_scheme_preference.is_empty() {
        ec.auth_scheme_preference.clone()
    } else {
        sc.auth_scheme_preference.clone()
    };
    // datasource.AnalyzeDynamodb: os.Getenv("AWS_ENDPOINT_URL") != "".
    let u = env.get("AWS_ENDPOINT_URL");
    if !u.is_empty() {
        cfg.base_endpoint = Some(u);
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(vars: &[(&str, &str)]) -> Env {
        let mut v = vec![("HOME", "/nonexistent-home-for-tests")];
        v.extend_from_slice(vars);
        Env::fixed(&v)
    }

    #[test]
    fn env_errors() {
        let e = |k: &str, v: &str| new_env_config(&env(&[(k, v)])).err();
        assert_eq!(
            e("AWS_MAX_ATTEMPTS", "x"),
            Some(go(
                "invalid value AWS_MAX_ATTEMPTS=x, strconv.ParseInt: parsing \"x\": invalid syntax"
            ))
        );
        assert_eq!(
            e("AWS_RETRY_MODE", "fast"),
            Some(go("invalid AWS_RETRY_MODE value, unknown RetryMode, fast"))
        );
        assert_eq!(
            e("AWS_USE_FIPS_ENDPOINT", "yes"),
            Some(go(
                "invalid value for environment variable, AWS_USE_FIPS_ENDPOINT=yes, need true, false"
            ))
        );
        assert_eq!(
            e("AWS_DEFAULTS_MODE", "x"),
            Some(go("invalid AWS_DEFAULTS_MODE value: x"))
        );
        assert!(e("AWS_USE_FIPS_ENDPOINT", "TRUE").is_none());
    }

    #[test]
    fn shared_profiles() {
        let dir = std::env::temp_dir().join(format!("ddb-awscfg-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfgf = dir.join("config");
        let credf = dir.join("credentials");
        std::fs::write(
            &cfgf,
            "[default]\nregion = eu-west-1\n[profile a]\nrole_arn = arn:aws:iam::1:role/r\nsource_profile = b\n[profile b]\nregion = x\n[profile c]\nsource_profile = b\n",
        )
        .expect("write");
        std::fs::write(
            &credf,
            "[b]\naws_access_key_id = K\naws_secret_access_key = S\n[p]\naws_access_key_id = K\n",
        )
        .expect("write");
        let run = |profile: &str| {
            let e = env(&[
                ("AWS_CONFIG_FILE", cfgf.to_str().unwrap_or_default()),
                (
                    "AWS_SHARED_CREDENTIALS_FILE",
                    credf.to_str().unwrap_or_default(),
                ),
                ("AWS_PROFILE", profile),
            ]);
            let ec = new_env_config(&e).expect("env");
            load_shared_config(&e, &ec)
        };
        let a = run("a").expect("a");
        assert_eq!(a.role_arn, "arn:aws:iam::1:role/r");
        let src = a.source.expect("source");
        assert_eq!(src.credentials.access_key_id, "K");
        assert_eq!(
            run("c").err(),
            Some(go(
                "credential type source_profile requires role_arn, profile c"
            ))
        );
        assert_eq!(
            run("nope").err(),
            Some(go("failed to get shared config profile, nope"))
        );
        assert_eq!(
            run("p").err(),
            Some(go(
                "error fetching config from profile, p, Error using profile: \n 2, partial credentials found for profile p\n"
            ))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A section without a name: Go's text, the map's values sorted (D8).
    #[test]
    fn section_without_name_as_go() {
        let mut s = Section::new("");
        s.source_file.insert("b".into(), "/f2".into());
        s.source_file.insert("a".into(), "/f1".into());
        let mut c = SharedConfig::default();
        assert_eq!(
            set_from_ini_section(&mut c, "p", &s),
            Err(go(
                "parsing error : could not find profile section name after processing files: [/f1 /f2]"
            ))
        );
    }

    /// `UserHomeDir` never fails: an unknown home is "" (files relative to the working
    /// directory, as in Go).
    #[test]
    fn home_dir_never_fails() {
        assert!(user_home_dir(&env(&[("HOME", "")])).is_ok());
        assert_eq!(user_home_dir(&env(&[(HOME_VAR, "/h")])), Ok("/h".into()));
    }
}
