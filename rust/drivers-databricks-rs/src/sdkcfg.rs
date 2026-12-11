//! databricks-sdk-go v0.199.0 `config.Config` resolution as `NewWorkspaceClient` runs it for
//! tbls: the attribute table (`name`/`env`/`auth` struct tags, in field order), the
//! `environment` loader (`DATABRICKS_*`, `ARM_*`, `GOOGLE_CREDENTIALS`, `ACTIONS_*`), the
//! `config-file` loader (`~/.databrickscfg` profiles through gopkg.in/ini.v1 v1.67.0 with
//! `SpaceBeforeInlineComment`), `Validate`, `DebugString`, and the host/cloud helpers
//! (`fixHostIfNeeded`, `Environment`, `IsAzure`, `IsGcp`, `HostType`).

use crate::env::Env;

/// `reflect.Kind` of an attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Str,
    Bool,
    Int,
    Slice,
}

/// One `ConfigAttribute`.
pub struct Attr {
    pub name: &'static str,
    pub env: &'static [&'static str],
    pub auth: &'static str,
    pub sensitive: bool,
    pub internal: bool,
    pub kind: Kind,
}

const fn a(
    name: &'static str,
    env: &'static [&'static str],
    auth: &'static str,
    sensitive: bool,
    internal: bool,
    kind: Kind,
) -> Attr {
    Attr {
        name,
        env,
        auth,
        sensitive,
        internal,
        kind,
    }
}

use Kind::{Bool, Int, Slice, Str};

/// `ConfigAttributes` (struct field order of `config.Config`).
pub const ATTRS: &[Attr] = &[
    a("host", &["DATABRICKS_HOST"], "", false, false, Str),
    a(
        "cluster_id",
        &["DATABRICKS_CLUSTER_ID"],
        "",
        false,
        false,
        Str,
    ),
    a(
        "warehouse_id",
        &["DATABRICKS_WAREHOUSE_ID"],
        "",
        false,
        false,
        Str,
    ),
    a(
        "serverless_compute_id",
        &["DATABRICKS_SERVERLESS_COMPUTE_ID"],
        "",
        false,
        false,
        Str,
    ),
    a(
        "metadata_service_url",
        &["DATABRICKS_METADATA_SERVICE_URL"],
        "metadata-service",
        true,
        false,
        Str,
    ),
    a(
        "account_id",
        &["DATABRICKS_ACCOUNT_ID"],
        "",
        false,
        false,
        Str,
    ),
    a(
        "workspace_id",
        &["DATABRICKS_WORKSPACE_ID"],
        "",
        false,
        false,
        Str,
    ),
    a("group_id", &["DATABRICKS_GROUP_ID"], "", false, false, Str),
    a("token", &["DATABRICKS_TOKEN"], "pat", true, false, Str),
    a(
        "username",
        &["DATABRICKS_USERNAME"],
        "basic",
        false,
        false,
        Str,
    ),
    a(
        "password",
        &["DATABRICKS_PASSWORD"],
        "basic",
        true,
        false,
        Str,
    ),
    a(
        "profile",
        &["DATABRICKS_CONFIG_PROFILE"],
        "",
        false,
        false,
        Str,
    ),
    a(
        "config_file",
        &["DATABRICKS_CONFIG_FILE"],
        "",
        false,
        false,
        Str,
    ),
    a(
        "oauth_callback_port",
        &["DATABRICKS_OAUTH_CALLBACK_PORT"],
        "",
        false,
        true,
        Int,
    ),
    a(
        "google_service_account",
        &["DATABRICKS_GOOGLE_SERVICE_ACCOUNT"],
        "google",
        false,
        false,
        Str,
    ),
    a(
        "google_credentials",
        &["GOOGLE_CREDENTIALS"],
        "google",
        true,
        false,
        Str,
    ),
    a(
        "azure_workspace_resource_id",
        &["DATABRICKS_AZURE_RESOURCE_ID"],
        "azure",
        false,
        false,
        Str,
    ),
    a(
        "azure_use_msi",
        &["ARM_USE_MSI"],
        "azure",
        false,
        false,
        Bool,
    ),
    a(
        "azure_client_secret",
        &["ARM_CLIENT_SECRET"],
        "azure",
        true,
        false,
        Str,
    ),
    a(
        "azure_client_id",
        &["ARM_CLIENT_ID"],
        "azure",
        false,
        false,
        Str,
    ),
    a(
        "azure_tenant_id",
        &["ARM_TENANT_ID"],
        "azure",
        false,
        false,
        Str,
    ),
    a(
        "actions_id_token_request_url",
        &["ACTIONS_ID_TOKEN_REQUEST_URL"],
        "",
        false,
        false,
        Str,
    ),
    a(
        "actions_id_token_request_token",
        &["ACTIONS_ID_TOKEN_REQUEST_TOKEN"],
        "",
        false,
        false,
        Str,
    ),
    a(
        "azure_environment",
        &["ARM_ENVIRONMENT"],
        "",
        false,
        false,
        Str,
    ),
    a(
        "azure_login_app_id",
        &["DATABRICKS_AZURE_LOGIN_APP_ID"],
        "azure",
        false,
        false,
        Str,
    ),
    a(
        "client_id",
        &["DATABRICKS_CLIENT_ID"],
        "oauth",
        false,
        false,
        Str,
    ),
    a(
        "client_secret",
        &["DATABRICKS_CLIENT_SECRET"],
        "oauth",
        true,
        false,
        Str,
    ),
    a("scopes", &[], "", false, true, Slice),
    a(
        "disable_oauth_refresh_token",
        &["DATABRICKS_DISABLE_OAUTH_REFRESH_TOKEN"],
        "",
        false,
        true,
        Bool,
    ),
    a(
        "databricks_cli_path",
        &["DATABRICKS_CLI_PATH"],
        "",
        false,
        false,
        Str,
    ),
    a("auth_type", &["DATABRICKS_AUTH_TYPE"], "", false, true, Str),
    a(
        "databricks_id_token_filepath",
        &["DATABRICKS_OIDC_TOKEN_FILEPATH"],
        "file-oidc",
        false,
        false,
        Str,
    ),
    a(
        "oidc_token_env",
        &["DATABRICKS_OIDC_TOKEN_ENV"],
        "env-oidc",
        false,
        false,
        Str,
    ),
    a("skip_verify", &[], "", false, true, Bool),
    a("http_timeout_seconds", &[], "", false, true, Int),
    a(
        "debug_truncate_bytes",
        &["DATABRICKS_DEBUG_TRUNCATE_BYTES"],
        "",
        false,
        true,
        Int,
    ),
    a(
        "debug_headers",
        &["DATABRICKS_DEBUG_HEADERS"],
        "",
        false,
        true,
        Bool,
    ),
    a(
        "rate_limit",
        &["DATABRICKS_RATE_LIMIT"],
        "",
        false,
        true,
        Int,
    ),
    a("retry_timeout_seconds", &[], "", false, true, Int),
    a("cloud", &["DATABRICKS_CLOUD"], "", false, true, Str),
    a(
        "audience",
        &["DATABRICKS_TOKEN_AUDIENCE"],
        "",
        false,
        true,
        Str,
    ),
    a(
        "discovery_url",
        &["DATABRICKS_DISCOVERY_URL"],
        "",
        false,
        true,
        Str,
    ),
];

/// Where an attribute's value came from (`Source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Source {
    #[default]
    Dynamic,
    Env,
    File,
}

/// `config.Config`: every attribute as its Go `%v` text ("" = zero value).
#[derive(Debug, Clone)]
pub struct Config {
    vals: Vec<String>,
    sources: Vec<Source>,
    /// `resolvedHostType` from host metadata ("" unknown).
    pub resolved_host_type: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            vals: vec![String::new(); ATTRS.len()],
            sources: vec![Source::Dynamic; ATTRS.len()],
            resolved_host_type: String::new(),
        }
    }
}

fn idx(name: &str) -> usize {
    ATTRS.iter().position(|a| a.name == name).unwrap_or(0)
}

/// `strconv.ParseBool`.
fn parse_bool(v: &str) -> Result<bool, String> {
    match v {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(format!(
            "strconv.ParseBool: parsing {}: invalid syntax",
            crate::goutil::go_quote(v)
        )),
    }
}

/// `strconv.Atoi` (64-bit int).
fn atoi(v: &str) -> Result<i64, String> {
    crate::goutil::atoi(v).map_err(|e| e.to_string())
}

impl Config {
    pub fn get(&self, name: &str) -> &str {
        &self.vals[idx(name)]
    }

    pub fn set(&mut self, name: &str, v: &str) {
        let i = idx(name);
        self.vals[i] = v.to_string();
    }

    pub fn is_zero(&self, i: usize) -> bool {
        self.vals[i].is_empty()
    }

    pub fn source(&self, name: &str) -> Source {
        self.sources[idx(name)]
    }

    pub fn bool(&self, name: &str) -> bool {
        self.get(name) == "true"
    }

    pub fn int(&self, name: &str) -> i64 {
        self.get(name).parse().unwrap_or(0)
    }

    pub fn scopes(&self) -> Vec<String> {
        let s = self.get("scopes");
        if s.is_empty() {
            Vec::new()
        } else {
            s.split(',').map(String::from).collect()
        }
    }

    /// `GetScopes`.
    pub fn get_scopes(&self) -> Vec<String> {
        let s = self.scopes();
        if s.is_empty() {
            vec!["all-apis".into()]
        } else {
            s
        }
    }

    /// `ConfigAttribute.SetS`.
    fn set_s(&mut self, i: usize, v: &str) -> Result<(), String> {
        let val = match ATTRS[i].kind {
            Str => v.to_string(),
            Bool => {
                if parse_bool(v)? {
                    "true".into()
                } else {
                    String::new()
                }
            }
            Int => {
                let n = atoi(v)?;
                if n == 0 { String::new() } else { n.to_string() }
            }
            Slice => v
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(","),
        };
        self.vals[i] = val;
        Ok(())
    }

    /// `attributes.Configure` (the environment loader).
    pub fn load_env(&mut self, env: &dyn Env) -> Result<(), String> {
        for (i, at) in ATTRS.iter().enumerate() {
            if !self.is_zero(i) {
                continue;
            }
            let Some(v) = at
                .env
                .iter()
                .filter_map(|k| env.getenv(k))
                .find(|v| !v.is_empty())
            else {
                continue;
            };
            let r = self.set_s(i, &v);
            self.sources[i] = Source::Env;
            r?;
        }
        Ok(())
    }

    fn resolve_from_map(&mut self, m: &[(String, String)]) -> Result<(), String> {
        for (i, at) in ATTRS.iter().enumerate() {
            if !self.is_zero(i) {
                continue;
            }
            let Some((_, v)) = m.iter().find(|(k, _)| k == at.name) else {
                continue;
            };
            if v.is_empty() {
                continue;
            }
            self.set_s(i, v)?;
            self.sources[i] = Source::File;
        }
        Ok(())
    }

    fn any_auth(&self) -> bool {
        ATTRS
            .iter()
            .enumerate()
            .any(|(i, at)| !at.auth.is_empty() && !self.is_zero(i))
    }

    /// `configFileLoader.Configure`. `Err(Ok(text))` is a Go error (`Err(Err(_))` is not
    /// produced).
    pub fn load_file(&mut self, env: &dyn Env) -> Result<(), Result<String, String>> {
        if self.get("profile").is_empty()
            && (self.any_auth()
                || !self.get("host").is_empty()
                || !self.get("azure_workspace_resource_id").is_empty())
        {
            return Ok(());
        }
        let mut path = self.get("config_file").to_string();
        if path.is_empty() {
            path = "~/.databrickscfg".into();
        }
        if let Some(rest) = path.strip_prefix('~') {
            let home = home_dir(env).map_err(Ok)?;
            path = format!("{home}{rest}");
        }
        let data = match env.read_file(&path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            // os.Open succeeds on a directory; ini's BOM check fails reading it.
            Err(e) if e.raw_os_error() == Some(21) && cfg!(unix) => {
                let t = gosys::oserror::path_error_any("read", &path, &e).unwrap_or_else(|t| t);
                return Err(Ok(format!("cannot parse config file: BOM: {t}")));
            }
            Err(e) => {
                let t = gosys::oserror::path_error_any("open", &path, &e).unwrap_or_else(|t| t);
                return Err(Ok(format!("cannot parse config file: {t}")));
            }
        };
        let file =
            ini_parse(&data).map_err(|e| e.map(|t| format!("cannot parse config file: {t}")))?;
        let requested = self.get("profile").to_string();
        let (profile, fallback) = if !requested.is_empty() {
            if requested == "__settings__" {
                return Err(Ok(format!(
                    "{path}: __settings__ is a reserved section name and cannot be used as a profile"
                )));
            }
            (requested, false)
        } else {
            let d = file
                .section("__settings__")
                .and_then(|s| s.iter().find(|(k, _)| k == "default_profile"))
                .map(|(_, v)| ini_transform_value(&file, "__settings__", "default_profile", v))
                .map(|v| v.trim().to_string())
                .unwrap_or_default();
            if d == "__settings__" {
                return Err(Ok(format!(
                    "{path}: __settings__ is a reserved section name and cannot be used as a profile"
                )));
            }
            if d.is_empty() {
                ("DEFAULT".to_string(), true)
            } else {
                (d, false)
            }
        };
        let keys = file.section(&profile).cloned().unwrap_or_default();
        if keys.is_empty() {
            if fallback {
                return Ok(());
            }
            return Err(Ok(format!("{path} has no {profile} profile configured")));
        }
        self.resolve_from_map(&keys)
            .map_err(|e| Ok(format!("{path} {profile} profile: {e}")))?;
        self.set("profile", &profile);
        Ok(())
    }

    /// `attributes.Validate`.
    pub fn validate(&self) -> Result<(), String> {
        let mut names: Vec<&str> = Vec::new();
        for (i, at) in ATTRS.iter().enumerate() {
            if self.is_zero(i) || at.auth.is_empty() {
                continue;
            }
            if !names.contains(&at.auth) {
                names.push(at.auth);
            }
        }
        if names.len() <= 1 || !self.get("auth_type").is_empty() {
            return Ok(());
        }
        names.sort_unstable();
        Err(format!(
            "more than one authorization method configured: {}",
            names.join(" and ")
        ))
    }

    /// `attributes.DebugString`.
    pub fn debug_string(&self, env: &dyn Env) -> String {
        let mut used = Vec::new();
        let mut envs = Vec::new();
        for (i, at) in ATTRS.iter().enumerate() {
            if self.is_zero(i) || at.internal {
                continue;
            }
            let v = if at.sensitive {
                "***".to_string()
            } else {
                self.vals[i].clone()
            };
            used.push(format!("{}={v}", at.name));
            for e in at.env {
                if env.getenv(e).is_some_and(|v| !v.is_empty()) {
                    envs.push(*e);
                }
            }
        }
        let mut buf = Vec::new();
        if !used.is_empty() {
            buf.push(format!("Config: {}", used.join(", ")));
        }
        if !envs.is_empty() {
            buf.push(format!("Env: {}", envs.join(", ")));
        }
        buf.join(". ")
    }

    /// `wrapDebug`.
    pub fn wrap_debug(&self, env: &dyn Env, err: String) -> String {
        let d = self.debug_string(env);
        if d.is_empty() {
            err
        } else {
            format!("{err}. {d}")
        }
    }

    /// `CanonicalHostName` (after `fixHostIfNeeded`, which `NewWorkspaceClient` has run).
    pub fn host(&self) -> &str {
        self.get("host")
    }

    /// `Environment()` (the host is always set for tbls).
    pub fn environment(&self) -> &'static DbEnv {
        env_for_hostname(self.host())
    }

    /// `IsAzure`.
    pub fn is_azure(&self) -> bool {
        if !self.get("azure_workspace_resource_id").is_empty() {
            return true;
        }
        let c = self.get("cloud");
        if !c.is_empty() {
            return c == "Azure";
        }
        self.environment().cloud == "Azure"
    }

    /// `IsGcp`.
    pub fn is_gcp(&self) -> bool {
        let c = self.get("cloud");
        if !c.is_empty() {
            return c == "GCP";
        }
        self.environment().cloud == "GCP"
    }

    /// `HostType()`: `WORKSPACE_HOST`, `ACCOUNT_HOST` or `UNIFIED_HOST`.
    pub fn host_type(&self) -> &str {
        if !self.resolved_host_type.is_empty() {
            return &self.resolved_host_type;
        }
        let h = self.host();
        let h = if !h.is_empty() && !h.contains("://") {
            format!("https://{h}")
        } else {
            h.to_string()
        };
        if h.starts_with("https://accounts.") || h.starts_with("https://accounts-dod.") {
            "ACCOUNT_HOST"
        } else {
            "WORKSPACE_HOST"
        }
    }
}

/// `os.UserHomeDir`.
pub fn home_dir(env: &dyn Env) -> Result<String, String> {
    let (var, name) = if cfg!(windows) {
        ("USERPROFILE", "%userprofile%")
    } else {
        ("HOME", "$HOME")
    };
    match env.getenv(var).filter(|v| !v.is_empty()) {
        Some(h) => Ok(h),
        None => Err(format!("cannot find homedir: {name} is not defined")),
    }
}

/// `environment.DatabricksEnvironment`.
#[derive(Debug)]
pub struct DbEnv {
    pub cloud: &'static str,
    pub dns_zone: &'static str,
    pub azure_application_id: &'static str,
    /// (service management, resource manager, active directory) endpoints.
    pub azure: Option<(&'static str, &'static str, &'static str)>,
}

const AZ_PUBLIC: (&str, &str, &str) = (
    "https://management.core.windows.net/",
    "https://management.azure.com/",
    "https://login.microsoftonline.com/",
);
const AZ_GOV: (&str, &str, &str) = (
    "https://management.core.usgovcloudapi.net/",
    "https://management.usgovcloudapi.net/",
    "https://login.microsoftonline.us/",
);
const AZ_CN: (&str, &str, &str) = (
    "https://management.core.chinacloudapi.cn/",
    "https://management.chinacloudapi.cn/",
    "https://login.chinacloudapi.cn/",
);

const fn de(
    cloud: &'static str,
    dns_zone: &'static str,
    app: &'static str,
    azure: Option<(&'static str, &'static str, &'static str)>,
) -> DbEnv {
    DbEnv {
        cloud,
        dns_zone,
        azure_application_id: app,
        azure,
    }
}

static DEFAULT_ENV: DbEnv = de("AWS", ".cloud.databricks.com", "", None);
static ENVS: [DbEnv; 12] = [
    de("AWS", ".dev.databricks.com", "", None),
    de("AWS", ".staging.cloud.databricks.com", "", None),
    de("AWS", ".cloud.databricks.us", "", None),
    de("AWS", ".cloud.databricks.com", "", None),
    de(
        "Azure",
        ".dev.azuredatabricks.net",
        "62a912ac-b58e-4c1d-89ea-b2dbfc7358fc",
        Some(AZ_PUBLIC),
    ),
    de(
        "Azure",
        ".staging.azuredatabricks.net",
        "4a67d088-db5c-48f1-9ff2-0aace800ae68",
        Some(AZ_PUBLIC),
    ),
    de(
        "Azure",
        ".azuredatabricks.net",
        "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d",
        Some(AZ_PUBLIC),
    ),
    de(
        "Azure",
        ".databricks.azure.us",
        "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d",
        Some(AZ_GOV),
    ),
    de(
        "Azure",
        ".databricks.azure.cn",
        "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d",
        Some(AZ_CN),
    ),
    de("GCP", ".dev.gcp.databricks.com", "", None),
    de("GCP", ".staging.gcp.databricks.com", "", None),
    de("GCP", ".gcp.databricks.com", "", None),
];

/// `environment.GetEnvironmentForHostname`.
pub fn env_for_hostname(h: &str) -> &'static DbEnv {
    ENVS.iter()
        .find(|e| h.ends_with(e.dns_zone))
        .unwrap_or(&DEFAULT_ENV)
}

impl DbEnv {
    pub fn aad_endpoint(&self) -> &'static str {
        self.azure.map(|a| a.2).unwrap_or("")
    }
    pub fn arm_endpoint(&self) -> &'static str {
        self.azure.map(|a| a.1).unwrap_or("")
    }
    pub fn management_endpoint(&self) -> &'static str {
        self.azure.map(|a| a.0).unwrap_or("")
    }
}

/// A parsed ini file: sections in order with their keys (`KeysHash`, last value wins).
#[derive(Debug, Default)]
pub struct IniFile {
    pub sections: Vec<(String, Vec<(String, String)>)>,
}

impl IniFile {
    pub fn section(&self, name: &str) -> Option<&Vec<(String, String)>> {
        let name = if name.is_empty() { "DEFAULT" } else { name };
        self.sections
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, k)| k)
    }

    fn section_mut(&mut self, name: &str) -> &mut Vec<(String, String)> {
        if let Some(i) = self.sections.iter().position(|(n, _)| n == name) {
            return &mut self.sections[i].1;
        }
        self.sections.push((name.to_string(), Vec::new()));
        let n = self.sections.len() - 1;
        &mut self.sections[n].1
    }
}

/// A line reader with `bufio.Reader.ReadBytes('\n')` semantics.
struct Lines<'a> {
    data: &'a [u8],
    pos: usize,
    eof: bool,
}

impl Lines<'_> {
    fn read(&mut self) -> String {
        let rest = &self.data[self.pos..];
        let (line, n) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (&rest[..=i], i + 1),
            None => {
                self.eof = true;
                (rest, rest.len())
            }
        };
        self.pos += n;
        String::from_utf8_lossy(line).into_owned()
    }
}

fn is_space(c: char) -> bool {
    c.is_whitespace()
}

/// gopkg.in/ini.v1 `Key.transformValue` (`Key.String()`): `%(name)s` replaced by the key
/// `name` of the same section (or of DEFAULT when absent there or naming the key itself),
/// at most 99 times; an unknown name stops the replacement.
fn ini_transform_value(file: &IniFile, section: &str, key: &str, val: &str) -> String {
    let mut val = val.to_string();
    if !val.contains('%') {
        return val;
    }
    for _ in 0..99 {
        // varPattern `%\(([^)]+)\)s`, leftmost.
        let Some(vr) = find_var(&val) else {
            break;
        };
        let name = &vr[2..vr.len() - 2];
        let own = file
            .section(section)
            .and_then(|s| s.iter().find(|(k, _)| k == name))
            .filter(|_| name != key);
        let found = own.or_else(|| {
            file.section("DEFAULT")
                .and_then(|s| s.iter().find(|(k, _)| k == name))
        });
        let Some((_, v)) = found else {
            break;
        };
        val = val.replace(&vr, v);
    }
    val
}

fn find_var(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'%' && b[i + 1] == b'(' {
            let mut j = i + 2;
            while j < b.len() && b[j] != b')' {
                j += 1;
            }
            if j > i + 2 && j + 1 < b.len() && b[j] == b')' && b[j + 1] == b's' {
                return Some(s[i..j + 2].to_string());
            }
        }
        i += 1;
    }
    None
}

/// gopkg.in/ini.v1 `File.parse` with `LoadOptions{SpaceBeforeInlineComment: true}`.
/// `Err(Ok(text))` is the Go error (`Err(Err(_))` is not returned).
pub fn ini_parse(data: &[u8]) -> Result<IniFile, Result<String, String>> {
    let mut data = data;
    // BOM
    if data.len() >= 2 && ((data[0] == 254 && data[1] == 255) || (data[0] == 255 && data[1] == 254))
    {
        data = &data[2..];
    } else if data.len() >= 3 && data[0] == 239 && data[1] == 187 && data[2] == 191 {
        data = &data[3..];
    }
    // Go reads the bytes as they are; invalid UTF-8 is carried as ADR-018 escapes.
    let owned;
    if std::str::from_utf8(data).is_err() {
        owned = schema_rs::gostr::from_go_bytes(data)
            .into_owned()
            .into_bytes();
        data = &owned;
    }
    let mut f = IniFile::default();
    f.section_mut("DEFAULT");
    let mut section = "DEFAULT".to_string();
    let mut count = 1;
    let mut r = Lines {
        data,
        pos: 0,
        eof: false,
    };
    while !r.eof {
        let raw = r.read();
        let line = raw.trim_start_matches(is_space).to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            let Some(close) = line.rfind(']') else {
                return Err(Ok(format!("unclosed section: {line}")));
            };
            let name = &line[1..close];
            if name.is_empty() {
                return Err(Ok("empty section name".into()));
            }
            section = name.to_string();
            f.section_mut(&section);
            count = 1;
            continue;
        }
        let (mut kname, offset) = read_key_name(&line).map_err(Ok)?;
        if kname == "-" {
            kname = format!("#{count}");
            count += 1;
        }
        let value = read_value(&line[offset..], &mut r).map_err(Ok)?;
        if kname.is_empty() {
            return Err(Ok("error creating new key: empty key name".into()));
        }
        let keys = f.section_mut(&section);
        match keys.iter_mut().find(|(k, _)| *k == kname) {
            Some(e) => e.1 = value,
            None => keys.push((kname, value)),
        }
    }
    Ok(f)
}

fn read_key_name(line: &str) -> Result<(String, usize), String> {
    let delims: &[char] = &['=', ':'];
    let quote = if line.starts_with('"') {
        if line.len() > 6 && line.starts_with("\"\"\"") {
            "\"\"\""
        } else {
            "\""
        }
    } else if line.starts_with('`') {
        "`"
    } else {
        ""
    };
    if !quote.is_empty() {
        let start = quote.len();
        let Some(pos) = line[start..].find(quote) else {
            return Err(format!("missing closing key quote: {line}"));
        };
        let pos = pos + start;
        let Some(i) = line[pos + start..].find(delims) else {
            return Err(format!("key-value delimiter not found: {line}"));
        };
        let end = pos + i;
        return Ok((line[start..pos].trim().to_string(), end + start + 1));
    }
    match line.find(delims) {
        None => Err(format!("key-value delimiter not found: {line}")),
        Some(0) => Err(format!("empty key name: {line}")),
        Some(i) => Ok((line[..i].trim().to_string(), i + 1)),
    }
}

fn has_surrounded_quote(s: &str, q: u8) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && b[0] == q
        && b[b.len() - 1] == q
        && b[1..].iter().position(|&c| c == q) == Some(b.len() - 2)
}

fn read_value(input: &str, r: &mut Lines<'_>) -> Result<String, String> {
    let line = input.trim_start_matches(is_space);
    if line.is_empty() {
        return Ok(String::new());
    }
    let quote = if line.len() > 3 && line.starts_with("\"\"\"") {
        "\"\"\""
    } else if line.starts_with('`') {
        "`"
    } else {
        ""
    };
    if !quote.is_empty() {
        let start = quote.len();
        return match line[start..].rfind(quote) {
            Some(pos) => Ok(line[start..pos + start].to_string()),
            None => {
                // readMultilines
                let mut val = line[start..].to_string();
                loop {
                    let next = r.read();
                    if let Some(pos) = next.rfind(quote) {
                        val.push_str(&next[..pos]);
                        break;
                    }
                    val.push_str(&next);
                    if r.eof {
                        return Err(format!(
                            "missing closing key quote from {} to {}",
                            crate::goutil::go_quote(line),
                            crate::goutil::go_quote(&next)
                        ));
                    }
                }
                Ok(val)
            }
        };
    }
    let mut line = line.trim().to_string();
    if line.ends_with('\\') {
        // readContinuationLines
        let mut val = line[..line.len() - 1].to_string();
        loop {
            let next = r.read();
            let next = next.trim();
            if next.is_empty() {
                break;
            }
            val.push_str(next);
            if !val.ends_with('\\') {
                break;
            }
            val.pop();
        }
        return Ok(val);
    }
    let i = line.find(" #").or_else(|| line.find(" ;"));
    if let Some(i) = i {
        line = line[..i].trim().to_string();
    }
    if has_surrounded_quote(&line, b'\'') || has_surrounded_quote(&line, b'"') {
        line = line[1..line.len() - 1].to_string();
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ini_basics() {
        let f = ini_parse(
            b"host = h\n[p1]\ntoken = abc #c\nx: 'q' \n`k=1`= v\n[p1]\ntoken=z\n- = a\n- = b\n",
        )
        .unwrap();
        assert_eq!(
            f.section("DEFAULT").unwrap(),
            &vec![("host".into(), "h".into())]
        );
        let p = f.section("p1").unwrap();
        assert_eq!(p[0], ("token".into(), "z".into()));
        assert_eq!(p[1], ("x".into(), "q".into()));
        assert_eq!(p[2], ("k=1".into(), "v".into()));
        assert_eq!(p[3], ("#1".into(), "a".into()));
        assert_eq!(
            ini_parse(b"[a\n").unwrap_err(),
            Ok("unclosed section: [a\n".into())
        );
        assert_eq!(
            ini_parse(b"[a]\nfoo\n").unwrap_err(),
            Ok("key-value delimiter not found: foo\n".into())
        );
    }
}
