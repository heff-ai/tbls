//! The part of aws-sdk-go-v2's `config.LoadDefaultConfig(ctx, config.WithRegion(region))` plus
//! `cfg.BaseEndpoint = AWS_ENDPOINT_URL` that the port reproduces: static credentials from the
//! environment and an `http://` endpoint from `AWS_ENDPOINT_URL`, with every other input that
//! could change what Go does (profiles, shared config keys beyond a harmless set, FIPS/dual
//! stack, endpoint discovery, service-specific endpoints, retry and checksum settings, ...)
//! answered with [`Error::Unsupported`].

use std::path::PathBuf;

use schema_rs::{Error, Result};

use crate::http::Endpoint;
use crate::sigv4::Credentials;

/// Environment lookups as Go sees them after `datasource.setEnvAWSCredentials`: the `aws_*`
/// DSN parameter that Go `os.Setenv`s, then the process environment.
#[derive(Debug, Clone, Default)]
pub struct Env {
    overlay: Vec<(String, String)>,
    base: Option<Vec<(String, String)>>,
}

impl Env {
    /// The process environment with `overlay` set on top (datasource-rs
    /// `Analysis::Dynamodb::env`).
    pub fn process(overlay: &[(String, String)]) -> Env {
        Env {
            overlay: overlay.to_vec(),
            base: None,
        }
    }

    /// A given environment (`base`, e.g. a child process's) with `overlay` set on top.
    pub fn with_base(base: Vec<(String, String)>, overlay: &[(String, String)]) -> Env {
        Env {
            overlay: overlay.to_vec(),
            base: Some(base),
        }
    }

    /// A fixed environment (tests).
    pub fn fixed(vars: &[(&str, &str)]) -> Env {
        Env {
            overlay: Vec::new(),
            base: Some(
                vars.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ),
        }
    }

    /// `os.LookupEnv`.
    pub fn lookup(&self, key: &str) -> Option<String> {
        if let Some((_, v)) = self.overlay.iter().rev().find(|(k, _)| k == key) {
            return Some(v.clone());
        }
        match &self.base {
            Some(b) => b
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone()),
            None => std::env::var_os(key).map(|v| v.to_string_lossy().into_owned()),
        }
    }

    /// `os.Getenv`.
    pub fn get(&self, key: &str) -> String {
        self.lookup(key).unwrap_or_default()
    }
}

/// Everything the port needs to call DynamoDB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub region: String,
    pub endpoint: Endpoint,
    pub credentials: Credentials,
}

/// Environment variables aws-sdk-go-v2's `NewEnvConfig` reads (config v1.33.18) that cannot
/// change the requests or the outcome of this port's path (static environment credentials, a
/// custom endpoint, an explicit region). Any other variable of `GO_ENV_VARS` that is set makes
/// the configuration Unsupported.
const HARMLESS_ENV: &[&str] = &[
    "AWS_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_ACCOUNT_ID",
    "AWS_CA_BUNDLE", // checked separately
    "AWS_CONFIG_FILE",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_DEFAULT_REGION",
    "AWS_ENDPOINT_URL",
    "AWS_REGION",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SECRET_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
];

/// Every variable `env_config.go` of aws-sdk-go-v2 config v1.33.18 reads.
const GO_ENV_VARS: &[&str] = &[
    "AWS_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_ACCOUNT_ID",
    "AWS_ACCOUNT_ID_ENDPOINT_MODE",
    "AWS_AUTH_SCHEME_PREFERENCE",
    "AWS_CA_BUNDLE",
    "AWS_CONFIG_FILE",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_DEFAULTS_MODE",
    "AWS_DEFAULT_PROFILE",
    "AWS_DEFAULT_REGION",
    "AWS_DISABLE_CLOCK_SKEW_CORRECTION",
    "AWS_DISABLE_REQUEST_COMPRESSION",
    "AWS_EC2_METADATA_DISABLED",
    "AWS_EC2_METADATA_SERVICE_ENDPOINT",
    "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE",
    "AWS_EC2_METADATA_V1_DISABLED",
    "AWS_ENABLE_ENDPOINT_DISCOVERY",
    "AWS_ENDPOINT_URL",
    "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
    "AWS_MAX_ATTEMPTS",
    "AWS_PROFILE",
    "AWS_REGION",
    "AWS_REQUEST_CHECKSUM_CALCULATION",
    "AWS_REQUEST_MIN_COMPRESSION_SIZE_BYTES",
    "AWS_RESPONSE_CHECKSUM_VALIDATION",
    "AWS_RESTRICT_FILE_PERMISSIONS",
    "AWS_RETRY_MODE",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_S3_DISABLE_EXPRESS_SESSION_AUTH",
    "AWS_S3_DISABLE_MULTIREGION_ACCESS_POINTS",
    "AWS_S3_USE_ARN_REGION",
    "AWS_SDK_UA_APP_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SECRET_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_USE_DUALSTACK_ENDPOINT",
    "AWS_USE_FIPS_ENDPOINT",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
];

/// Keys of the `default` profile (shared config and credentials files) that cannot change
/// this port's path: the region is overridden by `WithRegion`, credentials come from the
/// environment first, `s3`/`output`/`cli_*` are for other services or the AWS CLI.
const HARMLESS_PROFILE_KEYS: &[&str] = &[
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "cli_auto_prompt",
    "cli_binary_format",
    "cli_follow_urlparam",
    "cli_history",
    "cli_pager",
    "cli_timestamp_format",
    "output",
    "region",
    "s3",
];

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

/// Resolve the configuration for `dynamodb://<region>` like Go, or say why the port cannot.
pub fn load(region: &str, env: &Env) -> Result<Config> {
    if region.is_empty() {
        return Err(unsupported(
            "an empty region (Go falls back to AWS_REGION and the shared config)",
        ));
    }
    if !region.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(unsupported("a region with unusual characters"));
    }
    for k in GO_ENV_VARS {
        if !HARMLESS_ENV.contains(k) && *k != "AWS_PROFILE" && !env.get(k).is_empty() {
            return Err(unsupported(format!(
                "the environment variable {k} (not ported)"
            )));
        }
    }
    // resolveBaseEndpoint looks these up with os.LookupEnv (set, even empty, counts).
    for k in [
        "AWS_ENDPOINT_URL_DYNAMODB",
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS",
    ] {
        if env.lookup(k).is_some() {
            return Err(unsupported(format!(
                "the environment variable {k} (not ported)"
            )));
        }
    }
    let profile = env.get("AWS_PROFILE");
    if !profile.is_empty() {
        // resolveConfigLoaders: with AWS_PROFILE set the shared config loader is strict.
        if !profile_exists(env, &profile)? {
            return Err(Error::Go(format!(
                "failed to get shared config profile, {profile}"
            )));
        }
        return Err(unsupported("a named shared config profile (AWS_PROFILE)"));
    }
    check_shared_files(env)?;
    check_ca_bundle(env)?;
    // NewEnvConfig: the first non-empty of each list; used when both are set.
    let first = |keys: &[&str]| {
        keys.iter()
            .map(|k| env.get(k))
            .find(|v| !v.is_empty())
            .unwrap_or_default()
    };
    let access_key_id = first(&["AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY"]);
    let secret_access_key = first(&["AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY"]);
    if access_key_id.is_empty() || secret_access_key.is_empty() {
        return Err(unsupported(
            "credentials not in the environment (shared files, SSO, web identity, ECS and IMDS are not ported)",
        ));
    }
    let token = env.get("AWS_SESSION_TOKEN");
    let credentials = Credentials {
        access_key_id,
        secret_access_key,
        session_token: (!token.is_empty()).then_some(token),
    };
    let url = env.get("AWS_ENDPOINT_URL");
    if url.is_empty() {
        return Err(unsupported(
            "no AWS_ENDPOINT_URL: the default endpoint is https://dynamodb.<region>.amazonaws.com (TLS is not ported)",
        ));
    }
    let endpoint = Endpoint::parse(&url)?;
    if !endpoint.is_loopback()
        && (!env.get("HTTP_PROXY").is_empty() || !env.get("http_proxy").is_empty())
    {
        return Err(unsupported(
            "an HTTP proxy from the environment (Go's net/http would use it)",
        ));
    }
    Ok(Config {
        region: region.to_string(),
        endpoint,
        credentials,
    })
}

fn home(env: &Env) -> Result<String> {
    let h = env.get("HOME");
    if h.is_empty() {
        return Err(unsupported("HOME is not set (Go asks the user database)"));
    }
    Ok(h)
}

/// Read a shared file like `ini.OpenFile`; `None` when it cannot be read (Go treats such a
/// file as empty).
fn read_shared(path: &PathBuf) -> Result<Option<String>> {
    match std::fs::read(path) {
        Ok(b) => String::from_utf8(b)
            .map(Some)
            .map_err(|_| unsupported("a shared AWS config file that is not UTF-8")),
        Err(_) => Ok(None),
    }
}

fn shared_paths(env: &Env) -> Result<(PathBuf, PathBuf)> {
    let config_path = match env.get("AWS_CONFIG_FILE") {
        p if !p.is_empty() => PathBuf::from(p),
        _ => PathBuf::from(home(env)?).join(".aws").join("config"),
    };
    let creds_path = match env.get("AWS_SHARED_CREDENTIALS_FILE") {
        p if !p.is_empty() => PathBuf::from(p),
        _ => PathBuf::from(home(env)?).join(".aws").join("credentials"),
    };
    Ok((config_path, creds_path))
}

/// Whether `LoadSharedConfigProfile` finds the profile: a `[profile <p>]` section (or
/// `[default]` for `default`) in the config file, or a `[<p>]` section in the credentials file.
fn profile_exists(env: &Env, profile: &str) -> Result<bool> {
    let (config_path, creds_path) = shared_paths(env)?;
    if let Some(text) = read_shared(&config_path)? {
        let want = format!("profile {profile}");
        if ini::parse(&text)
            .iter()
            .any(|s| s.name == want || (profile == "default" && s.name == "default"))
        {
            return Ok(true);
        }
    }
    if let Some(text) = read_shared(&creds_path)?
        && ini::parse(&text).iter().any(|s| s.name == profile)
    {
        return Ok(true);
    }
    Ok(false)
}

/// The shared config and credentials files must not configure the `default` profile beyond
/// [`HARMLESS_PROFILE_KEYS`], and must not hold partial credentials (Go errors).
fn check_shared_files(env: &Env) -> Result<()> {
    let (config_path, creds_path) = shared_paths(env)?;
    for (path, is_config) in [(config_path, true), (creds_path, false)] {
        let Some(text) = read_shared(&path)? else {
            continue;
        };
        for section in ini::parse(&text) {
            let default = if is_config {
                // processConfigSections renames "profile default" to "default".
                section.name == "default" || section.name == "profile default"
            } else {
                section.name == "default"
            };
            if !default {
                if section.name.eq_ignore_ascii_case("default") {
                    return Err(unsupported(
                        "a shared config profile named like default in another case",
                    ));
                }
                continue;
            }
            for key in &section.keys {
                if !HARMLESS_PROFILE_KEYS.contains(&key.as_str()) {
                    return Err(unsupported(format!(
                        "the shared config key {key:?} of the default profile (not ported)"
                    )));
                }
            }
            let has = |k: &str| section.keys.iter().any(|x| x == k);
            if has("aws_access_key_id") != has("aws_secret_access_key") {
                return Err(unsupported(
                    "partial credentials in a shared file (Go errors)",
                ));
            }
        }
    }
    Ok(())
}

/// `AWS_CA_BUNDLE`: Go reads the file (an error fails `LoadDefaultConfig`) and adds its
/// certificates to the TLS root pool (`AppendCertsFromPEM` must accept at least one). The
/// pool is never used with an `http://` endpoint, so only the failure matters.
fn check_ca_bundle(env: &Env) -> Result<()> {
    let path = env.get("AWS_CA_BUNDLE");
    if path.is_empty() {
        return Ok(());
    }
    let b =
        std::fs::read(&path).map_err(|_| unsupported("an unreadable AWS_CA_BUNDLE (Go fails)"))?;
    if pem_has_certificate(&b) {
        Ok(())
    } else {
        // No block has the shape x509.ParseCertificate needs, so AppendCertsFromPEM fails.
        Err(Error::Go(
            "failed to load custom CA bundle PEM file".to_string(),
        ))
    }
}

/// True when the PEM data holds a `CERTIFICATE` block without headers whose body is base64 of
/// a DER `SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING }` (the shape `x509.ParseCertificate`
/// needs; Go's parser checks more, see README).
pub fn pem_has_certificate(data: &[u8]) -> bool {
    use base64::Engine as _;
    let text = String::from_utf8_lossy(data);
    let mut rest = text.as_ref();
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let Some(end) = after.find("-----END CERTIFICATE-----") else {
            return false;
        };
        let body = &after[..end];
        rest = &after[end..];
        if body.contains(':') {
            continue; // PEM headers: AppendCertsFromPEM skips the block
        }
        let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64)
            && der_certificate_shape(&der)
        {
            return true;
        }
    }
    false
}

/// One DER TLV: (tag, content, rest).
fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&l0, b) = b.split_first()?;
    let (len, b) = if l0 < 0x80 {
        (usize::from(l0), b)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 || b.len() < n {
            return None;
        }
        let len = b[..n].iter().fold(0usize, |a, x| a << 8 | usize::from(*x));
        (len, &b[n..])
    };
    if b.len() < len {
        return None;
    }
    Some((tag, &b[..len], &b[len..]))
}

fn der_certificate_shape(der: &[u8]) -> bool {
    let Some((0x30, cert, rest)) = der_tlv(der) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    let Some((0x30, _, r)) = der_tlv(cert) else {
        return false;
    };
    let Some((0x30, _, r)) = der_tlv(r) else {
        return false;
    };
    matches!(der_tlv(r), Some((0x03, _, [])))
}

/// A port of aws-sdk-go-v2 `config/internal/ini` (tokenize + parse), keeping only the section
/// names and the property keys of each section (keys are lower-cased; sub-properties under a
/// key with an empty value belong to that key, other sub-properties become properties).
pub mod ini {
    /// One section: its name and its keys in order of first appearance.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Section {
        pub name: String,
        pub keys: Vec<String>,
    }

    fn is_line_space(c: char) -> bool {
        c == ' ' || c == '\t'
    }

    fn trim_profile_comment(s: &str) -> &str {
        let s = s.split('#').next().unwrap_or_default();
        s.split(';').next().unwrap_or_default()
    }

    fn trim_property_comment(s: &str) -> &str {
        let mut r = s;
        for sep in [" #", " ;", "\t#", "\t;"] {
            if let Some(i) = r.find(sep) {
                r = &r[..i];
            }
        }
        r
    }

    fn split_property(s: &str) -> Option<(String, String)> {
        let eq = s.find('=');
        let colon = s.find(':');
        let sep = match (eq, colon) {
            (None, _) => ':',
            (Some(e), Some(c)) if c < e => ':',
            _ => '=',
        };
        let (k, v) = s.split_once(sep)?;
        Some((k.trim().to_string(), v.trim().to_string()))
    }

    fn split_profile(s: &str) -> (String, String) {
        let mut first = 0;
        for (i, c) in s.char_indices() {
            if is_line_space(c) {
                if first == 0 {
                    first = i;
                }
            } else if first != 0 {
                return (s[..first].to_string(), s[i..].to_string());
            }
        }
        if first == 0 {
            return (String::new(), s.to_string());
        }
        (String::new(), String::new())
    }

    fn unquote(s: &str) -> &str {
        let q = |c: char| s.len() >= 2 && s.starts_with(c) && s.ends_with(c);
        if q('\'') || q('"') {
            &s[1..s.len() - 1]
        } else {
            s
        }
    }

    enum Token {
        Profile(String),
        Property(String, String),
        SubProperty(String, String),
        Continuation,
    }

    fn tokenize(text: &str) -> Vec<Token> {
        let mut out = Vec::new();
        for line in text.split('\n') {
            let trimmed_left = line.trim_start_matches([' ', '\t']);
            if line.trim().is_empty()
                || trimmed_left.starts_with('#')
                || trimmed_left.starts_with(';')
            {
                continue;
            }
            // asProfile
            let p = trim_profile_comment(line).trim();
            if p.len() >= 2 && p.starts_with('[') && p.ends_with(']') {
                let (typ, name) = split_profile(p[1..p.len() - 1].trim());
                out.push(Token::Profile(if typ.is_empty() {
                    name
                } else {
                    format!("{typ} {name}")
                }));
                continue;
            }
            let first_space = line.chars().next().is_some_and(is_line_space);
            if !first_space {
                // asProperty
                let t = trim_property_comment(line).trim_end_matches([' ', '\t']);
                if let Some((k, v)) = split_property(t) {
                    out.push(Token::Property(k.to_lowercase(), unquote(&v).to_string()));
                }
                continue; // unrecognized lines are ignored
            }
            // asSubProperty, else asContinuation
            match split_property(trimmed_left) {
                Some((k, v)) => out.push(Token::SubProperty(
                    k.to_lowercase(),
                    unquote(&v).to_string(),
                )),
                None => out.push(Token::Continuation),
            }
        }
        out
    }

    /// Sections in order of first appearance (repeated headers merge).
    pub fn parse(text: &str) -> Vec<Section> {
        let mut sections: Vec<Section> = Vec::new();
        let mut current: Option<usize> = None;
        let mut ckey = String::new();
        // Value of the current key is "non-empty string" (sub-properties get promoted).
        let mut ckey_has_str = false;
        for tok in tokenize(text) {
            match tok {
                Token::Profile(name) => {
                    ckey.clear();
                    ckey_has_str = false;
                    current = Some(match sections.iter().position(|s| s.name == name) {
                        Some(i) => i,
                        None => {
                            sections.push(Section {
                                name,
                                keys: Vec::new(),
                            });
                            sections.len() - 1
                        }
                    });
                }
                Token::Property(k, v) => {
                    let Some(i) = current else { continue };
                    add_key(&mut sections[i], &k);
                    ckey = k;
                    ckey_has_str = !v.is_empty();
                }
                Token::SubProperty(k, v) => {
                    let Some(i) = current else { continue };
                    if ckey.is_empty() || ckey_has_str {
                        // Orphaned sub-property: promoted to a normal property.
                        add_key(&mut sections[i], &k);
                        ckey = k;
                        ckey_has_str = !v.is_empty();
                    }
                    // else: nested under ckey (a map value); the key set is unchanged.
                }
                Token::Continuation => {}
            }
        }
        sections
    }

    fn add_key(s: &mut Section, k: &str) {
        if !s.keys.iter().any(|x| x == k) {
            s.keys.push(k.to_string());
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn sections_and_keys() {
            let text = "[default]\ns3 =\n  payload_signing_enabled = false\nregion = us-east-1 # c\n\n# comment\n[profile dev]\nendpoint_url=http://x\n[ default ] ; c\n  orphan = 1\noutput:json\n";
            let got = parse(text);
            assert_eq!(
                got,
                vec![
                    Section {
                        name: "default".into(),
                        keys: vec![
                            "s3".into(),
                            "region".into(),
                            "orphan".into(),
                            "output".into()
                        ]
                    },
                    Section {
                        name: "profile dev".into(),
                        keys: vec!["endpoint_url".into()]
                    },
                ]
            );
        }

        #[test]
        fn promoted_subproperty() {
            let got = parse("[default]\nregion = x\n  endpoint_url = http://y\n");
            assert_eq!(
                got[0].keys,
                vec!["region".to_string(), "endpoint_url".to_string()]
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Vec<(&'static str, &'static str)> {
        vec![
            ("HOME", "/nonexistent-home-for-tests"),
            ("AWS_ACCESS_KEY_ID", "dummy"),
            ("AWS_SECRET_ACCESS_KEY", "dummy"),
            ("AWS_ENDPOINT_URL", "http://localhost:18000"),
        ]
    }

    #[test]
    fn env_credentials_and_endpoint() {
        let c = load("ap-northeast-1", &Env::fixed(&base())).unwrap();
        assert_eq!(c.credentials.access_key_id, "dummy");
        assert_eq!(c.credentials.session_token, None);
        assert_eq!(c.endpoint.port, 18000);
        let mut v = base();
        v[1] = ("AWS_ACCESS_KEY_ID", "");
        v.push(("AWS_ACCESS_KEY", "alt"));
        v.push(("AWS_SESSION_TOKEN", "tok"));
        let c = load("r", &Env::fixed(&v)).unwrap();
        assert_eq!(c.credentials.access_key_id, "alt");
        assert_eq!(c.credentials.session_token.as_deref(), Some("tok"));
    }

    #[test]
    fn unsupported_configurations() {
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut v = base();
            v.extend_from_slice(extra);
            load("ap-northeast-1", &Env::fixed(&v))
        };
        assert_eq!(
            with(&[("AWS_PROFILE", "dev")]),
            Err(Error::Go(
                "failed to get shared config profile, dev".to_string()
            ))
        );
        for extra in [
            &[("AWS_DEFAULT_PROFILE", "dev")][..],
            &[("AWS_USE_FIPS_ENDPOINT", "true")],
            &[("AWS_ENDPOINT_URL_DYNAMODB", "")],
            &[("AWS_ENDPOINT_URL", "")],
            &[(
                "AWS_ENDPOINT_URL",
                "https://dynamodb.ap-northeast-1.amazonaws.com",
            )],
            &[("AWS_SECRET_ACCESS_KEY", "")],
            &[
                ("AWS_ENDPOINT_URL", "http://10.1.2.3:8000"),
                ("HTTP_PROXY", "http://p:3128"),
            ],
            &[("AWS_CA_BUNDLE", "/nonexistent/bundle.pem")],
            &[("HOME", "")],
        ] {
            assert!(
                matches!(with(extra), Err(Error::Unsupported(_))),
                "{extra:?}"
            );
        }
        assert!(matches!(
            load("", &Env::fixed(&base())),
            Err(Error::Unsupported(_))
        ));
        // A loopback endpoint is never proxied.
        assert!(with(&[("HTTP_PROXY", "http://p:3128")]).is_ok());
    }

    #[test]
    fn shared_files() {
        let dir =
            std::env::temp_dir().join(format!("drivers-dynamo-rs-cfg-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfg = dir.join("config");
        let creds = dir.join("credentials");
        let run = |config: &str, credentials: &str| {
            std::fs::write(&cfg, config).unwrap();
            std::fs::write(&creds, credentials).unwrap();
            let mut v = base();
            let c = cfg.to_string_lossy().into_owned();
            let k = creds.to_string_lossy().into_owned();
            let c: &'static str = Box::leak(c.into_boxed_str());
            let k: &'static str = Box::leak(k.into_boxed_str());
            v.push(("AWS_CONFIG_FILE", c));
            v.push(("AWS_SHARED_CREDENTIALS_FILE", k));
            load("ap-northeast-1", &Env::fixed(&v))
        };
        assert!(run("[default]\ns3 =\n  payload_signing_enabled = false\n", "").is_ok());
        assert!(
            run(
                "[default]\nregion = x\n[profile other]\nrole_arn = y\n",
                "[default]\naws_access_key_id = a\naws_secret_access_key = b\n"
            )
            .is_ok()
        );
        assert!(run("[default]\nendpoint_url = http://x\n", "").is_err());
        assert!(run("[profile default]\nservices = s\n", "").is_err());
        assert!(run("[default]\nregion = x\n  use_fips_endpoint = true\n", "").is_err());
        assert!(run("", "[default]\naws_access_key_id = a\n").is_err());
        assert!(run("", "[default]\ncredential_process = x\n").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pem_shapes() {
        // A minimal DER shape: SEQUENCE { SEQUENCE {}, SEQUENCE {}, BIT STRING { 0 } }.
        let der = [0x30, 0x08, 0x30, 0x00, 0x30, 0x00, 0x03, 0x02, 0x00, 0x00];
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
        assert!(pem_has_certificate(pem.as_bytes()));
        assert!(!pem_has_certificate(
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        ));
        assert!(!pem_has_certificate(b"not a pem"));
        let real = std::fs::read("/etc/ssl/certs/ca-certificates.crt").unwrap_or_default();
        if !real.is_empty() {
            assert!(pem_has_certificate(&real));
        }
    }
}
