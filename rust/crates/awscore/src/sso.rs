//! IAM Identity Center (SSO) credentials: `credentials/ssocreds` (v1.21.0) — the cached
//! token file (`~/.aws/sso/cache/<sha1>.json`), the `sso-session` token provider with its
//! refresh through SSO OIDC `CreateToken` (and the rewrite of the cache file), legacy
//! profiles, and SSO `GetRoleCredentials` (restJson1).

use std::io::Write as _;

use gcpauth::gojson::{self, Kind, Node};

use crate::awscfg::{CredSpec, Credentials};
use crate::client::{Client, OpError, OpRequest, OpResponse, OpResult, Svc};
use crate::creds::client_for;
use crate::goerr::GoError;
use crate::rt::{Runtime, SECOND};
use crate::schema;
use crate::sjson::{self, Val};

pub struct SsoProvider {
    sso: Box<Client>,
    oidc: Option<Box<Client>>,
    account_id: String,
    role_name: String,
    start_url: String,
    cached_token_filepath: String,
    sources: Vec<&'static str>,
    home_ok: bool,
}

fn failed<T>(m: impl Into<String>) -> OpResult<T> {
    Err(crate::client::failure(m))
}

fn go<T>(t: impl Into<String>) -> OpResult<T> {
    Err(OpError::Go(GoError::text(t)))
}

fn prefix(e: OpError, p: &str) -> OpError {
    match e {
        OpError::Go(g) => OpError::Go(g.prefix(p)),
        u => u,
    }
}

/// The token file (`token`): known fields and the others, in file order.
#[derive(Debug, Clone, Default)]
struct Token {
    access_token: String,
    expires_at: Option<i64>,
    refresh_token: String,
    client_id: String,
    client_secret: String,
    unknown: Vec<(String, Node)>,
}

/// `%T` of a decoded `interface{}` value.
fn go_type(n: &Node) -> &'static str {
    match n.kind {
        Kind::Null => "<nil>",
        Kind::Bool(_) => "bool",
        Kind::Number(_) => "float64",
        Kind::String(_) => "string",
        Kind::Array(_) => "[]interface {}",
        Kind::Object(_) => "map[string]interface {}",
    }
}

/// `loadCachedToken`.
fn load_cached_token(path: &str) -> OpResult<Token> {
    let b = match crate::awscfg::read_file(path) {
        Ok(b) => b,
        Err(schema_rs::Error::Go(t)) => {
            return go(format!("failed to read cached SSO token file, {t}"));
        }
        Err(schema_rs::Error::Unsupported(u)) => return failed(u),
    };
    if let Err(t) = gojson::check_valid(&b) {
        return go(format!("failed to parse cached SSO token file, {t}"));
    }
    let mut t = Token::default();
    let node = gojson::parse_valid(&b);
    // token.UnmarshalJSON: a document that is not an object, or one json.Unmarshal into a
    // map[string]interface{} rejects (a number beyond float64), is ignored (empty token).
    if let Kind::Object(members) = node.kind
        && !members.iter().any(|(_, v)| overflows_float64(v))
    {
        // Go ranges over a map and returns the first bad field it meets, so with more than one
        // the reported field differs between runs. The port takes them in the order the map
        // was filled (document order; a repeated key keeps its first slot and its last
        // value), one of Go's possible orders (D8, ADR-026).
        let mut last: Vec<(String, Node)> = Vec::new();
        for (k, v) in members {
            match last.iter_mut().find(|(x, _)| *x == k) {
                Some(slot) => slot.1 = v,
                None => last.push((k, v)),
            }
        }
        let mut errors = Vec::new();
        for (k, v) in last {
            let as_str = |v: &Node| match &v.kind {
                Kind::String(s) => Ok(s.clone()),
                _ => Err(format!(
                    "field {}, expect value to be string, got {}",
                    crate::awscfg::go_quote(&k).unwrap_or_default(),
                    go_type(v)
                )),
            };
            let r = match k.as_str() {
                "accessToken" => as_str(&v).map(|s| t.access_token = s),
                "refreshToken" => as_str(&v).map(|s| t.refresh_token = s),
                "clientId" => as_str(&v).map(|s| t.client_id = s),
                "clientSecret" => as_str(&v).map(|s| t.client_secret = s),
                "expiresAt" => match as_str(&v) {
                    Ok(s) => match crate::endpointcreds::parse_rfc3339(&s) {
                        Ok(n) => {
                            t.expires_at = Some(n);
                            Ok(())
                        }
                        Err(e) => Err(format!(
                            "field {}, expected RFC3339 timestamp: {e}",
                            crate::awscfg::go_quote(&k).unwrap_or_default()
                        )),
                    },
                    Err(e) => Err(e),
                },
                _ => {
                    t.unknown.push((k.clone(), v));
                    Ok(())
                }
            };
            if let Err(e) = r {
                // `return err`: the fields after it are not read.
                errors.push(e);
                break;
            }
        }
        if !errors.is_empty() {
            return go(format!(
                "failed to parse cached SSO token file, {}",
                errors.remove(0)
            ));
        }
    }
    if t.access_token.is_empty() || t.expires_at.is_none() {
        return go("cached SSO token must contain accessToken and expiresAt fields");
    }
    Ok(t)
}

/// `time.Time.Format(time.RFC3339)` in UTC.
fn rfc3339(n: i64) -> String {
    let (y, m, d, hh, mm, ss) = crate::rt::civil(n.div_euclid(SECOND));
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Whether a decoded `interface{}` value holds a number `float64` cannot hold.
fn overflows_float64(n: &Node) -> bool {
    match &n.kind {
        Kind::Number(lit) => !lit.parse::<f64>().is_ok_and(f64::is_finite),
        Kind::Array(a) => a.iter().any(overflows_float64),
        Kind::Object(m) => m.iter().any(|(_, v)| overflows_float64(v)),
        _ => false,
    }
}

/// `json.Marshal` of a decoded `interface{}` value (maps with sorted keys).
fn marshal_node(out: &mut String, n: &Node) -> OpResult<()> {
    match &n.kind {
        Kind::Null => out.push_str("null"),
        Kind::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        // An unknown field decoded into interface{}: a float64, re-encoded by json.Marshal.
        // Unreachable otherwise: `load_cached_token` keeps unknown fields only from documents
        // without a number beyond float64 (`overflows_float64`, the same test), as Go's
        // decode of such a document fails and leaves the token empty.
        Kind::Number(lit) => match lit.parse::<f64>() {
            Ok(f) if f.is_finite() => out.push_str(&goslog::any::format_float(f)),
            _ => {
                return Err(crate::client::internal(&format!(
                    "unknown field number {lit}"
                )));
            }
        },
        Kind::String(s) => gojson::append_string(out, s),
        Kind::Array(a) => {
            out.push('[');
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                marshal_node(out, v)?;
            }
            out.push(']');
        }
        Kind::Object(members) => {
            let mut m: Vec<(String, &Node)> = Vec::new();
            for (k, v) in members {
                m.retain(|(x, _)| x != k);
                m.push((k.clone(), v));
            }
            m.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                gojson::append_string(out, k);
                out.push(':');
                marshal_node(out, v)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// `token.MarshalJSON` (+ the encoder's newline).
fn marshal_token(t: &Token) -> OpResult<String> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut s = |k: &str, v: &str| {
        if !v.is_empty() {
            let mut o = String::new();
            gojson::append_string(&mut o, v);
            fields.push((k.to_string(), o));
        }
    };
    s("accessToken", &t.access_token);
    s("refreshToken", &t.refresh_token);
    s("clientId", &t.client_id);
    s("clientSecret", &t.client_secret);
    if let Some(e) = t.expires_at {
        let mut o = String::new();
        gojson::append_string(&mut o, &rfc3339(e));
        fields.push(("expiresAt".into(), o));
    }
    for (k, v) in &t.unknown {
        if fields.iter().any(|(x, _)| x == k) {
            return go(format!("unknown token field {k}, duplicates known field"));
        }
        let mut o = String::new();
        marshal_node(&mut o, v)?;
        fields.push((k.clone(), o));
    }
    fields.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::from("{");
    for (i, (k, v)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        gojson::append_string(&mut out, k);
        out.push(':');
        out.push_str(v);
    }
    out.push_str("}\n");
    Ok(out)
}

fn path_err(e: schema_rs::Error) -> OpError {
    match e {
        schema_rs::Error::Go(t) => OpError::Go(GoError::text(t)),
        schema_rs::Error::Unsupported(u) => crate::client::failure(u),
    }
}

/// `os.OpenFile(name, O_CREATE|O_TRUNC|O_RDWR, mode)`.
#[cfg(unix)]
fn open_cache_tmp(name: &str, mode: u32) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .mode(mode)
        .open(crate::env::os_path(name))
}

/// `os.OpenFile(name, O_CREATE|O_TRUNC|O_RDWR, mode)` on windows (`syscall.Open`): `OPEN_ALWAYS`
/// (not `CREATE_ALWAYS`, go.dev/issue/38225) with `FILE_ATTRIBUTE_READONLY` when `mode` has no
/// owner write bit (else `FILE_ATTRIBUTE_NORMAL`), then truncated.
#[cfg(windows)]
fn open_cache_tmp(name: &str, mode: u32) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .attributes(if mode & 0o200 == 0 {
            FILE_ATTRIBUTE_READONLY
        } else {
            FILE_ATTRIBUTE_NORMAL
        })
        .open(name)?;
    f.set_len(0)?;
    Ok(f)
}

/// `fileInfo.Mode()` of the cached token file as `os.OpenFile` uses it (`syscallMode`).
#[cfg(unix)]
fn cache_file_mode(m: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    m.permissions().mode() & 0o7777
}

/// `fileInfo.Mode()` on windows: 0444 for a read-only file, else 0666.
#[cfg(windows)]
fn cache_file_mode(m: &std::fs::Metadata) -> u32 {
    if m.permissions().readonly() {
        0o444
    } else {
        0o666
    }
}

/// `storeCachedToken`.
fn store_cached_token(rt: &Runtime, path: &str, t: &Token, mode: u32) -> OpResult<()> {
    let tmp = format!("{path}.tmp-{}", rt.now());
    let data = marshal_token(t)?;
    let mut f = match open_cache_tmp(&tmp, mode) {
        Ok(f) => f,
        Err(e) => {
            return Err(prefix(
                path_err(crate::awscfg::path_error("open", &tmp, &e)),
                "failed to create cached SSO token file ",
            ));
        }
    };
    if let Err(e) = f.write_all(data.as_bytes()) {
        // f.Write's *PathError; Go then leaves the temporary file and reports the error.
        return Err(prefix(
            path_err(crate::awscfg::path_error("write", &tmp, &e)),
            "failed to serialize cached SSO token, ",
        ));
    }
    drop(f);
    // os.Rename (MoveFileExW on windows with Go's fixLongPath, gosys::osfile).
    let renamed = if cfg!(windows) {
        gosys::osfile::rename(&tmp, path).unwrap_or(Ok(()))
    } else {
        std::fs::rename(crate::env::os_path(&tmp), crate::env::os_path(path))
    };
    if let Err(e) = renamed {
        return Err(prefix(
            rename_error(&tmp, path, &e),
            "failed to replace old cached SSO token file, ",
        ));
    }
    Ok(())
}

/// `os.Rename`'s `*LinkError` text.
fn rename_error(from: &str, to: &str, e: &std::io::Error) -> OpError {
    let t = gosys::errno::io_errno_text(e).unwrap_or_else(|| e.to_string());
    let (from, to) = (crate::env::shown(from), crate::env::shown(to));
    OpError::Go(GoError::text(gosys::oserror::link_error_text(
        "rename", &from, &to, &t,
    )))
}

impl SsoProvider {
    pub fn new(spec: &CredSpec, now: i64) -> OpResult<SsoProvider> {
        let CredSpec::Sso {
            sso,
            oidc,
            account_id,
            role_name,
            start_url,
            cached_token_filepath,
            sources,
        } = spec
        else {
            // Unreachable: the only caller (`creds::Provider::from_spec`) passes the spec it
            // matched as `CredSpec::Sso`.
            return Err(crate::client::internal("not an SSO provider"));
        };
        let home_ok = crate::awscfg::user_home_dir(&sso.sources_env).is_ok();
        Ok(SsoProvider {
            sso: Box::new(client_for(Svc::Sso, sso, now)?),
            oidc: match oidc {
                Some(c) => Some(Box::new(client_for(Svc::SsoOidc, c, now)?)),
                None => None,
            },
            account_id: account_id.clone(),
            role_name: role_name.clone(),
            start_url: start_url.clone(),
            cached_token_filepath: cached_token_filepath.clone(),
            sources: sources.clone(),
            home_ok,
        })
    }

    pub fn sources(&self) -> Vec<&'static str> {
        self.sources.clone()
    }

    /// `SSOTokenProvider.RetrieveBearerToken`.
    fn bearer_token(&self, rt: &Runtime, oidc: &Client) -> OpResult<String> {
        let mut t = load_cached_token(&self.cached_token_filepath)?;
        if t.expires_at.is_some_and(|e| rt.now() > e) {
            t = self
                .refresh(rt, oidc, t)
                .map_err(|e| prefix(e, "refresh cached SSO token failed, "))?;
        }
        Ok(t.access_token)
    }

    fn refresh(&self, rt: &Runtime, oidc: &Client, mut t: Token) -> OpResult<Token> {
        if t.client_secret.is_empty() || t.client_id.is_empty() || t.refresh_token.is_empty() {
            return go("cached SSO token is expired, or not present, and cannot be refreshed");
        }
        let model =
            schema::model().ok_or_else(|| crate::client::internal(schema::MODELS_MISSING))?;
        let body = sjson::struct_of_strings(&[
            ("clientId", &t.client_id),
            ("clientSecret", &t.client_secret),
            ("grantType", "refresh_token"),
            ("refreshToken", &t.refresh_token),
        ]);
        let req = OpRequest {
            op: "CreateToken",
            method: "POST",
            path: "/token".into(),
            query: Vec::new(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.into_bytes(),
            anonymous: true,
            resource_arn: None,
            retry_codes: Vec::new(),
        };
        let de = |r: &OpResponse<'_>| -> OpResult<Val> {
            if !(200..300).contains(&r.status) {
                return Err(crate::proto::json_error(model, "ssooidc", r, true));
            }
            crate::proto::json_output(
                model,
                "com.amazonaws.ssooidc#CreateTokenResponse",
                r.body,
                true,
            )
        };
        let out = oidc
            .invoke(rt, &req, &de)
            .map_err(|e| prefix(e, "unable to refresh SSO token, "))?;
        let expires_in = out.int("expiresIn").unwrap_or(0);
        t.access_token = out.str("accessToken").unwrap_or_default().to_string();
        t.expires_at = Some(rt.now() + expires_in * SECOND);
        t.refresh_token = out.str("refreshToken").unwrap_or_default().to_string();
        let mode = match std::fs::metadata(crate::env::os_path(&self.cached_token_filepath)) {
            Ok(m) => cache_file_mode(&m),
            Err(e) => {
                return Err(prefix(
                    path_err(crate::awscfg::path_error(
                        "stat",
                        &self.cached_token_filepath,
                        &e,
                    )),
                    "failed to stat cached SSO token file ",
                ));
            }
        };
        store_cached_token(rt, &self.cached_token_filepath, &t, mode)
            .map_err(|e| prefix(e, "unable to cache refreshed SSO token, "))?;
        Ok(t)
    }

    /// `ssocreds.Provider.Retrieve`.
    pub fn retrieve(&self, rt: &Runtime) -> OpResult<Credentials> {
        const INVALID: &str = "the SSO session has expired or is invalid";
        let token = match &self.oidc {
            Some(oidc) => self.bearer_token(rt, oidc)?,
            None => {
                let path = if !self.cached_token_filepath.is_empty() {
                    self.cached_token_filepath.clone()
                } else if !self.home_ok {
                    return go(format!(
                        "{INVALID}: unable to get USER's home directory for cached token"
                    ));
                } else {
                    let cfg_home = crate::awscfg::user_home_dir(&self.sso_env())
                        .map_err(|e| crate::client::failure(e.to_string()))?;
                    sso_cache_file(&cfg_home, &self.start_url)
                };
                let t = load_cached_token(&path).map_err(|e| prefix(e, &format!("{INVALID}: ")))?;
                if t.expires_at.is_none_or(|e| rt.now() > e) {
                    return go(INVALID);
                }
                t.access_token
            }
        };
        let model =
            schema::model().ok_or_else(|| crate::client::internal(schema::MODELS_MISSING))?;
        let mut query = vec![
            ("account_id".to_string(), self.account_id.clone()),
            ("role_name".to_string(), self.role_name.clone()),
        ];
        query.sort();
        let req = OpRequest {
            op: "GetRoleCredentials",
            method: "GET",
            path: "/federation/credentials".into(),
            query,
            headers: vec![("X-Amz-Sso_bearer_token".into(), token)],
            body: Vec::new(),
            anonymous: true,
            resource_arn: None,
            retry_codes: Vec::new(),
        };
        let de = |r: &OpResponse<'_>| -> OpResult<Val> {
            if !(200..300).contains(&r.status) {
                return Err(crate::proto::json_error(model, "sso", r, true));
            }
            crate::proto::json_output(
                model,
                "com.amazonaws.sso#GetRoleCredentialsResponse",
                r.body,
                true,
            )
        };
        let out = self.sso.invoke(rt, &req, &de)?;
        let Some(rc) = out.get("roleCredentials") else {
            return Err(OpError::Unsupported(godiag::crash::nil_dereference()));
        };
        let s = |k: &str| rc.str(k).unwrap_or_default().to_string();
        Ok(Credentials {
            access_key_id: s("accessKeyId"),
            secret_access_key: s("secretAccessKey"),
            session_token: s("sessionToken"),
            account_id: self.account_id.clone(),
            expires: Some(rc.int("expiration").unwrap_or(0).saturating_mul(1_000_000)),
        })
    }

    fn sso_env(&self) -> crate::env::Env {
        self.sso.env()
    }
}

/// `StandardCachedTokenFilepath(key)` under a home directory.
pub fn sso_cache_file(home: &str, key: &str) -> String {
    use sha1::Digest as _;
    let h: String = sha1::Sha1::digest(key.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    gosys::filepath::join(&[home, ".aws", "sso", "cache", &format!("{h}.json")])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_names() {
        // sha1("my-sso") = ...
        let p = sso_cache_file("/h", "my-sso");
        assert!(p.starts_with("/h/.aws/sso/cache/") && p.ends_with(".json"));
    }

    #[test]
    fn marshal() {
        let t = Token {
            access_token: "a<b".into(),
            expires_at: Some(0),
            refresh_token: String::new(),
            client_id: "c".into(),
            client_secret: "s".into(),
            unknown: vec![("region".into(), gojson::parse_valid(br#""us-east-1""#))],
        };
        assert_eq!(
            marshal_token(&t).expect("marshal"),
            "{\"accessToken\":\"a\\u003cb\",\"clientId\":\"c\",\"clientSecret\":\"s\",\"expiresAt\":\"1970-01-01T00:00:00Z\",\"region\":\"us-east-1\"}\n"
        );
    }

    /// A cached token whose expiresAt does not parse: Go's wrapped time.Parse error.
    #[test]
    fn cached_token_time_error_as_go() {
        let dir = std::env::temp_dir().join(format!("awscore-sso-t-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("t.json");
        std::fs::write(&f, r#"{"accessToken":"a","expiresAt":"soon"}"#).expect("write");
        let got = load_cached_token(f.to_str().unwrap_or_default());
        let _ = std::fs::remove_dir_all(&dir);
        match got {
            Err(OpError::Go(g)) => assert_eq!(
                g.to_string(),
                "failed to parse cached SSO token file, field \"expiresAt\", expected RFC3339 timestamp: parsing time \"soon\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"soon\" as \"2006\""
            ),
            other => panic!("{other:?}"),
        }
    }

    /// A number beyond float64 makes json.Unmarshal into a map fail: Go's token
    /// UnmarshalJSON then ignores the document.
    #[test]
    fn cached_token_overflow_is_ignored_as_go() {
        let dir = std::env::temp_dir().join(format!("awscore-sso-o-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("t.json");
        std::fs::write(
            &f,
            r#"{"accessToken":"a","expiresAt":"2030-01-01T00:00:00Z","x":[1e999]}"#,
        )
        .expect("write");
        let got = load_cached_token(f.to_str().unwrap_or_default());
        let _ = std::fs::remove_dir_all(&dir);
        match got {
            Err(OpError::Go(g)) => assert_eq!(
                g.to_string(),
                "cached SSO token must contain accessToken and expiresAt fields"
            ),
            other => panic!("{other:?}"),
        }
    }
}
