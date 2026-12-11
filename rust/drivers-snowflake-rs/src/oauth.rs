//! `authenticator=OAUTH_CLIENT_CREDENTIALS` (gosnowflake `auth_oauth.go`: `newOauthClient`,
//! `authenticateByOAuthClientCredentials`, `buildClientCredentialsConfig`) on
//! `golang.org/x/oauth2` v0.38.0's `clientcredentials.Config.Token` (`internal.RetrieveToken`
//! with the auth-style probe: client id and secret in a Basic `Authorization` header first,
//! then, after any error, in the form body; `doTokenRoundTrip`'s parsing and error texts).
//!
//! The token request goes through gosnowflake's OAuth transport (the DSN's proxy or
//! `ProxyFromEnvironment`, no client timeout). With `clientStoreTemporaryCredential=true` the
//! access token is read from and written to the credential cache ([`crate::credcache`]).

use serde_json::Value;

use crate::config::{Bool, Config};
use crate::errors::{Error, Result, go, unsupported};
use crate::gojson::GoType::{Any, Str};
use crate::gojson::{GoType, StructDef, field, field_str};
use crate::transport::{HttpRequest, HttpResponse, Transport, TransportError};

/// `internal.tokenJSON` (`expires_in` is an `expirationTime` with its own `UnmarshalJSON`:
/// checked separately).
static TOKEN_JSON: StructDef = StructDef {
    name: "tokenJSON",
    type_string: "internal.tokenJSON",
    fields: &[
        ("access_token", Str),
        ("token_type", Str),
        ("refresh_token", Str),
        ("expires_in", Any),
        ("error", Str),
        ("error_description", Str),
        ("error_uri", Str),
    ],
};
static TOKEN_JSON_TYPE: GoType = GoType::Struct(&TOKEN_JSON);

/// `oauthClient.buildScopes`.
pub fn build_scopes(cfg: &Config) -> Vec<String> {
    if cfg.oauth_scope.is_empty() {
        return vec![format!("session:role:{}", cfg.role)];
    }
    cfg.oauth_scope
        .split(' ')
        .map(|s| crate::okta::go_trim_space(s).to_string())
        .collect()
}

/// `newOauthClient`'s checks of `oauthRedirectURI` (parsed even for client credentials).
fn check_redirect_uri(cfg: &Config) -> Result<()> {
    if cfg.oauth_redirect_uri.is_empty() {
        return Ok(());
    }
    let u = gohttp::url::parse(&cfg.oauth_redirect_uri).map_err(|e| match e {
        gohttp::Error::Go(m) => go(m),
        gohttp::Error::Unsupported(r) => unsupported(r),
    })?;
    let p = u.port();
    if !p.is_empty() && p.parse::<i64>().is_err() {
        return Err(unsupported(
            "oauthRedirectURI port out of range (strconv.Atoi)",
        ));
    }
    Ok(())
}

/// `strconv.Quote` (`%q`).
fn quote(s: &str) -> Result<String> {
    gojsonc::quote::quote(s).ok_or_else(|| unsupported("%q of a rune Go's tables are needed for"))
}

/// `url.Values.Encode` of (key, value) pairs (keys sorted, one value each).
fn form(mut v: Vec<(&str, String)>) -> String {
    v.sort_by(|a, b| a.0.cmp(b.0));
    v.iter()
        .map(|(k, x)| {
            format!(
                "{}={}",
                gohttp::url::query_escape(k),
                gohttp::url::query_escape(x)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn base64_std(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// mime's `isTokenChar`.
fn is_token_char(c: char) -> bool {
    c.is_ascii() && c > ' ' && c != '\u{7f}' && !"()<>@,;:\\\"/[]?=".contains(c)
}

fn consume_token(s: &str) -> (&str, &str) {
    let i = s.find(|c: char| !is_token_char(c)).unwrap_or(s.len());
    (&s[..i], &s[i..])
}

/// `mime.ParseMediaType(v)`'s media type as `doTokenRoundTrip` uses it (errors give "").
/// Parameters other than simple distinct `key=token` pairs are not reproduced.
fn media_type(v: &str) -> Result<String> {
    let (base, params) = match v.split_once(';') {
        Some((b, p)) => (b, Some(p)),
        None => (v, None),
    };
    let mt = crate::okta::go_trim_space(&base.to_ascii_lowercase()).to_string();
    let (typ, rest) = consume_token(&mt);
    if typ.is_empty() {
        return Ok(String::new());
    }
    if !rest.is_empty() {
        let Some(r) = rest.strip_prefix('/') else {
            return Ok(String::new());
        };
        let (sub, rest) = consume_token(r);
        if sub.is_empty() || !rest.is_empty() {
            return Ok(String::new());
        }
    }
    if let Some(p) = params {
        let mut seen: Vec<String> = Vec::new();
        for part in p.split(';') {
            let part = crate::okta::go_trim_space(part);
            let Some((k, val)) = part.split_once('=') else {
                return Err(unsupported("Content-Type parameters mime parses specially"));
            };
            let k = k.to_ascii_lowercase();
            if k.is_empty()
                || !k.chars().all(is_token_char)
                || val.is_empty()
                || !val.chars().all(is_token_char)
                || seen.contains(&k)
            {
                return Err(unsupported("Content-Type parameters mime parses specially"));
            }
            seen.push(k);
        }
    }
    Ok(mt)
}

/// What `doTokenRoundTrip` returns.
enum RoundTrip {
    Token(String),
    Err(String),
}

/// `doTokenRoundTrip` on a response.
fn token_from_response(resp: &HttpResponse) -> Result<RoundTrip> {
    // io.ReadAll(io.LimitReader(r.Body, 1<<20))
    const LIMIT: usize = 1 << 20;
    let mut body = resp.body.as_slice();
    if body.len() >= LIMIT {
        body = &body[..LIMIT];
    } else if let Some(e) = &resp.body_err {
        return match e {
            Error::Go(m) => Ok(RoundTrip::Err(format!("oauth2: cannot fetch token: {m}"))),
            u => Err(u.clone()),
        };
    }
    let failure = resp.status < 200 || resp.status > 299;
    let ct = resp.header("Content-Type").unwrap_or("");
    let retrieve = |code: &str, desc: &str, uri: &str| -> Result<String> {
        if !code.is_empty() {
            let mut s = format!("oauth2: {}", quote(code)?);
            if !desc.is_empty() {
                s.push(' ');
                s.push_str(&quote(desc)?);
            }
            if !uri.is_empty() {
                s.push(' ');
                s.push_str(&quote(uri)?);
            }
            return Ok(s);
        }
        let text = String::from_utf8(body.to_vec())
            .map_err(|_| unsupported("a non-UTF-8 token response body in an error text"))?;
        Ok(format!(
            "oauth2: cannot fetch token: {}\nResponse: {text}",
            resp.status_text
        ))
    };
    let (access, code, desc, uri) = match media_type(ct)?.as_str() {
        "application/x-www-form-urlencoded" | "text/plain" => {
            let text = std::str::from_utf8(body)
                .map_err(|_| unsupported("a non-UTF-8 form token response"))?;
            let (vals, err) = gohttp::url::parse_query(text).map_err(|e| match e {
                gohttp::Error::Go(m) => go(m),
                gohttp::Error::Unsupported(r) => unsupported(r),
            })?;
            if let Some(e) = err {
                if failure {
                    return Ok(RoundTrip::Err(retrieve("", "", "")?));
                }
                return Ok(RoundTrip::Err(format!(
                    "oauth2: cannot parse response: {e}"
                )));
            }
            let get = |k: &str| gohttp::url::values_get(&vals, k).to_string();
            (
                get("access_token"),
                get("error"),
                get("error_description"),
                get("error_uri"),
            )
        }
        _ => {
            let parsed = match gojsonc::check_valid(body) {
                Err(m) if m == gojsonc::UNSUPPORTED_SYNTAX => {
                    return Err(unsupported(
                        "a JSON syntax error text Go quotes with Unicode tables",
                    ));
                }
                Err(m) => Err(m),
                Ok(()) => {
                    let v: Value = serde_json::from_slice(body)
                        .map_err(|_| unsupported("token JSON serde_json rejects"))?;
                    match crate::gojson::check_type(&v, &TOKEN_JSON_TYPE) {
                        Ok(()) => Ok(v),
                        Err(Error::Go(m)) => Err(m),
                        Err(u) => return Err(u),
                    }
                }
            };
            let v = match parsed {
                Ok(v) => v,
                Err(m) => {
                    if failure {
                        return Ok(RoundTrip::Err(retrieve("", "", "")?));
                    }
                    return Ok(RoundTrip::Err(format!("oauth2: cannot parse json: {m}")));
                }
            };
            // expirationTime.UnmarshalJSON: only null and integers are reproduced.
            match field(&v, &TOKEN_JSON, "expires_in") {
                None | Some(Value::Null) => {}
                Some(Value::Number(n)) if n.is_i64() || n.is_u64() => {}
                Some(_) => {
                    return Err(unsupported(
                        "expires_in that is not an integer (expirationTime.UnmarshalJSON)",
                    ));
                }
            }
            (
                field_str(&v, &TOKEN_JSON, "access_token"),
                field_str(&v, &TOKEN_JSON, "error"),
                field_str(&v, &TOKEN_JSON, "error_description"),
                field_str(&v, &TOKEN_JSON, "error_uri"),
            )
        }
    };
    if failure || !code.is_empty() {
        return Ok(RoundTrip::Err(retrieve(&code, &desc, &uri)?));
    }
    if access.is_empty() {
        return Ok(RoundTrip::Err(
            "oauth2: server response missing access_token".to_string(),
        ));
    }
    Ok(RoundTrip::Token(access))
}

/// One `doTokenRoundTrip`.
fn round_trip(t: &dyn Transport, req: &HttpRequest) -> Result<RoundTrip> {
    match t.round_trip(req) {
        Ok(resp) => token_from_response(&resp),
        Err(TransportError::Go { text, .. }) => Ok(RoundTrip::Err(text)),
        Err(TransportError::Unsupported(r)) => Err(unsupported(r)),
    }
}

/// `clientcredentials.Config.Token(ctx)`: the access token.
fn client_credentials_token(cfg: &Config, t: &dyn Transport) -> Result<String> {
    let mut v = vec![("grant_type", "client_credentials".to_string())];
    let scopes = build_scopes(cfg);
    if !scopes.is_empty() {
        v.push(("scope", scopes.join(" ")));
    }
    // AuthStyleInHeader first.
    let basic = format!(
        "Basic {}",
        base64_std(
            format!(
                "{}:{}",
                gohttp::url::query_escape(&cfg.oauth_client_id),
                gohttp::url::query_escape(&cfg.oauth_client_secret)
            )
            .as_bytes()
        )
    );
    let req = HttpRequest {
        method: "POST".to_string(),
        url: cfg.oauth_token_request_url.clone(),
        headers: vec![
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("Authorization".to_string(), basic),
        ],
        body: form(v.clone()).into_bytes(),
        timeout: std::time::Duration::ZERO,
    };
    if let RoundTrip::Token(tok) = round_trip(t, &req)? {
        return Ok(tok);
    }
    // Then AuthStyleInParams.
    let mut v2 = v;
    if !cfg.oauth_client_id.is_empty() {
        v2.push(("client_id", cfg.oauth_client_id.clone()));
    }
    if !cfg.oauth_client_secret.is_empty() {
        v2.push(("client_secret", cfg.oauth_client_secret.clone()));
    }
    let req = HttpRequest {
        headers: vec![(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )],
        body: form(v2).into_bytes(),
        ..req
    };
    match round_trip(t, &req)? {
        RoundTrip::Token(tok) => Ok(tok),
        RoundTrip::Err(e) => Err(go(e)),
    }
}

/// `newOauthClient` + `authenticateByOAuthClientCredentials`.
pub fn authenticate_by_client_credentials(
    cfg: &Config,
    transport: Option<&std::sync::Arc<dyn Transport>>,
) -> Result<String> {
    check_redirect_uri(cfg)?;
    let owned;
    let t: &dyn Transport = match transport {
        Some(t) => t.as_ref(),
        None => {
            owned = crate::transport::GoHttp::with_revocation(
                crate::transport::TransportKind::OAuth,
                crate::transport::DsnProxy::from_config(cfg).as_ref(),
                crate::crl::revocation_hook(cfg, &crate::log::Logger::default())?,
            )?;
            &owned
        }
    };
    let store = cfg.client_store_temporary_credential == Bool::True;
    let spec = crate::credcache::oauth_access_token_spec(cfg);
    if store {
        crate::credcache::supported()?;
        if let Some(c) = crate::credcache::FileCache::open() {
            let tok = c.get(&spec)?;
            if !tok.is_empty() {
                return Ok(tok);
            }
        }
    }
    if cfg.oauth_token_request_url.is_empty() {
        return Err(go("client credentials flow requires tokenRequestURL"));
    }
    let tok = client_credentials_token(cfg, t)?;
    if store && let Some(c) = crate::credcache::FileCache::open() {
        c.set(&spec, &tok)?;
    }
    Ok(tok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_types() {
        assert_eq!(media_type("application/json").unwrap(), "application/json");
        assert_eq!(
            media_type("Text/Plain; charset=utf-8").unwrap(),
            "text/plain"
        );
        assert_eq!(media_type("").unwrap(), "");
        assert_eq!(media_type("text/").unwrap(), "");
        assert_eq!(media_type("text/plain x").unwrap(), "");
    }

    #[test]
    fn forms() {
        assert_eq!(
            form(vec![
                ("scope", "session:role:R a".into()),
                ("grant_type", "client_credentials".into())
            ]),
            "grant_type=client_credentials&scope=session%3Arole%3AR+a"
        );
    }
}
