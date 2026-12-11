//! `authenticator=OAUTH_CLIENT_CREDENTIALS` (gosnowflake `auth_oauth.go`: `newOauthClient`,
//! `authenticateByOAuthClientCredentials`, `buildClientCredentialsConfig`) on
//! `golang.org/x/oauth2` v0.38.0's `clientcredentials.Config.Token` (`internal.RetrieveToken`
//! with the auth-style probe: client id and secret in a Basic `Authorization` header first,
//! then, after any error, in the form body; `doTokenRoundTrip`'s parsing and error texts).
//!
//! `authenticator=OAUTH_AUTHORIZATION_CODE` (`authenticateByOAuthAuthorizationCode`,
//! `doAuthenticateByOAuthAuthorizationCode`, `exchangeAccessToken`, `refreshToken`; ADR-020
//! item 1): the cached access token, else a loopback listener (the port of
//! `oauthRedirectURI`, or a free one with `http://127.0.0.1:<port>` as redirect URI), the
//! browser opened on `oauth2.Config.AuthCodeURL(state, S256 PKCE challenge)`, the callback
//! request's `state` checked, the code exchanged (`AuthStyleInHeader`, `code_verifier`), the
//! browser answered with the success page or the error, all within `externalBrowserTimeout`
//! (`authentication via browser timed out`). With `clientStoreTemporaryCredential` the
//! access and refresh tokens are cached; a cached refresh token without an access token is
//! error 260018, after which the access token is refreshed (`grant_type=refresh_token`).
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
    /// The access token and the refresh token ("" when absent).
    Token(String, String),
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
    let (access, refresh, code, desc, uri) = match media_type(ct)?.as_str() {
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
                get("refresh_token"),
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
                field_str(&v, &TOKEN_JSON, "refresh_token"),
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
    Ok(RoundTrip::Token(access, refresh))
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
    if let RoundTrip::Token(tok, _) = round_trip(t, &req)? {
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
        RoundTrip::Token(tok, _) => Ok(tok),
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
        let tok = crate::auth::cache_get(&spec)?;
        if !tok.is_empty() {
            return Ok(tok);
        }
    }
    if cfg.oauth_token_request_url.is_empty() {
        return Err(go("client credentials flow requires tokenRequestURL"));
    }
    let tok = client_credentials_token(cfg, t)?;
    if store {
        crate::auth::cache_op(|c| c.set(&spec, &tok))?;
    }
    Ok(tok)
}

/// `newOauthClient`'s port: the explicit port of `oauthRedirectURI` (0 = a free port).
fn redirect_port(cfg: &Config) -> Result<u16> {
    if cfg.oauth_redirect_uri.is_empty() {
        return Ok(0);
    }
    let u = gohttp::url::parse(&cfg.oauth_redirect_uri).map_err(|e| match e {
        gohttp::Error::Go(m) => go(m),
        gohttp::Error::Unsupported(r) => unsupported(r),
    })?;
    let p = u.port();
    if p.is_empty() {
        return Ok(0);
    }
    p.parse::<u16>()
        .map_err(|_| unsupported("an oauthRedirectURI port outside 0-65535 (net.Listen)"))
}

/// The OAuth transport (`transportTypeOAuth`): the injected one, or gohttp's.
fn oauth_transport(
    cfg: &Config,
    transport: Option<&std::sync::Arc<dyn Transport>>,
) -> Result<std::sync::Arc<dyn Transport>> {
    match transport {
        Some(t) => Ok(std::sync::Arc::clone(t)),
        None => Ok(std::sync::Arc::new(
            crate::transport::GoHttp::with_revocation(
                crate::transport::TransportKind::OAuth,
                crate::transport::DsnProxy::from_config(cfg).as_ref(),
                crate::crl::revocation_hook(cfg, &crate::log::Logger::default())?,
            )?,
        )),
    }
}

/// `oauthClient.authorizationURL`.
fn authorization_url(cfg: &Config) -> String {
    if !cfg.oauth_authorization_url.is_empty() {
        return cfg.oauth_authorization_url.clone();
    }
    let proto = if cfg.protocol.is_empty() {
        "https"
    } else {
        &cfg.protocol
    };
    format!(
        "{proto}://{}/oauth/authorize",
        crate::credcache::host_with_optional_port(cfg)
    )
}

/// `buildAuthorizationCodeConfig`'s client credentials (`LOCAL_APPLICATION` when none are
/// configured and Snowflake is the identity provider).
fn code_flow_client(cfg: &Config) -> (String, String) {
    let snowflake_idp = (cfg.oauth_authorization_url.is_empty()
        || cfg.oauth_authorization_url.contains(&cfg.host))
        && (cfg.oauth_token_request_url.is_empty()
            || cfg.oauth_token_request_url.contains(&cfg.host));
    if cfg.oauth_client_id.is_empty() && cfg.oauth_client_secret.is_empty() && snowflake_idp {
        ("LOCAL_APPLICATION".into(), "LOCAL_APPLICATION".into())
    } else {
        (cfg.oauth_client_id.clone(), cfg.oauth_client_secret.clone())
    }
}

fn base64_raw_url(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// `oauth2.Config.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))`.
fn auth_code_url(
    auth_url: &str,
    client_id: &str,
    redirect: &str,
    scopes: &[String],
    state: &str,
    verifier: &str,
) -> String {
    use sha2::Digest;
    let mut v = vec![
        ("response_type", "code".to_string()),
        ("client_id", client_id.to_string()),
    ];
    if !redirect.is_empty() {
        v.push(("redirect_uri", redirect.to_string()));
    }
    if !scopes.is_empty() {
        v.push(("scope", scopes.join(" ")));
    }
    if !state.is_empty() {
        v.push(("state", state.to_string()));
    }
    v.push(("code_challenge_method", "S256".to_string()));
    v.push((
        "code_challenge",
        base64_raw_url(&sha2::Sha256::digest(verifier.as_bytes())),
    ));
    let sep = if auth_url.contains('?') { '&' } else { '?' };
    format!("{auth_url}{sep}{}", form(v))
}

/// What the browser part of the flow returned.
struct CodeResult {
    access: String,
    refresh: String,
    err: Option<crate::errors::Error>,
}

/// `doAuthenticateByOAuthAuthorizationCode` (runs on its own thread; `deadline` bounds the
/// socket waits so the thread ends after a timeout).
fn do_code_flow(
    cfg: Config,
    t: std::sync::Arc<dyn Transport>,
    listener: std::net::TcpListener,
    port: u16,
    logger: crate::log::Logger,
    deadline: std::time::Instant,
) -> CodeResult {
    let fail = |e: crate::errors::Error| CodeResult {
        access: String::new(),
        refresh: String::new(),
        err: Some(e),
    };
    let (client_id, client_secret) = code_flow_client(&cfg);
    let redirect = if cfg.oauth_redirect_uri.is_empty() {
        format!("http://127.0.0.1:{port}")
    } else {
        cfg.oauth_redirect_uri.clone()
    };
    let scopes = build_scopes(&cfg);
    // oauth2.GenerateVerifier (32 random bytes) and a UUID state.
    let mut vb = [0u8; 32];
    if let Err(e) = getrandom::getrandom(&mut vb) {
        return fail(unsupported(format!("no OS random source: {e}")));
    }
    let verifier = base64_raw_url(&vb);
    // createState: NewUUID().String() (crypto/rand, which never fails in Go 1.24+: a failing
    // OS source must not give a predictable all-zero state, so it fails the login here).
    let mut sb = [0u8; 16];
    if let Err(e) = getrandom::getrandom(&mut sb) {
        return fail(unsupported(format!("no OS random source: {e}")));
    }
    sb[8] = (sb[8] | 0x40) & 0x7f;
    sb[6] = (sb[6] & 0x0f) | (4 << 4);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let state = format!(
        "{}-{}-{}-{}-{}",
        hex(&sb[0..4]),
        hex(&sb[4..6]),
        hex(&sb[6..8]),
        hex(&sb[8..10]),
        hex(&sb[10..16])
    );
    let url = auth_code_url(
        &authorization_url(&cfg),
        &client_id,
        &redirect,
        &scopes,
        &state,
        &verifier,
    );
    if let Err(e) = crate::browser::open_browser(&url, &logger) {
        return fail(e);
    }
    let (conn, bytes) = match crate::browser::oauth_socket_read(&listener, deadline) {
        Ok(Some(x)) => x,
        Ok(None) => return fail(go("authentication via browser timed out")),
        Err(e) => return fail(e),
    };
    let bytes = match bytes {
        Ok(b) => b,
        Err(e) => {
            crate::browser::oauth_socket_respond(conn, &e);
            return fail(go(e));
        }
    };
    let req = match crate::browser::read_request_bytes(&bytes) {
        Ok(r) => r,
        Err(e) => {
            crate::browser::oauth_socket_respond(conn, &e);
            return fail(go(e));
        }
    };
    // exchangeAccessToken
    let query = req.request_uri.split_once('?').map_or("", |(_, q)| q);
    let query = query.split_once('#').map_or(query, |(q, _)| q);
    let vals = gohttp::url::parse_query(query)
        .map(|(v, _)| v)
        .unwrap_or_default();
    let get = |k: &str| gohttp::url::values_get(&vals, k).to_string();
    if !get("error").is_empty() {
        let msg = format!(
            "error while getting authentication from oauth: {}. Details: {}",
            get("error"),
            get("error_description")
        );
        crate::browser::oauth_socket_respond(conn, &html_escape(&msg));
        return fail(go(msg));
    }
    if get("state") != state {
        let msg = "invalid oauth state received";
        crate::browser::oauth_socket_respond(conn, msg);
        return fail(go(msg));
    }
    let mut v = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", get("code")),
        ("redirect_uri", redirect),
        ("code_verifier", verifier),
    ];
    if cfg.enable_single_use_refresh_tokens {
        v.push(("enable_single_use_refresh_tokens", "true".to_string()));
    }
    let basic = format!(
        "Basic {}",
        base64_std(
            format!(
                "{}:{}",
                gohttp::url::query_escape(&client_id),
                gohttp::url::query_escape(&client_secret)
            )
            .as_bytes()
        )
    );
    let req = HttpRequest {
        method: "POST".to_string(),
        url: crate::credcache::oauth_token_request_url(&cfg),
        headers: vec![
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("Authorization".to_string(), basic),
        ],
        body: form(v).into_bytes(),
        timeout: std::time::Duration::ZERO,
    };
    match round_trip(t.as_ref(), &req) {
        Ok(RoundTrip::Token(access, refresh)) => {
            crate::browser::oauth_socket_respond(conn, OAUTH_SUCCESS_HTML);
            CodeResult {
                access,
                refresh,
                err: None,
            }
        }
        Ok(RoundTrip::Err(e)) => {
            crate::browser::oauth_socket_respond(conn, &e);
            fail(go(e))
        }
        Err(e) => {
            crate::browser::oauth_socket_respond(conn, "");
            fail(e)
        }
    }
}

const OAUTH_SUCCESS_HTML: &str = "<!DOCTYPE html><html><head><meta charset=\"UTF-8\"/>\n<title>OAuth for Snowflake</title></head>\n<body>\nOAuth authentication completed successfully.\n</body></html>";

/// `html.EscapeString`.
fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '&' => o.push_str("&amp;"),
            '\'' => o.push_str("&#39;"),
            '"' => o.push_str("&#34;"),
            c => o.push(c),
        }
    }
    o
}

/// `newOauthClient` + `authenticateByOAuthAuthorizationCode`: the access token.
pub fn authenticate_by_authorization_code(
    rest: &crate::rest::Rest,
    cfg: &Config,
    transport: Option<&std::sync::Arc<dyn Transport>>,
) -> Result<String> {
    let port = redirect_port(cfg)?;
    let t = oauth_transport(cfg, transport)?;
    let store = cfg.client_store_temporary_credential == Bool::True;
    let access_spec = crate::credcache::oauth_access_token_spec(cfg);
    let refresh_spec = crate::credcache::oauth_refresh_token_spec(cfg);
    if store {
        let tok = crate::auth::cache_get(&access_spec)?;
        if !tok.is_empty() {
            return Ok(tok);
        }
        if !crate::auth::cache_get(&refresh_spec)?.is_empty() {
            return Err(crate::errors::SnowflakeError::new(260018, "").into());
        }
    }
    let listener = crate::browser::create_local_tcp_listener(port)?;
    let callback_port = listener
        .local_addr()
        .map_err(|e| unsupported(format!("listener address: {e}")))?
        .port();
    let deadline = std::time::Instant::now() + cfg.external_browser_timeout;
    let owned = cfg.clone();
    let logger = rest.logger.clone();
    let res = crate::browser::with_deadline(deadline, move || {
        do_code_flow(owned, t, listener, callback_port, logger, deadline)
    });
    let Some(res) = res else {
        return Err(go("authentication via browser timed out"));
    };
    if store {
        crate::auth::cache_op(|c| c.set(&access_spec, &res.access))?;
        crate::auth::cache_op(|c| c.set(&refresh_spec, &res.refresh))?;
    }
    match res.err {
        Some(e) => Err(e),
        None => Ok(res.access),
    }
}

/// `oauthClient.refreshToken` (its failures are warnings in Go: never returned).
pub fn refresh_token(
    cfg: &Config,
    transport: Option<&std::sync::Arc<dyn Transport>>,
) -> Result<()> {
    if cfg.client_store_temporary_credential != Bool::True {
        return Ok(());
    }
    // newOauthClient's checks fail before the refresh: a warning, nothing refreshed.
    if redirect_port(cfg).is_err() {
        return Ok(());
    }
    let refresh_spec = crate::credcache::oauth_refresh_token_spec(cfg);
    let refresh = crate::auth::cache_get(&refresh_spec)?;
    if refresh.is_empty() {
        return Ok(());
    }
    let t = oauth_transport(cfg, transport)?;
    let body = form(vec![
        ("grant_type", "refresh_token".to_string()),
        ("refresh_token", refresh),
        ("scope", build_scopes(cfg).join(" ")),
    ]);
    // req.SetBasicAuth(id, secret): no escaping.
    let basic = format!(
        "Basic {}",
        base64_std(format!("{}:{}", cfg.oauth_client_id, cfg.oauth_client_secret).as_bytes())
    );
    let req = HttpRequest {
        method: "POST".to_string(),
        url: crate::credcache::oauth_token_request_url(cfg),
        headers: vec![
            ("Authorization".to_string(), basic),
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
        ],
        body: body.into_bytes(),
        timeout: std::time::Duration::ZERO,
    };
    let drop_refresh = || crate::auth::cache_op(|c| c.delete(&refresh_spec));
    let resp = match t.round_trip(&req) {
        Ok(r) => r,
        Err(TransportError::Unsupported(r)) => return Err(unsupported(r)),
        Err(TransportError::Go { .. }) => return drop_refresh(),
    };
    if resp.status != 200 || resp.body_err.is_some() {
        return drop_refresh();
    }
    // json.NewDecoder(resp.Body).Decode(&tokenExchangeResponseBody{...})
    let v: Value = match gojsonc::decoder_first_value(&resp.body)
        .ok()
        .and_then(|(s, e)| serde_json::from_slice(resp.body.get(s..e)?).ok())
    {
        Some(v) => v,
        None => return drop_refresh(),
    };
    // Struct fields are matched case-insensitively (the last match wins); a field of
    // another type is a decoding error.
    let field = |k: &str| -> std::result::Result<String, ()> {
        let mut out = String::new();
        if let Some(obj) = v.as_object() {
            for (key, val) in obj {
                if key.eq_ignore_ascii_case(k) {
                    match val {
                        Value::String(x) => out = x.clone(),
                        Value::Null => {}
                        _ => return Err(()),
                    }
                }
            }
        }
        Ok(out)
    };
    if !v.is_object() && !v.is_null() {
        return drop_refresh();
    }
    let (Ok(access), Ok(new_refresh)) = (field("access_token"), field("refresh_token")) else {
        return drop_refresh();
    };
    let access_spec = crate::credcache::oauth_access_token_spec(cfg);
    crate::auth::cache_op(|c| c.set(&access_spec, &access))?;
    if !new_refresh.is_empty() {
        crate::auth::cache_op(|c| c.set(&refresh_spec, &new_refresh))?;
    }
    Ok(())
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
