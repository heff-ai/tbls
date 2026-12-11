//! The Google strategies of databricks-sdk-go's default credential chain:
//! `google-credentials` (`config/auth_gcp_google_credentials.go`: a service-account key from
//! `google_credentials`, an ID token for the workspace from `google.golang.org/api/idtoken`
//! and a cloud-platform access token from `golang.org/x/oauth2/google.CredentialsFromJSON`)
//! and `google-id` (`config/auth_gcp_google_id.go`: application default credentials
//! impersonating `google_service_account` through the IAM credentials API for both tokens).
//! The ID token is the `Authorization` bearer, the access token goes in
//! `X-Databricks-GCP-SA-Access-Token` (`serviceToServiceVisitor`, secondary optional).
//!
//! golang.org/x/oauth2/google and google.golang.org/api's impersonation client come from
//! `crates/gcpauth` (the same ports BigQuery and Spanner use).

use std::sync::{Arc, Mutex};

use gcpauth::oauth2lib::{O2Err, Source};
use gcpauth::{ClientProfile, Ctx, HttpError, Instant, Request, Response, Token};

use crate::env::{ClientKind, Env, HttpRequest, TransportError};
use crate::gojson::{self, JValue};
use crate::goutil::go_quote;

const IAM: &str = "https://iamcredentials.googleapis.com";
const SCOPES: [&str; 2] = [
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/compute",
];
const SEC: i128 = 1_000_000_000;

/// gcpauth's HTTP seam over the driver's [`Env`] (tests) or `crates/gohttp` (the real
/// process: each Go client's own settings).
struct EnvTransport {
    env: Arc<dyn Env>,
    real: Option<gcpauth::gohttp_transport::GoHttpTransport>,
}

impl gcpauth::Transport for EnvTransport {
    fn round_trip(&self, req: &Request) -> Result<Response, HttpError> {
        if let Some(r) = &self.real {
            return r.round_trip(req);
        }
        let mut h = HttpRequest::new(&req.method, &req.url, ClientKind::Default);
        for (k, v) in &req.headers {
            h.add_header(k, v);
        }
        h.body = req.body.clone();
        match self.env.round_trip(&h) {
            Ok(mut r) => {
                if let Some(l) = req.body_limit {
                    r.body.truncate(l);
                }
                Ok(Response {
                    status_code: r.status_code,
                    status: r.status,
                    headers: r.headers,
                    body: r.body,
                })
            }
            Err(TransportError::Go(c)) => Err(HttpError::Do {
                text: crate::goutil::url_error(&req.method, &req.url, &c),
                retryable: false,
                timeout: false,
                temporary: false,
            }),
        }
    }

    fn lookup_host(&self, host: &str) -> Result<Vec<String>, gcpauth::http::LookupFailed> {
        match &self.real {
            Some(r) => r.lookup_host(host),
            None => Err(gcpauth::http::LookupFailed),
        }
    }
}

struct EnvVars(Arc<dyn Env>);

impl gcpauth::Env for EnvVars {
    fn lookup(&self, key: &str) -> Option<String> {
        self.0.getenv(key)
    }
}

struct EnvClock(Arc<dyn Env>);

impl gcpauth::Clock for EnvClock {
    fn now(&self) -> Instant {
        Instant(self.0.now_nanos())
    }
}

/// The gcpauth context of the driver's environment.
pub fn ctx(env: Arc<dyn Env>) -> Ctx {
    let real = env
        .is_system()
        .then(gcpauth::gohttp_transport::GoHttpTransport::new);
    Ctx {
        http: Arc::new(EnvTransport {
            env: env.clone(),
            real,
        }),
        env: Arc::new(EnvVars(env.clone())),
        clock: Arc::new(EnvClock(env)),
        process: gcpauth::ProcessState::global(),
    }
}

/// The text of a gcpauth token error.
fn o2_text(e: O2Err) -> String {
    match e {
        O2Err::Retrieve(r) => r.text().unwrap_or_else(|e| e.to_string()),
        O2Err::E(e) => e.to_string(),
    }
}

/// A token source with `oauth2.ReuseTokenSource` caching (10 s early expiry).
pub struct Cached {
    src: Box<dyn Fn() -> Result<Token, String> + Send + Sync>,
    tok: Mutex<Option<Token>>,
    clock: Arc<dyn gcpauth::Clock>,
}

impl Cached {
    fn new(
        initial: Option<Token>,
        clock: Arc<dyn gcpauth::Clock>,
        src: impl Fn() -> Result<Token, String> + Send + Sync + 'static,
    ) -> Cached {
        Cached {
            src: Box::new(src),
            tok: Mutex::new(initial),
            clock,
        }
    }

    pub fn token(&self) -> Result<Token, String> {
        let mut t = match self.tok.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let now = self.clock.now();
        if let Some(tok) = t.as_ref()
            && !tok.value.is_empty()
            && tok.expiry.is_none_or(|e| !(e.add_nanos(-10 * SEC) < now))
        {
            return Ok(tok.clone());
        }
        let n = (self.src)()?;
        *t = Some(n.clone());
        Ok(n)
    }
}

impl std::fmt::Debug for Cached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("google::Cached")
    }
}

/// The two token sources of a Google strategy.
#[derive(Debug)]
pub struct GoogleProvider {
    pub inner: Cached,
    pub secondary: Option<Cached>,
}

impl GoogleProvider {
    /// `serviceToServiceVisitor` (secondary optional) / `refreshableAuthVisitor`.
    pub fn headers(&self, env: &dyn Env) -> Result<Vec<(String, String)>, String> {
        let t = self
            .inner
            .token()
            .map_err(|e| format!("inner token: {e}"))?;
        let mut h = vec![("Authorization".to_string(), t.auth_header())];
        if let Some(s) = &self.secondary {
            match s.token() {
                Ok(c) => h.push(("X-Databricks-GCP-SA-Access-Token".into(), c.value)),
                Err(e) => env.log(&format!(
                    "[WARN] Failed to get secondary token for X-Databricks-GCP-SA-Access-Token header: {e}. Skipping."
                )),
            }
        }
        Ok(h)
    }
}

/// `readCredentials`: a path to a JSON file, or the JSON itself.
fn read_credentials(env: &dyn Env, c: &str) -> Result<Vec<u8>, String> {
    if env.stat(c).is_ok() {
        return env.read_file(c).map_err(|e| {
            gosys::oserror::path_error_any(crate::goutil::read_file_op(&e), c, &e)
                .unwrap_or_else(|t| t)
        });
    }
    Ok(c.as_bytes().to_vec())
}

/// `google-credentials` `Configure` (after the group and host checks).
pub fn google_credentials(
    env: Arc<dyn Env>,
    host: &str,
    creds: &str,
) -> Result<GoogleProvider, String> {
    let json = read_credentials(env.as_ref(), creds).map_err(|e| {
        format!(
            "could not read GoogleCredentials. Make sure the file exists, or the JSON content is valid: {e}"
        )
    })?;
    let cx = ctx(env.clone());
    let clock = cx.clock.clone();
    let inner = id_token_source(&cx, &json, host)
        .map_err(|e| format!("could not obtain OIDC token from JSON: {e}"))?;
    let scopes: Vec<String> = SCOPES.iter().map(|s| s.to_string()).collect();
    let c = gcpauth::oauth2lib::credentials_from_json_with_params(&cx, &json, &scopes, "")
        .map_err(|e| format!("could not obtain OAuth2 token from JSON: {e}"))?;
    let ts = c.ts.clone();
    env.log("[INFO] Using Google Credentials");
    Ok(GoogleProvider {
        inner,
        secondary: Some(Cached::new(None, clock, move || {
            ts.token().map_err(o2_text)
        })),
    })
}

/// `idtoken.NewTokenSource(ctx, audience, option.WithCredentialsJSON(json))` (old auth).
fn id_token_source(cx: &Ctx, json: &[u8], audience: &str) -> Result<Cached, String> {
    if audience.is_empty() {
        return Err("idtoken: must supply a non-empty audience".into());
    }
    // internal.Creds: credentialsFromJSON (errors first).
    gcpauth::oauth2lib::credentials_from_json_with_params(cx, json, &[], "")
        .map_err(|e| e.to_string())?;
    // credentialstype.GetCredType.
    if json.is_empty() {
        return Err("credential provided is 0 bytes".into());
    }
    let j = gojson::parse(json).ok_or_else(|| gojson::syntax_error(json))?;
    let ty = match &j {
        JValue::Obj(_) | JValue::Null => gojson::string_field(&j, "type")
            .map_err(|_| gojson::field_type_error(j.field("type"), "", "type", "string"))?
            .unwrap_or_default(),
        v => {
            return Err(gojson::value_type_error(
                v,
                "struct { Type string \"json:\\\"type\\\"\" }",
            ));
        }
    };
    match ty.as_str() {
        "service_account" => {
            let src = JwtId::from_json(&j, audience)?;
            let cx2 = cx.clone();
            let first = src.token(&cx2)?;
            Ok(Cached::new(Some(first), cx.clock.clone(), move || {
                src.token(&cx2)
            }))
        }
        "impersonated_service_account" | "external_account" => {
            let url = gojson::string_field(&j, "service_account_impersonation_url")
                .map_err(|e| format!("{e:?}"))?
                .unwrap_or_default();
            let base = url.rsplit('/').next().unwrap_or("");
            let account = base.split(':').next().unwrap_or("").to_string();
            let account = if account.is_empty() {
                ".".into()
            } else {
                account
            };
            // baseDataForImpersonation: the source credentials / the account without the
            // impersonation URL.
            let base_json = match ty.as_str() {
                "impersonated_service_account" => match j.field("source_credentials") {
                    Some(v) => gojson::marshal_value(v).into_bytes(),
                    None => b"null".to_vec(),
                },
                _ => {
                    let JValue::Obj(m) = &j else {
                        return Err("impersonate: invalid credentials".into());
                    };
                    let kept: Vec<(String, JValue)> = m
                        .iter()
                        .filter(|(k, _)| k != "service_account_impersonation_url")
                        .cloned()
                        .collect();
                    gojson::marshal_value(&JValue::Obj(kept)).into_bytes()
                }
            };
            let scopes = vec!["https://www.googleapis.com/auth/cloud-platform".to_string()];
            let base = gcpauth::oauth2lib::credentials_from_json_with_params(
                cx,
                &base_json,
                &scopes,
                gcpauth::authlib::GOOGLE_TOKEN_URL,
            )
            .map_err(|e| e.to_string())?;
            impersonated_id_token(cx, base.ts.clone(), String::new(), &account, audience)
        }
        other => Err(format!(
            "idtoken: unsupported credentials type: {}",
            go_quote(other)
        )),
    }
}

/// `impersonate.IDTokenSource(ctx, {Audience, TargetPrincipal, IncludeEmail: true})` with
/// the base credentials of its client.
fn impersonated_id_token(
    cx: &Ctx,
    base: Arc<dyn Source>,
    quota_project: String,
    target: &str,
    audience: &str,
) -> Result<Cached, String> {
    if audience.is_empty() {
        return Err("impersonate: an audience must be provided".into());
    }
    if target.is_empty() {
        return Err("impersonate: a target service account must be provided".into());
    }
    let cx2 = cx.clone();
    let target = target.to_string();
    let audience = audience.to_string();
    Ok(Cached::new(None, cx.clock.clone(), move || {
        let url = format!("{IAM}/v1/projects/-/serviceAccounts/{target}:generateIdToken");
        let body = format!(
            "{{\"audience\":{},\"includeEmail\":true}}",
            gojson::marshal_string(&audience)
        );
        let now = cx2.clock.now();
        let b = base.token().map_err(|e| {
            format!(
                "impersonate: unable to generate ID token: Post {}: {}",
                go_quote(&url),
                o2_text(e)
            )
        })?;
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Authorization".to_string(), b.auth_header()),
        ];
        if !quota_project.is_empty() {
            headers.push(("X-Goog-User-Project".into(), quota_project.clone()));
        }
        let req = Request {
            method: "POST".into(),
            url: url.clone(),
            headers,
            body: Some(body.into_bytes()),
            profile: ClientProfile::ApiImpersonate,
            body_limit: Some(1 << 20),
        };
        let resp = match cx2.http.round_trip(&req) {
            Ok(r) => r,
            Err(HttpError::NewRequest(t)) => {
                return Err(format!("impersonate: unable to create request: {t}"));
            }
            Err(HttpError::Do { text, .. }) => {
                return Err(format!("impersonate: unable to generate ID token: {text}"));
            }
            Err(HttpError::ReadBody(t)) => {
                return Err(format!("impersonate: unable to read body: {t}"));
            }
            Err(HttpError::Unsupported(u)) => {
                return Err(format!("impersonate: unable to generate ID token: {u}"));
            }
        };
        if !(200..=299).contains(&resp.status_code) {
            return Err(format!(
                "impersonate: status code {}: {}",
                resp.status_code,
                crate::arrow::go_string(&resp.body)
            ));
        }
        let j = gojson::parse(&resp.body).ok_or_else(|| {
            format!(
                "impersonate: unable to parse response: {}",
                gojson::syntax_error(&resp.body)
            )
        })?;
        let tok = gojson::string_field(&j, "token")
            .map_err(|_| {
                format!(
                    "impersonate: unable to parse response: {}",
                    gojson::field_type_error(
                        j.field("token"),
                        "generateIDTokenResponse",
                        "token",
                        "string"
                    )
                )
            })?
            .unwrap_or_default();
        Ok(Token {
            value: tok,
            token_type: String::new(),
            expiry: Some(now.add_secs(3600)),
            token_source: String::new(),
        })
    }))
}

/// A service-account key's `jwt.Config` with `target_audience` and `UseIDToken`
/// (`google.JWTConfigFromJSON` + idtoken).
struct JwtId {
    email: String,
    key: Vec<u8>,
    kid: String,
    token_url: String,
    audience: String,
}

impl JwtId {
    fn from_json(j: &JValue, audience: &str) -> Result<JwtId, String> {
        let s = |k: &str| -> Result<String, String> {
            gojson::string_field(j, k)
                .map(Option::unwrap_or_default)
                .map_err(|_| {
                    gojson::field_type_error(j.field(k), "google.credentialsFile", k, "string")
                })
        };
        let mut token_url = s("token_uri")?;
        if token_url.is_empty() {
            token_url = gcpauth::authlib::GOOGLE_TOKEN_URL.into();
        }
        Ok(JwtId {
            email: s("client_email")?,
            key: s("private_key")?.into_bytes(),
            kid: s("private_key_id")?,
            token_url,
            audience: audience.to_string(),
        })
    }

    /// `jwtSource.Token` with `UseIDToken`.
    fn token(&self, cx: &Ctx) -> Result<Token, String> {
        let key = gcpauth::keys::parse_rsa_key(&self.key).map_err(|e| match e {
            gcpauth::keys::KeyError::EmptyDer => "private key should be a PEM or plain PKCS1 or PKCS8; parse error: asn1: syntax error: sequence truncated".to_string(),
            gcpauth::keys::KeyError::Unsupported(u) => u,
        })?;
        let now = cx.clock.now().add_secs(-10);
        let iat = now.unix();
        let exp = now.add_secs(3600).unix();
        let mut header = String::from("{\"alg\":\"RS256\",\"typ\":\"JWT\"");
        if !self.kid.is_empty() {
            header.push_str(&format!(",\"kid\":{}", gojson::marshal_string(&self.kid)));
        }
        header.push('}');
        let claims = format!(
            "{{\"iss\":{},\"aud\":{},\"exp\":{exp},\"iat\":{iat},\"target_audience\":{}}}",
            gojson::marshal_string(&self.email),
            gojson::marshal_string(&self.token_url),
            gojson::marshal_string(&self.audience)
        );
        let input = format!(
            "{}.{}",
            gcpauth::keys::b64url(header.as_bytes()),
            gcpauth::keys::b64url(claims.as_bytes())
        );
        let sig = gcpauth::keys::sign_rs256(&key, input.as_bytes())?;
        let assertion = format!("{input}.{}", gcpauth::keys::b64url(&sig));
        let body = format!(
            "assertion={}&grant_type={}",
            gcpauth::http::query_escape(&assertion),
            gcpauth::http::query_escape("urn:ietf:params:oauth:grant-type:jwt-bearer")
        );
        let req = Request {
            method: "POST".into(),
            url: self.token_url.clone(),
            headers: vec![(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: Some(body.into_bytes()),
            profile: ClientProfile::Oauth2Default,
            body_limit: Some(1 << 20),
        };
        let resp = match cx.http.round_trip(&req) {
            Ok(r) => r,
            Err(HttpError::Do { text, .. }) | Err(HttpError::NewRequest(text)) => {
                return Err(format!("oauth2: cannot fetch token: {text}"));
            }
            Err(HttpError::ReadBody(t)) | Err(HttpError::Unsupported(t)) => {
                return Err(format!("oauth2: cannot fetch token: {t}"));
            }
        };
        if !(200..=299).contains(&resp.status_code) {
            let r = crate::env::HttpResponse {
                status_code: resp.status_code,
                status: resp.status.clone(),
                headers: resp.headers.clone(),
                body: resp.body.clone(),
            };
            return Err(match crate::sqlgo::parse_token_response(&r) {
                Err(e) => e.to_string(),
                Ok(_) => format!(
                    "oauth2: cannot fetch token: {}\nResponse: {}",
                    resp.status,
                    crate::arrow::go_string(&resp.body)
                ),
            });
        }
        let j = gojson::parse(&resp.body).ok_or_else(|| {
            format!(
                "oauth2: cannot fetch token: {}",
                gojson::syntax_error(&resp.body)
            )
        })?;
        let id = gojson::string_field(&j, "id_token")
            .map_err(|_| {
                "oauth2: cannot fetch token: json: cannot unmarshal into id_token".to_string()
            })?
            .unwrap_or_default();
        if id.is_empty() {
            return Err("oauth2: response doesn't have JWT token".into());
        }
        let exp = jws_exp(&id).map_err(|e| format!("oauth2: error decoding JWT token: {e}"))?;
        Ok(Token {
            value: id,
            token_type: gojson::string_field(&j, "token_type")
                .ok()
                .flatten()
                .unwrap_or_default(),
            expiry: Some(Instant(i128::from(exp) * SEC)),
            token_source: String::new(),
        })
    }
}

/// `jws.Decode(token).Exp`.
fn jws_exp(tok: &str) -> Result<i64, String> {
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() < 2 {
        return Err("jws: invalid token received".into());
    }
    let payload = b64url_decode(parts[1]).ok_or("illegal base64 data at input byte 0")?;
    let j = gojson::parse(&payload).ok_or_else(|| gojson::syntax_error(&payload))?;
    match j.field("exp") {
        None | Some(JValue::Null) => Ok(0),
        Some(JValue::Num(n)) => n.parse::<i64>().map_err(|_| {
            format!(
                "json: cannot unmarshal number {n} into Go struct field ClaimSet.exp of type int64"
            )
        }),
        Some(v) => Err(gojson::field_type_error(
            Some(v),
            "ClaimSet",
            "exp",
            "int64",
        )),
    }
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        })
    };
    let s = s.trim_end_matches('=');
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        acc = (acc << 6) | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// `google-id` `Configure` (after the group and host checks): Err(text) is Go's error.
pub fn google_id(env: Arc<dyn Env>, host: &str, sa: &str) -> Result<GoogleProvider, String> {
    let cx = ctx(env.clone());
    // impersonate.IDTokenSource: htransport.NewClient's base credentials.
    let client = gcpauth::apiimpersonate::old_client(&cx).map_err(|e| {
        format!("could not obtain OIDC token. {e} Running 'gcloud auth application-default login' may help")
    })?;
    let inner = impersonated_id_token(
        &cx,
        client.creds.ts.clone(),
        client.quota_project.clone(),
        sa,
        host,
    )
    .map_err(|e| {
        format!("could not obtain OIDC token. {e} Running 'gcloud auth application-default login' may help")
    })?;
    // impersonate.CredentialsTokenSource({TargetPrincipal, Scopes: cloud-platform, compute}).
    let platform = match gcpauth::apiimpersonate::old_client(&cx) {
        Ok(c) => {
            let cx2 = cx.clone();
            let sa = sa.to_string();
            Some(Cached::new(None, cx.clock.clone(), move || {
                generate_access_token(&cx2, &c, &sa)
            }))
        }
        Err(e) => {
            env.log(&format!(
                "[WARN] Failed to create GCP SA access token source: {e}. Proceeding without SA token."
            ));
            None
        }
    };
    if platform.is_some() {
        env.log("[INFO] Using Google Default Application Credentials");
    }
    Ok(GoogleProvider {
        inner,
        secondary: platform,
    })
}

/// `impersonatedTokenSource.Token` (`generateAccessToken`, one hour).
fn generate_access_token(
    cx: &Ctx,
    client: &gcpauth::apiimpersonate::OldClient,
    target: &str,
) -> Result<Token, String> {
    let scopes: Vec<String> = SCOPES.iter().map(|s| s.to_string()).collect();
    let body = gcpauth::authlib::generate_access_token_body(&[], "3600s", &scopes);
    let url = format!("{IAM}/v1/projects/-/serviceAccounts/{target}:generateAccessToken");
    let base = client.creds.ts.token().map_err(|e| {
        format!(
            "impersonate: unable to generate access token: Post {}: {}",
            go_quote(&url),
            o2_text(e)
        )
    })?;
    let mut headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Authorization".to_string(), base.auth_header()),
    ];
    if !client.quota_project.is_empty() {
        headers.push(("X-Goog-User-Project".into(), client.quota_project.clone()));
    }
    let req = Request {
        method: "POST".into(),
        url,
        headers,
        body: Some(body.into_bytes()),
        profile: ClientProfile::ApiImpersonate,
        body_limit: Some(1 << 20),
    };
    let resp = match cx.http.round_trip(&req) {
        Ok(r) => r,
        Err(HttpError::NewRequest(t)) => {
            return Err(format!("impersonate: unable to create request: {t}"));
        }
        Err(HttpError::Do { text, .. }) | Err(HttpError::Unsupported(text)) => {
            return Err(format!(
                "impersonate: unable to generate access token: {text}"
            ));
        }
        Err(HttpError::ReadBody(t)) => {
            return Err(format!("impersonate: unable to read body: {t}"));
        }
    };
    if !(200..=299).contains(&resp.status_code) {
        return Err(format!(
            "impersonate: status code {}: {}",
            resp.status_code,
            crate::arrow::go_string(&resp.body)
        ));
    }
    let j = gojson::parse(&resp.body).ok_or_else(|| {
        format!(
            "impersonate: unable to parse response: {}",
            gojson::syntax_error(&resp.body)
        )
    })?;
    let s = |k: &str| {
        gojson::string_field(&j, k)
            .ok()
            .flatten()
            .unwrap_or_default()
    };
    let expiry = gcpauth::gotime::parse_rfc3339(&s("expireTime")).map_err(|e| {
        format!(
            "impersonate: unable to parse expiry: {}",
            e.unwrap_or_else(|| "invalid expireTime".into())
        )
    })?;
    Ok(Token {
        value: s("accessToken"),
        token_type: String::new(),
        expiry: Some(expiry),
        token_source: String::new(),
    })
}
