//! `golang.org/x/oauth2` v0.38.0 / `golang.org/x/oauth2/google`: `CredentialsFromJSON*`,
//! `FindDefaultCredentials`, the JWT-bearer (`jwt.Config`) and refresh-token
//! (`oauth2.Config`) token sources, the metadata `computeSource`, `ReuseTokenSource` and
//! `RetrieveError`.

use std::sync::{Arc, Mutex};

use crate::authlib::{
    ADC_SETUP, GOOGLE_TOKEN_URL, body_text, decode_err, q, read_file, unmarshal, well_known_file,
    wrap,
};
use crate::gojson;
use crate::gotime::Clock;
use crate::http::{ClientProfile, HttpError, Request, Response, Values, media_type};
use crate::keys::{Claims, KeyError, encode_jws_oauth2, parse_rsa_key};
use crate::metadata;
use crate::structs::*;
use crate::token::Token;
use crate::{Ctx, Error, Result, go, unsupported};

/// `oauth2.RetrieveError` (kept structured: the auth adapter prints it differently).
#[derive(Debug, Clone)]
pub struct RetrieveError {
    pub status_code: u16,
    pub status: String,
    pub body: Vec<u8>,
    pub code: String,
    pub description: String,
    pub uri: String,
}

impl RetrieveError {
    /// `RetrieveError.Error()`.
    pub fn text(&self) -> Result<String> {
        if !self.code.is_empty() {
            let mut s = format!("oauth2: {}", q(&self.code)?);
            if !self.description.is_empty() {
                s.push_str(&format!(" {}", q(&self.description)?));
            }
            if !self.uri.is_empty() {
                s.push_str(&format!(" {}", q(&self.uri)?));
            }
            return Ok(s);
        }
        Ok(format!(
            "oauth2: cannot fetch token: {}\nResponse: {}",
            self.status,
            body_text(&self.body)?
        ))
    }

    /// `oauth2adapt.AuthErrorFromRetrieveError(e).Error()`.
    pub fn auth_text(&self) -> Result<String> {
        Ok(format!(
            "auth: cannot fetch token: {}\nResponse: {}",
            self.status_code,
            body_text(&self.body)?
        ))
    }

    fn from(resp: &Response) -> Self {
        RetrieveError {
            status_code: resp.status_code,
            status: resp.status.clone(),
            body: resp.body.clone(),
            code: String::new(),
            description: String::new(),
            uri: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum O2Err {
    Retrieve(Box<RetrieveError>),
    E(Error),
}

impl From<Error> for O2Err {
    fn from(e: Error) -> Self {
        O2Err::E(e)
    }
}

impl O2Err {
    /// The text Go prints for the error (`err.Error()`).
    pub fn into_error(self) -> Error {
        match self {
            O2Err::E(e) => e,
            O2Err::Retrieve(r) => match r.text() {
                Ok(t) => Error::Go(t),
                Err(e) => e,
            },
        }
    }
}

pub type O2Result<T> = std::result::Result<T, O2Err>;

/// `oauth2.TokenSource`.
pub trait Source: Send + Sync {
    fn token(&self) -> O2Result<Token>;
}

/// `oauth2.reuseTokenSource` (10s default expiry delta).
pub struct Reuse {
    t: Mutex<Option<Token>>,
    src: Arc<dyn Source>,
    clock: Arc<dyn Clock>,
}

impl Reuse {
    pub fn new(src: Arc<dyn Source>, clock: Arc<dyn Clock>) -> Self {
        Reuse {
            t: Mutex::new(None),
            src,
            clock,
        }
    }
}

impl Source for Reuse {
    fn token(&self) -> O2Result<Token> {
        let mut t = match self.t.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let now = self.clock.now();
        if let Some(tok) = t.as_ref()
            && !tok.value.is_empty()
            && tok
                .expiry
                .is_none_or(|e| !(e.add_nanos(-10 * crate::gotime::SECOND) < now))
        {
            return Ok(tok.clone());
        }
        let n = self.src.token()?;
        *t = Some(n.clone());
        Ok(n)
    }
}

/// `google.Credentials` as tbls' code paths use them.
#[derive(Clone)]
pub struct O2Creds {
    /// `Credentials.JSON` (empty for metadata credentials).
    pub json: Vec<u8>,
    pub ts: Arc<dyn Source>,
    /// `Credentials.universeDomain` ("" = "googleapis.com"; metadata credentials are not
    /// asked for theirs on the paths tbls uses).
    pub universe_domain: String,
}

fn oauth2_parse_key_error(e: KeyError) -> Error {
    match e {
        KeyError::EmptyDer => go(
            "private key should be a PEM or plain PKCS1 or PKCS8; parse error: asn1: syntax error: sequence truncated",
        ),
        KeyError::Unsupported(u) => Error::Unsupported(u),
    }
}

/// `jwt.Config.TokenSource`'s `jwtSource`.
struct JwtSource {
    ctx: Ctx,
    email: String,
    private_key: Vec<u8>,
    kid: String,
    scopes: Vec<String>,
    token_url: String,
    audience: String,
}

impl Source for JwtSource {
    fn token(&self) -> O2Result<Token> {
        let key = parse_rsa_key(&self.private_key).map_err(oauth2_parse_key_error)?;
        let now = self.ctx.clock.now().add_secs(-10);
        let scope = self.scopes.join(" ");
        let aud = if self.audience.is_empty() {
            &self.token_url
        } else {
            &self.audience
        };
        let claims = Claims {
            iss: &self.email,
            scope: &scope,
            aud,
            exp: now.add_secs(3600).unix(),
            iat: now.unix(),
            sub: "",
            prn: "",
        };
        let payload = encode_jws_oauth2(&self.kid, &claims, &key).map_err(Error::Unsupported)?;
        let mut v = Values::default();
        v.set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer");
        v.set("assertion", &payload);
        let req = Request {
            method: "POST".into(),
            url: self.token_url.clone(),
            headers: vec![(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: Some(v.encode().into_bytes()),
            profile: ClientProfile::Oauth2Default,
            body_limit: Some(1 << 20),
        };
        let resp = match self.ctx.http.round_trip(&req) {
            Ok(r) => r,
            Err(HttpError::NewRequest(t))
            | Err(HttpError::Do { text: t, .. })
            | Err(HttpError::ReadBody(t)) => {
                return Err(go(format!("oauth2: cannot fetch token: {t}")).into());
            }
            Err(HttpError::Unsupported(u)) => return Err(Error::Unsupported(u).into()),
        };
        if !(200..=299).contains(&resp.status_code) {
            return Err(O2Err::Retrieve(Box::new(RetrieveError::from(&resp))));
        }
        let res = unmarshal(&resp.body, &OAUTH2_JWT_TOKEN_RES)
            .map_err(|e| wrap("oauth2: cannot fetch token: ", e))?;
        if !res.str("id_token").is_empty() {
            return Err(unsupported(
                "an id_token in a JWT-bearer token response (oauth2/jws.Decode)",
            )
            .into());
        }
        let secs = res.int("expires_in");
        let expiry = if secs > 0 {
            Some(crate::external::after_secs(&self.ctx, secs)?)
        } else {
            None
        };
        Ok(Token {
            value: res.str("access_token"),
            token_type: res.str("token_type"),
            expiry,
            token_source: gojson::map_string_value(&resp.body, "oauth2.google.tokenSource")
                .unwrap_or_default(),
        })
    }
}

/// `oauth2.tokenRefresher` (`AuthStyleInParams`).
struct Refresher {
    ctx: Ctx,
    client_id: String,
    client_secret: String,
    token_url: String,
    refresh_token: Mutex<String>,
}

impl Source for Refresher {
    fn token(&self) -> O2Result<Token> {
        let mut rt = match self.refresh_token.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if rt.is_empty() {
            return Err(go("oauth2: token expired and refresh token is not set").into());
        }
        let mut v = Values::default();
        v.set("grant_type", "refresh_token");
        v.set("refresh_token", &rt);
        if !self.client_id.is_empty() {
            v.set("client_id", &self.client_id);
        }
        if !self.client_secret.is_empty() {
            v.set("client_secret", &self.client_secret);
        }
        let req = Request {
            method: "POST".into(),
            url: self.token_url.clone(),
            headers: vec![(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: Some(v.encode().into_bytes()),
            profile: ClientProfile::Oauth2Default,
            body_limit: Some(1 << 20),
        };
        let resp = match self.ctx.http.round_trip(&req) {
            Ok(r) => r,
            Err(HttpError::NewRequest(t)) | Err(HttpError::Do { text: t, .. }) => {
                return Err(go(t).into());
            }
            Err(HttpError::ReadBody(t)) => {
                return Err(go(format!("oauth2: cannot fetch token: {t}")).into());
            }
            Err(HttpError::Unsupported(u)) => return Err(Error::Unsupported(u).into()),
        };
        let (tok, mut new_rt) = parse_token_response(&self.ctx, &resp)?;
        if new_rt.is_empty() {
            new_rt = rt.clone();
        }
        if *rt != new_rt {
            *rt = new_rt;
        }
        Ok(tok)
    }
}

/// `internal.doTokenRoundTrip`'s response handling: (token, refresh token).
fn parse_token_response(ctx: &Ctx, r: &Response) -> O2Result<(Token, String)> {
    let failure = !(200..=299).contains(&r.status_code);
    let mut re = RetrieveError::from(r);
    let content = media_type(&r.header("Content-Type"))
        .ok_or_else(|| unsupported("a token response Content-Type with parameters"))?;
    let (token, rt);
    match content.as_str() {
        "application/x-www-form-urlencoded" | "text/plain" => {
            let body = body_text(&r.body)?;
            let (vals, err) = crate::http::parse_query(&body)
                .map_err(|_| unsupported("a form token response with non-UTF-8 values"))?;
            if err {
                if failure {
                    return Err(O2Err::Retrieve(Box::new(re)));
                }
                return Err(unsupported("a form token response url.ParseQuery rejects").into());
            }
            re.code = vals.get("error");
            re.description = vals.get("error_description");
            re.uri = vals.get("error_uri");
            let e = vals.get("expires_in");
            let d = e.strip_prefix(['+', '-']).unwrap_or(&e);
            let expires = if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) {
                e.parse::<i64>()
                    .map_err(|_| unsupported("an out-of-range expires_in"))?
            } else {
                0
            };
            token = Token {
                value: vals.get("access_token"),
                token_type: vals.get("token_type"),
                expiry: if expires != 0 {
                    Some(crate::external::after_secs(ctx, expires)?)
                } else {
                    None
                },
                token_source: String::new(),
            };
            rt = vals.get("refresh_token");
        }
        _ => {
            let tj = match gojson::unmarshal_struct(&r.body, &OAUTH2_TOKEN_JSON) {
                Ok(t) => t,
                Err(e) => {
                    if failure {
                        return Err(O2Err::Retrieve(Box::new(re)));
                    }
                    return Err(wrap("oauth2: cannot parse json: ", decode_err(e)).into());
                }
            };
            re.code = tj.str("error");
            re.description = tj.str("error_description");
            re.uri = tj.str("error_uri");
            let n = tj.int("expires_in");
            token = Token {
                value: tj.str("access_token"),
                token_type: tj.str("token_type"),
                expiry: if n != 0 {
                    Some(crate::external::after_secs(ctx, n)?)
                } else {
                    None
                },
                token_source: String::new(),
            };
            rt = tj.str("refresh_token");
        }
    }
    if failure || !re.code.is_empty() {
        return Err(O2Err::Retrieve(Box::new(re)));
    }
    if token.value.is_empty() {
        return Err(go("oauth2: server response missing access_token").into());
    }
    Ok((token, rt))
}

/// `google.computeSource`.
struct ComputeSource {
    ctx: Ctx,
    scopes: Vec<String>,
}

impl Source for ComputeSource {
    fn token(&self) -> O2Result<Token> {
        if !metadata::on_gce(&self.ctx) {
            return Err(go(
                "oauth2/google: can't get a token from the metadata service; not running on GCE",
            )
            .into());
        }
        let mut uri = "instance/service-accounts/default/token".to_string();
        if !self.scopes.is_empty() {
            let mut v = Values::default();
            v.set("scopes", &self.scopes.join(","));
            uri = format!("{uri}?{}", v.encode());
        }
        let body = metadata::get(&self.ctx, &uri, ClientProfile::Metadata)
            .map_err(crate::authlib::md_err)?;
        let res = gojson::decoder_decode_struct(body.as_bytes(), &OAUTH2_TOKEN).map_err(|e| {
            wrap(
                "oauth2/google: invalid token JSON from metadata: ",
                decode_err(e),
            )
        })?;
        let secs = res.int("expires_in");
        let value = res.str("access_token");
        if secs == 0 || value.is_empty() {
            return Err(go("oauth2/google: incomplete token received from metadata").into());
        }
        Ok(Token {
            value,
            token_type: res.str("token_type"),
            expiry: Some(crate::external::after_secs(&self.ctx, secs)?),
            token_source: "compute-metadata".into(),
        })
    }
}

/// `google.CredentialsFromJSONWithParams(ctx, json, params)` with `params.Scopes = scopes`
/// and `params.TokenURL = token_url_param`.
pub fn credentials_from_json_with_params(
    ctx: &Ctx,
    json: &[u8],
    scopes: &[String],
    token_url_param: &str,
) -> Result<O2Creds> {
    // ConfigFromJSON (errors ignored).
    if let Ok(j) = gojson::unmarshal_struct(json, &OAUTH2_CONFIG_JSON) {
        let c = j.rec("web").or_else(|| j.rec("installed"));
        if let Some(c) = c
            && !c.strs("redirect_uris").unwrap_or_default().is_empty()
        {
            return Err(unsupported(
                "OAuth client (web/installed) credentials: Go uses a nil 3-legged auth handler",
            ));
        }
    }
    let f = unmarshal(json, &OAUTH2_CREDENTIALS_FILE)?;
    let typ = f.str("type");
    let universe_domain = if typ == "authorized_user" {
        "googleapis.com".to_string()
    } else {
        f.str("universe_domain")
    };
    let ts: Arc<dyn Source> = match typ.as_str() {
        "service_account" => {
            let mut token_url = f.str("token_uri");
            if token_url.is_empty() {
                token_url = GOOGLE_TOKEN_URL.into();
            }
            Arc::new(Reuse::new(
                Arc::new(JwtSource {
                    ctx: ctx.clone(),
                    email: f.str("client_email"),
                    private_key: f.str("private_key").into_bytes(),
                    kid: f.str("private_key_id"),
                    scopes: scopes.to_vec(),
                    token_url,
                    audience: f.str("audience"),
                }),
                ctx.clock.clone(),
            ))
        }
        "authorized_user" => {
            let mut token_url = f.str("token_uri");
            if token_url.is_empty() {
                token_url = if token_url_param.is_empty() {
                    GOOGLE_TOKEN_URL.into()
                } else {
                    token_url_param.into()
                };
            }
            Arc::new(Reuse::new(
                Arc::new(Refresher {
                    ctx: ctx.clone(),
                    client_id: f.str("client_id"),
                    client_secret: f.str("client_secret"),
                    token_url,
                    refresh_token: Mutex::new(f.str("refresh_token")),
                }),
                ctx.clock.clone(),
            ))
        }
        "gdch_service_account" => {
            return Err(unsupported(
                "gdch_service_account credentials in golang.org/x/oauth2/google",
            ));
        }
        "external_account"
        | "external_account_authorized_user"
        | "impersonated_service_account" => {
            return Err(unsupported(format!(
                "{typ} credentials through golang.org/x/oauth2/google (tbls' impersonation path)"
            )));
        }
        "" => return Err(go("missing 'type' field in credentials")),
        other => return Err(go(format!("unknown credential type: {}", q(other)?))),
    };
    Ok(O2Creds {
        json: json.to_vec(),
        ts,
        universe_domain,
    })
}

/// `google.CredentialsFromJSONWithTypeAndParams(ctx, json, credType, params{Scopes})`.
pub fn credentials_from_json_with_type_and_params(
    ctx: &Ctx,
    json: &[u8],
    cred_type: &str,
    scopes: &[String],
) -> Result<O2Creds> {
    let t = unmarshal(json, &OAUTH2_TYPE_ONLY)?.str("type");
    if t != cred_type {
        return Err(go(format!(
            "google: expected credential type {}, found {}",
            q(cred_type)?,
            q(&t)?
        )));
    }
    credentials_from_json_with_params(ctx, json, scopes, "")
}

/// `google.FindDefaultCredentials(ctx, scopes...)`.
pub fn find_default_credentials(ctx: &Ctx, scopes: &[String]) -> Result<O2Creds> {
    let gac = ctx.env.get("GOOGLE_APPLICATION_CREDENTIALS");
    if !gac.is_empty() {
        let r =
            read_file(&gac).and_then(|b| credentials_from_json_with_params(ctx, &b, scopes, ""));
        return r.map_err(|e| {
            wrap(
                "google: error getting credentials using GOOGLE_APPLICATION_CREDENTIALS environment variable: ",
                e,
            )
        });
    }
    let wk = well_known_file(ctx)?;
    if let Ok(b) = crate::gofs::read_file(&wk, None) {
        return credentials_from_json_with_params(ctx, &b, scopes, "");
    }
    if metadata::on_gce(ctx) {
        let _ = metadata::project_id(ctx);
        let cs: Arc<dyn Source> = Arc::new(ComputeSource {
            ctx: ctx.clone(),
            scopes: scopes.to_vec(),
        });
        return Ok(O2Creds {
            json: Vec::new(),
            ts: Arc::new(Reuse::new(cs, ctx.clock.clone())),
            universe_domain: String::new(),
        });
    }
    Err(go(format!(
        "google: could not find default credentials. See {ADC_SETUP} for more information"
    )))
}

/// `oauth2adapt.TokenProviderFromTokenSource(ts)`: errors that are a `RetrieveError`
/// become `auth.Error`s, the type is normalised and the token source metadata kept.
pub struct AuthAdapter(pub Arc<dyn Source>);

impl crate::token::TokenProvider for AuthAdapter {
    fn token(&self) -> crate::token::TResult<Token> {
        match self.0.token() {
            Ok(t) => Ok(Token {
                token_type: t.oauth2_type(),
                ..t
            }),
            Err(O2Err::Retrieve(r)) => Err(crate::token::TokErr::status(
                Error::Go(r.auth_text()?),
                r.status_code,
            )),
            Err(O2Err::E(e)) => Err(e.into()),
        }
    }
}
