//! `cloud.google.com/go/auth` (v0.24.1-0.20261001053825-dbc26066f70a): `credentials.
//! DetectDefault` and the credential file types, the 2LO/3LO/self-signed JWT/impersonation/
//! STS token providers and the compute (metadata) provider.

use std::sync::{Arc, Mutex};

use crate::gojson::{self, AnyVal, DecodeError, Rec, StructDef};
use crate::gotime::{Instant, parse_rfc3339};
use crate::http::{ClientProfile, HttpError, Request, Response, Values, media_type};
use crate::keys::{Claims, Signer, encode_jws_auth, parse_signer};
use crate::metadata::{self, ComputeUniverseDomain, MdError};
use crate::structs::*;
use crate::token::{TResult, TokErr, Token, TokenProvider, auth_cache};
use crate::{Ctx, Error, Result, go};

pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const ADC_SETUP: &str = "https://cloud.google.com/docs/authentication/external/set-up-adc";
pub const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
/// `impersonate.defaultClientOptions` default scopes.
pub const API_DEFAULT_SCOPES: &[&str] = &[CLOUD_PLATFORM_SCOPE];
const BODY_LIMIT: usize = 1 << 20;

/// `json.Unmarshal` into a struct, mapping errors to this crate's errors (the text as is).
pub fn unmarshal(data: &[u8], def: &'static StructDef) -> Result<Rec> {
    gojson::unmarshal_struct(data, def).map_err(decode_err)
}

/// `var f *T; json.Unmarshal(data, &f)` (the `credsfile.Parse*` functions).
pub fn unmarshal_ptr(data: &[u8], def: &'static StructDef) -> Result<Rec> {
    gojson::unmarshal_struct_ptr(data, def).map_err(decode_err)
}

pub fn decode_err(e: DecodeError) -> Error {
    match e {
        DecodeError::Go(t) | DecodeError::Unsupported(t) => Error::Go(t),
    }
}

/// Wrap a Go error text with a prefix (`fmt.Errorf("p: %w", err)`).
pub fn wrap(prefix: &str, e: Error) -> Error {
    match e {
        Error::Go(t) => Error::Go(format!("{prefix}{t}")),
        u => u,
    }
}

/// The body as a Go string inside an error text (`%s` of `[]byte`; bytes that are not
/// UTF-8 are shown as U+FFFD).
pub fn body_text(b: &[u8]) -> Result<String> {
    Ok(String::from_utf8_lossy(b).into_owned())
}

/// `%q` (`strconv.Quote`).
pub fn q(s: &str) -> Result<String> {
    Ok(crate::goquote::quote_str(s))
}

/// Which universe domain the credentials report (`Credentials.UniverseDomain`).
#[derive(Clone)]
pub enum Universe {
    /// No provider: "googleapis.com".
    Default,
    /// A static value ("" reads as "googleapis.com").
    Static(String),
    /// The metadata server's `universe/universe-domain`.
    Compute(Arc<ComputeUniverseDomain>),
}

/// `auth.Credentials` as the transports use it.
#[derive(Clone)]
pub struct Creds {
    pub json: Option<Vec<u8>>,
    pub tp: Arc<dyn TokenProvider>,
    pub universe: Universe,
    /// The Regional Access Boundary provider the token provider is wrapped in
    /// (`GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED`), if any.
    pub rab: Option<Arc<crate::rab::DataProvider>>,
}

impl Creds {
    /// `Credentials.UniverseDomain(ctx)`.
    pub fn universe_domain(&self, ctx: &Ctx) -> Result<String> {
        let v = match &self.universe {
            Universe::Default => return Ok("googleapis.com".into()),
            Universe::Static(s) => s.clone(),
            Universe::Compute(c) => match c.get(ctx) {
                Ok(v) => v,
                Err(e) => return Err(md_err(e)),
            },
        };
        Ok(if v.is_empty() {
            "googleapis.com".into()
        } else {
            v
        })
    }

    /// `Credentials.QuotaProjectID(ctx)` (`internal.GetQuotaProject(json, "")`).
    pub fn quota_project_id(&self, ctx: &Ctx) -> String {
        get_quota_project(ctx, self.json.as_deref())
    }
}

pub fn md_err(e: MdError) -> Error {
    md_tok_err(e).err
}

/// A metadata error with its chain (`client.Do` errors are returned as they are).
pub fn md_tok_err(e: MdError) -> TokErr {
    match e {
        MdError::NotDefined(t) | MdError::Go(t) => Error::Go(t).into(),
        MdError::Do {
            text,
            timeout,
            temporary,
        } => TokErr {
            err: Error::Go(text),
            temporary,
            timeout,
            unexpected_eof: false,
        },
    }
}

/// `internal.GetQuotaProject(b, "")` (both libraries have the same logic).
pub fn get_quota_project(ctx: &Ctx, b: Option<&[u8]>) -> String {
    let env = ctx.env.get("GOOGLE_CLOUD_QUOTA_PROJECT");
    if !env.is_empty() {
        return env;
    }
    let Some(b) = b else {
        return String::new();
    };
    match gojson::unmarshal_struct(b, &QUOTA_PROJECT) {
        Ok(r) => r.str("quota_project_id"),
        Err(_) => String::new(),
    }
}

/// `credentials.DetectOptions` as the transports fill them for tbls.
#[derive(Clone, Debug, Default)]
pub struct DetectOptions {
    pub scopes: Vec<String>,
    pub audience: String,
    pub use_self_signed_jwt: bool,
    /// `DetectOptions.TokenURL` (user credentials; "" = `https://oauth2.googleapis.com/token`).
    /// The transports set `https://oauth2.mtls.googleapis.com/token` with a client
    /// certificate source.
    pub token_url: String,
    /// `DetectOptions.Client` was set (the transports' mTLS client, with a client
    /// certificate source): external accounts use it (`IsDefaultClient` false).
    pub custom_client: bool,
}

/// `credentials.GoogleMTLSTokenURL`.
pub const GOOGLE_MTLS_TOKEN_URL: &str = "https://oauth2.mtls.googleapis.com/token";

/// The home directory Go's `credsfile.guessUnixHomeDir` uses: `HOME`, else the user
/// database's home (`user.Current`), else "". OS bytes.
pub fn home_dir_os(ctx: &Ctx) -> std::ffi::OsString {
    match ctx.env.lookup_os("HOME") {
        Some(h) if !h.is_empty() => h,
        _ => gosys::user::current_home_dir()
            .map(Into::into)
            .unwrap_or_default(),
    }
}

/// [`home_dir_os`] as text (U+FFFD for bytes that are not UTF-8).
pub fn home_dir(ctx: &Ctx) -> Result<String> {
    Ok(home_dir_os(ctx).to_string_lossy().into_owned())
}

/// The application default credentials file: `filepath.Join(home, ".config", "gcloud",
/// "application_default_credentials.json")`, on windows `filepath.Join(APPDATA, "gcloud",
/// ...)`.
pub fn well_known_file_os(ctx: &Ctx) -> std::path::PathBuf {
    if cfg!(windows) {
        let appdata = ctx.env.lookup_os("APPDATA").unwrap_or_default();
        let joined = gosys::filepath::join(&[
            &appdata.to_string_lossy(),
            "gcloud",
            "application_default_credentials.json",
        ]);
        return std::path::PathBuf::from(joined);
    }
    let home = home_dir_os(ctx);
    match home.to_str() {
        // filepath.Join cleans lexically, as Go does.
        Some(h) => std::path::PathBuf::from(clean_join(&[
            h,
            ".config",
            "gcloud",
            "application_default_credentials.json",
        ])),
        // A home that is not UTF-8: its bytes, then the fixed part.
        None => {
            let mut p = std::path::PathBuf::from(&home);
            p.push(".config/gcloud/application_default_credentials.json");
            p
        }
    }
}

/// [`well_known_file_os`] as text.
pub fn well_known_file(ctx: &Ctx) -> Result<String> {
    Ok(well_known_file_os(ctx).to_string_lossy().into_owned())
}

/// Go `filepath.Join` (joins non-empty elements with '/', then `Clean`).
pub fn clean_join(parts: &[&str]) -> String {
    let joined: Vec<&str> = parts.iter().copied().filter(|p| !p.is_empty()).collect();
    clean(&joined.join("/"))
}

/// Go `filepath.Clean` (Unix).
pub fn clean(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let rooted = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if out.last().is_some_and(|l| *l != "..") {
                    out.pop();
                } else if !rooted {
                    out.push("..");
                }
            }
            s => out.push(s),
        }
    }
    let body = out.join("/");
    if rooted {
        format!("/{body}")
    } else if body.is_empty() {
        ".".into()
    } else {
        body
    }
}

pub fn read_file(path: &str) -> Result<Vec<u8>> {
    crate::gofs::read_file(path, None).map_err(|crate::gofs::FsError::Go(t)| Error::Go(t))
}

/// `os.ReadFile(os.Getenv(key))` with the value's OS bytes as the path.
pub fn read_env_file(ctx: &Ctx, key: &str) -> Result<Vec<u8>> {
    let os = ctx.env.lookup_os(key).unwrap_or_default();
    let display = os.to_string_lossy().into_owned();
    crate::gofs::read_file_os(std::path::Path::new(&os), &display, None)
        .map_err(|crate::gofs::FsError::Go(t)| Error::Go(t))
}

/// `credentials.DetectDefault(opts)`.
pub fn detect_default(ctx: &Ctx, opts: &DetectOptions) -> Result<Creds> {
    if !opts.scopes.is_empty() && !opts.audience.is_empty() {
        return Err(go("credentials: both scopes and audience were provided"));
    }
    let gac = ctx.env.get("GOOGLE_APPLICATION_CREDENTIALS");
    if !gac.is_empty() {
        let b = read_env_file(ctx, "GOOGLE_APPLICATION_CREDENTIALS")?;
        return read_credentials_file_json(ctx, &b, opts);
    }
    let wk = well_known_file_os(ctx);
    if let Ok(b) = crate::gofs::read_file_os(&wk, &wk.to_string_lossy(), None) {
        return read_credentials_file_json(ctx, &b, opts);
    }
    if metadata::on_gce(ctx) {
        let tp: Arc<dyn TokenProvider> = Arc::new(ComputeProvider {
            ctx: ctx.clone(),
            scopes: opts.scopes.clone(),
        });
        let ud = ComputeUniverseDomain::new();
        let rab = crate::rab::enabled(ctx)
            .then(|| crate::rab::DataProvider::new(ctx, crate::rab::Config::Gce(ud.clone())));
        return Ok(Creds {
            json: None,
            tp: auth_cache(tp, ctx.clock.clone()),
            universe: Universe::Compute(ud),
            rab,
        });
    }
    Err(go(format!(
        "credentials: could not find default credentials. See {ADC_SETUP} for more information"
    )))
}

pub fn read_credentials_file_json(ctx: &Ctx, b: &[u8], opts: &DetectOptions) -> Result<Creds> {
    // clientCredConfigFromJSON
    if let Ok(cc) = gojson::unmarshal_struct(b, &CLIENT_CREDENTIALS_FILE) {
        let c = cc.rec("web").or_else(|| cc.rec("installed"));
        if let Some(c) = c
            && !c.strs("redirect_uris").unwrap_or_default().is_empty()
        {
            return Err(go(
                "credentials: auth handler must be specified for this credential filetype",
            ));
        }
    }
    file_credentials(ctx, b, opts)
}

fn resolve_universe_domain(opts_ud: &str, file_ud: &str) -> String {
    if !opts_ud.is_empty() {
        opts_ud.to_string()
    } else {
        file_ud.to_string()
    }
}

/// `fileCredentials(b, opts)`.
pub fn file_credentials(ctx: &Ctx, b: &[u8], opts: &DetectOptions) -> Result<Creds> {
    let ft = unmarshal(b, &FILE_TYPE_CHECKER)?.str("type");
    if ft.is_empty() {
        return Err(go("credentials: unsupported unidentified file type"));
    }
    use crate::rab::{self, Config};
    let on = rab::enabled(ctx);
    let target_email = |url: &str| {
        rab::extract_service_account_email(url).map_err(|e| {
            go(format!(
                "credentials: could not extract target service account email for Regional Access Boundary: {e}"
            ))
        })
    };
    let (tp, universe, rab_cfg): (Arc<dyn TokenProvider>, String, Option<Config>) =
        match ft.as_str() {
            "service_account" => {
                let f = unmarshal_ptr(b, &SERVICE_ACCOUNT_FILE)?;
                let tp = handle_service_account(ctx, &f, opts)?;
                let ud = resolve_universe_domain("", &f.str("universe_domain"));
                let self_signed =
                    opts.use_self_signed_jwt || (!ud.is_empty() && ud != "googleapis.com");
                let cfg = (on && !self_signed).then(|| Config::ServiceAccount {
                    email: f.str("client_email"),
                    universe: ud.clone(),
                });
                (tp, ud, cfg)
            }
            "authorized_user" => {
                let f = unmarshal_ptr(b, &USER_CREDENTIALS_FILE)?;
                let tp = handle_user_credential(ctx, &f, opts)?;
                (tp, f.str("universe_domain"), None)
            }
            "external_account" => {
                let f = unmarshal_ptr(b, &EXTERNAL_ACCOUNT_FILE)?;
                let tp = crate::external::handle_external_account(ctx, &f, opts)?;
                let ud = resolve_universe_domain("", &f.str("universe_domain"));
                let cfg = if !on {
                    None
                } else {
                    let imp = f.str("service_account_impersonation_url");
                    Some(if imp.is_empty() {
                        rab::external_account_config(&f.str("audience"), &ud).map_err(go)?
                    } else {
                        Config::ServiceAccount {
                            email: target_email(&imp)?,
                            universe: ud.clone(),
                        }
                    })
                };
                (tp, ud, cfg)
            }
            "external_account_authorized_user" => {
                let f = unmarshal_ptr(b, &EXTERNAL_ACCOUNT_AUTHORIZED_USER_FILE)?;
                let tp = crate::external::handle_external_account_authorized_user(ctx, &f, opts)?;
                let ud = f.str("universe_domain");
                let cfg = if on {
                    Some(
                        rab::external_account_config(
                            &f.str("audience"),
                            &resolve_universe_domain("", &ud),
                        )
                        .map_err(go)?,
                    )
                } else {
                    None
                };
                (tp, ud, cfg)
            }
            "impersonated_service_account" => {
                let f = unmarshal_ptr(b, &IMPERSONATED_SA_FILE)?;
                let tp = handle_impersonated_service_account(ctx, &f, opts)?;
                let ud = resolve_universe_domain("", &f.str("universe_domain"));
                let cfg = if on {
                    Some(Config::ServiceAccount {
                        email: target_email(&f.str("service_account_impersonation_url"))?,
                        universe: ud.clone(),
                    })
                } else {
                    None
                };
                (tp, ud, cfg)
            }
            "gdch_service_account" => {
                // gdch.NewTokenProvider: the format, then the STS audience, which neither
                // BigQuery nor Spanner sets (DetectOptions.STSAudience), so the flow ends here
                // in Go too.
                let f = unmarshal_ptr(b, &GDCH_SERVICE_ACCOUNT_FILE)?;
                let v = f.str("format_version");
                if v != "1" {
                    return Err(go(format!(
                        "credentials: unsupported gdch_service_account format {}",
                        q(&v)?
                    )));
                }
                return Err(go(
                    "credentials: STSAudience must be set for the GDCH auth flows",
                ));
            }
            other => {
                return Err(go(format!(
                    "credentials: unsupported filetype {}",
                    q(other)?
                )));
            }
        };
    Ok(Creds {
        json: Some(b.to_vec()),
        tp: auth_cache(tp, ctx.clock.clone()),
        universe: Universe::Static(universe),
        rab: rab_cfg.map(|c| rab::DataProvider::new(ctx, c)),
    })
}

fn handle_service_account(
    ctx: &Ctx,
    f: &Rec,
    opts: &DetectOptions,
) -> Result<Arc<dyn TokenProvider>> {
    let ud = resolve_universe_domain("", &f.str("universe_domain"));
    if opts.use_self_signed_jwt || (!ud.is_empty() && ud != "googleapis.com") {
        return configure_self_signed_jwt(ctx, f, opts);
    }
    let email = f.str("client_email");
    let key = f.str("private_key");
    let mut token_url = f.str("token_uri");
    if token_url.is_empty() {
        token_url = GOOGLE_TOKEN_URL.into();
    }
    if email.is_empty() {
        return Err(go("auth: email must be provided"));
    }
    if key.is_empty() {
        return Err(go("auth: private key must be provided"));
    }
    Ok(Arc::new(TwoLegged {
        ctx: ctx.clone(),
        email,
        private_key: key.into_bytes(),
        kid: f.str("private_key_id"),
        scopes: opts.scopes.clone(),
        token_url,
    }))
}

fn configure_self_signed_jwt(
    ctx: &Ctx,
    f: &Rec,
    opts: &DetectOptions,
) -> Result<Arc<dyn TokenProvider>> {
    if opts.scopes.is_empty() && opts.audience.is_empty() {
        return Err(go("credentials: both scopes and audience are empty"));
    }
    let key = parse_signer(f.str("private_key").as_bytes())
        .map_err(|e| go(format!("credentials: could not parse key: {e}")))?;
    Ok(Arc::new(SelfSigned {
        ctx: ctx.clone(),
        email: f.str("client_email"),
        audience: opts.audience.clone(),
        scopes: opts.scopes.clone(),
        key,
        kid: f.str("private_key_id"),
    }))
}

fn handle_user_credential(
    ctx: &Ctx,
    f: &Rec,
    opts: &DetectOptions,
) -> Result<Arc<dyn TokenProvider>> {
    let client_id = f.str("client_id");
    let secret = f.str("client_secret");
    let rt = f.str("refresh_token");
    if client_id.is_empty() {
        return Err(go("auth: client ID must be provided"));
    }
    if secret.is_empty() {
        return Err(go("auth: client secret must be provided"));
    }
    if rt.is_empty() {
        return Err(go("auth: refresh token must be provided"));
    }
    let tp: Arc<dyn TokenProvider> = Arc::new(ThreeLegged {
        ctx: ctx.clone(),
        client_id,
        client_secret: secret,
        token_url: if opts.token_url.is_empty() {
            GOOGLE_TOKEN_URL.into()
        } else {
            opts.token_url.clone()
        },
        scopes: opts.scopes.clone(),
        refresh_token: Mutex::new(rt),
    });
    Ok(auth_cache(tp, ctx.clock.clone()))
}

fn handle_impersonated_service_account(
    ctx: &Ctx,
    f: &Rec,
    opts: &DetectOptions,
) -> Result<Arc<dyn TokenProvider>> {
    let url = f.str("service_account_impersonation_url");
    let Some(src) = f.raw("source_credentials").filter(|_| !url.is_empty()) else {
        return Err(go(
            "missing 'source_credentials' field or 'service_account_impersonation_url' in credentials",
        ));
    };
    let mut source_opts = opts.clone();
    source_opts.scopes = vec![CLOUD_PLATFORM_SCOPE.into()];
    let source = file_credentials(ctx, &src, &source_opts)?;
    let mut scopes = opts.scopes.clone();
    if scopes.is_empty() {
        scopes = f.strs("scopes").unwrap_or_default();
    }
    Ok(Arc::new(Impersonate {
        ctx: ctx.clone(),
        url,
        scopes,
        delegates: f.strs("delegates").unwrap_or_default(),
        tp: source.tp,
        lifetime_secs: 0,
    }))
}

// ---- token providers -------------------------------------------------------------------

/// Map a transport failure the way `internal.DoRequest` callers see it.
pub fn do_request(ctx: &Ctx, req: &Request) -> std::result::Result<Response, HttpError> {
    ctx.http.round_trip(req)
}

/// `auth.tokenProvider2LO`.
pub struct TwoLegged {
    ctx: Ctx,
    email: String,
    private_key: Vec<u8>,
    kid: String,
    scopes: Vec<String>,
    token_url: String,
}

impl TokenProvider for TwoLegged {
    fn token(&self) -> TResult<Token> {
        let key = parse_signer(&self.private_key).map_err(go)?;
        let now = self.ctx.clock.now().add_secs(-10);
        let iat = now.unix();
        let exp = now.add_secs(3600).unix();
        let scope = self.scopes.join(" ");
        let claims = Claims {
            iss: &self.email,
            scope: &scope,
            aud: &self.token_url,
            exp,
            iat,
            sub: "",
            prn: "",
        };
        let payload = encode_jws_auth(&self.kid, &claims, &key).map_err(go)?;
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
            profile: ClientProfile::AuthDefault,
            body_limit: Some(BODY_LIMIT),
        };
        let resp = match crate::internallog::round_trip_logged(&self.ctx, &req, "2LO token") {
            Ok(r) => r,
            Err(HttpError::NewRequest(t)) => return Err(go(t).into()),
            Err(e) => return Err(TokErr::transport("auth: cannot fetch token: ", &e)),
        };
        if !(200..300).contains(&resp.status_code) {
            return Err(TokErr::status(
                go(format!(
                    "auth: cannot fetch token: {}\nResponse: {}",
                    resp.status_code,
                    body_text(&resp.body)?
                )),
                resp.status_code,
            ));
        }
        let res = unmarshal(&resp.body, &AUTH_2LO_TOKEN_RES)
            .map_err(|e| wrap("auth: cannot fetch token: ", e))?;
        let mut token = Token {
            value: res.str("access_token"),
            token_type: res.str("token_type"),
            expiry: None,
            token_source: gojson::map_string_value(&resp.body, "auth.google.tokenSource")
                .unwrap_or_default(),
        };
        let secs = res.int("expires_in");
        if secs > 0 {
            token.expiry = Some(self.ctx.clock.now().add_secs(secs));
        }
        let id = res.str("id_token");
        if !id.is_empty() {
            let exp =
                decode_jws_exp(&id).map_err(|e| wrap("auth: error decoding JWT token: ", e))?;
            token.expiry = Some(Instant(i128::from(exp) * crate::gotime::SECOND));
        }
        Ok(token)
    }
}

/// `jwt.DecodeJWS(payload)`'s `Exp`.
fn decode_jws_exp(tok: &str) -> Result<i64> {
    let parts: Vec<&str> = tok.split('.').collect();
    let Some(p1) = parts.get(1) else {
        return Err(go("invalid token received"));
    };
    let decoded = crate::keys::go_raw_url_decode(p1).map_err(go)?;
    let c = gojson::decoder_decode_struct(&decoded, &AUTH_JWT_CLAIMS).map_err(decode_err)?;
    Ok(c.int("exp"))
}

/// `credentials.selfSignedTokenProvider`.
pub struct SelfSigned {
    ctx: Ctx,
    email: String,
    audience: String,
    scopes: Vec<String>,
    key: Signer,
    kid: String,
}

impl TokenProvider for SelfSigned {
    fn token(&self) -> TResult<Token> {
        let iat = self.ctx.clock.now();
        let exp = iat.add_secs(3600);
        let scope = self.scopes.join(" ");
        let c = Claims {
            iss: &self.email,
            sub: &self.email,
            aud: &self.audience,
            scope: &scope,
            iat: iat.unix(),
            exp: exp.unix(),
            prn: "",
        };
        let tok = encode_jws_auth(&self.kid, &c, &self.key)
            .map_err(|e| go(format!("credentials: could not encode JWT: {e}")))?;
        crate::internallog::logger(&self.ctx).debug(
            "created self-signed JWT",
            &[goslog::Attr::str("token", tok.as_str())],
        );
        Ok(Token {
            value: tok,
            token_type: "Bearer".into(),
            expiry: Some(exp),
            token_source: String::new(),
        })
    }
}

/// `auth.tokenProvider3LO` (refresh-token flow, `StyleInParams`).
pub struct ThreeLegged {
    pub ctx: Ctx,
    pub client_id: String,
    pub client_secret: String,
    pub token_url: String,
    pub scopes: Vec<String>,
    pub refresh_token: Mutex<String>,
}

impl TokenProvider for ThreeLegged {
    fn token(&self) -> TResult<Token> {
        let mut rt = match self.refresh_token.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if rt.is_empty() {
            return Err(go("auth: token expired and refresh token is not set").into());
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
            profile: ClientProfile::AuthDefault,
            body_limit: Some(BODY_LIMIT),
        };
        let resp = match crate::internallog::round_trip_logged(&self.ctx, &req, "3LO token") {
            Ok(r) => r,
            Err(e) => return Err(TokErr::transport("", &e)),
        };
        let (tok, new_rt) = parse_3lo_response(&self.ctx, &resp)?;
        if *rt != new_rt && !new_rt.is_empty() {
            *rt = new_rt;
        }
        Ok(tok)
    }
}

/// `auth.fetchToken`'s response handling: (token, refresh token).
fn parse_3lo_response(ctx: &Ctx, resp: &Response) -> TResult<(Token, String)> {
    let failure = !(200..=299).contains(&resp.status_code);
    let generic = || -> Result<Error> {
        Ok(go(format!(
            "auth: cannot fetch token: {}\nResponse: {}",
            resp.status_code,
            body_text(&resp.body)?
        )))
    };
    let content = media_type(&resp.header("Content-Type"));
    let (code, desc, uri, token, rt);
    match content.as_str() {
        "application/x-www-form-urlencoded" | "text/plain" => {
            let body = body_text(&resp.body)?;
            let (vals, err) = crate::http::parse_query(&body);
            if let Some(e) = err {
                if failure {
                    return Err(TokErr::status(generic()?, resp.status_code));
                }
                return Err(go(format!("auth: cannot parse response: {e}")).into());
            }
            code = vals.get("error");
            desc = vals.get("error_description");
            uri = vals.get("error_uri");
            let e = vals.get("expires_in");
            // strconv.Atoi: optional sign and digits only; out of range gives the clamped
            // value (the error is ignored).
            let d = e.strip_prefix(['+', '-']).unwrap_or(&e);
            let expires = (!d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())).then(|| {
                e.parse::<i64>().unwrap_or(if e.starts_with('-') {
                    i64::MIN
                } else {
                    i64::MAX
                })
            });
            token = Token {
                value: vals.get("access_token"),
                token_type: vals.get("token_type"),
                expiry: match expires {
                    Some(n) if n != 0 => Some(crate::external::after_secs(ctx, n)?),
                    _ => None,
                },
                token_source: String::new(),
            };
            rt = vals.get("refresh_token");
        }
        _ => {
            let tj = match gojson::unmarshal_struct(&resp.body, &AUTH_TOKEN_JSON) {
                Ok(t) => t,
                Err(e) => {
                    if failure {
                        return Err(TokErr::status(generic()?, resp.status_code));
                    }
                    return Err(wrap("auth: cannot parse json: ", decode_err(e)).into());
                }
            };
            code = tj.str("error");
            desc = tj.str("error_description");
            uri = tj.str("error_uri");
            let n = tj.int("expires_in");
            token = Token {
                value: tj.str("access_token"),
                token_type: tj.str("token_type"),
                expiry: if n != 0 {
                    Some(ctx.clock.now().add_secs(n))
                } else {
                    None
                },
                token_source: gojson::map_string_value(&resp.body, "auth.google.tokenSource")
                    .unwrap_or_default(),
            };
            rt = tj.str("refresh_token");
        }
    }
    if failure || !code.is_empty() {
        if !code.is_empty() {
            let mut s = format!("auth: {}", q(&code)?);
            if !desc.is_empty() {
                s.push_str(&format!(" {}", q(&desc)?));
            }
            if !uri.is_empty() {
                s.push_str(&format!(" {}", q(&uri)?));
            }
            return Err(TokErr::status(go(s), resp.status_code));
        }
        return Err(TokErr::status(generic()?, resp.status_code));
    }
    if token.value.is_empty() {
        return Err(go("auth: server response missing access_token").into());
    }
    Ok((token, rt))
}

/// `credentials/internal/impersonate.Options` as a token provider.
pub struct Impersonate {
    pub ctx: Ctx,
    pub url: String,
    pub scopes: Vec<String>,
    pub delegates: Vec<String>,
    pub tp: Arc<dyn TokenProvider>,
    pub lifetime_secs: i64,
}

/// `json.Marshal(generateAccessTokenReq{...})` (all three fields `omitempty`).
pub fn generate_access_token_body(
    delegates: &[String],
    lifetime: &str,
    scopes: &[String],
) -> String {
    let mut out = String::from("{");
    let mut first = true;
    let mut sep = |out: &mut String| {
        if !first {
            out.push(',');
        }
        first = false;
    };
    if !delegates.is_empty() {
        sep(&mut out);
        out.push_str("\"delegates\":");
        gojson::append_str_slice(&mut out, delegates);
    }
    if !lifetime.is_empty() {
        sep(&mut out);
        out.push_str("\"lifetime\":");
        gojson::append_string(&mut out, lifetime);
    }
    if !scopes.is_empty() {
        sep(&mut out);
        out.push_str("\"scope\":");
        gojson::append_str_slice(&mut out, scopes);
    }
    out.push('}');
    out
}

impl TokenProvider for Impersonate {
    fn token(&self) -> TResult<Token> {
        let lifetime = if self.lifetime_secs != 0 {
            format!("{}s", self.lifetime_secs)
        } else {
            "3600s".to_string()
        };
        let body = generate_access_token_body(&self.delegates, &lifetime, &self.scopes);
        let source = self.tp.token()?;
        let req = Request {
            method: "POST".into(),
            url: self.url.clone(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Authorization".into(), source.auth_header()),
            ],
            body: Some(body.into_bytes()),
            profile: ClientProfile::AuthDefault,
            body_limit: Some(BODY_LIMIT),
        };
        let resp =
            match crate::internallog::round_trip_logged(&self.ctx, &req, "impersonated token") {
                Ok(r) => r,
                Err(HttpError::NewRequest(t)) => {
                    return Err(go(format!(
                        "credentials: unable to create impersonation request: {t}"
                    ))
                    .into());
                }
                Err(e) => {
                    return Err(TokErr::transport(
                        "credentials: unable to generate access token: ",
                        &e,
                    ));
                }
            };
        if !(200..300).contains(&resp.status_code) {
            return Err(go(format!(
                "credentials: status code {}: {}",
                resp.status_code,
                body_text(&resp.body)?
            ))
            .into());
        }
        let r = unmarshal(&resp.body, &IMPERSONATE_TOKEN_RESPONSE)
            .map_err(|e| wrap("credentials: unable to parse response: ", e))?;
        let expiry = parse_rfc3339(&r.str("expireTime")).map_err(|e| match e {
            Some(t) => go(format!("credentials: unable to parse expiry: {t}")),
            None => go("credentials: unable to parse expiry"),
        })?;
        Ok(Token {
            value: r.str("accessToken"),
            token_type: "Bearer".into(),
            expiry: Some(expiry),
            token_source: String::new(),
        })
    }
}

/// `credentials.computeProvider`.
pub struct ComputeProvider {
    pub ctx: Ctx,
    pub scopes: Vec<String>,
}

impl TokenProvider for ComputeProvider {
    fn token(&self) -> TResult<Token> {
        let mut uri = "instance/service-accounts/default/token".to_string();
        if !self.scopes.is_empty() {
            let mut v = Values::default();
            v.set("scopes", &self.scopes.join(","));
            uri = format!("{uri}?{}", v.encode());
        }
        let body = metadata::get_logged(&self.ctx, &uri, ClientProfile::Metadata)
            .map_err(|e| md_tok_err(e).wrap("credentials: cannot fetch token: "))?;
        let res =
            gojson::decoder_decode_struct(body.as_bytes(), &METADATA_TOKEN_RESP).map_err(|e| {
                wrap(
                    "credentials: invalid token JSON from metadata: ",
                    decode_err(e),
                )
            })?;
        let secs = res.int("expires_in");
        let value = res.str("access_token");
        if secs == 0 || value.is_empty() {
            return Err(go("credentials: incomplete token received from metadata").into());
        }
        Ok(Token {
            value,
            token_type: res.str("token_type"),
            expiry: Some(self.ctx.clock.now().add_secs(secs)),
            token_source: "compute-metadata".into(),
        })
    }
}

/// `map[string]interface{}` subject-token extraction shared by the file and URL sources.
pub fn subject_from_json(data: &[u8], field: &str) -> Result<String> {
    match gojson::map_lookup(data, field) {
        Err(e) => Err(wrap(
            "credentials: failed to unmarshal subject token file: ",
            decode_err(e),
        )),
        Ok(AnyVal::Missing) => Err(go(
            "credentials: provided subject_token_field_name not found in credentials",
        )),
        Ok(AnyVal::Other) => Err(go("credentials: improperly formatted subject token")),
        Ok(AnyVal::String(s)) => Ok(s),
    }
}
