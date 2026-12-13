//! mongo-go-driver v1.17.10's own AWS credential chain for MONGODB-AWS
//! (`x/mongo/driver/auth/creds.NewAWSCredentialProvider`, `internal/credproviders`,
//! `internal/aws/credentials`): not the AWS SDK's chain. In order: the URI's static
//! credentials, the environment (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` /
//! `AWS_SESSION_TOKEN`), web identity (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`, an
//! `AssumeRoleWithWebIdentity` POST to the fixed `https://sts.amazonaws.com/`), ECS
//! (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` under the fixed `http://169.254.170.2/`) and EC2
//! instance metadata (IMDSv2 at the fixed `http://169.254.169.254/`), each HTTP request with a
//! 10 s context deadline on `httputil.DefaultHTTPClient` (a clone of `http.DefaultTransport`:
//! proxies from the environment, the system roots). `credentials.Credentials` caches the
//! value until its provider says it expired (5 minutes before the server's expiration).
//!
//! Reused from crates/awscore: the environment view ([`Env`]), `os.ReadFile` texts and RFC 3339
//! parsing; from gohttp: Go's `net/http` client; from gcpauth: Go's `encoding/json` texts.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use awscore::env::Env;
use gcpauth::gojson::{self, FieldDef, Kind, StructDef, Ty};
use gohttp::http::{Client as HttpClient, Proxy, Request, Transport};

use crate::{Error, Result};

/// `credentials.Value` (without `ProviderName`, which no output shows).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Value {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    provider: &'static str,
}

impl Value {
    pub fn new(access_key_id: &str, secret_access_key: &str, session_token: &str) -> Value {
        Value {
            access_key_id: access_key_id.to_string(),
            secret_access_key: secret_access_key.to_string(),
            session_token: session_token.to_string(),
            provider: "",
        }
    }

    /// `Value.HasKeys`.
    fn has_keys(&self) -> bool {
        !self.access_key_id.is_empty() && !self.secret_access_key.is_empty()
    }
}

/// A `time.Time` as Unix nanoseconds; `ZERO` is Go's zero time (year 1).
type Time = i128;
const ZERO: Time = -62_135_596_800 * 1_000_000_000;
const EXPIRY_WINDOW: Time = 5 * 60 * 1_000_000_000;

fn now() -> Time {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as Time,
        Err(e) => -(e.duration().as_nanos() as Time),
    }
}

/// The HTTP side shared by every authentication of one client (Go: the process-wide
/// `httputil.DefaultHTTPClient`, whose transport pools keep-alive connections).
pub struct AwsHttp {
    env: Env,
    /// The client and, when the environment's roots failed to load, that error.
    client: OnceLock<(HttpClient, Option<String>)>,
    /// The same transport settings for the OCSP responder requests (5 s context there).
    ocsp_client: OnceLock<(HttpClient, Option<String>)>,
}

impl AwsHttp {
    pub fn new(env: Env) -> Arc<AwsHttp> {
        Arc::new(AwsHttp {
            env,
            client: OnceLock::new(),
            ocsp_client: OnceLock::new(),
        })
    }

    pub fn env(&self) -> &Env {
        &self.env
    }

    /// `http.DefaultTransport.Clone()` with Go's environment: `ProxyFromEnvironment` and the
    /// system roots (`SSL_CERT_FILE` / `SSL_CERT_DIR`) as this environment has them.
    fn client(&self) -> &(HttpClient, Option<String>) {
        self.client
            .get_or_init(|| self.build(Duration::from_secs(10)))
    }

    /// `POST endpoint` with `body` under a 5 s deadline, as mongo-go-driver's
    /// `contactResponders` sends OCSP requests (no Content-Type, every failure ignored):
    /// `Some((status code, body))` when a response and its whole body arrived.
    pub fn ocsp_post(&self, endpoint: &str, body: &[u8]) -> Result<Option<(u16, Vec<u8>)>> {
        let (c, _) = self
            .ocsp_client
            .get_or_init(|| self.build(Duration::from_secs(5)));
        let Ok(req) = Request::new("POST", endpoint, Some(body.to_vec())) else {
            return Ok(None);
        };
        let mut resp = match c.do_request(req) {
            Ok(r) => r,
            Err(gohttp::Error::Unsupported(u)) => return Err(Error::Unsupported(u)),
            Err(gohttp::Error::Go(_)) => return Ok(None),
        };
        match resp.body.read_all() {
            Ok(b) => Ok(Some((resp.status_code, b))),
            Err(gohttp::Error::Unsupported(u)) => Err(Error::Unsupported(u)),
            Err(gohttp::Error::Go(_)) => Ok(None),
        }
    }

    fn build(&self, timeout: Duration) -> (HttpClient, Option<String>) {
        {
            let env = &self.env;
            let any = |names: &[&str]| {
                names
                    .iter()
                    .map(|n| env.get(n))
                    .find(|v| !v.is_empty())
                    .unwrap_or_default()
            };
            let proxy = gohttp::proxy::Config {
                http_proxy: any(&["HTTP_PROXY", "http_proxy"]),
                https_proxy: any(&["HTTPS_PROXY", "https_proxy"]),
                no_proxy: any(&["NO_PROXY", "no_proxy"]),
                cgi: !env.get("REQUEST_METHOD").is_empty(),
            };
            let mut transport = Transport {
                proxy: Proxy::Config(proxy),
                ..Transport::default()
            };
            let mut load_err = None;
            let (file, dir) = (env.get("SSL_CERT_FILE"), env.get("SSL_CERT_DIR"));
            let process = |k: &str| std::env::var(k).unwrap_or_default();
            if file != process("SSL_CERT_FILE") || dir != process("SSL_CERT_DIR") {
                // Roots that fail to load leave none: every verification then fails, as
                // Go's does when its system roots cannot be loaded (with that error).
                let roots = match gohttp::x509::load_on_disk_roots(&file, &dir) {
                    Ok(r) => r,
                    Err(e) => {
                        load_err = Some(e.to_string());
                        gohttp::x509::CertPool::new()
                    }
                };
                transport.tls_client_config = Some(gohttp::tls::Config {
                    root_cas: Some(roots),
                    ..gohttp::tls::Config::default()
                });
            }
            (
                HttpClient {
                    transport,
                    timeout: Some(timeout),
                },
                load_err,
            )
        }
    }

    /// `httpClient.Do(req.WithContext(ctx))` with a 10 s `context.WithTimeout`, then the body
    /// read to its end: its bytes and the read error, if any (`io.ReadAll` returns it,
    /// `json.NewDecoder(resp.Body)` only when it needs more bytes). `Ok(Err(status))` for a
    /// response that is not 200 OK (its `resp.Status`).
    fn send(&self, req: Request, json: bool) -> Result<std::result::Result<Body, String>> {
        let (client, load_err) = self.client();
        let mut resp = match client.do_request(req) {
            Ok(r) => r,
            Err(gohttp::Error::Go(t)) => {
                let mut t = ctx_deadline_text(&t);
                // x509.Verify without roots: Go's error names why the system roots failed.
                const UNKNOWN: &str = "x509: certificate signed by unknown authority";
                if let (Some(e), Some(i)) = (load_err, t.find(UNKNOWN)) {
                    t.truncate(i);
                    t.push_str(&format!(
                        "x509: failed to load system roots and no roots provided; {e}"
                    ));
                }
                return Err(Error::Go(t));
            }
            Err(gohttp::Error::Unsupported(u)) => return Err(Error::Unsupported(u)),
        };
        if resp.status_code != 200 {
            return Ok(Err(resp.status.clone()));
        }
        let (bytes, err) = crate::auth::read_body(&mut resp, json);
        let err = err.map(|e| match e {
            Error::Go(t) => Error::Go(ctx_deadline_text(&t)),
            u => u,
        });
        Ok(Ok(Body { bytes, err }))
    }
}

/// A response body: the bytes read and the error that ended the read early.
struct Body {
    bytes: Vec<u8>,
    err: Option<Error>,
}

impl Body {
    /// `io.ReadAll(resp.Body)`.
    fn read_all(self) -> Result<Vec<u8>> {
        match self.err {
            Some(e) => Err(e),
            None => Ok(self.bytes),
        }
    }
}

/// Go reports a request cut short by its 10 s context as `<Op> "<url>": context deadline
/// exceeded`, and a body read cut short by it as `context deadline exceeded`; gohttp's client
/// timeout words both with a `Client.Timeout` note: drop it.
fn ctx_deadline_text(t: &str) -> String {
    const HEADERS: &str = " (Client.Timeout exceeded while awaiting headers)";
    if t.contains("Client.Timeout or context cancellation while reading body") {
        return "context deadline exceeded".to_string();
    }
    let Some(rest) = t.strip_suffix(HEADERS) else {
        return t.to_string();
    };
    // `Op "url": cause`: the quoted URL ends at the first unescaped quote.
    let Some(q) = rest.find('"') else {
        return format!("{rest}: context deadline exceeded");
    };
    let b = rest.as_bytes();
    let mut i = q + 1;
    while i < b.len() && b[i] != b'"' {
        i += if b[i] == b'\\' { 2 } else { 1 };
    }
    match rest.get(..=i) {
        Some(head) => format!("{head}: context deadline exceeded"),
        None => format!("{rest}: context deadline exceeded"),
    }
}

/// Bytes that are not UTF-8 as `%XX` (Go keeps such bytes of a URL raw in its request line
/// or escapes them in a path; gohttp's URLs are text).
fn url_text(b: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = b;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(v) => {
                out.push_str(v);
                break;
            }
            Err(e) => {
                let (ok, bad) = rest.split_at(e.valid_up_to());
                out.push_str(std::str::from_utf8(ok).unwrap_or_default());
                let n = e.error_len().unwrap_or(bad.len()).max(1);
                for x in bad.iter().take(n) {
                    out.push_str(&format!("%{x:02X}"));
                }
                rest = bad.get(n..).unwrap_or_default();
            }
        }
    }
    out
}

fn new_request(method: &str, url: &str) -> Result<Request> {
    Request::new(method, url, None).map_err(|e| match e {
        gohttp::Error::Go(t) => Error::Go(t),
        gohttp::Error::Unsupported(u) => Error::Unsupported(u),
    })
}

/// `verify` of the static and environment providers.
fn verify(v: &Value) -> std::result::Result<(), &'static str> {
    if !v.has_keys() {
        return Err("failed to retrieve ACCESS_KEY_ID and SECRET_ACCESS_KEY");
    }
    Ok(())
}

enum Provider {
    Static {
        value: Value,
        err: Option<&'static str>,
    },
    Env {
        retrieved: bool,
    },
    AssumeRole {
        expiration: Time,
    },
    Ecs {
        expiration: Time,
    },
    Ec2 {
        expiration: Time,
    },
}

impl Provider {
    fn is_expired(&self, now: Time) -> bool {
        match self {
            Provider::Static { .. } => false,
            Provider::Env { retrieved } => !retrieved,
            Provider::AssumeRole { expiration }
            | Provider::Ecs { expiration }
            | Provider::Ec2 { expiration } => *expiration < now,
        }
    }

    /// `Retrieve()`: `Err(Error::Go)` is the provider's error (the chain goes on).
    fn retrieve(&mut self, http: &AwsHttp) -> Result<Value> {
        match self {
            Provider::Static { value, err } => match err {
                Some(e) => Err(Error::Go((*e).to_string())),
                None => Ok(value.clone()),
            },
            Provider::Env { retrieved } => {
                *retrieved = false;
                let env = http.env();
                let v = Value {
                    access_key_id: env.get("AWS_ACCESS_KEY_ID"),
                    secret_access_key: env.get("AWS_SECRET_ACCESS_KEY"),
                    session_token: env.get("AWS_SESSION_TOKEN"),
                    provider: "EnvProvider",
                };
                verify(&v).map_err(|e| Error::Go(e.into()))?;
                *retrieved = true;
                Ok(v)
            }
            Provider::AssumeRole { expiration } => {
                let (v, exp) = assume_role(http)?;
                *expiration = exp;
                Ok(v)
            }
            Provider::Ecs { expiration } => {
                let (v, exp) = ecs(http)?;
                *expiration = exp;
                Ok(v)
            }
            Provider::Ec2 { expiration } => {
                let (v, exp) = ec2(http)?;
                *expiration = exp;
                Ok(v)
            }
        }
    }
}

/// `credentials.NewChainCredentials(providers)` as `NewAWSCredentialProvider` builds it.
pub struct Credentials {
    providers: Vec<Provider>,
    curr: Option<usize>,
    creds: Value,
    http: Arc<AwsHttp>,
}

impl Credentials {
    /// The URI's credentials (`StaticProvider`), then the environment, web identity, ECS
    /// and EC2 providers.
    pub fn new(static_value: Value, http: Arc<AwsHttp>) -> Credentials {
        let mut value = static_value;
        value.provider = "StaticProvider";
        let err = verify(&value).err();
        Credentials {
            providers: vec![
                Provider::Static { value, err },
                Provider::Env { retrieved: false },
                Provider::AssumeRole { expiration: ZERO },
                Provider::Ecs { expiration: ZERO },
                Provider::Ec2 { expiration: ZERO },
            ],
            curr: None,
            creds: Value::default(),
            http,
        }
    }

    fn is_expired(&self) -> bool {
        self.creds == Value::default()
            || self
                .curr
                .and_then(|i| self.providers.get(i))
                .is_none_or(|p| p.is_expired(now()))
    }

    /// `Credentials.GetWithContext`.
    pub fn get(&mut self) -> Result<Value> {
        if !self.is_expired() {
            return Ok(self.creds.clone());
        }
        let mut errs = Vec::new();
        for i in 0..self.providers.len() {
            let Some(p) = self.providers.get_mut(i) else {
                break;
            };
            match p.retrieve(&self.http) {
                Ok(v) => {
                    self.curr = Some(i);
                    self.creds = v.clone();
                    return Ok(v);
                }
                Err(Error::Go(e)) => errs.push(e),
                Err(u) => return Err(u),
            }
        }
        self.curr = None;
        let mut msg = "NoCredentialProviders: no valid providers in chain".to_string();
        if !errs.is_empty() {
            msg.push_str("\ncaused by: ");
            msg.push_str(&errs.join("\n"));
        }
        Err(Error::Go(msg))
    }
}

const fn f(name: &'static str, ty: Ty) -> FieldDef {
    FieldDef {
        name,
        ty,
        embedded_in: None,
    }
}

/// `json.NewDecoder(resp.Body).Decode(&v)` into an anonymous struct: a read error surfaces
/// only when the decoder needs more bytes than were read before it.
fn decode(body: &Body, def: &'static StructDef) -> Result<gojson::Rec> {
    match gojson::decoder_decode_struct(&body.bytes, def) {
        Ok(r) => Ok(r),
        Err(gojson::DecodeError::Go(t) | gojson::DecodeError::Unsupported(t)) => {
            if (t == "unexpected EOF" || t == "EOF")
                && let Some(e) = &body.err
            {
                return Err(e.clone());
            }
            Err(Error::Go(t))
        }
    }
}

/// A `time.Time` field: missing or `null` is the zero time. Go 1.27's json/v2 (v1
/// semantics, loose RFC 3339) decodes a string with `Time.UnmarshalText`, whose
/// `parseStrictRFC3339` keeps its strict checks disabled: the RFC 3339 fast path, else
/// `time.Parse(time.RFC3339, s)` with its unwrapped `*time.ParseError` text (gcpauth's port).
fn time_field(raw: Option<Vec<u8>>) -> Result<Time> {
    let Some(raw) = raw else {
        return Ok(ZERO);
    };
    match gojson::parse_valid(&raw).kind {
        Kind::Null => Ok(ZERO),
        Kind::String(s) => match gcpauth::gotime::parse_rfc3339(&s) {
            Ok(t) => Ok(t.0),
            Err(Some(text)) => Err(Error::Go(text)),
            Err(None) => Err(Error::Go(format!(
                "parsing time {} as \"2006-01-02T15:04:05Z07:00\": cannot parse",
                gcpauth::goquote::quote_str(&s)
            ))),
        },
        k => Err(Error::Go(format!(
            "json: cannot unmarshal {} into Go struct field .Expiration of type time.Time",
            json_kind(&k)
        ))),
    }
}

/// The JSON kind encoding/json names in a type error.
fn json_kind(k: &Kind) -> &'static str {
    match k {
        Kind::Null => "null",
        Kind::Bool(_) => "bool",
        Kind::Number(_) => "number",
        Kind::String(_) => "string",
        Kind::Array(_) => "array",
        Kind::Object(_) => "object",
    }
}

static STS_CREDS: StructDef = StructDef {
    name: "",
    type_string: "struct { AccessKeyID string \"json:\\\"AccessKeyId\\\"\"; SecretAccessKey string \"json:\\\"SecretAccessKey\\\"\"; Token string \"json:\\\"SessionToken\\\"\"; Expiration float64 \"json:\\\"Expiration\\\"\" }",
    fields: &[
        f("AccessKeyId", Ty::Str),
        f("SecretAccessKey", Ty::Str),
        f("SessionToken", Ty::Str),
        f("Expiration", Ty::Raw),
    ],
};
static STS_RESULT: StructDef = StructDef {
    name: "",
    type_string: "struct { Credentials struct { AccessKeyID string \"json:\\\"AccessKeyId\\\"\"; SecretAccessKey string \"json:\\\"SecretAccessKey\\\"\"; Token string \"json:\\\"SessionToken\\\"\"; Expiration float64 \"json:\\\"Expiration\\\"\" } \"json:\\\"Credentials\\\"\" }",
    fields: &[f("Credentials", Ty::Struct(&STS_CREDS))],
};
static STS_RESPONSE: StructDef = StructDef {
    name: "",
    type_string: "struct { Result struct { Credentials struct { AccessKeyID string \"json:\\\"AccessKeyId\\\"\"; SecretAccessKey string \"json:\\\"SecretAccessKey\\\"\"; Token string \"json:\\\"SessionToken\\\"\"; Expiration float64 \"json:\\\"Expiration\\\"\" } \"json:\\\"Credentials\\\"\" } \"json:\\\"AssumeRoleWithWebIdentityResult\\\"\" }",
    fields: &[f(
        "AssumeRoleWithWebIdentityResult",
        Ty::Struct(&STS_RESULT),
    )],
};
static STS_BODY: StructDef = StructDef {
    name: "",
    type_string: "struct { Response struct { Result struct { Credentials struct { AccessKeyID string \"json:\\\"AccessKeyId\\\"\"; SecretAccessKey string \"json:\\\"SecretAccessKey\\\"\"; Token string \"json:\\\"SessionToken\\\"\"; Expiration float64 \"json:\\\"Expiration\\\"\" } \"json:\\\"Credentials\\\"\" } \"json:\\\"AssumeRoleWithWebIdentityResult\\\"\" } \"json:\\\"AssumeRoleWithWebIdentityResponse\\\"\" }",
    fields: &[f(
        "AssumeRoleWithWebIdentityResponse",
        Ty::Struct(&STS_RESPONSE),
    )],
};

/// The JSON path Go's type errors name for the STS `Expiration`.
const STS_EXPIRATION: &str =
    ".AssumeRoleWithWebIdentityResponse.AssumeRoleWithWebIdentityResult.Credentials.Expiration";

/// `AssumeRoleProvider.RetrieveWithContext`.
fn assume_role(http: &AwsHttp) -> Result<(Value, Time)> {
    let env = http.env();
    let role_arn = env.get("AWS_ROLE_ARN");
    let token_file = env.get("AWS_WEB_IDENTITY_TOKEN_FILE");
    let missing = match (token_file.is_empty(), role_arn.is_empty()) {
        (true, true) => Some("AWS_WEB_IDENTITY_TOKEN_FILE and AWS_ROLE_ARN are missing"),
        (false, true) => Some("AWS_WEB_IDENTITY_TOKEN_FILE is set, but AWS_ROLE_ARN is missing"),
        (true, false) => Some("AWS_ROLE_ARN is set, but AWS_WEB_IDENTITY_TOKEN_FILE is missing"),
        (false, false) => None,
    };
    if let Some(m) = missing {
        return Err(Error::Go(m.into()));
    }
    let token = awscore::awscfg::read_file(&token_file)?;
    // The token goes into the URL as read (Go's string keeps any bytes).
    let token = url_text(&token);
    let mut session = env.get("AWS_ROLE_SESSION_NAME");
    if session.is_empty() {
        session = uuid_v4()?;
    }
    let url = format!(
        "https://sts.amazonaws.com/?Action=AssumeRoleWithWebIdentity&RoleSessionName={session}&RoleArn={role_arn}&WebIdentityToken={token}&Version=2011-06-15"
    );
    let mut req = new_request("POST", &url)?;
    req.header.set("Accept", "application/json");
    let body = match http.send(req, true)? {
        Ok(b) => b,
        Err(status) => return Err(Error::Go(format!("response failure: {status}"))),
    };
    let rec = decode(&body, &STS_BODY)?;
    let c = rec
        .rec("AssumeRoleWithWebIdentityResponse")
        .and_then(|r| r.rec("AssumeRoleWithWebIdentityResult"))
        .and_then(|r| r.rec("Credentials"))
        .unwrap_or_default();
    let v = Value {
        access_key_id: c.str("AccessKeyId"),
        secret_access_key: c.str("SecretAccessKey"),
        session_token: c.str("SessionToken"),
        provider: "AssumeRoleProvider",
    };
    if !v.has_keys() {
        return Err(Error::Go("failed to retrieve web identity keys".into()));
    }
    let secs: i64 = match c.raw("Expiration").map(|r| gojson::parse_valid(&r).kind) {
        None | Some(Kind::Null) => 0,
        // int64(f) of Go on amd64: out of range is math.MinInt64; a literal past float64's
        // range is a type error.
        Some(Kind::Number(n)) => match n.parse::<f64>() {
            Ok(x) if x.is_finite() => crate::bson::go_f64_to_i64(x),
            _ => {
                return Err(Error::Go(format!(
                    "json: cannot unmarshal number {n} into Go struct field {STS_EXPIRATION} of type float64"
                )));
            }
        },
        Some(k) => {
            return Err(Error::Go(format!(
                "json: cannot unmarshal {} into Go struct field {STS_EXPIRATION} of type float64",
                json_kind(&k)
            )));
        }
    };
    Ok((v, Time::from(secs) * 1_000_000_000 - EXPIRY_WINDOW))
}

/// `uuid.New().String()` (mongo's `internal/uuid`: random version 4).
fn uuid_v4() -> Result<String> {
    let mut u: [u8; 16] = crate::client::random_bytes()?;
    u[6] = (u[6] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    let h: String = u.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

static TIMED_CREDS: StructDef = StructDef {
    name: "",
    type_string: "struct { AccessKeyID string \"json:\\\"AccessKeyId\\\"\"; SecretAccessKey string \"json:\\\"SecretAccessKey\\\"\"; Token string \"json:\\\"Token\\\"\"; Expiration time.Time \"json:\\\"Expiration\\\"\" }",
    fields: &[
        f("AccessKeyId", Ty::Str),
        f("SecretAccessKey", Ty::Str),
        f("Token", Ty::Str),
        f("Expiration", Ty::Raw),
    ],
};

fn timed_value(body: &Body, provider: &'static str) -> Result<(Value, Time)> {
    let rec = decode(body, &TIMED_CREDS)?;
    let exp = time_field(rec.raw("Expiration"))?;
    Ok((
        Value {
            access_key_id: rec.str("AccessKeyId"),
            secret_access_key: rec.str("SecretAccessKey"),
            session_token: rec.str("Token"),
            provider,
        },
        exp,
    ))
}

/// `ECSProvider.RetrieveWithContext`.
fn ecs(http: &AwsHttp) -> Result<(Value, Time)> {
    let rel = http.env().get("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI");
    if rel.is_empty() {
        return Err(Error::Go(
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI is missing".into(),
        ));
    }
    let mut req = new_request("GET", &format!("http://169.254.170.2/{rel}"))?;
    req.header.set("Accept", "application/json");
    let body = match http.send(req, true)? {
        Ok(b) => b,
        Err(status) => return Err(Error::Go(format!("response failure: {status}"))),
    };
    let (v, exp) = timed_value(&body, "ECSProvider")?;
    if !v.has_keys() {
        return Err(Error::Go("failed to retrieve ECS keys".into()));
    }
    Ok((v, exp - EXPIRY_WINDOW))
}

const EC2: &str = "http://169.254.169.254/";
const EC2_ROLE_PATH: &str = "latest/meta-data/iam/security-credentials/";

/// One EC2 metadata request: the body of a 200 OK, else `<METHOD> <url> failed: <status>`.
fn ec2_call(
    http: &AwsHttp,
    method: &str,
    url: &str,
    header: (&str, &str),
    json: bool,
) -> Result<Body> {
    let mut req = new_request(method, url)?;
    req.header.set(header.0, header.1);
    let shown = req.url.string();
    match http.send(req, json)? {
        Ok(b) => Ok(b),
        Err(status) => Err(Error::Go(format!("{method} {shown} failed: {status}"))),
    }
}

/// `EC2Provider.RetrieveWithContext`.
fn ec2(http: &AwsHttp) -> Result<(Value, Time)> {
    let token = ec2_call(
        http,
        "PUT",
        &format!("{EC2}latest/api/token"),
        ("X-aws-ec2-metadata-token-ttl-seconds", "30"),
        false,
    )?
    .read_all()?;
    if token.is_empty() {
        return Err(Error::Go(
            "unable to retrieve token from EC2 metadata".into(),
        ));
    }
    // A header value as Go's string holds it; bytes that are not UTF-8 are sent as U+FFFD
    // (gohttp's headers are text; IMDS tokens are ASCII).
    let token = String::from_utf8_lossy(&token).into_owned();
    let role = ec2_call(
        http,
        "GET",
        &format!("{EC2}{EC2_ROLE_PATH}"),
        ("X-aws-ec2-metadata-token", &token),
        false,
    )?
    .read_all()?;
    if role.is_empty() {
        return Err(Error::Go(
            "unable to retrieve role_name from EC2 metadata".into(),
        ));
    }
    // The role goes into the URL path as read (Go escapes bytes that are not UTF-8 as %XX).
    let role = url_text(&role);
    let body = ec2_call(
        http,
        "GET",
        &format!("{EC2}{EC2_ROLE_PATH}{role}"),
        ("X-aws-ec2-metadata-token", &token),
        true,
    )?;
    let (v, exp) = timed_value(&body, "EC2Provider")?;
    if !v.has_keys() {
        return Err(Error::Go("failed to retrieve EC2 keys".into()));
    }
    Ok((v, exp - EXPIRY_WINDOW))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_texts() {
        assert_eq!(
            ctx_deadline_text(
                "Put \"http://169.254.169.254/latest/api/token\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"
            ),
            "Put \"http://169.254.169.254/latest/api/token\": context deadline exceeded"
        );
        assert_eq!(
            ctx_deadline_text(
                "Get \"http://169.254.170.2/x\": dial tcp 169.254.170.2:80: i/o timeout (Client.Timeout exceeded while awaiting headers)"
            ),
            "Get \"http://169.254.170.2/x\": context deadline exceeded"
        );
        assert_eq!(ctx_deadline_text("Get \"u\": EOF"), "Get \"u\": EOF");
        assert_eq!(
            ctx_deadline_text(
                "context deadline exceeded (Client.Timeout or context cancellation while reading body)"
            ),
            "context deadline exceeded"
        );
        assert_eq!(url_text(b"r\xffole\xc3\xa9"), "r%FFole\u{e9}");
    }

    #[test]
    fn uuids() {
        let u = uuid_v4().unwrap();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
    }
}
