//! The authenticators of mongo-go-driver v1.17.10 (`x/mongo/driver/auth`) on one connection:
//! the speculative first message of the handshake, finishing it, and the full
//! conversations (SCRAM-SHA-1/256 with mechanism negotiation, MONGODB-CR, PLAIN,
//! MONGODB-X509, MONGODB-AWS with SigV4, MONGODB-OIDC with the Azure and GCP providers).
//! Errors are the text inside `auth error: ...` (Go's `auth.Error` chain).

use base64::Engine as _;
use schema_rs::{Error, Result};

use crate::bson::{Bson, Document, decode_document, encode_document};
use crate::options::{Credential, Mechanism};
use crate::scram::{Client as Scram, Mechanism as ScramMech};
use crate::wire::{CmdResult, CommandError};

/// Sends one command on the connection being authenticated (`$db` and `$clusterTime` are
/// added by the caller).
pub type Send<'a> = dyn FnMut(&str, Document) -> Result<CmdResult> + 'a;

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| unsupported(format!("no OS random source: {e}")))?;
    Ok(b)
}

/// `newError(err, mech)`: `unable to authenticate using mechanism "M": <err>`.
fn mech_err(mech: &str, inner: Option<&str>) -> Error {
    match inner {
        Some(i) => Error::Go(format!(
            "unable to authenticate using mechanism \"{mech}\": {i}"
        )),
        None => Error::Go(format!("unable to authenticate using mechanism \"{mech}\"")),
    }
}

fn prefixed(prefix: &str, e: Error) -> Error {
    match e {
        Error::Go(s) => Error::Go(format!("{prefix}: {s}")),
        u => u,
    }
}

/// A speculative conversation started in the hello.
pub enum Speculative {
    Scram(ScramMech, Scram),
    X509,
}

fn new_scram(mech: ScramMech, cred: &Credential) -> Result<Scram> {
    let nonce = base64::engine::general_purpose::STANDARD.encode(random_bytes::<24>()?);
    Scram::new(mech, &cred.username, &cred.password, nonce)
}

/// The SASL client of one conversation.
enum Sasl {
    Scram(Scram),
    Plain,
    Aws(Box<AwsConversation>),
    Oidc(String),
}

impl Sasl {
    fn mechanism(&self, scram: ScramMech) -> &'static str {
        match self {
            Sasl::Scram(_) => scram.name(),
            Sasl::Plain => "PLAIN",
            Sasl::Aws(_) => "MONGODB-AWS",
            Sasl::Oidc(_) => "MONGODB-OIDC",
        }
    }

    fn start(&mut self, cred: &Credential) -> Result<Vec<u8>> {
        match self {
            Sasl::Scram(s) => Ok(s.first()),
            Sasl::Plain => Ok(format!("\0{}\0{}", cred.username, cred.password).into_bytes()),
            Sasl::Aws(a) => a.first(),
            Sasl::Oidc(token) => encode_document(
                &Document::new().with("jwt", Bson::String(token.as_bytes().to_vec())),
            ),
        }
    }

    /// `(response, error text)`: an error is Go's text inside `unable to authenticate...`.
    fn next(&mut self, challenge: &[u8]) -> Result<Vec<u8>> {
        match self {
            Sasl::Scram(s) => s.step(challenge),
            Sasl::Plain => Err(Error::Go("unexpected server challenge".into())),
            Sasl::Aws(a) => a.step(challenge),
            Sasl::Oidc(_) => Err(Error::Go("unexpected step in OIDC authentication".into())),
        }
    }

    fn completed(&self) -> bool {
        match self {
            Sasl::Scram(s) => s.completed(),
            Sasl::Plain | Sasl::Oidc(_) => true,
            Sasl::Aws(a) => a.done(),
        }
    }

    fn extra_options(&self) -> bool {
        matches!(self, Sasl::Scram(_))
    }
}

fn sasl_start_doc(mech: &str, payload: Vec<u8>, db: Option<&str>, options: bool) -> Document {
    let mut d = Document::new()
        .with("saslStart", Bson::Int32(1))
        .with("mechanism", Bson::String(mech.as_bytes().to_vec()))
        .with("payload", Bson::Binary(0, payload));
    if let Some(db) = db {
        d.push("db", Bson::String(db.as_bytes().to_vec()));
    }
    if options {
        d.push(
            "options",
            Bson::Document(Document::new().with("skipEmptyExchange", Bson::Boolean(true))),
        );
    }
    d
}

/// The speculative first message of the authenticator, if it is a `SpeculativeAuthenticator`.
pub fn speculative(mech: Mechanism, cred: &Credential) -> Result<Option<(Document, Speculative)>> {
    let scram = match mech {
        Mechanism::Default | Mechanism::ScramSha256 => ScramMech::Sha256,
        Mechanism::ScramSha1 => ScramMech::Sha1,
        Mechanism::X509 => {
            let d = Document::new()
                .with("authenticate", Bson::Int32(1))
                .with("mechanism", Bson::String(b"MONGODB-X509".to_vec()));
            return Ok(Some((d, Speculative::X509)));
        }
        // OIDC speculates only with a cached token (none in a new client).
        Mechanism::MongoDbCr | Mechanism::Plain | Mechanism::Aws | Mechanism::Oidc => {
            return Ok(None);
        }
    };
    let s = new_scram(scram, cred)?;
    let source = if cred.source.is_empty() {
        "admin"
    } else {
        &cred.source
    };
    let d = sasl_start_doc(scram.name(), s.first(), Some(source), true);
    Ok(Some((d, Speculative::Scram(scram, s))))
}

/// `saslResponse` decoding (`bson.Unmarshal` into the struct).
struct SaslResponse {
    conversation_id: i32,
    code: i64,
    done: bool,
    payload: Vec<u8>,
}

fn sasl_response(d: &Document) -> Result<SaslResponse> {
    let bad = || unsupported("a SASL reply Go's decoder may reject (unmarshal error)");
    let int = |k: &str| -> Result<i64> {
        match d.get_last(k) {
            None => Ok(0),
            Some(Bson::Int32(i)) => Ok(i64::from(*i)),
            Some(Bson::Int64(i)) => Ok(*i),
            Some(_) => Err(bad()),
        }
    };
    let conversation_id = i32::try_from(int("conversationId")?).map_err(|_| bad())?;
    let code = int("code")?;
    let done = match d.get_last("done") {
        None => false,
        Some(Bson::Boolean(b)) => *b,
        Some(_) => return Err(bad()),
    };
    let payload = match d.get_last("payload") {
        None | Some(Bson::Null) => Vec::new(),
        Some(Bson::Binary(_, p)) => p.clone(),
        Some(_) => return Err(bad()),
    };
    Ok(SaslResponse {
        conversation_id,
        code,
        done,
        payload,
    })
}

/// `saslConversation.Finish`.
fn sasl_finish(
    send: &mut Send<'_>,
    source: &str,
    mech: &str,
    client: &mut Sasl,
    first: &Document,
) -> Result<()> {
    let mut resp = sasl_response(first)?;
    let cid = resp.conversation_id;
    loop {
        if resp.code != 0 {
            return Err(mech_err(mech, None));
        }
        if resp.done && client.completed() {
            return Ok(());
        }
        let payload = match client.next(&resp.payload) {
            Ok(p) => p,
            Err(Error::Go(e)) => return Err(mech_err(mech, Some(&e))),
            Err(u) => return Err(u),
        };
        if resp.done && client.completed() {
            return Ok(());
        }
        let cont = Document::new()
            .with("saslContinue", Bson::Int32(1))
            .with("conversationId", Bson::Int32(cid))
            .with("payload", Bson::Binary(0, payload));
        let reply = send(source, cont)?.map_err(|e| mech_err(mech, Some(&e.to_string())))?;
        resp = sasl_response(&reply)?;
    }
}

/// `ConductSaslConversation(source, client)`.
fn conduct(
    send: &mut Send<'_>,
    source: &str,
    cred: &Credential,
    scram: ScramMech,
    client: &mut Sasl,
) -> Result<()> {
    let mech = client.mechanism(scram);
    let payload = match client.start(cred) {
        Ok(p) => p,
        Err(Error::Go(e)) => return Err(mech_err(mech, Some(&e))),
        Err(u) => return Err(u),
    };
    let start = sasl_start_doc(mech, payload, None, client.extra_options());
    let reply = send(source, start)?.map_err(|e| mech_err(mech, Some(&e.to_string())))?;
    sasl_finish(send, source, mech, client, &reply)
}

fn cmd_text(e: &CommandError) -> String {
    e.to_string()
}

/// `authHandshaker.FinishHandshake` → `authenticate`: finish the speculative conversation
/// when the server answered it, else run the authenticator's `Auth`. `sasl_supported_mechs`
/// is the hello's list (`None`: absent).
pub fn authenticate(
    send: &mut Send<'_>,
    mech: Mechanism,
    cred: &Credential,
    spec: Option<Speculative>,
    spec_reply: Option<&Document>,
    sasl_supported_mechs: Option<&[String]>,
) -> Result<()> {
    if let Some(reply) = spec_reply {
        return match spec {
            None => Err(Error::Go(
                "speculative auth was not attempted but the server included a response".into(),
            )),
            Some(Speculative::X509) => Ok(()),
            Some(Speculative::Scram(m, s)) => {
                let source = if cred.source.is_empty() {
                    "admin"
                } else {
                    &cred.source
                };
                sasl_finish(send, source, m.name(), &mut Sasl::Scram(s), reply)
            }
        };
    }
    let source = if cred.source.is_empty() {
        "admin".to_string()
    } else {
        cred.source.clone()
    };
    match mech {
        Mechanism::Default | Mechanism::ScramSha1 | Mechanism::ScramSha256 => {
            let m = match mech {
                Mechanism::ScramSha1 => ScramMech::Sha1,
                Mechanism::ScramSha256 => ScramMech::Sha256,
                _ => {
                    // chooseAuthMechanism
                    if sasl_supported_mechs.is_some_and(|l| l.iter().any(|x| x == "SCRAM-SHA-256"))
                    {
                        ScramMech::Sha256
                    } else {
                        ScramMech::Sha1
                    }
                }
            };
            let mut c = Sasl::Scram(new_scram(m, cred)?);
            conduct(send, &source, cred, m, &mut c)
                .map_err(|e| prefixed("sasl conversation error", e))
        }
        Mechanism::MongoDbCr => mongodb_cr(send, cred),
        Mechanism::Plain => conduct(send, "$external", cred, ScramMech::Sha1, &mut Sasl::Plain),
        Mechanism::X509 => {
            let d = Document::new()
                .with("authenticate", Bson::Int32(1))
                .with("mechanism", Bson::String(b"MONGODB-X509".to_vec()));
            send("$external", d)?
                .map(|_| ())
                .map_err(|e| Error::Go(format!("round trip error: {}", cmd_text(&e))))
        }
        Mechanism::Aws => {
            let mut c = Sasl::Aws(Box::new(AwsConversation::new(cred)));
            conduct(send, "$external", cred, ScramMech::Sha1, &mut c)
                .map_err(|e| prefixed("sasl conversation error", e))
        }
        Mechanism::Oidc => oidc(send, cred),
    }
}

/// `MongoDBCRAuthenticator.Auth`.
fn mongodb_cr(send: &mut Send<'_>, cred: &Credential) -> Result<()> {
    use md5::{Digest, Md5};
    let db = if cred.source.is_empty() {
        "admin"
    } else {
        &cred.source
    };
    let reply = send(db, Document::new().with("getnonce", Bson::Int32(1)))?
        .map_err(|e| mech_err("MONGODB-CR", Some(&e.to_string())))?;
    let nonce = match reply.get_last("nonce") {
        None => String::new(),
        Some(Bson::String(s)) => String::from_utf8(s.clone())
            .map_err(|_| unsupported("a getnonce nonce that is not UTF-8"))?,
        Some(_) => return Err(unsupported("a getnonce reply Go fails to unmarshal")),
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut h = Md5::new();
    h.update(cred.username.as_bytes());
    h.update(b":mongo:");
    h.update(cred.password.as_bytes());
    let digest = hex(&h.finalize());
    let mut h = Md5::new();
    h.update(nonce.as_bytes());
    h.update(cred.username.as_bytes());
    h.update(digest.as_bytes());
    let key = hex(&h.finalize());
    let d = Document::new()
        .with("authenticate", Bson::Int32(1))
        .with("user", Bson::String(cred.username.as_bytes().to_vec()))
        .with("nonce", Bson::String(nonce.into_bytes()))
        .with("key", Bson::String(key.into_bytes()));
    send(db, d)?
        .map(|_| ())
        .map_err(|e| mech_err("MONGODB-CR", Some(&e.to_string())))
}

/// `OIDCAuthenticator.Auth` for a new client (no cached token, no callbacks): the built-in
/// Azure and GCP providers.
fn oidc(send: &mut Send<'_>, cred: &Credential) -> Result<()> {
    let Some(env) = cred.prop("ENVIRONMENT") else {
        return Err(Error::Go("no OIDC callback provided".into()));
    };
    let resource = cred.prop("TOKEN_RESOURCE");
    let token = match env {
        "azure" => {
            let Some(r) = resource else {
                return Err(Error::Go(
                    "error getting built-in OIDC provider: \"TOKEN_RESOURCE\" must be specified for Azure OIDC"
                        .into(),
                ));
            };
            let r = gohttp::url::query_escape(r);
            let uri = if cred.username.is_empty() {
                format!(
                    "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource={r}"
                )
            } else {
                format!(
                    "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource={r}&client_id={}",
                    cred.username
                )
            };
            let body = idp_get(
                &uri,
                &[("Metadata", "true"), ("Accept", "application/json")],
                "Azure",
            )?;
            azure_token(&body)?
        }
        "gcp" => {
            let Some(r) = resource else {
                return Err(Error::Go(
                    "error getting built-in OIDC provider: \"TOKEN_RESOURCE\" must be specified for GCP OIDC"
                        .into(),
                ));
            };
            let uri = format!(
                "http://metadata/computeMetadata/v1/instance/service-accounts/default/identity?audience={}",
                gohttp::url::query_escape(r)
            );
            let body = idp_get(&uri, &[("Metadata-Flavor", "Google")], "GCP")?;
            String::from_utf8(body)
                .map_err(|_| unsupported("a GCP identity token that is not UTF-8"))?
        }
        other => {
            return Err(Error::Go(format!(
                "error getting built-in OIDC provider: \"ENVIRONMENT\" {} not supported for MONGODB-OIDC",
                crate::gostr::quote(other)?
            )));
        }
    };
    conduct(
        send,
        "$external",
        cred,
        ScramMech::Sha1,
        &mut Sasl::Oidc(token),
    )
}

/// The Azure / GCP identity provider request (`httputil.DefaultHTTPClient`).
fn idp_get(uri: &str, headers: &[(&str, &str)], who: &str) -> Result<Vec<u8>> {
    let g = crate::options::from_gohttp;
    let mut req = gohttp::http::Request::new("GET", uri, None).map_err(|e| {
        prefixed(
            &format!("error creating http request to {who} Identity Provider"),
            g(e),
        )
    })?;
    for (k, v) in headers {
        req.header.add(k, v);
    }
    // httputil.DefaultHTTPClient: a clone of http.DefaultTransport, no client timeout.
    let client = gohttp::http::Client::default();
    let mut resp = client.do_request(req).map_err(|e| {
        prefixed(
            &format!("error getting access token from {who} Identity Provider"),
            g(e),
        )
    })?;
    if resp.status_code != 200 {
        return Err(Error::Go(format!(
            "failed to get a valid response from {who} Identity Provider, http code: {}",
            resp.status_code
        )));
    }
    resp.body.read_all().map_err(|e| match g(e) {
        Error::Go(_) => unsupported("an identity provider body read error"),
        u => u,
    })
}

/// `json.Decode` into `{AccessToken string "access_token"; ExpiresOn int64 "expires_on,string"}`.
fn azure_token(body: &[u8]) -> Result<String> {
    let bad =
        || unsupported("an Azure identity reply whose JSON decoding Go may judge differently");
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| bad())?;
    let obj = v.as_object().ok_or_else(bad)?;
    if obj
        .keys()
        .any(|k| k != "access_token" && k.eq_ignore_ascii_case("access_token"))
        || obj
            .keys()
            .any(|k| k != "expires_on" && k.eq_ignore_ascii_case("expires_on"))
    {
        return Err(bad());
    }
    if let Some(e) = obj.get("expires_on") {
        match e {
            serde_json::Value::String(s) if s.parse::<i64>().is_ok() => {}
            serde_json::Value::Null => {}
            _ => return Err(bad()),
        }
    }
    match obj.get("access_token") {
        None | Some(serde_json::Value::Null) => Ok(String::new()),
        Some(serde_json::Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(bad()),
    }
}

// ---- MONGODB-AWS -------------------------------------------------------------------------

/// The `Authorization` value of the MONGODB-AWS final message for the given credentials, STS
/// host, `X-Amz-Date` and server nonce (exposed to check it against Go's recorded messages).
pub fn aws_authorization(
    access_key_id: &str,
    secret_access_key: &str,
    session_token: &str,
    host: &str,
    amz_date: &str,
    server_nonce: &[u8],
) -> std::result::Result<String, &'static str> {
    let region = sts_region(host)?;
    let c = AwsCreds {
        access_key_id: access_key_id.to_string(),
        secret_access_key: secret_access_key.to_string(),
        session_token: session_token.to_string(),
    };
    let nonce64 = base64::engine::general_purpose::STANDARD.encode(server_nonce);
    Ok(sign(&c, &region, host, amz_date, &nonce64))
}

/// `awsConversation`.
pub struct AwsConversation {
    state: u8,
    nonce: Vec<u8>,
    cred: Credential,
}

/// AWS credentials (`credentials.Value`).
struct AwsCreds {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

/// The provider chain of `creds.NewAWSCredentialProvider`: the URI's static credentials,
/// then the environment. The remaining providers (web identity, ECS, EC2 instance metadata)
/// make HTTP requests that are not ported: declined.
fn aws_credentials(cred: &Credential) -> Result<AwsCreds> {
    let token = cred
        .prop("AWS_SESSION_TOKEN")
        .unwrap_or_default()
        .to_string();
    if !cred.username.is_empty() && !cred.password.is_empty() {
        return Ok(AwsCreds {
            access_key_id: cred.username.clone(),
            secret_access_key: cred.password.clone(),
            session_token: token,
        });
    }
    let (id, secret) = (env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY"));
    if !id.is_empty() && !secret.is_empty() {
        return Ok(AwsCreds {
            access_key_id: id,
            secret_access_key: secret,
            session_token: env("AWS_SESSION_TOKEN"),
        });
    }
    Err(unsupported(
        "MONGODB-AWS credentials from web identity, ECS or EC2 instance metadata (HTTP providers not ported)",
    ))
}

impl AwsConversation {
    fn new(cred: &Credential) -> AwsConversation {
        AwsConversation {
            state: 0,
            nonce: Vec::new(),
            cred: cred.clone(),
        }
    }

    fn done(&self) -> bool {
        self.state == 3
    }

    fn first(&mut self) -> Result<Vec<u8>> {
        self.state = 1;
        self.nonce = random_bytes::<32>()?.to_vec();
        encode_document(
            &Document::new()
                .with("p", Bson::Int32(110))
                .with("r", Bson::Binary(0, self.nonce.clone())),
        )
    }

    fn step(&mut self, challenge: &[u8]) -> Result<Vec<u8>> {
        match self.state {
            0 => self.first(),
            1 => {
                self.state = 2;
                self.final_msg(challenge, std::time::SystemTime::now())
            }
            2 => {
                self.state = 3;
                Ok(Vec::new())
            }
            _ => Err(Error::Go("Conversation already completed".into())),
        }
    }

    fn final_msg(&mut self, s1: &[u8], now: std::time::SystemTime) -> Result<Vec<u8>> {
        let sm = decode_document(s1)
            .map_err(|_| unsupported("an AWS server message Go fails to unmarshal"))?;
        let (subtype, server_nonce) = match sm.get_last("s") {
            Some(Bson::Binary(t, d)) => (*t, d.clone()),
            None => (0, Vec::new()),
            Some(_) => return Err(unsupported("an AWS server nonce Go fails to unmarshal")),
        };
        let host = match sm.get_last("h") {
            Some(Bson::String(h)) => String::from_utf8(h.clone())
                .map_err(|_| unsupported("an STS host that is not UTF-8"))?,
            None => String::new(),
            Some(_) => return Err(unsupported("an STS host Go fails to unmarshal")),
        };
        if subtype != 0 {
            return Err(Error::Go(
                "server reply contained unexpected binary subtype".into(),
            ));
        }
        if server_nonce.len() != 64 {
            return Err(Error::Go("server reply nonce was not 64 bytes".into()));
        }
        if !server_nonce.starts_with(&self.nonce) {
            return Err(Error::Go("server nonce did not extend client nonce".into()));
        }
        let region = sts_region(&host).map_err(|e| Error::Go(e.into()))?;
        let creds = aws_credentials(&self.cred)?;
        let unix = now
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| unsupported("a clock before 1970"))?
            .as_secs();
        let amz_date = amz_date(unix);
        let nonce64 = base64::engine::general_purpose::STANDARD.encode(&server_nonce);
        let auth = sign(&creds, &region, &host, &amz_date, &nonce64);
        let mut d = Document::new()
            .with("a", Bson::String(auth.into_bytes()))
            .with("d", Bson::String(amz_date.into_bytes()));
        if !creds.session_token.is_empty() {
            d.push("t", Bson::String(creds.session_token.into_bytes()));
        }
        encode_document(&d)
    }
}

/// `getRegion`.
fn sts_region(host: &str) -> std::result::Result<String, &'static str> {
    if host.is_empty() {
        return Err("invalid STS host: empty");
    }
    if host.len() > 255 {
        return Err("invalid STS host: too large");
    }
    if host == "sts.amazonaws.com" {
        return Ok("us-east-1".into());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("invalid STS host: empty part");
    }
    let parts: Vec<&str> = host.split('.').collect();
    Ok(parts.get(1).map_or("us-east-1", |r| *r).to_string())
}

/// `YYYYMMDD'T'HHMMSS'Z'` (copied from drivers-dynamo-rs `sigv4::amz_date`, Howard Hinnant's
/// civil_from_days).
fn amz_date(unix: u64) -> String {
    let days = i64::try_from(unix / 86_400).unwrap_or(0);
    let secs = unix % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

fn hmac256(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    match <Hmac<sha2::Sha256> as Mac>::new_from_slice(key) {
        Ok(mut m) => {
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        Err(_) => Vec::new(),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `stripExcessSpaces` after `TrimSpace` for one header value.
fn header_value(v: &str) -> String {
    let t = v.trim();
    let mut out = String::with_capacity(t.len());
    let mut prev_space = false;
    for c in t.chars() {
        if c == ' ' {
            if !prev_space {
                out.push(c);
            }
            prev_space = true;
        } else {
            out.push(c);
            prev_space = false;
        }
    }
    out
}

/// The `Authorization` value mongo-go-driver's `internal/aws/signer/v4` gives the
/// `GetCallerIdentity` POST the MONGODB-AWS conversation signs.
fn sign(c: &AwsCreds, region: &str, host: &str, amz_date: &str, server_nonce_b64: &str) -> String {
    use sha2::Digest;
    let body = "Action=GetCallerIdentity&Version=2011-06-15";
    let mut headers: Vec<(String, String)> = vec![
        ("content-length".into(), "43".into()),
        (
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        ),
        ("host".into(), host.to_string()),
        ("x-amz-date".into(), amz_date.to_string()),
        ("x-mongodb-gs2-cb-flag".into(), "n".into()),
        (
            "x-mongodb-server-nonce".into(),
            server_nonce_b64.to_string(),
        ),
    ];
    if !c.session_token.is_empty() {
        headers.push(("x-amz-security-token".into(), c.session_token.clone()));
    }
    headers.sort();
    let signed: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
    let signed = signed.join(";");
    let canonical_headers: Vec<String> = headers
        .iter()
        .map(|(k, v)| {
            if k == "host" {
                header_value(&format!("host:{v}"))
            } else {
                header_value(&format!("{k}:{}", header_value(v)))
            }
        })
        .collect();
    let canonical = format!(
        "POST\n/\n\n{}\n\n{signed}\n{}",
        canonical_headers.join("\n"),
        hex(&sha2::Sha256::digest(body.as_bytes()))
    );
    let date = amz_date.get(..8).unwrap_or(amz_date);
    let scope = format!("{date}/{region}/sts/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&sha2::Sha256::digest(canonical.as_bytes()))
    );
    let k_date = hmac256(
        format!("AWS4{}", c.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac256(&k_date, region.as_bytes());
    let k_service = hmac256(&k_region, b"sts");
    let k_signing = hmac256(&k_service, b"aws4_request");
    let signature = hex(&hmac256(&k_signing, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
        c.access_key_id
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions() {
        assert_eq!(sts_region("sts.amazonaws.com"), Ok("us-east-1".into()));
        assert_eq!(
            sts_region("sts.us-west-2.amazonaws.com"),
            Ok("us-west-2".into())
        );
        assert_eq!(sts_region("first"), Ok("us-east-1".into()));
        assert_eq!(sts_region(".x"), Err("invalid STS host: empty part"));
        assert_eq!(sts_region(""), Err("invalid STS host: empty"));
    }

    #[test]
    fn amz_dates() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1_796_926_221), "20261210T181021Z");
    }
}
