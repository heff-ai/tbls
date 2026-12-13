//! The authenticators of mongo-go-driver v1.17.10 (`x/mongo/driver/auth`) on one connection:
//! the speculative first message of the handshake, finishing it, and the full
//! conversations (SCRAM-SHA-1/256 with mechanism negotiation, MONGODB-CR, PLAIN,
//! MONGODB-X509, MONGODB-AWS with SigV4, MONGODB-OIDC with the Azure and GCP providers).
//! Errors are the text inside `auth error: ...` (Go's `auth.Error` chain).

use std::sync::Arc;

use base64::Engine as _;
use schema_rs::{Error, Result};

use crate::awscreds::{AwsHttp, Credentials as AwsCredentials, Value as AwsValue};
use crate::bson::{Bson, Document, decode_document, encode_document};
use crate::options::{Credential, Mechanism};
use crate::scram::{Client as Scram, Mechanism as ScramMech};
use crate::wire::{CmdResult, CommandError};

/// Sends one command on the connection being authenticated (`$db` and `$clusterTime` are
/// added by the caller).
pub type Send<'a> = dyn FnMut(&str, Document) -> Result<CmdResult> + 'a;

use crate::client::random_bytes;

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
    /// The access token's bytes (Go's `string(body)` keeps any bytes).
    Oidc(Vec<u8>),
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
            Sasl::Plain => {
                let mut p = vec![0u8];
                p.extend_from_slice(&schema_rs::gostr::unescape(&cred.username));
                p.push(0);
                p.extend_from_slice(&schema_rs::gostr::unescape(&cred.password));
                Ok(p)
            }
            Sasl::Aws(a) => a.first(),
            Sasl::Oidc(token) => {
                encode_document(&Document::new().with("jwt", Bson::String(token.clone())))
            }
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
        .with("mechanism", crate::bson::go_str(mech))
        .with("payload", Bson::Binary(0, payload));
    if let Some(db) = db {
        d.push("db", crate::bson::go_str(db));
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
    conversation_id: i64,
    code: i64,
    done: bool,
    payload: Vec<u8>,
}

/// `bson.Unmarshal(reply, &saslResp)`: the elements in order (a later duplicate overrides an
/// earlier one; the first value that does not decode stops it), or the text Go wraps in
/// `unable to authenticate using mechanism "M": unmarshal error: ...`.
fn sasl_response(d: &Document) -> std::result::Result<SaslResponse, String> {
    use crate::bson::godecode::{boolean, bytes, int64, key_error};
    let mut r = SaslResponse {
        conversation_id: 0,
        code: 0,
        done: false,
        payload: Vec::new(),
    };
    for (k, v) in &d.0 {
        let key = String::from_utf8_lossy(k);
        let e = |m: String| key_error(&key, &m);
        match k.as_slice() {
            b"conversationId" => r.conversation_id = int64(v).map_err(e)?,
            b"code" => r.code = int64(v).map_err(e)?,
            b"done" => r.done = boolean(v).map_err(e)?,
            b"payload" => r.payload = bytes(v).map_err(e)?,
            _ => {}
        }
    }
    Ok(r)
}

/// `saslConversation.Finish`.
fn sasl_finish(
    send: &mut Send<'_>,
    source: &str,
    mech: &str,
    client: &mut Sasl,
    first: &Document,
) -> Result<()> {
    let unmarshal = |e: String| mech_err(mech, Some(&format!("unmarshal error: {e}")));
    let mut resp = sasl_response(first).map_err(unmarshal)?;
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
        // bsoncore.AppendInt32Element(nil, "conversationId", int32(cid)).
        let cont = Document::new()
            .with("saslContinue", Bson::Int32(1))
            .with("conversationId", Bson::Int32(cid as i32))
            .with("payload", Bson::Binary(0, payload));
        let reply = send(source, cont)?.map_err(|e| mech_err(mech, Some(&e.to_string())))?;
        resp = sasl_response(&reply).map_err(unmarshal)?;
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
    aws_http: &Arc<AwsHttp>,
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
            let mut c = Sasl::Aws(Box::new(AwsConversation::new(cred, aws_http)));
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
    // bson.Unmarshal into struct{ Nonce string }: newAuthError("unmarshal error", err).
    let mut nonce = Vec::new();
    for (k, v) in &reply.0 {
        if k.as_slice() == b"nonce" {
            nonce = crate::bson::godecode::string(v).map_err(|e| {
                Error::Go(format!(
                    "unmarshal error: {}",
                    crate::bson::godecode::key_error("nonce", &e)
                ))
            })?;
        }
    }
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let user = schema_rs::gostr::unescape(&cred.username);
    let pass = schema_rs::gostr::unescape(&cred.password);
    // createKey: two MD5 sums (D7 under fips140=only).
    crate::fips::md5()?;
    let mut h = Md5::new();
    h.update(&user);
    h.update(b":mongo:");
    h.update(&pass);
    let digest = hex(&h.finalize());
    let mut h = Md5::new();
    h.update(&nonce);
    h.update(&user);
    h.update(digest.as_bytes());
    let key = hex(&h.finalize());
    let d = Document::new()
        .with("authenticate", Bson::Int32(1))
        .with("user", crate::bson::go_str(&cred.username))
        .with("nonce", Bson::String(nonce))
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
            let (body, read_err) = idp_get(
                &uri,
                &[("Metadata", "true"), ("Accept", "application/json")],
                "Azure",
                true,
            )?;
            azure_token(&body, read_err)
                .map_err(|e| prefixed("failed parsing result from Azure Identity Provider", e))?
                .into_bytes()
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
            let (body, read_err) = idp_get(&uri, &[("Metadata-Flavor", "Google")], "GCP", false)?;
            if let Some(e) = read_err {
                return Err(prefixed(
                    "failed parsing reading response from GCP Identity Provider",
                    e,
                ));
            }
            // AccessToken: string(accessToken), whatever its bytes.
            body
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

/// The Azure / GCP identity provider request (`httputil.DefaultHTTPClient`): the body bytes
/// read and, when a read failed, its error (Go's reader returns both).
fn idp_get(
    uri: &str,
    headers: &[(&str, &str)],
    who: &str,
    json: bool,
) -> Result<(Vec<u8>, Option<Error>)> {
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
    Ok(read_body(&mut resp, json))
}

/// Read a response body to its end: the bytes read before an error, and the error. With
/// `json`, as `json.NewDecoder(body).Decode` reads: once the first JSON value is complete (or
/// malformed) reading stops unless the rest of the body is due at once (Go's last read of a
/// body whose length is reached returns its EOF too, which frees the connection); a body that
/// promises more bytes than it sent is not waited for.
pub(crate) fn read_body(resp: &mut gohttp::http::Response, json: bool) -> (Vec<u8>, Option<Error>) {
    use std::io::Read;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut done = false;
    loop {
        match resp.body.read(&mut buf) {
            Ok(0) => return (out, None),
            Ok(n) => {
                out.extend_from_slice(buf.get(..n).unwrap_or_default());
                if json && !done {
                    match gcpauth::gojson::decoder_first_value(&out) {
                        Err(t) if t == "unexpected EOF" || t == "EOF" => {}
                        _ => {
                            done = true;
                            let short = resp.content_length >= 0
                                && !resp.uncompressed
                                && i64::try_from(out.len()).unwrap_or(i64::MAX)
                                    < resp.content_length;
                            if short {
                                return (out, None);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                if done {
                    return (out, None);
                }
                return (
                    out,
                    Some(crate::options::from_gohttp(gohttp::tls::go_error_of(&e))),
                );
            }
        }
    }
}

static AZURE_REPLY: gcpauth::gojson::StructDef = gcpauth::gojson::StructDef {
    name: "",
    type_string: "struct { AccessToken string \"json:\\\"access_token\\\"\"; ExpiresOn int64 \"json:\\\"expires_on,string\\\"\" }",
    fields: &[
        gcpauth::gojson::FieldDef {
            name: "access_token",
            ty: gcpauth::gojson::Ty::Str,
            embedded_in: None,
        },
        gcpauth::gojson::FieldDef {
            name: "expires_on",
            ty: gcpauth::gojson::Ty::Raw,
            embedded_in: None,
        },
    ],
};

/// `json.NewDecoder(resp.Body).Decode(&v)` into `{AccessToken string "access_token";
/// ExpiresOn int64 "expires_on,string"}` (Go 1.27): the access token, or Go's error. A read
/// error surfaces only when the decoder needs bytes past the ones read before it.
fn azure_token(body: &[u8], read_err: Option<Error>) -> Result<String> {
    use gcpauth::gojson::{DecodeError, Kind};
    let rec = match gcpauth::gojson::decoder_decode_struct(body, &AZURE_REPLY) {
        Ok(r) => r,
        Err(DecodeError::Go(t) | DecodeError::Unsupported(t)) => {
            if (t == "unexpected EOF" || t == "EOF")
                && let Some(e) = read_err
            {
                return Err(e);
            }
            return Err(Error::Go(t));
        }
    };
    // `,string` on an int64: a JSON string holding what strconv.ParseInt(s, 10, 64) reads
    // (or "null"); anything else is a type error naming the value.
    let field = |what: &str| {
        Error::Go(format!(
            "json: cannot unmarshal {what} into Go struct field .expires_on of type int64"
        ))
    };
    if let Some(raw) = rec.raw("expires_on") {
        match gcpauth::gojson::parse_valid(&raw).kind {
            Kind::Null => {}
            Kind::String(s) => {
                if s != "null" && s.parse::<i64>().is_err() {
                    return Err(field(&format!("number {s}")));
                }
            }
            k => return Err(field(kind_name(&k))),
        }
    }
    Ok(rec.str("access_token"))
}

/// The JSON kind encoding/json names in a type error.
fn kind_name(k: &gcpauth::gojson::Kind) -> &'static str {
    use gcpauth::gojson::Kind;
    match k {
        Kind::Null => "null",
        Kind::Bool(_) => "bool",
        Kind::Number(_) => "number",
        Kind::String(_) => "string",
        Kind::Array(_) => "array",
        Kind::Object(_) => "object",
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
    let c = AwsValue::new(access_key_id, secret_access_key, session_token);
    let nonce64 = base64::engine::general_purpose::STANDARD.encode(server_nonce);
    Ok(sign(&c, session_token, &region, host, amz_date, &nonce64))
}

/// `awsConversation`.
pub struct AwsConversation {
    state: u8,
    nonce: Vec<u8>,
    /// `creds.NewAWSCredentialProvider(httpClient, staticProvider).Cred`, made for each
    /// authentication (Go's `MongoDBAWSAuthenticator.Auth`).
    credentials: AwsCredentials,
}

impl AwsConversation {
    fn new(cred: &Credential, http: &Arc<AwsHttp>) -> AwsConversation {
        let token = cred.prop("AWS_SESSION_TOKEN").unwrap_or_default();
        AwsConversation {
            state: 0,
            nonce: Vec::new(),
            credentials: AwsCredentials::new(
                AwsValue::new(&cred.username, &cred.password, token),
                http.clone(),
            ),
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
                self.final_msg(challenge)
            }
            2 => {
                self.state = 3;
                Ok(Vec::new())
            }
            _ => Err(Error::Go("Conversation already completed".into())),
        }
    }

    fn final_msg(&mut self, s1: &[u8]) -> Result<Vec<u8>> {
        // bson.Unmarshal(s1, &serverMessage{Nonce primitive.Binary "s"; Host string "h"}):
        // elements in order (a key also matches lower-cased), the first type error stops.
        let sm = decode_document(s1)?;
        let (mut subtype, mut server_nonce, mut host) = (0u8, Vec::new(), Vec::new());
        for (k, v) in &sm.0 {
            let key = schema_rs::gostr::from_go_bytes(k);
            let key = if key == "s" || key == "h" {
                key.into_owned()
            } else {
                datasource_rs::gocase::to_lower(&key)
            };
            match (key.as_str(), v) {
                ("s", Bson::Binary(t, d)) => (subtype, server_nonce) = (*t, d.clone()),
                ("s", Bson::Null | Bson::Undefined) => (subtype, server_nonce) = (0, Vec::new()),
                ("s", other) => {
                    return Err(Error::Go(format!(
                        "error decoding key {}: cannot decode {} into a Binary",
                        schema_rs::gostr::from_go_bytes(k),
                        crate::bson::type_name(other)
                    )));
                }
                ("h", Bson::String(h) | Bson::Symbol(h)) => host = h.clone(),
                ("h", Bson::ObjectId(o)) => host = o.to_vec(),
                ("h", Bson::Binary(t, d)) => {
                    if *t != 0 && *t != 2 {
                        return Err(Error::Go(format!(
                            "error decoding key {}: only binary values with subtype 0x00 or 0x02 can be decoded into string, but got subtype {t}",
                            schema_rs::gostr::from_go_bytes(k)
                        )));
                    }
                    host = d.clone();
                }
                ("h", Bson::Null | Bson::Undefined) => host = Vec::new(),
                ("h", other) => {
                    return Err(Error::Go(format!(
                        "error decoding key {}: cannot decode {} into a string type",
                        schema_rs::gostr::from_go_bytes(k),
                        crate::bson::type_name(other)
                    )));
                }
                _ => {}
            }
        }
        // Go's string keeps the host's bytes: bytes that are not UTF-8 travel as escapes and
        // are restored where the signature hashes them.
        let host = schema_rs::gostr::from_go_bytes(&host).into_owned();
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
        // finalMsg's GetWithContext, then the signer's own (a second retrieval when the
        // credentials already count as expired).
        let creds = self.credentials.get()?;
        // time.Now().UTC() formatted: a clock before 1970 is a date before 1970.
        let unix = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            Err(e) => {
                let d = e.duration();
                -i64::try_from(d.as_secs()).unwrap_or(0) - i64::from(d.subsec_nanos() > 0)
            }
        };
        let amz_date = amz_date(unix);
        let nonce64 = base64::engine::general_purpose::STANDARD.encode(&server_nonce);
        let signing = self.credentials.get()?;
        let header_token = if signing.session_token.is_empty() {
            &creds.session_token
        } else {
            &signing.session_token
        };
        let auth = sign(&signing, header_token, &region, &host, &amz_date, &nonce64);
        let mut d = Document::new()
            .with("a", Bson::String(go_bytes(&auth)))
            .with("d", Bson::String(amz_date.into_bytes()));
        if !creds.session_token.is_empty() {
            d.push("t", Bson::String(creds.session_token.into_bytes()));
        }
        encode_document(&d)
    }
}

/// A string's Go bytes (escapes of bytes that are not UTF-8 restored).
fn go_bytes(s: &str) -> Vec<u8> {
    schema_rs::gostr::unescape(s).into_owned()
}

/// `getRegion`.
fn sts_region(host: &str) -> std::result::Result<String, &'static str> {
    if host.is_empty() {
        return Err("invalid STS host: empty");
    }
    if go_bytes(host).len() > 255 {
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
fn amz_date(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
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
fn sign(
    c: &AwsValue,
    security_token: &str,
    region: &str,
    host: &str,
    amz_date: &str,
    server_nonce_b64: &str,
) -> String {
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
    if !security_token.is_empty() {
        headers.push(("x-amz-security-token".into(), security_token.to_string()));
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
        hex(&sha2::Sha256::digest(go_bytes(&canonical)))
    );
    let k_date = hmac256(
        format!("AWS4{}", c.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac256(&k_date, &go_bytes(region));
    let k_service = hmac256(&k_region, b"sts");
    let k_signing = hmac256(&k_service, b"aws4_request");
    let signature = hex(&hmac256(&k_signing, &go_bytes(&to_sign)));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
        c.access_key_id
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go 1.27's `json.NewDecoder(...).Decode` into the Azure reply struct (probe run
    /// 2026-12-13): the token, or the error text.
    #[test]
    fn azure_replies_like_go() {
        let ok = |b: &str| azure_token(b.as_bytes(), None).unwrap();
        let err = |b: &str| match azure_token(b.as_bytes(), None) {
            Err(Error::Go(t)) => t,
            other => panic!("{b}: {other:?}"),
        };
        assert_eq!(ok(r#"{"access_token":"a","expires_on":"123"}"#), "a");
        assert_eq!(ok(r#"{"access_token":"a","expires_on":"null"}"#), "a");
        assert_eq!(ok(r#"{"access_token":"a","expires_on":null}"#), "a");
        assert_eq!(ok(r#"{"access_token":"a","expires_on":"+1"}"#), "a");
        assert_eq!(ok(r#"{"access_token":"a","expires_on":"01"}"#), "a");
        assert_eq!(ok(r#"{"access_token":"a","expires_on":"-0"}"#), "a");
        assert_eq!(ok(r#"{"ACCESS_TOKEN":"b","Expires_On":"5"}"#), "b");
        assert_eq!(ok(r#"{"access_token":"a","expires_on":"1"} trailing"#), "a");
        assert_eq!(ok("null"), "");
        let t = "json: cannot unmarshal number";
        assert_eq!(
            err(r#"{"access_token":"a","expires_on":123}"#),
            format!("{t} into Go struct field .expires_on of type int64")
        );
        assert_eq!(
            err(r#"{"access_token":"a","expires_on":" 1"}"#),
            format!("{t}  1 into Go struct field .expires_on of type int64")
        );
        assert_eq!(
            err(r#"{"access_token":"a","expires_on":"1e3"}"#),
            format!("{t} 1e3 into Go struct field .expires_on of type int64")
        );
        assert_eq!(
            err(r#"{"access_token":"a","expires_on":""}"#),
            format!("{t}  into Go struct field .expires_on of type int64")
        );
        assert_eq!(
            err(r#"{"access_token":"a","expires_on":true}"#),
            "json: cannot unmarshal bool into Go struct field .expires_on of type int64"
        );
        assert_eq!(
            err(r#"{"access_token":1}"#),
            "json: cannot unmarshal number into Go struct field .access_token of type string"
        );
        // A read error matters only when the decoder needs more bytes.
        let read = || Some(Error::Go("unexpected EOF".to_string()));
        assert_eq!(
            azure_token(br#"{"access_token":"a"}"#, read()).unwrap(),
            "a"
        );
        assert!(
            matches!(azure_token(br#"{"access_"#, read()), Err(Error::Go(t)) if t == "unexpected EOF")
        );
    }

    /// `bson.Unmarshal` into `serverMessage` (probe run 2026-12-13).
    #[test]
    fn aws_server_message_like_go() {
        let mut c = AwsConversation {
            state: 1,
            nonce: vec![1; 32],
            credentials: AwsCredentials::new(
                AwsValue::new("AKIDTEST", "secret", ""),
                AwsHttp::new(awscore::env::Env::process(&[])),
            ),
        };
        let msg = |d: Document| encode_document(&d).unwrap();
        let err = |c: &mut AwsConversation, d: Document| match c.final_msg(&msg(d)) {
            Err(Error::Go(t)) => t,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            err(&mut c, Document::new().with("s", Bson::Int32(1))),
            "error decoding key s: cannot decode 32-bit integer into a Binary"
        );
        assert_eq!(
            err(
                &mut c,
                Document::new()
                    .with("s", Bson::Binary(0, vec![1]))
                    .with("h", Bson::Int32(3))
            ),
            "error decoding key h: cannot decode 32-bit integer into a string type"
        );
        assert_eq!(
            err(
                &mut c,
                Document::new().with("S", Bson::String(b"x".to_vec()))
            ),
            "error decoding key S: cannot decode string into a Binary"
        );
        // A host that is not UTF-8 is a Go string of those bytes: the checks run on it.
        let mut nonce = vec![1; 32];
        nonce.extend([2; 32]);
        assert_eq!(
            err(
                &mut c,
                Document::new()
                    .with("s", Bson::Binary(0, nonce))
                    .with("h", Bson::String(b"sts..\xff".to_vec()))
            ),
            "invalid STS host: empty part"
        );
    }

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
