//! A minimal synchronous MongoDB client over the OP_MSG wire protocol (MongoDB 3.6+): connect,
//! handshake with speculative SCRAM authentication like mongo-go-driver v1.17, run commands,
//! and drain cursors with `getMore`. No TLS, no compression, one connection.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use schema_rs::{Error, Result};

use crate::bson::{Bson, Document, decode_document_prefix, encode_document};
use crate::scram::{Client as Scram, Mechanism};
use crate::uri::{Auth, ConnString};

const OP_MSG: i32 = 2013;
/// mongo-go-driver v1.17 needs wire version 6 (MongoDB 3.6); OP_MSG needs it too.
const MIN_WIRE_VERSION: i32 = 6;
/// Largest reply accepted (MongoDB's maxMessageSizeBytes is 48 MB).
const MAX_MESSAGE: usize = 64 * 1024 * 1024;

fn io_unsupported(e: std::io::Error) -> Error {
    Error::Unsupported(format!(
        "network error talking to MongoDB ({e}); Go reports these with driver-specific topology text"
    ))
}

/// A server error reply (`ok: 0`). `Display` is Go's `mongo.CommandError.Error()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandError {
    pub code: i32,
    pub code_name: String,
    pub message: String,
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.code_name.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "({}) {}", self.code_name, self.message)
        }
    }
}

/// Result of one command: the reply, or the server's error.
pub type CmdResult = std::result::Result<Document, CommandError>;

/// One authenticated connection.
pub struct Conn {
    stream: TcpStream,
    request_id: i32,
    /// The implicit session id the Go driver sends with every command (`lsid`).
    lsid: [u8; 16],
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b)
        .map_err(|e| Error::Unsupported(format!("no OS random source: {e}")))?;
    Ok(b)
}

impl Conn {
    /// Connect, handshake and authenticate (`mongo.Connect` + `Ping(readpref.Primary())`).
    pub fn open(cs: &ConnString) -> Result<Conn> {
        let addrs: Vec<_> = (cs.host.as_str(), cs.port)
            .to_socket_addrs()
            .map_err(io_unsupported)?
            .collect();
        let mut last = None;
        let mut stream = None;
        for a in addrs {
            match TcpStream::connect_timeout(&a, Duration::from_secs(30)) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let stream = match (stream, last) {
            (Some(s), _) => s,
            (None, Some(e)) => return Err(io_unsupported(e)),
            (None, None) => {
                return Err(Error::Unsupported(
                    "the MongoDB host resolves to no address".to_string(),
                ));
            }
        };
        let _ = stream.set_nodelay(true);
        let mut uuid = random_bytes::<16>()?;
        uuid[6] = (uuid[6] & 0x0f) | 0x40;
        uuid[8] = (uuid[8] & 0x3f) | 0x80;
        let mut conn = Conn {
            stream,
            request_id: 0,
            lsid: uuid,
        };
        conn.handshake(cs)?;
        // Ping(ctx, readpref.Primary())
        conn.command("admin", Document::new().with("ping", Bson::Int32(1)), false)?
            .map_err(|e| {
                Error::Unsupported(format!("ping failed ({e}); Go wraps it differently"))
            })?;
        Ok(conn)
    }

    /// The session id as Go prints UUIDs inside server messages (`UUID("...")` text), used to
    /// recognize server errors that echo the command (their text holds this random id).
    pub fn lsid_text(&self) -> String {
        let h: String = self.lsid.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }

    fn handshake(&mut self, cs: &ConnString) -> Result<()> {
        let mut hello = Document::new().with("isMaster", Bson::Int32(1));
        hello.push("helloOk", Bson::Boolean(true));
        let mut client = Document::new().with(
            "driver",
            Bson::Document(
                Document::new()
                    .with("name", Bson::String(b"mongo-go-driver".to_vec()))
                    .with("version", Bson::String(b"v1.17.10".to_vec())),
            ),
        );
        if let Some(app) = &cs.app_name {
            client.0.insert(
                0,
                (
                    b"application".to_vec(),
                    Bson::Document(
                        Document::new().with("name", Bson::String(app.as_bytes().to_vec())),
                    ),
                ),
            );
        }
        client.push(
            "os",
            Bson::Document(Document::new().with("type", Bson::String(b"linux".to_vec()))),
        );
        hello.push("client", Bson::Document(client));
        hello.push("compression", Bson::Array(Document::new()));
        let mut speculative = None;
        if let Some(auth) = &cs.auth {
            hello.push(
                "saslSupportedMechs",
                Bson::String(format!("{}.{}", auth.source, auth.username).into_bytes()),
            );
            // The default authenticator speculates with SCRAM-SHA-256.
            let mech = auth.mechanism.unwrap_or(Mechanism::Sha256);
            let scram = new_scram(mech, auth)?;
            let start =
                sasl_start(mech, &scram).with("db", Bson::String(auth.source.as_bytes().to_vec()));
            hello.push("speculativeAuthenticate", Bson::Document(start));
            speculative = Some((mech, scram));
        }
        let reply = self
            .command("admin", hello, false)?
            .map_err(|e| Error::Unsupported(format!("handshake failed: {e}")))?;
        check_server(&reply)?;
        let Some(auth) = &cs.auth else {
            return Ok(());
        };
        if let (Some(Bson::Document(spec)), Some((mech, scram))) =
            (reply.get("speculativeAuthenticate"), speculative)
        {
            // authHandshaker: finish the speculative conversation (errors are not wrapped in
            // "sasl conversation error").
            return self
                .finish_sasl(auth, mech, scram, spec.clone())
                .map_err(|e| auth_error(e, mech, false));
        }
        let mech = match auth.mechanism {
            Some(m) => m,
            None => {
                // chooseAuthMechanism: SCRAM-SHA-256 when listed for the user, else SCRAM-SHA-1.
                let listed = matches!(reply.get("saslSupportedMechs"), Some(Bson::Array(a))
                    if a.values().any(|v| *v == Bson::String(b"SCRAM-SHA-256".to_vec())));
                if listed {
                    Mechanism::Sha256
                } else {
                    Mechanism::Sha1
                }
            }
        };
        let scram = new_scram(mech, auth)?;
        let start = sasl_start(mech, &scram);
        let first = self
            .command(&auth.source, start, false)?
            .map_err(|e| auth_error(SaslError::Server(e), mech, true))?;
        self.finish_sasl(auth, mech, scram, first)
            .map_err(|e| auth_error(e, mech, true))
    }

    /// `saslConversation.Finish`.
    fn finish_sasl(
        &mut self,
        auth: &Auth,
        _mech: Mechanism,
        mut scram: Scram,
        mut resp: Document,
    ) -> std::result::Result<(), SaslError> {
        let cid = match resp.get("conversationId") {
            Some(Bson::Int32(i)) => *i,
            _ => return Err(SaslError::Other(unsupported_reply("conversationId"))),
        };
        loop {
            let done = matches!(resp.get("done"), Some(Bson::Boolean(true)));
            if done && scram.completed() {
                return Ok(());
            }
            let payload = match resp.get("payload") {
                Some(Bson::Binary(_, p)) => p.clone(),
                _ => return Err(SaslError::Other(unsupported_reply("payload"))),
            };
            let next = scram.step(&payload).map_err(SaslError::Other)?;
            if done && scram.completed() {
                return Ok(());
            }
            let cont = Document::new()
                .with("saslContinue", Bson::Int32(1))
                .with("conversationId", Bson::Int32(cid))
                .with("payload", Bson::Binary(0, next));
            resp = self
                .command(&auth.source, cont, false)
                .map_err(SaslError::Other)?
                .map_err(SaslError::Server)?;
        }
    }

    /// Run one command on `db` (`$db` and, when `session`, `lsid` are appended).
    pub fn command(&mut self, db: &str, mut cmd: Document, session: bool) -> Result<CmdResult> {
        if session {
            cmd.push(
                "lsid",
                Bson::Document(Document::new().with("id", Bson::Binary(4, self.lsid.to_vec()))),
            );
        }
        cmd.push("$db", Bson::String(db.as_bytes().to_vec()));
        let body = encode_document(&cmd)?;
        self.request_id = self.request_id.wrapping_add(1);
        let len = 16 + 4 + 1 + body.len();
        let len32 =
            i32::try_from(len).map_err(|_| Error::Unsupported("command too large".to_string()))?;
        let mut msg = Vec::with_capacity(len);
        msg.extend_from_slice(&len32.to_le_bytes());
        msg.extend_from_slice(&self.request_id.to_le_bytes());
        msg.extend_from_slice(&0i32.to_le_bytes());
        msg.extend_from_slice(&OP_MSG.to_le_bytes());
        msg.extend_from_slice(&0u32.to_le_bytes());
        msg.push(0);
        msg.extend_from_slice(&body);
        self.stream.write_all(&msg).map_err(io_unsupported)?;
        let reply = self.read_reply()?;
        Ok(check_ok(reply))
    }

    fn read_reply(&mut self) -> Result<Document> {
        let mut header = [0u8; 16];
        self.stream
            .read_exact(&mut header)
            .map_err(io_unsupported)?;
        let len = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let response_to = i32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        let op = i32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        let len = usize::try_from(len).unwrap_or(0);
        if !(21..=MAX_MESSAGE).contains(&len) || op != OP_MSG || response_to != self.request_id {
            return Err(Error::Unsupported(
                "unexpected MongoDB reply framing".to_string(),
            ));
        }
        let mut body = vec![0u8; len - 16];
        self.stream.read_exact(&mut body).map_err(io_unsupported)?;
        let flags = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let mut sections = &body[4..];
        if flags & 1 != 0 {
            // checksumPresent: CRC-32C trailer (not verified).
            sections = sections
                .get(..sections.len().saturating_sub(4))
                .unwrap_or_default();
        }
        if flags & !1 != 0 {
            return Err(Error::Unsupported("unexpected OP_MSG flags".to_string()));
        }
        match sections.split_first() {
            Some((0, rest)) => {
                let (doc, used) = decode_document_prefix(rest)?;
                if used != rest.len() {
                    return Err(Error::Unsupported(
                        "OP_MSG reply with document sequences".to_string(),
                    ));
                }
                Ok(doc)
            }
            _ => Err(Error::Unsupported(
                "OP_MSG reply without a body section".to_string(),
            )),
        }
    }

    /// Run a cursor-returning command and drain it (`cursor.All` / `cursor.Next` loop).
    /// The batches are returned as raw documents in order.
    pub fn cursor(&mut self, db: &str, cmd: Document) -> Result<CursorResult> {
        let reply = match self.command(db, cmd, true)? {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        let (mut id, ns, mut docs) = cursor_parts(&reply, "firstBatch")?;
        let coll = ns
            .split_once('.')
            .map(|(_, c)| c.to_string())
            .unwrap_or_default();
        while id != 0 {
            let get_more = Document::new()
                .with("getMore", Bson::Int64(id))
                .with("collection", Bson::String(coll.as_bytes().to_vec()));
            let reply = match self.command(db, get_more, true)? {
                Ok(r) => r,
                Err(e) => return Ok(Err(e)),
            };
            let (next_id, _, batch) = cursor_parts(&reply, "nextBatch")?;
            id = next_id;
            docs.extend(batch);
        }
        Ok(Ok(docs))
    }
}

/// Documents of a drained cursor, or the server error that stopped it.
pub type CursorResult = std::result::Result<Vec<Document>, CommandError>;

fn cursor_parts(reply: &Document, batch: &str) -> Result<(i64, String, Vec<Document>)> {
    let Some(Bson::Document(c)) = reply.get("cursor") else {
        return Err(unsupported_reply("cursor"));
    };
    let id = match c.get("id") {
        Some(Bson::Int64(i)) => *i,
        Some(Bson::Int32(i)) => i64::from(*i),
        _ => return Err(unsupported_reply("cursor.id")),
    };
    let ns = match c.get("ns") {
        Some(Bson::String(s)) => String::from_utf8_lossy(s).into_owned(),
        _ => return Err(unsupported_reply("cursor.ns")),
    };
    let Some(Bson::Array(a)) = c.get(batch) else {
        return Err(unsupported_reply(batch));
    };
    let mut docs = Vec::new();
    for v in a.values() {
        match v {
            Bson::Document(d) => docs.push(d.clone()),
            _ => return Err(unsupported_reply("a cursor batch element")),
        }
    }
    Ok((id, ns, docs))
}

fn unsupported_reply(field: &str) -> Error {
    Error::Unsupported(format!("unexpected MongoDB reply: missing or odd {field}"))
}

/// `ok` check of mongo-go-driver's `extractError` (the subset for plain command errors).
fn check_ok(reply: Document) -> CmdResult {
    let ok = match reply.get("ok") {
        Some(Bson::Double(f)) => *f == 1.0,
        Some(Bson::Int32(i)) => *i == 1,
        Some(Bson::Int64(i)) => *i == 1,
        Some(Bson::Boolean(b)) => *b,
        _ => false,
    };
    if ok {
        return Ok(reply);
    }
    let code = match reply.get("code") {
        Some(Bson::Int32(i)) => *i,
        Some(Bson::Double(f)) => *f as i32,
        Some(Bson::Int64(i)) => *i as i32,
        _ => 0,
    };
    let text = |k: &str| match reply.get(k) {
        Some(Bson::String(s)) => String::from_utf8_lossy(s).into_owned(),
        _ => String::new(),
    };
    let mut message = text("errmsg");
    if message.is_empty() {
        message = "command failed".to_string();
    }
    Err(CommandError {
        code,
        code_name: text("codeName"),
        message,
    })
}

fn check_server(reply: &Document) -> Result<()> {
    let max_wire = match reply.get("maxWireVersion") {
        Some(Bson::Int32(i)) => *i,
        _ => 0,
    };
    if max_wire < MIN_WIRE_VERSION {
        return Err(Error::Unsupported(
            "a MongoDB server older than 3.6".to_string(),
        ));
    }
    let primary = matches!(reply.get("ismaster"), Some(Bson::Boolean(true)))
        || matches!(reply.get("isWritablePrimary"), Some(Bson::Boolean(true)));
    if reply.get("setName").is_some() && !primary {
        return Err(Error::Unsupported(
            "a replica set member that is not the primary (Go discovers the topology)".to_string(),
        ));
    }
    if !primary && reply.get("msg").is_none() {
        return Err(Error::Unsupported(
            "a server that is neither a primary, a standalone nor a mongos".to_string(),
        ));
    }
    Ok(())
}

fn new_scram(mech: Mechanism, auth: &Auth) -> Result<Scram> {
    use base64::Engine as _;
    let nonce = base64::engine::general_purpose::STANDARD.encode(random_bytes::<24>()?);
    Scram::new(mech, &auth.username, &auth.password, nonce)
}

fn sasl_start(mech: Mechanism, scram: &Scram) -> Document {
    Document::new()
        .with("saslStart", Bson::Int32(1))
        .with("mechanism", Bson::String(mech.name().as_bytes().to_vec()))
        .with("payload", Bson::Binary(0, scram.first()))
        .with(
            "options",
            Bson::Document(Document::new().with("skipEmptyExchange", Bson::Boolean(true))),
        )
}

/// Errors inside a SASL conversation.
enum SaslError {
    /// The server answered `ok: 0`: Go prints it.
    Server(CommandError),
    /// Anything else (client-side SCRAM errors, network): Unsupported.
    Other(Error),
}

/// The text mongo-go-driver gives a failed authentication during the connection handshake.
fn auth_error(e: SaslError, mech: Mechanism, conversation: bool) -> Error {
    match e {
        SaslError::Server(ce) => {
            let prefix = if conversation {
                "sasl conversation error: "
            } else {
                ""
            };
            Error::Go(format!(
                "connection() error occurred during connection handshake: auth error: {prefix}unable to authenticate using mechanism \"{}\": {ce}",
                mech.name()
            ))
        }
        SaslError::Other(e) => match e {
            Error::Unsupported(m) => Error::Unsupported(m),
            Error::Go(m) => Error::Unsupported(m),
        },
    }
}
