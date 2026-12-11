//! The MongoDB wire protocol as mongo-go-driver v1.17.10 speaks it: dialing (TCP through
//! `gonet`, TLS through `gohttp`), the legacy `OP_QUERY` hello of the initial handshake with
//! the client metadata document, `OP_MSG` commands, and their replies, `OP_COMPRESSED` once a
//! compressor is negotiated (`crate::compress`).

use std::io::{Read, Write};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use schema_rs::{Error, Result};

use crate::bson::{Bson, Document, decode_document_prefix, encode_document};
use crate::options::{Tls, from_gohttp};

const OP_REPLY: i32 = 1;
const OP_QUERY: i32 = 2004;
const OP_MSG: i32 = 2013;
const OP_COMPRESSED: i32 = 2012;
/// Largest reply accepted (MongoDB's maxMessageSizeBytes is 48 MB).
const MAX_MESSAGE: usize = 64 * 1024 * 1024;
/// `wiremessage.SecondaryOK`.
const SECONDARY_OK: i32 = 4;

/// `wiremessage.NextRequestID` (process-wide).
static REQUEST_ID: AtomicI32 = AtomicI32::new(0);

fn next_request_id() -> i32 {
    REQUEST_ID.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// A byte stream to a server (TCP or TLS).
pub trait Stream: Read + Write + Send {
    /// Sets the read and write timeouts of the socket.
    fn set_timeouts(&self, t: Option<Duration>);
}

impl Stream for std::net::TcpStream {
    fn set_timeouts(&self, t: Option<Duration>) {
        let _ = self.set_read_timeout(t);
        let _ = self.set_write_timeout(t);
    }
}

impl Stream for gohttp::tls::Conn<gohttp::tls::TcpConn> {
    fn set_timeouts(&self, t: Option<Duration>) {
        let _ = self.get_ref().get_ref().set_read_timeout(t);
        let _ = self.get_ref().get_ref().set_write_timeout(t);
    }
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

fn io_unsupported(e: std::io::Error) -> Error {
    Error::Unsupported(format!(
        "network error talking to MongoDB ({e}); Go's text names its connection ids"
    ))
}

/// `address.Address.String()` split for dialing: (host, port) of a canonical `host:port`.
pub fn host_of(addr: &str) -> &str {
    match addr.rfind(':') {
        Some(i) => &addr[..i],
        None => addr,
    }
}

/// Dial `addr` (`tcp`; Unix sockets are declined) within `connect_timeout` (zero: none) and
/// run the TLS handshake (plus the OCSP rules of `configureTLS`). The error is Go's text.
pub fn dial(
    dialer: &gonet::Dialer,
    addr: &str,
    connect_timeout: Duration,
    tls: Option<&Tls>,
) -> Result<Box<dyn Stream>> {
    if addr.ends_with("sock") {
        return Err(Error::Unsupported(
            "a Unix domain socket address (tbls' URL parsing never yields one)".into(),
        ));
    }
    let timeout = (!connect_timeout.is_zero()).then_some(connect_timeout);
    let deadline = timeout.map(|t| Instant::now() + t);
    let tcp = gonet::Dialer {
        timeout,
        ..dialer.clone()
    }
    .dial("tcp", addr)
    .map_err(|e| match e {
        gonet::Error::Go(s) => Error::Go(s),
        gonet::Error::Unsupported(s) => Error::Unsupported(s),
    })?;
    let _ = tcp.set_nodelay(true);
    let Some(tls) = tls else {
        return Ok(Box::new(tcp));
    };
    let mut cfg = tls.config.clone();
    if cfg.server_name.is_empty() {
        let host = host_of(addr);
        if host.starts_with('[') {
            return Err(Error::Unsupported(
                "TLS to an IPv6 literal (Go sets the bracketed host as ServerName)".into(),
            ));
        }
        cfg.server_name = host.to_string();
    }
    let conn = gohttp::tls::client_detailed(gohttp::tls::TcpConn::new(tcp), &cfg, deadline)
        .map_err(|h| from_gohttp(h.error))?;
    if !cfg.insecure_skip_verify {
        let Some(state) = &tls.ocsp else {
            return Err(Error::Unsupported("OCSP verification without a client".into()));
        };
        crate::ocsp::verify(
            state,
            &conn.verified_chains(),
            &conn.ocsp_response(),
            tls.disable_ocsp_endpoint_check,
        )?;
    }
    Ok(Box::new(conn))
}

/// `runtime.GOOS` / `runtime.GOARCH` of the Go build this port stands in for.
fn go_os_arch() -> Result<(&'static str, &'static str)> {
    let os = match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "darwin",
        "windows" => "windows",
        "freebsd" => "freebsd",
        o => return Err(Error::Unsupported(format!("client metadata for OS {o}"))),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        a => return Err(Error::Unsupported(format!("client metadata for arch {a}"))),
    };
    Ok((os, arch))
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

/// `getFaasEnvName`.
fn faas_env_name() -> &'static str {
    let mut names: Vec<&'static str> = Vec::new();
    for var in [
        "AWS_EXECUTION_ENV",
        "AWS_LAMBDA_RUNTIME_API",
        "FUNCTIONS_WORKER_RUNTIME",
        "K_SERVICE",
        "FUNCTION_NAME",
        "VERCEL",
    ] {
        let val = env(var);
        if val.is_empty() {
            continue;
        }
        let name = match var {
            "AWS_EXECUTION_ENV" => {
                if !val.starts_with("AWS_Lambda_") {
                    continue;
                }
                "aws.lambda"
            }
            "AWS_LAMBDA_RUNTIME_API" => "aws.lambda",
            "FUNCTIONS_WORKER_RUNTIME" => "azure.func",
            "K_SERVICE" | "FUNCTION_NAME" => "gcp.func",
            _ => {
                names.retain(|n| *n != "aws.lambda");
                "vercel"
            }
        };
        if !names.contains(&name) {
            names.push(name);
        }
        if names.len() > 1 {
            names.clear();
            break;
        }
    }
    names.first().copied().unwrap_or("")
}

/// `strconv.ParseInt(s, 10, 32)` then `int32`.
fn parse_i32(s: &str) -> Option<i32> {
    match crate::gostr::atoi(s) {
        Ok(v) => i32::try_from(v).ok(),
        Err(_) => None,
    }
}

/// `encodeClientMetadata(appname, 512)` (the `client` field of the handshake).
pub fn client_metadata(app_name: &str) -> Result<Option<Document>> {
    let (os, arch) = go_os_arch()?;
    let name = faas_env_name();
    let docker = std::path::Path::new("/.dockerenv").exists();
    let k8s = !env("KUBERNETES_SERVICE_HOST").is_empty();
    let build = |omit_env_non_name: bool,
                 omit_os_non_type: bool,
                 omit_env_doc: bool,
                 truncate_platform: bool|
     -> Document {
        let mut d = Document::new();
        if !app_name.is_empty() {
            d.push(
                "application",
                Bson::Document(Document::new().with("name", Bson::String(app_name.into()))),
            );
        }
        d.push(
            "driver",
            Bson::Document(
                Document::new()
                    .with("name", Bson::String(b"mongo-go-driver".to_vec()))
                    .with("version", Bson::String(b"1.17.10".to_vec())),
            ),
        );
        let mut o = Document::new().with("type", Bson::String(os.into()));
        if !omit_os_non_type {
            o.push("architecture", Bson::String(arch.into()));
        }
        d.push("os", Bson::Document(o));
        if !truncate_platform {
            d.push("platform", Bson::String(b"go1.27.3".to_vec()));
        }
        if !omit_env_doc && (!name.is_empty() || docker || k8s) {
            let mut e = Document::new();
            if !name.is_empty() {
                e.push("name", Bson::String(name.into()));
            }
            if !omit_env_non_name {
                let mut add_i32 = |field: &str, var: &str| {
                    if let Some(v) = parse_i32(&env(var)) {
                        e.push(field, Bson::Int32(v));
                    }
                };
                match name {
                    "aws.lambda" => add_i32("memory_mb", "AWS_LAMBDA_FUNCTION_MEMORY_SIZE"),
                    "gcp.func" => add_i32("memory_mb", "FUNCTION_MEMORY_MB"),
                    _ => {}
                }
                let region = match name {
                    "aws.lambda" => env("AWS_REGION"),
                    "gcp.func" => env("FUNCTION_REGION"),
                    "vercel" => env("VERCEL_REGION"),
                    _ => String::new(),
                };
                if !region.is_empty() {
                    e.push("region", Bson::String(region.into_bytes()));
                }
                if name == "gcp.func"
                    && let Some(v) = parse_i32(&env("FUNCTION_TIMEOUT_SEC"))
                {
                    e.push("timeout_sec", Bson::Int32(v));
                }
            }
            if docker || k8s {
                let mut c = Document::new();
                if docker {
                    c.push("runtime", Bson::String(b"docker".to_vec()));
                }
                if k8s {
                    c.push("orchestrator", Bson::String(b"kubernetes".to_vec()));
                }
                e.push("container", Bson::Document(c));
            }
            d.push("env", Bson::Document(e));
        }
        d
    };
    let mut flags = [false; 4];
    loop {
        let d = build(flags[0], flags[1], flags[2], flags[3]);
        if encode_document(&d)?.len() <= 512 {
            return Ok(Some(d));
        }
        match flags.iter_mut().find(|f| !**f) {
            Some(f) => *f = true,
            None => return Ok(None),
        }
    }
}

/// The legacy hello `Hello.handshakeCommand` builds.
pub fn hello_command(
    app_name: &str,
    compressors: &[String],
    sasl_supported_mechs: Option<&str>,
    speculative: Option<Document>,
) -> Result<Document> {
    let mut d = Document::new().with("isMaster", Bson::Int32(1));
    d.push("helloOk", Bson::Boolean(true));
    if let Some(m) = sasl_supported_mechs {
        d.push("saslSupportedMechs", Bson::String(m.as_bytes().to_vec()));
    }
    if let Some(s) = speculative {
        d.push("speculativeAuthenticate", Bson::Document(s));
    }
    let mut arr = Document::new();
    for (i, c) in compressors.iter().enumerate() {
        arr.push(&i.to_string(), Bson::String(c.as_bytes().to_vec()));
    }
    d.push("compression", Bson::Array(arr));
    if let Some(m) = client_metadata(app_name)? {
        d.push("client", Bson::Document(m));
    }
    Ok(d)
}

/// One connection.
pub struct Conn {
    stream: Box<dyn Stream>,
    /// The address it was dialed for.
    pub addr: String,
    /// The compressor negotiated in the handshake.
    pub compressor: Option<crate::compress::Compressor>,
}

impl Conn {
    /// A dialed stream.
    pub fn new(stream: Box<dyn Stream>, addr: &str) -> Conn {
        Conn {
            stream,
            addr: addr.to_string(),
            compressor: None,
        }
    }

    /// Socket timeouts for the following reads and writes.
    pub fn set_timeouts(&self, t: Option<Duration>) {
        self.stream.set_timeouts(t);
    }

    fn write_all(&mut self, msg: &[u8]) -> Result<()> {
        self.stream.write_all(msg).map_err(io_unsupported)?;
        self.stream.flush().map_err(io_unsupported)
    }

    fn read_message(&mut self, request_id: i32) -> Result<(i32, Vec<u8>)> {
        let mut header = [0u8; 16];
        self.stream
            .read_exact(&mut header)
            .map_err(io_unsupported)?;
        let len = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let response_to = i32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        let op = i32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        let len = usize::try_from(len).unwrap_or(0);
        if !(20..=MAX_MESSAGE).contains(&len) || response_to != request_id {
            return Err(Error::Unsupported(
                "unexpected MongoDB reply framing".to_string(),
            ));
        }
        let mut body = vec![0u8; len - 16];
        self.stream.read_exact(&mut body).map_err(io_unsupported)?;
        if op == OP_COMPRESSED {
            // originalOpcode, uncompressedSize, compressorId, compressedMessage
            if body.len() < 9 {
                return Err(Error::Unsupported("a malformed OP_COMPRESSED reply".into()));
            }
            let orig = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
            let size = i32::from_le_bytes([body[4], body[5], body[6], body[7]]);
            let body = crate::compress::decompress(body[8], size, &body[9..])?;
            return Ok((orig, body));
        }
        Ok((op, body))
    }

    /// The legacy handshake: `OP_QUERY` on `admin.$cmd` (`SecondaryOK`, numberToReturn -1),
    /// answered with `OP_REPLY`.
    pub fn legacy_command(&mut self, cmd: &Document) -> Result<Document> {
        let body = encode_document(cmd)?;
        let request_id = next_request_id();
        let mut msg = Vec::with_capacity(body.len() + 40);
        msg.extend_from_slice(&0i32.to_le_bytes());
        msg.extend_from_slice(&request_id.to_le_bytes());
        msg.extend_from_slice(&0i32.to_le_bytes());
        msg.extend_from_slice(&OP_QUERY.to_le_bytes());
        msg.extend_from_slice(&SECONDARY_OK.to_le_bytes());
        msg.extend_from_slice(b"admin.$cmd\0");
        msg.extend_from_slice(&0i32.to_le_bytes());
        msg.extend_from_slice(&(-1i32).to_le_bytes());
        msg.extend_from_slice(&body);
        let len = i32::try_from(msg.len())
            .map_err(|_| Error::Unsupported("command too large".to_string()))?;
        msg[..4].copy_from_slice(&len.to_le_bytes());
        self.write_all(&msg)?;
        let (op, body) = self.read_message(request_id)?;
        if op != OP_REPLY || body.len() < 20 {
            return Err(Error::Unsupported("unexpected reply to OP_QUERY".into()));
        }
        let flags = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let n = i32::from_le_bytes([body[16], body[17], body[18], body[19]]);
        if flags & 2 != 0 || n < 1 {
            return Err(Error::Unsupported("OP_REPLY query failure".into()));
        }
        let (doc, _) = decode_document_prefix(&body[20..])?;
        Ok(doc)
    }

    /// One `OP_MSG` command (the document is sent as built), its reply.
    pub fn msg_command(&mut self, cmd: &Document) -> Result<Document> {
        let body = encode_document(cmd)?;
        let request_id = next_request_id();
        let len = 16 + 4 + 1 + body.len();
        let len32 =
            i32::try_from(len).map_err(|_| Error::Unsupported("command too large".to_string()))?;
        let mut msg = Vec::with_capacity(len);
        msg.extend_from_slice(&len32.to_le_bytes());
        msg.extend_from_slice(&request_id.to_le_bytes());
        msg.extend_from_slice(&0i32.to_le_bytes());
        msg.extend_from_slice(&OP_MSG.to_le_bytes());
        msg.extend_from_slice(&0u32.to_le_bytes());
        msg.push(0);
        msg.extend_from_slice(&body);
        let name = cmd.0.first().map(|(k, _)| k.as_slice()).unwrap_or_default();
        if let Some(c) = self.compressor
            && crate::compress::can_compress(name)
        {
            // CompressWireMessage: the same header with opcode OP_COMPRESSED, then the
            // original opcode, the uncompressed size, the compressor id and the payload.
            let rem = &msg[16..];
            let z = crate::compress::compress(c, rem)?;
            let mut out = Vec::with_capacity(16 + 9 + z.len());
            out.extend_from_slice(&0i32.to_le_bytes());
            out.extend_from_slice(&msg[4..12]);
            out.extend_from_slice(&OP_COMPRESSED.to_le_bytes());
            out.extend_from_slice(&OP_MSG.to_le_bytes());
            out.extend_from_slice(&i32::try_from(rem.len()).unwrap_or(0).to_le_bytes());
            out.push(c.id());
            out.extend_from_slice(&z);
            let n = i32::try_from(out.len())
                .map_err(|_| Error::Unsupported("command too large".to_string()))?;
            out[..4].copy_from_slice(&n.to_le_bytes());
            msg = out;
        }
        self.write_all(&msg)?;
        let (op, body) = self.read_message(request_id)?;
        if op != OP_MSG || body.len() < 5 {
            return Err(Error::Unsupported("unexpected reply to OP_MSG".into()));
        }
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
}

/// `ok` check of mongo-go-driver's `extractError` (the subset for plain command errors).
pub fn check_ok(reply: Document) -> CmdResult {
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
