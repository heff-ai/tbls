//! The MongoDB wire protocol as mongo-go-driver v1.17.10 speaks it: dialing (TCP through
//! `gonet`, TLS through `gohttp`), the legacy `OP_QUERY` hello of the initial handshake with
//! the client metadata document, `OP_MSG` commands, and their replies, `OP_COMPRESSED` once a
//! compressor is negotiated (`crate::compress`).

use std::io::{Read, Write};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use schema_rs::{Error, Result};

use crate::bson::{Bson, Document, encode_document};
use crate::options::{Tls, from_gohttp};

const OP_REPLY: i32 = 1;
const OP_QUERY: i32 = 2004;
const OP_MSG: i32 = 2013;
const OP_COMPRESSED: i32 = 2012;
/// `wiremessage.SecondaryOK`.
const SECONDARY_OK: i32 = 4;

/// `wiremessage.NextRequestID` (process-wide).
static REQUEST_ID: AtomicI32 = AtomicI32::new(0);

pub fn next_request_id() -> i32 {
    REQUEST_ID.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// A byte stream to a server (TCP, TLS or a Unix domain socket).
pub trait Stream: Read + Write + Send {
    /// Sets the read and write timeouts of the socket.
    fn set_timeouts(&self, t: Option<Duration>);
    /// The connection's ends as Go's `net.Conn` keeps them from the dial (local, remote),
    /// read once when the connection is set up.
    fn ends(&self) -> Option<(String, String)> {
        None
    }
    /// Go's text for a failed read or write (`op` is `read` or `write`) given the cached
    /// ends: the `net.OpError` (`read tcp L->R: read: connection reset by peer`,
    /// `... i/o timeout`) or the TLS layer's error.
    fn op_error(&self, ends: &Option<(String, String)>, op: &str, e: &std::io::Error) -> String;
}

/// `net.OpError` text for a socket with the given ends (`net` is `tcp` or `unix`).
fn op_text(net: &str, ends: Option<(String, String)>, op: &str, e: &std::io::Error) -> String {
    let prefix = match ends {
        Some((l, r)) => format!("{op} {net} {l}->{r}"),
        None => format!("{op} {net}"),
    };
    if gonet::is_deadline_error(e) {
        return format!("{prefix}: i/o timeout");
    }
    match e.raw_os_error() {
        Some(n) => format!(
            "{prefix}: {}: {}",
            gonet::io_syscall(op),
            gonet::errno::errno_text(n)
        ),
        None => format!("{prefix}: {e}"),
    }
}

fn tcp_ends(s: &std::net::TcpStream) -> Option<(String, String)> {
    let l = s.local_addr().ok()?;
    let r = s.peer_addr().ok()?;
    Some((
        gonet::ip::sockaddr_string(&l),
        gonet::ip::sockaddr_string(&r),
    ))
}

impl Stream for std::net::TcpStream {
    fn set_timeouts(&self, t: Option<Duration>) {
        let _ = self.set_read_timeout(t);
        let _ = self.set_write_timeout(t);
    }
    fn ends(&self) -> Option<(String, String)> {
        tcp_ends(self)
    }
    fn op_error(&self, ends: &Option<(String, String)>, op: &str, e: &std::io::Error) -> String {
        op_text("tcp", ends.clone(), op, e)
    }
}

impl Stream for gohttp::tls::Conn<gohttp::tls::TcpConn> {
    fn set_timeouts(&self, t: Option<Duration>) {
        let _ = self.get_ref().get_ref().set_read_timeout(t);
        let _ = self.get_ref().get_ref().set_write_timeout(t);
    }
    fn op_error(&self, _: &Option<(String, String)>, _op: &str, e: &std::io::Error) -> String {
        // gohttp carries Go's text (the net.OpError of the socket or the tls error).
        gohttp::tls::go_error_of(e).to_string()
    }
}

/// A Unix domain socket connection (`address.Address.Network()` is "unix" for an address
/// ending in "sock"), dialed by `gonet::unix` as Go's `net.Dial("unix", ...)` on every OS
/// (Linux and Windows abstract `@` names, macOS `@` as a file name, Windows `AF_UNIX`).
pub struct UnixConn {
    stream: gonet::unix::UnixStream,
    /// The peer name Go's `net.OpError` prints (`read unix @->/tmp/mongodb.sock: ...`).
    addr: String,
}

impl Read for UnixConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for UnixConn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

impl gohttp::tls::Socket for UnixConn {
    fn set_read_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        self.stream.set_read_timeout(t)
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        self.stream.set_write_timeout(t)
    }
}

/// The local name of an unbound client socket as Go prints it: Linux's `getsockname` gives
/// an empty path, which `syscall.anyToSockaddr` shows as `@`; other systems print it empty.
fn unix_local_name() -> &'static str {
    if cfg!(any(target_os = "linux", target_os = "android")) {
        "@"
    } else {
        ""
    }
}

impl Stream for UnixConn {
    fn set_timeouts(&self, t: Option<Duration>) {
        let _ = self.stream.set_read_timeout(t);
        let _ = self.stream.set_write_timeout(t);
    }
    fn op_error(&self, _: &Option<(String, String)>, op: &str, e: &std::io::Error) -> String {
        op_text(
            "unix",
            Some((unix_local_name().to_string(), self.addr.clone())),
            op,
            e,
        )
    }
}

impl Stream for gohttp::tls::Conn<UnixConn> {
    fn set_timeouts(&self, t: Option<Duration>) {
        let _ = self.get_ref().stream.set_read_timeout(t);
        let _ = self.get_ref().stream.set_write_timeout(t);
    }
    fn op_error(&self, _: &Option<(String, String)>, _op: &str, e: &std::io::Error) -> String {
        gohttp::tls::go_error_of(e).to_string()
    }
}

/// `net.Dialer.DialContext("unix", addr)`: Go's `dial unix <addr>: connect: <errno>` texts,
/// names of every length and kind as Go treats them on the running OS (`gonet::unix`).
fn dial_unix(addr: &str) -> Result<UnixConn> {
    match gonet::unix::dial(addr) {
        Ok(Ok(stream)) => Ok(UnixConn {
            stream,
            addr: addr.to_string(),
        }),
        Ok(Err(t)) => Err(Error::Go(format!("dial unix {addr}: {t}"))),
        Err(gonet::Error::Go(t)) => Err(Error::Go(t)),
        // gonet's own site, passed on unchanged.
        Err(gonet::Error::Unsupported(t)) => Err(Error::Unsupported(t)),
    }
}
/// `description.TopologyVersion`: (processId, counter).
pub type TopologyVersion = ([u8; 12], i64);

/// `TopologyVersion.CompareToIncoming`: -1 when either is missing or the process differs.
pub fn compare_to_incoming(tv: Option<TopologyVersion>, incoming: Option<TopologyVersion>) -> i32 {
    match (tv, incoming) {
        (Some((p, c)), Some((ip, ic))) if p == ip => match c.cmp(&ic) {
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Greater => 1,
        },
        _ => -1,
    }
}

/// A server error reply (`ok: 0`), or a network error of an operation (`NetworkError`
/// label, no reply). `Display` is Go's `mongo.CommandError.Error()`.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandError {
    pub code: i32,
    pub code_name: String,
    pub message: String,
    /// `errorLabels` strings (Go's `Error.Labels`; not part of the text).
    pub labels: Vec<String>,
    /// The reply's `topologyVersion` (SDAM error handling compares it).
    pub topology_version: Option<TopologyVersion>,
    /// The reply (Go goes on with it when a NoWritesPerformed error ends the retries
    /// without an earlier error).
    pub reply: Option<Document>,
}

impl CommandError {
    /// A network error of an operation (`Operation.networkError`).
    pub fn network(text: String) -> CommandError {
        CommandError {
            code: 0,
            code_name: String::new(),
            message: text,
            labels: vec!["NetworkError".into()],
            topology_version: None,
            reply: None,
        }
    }

    /// `driver.Error.Error()`: `(Name) msg`, ` msg` without a name, and for a network error
    /// ` <text>: <text>` (its message and the wrapped connection error).
    pub fn driver_text(&self) -> String {
        if self.reply.is_none() && self.labels.iter().any(|l| l == "NetworkError") {
            return format!(" {}: {}", self.message, self.message);
        }
        if self.code_name.is_empty() {
            format!(" {}", self.message)
        } else {
            format!("({}) {}", self.code_name, self.message)
        }
    }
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

/// `address.Address.String()` split for dialing: (host, port) of a canonical `host:port`.
pub fn host_of(addr: &str) -> &str {
    match addr.rfind(':') {
        Some(i) => &addr[..i],
        None => addr,
    }
}

/// `configureTLS`'s ServerName: the address up to its last colon, brackets kept for an IPv6
/// literal (`[::1]`): crypto/tls then sends no SNI for it and matches the certificate's IP
/// SANs against the address inside the brackets.
pub fn tls_server_name(addr: &str) -> String {
    host_of(addr).to_string()
}

/// Dial `addr` (`tcp`, or `unix` for an address ending in "sock") within `connect_timeout` (zero: none) and
/// run the TLS handshake (plus the OCSP rules of `configureTLS`). The error is Go's text.
pub fn dial(
    dialer: &gonet::Dialer,
    addr: &str,
    connect_timeout: Duration,
    tls: Option<&Tls>,
) -> Result<Box<dyn Stream>> {
    let timeout = (!connect_timeout.is_zero()).then_some(connect_timeout);
    let deadline = timeout.map(|t| Instant::now() + t);
    if addr.ends_with("sock") {
        let unix = dial_unix(addr)?;
        let Some(tls) = tls else {
            return Ok(Box::new(unix));
        };
        let mut cfg = tls.config.clone();
        if cfg.server_name.is_empty() {
            cfg.server_name = tls_server_name(addr);
        }
        // A second connection when the server shares no cipher suite with rustls (ADR-031).
        let mut redial = |_: &gohttp::tls::HandshakeError| Some(dial_unix(addr).map_err(to_gohttp));
        let conn =
            tls_handshake(unix, &cfg, deadline, &mut redial).map_err(|h| from_gohttp(h.error))?;
        if !cfg.insecure_skip_verify {
            verify_ocsp(tls, &conn.verified_chains(), &conn.ocsp_response())?;
        }
        return Ok(Box::new(conn));
    }
    let dial_tcp = |timeout: Option<Duration>| -> Result<std::net::TcpStream> {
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
        Ok(tcp)
    };
    let tcp = dial_tcp(timeout)?;
    let Some(tls) = tls else {
        return Ok(Box::new(tcp));
    };
    let mut cfg = tls.config.clone();
    if cfg.server_name.is_empty() {
        cfg.server_name = tls_server_name(addr);
    }
    // A second connection to the same address, within the same deadline, when the server
    // shares no cipher suite with rustls (ADR-031; Go's ClientHello offers the CBC suites).
    let mut redial = |_: &gohttp::tls::HandshakeError| {
        let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
        if left.is_some_and(|l| l.is_zero()) {
            return Some(Err(gohttp::Error::Go("context deadline exceeded".into())));
        }
        Some(
            dial_tcp(left)
                .map(gohttp::tls::TcpConn::new)
                .map_err(to_gohttp),
        )
    };
    let conn = tls_handshake(gohttp::tls::TcpConn::new(tcp), &cfg, deadline, &mut redial)
        .map_err(|h| from_gohttp(h.error))?;
    if !cfg.insecure_skip_verify {
        verify_ocsp(tls, &conn.verified_chains(), &conn.ocsp_response())?;
    }
    Ok(Box::new(conn))
}

/// The TLS handshake with the ADR-031 retry (`client_redial`), and one more case: a server
/// that closes the connection in answer to rustls' ClientHello instead of sending an alert
/// (MongoDB's OpenSSL/asio does so when no cipher suite is shared: Go connects with its CBC
/// suites) is retried once with Go's ClientHello too, when the configuration permits the
/// retry and none was made yet. Certificate, host name and other failures are never retried.
fn tls_handshake<S: gohttp::tls::Socket>(
    sock: S,
    cfg: &gohttp::tls::Config,
    deadline: Option<Instant>,
    redial: &mut dyn FnMut(&gohttp::tls::HandshakeError) -> Option<gohttp::Result<S>>,
) -> std::result::Result<gohttp::tls::Conn<S>, gohttp::tls::HandshakeError> {
    let mut redials = 0;
    let mut counted = |h: &gohttp::tls::HandshakeError| {
        redials += 1;
        redial(h)
    };
    match gohttp::tls::client_redial(sock, cfg, deadline, &mut counted) {
        Err(h)
            if redials == 0
                && h.error == gohttp::Error::Go("EOF".into())
                && gohttp::tls::retry_permitted(cfg) =>
        {
            match redial(&h) {
                Some(Ok(s)) => gohttp::tls::client_tlskit(s, cfg, deadline),
                Some(Err(error)) => Err(gohttp::tls::HandshakeError {
                    error,
                    record_header: None,
                }),
                None => Err(h),
            }
        }
        r => r,
    }
}

/// A dial error of the TLS retry as gohttp's error (Go's text kept).
fn to_gohttp(e: Error) -> gohttp::Error {
    match e {
        Error::Go(s) => gohttp::Error::Go(s),
        Error::Unsupported(s) => gohttp::Error::Unsupported(s),
    }
}

/// `configureTLS`'s OCSP step (`ocsp.Verify`) after a verified handshake. The client sets
/// the shared cache and HTTP client; a configuration built without one (the crate API's own
/// tests) gets a fresh one, so verification always runs.
fn verify_ocsp(tls: &Tls, chains: &[Vec<Vec<u8>>], staple: &[u8]) -> Result<()> {
    let fresh;
    let state = match &tls.ocsp {
        Some(s) => s,
        None => {
            fresh = crate::ocsp::State::new(crate::awscreds::AwsHttp::new(
                awscore::env::Env::process(&[]),
            ));
            &fresh
        }
    };
    crate::ocsp::verify(state, chains, staple, tls.disable_ocsp_endpoint_check)
}

/// `runtime.GOOS` of the Go build this port stands in for (the handshake's `os.type`): Rust's
/// target OS under Go's name (`macos` is `darwin`; the other names Rust and Go share).
fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        o => o,
    }
}

/// The `client` field of the handshake (`encodeClientMetadata(appname, 512)`), as ADR-019
/// keeps it: `application.name` (the user's `appName`, shown in the server's logs and
/// `currentOp`), and the fields the MongoDB handshake specification requires whenever
/// `client` is sent: `driver.name` / `driver.version` and `os.type`.
///
/// mongo-go-driver also sends `os.architecture`, `platform` (the Go version) and an `env`
/// document from FaaS and container detection (`AWS_EXECUTION_ENV`,
/// `AWS_LAMBDA_RUNTIME_API`, `FUNCTIONS_WORKER_RUNTIME`, `K_SERVICE`, `FUNCTION_NAME`,
/// `VERCEL` with their memory, region and timeout variables, `/.dockerenv`,
/// `KUBERNETES_SERVICE_HOST`): optional fields servers only log, not sent. The result is
/// Go's document after all of its size-limit truncation steps; like Go, no `client` when
/// even that exceeds 512 bytes.
pub fn client_metadata(app_name: &str) -> Result<Option<Document>> {
    let os = go_os();
    let mut d = Document::new();
    if !app_name.is_empty() {
        d.push(
            "application",
            Bson::Document(Document::new().with("name", crate::bson::go_str(app_name))),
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
    d.push(
        "os",
        Bson::Document(Document::new().with("type", Bson::String(os.into()))),
    );
    if encode_document(&d)?.len() <= 512 {
        Ok(Some(d))
    } else {
        Ok(None)
    }
}

/// The legacy hello `Hello.handshakeCommand` builds.
pub fn hello_command(
    app_name: &str,
    compressors: &[String],
    sasl_supported_mechs: Option<&str>,
    speculative: Option<Document>,
    load_balanced: bool,
) -> Result<Document> {
    // `hello` (OP_MSG) in load balanced mode, the legacy `isMaster` (OP_QUERY) otherwise.
    let name = if load_balanced { "hello" } else { "isMaster" };
    let mut d = Document::new().with(name, Bson::Int32(1));
    d.push("helloOk", Bson::Boolean(true));
    if load_balanced {
        d.push("loadBalanced", Bson::Boolean(true));
    }
    if let Some(m) = sasl_supported_mechs {
        d.push("saslSupportedMechs", crate::bson::go_str(m));
    }
    if let Some(s) = speculative {
        d.push("speculativeAuthenticate", Bson::Document(s));
    }
    let mut arr = Document::new();
    for (i, c) in compressors.iter().enumerate() {
        arr.push(&i.to_string(), crate::bson::go_str(c));
    }
    d.push("compression", Bson::Array(arr));
    if let Some(m) = client_metadata(app_name)? {
        d.push("client", Bson::Document(m));
    }
    Ok(d)
}

/// `nextConnectionID` (process-wide, monitors' and pools' connections alike; Go's
/// `globalConnectionID` starts at 1 and is incremented before use, so the first id is 2).
static CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

/// `defaultMaxMessageSize`: the reply size limit before a hello set `maxMessageSizeBytes`.
const DEFAULT_MAX_MESSAGE_SIZE: u32 = 48_000_000;

/// One connection.
pub struct Conn {
    stream: Box<dyn Stream>,
    /// The address it was dialed for.
    pub addr: String,
    /// `connection.id`: `<addr>[-<n>]`, as Go's `ConnectionError` texts print it.
    pub id: String,
    /// The compressor negotiated in the handshake.
    pub compressor: Option<crate::compress::Compressor>,
    /// `desc.MaxMessageSize` once the handshake set it (0: Go's default).
    pub max_message_size: u32,
    /// The operation's deadline (timeoutMS) bounds the socket deadline: Go then reports a
    /// socket timeout as `context deadline exceeded: <net error>`.
    pub context_deadline: bool,
    /// The last failure was a network error (Go labels it `NetworkError`).
    pub network_error: bool,
    /// The socket's ends from the dial (`net.OpError` texts).
    ends: Option<(String, String)>,
    /// The request id the next `OP_MSG` takes (the operation's, drawn before its server
    /// selection as `Operation.Execute` does); `None`: a new one.
    pub next_request_id: Option<i32>,
    /// The request id of the last `OP_MSG` sent.
    pub last_request_id: i32,
    /// The handshake reply's `connectionId` (`serverConnectionId` in log messages).
    pub server_conn_id: Option<i64>,
    /// The pool's `driverConnectionId` (application connections).
    pub driver_conn_id: u64,
}

/// How a read of `n` wanted bytes ended (`io.ReadFull`).
enum Short {
    /// `io.EOF`: nothing was read.
    Eof,
    /// `io.ErrUnexpectedEOF`: some bytes were read.
    Unexpected,
    /// The socket's own error.
    Io(std::io::Error),
}

impl Conn {
    /// A dialed stream.
    pub fn new(stream: Box<dyn Stream>, addr: &str) -> Conn {
        let n = CONNECTION_ID.fetch_add(1, Ordering::Relaxed) + 1;
        let ends = stream.ends();
        Conn {
            ends,
            stream,
            addr: addr.to_string(),
            id: format!("{addr}[-{n}]"),
            compressor: None,
            max_message_size: 0,
            context_deadline: false,
            network_error: false,
            next_request_id: None,
            last_request_id: 0,
            server_conn_id: None,
            driver_conn_id: 0,
        }
    }

    /// Socket timeouts for the following reads and writes.
    pub fn set_timeouts(&self, t: Option<Duration>) {
        self.stream.set_timeouts(t);
    }

    /// `ConnectionError{ConnectionID, Wrapped, message}.Error()`.
    fn conn_error(&mut self, message: &str, wrapped: &str) -> Error {
        self.network_error = true;
        if message.is_empty() {
            Error::Go(format!("connection({}) {wrapped}", self.id))
        } else {
            Error::Go(format!("connection({}) {message}: {wrapped}", self.id))
        }
    }

    /// `transformNetworkError`: a timeout under the operation's deadline is
    /// `context deadline exceeded: <error>`.
    fn transform(&self, op: &str, e: &std::io::Error) -> String {
        let t = self.stream.op_error(&self.ends, op, e);
        if self.context_deadline && (gonet::is_deadline_error(e) || t.ends_with("i/o timeout")) {
            format!("context deadline exceeded: {t}")
        } else {
            t
        }
    }

    fn write_all(&mut self, msg: &[u8]) -> Result<()> {
        let r = self
            .stream
            .write_all(msg)
            .and_then(|()| self.stream.flush());
        if let Err(e) = r {
            let t = self.transform("write", &e);
            return Err(self.conn_error("unable to write wire message to network", &t));
        }
        Ok(())
    }

    /// `io.ReadFull`.
    fn read_full(&mut self, buf: &mut [u8]) -> std::result::Result<(), Short> {
        let mut n = 0;
        while n < buf.len() {
            match self.stream.read(&mut buf[n..]) {
                Ok(0) => {
                    return Err(if n == 0 {
                        Short::Eof
                    } else {
                        Short::Unexpected
                    });
                }
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Short::Io(e)),
            }
        }
        Ok(())
    }

    /// The error of a failed read (`readWireMessage`): `socket was unexpectedly closed: EOF`
    /// for `io.EOF`, `<what>: <error>` otherwise.
    fn read_error(&mut self, what: &str, s: Short) -> Error {
        match s {
            Short::Eof => self.conn_error("socket was unexpectedly closed", "EOF"),
            Short::Unexpected => self.conn_error(what, "unexpected EOF"),
            Short::Io(e) => {
                let t = self.transform("read", &e);
                if t == "EOF" {
                    return self.conn_error("socket was unexpectedly closed", "EOF");
                }
                self.conn_error(what, &t)
            }
        }
    }

    /// `connection.readWireMessage` + `Operation.readWireMessage`'s header and
    /// `OP_COMPRESSED` steps: the opcode and the message after the header.
    fn read_message(&mut self) -> Result<(i32, Vec<u8>)> {
        self.network_error = false;
        let mut size_buf = [0u8; 4];
        if let Err(s) = self.read_full(&mut size_buf) {
            return Err(self.read_error("incomplete read of message header", s));
        }
        let size = i32::from_le_bytes(size_buf);
        if size < 4 {
            let m = format!("malformed message length: {size}");
            return Err(self.conn_error(&m, &m));
        }
        let max = match self.max_message_size {
            0 => DEFAULT_MAX_MESSAGE_SIZE,
            m => m,
        };
        if size as u32 > max {
            let m = "length of read message too large";
            return Err(self.conn_error(m, m));
        }
        let mut wm = vec![0u8; size as usize];
        wm[..4].copy_from_slice(&size_buf);
        if let Err(s) = self.read_full(&mut wm[4..]) {
            return Err(self.read_error("incomplete read of full message", s));
        }
        // wiremessage.ReadHeader (responseTo is not checked, as in Go).
        if wm.len() < 16 {
            return Err(Error::Go(
                "malformed wire message: insufficient bytes".into(),
            ));
        }
        let op = i32::from_le_bytes([wm[12], wm[13], wm[14], wm[15]]);
        let body = wm.split_off(16);
        if op != OP_COMPRESSED {
            return Ok((op, body));
        }
        // decompressWireMessage
        let Some(orig) = body.get(..4) else {
            return Err(Error::Go(
                "malformed OP_COMPRESSED: missing original opcode".into(),
            ));
        };
        let orig = i32::from_le_bytes([orig[0], orig[1], orig[2], orig[3]]);
        let Some(sz) = body.get(4..8) else {
            return Err(Error::Go(
                "malformed OP_COMPRESSED: missing uncompressed size".into(),
            ));
        };
        let sz = i32::from_le_bytes([sz[0], sz[1], sz[2], sz[3]]);
        let Some(&id) = body.get(8) else {
            return Err(Error::Go(
                "malformed OP_COMPRESSED: missing compressor ID".into(),
            ));
        };
        let body = crate::compress::decompress(id, sz, &body[9..])?;
        Ok((orig, body))
    }

    /// The legacy handshake: `OP_QUERY` on `admin.$cmd` (`SecondaryOK`, numberToReturn -1),
    /// answered with `OP_REPLY` (`decodeResult`; a reply of another kind is decoded as
    /// Go does whatever was asked).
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
        let len = len_i32(msg.len())?;
        msg[..4].copy_from_slice(&len.to_le_bytes());
        self.write_all(&msg)?;
        let (op, body) = self.read_message()?;
        decode_result(op, &body)
    }

    /// One `OP_MSG` command (the document is sent as built), its reply.
    pub fn msg_command(&mut self, cmd: &Document) -> Result<Document> {
        let body = encode_document(cmd)?;
        let request_id = self.next_request_id.take().unwrap_or_else(next_request_id);
        self.last_request_id = request_id;
        let len = 16 + 4 + 1 + body.len();
        let len32 = len_i32(len)?;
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
            let z = crate::compress::compress(c, rem);
            let mut out = Vec::with_capacity(16 + 9 + z.len());
            out.extend_from_slice(&0i32.to_le_bytes());
            out.extend_from_slice(&msg[4..12]);
            out.extend_from_slice(&OP_COMPRESSED.to_le_bytes());
            out.extend_from_slice(&OP_MSG.to_le_bytes());
            out.extend_from_slice(&len_i32(rem.len())?.to_le_bytes());
            out.push(c.id());
            out.extend_from_slice(&z);
            let n = len_i32(out.len())?;
            out[..4].copy_from_slice(&n.to_le_bytes());
            msg = out;
        }
        self.write_all(&msg)?;
        let (op, body) = self.read_message()?;
        decode_result(op, &body)
    }
}

/// A message length as the wire's int32. A command over 2 GiB cannot be built: Go's
/// `bsoncore` document builder fails first with the same text.
fn len_i32(n: usize) -> Result<i32> {
    i32::try_from(n).map_err(|_| {
        Error::Go("document size (2147483648) is larger than the maximum size (2147483647)".into())
    })
}

/// `wiremessage.OpCode.String()`.
fn opcode_name(op: i32) -> &'static str {
    match op {
        1 => "OP_REPLY",
        2001 => "OP_UPDATE",
        2002 => "OP_INSERT",
        2004 => "OP_QUERY",
        2005 => "OP_GET_MORE",
        2006 => "OP_DELETE",
        2007 => "OP_KILL_CURSORS",
        2010 => "OP_COMMAND",
        2011 => "OP_COMMANDREPLY",
        2012 => "OP_COMPRESSED",
        2013 => "OP_MSG",
        _ => "<invalid opcode>",
    }
}

/// `bsoncore.ReadDocument`: a length-prefixed slice (length >= 4, within the buffer).
fn read_document(src: &[u8]) -> Option<(&[u8], &[u8])> {
    let l = i32::from_le_bytes(src.get(..4)?.try_into().ok()?);
    if l < 4 || src.len() < l as usize {
        return None;
    }
    Some(src.split_at(l as usize))
}

/// `Document.Validate` and decoding of a reply document; Go wraps a fault with
/// `NewCommandResponseError(msg, err)`.
fn validated(doc: &[u8], what: &str) -> Result<Document> {
    match crate::bson::decode_document(doc) {
        Ok(d) => Ok(d),
        Err(Error::Go(e)) => Err(Error::Go(format!("{what}: {e}"))),
        Err(u) => Err(u),
    }
}

/// `Operation.decodeResult` for `OP_REPLY` and `OP_MSG`.
fn decode_result(op: i32, wm: &[u8]) -> Result<Document> {
    let go = |m: &str| Err(Error::Go(m.to_string()));
    match op {
        OP_REPLY => {
            // decodeOpReply: flags, cursorID, startingFrom, numberReturned, documents.
            let Some(flags) = wm.get(..4) else {
                return go("malformed OP_REPLY: missing flags");
            };
            let flags = i32::from_le_bytes([flags[0], flags[1], flags[2], flags[3]]);
            if wm.len() < 12 {
                return go("malformed OP_REPLY: missing cursorID");
            }
            if wm.len() < 16 {
                return go("malformed OP_REPLY: missing startingFrom");
            }
            let Some(n) = wm.get(16..20) else {
                return go("malformed OP_REPLY: missing numberReturned");
            };
            let n = i32::from_le_bytes([n[0], n[1], n[2], n[3]]);
            let mut docs = Vec::new();
            let mut rest = &wm[20..];
            while let Some((d, r)) = read_document(rest) {
                docs.push(d);
                rest = r;
            }
            if flags & 2 != 0 {
                // QueryFailureError{"command failure", documents[0]}; with no document Go
                // indexes an empty slice and panics (D7).
                let Some(first) = docs.first() else {
                    return Err(Error::Unsupported(godiag::crash::index_out_of_range(0, 0)));
                };
                return Err(Error::Go(format!(
                    "command failure: {}",
                    crate::bson::raw_document_string(first)?
                )));
            }
            if flags & 1 != 0 {
                return go("cursor not found");
            }
            if usize::try_from(n).ok() != Some(docs.len()) {
                return go("number of documents returned does not match numberReturned field");
            }
            match docs.as_slice() {
                [] => go("command returned no documents"),
                [d] => validated(d, "malformed OP_REPLY: invalid document"),
                _ => go("command returned multiple documents"),
            }
        }
        OP_MSG => {
            let Some(mut rest) = wm.get(4..) else {
                return go("malformed wire message: missing OP_MSG flags");
            };
            let mut res: &[u8] = &[];
            while let Some((&stype, r)) = rest.split_first() {
                rest = r;
                match stype {
                    0 => {
                        let Some((d, r)) = read_document(rest) else {
                            return go(
                                "malformed wire message: insufficient bytes to read single document",
                            );
                        };
                        res = d;
                        rest = r;
                    }
                    1 => match read_document_sequence(rest) {
                        Some(r) => rest = r,
                        None => {
                            return go(
                                "malformed wire message: insufficient bytes to read document sequence",
                            );
                        }
                    },
                    t => {
                        return Err(Error::Go(format!(
                            "malformed wire message: unknown section type {t}"
                        )));
                    }
                }
            }
            validated(res, "malformed OP_MSG: invalid document")
        }
        other => Err(Error::Go(format!(
            "cannot decode result from {}",
            opcode_name(other)
        ))),
    }
}

/// `wiremessage.ReadMsgSectionDocumentSequence`: the rest of the message after it.
fn read_document_sequence(src: &[u8]) -> Option<&[u8]> {
    let length = i32::from_le_bytes(src.get(..4)?.try_into().ok()?);
    if length < 4 || length as usize > src.len() {
        return None;
    }
    let (body, rest) = src[4..].split_at(length as usize - 4);
    let nul = body.iter().position(|&b| b == 0)?;
    let mut docs = &body[nul + 1..];
    while let Some((_, r)) = read_document(docs) {
        docs = r;
    }
    docs.is_empty().then_some(rest)
}

/// `description.NewTopologyVersion`: a document whose `processId` (when present) is an
/// ObjectID and `counter` an Int64 (absent ones are zero), else none.
pub fn topology_version_of(v: &Bson) -> Option<TopologyVersion> {
    let Bson::Document(doc) = v else {
        return None;
    };
    let mut tv = ([0u8; 12], 0i64);
    for (k, v) in &doc.0 {
        match (k.as_slice(), v) {
            (b"processId", Bson::ObjectId(o)) => tv.0 = *o,
            (b"counter", Bson::Int64(c)) => tv.1 = *c,
            (b"processId" | b"counter", _) => return None,
            _ => {}
        }
    }
    Some(tv)
}

/// `ok` check of mongo-go-driver's `ExtractErrorFromServerResponse` (the plain command
/// errors): every element is visited in order, a later `errmsg` / `codeName` / `code`
/// (Int32 only) of the right type overrides an earlier one, `errorLabels` arrays add up.
// The server error is returned whole (its reply, labels and texts), as Go's driver.Error is.
#[allow(clippy::result_large_err)]
pub fn check_ok(reply: Document) -> CmdResult {
    let (mut ok, mut code, mut code_name, mut message) = (false, 0, String::new(), String::new());
    let mut labels = Vec::new();
    let mut topology_version = None;
    let text = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
    for (k, v) in &reply.0 {
        match (k.as_slice(), v) {
            (b"ok", Bson::Int32(1) | Bson::Int64(1) | Bson::Boolean(true)) => ok = true,
            (b"ok", Bson::Double(f)) if *f == 1.0 => ok = true,
            (b"errmsg", Bson::String(m)) => message = text(m),
            (b"codeName", Bson::String(m)) => code_name = text(m),
            (b"code", Bson::Int32(c)) => code = *c,
            (b"errorLabels", Bson::Array(a)) => {
                labels.extend(a.values().filter_map(|v| match v {
                    Bson::String(s) => Some(text(s)),
                    _ => None,
                }));
            }
            (b"topologyVersion", tv) => {
                if let Some(t) = topology_version_of(tv) {
                    topology_version = Some(t);
                }
            }
            _ => {}
        }
    }
    if ok {
        return Ok(reply);
    }
    if message.is_empty() {
        message = "command failed".to_string();
    }
    Err(CommandError {
        code,
        code_name,
        message,
        labels,
        topology_version,
        reply: Some(reply),
    })
}
