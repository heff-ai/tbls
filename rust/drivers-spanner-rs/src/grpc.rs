//! gRPC over HTTP/2 (crates/gohttp `h2`): one connection per channel of Go's connection pool,
//! dialed lazily on its first RPC like grpc-go's idle `ClientConn`s.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use gohttp::h2;
use gohttp::tls;

use crate::{Error, Result};

/// grpc-go `codes.Code`.
pub type Code = u32;
pub const OK: Code = 0;
pub const UNKNOWN: Code = 2;
pub const DEADLINE_EXCEEDED: Code = 4;
pub const RESOURCE_EXHAUSTED: Code = 8;
pub const INTERNAL: Code = 13;
pub const UNAVAILABLE: Code = 14;
pub const UNAUTHENTICATED: Code = 16;
pub const PERMISSION_DENIED: Code = 7;
pub const UNIMPLEMENTED: Code = 12;

/// grpc-go `codes.Code.String()`.
pub fn code_string(c: Code) -> String {
    match c {
        0 => "OK".into(),
        1 => "Canceled".into(),
        2 => "Unknown".into(),
        3 => "InvalidArgument".into(),
        4 => "DeadlineExceeded".into(),
        5 => "NotFound".into(),
        6 => "AlreadyExists".into(),
        7 => "PermissionDenied".into(),
        8 => "ResourceExhausted".into(),
        9 => "FailedPrecondition".into(),
        10 => "Aborted".into(),
        11 => "OutOfRange".into(),
        12 => "Unimplemented".into(),
        13 => "Internal".into(),
        14 => "Unavailable".into(),
        15 => "DataLoss".into(),
        16 => "Unauthenticated".into(),
        n => format!("Code({n})"),
    }
}

/// The final status of an RPC.
#[derive(Debug, Clone, PartialEq)]
pub struct Status {
    pub code: Code,
    /// `grpc-message`, percent-decoded (may hold invalid UTF-8 like a Go string).
    pub message: Vec<u8>,
    /// `grpc-status-details-bin`, base64-decoded (a `google.rpc.Status`).
    pub details: Vec<u8>,
}

impl Status {
    pub fn ok() -> Self {
        Status {
            code: OK,
            message: Vec::new(),
            details: Vec::new(),
        }
    }
}

/// One RPC to send.
#[derive(Debug, Clone)]
pub struct Call {
    /// `/google.spanner.v1.Spanner/CreateSession`.
    pub method: &'static str,
    /// Metadata in Go's order (lower-case names).
    pub metadata: Vec<(String, String)>,
    /// The request message (unframed).
    pub message: Vec<u8>,
    /// The call's deadline (`grpc-timeout`), if any.
    pub deadline: Option<Instant>,
}

/// What came back.
#[derive(Debug, Clone)]
pub struct Reply {
    pub messages: Vec<Vec<u8>>,
    pub status: Status,
}

/// Why an RPC did not get a reply.
#[derive(Debug, Clone)]
pub enum CallError {
    /// The channel could not be connected (dial, TLS or HTTP/2 handshake failed): grpc-go
    /// fails the RPC with `Unavailable` (`connection error: desc = ...`). The text is Go's
    /// net/tls error (for the x509 check gax does).
    Connect(String),
    /// The transport credentials' handshake failed (`transport: authentication handshake
    /// failed: ...`, Unavailable): ALTS for DirectPath clusters.
    Handshake(String),
    /// The channel cannot pick a connection (Unavailable with this text): the xDS resolver's
    /// errors on DirectPath channels.
    Unavailable(String),
    /// The deadline passed while connecting or waiting (grpc `DeadlineExceeded`).
    Deadline,
    /// Anything not reproduced.
    Other(Error),
}

/// The seam between the Spanner client emulation and the network.
pub trait Transport {
    /// Makes sure pool channel `channel` (1-based) is connected (grpc-go waits for a ready
    /// transport before it asks for per-RPC credentials).
    fn connect(
        &mut self,
        channel: u64,
        deadline: Option<Instant>,
    ) -> std::result::Result<(), CallError>;

    /// Sends one unary or server-streaming RPC on pool channel `channel` (1-based) and reads
    /// the whole response.
    fn call(&mut self, channel: u64, call: &Call) -> std::result::Result<Reply, CallError>;
}

/// grpc-go `grpcutil.EncodeDuration`.
pub fn encode_timeout(d: Duration) -> String {
    const MAX: u128 = 100_000_000 - 1;
    let ns = d.as_nanos();
    if ns == 0 {
        return "0n".into();
    }
    let div = |unit: u128| ns.div_ceil(unit);
    for (unit, suffix) in [
        (1u128, "n"),
        (1_000, "u"),
        (1_000_000, "m"),
        (1_000_000_000, "S"),
        (60_000_000_000, "M"),
    ] {
        let v = div(unit);
        if v <= MAX {
            return format!("{v}{suffix}");
        }
    }
    format!("{}H", div(3_600_000_000_000))
}

/// grpc-go `decodeGrpcMessage`: `%XX` escapes are decoded, anything malformed kept.
pub fn decode_grpc_message(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%'
            && let (Some(&h), Some(&l)) = (b.get(i + 1), b.get(i + 2))
            && let (Some(h), Some(l)) = (hex(h), hex(l))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Standard base64 with or without padding (grpc-go `decodeBinHeader`).
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Splits a gRPC body into messages, inflating gzip-compressed ones. A malformed body is
/// the status grpc-go's `recvMsg` fails the RPC with.
pub fn unframe(
    mut body: &[u8],
    encoding: Option<&str>,
) -> std::result::Result<Vec<Vec<u8>>, Status> {
    let status = |code: Code, m: String| Status {
        code,
        message: m.into_bytes(),
        details: Vec::new(),
    };
    let mut out = Vec::new();
    while !body.is_empty() {
        // A message cut short: io.ErrUnexpectedEOF (codes.Internal).
        let Some((h, rest)) = body.split_first_chunk::<5>() else {
            return Err(status(INTERNAL, "unexpected EOF".into()));
        };
        let [flag, a, b, c, d] = *h;
        let n = u32::from_be_bytes([a, b, c, d]) as usize;
        let Some((m, rest)) = rest.split_at_checked(n) else {
            return Err(status(INTERNAL, "unexpected EOF".into()));
        };
        match (flag, encoding) {
            (0, _) => out.push(m.to_vec()),
            (1, Some("gzip")) => match gohttp::http::gunzip_bytes(m) {
                Ok(b) => out.push(b),
                Err(e) => {
                    let t = match e {
                        gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => t,
                    };
                    return Err(status(
                        INTERNAL,
                        format!("grpc: failed to decompress the received message: {t}"),
                    ));
                }
            },
            (_, enc) => {
                return Err(status(
                    UNIMPLEMENTED,
                    format!(
                        "grpc: Decompressor is not installed for grpc-encoding {}",
                        gohttp::url::goquote::go_quote(enc.unwrap_or("")).unwrap_or_default()
                    ),
                ));
            }
        }
        body = rest;
    }
    Ok(out)
}

/// grpc-go `HTTPStatusConvTab`.
fn http_status_code(status: u16) -> Code {
    match status {
        400 => INTERNAL,
        401 => UNAUTHENTICATED,
        403 => PERMISSION_DENIED,
        404 => UNIMPLEMENTED,
        429 | 502 | 503 | 504 => UNAVAILABLE,
        _ => UNKNOWN,
    }
}

/// Turns an HTTP/2 response into a gRPC reply (grpc-go `http2Client.operateHeaders`); a
/// response that is not gRPC becomes the status grpc-go closes the stream with.
pub fn reply_of(resp: &h2::Response) -> Result<Reply> {
    let fail = |code: Code, m: String| Reply {
        messages: Vec::new(),
        status: Status {
            code,
            message: m.into_bytes(),
            details: Vec::new(),
        },
    };
    let ct = resp
        .headers
        .iter()
        .find(|(k, _)| k == "content-type")
        .map(|(_, v)| v.as_str());
    let is_grpc = ct.is_some_and(|v| v.starts_with("application/grpc"));
    if resp.status != 200 || !is_grpc {
        let mut errs = Vec::new();
        if resp.status != 200 {
            errs.push(format!(
                "unexpected HTTP status code received from server: {} ({})",
                resp.status,
                gohttp::http::status_text(resp.status)
            ));
        }
        if !is_grpc {
            errs.push(match ct {
                None => "malformed header: missing HTTP content-type".to_string(),
                Some(v) => format!(
                    "transport: received unexpected content-type {}",
                    gohttp::url::goquote::go_quote(v).unwrap_or_default()
                ),
            });
        }
        let code = if resp.status != 200 {
            http_status_code(resp.status)
        } else {
            INTERNAL
        };
        return Ok(fail(code, errs.join("; ")));
    }
    // A trailers-only response carries grpc-status in the headers.
    let fields = if resp.trailers.is_empty() {
        &resp.headers
    } else {
        &resp.trailers
    };
    let get = |n: &str| fields.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    let Some(code) = get("grpc-status").and_then(|s| s.parse::<u32>().ok()) else {
        return Ok(fail(
            INTERNAL,
            "server closed the stream without sending trailers".into(),
        ));
    };
    let message = get("grpc-message")
        .map(decode_grpc_message)
        .unwrap_or_default();
    let details = match get("grpc-status-details-bin") {
        Some(v) => match base64_decode(v) {
            Some(d) => d,
            None => {
                return Ok(fail(
                    INTERNAL,
                    "transport: malformed grpc-status-details-bin: illegal base64 data".into(),
                ));
            }
        },
        None => Vec::new(),
    };
    let encoding = resp
        .headers
        .iter()
        .find(|(k, _)| k == "grpc-encoding")
        .map(|(_, v)| v.as_str());
    match unframe(&resp.body, encoding) {
        Ok(messages) => Ok(Reply {
            messages,
            status: Status {
                code,
                message,
                details,
            },
        }),
        Err(st) => Ok(Reply {
            messages: Vec::new(),
            status: st,
        }),
    }
}

/// grpc-go's `ConnectionError.Desc` for a failed connection attempt with Go's error text
/// `t`: the dial (`transport: Error while dialing: ...`), the TLS handshake
/// (`transport: authentication handshake failed: ...`) or the server preface.
pub fn connection_desc(t: &str) -> String {
    if t.starts_with("error reading server preface") || t.starts_with("delegating_resolver:") {
        return t.to_string();
    }
    let tls = s2a_handshake_error(t)
        || t.starts_with("tls: ")
        || t.starts_with("x509: ")
        || t.starts_with("remote error: tls")
        || t.starts_with("credentials: ");
    if tls {
        format!("transport: authentication handshake failed: {t}")
    } else {
        format!("transport: Error while dialing: {t}")
    }
}

/// Where the channels connect.
#[derive(Debug, Clone)]
pub enum Endpoint {
    /// `SPANNER_EMULATOR_HOST`: `passthrough:///<addr>`, insecure (h2c).
    Plain { addr: String, proxy: Option<Proxy> },
    /// `spanner.googleapis.com:443` over TLS (ALPN h2).
    Tls {
        addr: String,
        server_name: String,
        proxy: Option<Proxy>,
        /// The client certificate presented when the server asks (`GetClientCertificate` of
        /// the certificate source), or the error its loading gave.
        client_cert: Option<ClientCert>,
        /// Connections secured through S2A (`EXPERIMENTAL_GOOGLE_API_USE_S2A`: the S2Av2
        /// transport credentials of `GetGRPCTransportCredsAndEndpoint`).
        s2a: Option<S2a>,
    },
    /// DirectPath: `google-c2p:///<target>` resolved through Traffic Director, each
    /// connection secured by ALTS (DirectPath clusters) or TLS (CFE clusters).
    DirectPath(Box<DirectPath>),
}

/// A DirectPath channel's resolver and credentials.
#[derive(Clone)]
pub struct DirectPath {
    pub plan: gcpauth::DirectPathPlan,
    pub settings: gcpauth::xds::Settings,
    /// The ALTS handshaker service (`metadata.google.internal.:8080`).
    pub handshaker: String,
    /// grpc-go's `googlecloud.OnGCE()` (ALTS is refused elsewhere).
    pub on_gce: bool,
    /// `GRPC_GO_EXPERIMENTAL_ALTS_MAX_FRAME_SIZE`.
    pub alts_max_frame: usize,
    /// The Traffic Director channel's `authorization` (Application Default Credentials).
    pub token: std::sync::Arc<dyn Fn() -> Option<String> + Send + Sync>,
}

impl std::fmt::Debug for DirectPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectPath")
            .field("plan", &self.plan)
            .field("settings", &self.settings)
            .field("handshaker", &self.handshaker)
            .field("on_gce", &self.on_gce)
            .finish_non_exhaustive()
    }
}

impl DirectPath {
    /// Go's settings for `plan` in the process `ctx` describes.
    pub fn new(plan: gcpauth::DirectPathPlan, ctx: &gcpauth::Ctx) -> DirectPath {
        let c = ctx.clone();
        DirectPath {
            plan,
            settings: gcpauth::xds::Settings::from_env(ctx.env.as_ref()),
            handshaker: gcpauth::alts::HANDSHAKER_SERVICE_ADDRESS.into(),
            on_gce: gcpauth::grpc_on_gce(ctx),
            alts_max_frame: gcpauth::alts::local_max_frame_size(ctx.env.as_ref()),
            token: std::sync::Arc::new(move || gcpauth::adc_authorization(&c)),
        }
    }
}

/// The S2A service and the environment its client reads (`S2A_TIMEOUT`,
/// `S2A_ACCESS_TOKEN`).
#[derive(Clone)]
pub struct S2a {
    pub plan: gcpauth::S2aPlan,
    pub env: std::sync::Arc<dyn gcpauth::Env>,
}

impl std::fmt::Debug for S2a {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S2a").field("plan", &self.plan).finish()
    }
}

/// Errors of the S2A client handshake (`s2av2TransportCreds.ClientHandshake`): grpc-go
/// reports them as authentication handshake failures.
fn s2a_handshake_error(t: &str) -> bool {
    [
        "rpc error: ",
        "failed to get TLS configuration from S2A",
        "failed to offload ",
        "server cert verification failed",
        "S2Av2 provided ",
        "certificate in CertificateChain obtained from S2Av2",
        "client certificates whose key is held by S2A",
        "EOF",
    ]
    .iter()
    .any(|p| t.starts_with(p))
}

/// A client certificate for the channels' TLS, or why it could not be loaded.
#[derive(Debug, Clone)]
pub enum ClientCert {
    Cert(Box<tls::Certificate>),
    /// Go's `GetClientCertificate` fails the handshake with this text when the server asks
    /// for a certificate.
    Error(String),
}

/// A TLS alert that a missing client certificate causes.
fn missing_cert_failure(text: &str) -> bool {
    text.contains("remote error: tls: certificate required")
        || text.contains("remote error: tls: bad certificate")
        || text.contains("remote error: tls: handshake failure")
        || text.contains("remote error: tls: unknown certificate")
}

/// An HTTP CONNECT proxy grpc-go tunnels through (`HTTPS_PROXY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    /// `host:port` of the proxy.
    pub addr: String,
    /// `Proxy-Authorization` value (`Basic ...`) when the proxy URL has user info.
    pub authorization: Option<String>,
    /// The proxy configuration could not be evaluated (grpc-go's delegating resolver fails;
    /// every connection attempt fails with this text).
    pub error: Option<String>,
}

/// Standard base64 with padding.
pub fn base64_encode(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &x)| acc | u32::from(x) << (16 - 8 * i));
        for i in 0..4 {
            if i <= c.len() {
                let idx = ((n >> (18 - 6 * i)) & 63) as usize;
                out.push(char::from(*A.get(idx).unwrap_or(&b'=')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// grpc-go only uses a new connection once the server's preface (a SETTINGS frame) has
/// arrived, within the connect timeout; otherwise the connection attempt fails (`Unavailable`,
/// which `CreateSession` retries). The bytes are peeked, not consumed.
fn await_server_preface(
    s: &std::net::TcpStream,
    timeout: Option<Duration>,
) -> std::result::Result<(), CallError> {
    let _ = s.set_read_timeout(timeout.map(|t| t.max(Duration::from_millis(1))));
    let start = Instant::now();
    let mut b = [0u8; 9];
    let r = loop {
        match s.peek(&mut b) {
            Ok(0) => {
                break Err(CallError::Connect(
                    "error reading server preface: EOF".into(),
                ));
            }
            Ok(n) if n >= 9 => {
                break if b[3] == 0x4 && b[5..9] == [0, 0, 0, 0] {
                    Ok(())
                } else {
                    Err(CallError::Connect(
                        "error reading server preface: not a SETTINGS frame".into(),
                    ))
                };
            }
            Ok(_) => {
                if timeout.is_some_and(|t| start.elapsed() >= t) {
                    break Err(CallError::Connect(
                        "error reading server preface: timeout".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                break Err(CallError::Connect(format!(
                    "error reading server preface: {e}"
                )));
            }
        }
    };
    let _ = s.set_read_timeout(None);
    r
}

/// grpc-go `doHTTPConnectHandshake`: `CONNECT addr HTTP/1.1` through `proxy`; the response
/// head is read byte by byte so nothing of the tunnel is consumed.
fn connect_tunnel(
    proxy: &Proxy,
    addr: &str,
    timeout: Option<Duration>,
) -> std::result::Result<tls::TcpConn, CallError> {
    use std::io::{Read, Write};
    let mut s = gonet::Dialer {
        timeout,
        ..gonet::Dialer::default()
    }
    .dial("tcp", &proxy.addr)
    .map_err(|e| match e {
        gonet::Error::Go(t) => CallError::Connect(t),
        other => CallError::Connect(format!("{other:?}")),
    })?;
    let _ = s.set_read_timeout(timeout);
    let mut req = format!(
        "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: {} grpc-go/{}\r\n",
        crate::client::USER_AGENT,
        crate::client::GRPC_VERSION
    );
    if let Some(a) = &proxy.authorization {
        req.push_str(&format!("Proxy-Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    let io_err = |e: std::io::Error| CallError::Connect(format!("proxy: {e}"));
    s.write_all(req.as_bytes()).map_err(io_err)?;
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 64 * 1024 {
            return Err(CallError::Connect("proxy: response head too large".into()));
        }
        match s.read(&mut b).map_err(io_err)? {
            0 => return Err(CallError::Connect("proxy: unexpected EOF".into())),
            _ => head.extend_from_slice(&b),
        }
    }
    let line = head.split(|&c| c == b'\n').next().unwrap_or_default();
    let status = line.split(|&c| c == b' ').nth(1).unwrap_or_default();
    if status != b"200" {
        return Err(CallError::Connect(format!(
            "failed to do connect handshake: {}",
            String::from_utf8_lossy(line).trim_end()
        )));
    }
    let _ = s.set_read_timeout(None);
    Ok(tls::TcpConn::new(s))
}

enum Conn {
    Plain(Box<h2::Conn<tls::TcpConn>>),
    Tls(Box<h2::Conn<tls::Conn<tls::TcpConn>>>),
    Alts(Box<h2::Conn<gcpauth::alts::Conn<tls::TcpConn>>>),
}

/// grpc-go's handshake error when the server picks no ALPN protocol (1.67+).
const ALPN_MISSING: &str = "credentials: cannot check peer: missing selected ALPN property. If you upgraded from a grpc-go version earlier than 1.67, your TLS connections may have stopped working due to ALPN enforcement. For more details, see: https://github.com/grpc/grpc-go/issues/434";

/// The real network: one HTTP/2 connection per pool channel.
pub struct H2Transport {
    endpoint: Endpoint,
    conns: HashMap<u64, Conn>,
    /// DirectPath: the xDS configuration (resolved when the first channel connects) and the
    /// cluster each channel's connection belongs to.
    xds: Option<gcpauth::xds::Config>,
    dp_clusters: HashMap<u64, String>,
    /// grpc-go's logger lines for the channels (`GRPC_GO_LOG_SEVERITY_LEVEL`).
    pub channels: crate::grpclog::Channels,
}

impl Drop for H2Transport {
    fn drop(&mut self) {
        self.channels.close();
    }
}

impl H2Transport {
    pub fn new(endpoint: Endpoint) -> Self {
        Self::with_log(endpoint, crate::grpclog::GrpcLog::default())
    }

    /// With grpc-go's logger configured (`GRPC_GO_LOG_*`).
    pub fn with_log(endpoint: Endpoint, log: crate::grpclog::GrpcLog) -> Self {
        let (target, authority, pick) = match &endpoint {
            Endpoint::Plain { addr, proxy } => (
                format!("passthrough:///{addr}"),
                addr.clone(),
                proxy.as_ref().map_or(addr.clone(), |p| p.addr.clone()),
            ),
            Endpoint::Tls { addr, proxy, .. } => (
                addr.clone(),
                addr.clone(),
                proxy.as_ref().map_or(addr.clone(), |p| p.addr.clone()),
            ),
            Endpoint::DirectPath(dp) => {
                let mut t = format!("google-c2p:///{}", dp.plan.target);
                if dp.plan.force_xds {
                    t.push_str("?force-xds");
                }
                (t, dp.plan.authority.clone(), dp.plan.authority.clone())
            }
        };
        H2Transport {
            endpoint,
            conns: HashMap::new(),
            xds: None,
            dp_clusters: HashMap::new(),
            channels: crate::grpclog::Channels::new(log, target, authority, pick),
        }
    }

    fn authority(&self) -> &str {
        match &self.endpoint {
            Endpoint::Plain { addr, .. } | Endpoint::Tls { addr, .. } => addr,
            Endpoint::DirectPath(dp) => &dp.plan.authority,
        }
    }

    /// The DirectPath connection for an RPC on `method`: the xDS configuration (resolved on
    /// first use), the route's cluster, then its priorities in order and their endpoints (from
    /// the channel's turn), secured by ALTS for DirectPath clusters and TLS otherwise.
    fn dial_direct_path(
        &mut self,
        dp: &DirectPath,
        channel: u64,
        method: &str,
        metadata: &[(String, String)],
        deadline: Option<Instant>,
    ) -> std::result::Result<(Conn, String), CallError> {
        if self.xds.is_none() {
            let cfg = gcpauth::xds::resolve(&dp.plan, &dp.settings, (dp.token)(), deadline)
                .map_err(|e| {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        CallError::Deadline
                    } else {
                        CallError::Unavailable(e)
                    }
                })?;
            self.xds = Some(cfg);
        }
        let Some(cfg) = &self.xds else {
            return Err(CallError::Unavailable("xds: no configuration".into()));
        };
        let annotate = |e: String| format!("[xDS node id: {}]: {e}", cfg.node_id);
        let cluster = cfg
            .route(method, metadata)
            .map_err(|e| CallError::Unavailable(annotate(e)))?;
        let prios = cfg
            .priorities(&cluster)
            .map_err(|e| CallError::Unavailable(annotate(e)))?;
        let mut last: Option<CallError> = None;
        for p in &prios {
            let n = p.endpoints.len();
            for i in 0..n {
                let Some(addrs) = p.endpoints.get((i + channel as usize) % n) else {
                    continue;
                };
                for addr in addrs {
                    match self.dial_endpoint(dp, &p.cluster, addr, deadline) {
                        Ok(c) => return Ok((c, cluster)),
                        Err(CallError::Deadline) => return Err(CallError::Deadline),
                        Err(e) => last = Some(e),
                    }
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            CallError::Unavailable(annotate(format!("no endpoints for cluster {cluster:?}")))
        }))
    }

    fn dial_endpoint(
        &self,
        dp: &DirectPath,
        cluster: &str,
        addr: &str,
        deadline: Option<Instant>,
    ) -> std::result::Result<Conn, CallError> {
        let timeout = match deadline {
            Some(d) => {
                let left = d.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(CallError::Deadline);
                }
                Some(left.min(Duration::from_secs(20)))
            }
            None => Some(Duration::from_secs(20)),
        };
        let conn_err = |e: gohttp::Error| match e {
            gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => CallError::Connect(t),
        };
        if gcpauth::xds::is_direct_path_cluster(cluster) {
            if !dp.on_gce {
                return Err(CallError::Handshake(
                    gcpauth::alts::UNTRUSTED_PLATFORM.into(),
                ));
            }
            let tcp = gonet::Dialer {
                timeout,
                ..gonet::Dialer::default()
            }
            .dial("tcp", addr)
            .map_err(|e| CallError::Connect(e.to_string()))?;
            let mut hs = gcpauth::alts::dial_handshaker(&dp.handshaker, deadline)
                .map_err(CallError::Handshake)?;
            let (conn, _info) = gcpauth::alts::client_handshake(
                tls::TcpConn::new(tcp),
                &mut hs,
                &dp.plan.authority,
                dp.alts_max_frame,
            )
            .map_err(CallError::Handshake)?;
            let c = h2::Conn::handshake(conn).map_err(conn_err)?;
            return Ok(Conn::Alts(Box::new(c)));
        }
        // TLS (`credentials.NewTLS(nil)`: system roots, the authority's host as server name).
        let host = gonet::dial::split_host_port(&dp.plan.authority)
            .map(|(h, _)| h)
            .unwrap_or_else(|_| dp.plan.authority.clone());
        let cfg = tls::Config {
            server_name: host,
            next_protos: vec!["h2".into()],
            root_cas: dp.settings.roots.clone(),
            ..tls::Config::default()
        };
        let c = dial_grpc_tls(addr, &cfg, timeout).map_err(conn_err)?;
        Ok(Conn::Tls(Box::new(c)))
    }

    fn dial(&self, deadline: Option<Instant>) -> std::result::Result<Conn, CallError> {
        let timeout = match deadline {
            Some(d) => {
                let left = d.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(CallError::Deadline);
                }
                // grpc-go's minimum connect timeout is 20s.
                Some(left.min(Duration::from_secs(20)))
            }
            None => Some(Duration::from_secs(20)),
        };
        let conn_err = |e: gohttp::Error| match e {
            gohttp::Error::Go(t) => CallError::Connect(t),
            gohttp::Error::Unsupported(u) => CallError::Other(Error::Unsupported(u)),
        };
        if let Endpoint::Plain {
            proxy: Some(Proxy { error: Some(e), .. }),
            ..
        }
        | Endpoint::Tls {
            proxy: Some(Proxy { error: Some(e), .. }),
            ..
        } = &self.endpoint
        {
            return Err(CallError::Connect(e.clone()));
        }
        match &self.endpoint {
            // connect_for dials DirectPath channels itself (X: never reaches here).
            Endpoint::DirectPath(_) => Err(CallError::Unavailable("xds: internal".into())),
            Endpoint::Plain { addr, proxy } => {
                let c = match proxy {
                    None => h2::dial_h2c(addr, timeout).map_err(conn_err)?,
                    Some(p) => {
                        let sock = connect_tunnel(p, addr, timeout)?;
                        h2::Conn::handshake(sock).map_err(conn_err)?
                    }
                };
                await_server_preface(c.get_ref().get_ref(), timeout)?;
                Ok(Conn::Plain(Box::new(c)))
            }
            Endpoint::Tls {
                addr,
                server_name,
                proxy,
                client_cert,
                s2a,
            } => {
                let mut cfg = tls::Config {
                    server_name: server_name.clone(),
                    next_protos: vec!["h2".into()],
                    ..tls::Config::default()
                };
                if let Some(s) = s2a {
                    // ClientHandshake: an S2A session and its client TLS configuration for
                    // the authority's host (retried within S2A_TIMEOUT).
                    cfg = s
                        .plan
                        .options()
                        .and_then(|o| gcpauth::s2a::client_config_for(&o, s.env.as_ref(), addr))
                        .and_then(|c| c.tls_config(&["h2".to_string()]))
                        .map_err(CallError::Connect)?;
                }
                let mut cert_error = None;
                match client_cert {
                    Some(ClientCert::Cert(c)) => {
                        cfg.certificates = vec![(**c).clone()];
                        cfg.get_client_certificate = true;
                    }
                    Some(ClientCert::Error(e)) => {
                        cfg.get_client_certificate = true;
                        cert_error = Some(e.clone());
                    }
                    None => {}
                }
                let conn_err = |e: gohttp::Error| match (e, &cert_error) {
                    (gohttp::Error::Go(t), Some(ce)) if missing_cert_failure(&t) => {
                        CallError::Connect(ce.clone())
                    }
                    (e, _) => conn_err(e),
                };
                let c = match proxy {
                    None => dial_grpc_tls(addr, &cfg, timeout).map_err(conn_err)?,
                    Some(p) => {
                        let sock = connect_tunnel(p, addr, timeout)?;
                        // No ADR-031 retry: see `dial_grpc_tls`.
                        let t = tls::client(sock, &cfg).map_err(conn_err)?;
                        if t.negotiated_protocol().as_deref() != Some("h2") {
                            // grpc-go 1.67+ enforces ALPN.
                            return Err(CallError::Connect(ALPN_MISSING.into()));
                        }
                        h2::Conn::handshake(t).map_err(conn_err)?
                    }
                };
                Ok(Conn::Tls(Box::new(c)))
            }
        }
    }
}

/// grpc-go's TLS dial (`credentials.NewTLS`, ALPN `h2` enforced) and the HTTP/2 preface.
/// `applyDefaults` limits the ClientHello to the HTTP/2-permitted suites (RFC 7540 appendix
/// A removes every CBC suite), which is rustls' offer: a server with only CBC suites fails
/// in Go too (`remote error: tls: handshake failure`), so there is no ADR-031 second
/// connection with Go's CBC suites here (gohttp's `h2::dial_tls` makes one).
fn dial_grpc_tls(
    addr: &str,
    cfg: &tls::Config,
    timeout: Option<Duration>,
) -> gohttp::Result<h2::Conn<tls::Conn<tls::TcpConn>>> {
    let deadline = timeout.map(|t| Instant::now() + t);
    let raw = gonet::Dialer {
        timeout,
        ..gonet::Dialer::default()
    }
    .dial("tcp", addr)?;
    let mut cfg = cfg.clone();
    cfg.next_protos = vec!["h2".into()];
    if cfg.server_name.is_empty() {
        let colon = addr.rfind(':').unwrap_or(addr.len());
        cfg.server_name = addr.get(..colon).unwrap_or_default().to_string();
    }
    let c = tls::client_detailed(tls::TcpConn::new(raw), &cfg, deadline).map_err(|h| h.error)?;
    if c.negotiated_protocol().as_deref() != Some("h2") {
        return Err(gohttp::Error::Go(ALPN_MISSING.into()));
    }
    h2::Conn::handshake(c)
}

/// The method a DirectPath channel connects for before its first RPC is known (the client's
/// first RPC).
const FIRST_METHOD: &str = "/google.spanner.v1.Spanner/CreateSession";

impl H2Transport {
    /// [`Transport::connect`] for the RPC `method` (DirectPath routes per method).
    fn connect_for(
        &mut self,
        channel: u64,
        deadline: Option<Instant>,
        method: &str,
        metadata: &[(String, String)],
    ) -> std::result::Result<(), CallError> {
        if let Endpoint::DirectPath(dp) = &self.endpoint {
            let dp = (**dp).clone();
            if let Some(cfg) = &self.xds
                && let Some(have) = self.dp_clusters.get(&channel)
                && cfg.route(method, metadata).ok().as_ref() != Some(have)
            {
                // The route picks another cluster: a connection to it.
                self.conns.remove(&channel);
            }
            if !self.conns.contains_key(&channel) {
                self.channels.start();
                self.channels.attempt(channel);
                match self.dial_direct_path(&dp, channel, method, metadata, deadline) {
                    Ok((c, cluster)) => {
                        self.channels.ready(channel);
                        self.conns.insert(channel, c);
                        self.dp_clusters.insert(channel, cluster);
                    }
                    Err(CallError::Connect(t)) => {
                        self.channels.failed(channel, &connection_desc(&t));
                        return Err(CallError::Connect(t));
                    }
                    Err(CallError::Handshake(t)) => {
                        self.channels.failed(
                            channel,
                            &format!("transport: authentication handshake failed: {t}"),
                        );
                        return Err(CallError::Handshake(t));
                    }
                    Err(e) => return Err(e),
                }
            }
            return Ok(());
        }
        if !self.conns.contains_key(&channel) {
            self.channels.start();
            self.channels.attempt(channel);
            match self.dial(deadline) {
                Ok(c) => {
                    self.channels.ready(channel);
                    self.conns.insert(channel, c);
                }
                Err(CallError::Connect(t)) => {
                    self.channels.failed(channel, &connection_desc(&t));
                    return Err(CallError::Connect(t));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl Transport for H2Transport {
    fn connect(
        &mut self,
        channel: u64,
        deadline: Option<Instant>,
    ) -> std::result::Result<(), CallError> {
        self.connect_for(channel, deadline, FIRST_METHOD, &[])
    }

    fn call(&mut self, channel: u64, call: &Call) -> std::result::Result<Reply, CallError> {
        self.connect_for(channel, call.deadline, call.method, &call.metadata)?;
        let scheme = match self.endpoint {
            Endpoint::Plain { .. } => "http",
            Endpoint::Tls { .. } | Endpoint::DirectPath(_) => "https",
        };
        let mut headers = vec![
            ("content-type".to_string(), "application/grpc".to_string()),
            (
                "user-agent".to_string(),
                format!(
                    "{} grpc-go/{}",
                    crate::client::USER_AGENT,
                    crate::client::GRPC_VERSION
                ),
            ),
            ("te".to_string(), "trailers".to_string()),
        ];
        if let Some(d) = call.deadline {
            let left = d.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(CallError::Deadline);
            }
            headers.push(("grpc-timeout".to_string(), encode_timeout(left)));
        }
        headers.push(("grpc-accept-encoding".to_string(), "gzip".to_string()));
        headers.extend(call.metadata.iter().cloned());
        let req = h2::Request {
            method: "POST".into(),
            scheme: scheme.into(),
            authority: self.authority().to_string(),
            path: call.method.into(),
            headers,
            body: h2::grpc_frame(&call.message),
        };
        let timeout = call.deadline.map(|d| {
            d.saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        });
        let resp = match self.conns.get_mut(&channel) {
            Some(Conn::Plain(c)) => {
                let _ = c.get_ref().get_ref().set_read_timeout(timeout);
                c.request(&req)
            }
            Some(Conn::Tls(c)) => {
                let _ = c.get_ref().get_ref().get_ref().set_read_timeout(timeout);
                c.request(&req)
            }
            Some(Conn::Alts(c)) => {
                let _ = c.get_ref().get_ref().get_ref().set_read_timeout(timeout);
                c.request(&req)
            }
            // connect() above inserted the connection (X); reconnect otherwise.
            None => return Err(CallError::Connect("connection closed".into())),
        };
        match resp {
            Ok(r) => reply_of(&r).map_err(CallError::Other),
            Err(_) if call.deadline.is_some_and(|d| Instant::now() >= d) => {
                self.conns.remove(&channel);
                Err(CallError::Deadline)
            }
            Err(e) => {
                // A broken connection mid-RPC: grpc-go fails the stream with Unavailable
                // (`error reading from server: ...`), which CreateSession and the stream
                // decoder retry on a new connection.
                self.conns.remove(&channel);
                let t = match e {
                    gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => t,
                };
                Ok(Reply {
                    messages: Vec::new(),
                    status: Status {
                        code: UNAVAILABLE,
                        message: format!("error reading from server: {t}").into_bytes(),
                        details: Vec::new(),
                    },
                })
            }
        }
    }
}

#[cfg(test)]
mod s2a_tests {
    use super::*;

    /// S2A client-handshake failures are grpc-go's authentication handshake failures.
    #[test]
    fn s2a_errors_are_handshake_failures() {
        assert_eq!(
            connection_desc("server cert verification failed: x"),
            "transport: authentication handshake failed: server cert verification failed: x"
        );
        assert_eq!(
            connection_desc(
                "rpc error: code = Unavailable desc = connection error: desc = \"transport: Error while dialing: dial tcp 127.0.0.1:1: connect: connection refused\""
            ),
            "transport: authentication handshake failed: rpc error: code = Unavailable desc = connection error: desc = \"transport: Error while dialing: dial tcp 127.0.0.1:1: connect: connection refused\""
        );
        assert_eq!(
            connection_desc("dial tcp 127.0.0.1:1: connect: connection refused"),
            "transport: Error while dialing: dial tcp 127.0.0.1:1: connect: connection refused"
        );
    }
}

/// grpc-go's TLS dial against Go `crypto/tls` servers (gohttp's `tests/probes/tlsfallback.go.txt`,
/// `GOHTTP_TLS_PROBE` / `GOHTTP_TLS_CERTS`; skipped when unset): a TLS 1.2 server with only
/// CBC suites fails as grpc-go does (its ClientHello has only HTTP/2-permitted suites) with one
/// connection, and a server without ALPN gets grpc-go's ALPN text after the handshake (R2).
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod r2_tests {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};

    fn server(
        bin: &str,
        dir: &str,
        args: &[&str],
    ) -> (
        std::process::Child,
        BufReader<std::process::ChildStdout>,
        String,
    ) {
        let mut child = Command::new(bin)
            .args(["server", "-dir", dir, "-cert", "server-rsa"])
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        let addr = line.trim().strip_prefix("LISTEN ").unwrap().to_string();
        (child, out, addr)
    }

    fn accepts(
        mut child: std::process::Child,
        mut out: BufReader<std::process::ChildStdout>,
    ) -> usize {
        std::thread::sleep(std::time::Duration::from_millis(150));
        let _ = child.kill();
        let _ = child.wait();
        let mut rest = String::new();
        let _ = out.read_to_string(&mut rest);
        rest.lines().filter(|l| *l == "ACCEPT").count()
    }

    #[test]
    fn grpc_tls_as_grpc_go() {
        let (Ok(bin), Ok(dir)) = (
            std::env::var("GOHTTP_TLS_PROBE"),
            std::env::var("GOHTTP_TLS_CERTS"),
        ) else {
            eprintln!("GOHTTP_TLS_PROBE / GOHTTP_TLS_CERTS unset: skipped");
            return;
        };
        let mut roots = gohttp::x509::CertPool::new();
        roots.append_certs_from_pem(&std::fs::read(format!("{dir}/ca.pem")).unwrap());
        let cfg = super::tls::Config {
            server_name: "localhost".into(),
            root_cas: Some(roots),
            ..super::tls::Config::default()
        };
        let timeout = Some(std::time::Duration::from_secs(5));
        let err = |r: gohttp::Result<_>| match r {
            Ok(_) => panic!("connected"),
            Err(gohttp::Error::Go(t) | gohttp::Error::Unsupported(t)) => t,
        };
        // CBC only: no second connection with CBC suites (Go fails the same way).
        let (c, o, addr) = server(&bin, &dir, &["-max", "1.2", "-suites", "c013"]);
        let e = err(super::dial_grpc_tls(&addr, &cfg, timeout));
        assert_eq!(e, "remote error: tls: handshake failure");
        assert_eq!(accepts(c, o), 1);
        // AEAD suites, no ALPN: the handshake succeeds, then grpc-go's ALPN check.
        let (c, o, addr) = server(&bin, &dir, &[]);
        let e = err(super::dial_grpc_tls(&addr, &cfg, timeout));
        assert_eq!(e, super::ALPN_MISSING);
        assert_eq!(accepts(c, o), 1);
    }
}
