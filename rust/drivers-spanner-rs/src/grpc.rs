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

/// Splits a gRPC body into messages, inflating gzip-compressed ones.
pub fn unframe(mut body: &[u8], encoding: Option<&str>) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let (h, rest) = body
            .split_first_chunk::<5>()
            .ok_or_else(|| Error::Unsupported("grpc: truncated message header".into()))?;
        let [flag, a, b, c, d] = *h;
        let n = u32::from_be_bytes([a, b, c, d]) as usize;
        let (m, rest) = rest
            .split_at_checked(n)
            .ok_or_else(|| Error::Unsupported("grpc: truncated message".into()))?;
        match (flag, encoding) {
            (0, _) => out.push(m.to_vec()),
            (1, Some("gzip")) => out.push(
                gohttp::http::gunzip_bytes(m)
                    .map_err(|e| Error::Unsupported(format!("grpc: bad gzip message: {e}")))?,
            ),
            _ => {
                return Err(Error::Unsupported(
                    "grpc: compressed message with an unsupported encoding".into(),
                ));
            }
        }
        body = rest;
    }
    Ok(out)
}

/// Turns an HTTP/2 response into a gRPC reply (grpc-go `http2Client.operateHeaders`).
pub fn reply_of(resp: &h2::Response) -> Result<Reply> {
    if resp.status != 200 {
        return Err(Error::Unsupported(format!(
            "gRPC response with HTTP status {} (grpc-go maps it to a status; not reproduced)",
            resp.status
        )));
    }
    let ct = resp.headers.iter().find(|(k, _)| k == "content-type");
    if !ct.is_some_and(|(_, v)| v.starts_with("application/grpc")) {
        return Err(Error::Unsupported(
            "gRPC response without an application/grpc content-type".into(),
        ));
    }
    // A trailers-only response carries grpc-status in the headers.
    let fields = if resp.trailers.is_empty() {
        &resp.headers
    } else {
        &resp.trailers
    };
    let get = |n: &str| fields.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    let code: Code = get("grpc-status")
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| Error::Unsupported("gRPC response without a valid grpc-status".into()))?;
    let message = get("grpc-message")
        .map(decode_grpc_message)
        .unwrap_or_default();
    let details = match get("grpc-status-details-bin") {
        Some(v) => base64_decode(v).ok_or_else(|| {
            Error::Unsupported("gRPC response with a malformed grpc-status-details-bin".into())
        })?,
        None => Vec::new(),
    };
    let encoding = resp
        .headers
        .iter()
        .find(|(k, _)| k == "grpc-encoding")
        .map(|(_, v)| v.as_str());
    Ok(Reply {
        messages: unframe(&resp.body, encoding)?,
        status: Status {
            code,
            message,
            details,
        },
    })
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
    },
}

/// An HTTP CONNECT proxy grpc-go tunnels through (`HTTPS_PROXY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    /// `host:port` of the proxy.
    pub addr: String,
    /// `Proxy-Authorization` value (`Basic ...`) when the proxy URL has user info.
    pub authorization: Option<String>,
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
        other => CallError::Other(Error::Unsupported(format!("{other:?}"))),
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
}

/// The real network: one HTTP/2 connection per pool channel.
pub struct H2Transport {
    endpoint: Endpoint,
    conns: HashMap<u64, Conn>,
}

impl H2Transport {
    pub fn new(endpoint: Endpoint) -> Self {
        H2Transport {
            endpoint,
            conns: HashMap::new(),
        }
    }

    fn authority(&self) -> &str {
        match &self.endpoint {
            Endpoint::Plain { addr, .. } | Endpoint::Tls { addr, .. } => addr,
        }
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
        match &self.endpoint {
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
            } => {
                let cfg = tls::Config {
                    server_name: server_name.clone(),
                    next_protos: vec!["h2".into()],
                    ..tls::Config::default()
                };
                let c = match proxy {
                    None => h2::dial_tls(addr, &cfg, timeout).map_err(conn_err)?,
                    Some(p) => {
                        let sock = connect_tunnel(p, addr, timeout)?;
                        let t = tls::client(sock, &cfg).map_err(conn_err)?;
                        if t.negotiated_protocol().as_deref() != Some("h2") {
                            return Err(CallError::Other(Error::Unsupported(
                                "server did not negotiate h2 (grpc-go's ALPN error not reproduced)"
                                    .into(),
                            )));
                        }
                        h2::Conn::handshake(t).map_err(conn_err)?
                    }
                };
                Ok(Conn::Tls(Box::new(c)))
            }
        }
    }
}

impl Transport for H2Transport {
    fn connect(
        &mut self,
        channel: u64,
        deadline: Option<Instant>,
    ) -> std::result::Result<(), CallError> {
        if !self.conns.contains_key(&channel) {
            let c = self.dial(deadline)?;
            self.conns.insert(channel, c);
        }
        Ok(())
    }

    fn call(&mut self, channel: u64, call: &Call) -> std::result::Result<Reply, CallError> {
        self.connect(channel, call.deadline)?;
        let scheme = match self.endpoint {
            Endpoint::Plain { .. } => "http",
            Endpoint::Tls { .. } => "https",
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
            None => return Err(CallError::Other(Error::Unsupported("no connection".into()))),
        };
        match resp {
            Ok(r) => reply_of(&r).map_err(CallError::Other),
            Err(_) if call.deadline.is_some_and(|d| Instant::now() >= d) => {
                self.conns.remove(&channel);
                Err(CallError::Deadline)
            }
            Err(e) => {
                // A broken connection: grpc-go reports transport errors with texts that are
                // not reproduced (and the stream decoder may retry them).
                self.conns.remove(&channel);
                Err(CallError::Other(Error::Unsupported(format!(
                    "gRPC transport failure: {e}"
                ))))
            }
        }
    }
}
