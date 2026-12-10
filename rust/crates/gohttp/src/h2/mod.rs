//! A minimal synchronous HTTP/2 client (RFC 9113) for gRPC (Spanner): one request at a time
//! on a connection, over TLS (ALPN `h2`) or cleartext with prior knowledge (`h2c`, the Spanner
//! emulator). Flow control, SETTINGS, PING, GOAWAY, RST_STREAM and CONTINUATION are handled;
//! server push is disabled. Protocol violations by the server decline (`Unsupported`): Go's
//! `x/net/http2` / grpc-go texts for them are the gRPC layer's to reproduce.

mod hpack;
mod hpack_tables;

use std::io;
use std::time::Duration;

use crate::tls::{self, Socket, go_error_of, net_op_error};
use crate::{Error, Result, unsupported};

pub use hpack::{Decoder, HpackError, encode as hpack_encode};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PUSH_PROMISE: u8 = 0x5;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const CONTINUATION: u8 = 0x9;
const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY: u8 = 0x20;

/// Our receive window (connection and stream), advertised at the start.
const RECV_WINDOW: u32 = 4 << 20;

/// An HTTP/2 request.
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    /// Regular headers (lower-case names).
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// A complete HTTP/2 response.
#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Trailers (gRPC: `grpc-status`, `grpc-message`).
    pub trailers: Vec<(String, String)>,
}

impl Response {
    /// The first value of a header or trailer (`name` lower-case).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .chain(self.trailers.iter())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A stream reset or connection shutdown by the peer.
fn h2_error(what: &str, code: u32) -> Error {
    unsupported(format!("http2: {what} (error code {code})"))
}

/// An HTTP/2 client connection.
pub struct Conn<S: Socket> {
    sock: S,
    rbuf: Vec<u8>,
    next_stream: u32,
    peer_max_frame: usize,
    peer_initial_window: i64,
    conn_send_window: i64,
    decoder: Decoder,
    goaway: Option<(u32, u32)>,
}

impl<S: Socket> std::fmt::Debug for Conn<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("h2::Conn")
            .field("next_stream", &self.next_stream)
            .finish_non_exhaustive()
    }
}

struct Frame {
    typ: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

impl<S: Socket> Conn<S> {
    /// Sends the client preface and SETTINGS (push disabled, large windows).
    pub fn handshake(sock: S) -> Result<Conn<S>> {
        let mut c = Conn {
            sock,
            rbuf: Vec::new(),
            next_stream: 1,
            peer_max_frame: 16_384,
            peer_initial_window: 65_535,
            conn_send_window: 65_535,
            decoder: Decoder::default(),
            goaway: None,
        };
        let mut out = PREFACE.to_vec();
        let mut settings = Vec::new();
        for (id, v) in [(0x2u16, 0u32), (0x4, RECV_WINDOW), (0x6, 1 << 20)] {
            settings.extend_from_slice(&id.to_be_bytes());
            settings.extend_from_slice(&v.to_be_bytes());
        }
        frame_into(&mut out, SETTINGS, 0, 0, &settings);
        frame_into(
            &mut out,
            WINDOW_UPDATE,
            0,
            0,
            &(RECV_WINDOW - 65_535).to_be_bytes(),
        );
        c.write_all(&out)?;
        Ok(c)
    }

    /// The underlying socket.
    pub fn get_ref(&self) -> &S {
        &self.sock
    }

    fn write_all(&mut self, b: &[u8]) -> Result<()> {
        if let Err(e) = self.sock.write_all(b).and_then(|()| self.sock.flush()) {
            return Err(io_to_error(&self.sock, "write", &e));
        }
        Ok(())
    }

    fn write_frame(&mut self, typ: u8, flags: u8, stream: u32, payload: &[u8]) -> Result<()> {
        let mut out = Vec::with_capacity(9 + payload.len());
        frame_into(&mut out, typ, flags, stream, payload);
        self.write_all(&out)
    }

    fn fill(&mut self, n: usize) -> Result<()> {
        let mut chunk = [0u8; 16 * 1024];
        while self.rbuf.len() < n {
            match self.sock.read(&mut chunk) {
                Ok(0) => return Err(Error::Go("unexpected EOF".into())),
                Ok(k) => self
                    .rbuf
                    .extend_from_slice(chunk.get(..k).unwrap_or_default()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_to_error(&self.sock, "read", &e)),
            }
        }
        Ok(())
    }

    fn read_frame(&mut self) -> Result<Frame> {
        self.fill(9)?;
        let h: [u8; 9] = self
            .rbuf
            .get(..9)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| unsupported("http2: frame header"))?;
        let len = (usize::from(h[0]) << 16) | (usize::from(h[1]) << 8) | usize::from(h[2]);
        if len > (1 << 20) {
            return Err(unsupported(
                "http2: frame larger than our SETTINGS_MAX_FRAME_SIZE",
            ));
        }
        self.fill(9 + len)?;
        let payload = self.rbuf.get(9..9 + len).unwrap_or_default().to_vec();
        self.rbuf.drain(..9 + len);
        Ok(Frame {
            typ: h[3],
            flags: h[4],
            stream: u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff,
            payload,
        })
    }

    /// Handles a connection-level frame; returns `Ok(true)` if it was one.
    fn handle_conn_frame(&mut self, f: &Frame, stream_window: &mut i64) -> Result<bool> {
        match f.typ {
            SETTINGS if f.stream == 0 => {
                if f.flags & ACK != 0 {
                    return Ok(true);
                }
                for s in f.payload.chunks(6) {
                    let [a, b, c, d, e, g] = <[u8; 6]>::try_from(s)
                        .map_err(|_| unsupported("http2: bad SETTINGS frame"))?;
                    let id = u16::from_be_bytes([a, b]);
                    let v = u32::from_be_bytes([c, d, e, g]);
                    match id {
                        0x4 => {
                            let delta = i64::from(v) - self.peer_initial_window;
                            self.peer_initial_window = i64::from(v);
                            *stream_window += delta;
                        }
                        0x5 => self.peer_max_frame = v as usize,
                        // Header table size: our encoder never indexes.
                        _ => {}
                    }
                }
                self.write_frame(SETTINGS, ACK, 0, &[])?;
                Ok(true)
            }
            PING if f.stream == 0 => {
                if f.flags & ACK == 0 {
                    let p = f.payload.clone();
                    self.write_frame(PING, ACK, 0, &p)?;
                }
                Ok(true)
            }
            WINDOW_UPDATE if f.stream == 0 => {
                self.conn_send_window += i64::from(window_increment(&f.payload)?);
                Ok(true)
            }
            GOAWAY => {
                let last = f
                    .payload
                    .get(..4)
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map(|b| u32::from_be_bytes(b) & 0x7fff_ffff)
                    .unwrap_or(0);
                let code = f
                    .payload
                    .get(4..8)
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map(u32::from_be_bytes)
                    .unwrap_or(0);
                self.goaway = Some((last, code));
                Ok(true)
            }
            PUSH_PROMISE => Err(unsupported("http2: PUSH_PROMISE although push is disabled")),
            _ => Ok(false),
        }
    }

    /// Reads a complete header block starting with `first` (HEADERS), following
    /// CONTINUATION frames.
    fn header_block(&mut self, first: &Frame) -> Result<(Vec<(String, String)>, bool)> {
        let mut p: &[u8] = &first.payload;
        let mut pad = 0usize;
        if first.flags & PADDED != 0 {
            let (&n, rest) = p
                .split_first()
                .ok_or_else(|| unsupported("http2: bad padding"))?;
            pad = usize::from(n);
            p = rest;
        }
        if first.flags & PRIORITY != 0 {
            p = p
                .get(5..)
                .ok_or_else(|| unsupported("http2: bad priority"))?;
        }
        let mut block = p
            .get(..p.len().saturating_sub(pad))
            .ok_or_else(|| unsupported("http2: bad padding"))?
            .to_vec();
        let end_stream = first.flags & END_STREAM != 0;
        let mut flags = first.flags;
        while flags & END_HEADERS == 0 {
            let f = self.read_frame()?;
            if f.typ != CONTINUATION || f.stream != first.stream {
                return Err(unsupported("http2: expected CONTINUATION"));
            }
            block.extend_from_slice(&f.payload);
            flags = f.flags;
        }
        let fields = self
            .decoder
            .decode(&block)
            .map_err(|e| unsupported(format!("http2: {}", e.0)))?;
        let mut out = Vec::with_capacity(fields.len());
        for (n, v) in fields {
            out.push((
                String::from_utf8(n).map_err(|_| unsupported("http2: non-UTF-8 header name"))?,
                String::from_utf8(v).map_err(|_| unsupported("http2: non-UTF-8 header value"))?,
            ));
        }
        Ok((out, end_stream))
    }

    /// Sends `req` on a new stream and reads the whole response.
    pub fn request(&mut self, req: &Request) -> Result<Response> {
        if let Some((_, code)) = self.goaway {
            return Err(h2_error("connection received GOAWAY", code));
        }
        let sid = self.next_stream;
        self.next_stream += 2;
        let mut fields = vec![
            (":method".to_string(), req.method.clone()),
            (":scheme".to_string(), req.scheme.clone()),
            (":authority".to_string(), req.authority.clone()),
            (":path".to_string(), req.path.clone()),
        ];
        fields.extend(req.headers.iter().cloned());
        let block = hpack::encode(&fields);
        let mut chunks = block.chunks(self.peer_max_frame.max(1)).peekable();
        let mut first = true;
        while let Some(c) = chunks.next() {
            let last = chunks.peek().is_none();
            let mut flags = if last { END_HEADERS } else { 0 };
            if first && req.body.is_empty() {
                flags |= END_STREAM;
            }
            let typ = if first { HEADERS } else { CONTINUATION };
            self.write_frame(typ, flags, sid, c)?;
            first = false;
        }
        let mut stream_window = self.peer_initial_window;
        let mut sent = 0usize;
        let mut resp = Response::default();
        let mut got_headers = false;
        let mut done = false;
        while !done || sent < req.body.len() {
            // Send what the windows allow.
            while sent < req.body.len() {
                let allow = self
                    .conn_send_window
                    .min(stream_window)
                    .min(self.peer_max_frame as i64);
                if allow <= 0 {
                    break;
                }
                let n = (req.body.len() - sent).min(allow as usize);
                let end = sent + n == req.body.len();
                let chunk = req.body.get(sent..sent + n).unwrap_or_default().to_vec();
                self.write_frame(DATA, if end { END_STREAM } else { 0 }, sid, &chunk)?;
                sent += n;
                self.conn_send_window -= n as i64;
                stream_window -= n as i64;
            }
            if done {
                break;
            }
            let f = self.read_frame()?;
            if self.handle_conn_frame(&f, &mut stream_window)? {
                if let Some((last, code)) = self.goaway
                    && sid > last
                {
                    return Err(h2_error("stream refused by GOAWAY", code));
                }
                continue;
            }
            if f.stream != sid {
                // Frames for closed streams (late WINDOW_UPDATE, RST) are ignored.
                continue;
            }
            match f.typ {
                HEADERS => {
                    let (fields, end) = self.header_block(&f)?;
                    if !got_headers {
                        let status = fields
                            .iter()
                            .find(|(k, _)| k == ":status")
                            .and_then(|(_, v)| v.parse::<u16>().ok())
                            .ok_or_else(|| unsupported("http2: response without :status"))?;
                        if (100..200).contains(&status) {
                            continue;
                        }
                        resp.status = status;
                        // Go's transport moves the `Trailer` header into `res.Trailer`.
                        resp.headers = fields
                            .into_iter()
                            .filter(|(k, _)| !k.starts_with(':') && k != "trailer")
                            .collect();
                        got_headers = true;
                    } else {
                        resp.trailers = fields;
                    }
                    done = end;
                }
                DATA => {
                    let mut p: &[u8] = &f.payload;
                    if f.flags & PADDED != 0 {
                        let (&n, rest) = p
                            .split_first()
                            .ok_or_else(|| unsupported("http2: bad padding"))?;
                        p = rest
                            .get(..rest.len().saturating_sub(usize::from(n)))
                            .ok_or_else(|| unsupported("http2: bad padding"))?;
                    }
                    resp.body.extend_from_slice(p);
                    let n = f.payload.len() as u32;
                    if n > 0 {
                        let inc = n.to_be_bytes();
                        let mut out = Vec::new();
                        frame_into(&mut out, WINDOW_UPDATE, 0, 0, &inc);
                        if f.flags & END_STREAM == 0 {
                            frame_into(&mut out, WINDOW_UPDATE, 0, sid, &inc);
                        }
                        self.write_all(&out)?;
                    }
                    done = f.flags & END_STREAM != 0;
                }
                RST_STREAM => {
                    let code = f
                        .payload
                        .get(..4)
                        .and_then(|b| <[u8; 4]>::try_from(b).ok())
                        .map(u32::from_be_bytes)
                        .unwrap_or(0);
                    return Err(h2_error("stream reset by the server", code));
                }
                WINDOW_UPDATE => stream_window += i64::from(window_increment(&f.payload)?),
                _ => {}
            }
        }
        Ok(resp)
    }
}

fn window_increment(p: &[u8]) -> Result<u32> {
    let b: [u8; 4] = p
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| unsupported("http2: bad WINDOW_UPDATE"))?;
    Ok(u32::from_be_bytes(b) & 0x7fff_ffff)
}

fn frame_into(out: &mut Vec<u8>, typ: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.push(typ);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

fn io_to_error<S: Socket>(sock: &S, op: &str, e: &io::Error) -> Error {
    if e.get_ref().is_some_and(|x| x.is::<tls::GoIoError>()) {
        return go_error_of(e);
    }
    net_op_error(sock, op, e)
}

/// Dials `addr` over TLS with ALPN `h2` (the server must select it) and starts HTTP/2.
pub fn dial_tls(
    addr: &str,
    cfg: &tls::Config,
    timeout: Option<Duration>,
) -> Result<Conn<tls::Conn<tls::TcpConn>>> {
    let mut cfg = cfg.clone();
    cfg.next_protos = vec!["h2".into()];
    let c = tls::dial("tcp", addr, &cfg, timeout)?;
    if c.negotiated_protocol().as_deref() != Some("h2") {
        return Err(unsupported("server did not negotiate h2"));
    }
    Conn::handshake(c)
}

/// Dials `addr` in cleartext and starts HTTP/2 with prior knowledge (h2c).
pub fn dial_h2c(addr: &str, timeout: Option<Duration>) -> Result<Conn<tls::TcpConn>> {
    let s = gonet::Dialer {
        timeout,
        ..gonet::Dialer::default()
    }
    .dial("tcp", addr)?;
    Conn::handshake(tls::TcpConn::new(s))
}

/// gRPC length-prefixed message framing (uncompressed).
pub fn grpc_frame(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + msg.len());
    out.push(0);
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    out
}

/// Splits a gRPC response body into messages (compressed messages decline).
pub fn grpc_unframe(mut body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let h: [u8; 5] = body
            .get(..5)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| unsupported("grpc: truncated message header"))?;
        if h[0] != 0 {
            return Err(unsupported("grpc: compressed message"));
        }
        let n = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
        let m = body
            .get(5..5 + n)
            .ok_or_else(|| unsupported("grpc: truncated message"))?;
        out.push(m.to_vec());
        body = body.get(5 + n..).unwrap_or_default();
    }
    Ok(out)
}
