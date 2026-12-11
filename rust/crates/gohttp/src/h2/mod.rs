//! A minimal synchronous HTTP/2 client (RFC 9113) for gRPC (Spanner): one request at a time
//! on a connection, over TLS (ALPN `h2`) or cleartext with prior knowledge (`h2c`, the Spanner
//! emulator). Flow control, SETTINGS, PING, GOAWAY, RST_STREAM and CONTINUATION are handled;
//! server push is disabled. Protocol violations by the server end the request with
//! x/net/http2's texts (`connection error: PROTOCOL_ERROR`, `stream error: stream ID 1;
//! REFUSED_STREAM; received from peer`, `http2: server sent GOAWAY and closed the
//! connection; ...`); [`retryable`] tells which of them Go's transport retries on a new
//! connection (`canRetryError`).

mod hpack;
mod hpack_tables;

use std::io;
use std::time::Duration;

use crate::tls::{self, Socket, go_error_of, net_op_error};
use crate::{Error, Result};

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

/// `http2.ErrCode.String()`.
pub fn code_name(code: u32) -> String {
    match code {
        0x0 => "NO_ERROR".into(),
        0x1 => "PROTOCOL_ERROR".into(),
        0x2 => "INTERNAL_ERROR".into(),
        0x3 => "FLOW_CONTROL_ERROR".into(),
        0x4 => "SETTINGS_TIMEOUT".into(),
        0x5 => "STREAM_CLOSED".into(),
        0x6 => "FRAME_SIZE_ERROR".into(),
        0x7 => "REFUSED_STREAM".into(),
        0x8 => "CANCEL".into(),
        0x9 => "COMPRESSION_ERROR".into(),
        0xa => "CONNECT_ERROR".into(),
        0xb => "ENHANCE_YOUR_CALM".into(),
        0xc => "INADEQUATE_SECURITY".into(),
        0xd => "HTTP_1_1_REQUIRED".into(),
        c => format!("unknown error code 0x{c:x}"),
    }
}

const PROTOCOL_ERROR: u32 = 0x1;
const FRAME_SIZE_ERROR: u32 = 0x6;
const COMPRESSION_ERROR: u32 = 0x9;

/// `http2.ConnectionError(code)`: the server broke the protocol.
fn conn_error(code: u32) -> Error {
    Error::Go(format!("connection error: {}", code_name(code)))
}

/// `http2.StreamError{StreamID, Code, Cause}` raised by the client for a malformed
/// response.
fn stream_error(sid: u32, code: u32, cause: &str) -> Error {
    if cause.is_empty() {
        Error::Go(format!(
            "stream error: stream ID {sid}; {}",
            code_name(code)
        ))
    } else {
        Error::Go(format!(
            "stream error: stream ID {sid}; {}; {cause}",
            code_name(code)
        ))
    }
}

/// `errClientConnGotGoAway`: the server's GOAWAY did not cover this stream.
const GOT_GOAWAY: &str = "http2: Transport received Server's graceful shutdown GOAWAY";

/// Whether Go's HTTP/2 transport retries the request on a new connection after this error
/// (`canRetryError`: a GOAWAY that did not cover the stream, a stream refused or reset
/// with PROTOCOL_ERROR by the peer).
pub fn retryable(e: &Error) -> bool {
    match e {
        Error::Go(t) => {
            t == GOT_GOAWAY
                || (t.starts_with("stream error: stream ID ")
                    && (t.ends_with("; REFUSED_STREAM; received from peer")
                        || t.ends_with("; PROTOCOL_ERROR; received from peer")))
        }
        Error::Unsupported(_) => false,
    }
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
    /// The debug data of the GOAWAY received.
    goaway_debug: Vec<u8>,
    /// Frames of the current stream read while its request body was being sent.
    pending: std::collections::VecDeque<Frame>,
    stream_ended: bool,
    trailers: Vec<(String, String)>,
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
            goaway_debug: Vec::new(),
            pending: std::collections::VecDeque::new(),
            stream_ended: false,
            trailers: Vec::new(),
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
                Ok(0) => {
                    // After a GOAWAY, Go reports the shutdown (`GoAwayError`).
                    if let Some((last, code)) = self.goaway {
                        return Err(Error::Go(format!(
                            "http2: server sent GOAWAY and closed the connection; \
                             LastStreamID={last}, ErrCode={}, debug={}",
                            code_name(code),
                            gojson::quote::quote_bytes_str(&self.goaway_debug)
                        )));
                    }
                    return Err(Error::Go("unexpected EOF".into()));
                }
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
            .ok_or_else(|| Error::Go("unexpected EOF".into()))?;
        let len = (usize::from(h[0]) << 16) | (usize::from(h[1]) << 8) | usize::from(h[2]);
        if len > (1 << 20) {
            // `ErrFrameTooLarge`.
            return Err(Error::Go("http2: frame too large".into()));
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
                    let [a, b, c, d, e, g] =
                        <[u8; 6]>::try_from(s).map_err(|_| conn_error(FRAME_SIZE_ERROR))?;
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
                self.goaway_debug = f.payload.get(8..).unwrap_or_default().to_vec();
                Ok(true)
            }
            // Push is disabled in our SETTINGS.
            PUSH_PROMISE => Err(conn_error(PROTOCOL_ERROR)),
            _ => Ok(false),
        }
    }

    /// Reads a complete header block starting with `first` (HEADERS), following
    /// CONTINUATION frames.
    fn header_block(&mut self, first: &Frame) -> Result<(Vec<(String, String)>, bool)> {
        let mut p: &[u8] = &first.payload;
        let mut pad = 0usize;
        if first.flags & PADDED != 0 {
            let (&n, rest) = p.split_first().ok_or_else(|| conn_error(PROTOCOL_ERROR))?;
            pad = usize::from(n);
            p = rest;
        }
        if first.flags & PRIORITY != 0 {
            p = p.get(5..).ok_or_else(|| conn_error(FRAME_SIZE_ERROR))?;
        }
        let mut block = p
            .get(..p.len().saturating_sub(pad))
            .ok_or_else(|| conn_error(PROTOCOL_ERROR))?
            .to_vec();
        let end_stream = first.flags & END_STREAM != 0;
        let mut flags = first.flags;
        while flags & END_HEADERS == 0 {
            let f = self.read_frame()?;
            if f.typ != CONTINUATION || f.stream != first.stream {
                return Err(conn_error(PROTOCOL_ERROR));
            }
            block.extend_from_slice(&f.payload);
            flags = f.flags;
        }
        let fields = self
            .decoder
            .decode(&block)
            .map_err(|_| conn_error(COMPRESSION_ERROR))?;
        let mut out = Vec::with_capacity(fields.len());
        for (n, v) in fields {
            // Go's strings hold any bytes; invalid UTF-8 is kept as U+FFFD here.
            out.push((
                String::from_utf8_lossy(&n).into_owned(),
                String::from_utf8_lossy(&v).into_owned(),
            ));
        }
        Ok((out, end_stream))
    }

    /// Whether a new stream may be started (no GOAWAY received).
    pub fn usable(&self) -> bool {
        self.goaway.is_none()
    }

    /// Sends `req` on a new stream (HEADERS, CONTINUATION, then DATA as the flow-control
    /// windows allow) and returns the stream id. Frames for the stream that arrive while
    /// the body is being sent are kept for [`Conn::read_head`] / [`Conn::read_data`].
    pub fn send_request(&mut self, req: &Request) -> Result<u32> {
        if self.goaway.is_some() {
            // A connection that got a GOAWAY takes no new streams: Go picks another
            // connection (retried).
            return Err(Error::Go(GOT_GOAWAY.into()));
        }
        let sid = self.next_stream;
        self.next_stream += 2;
        self.pending.clear();
        self.stream_ended = false;
        let mut fields = vec![
            (":method".to_string(), req.method.clone()),
            (":scheme".to_string(), req.scheme.clone()),
            (":authority".to_string(), req.authority.clone()),
            (":path".to_string(), req.path.clone()),
        ];
        fields.extend(req.headers.iter().cloned());
        self.send_headers(sid, &fields, req.body.is_empty())?;
        let mut stream_window = self.peer_initial_window;
        let mut sent = 0usize;
        while sent < req.body.len() {
            let allow = self
                .conn_send_window
                .min(stream_window)
                .min(self.peer_max_frame as i64);
            if allow > 0 {
                let n = (req.body.len() - sent).min(allow as usize);
                let end = sent + n == req.body.len();
                let chunk = req.body.get(sent..sent + n).unwrap_or_default().to_vec();
                self.write_frame(DATA, if end { END_STREAM } else { 0 }, sid, &chunk)?;
                sent += n;
                self.conn_send_window -= n as i64;
                stream_window -= n as i64;
                continue;
            }
            let f = self.read_frame()?;
            if self.handle_conn_frame(&f, &mut stream_window)? {
                self.check_goaway(sid)?;
                continue;
            }
            if f.stream != sid {
                self.credit_other_stream(&f)?;
                continue;
            }
            match f.typ {
                WINDOW_UPDATE => stream_window += i64::from(window_increment(&f.payload)?),
                RST_STREAM => return Err(rst_error(&f)),
                _ => self.pending.push_back(f),
            }
        }
        Ok(sid)
    }

    /// Sends a header block (HEADERS + CONTINUATION).
    fn send_headers(
        &mut self,
        sid: u32,
        fields: &[(String, String)],
        end_stream: bool,
    ) -> Result<()> {
        let block = hpack::encode(fields);
        let mut chunks = block.chunks(self.peer_max_frame.max(1)).peekable();
        let mut first = true;
        while let Some(c) = chunks.next() {
            let last = chunks.peek().is_none();
            let mut flags = if last { END_HEADERS } else { 0 };
            if first && end_stream {
                flags |= END_STREAM;
            }
            let typ = if first { HEADERS } else { CONTINUATION };
            self.write_frame(typ, flags, sid, c)?;
            first = false;
        }
        Ok(())
    }

    fn check_goaway(&self, sid: u32) -> Result<()> {
        if let Some((last, code)) = self.goaway
            && sid > last
        {
            // `setGoAway`: the first stream with an error code is not retried.
            if sid == 1 && code != 0 {
                return Err(Error::Go(format!(
                    "http2: Transport received GOAWAY from server ErrCode:{}",
                    code_name(code)
                )));
            }
            return Err(Error::Go(GOT_GOAWAY.into()));
        }
        Ok(())
    }

    /// DATA on a stream we no longer read still uses the connection window: credit it.
    fn credit_other_stream(&mut self, f: &Frame) -> Result<()> {
        if f.typ == DATA && !f.payload.is_empty() {
            let inc = (f.payload.len() as u32).to_be_bytes();
            self.write_frame(WINDOW_UPDATE, 0, 0, &inc)?;
        }
        Ok(())
    }

    /// The next frame for stream `sid` (connection frames handled, other streams skipped).
    fn next_stream_frame(&mut self, sid: u32) -> Result<Frame> {
        if let Some(f) = self.pending.pop_front() {
            return Ok(f);
        }
        loop {
            let f = self.read_frame()?;
            let mut w = 0i64;
            if self.handle_conn_frame(&f, &mut w)? {
                self.check_goaway(sid)?;
                continue;
            }
            if f.stream != sid {
                self.credit_other_stream(&f)?;
                continue;
            }
            if f.typ == WINDOW_UPDATE {
                continue;
            }
            if f.typ == RST_STREAM {
                return Err(rst_error(&f));
            }
            return Ok(f);
        }
    }

    /// Reads the response header block of stream `sid`, skipping 1xx responses.
    pub fn read_head(&mut self, sid: u32) -> Result<Head> {
        loop {
            let f = self.next_stream_frame(sid)?;
            if f.typ != HEADERS {
                return Err(stream_error(sid, PROTOCOL_ERROR, ""));
            }
            let (fields, end) = self.header_block(&f)?;
            let status_raw = fields
                .iter()
                .find(|(k, _)| k == ":status")
                .map(|(_, v)| v.clone())
                .ok_or_else(|| {
                    stream_error(
                        sid,
                        PROTOCOL_ERROR,
                        "malformed response from server: missing status pseudo header",
                    )
                })?;
            let status = status_raw.parse::<u16>().map_err(|_| {
                stream_error(
                    sid,
                    PROTOCOL_ERROR,
                    "malformed response from server: malformed non-numeric status pseudo header",
                )
            })?;
            if (100..200).contains(&status) {
                if end {
                    return Err(stream_error(
                        sid,
                        PROTOCOL_ERROR,
                        "1xx informational response with END_STREAM flag",
                    ));
                }
                continue;
            }
            self.stream_ended = end;
            return Ok(Head {
                status,
                status_raw,
                headers: fields
                    .into_iter()
                    .filter(|(k, _)| !k.starts_with(':'))
                    .collect(),
                end_stream: end,
            });
        }
    }

    /// The next DATA payload of stream `sid` (flow control credited); `None` once the
    /// stream ended (trailers, if any, are returned by [`Conn::take_trailers`]).
    pub fn read_data(&mut self, sid: u32) -> Result<Option<Vec<u8>>> {
        loop {
            if self.stream_ended {
                return Ok(None);
            }
            let f = self.next_stream_frame(sid)?;
            match f.typ {
                DATA => {
                    let mut p: &[u8] = &f.payload;
                    if f.flags & PADDED != 0 {
                        let (&n, rest) =
                            p.split_first().ok_or_else(|| conn_error(PROTOCOL_ERROR))?;
                        if usize::from(n) > rest.len() {
                            return Err(conn_error(PROTOCOL_ERROR));
                        }
                        p = rest.get(..rest.len() - usize::from(n)).unwrap_or_default();
                    }
                    let data = p.to_vec();
                    let n = f.payload.len() as u32;
                    let end = f.flags & END_STREAM != 0;
                    if n > 0 {
                        let inc = n.to_be_bytes();
                        let mut out = Vec::new();
                        frame_into(&mut out, WINDOW_UPDATE, 0, 0, &inc);
                        if !end {
                            frame_into(&mut out, WINDOW_UPDATE, 0, sid, &inc);
                        }
                        self.write_all(&out)?;
                    }
                    self.stream_ended = end;
                    if !data.is_empty() {
                        return Ok(Some(data));
                    }
                }
                HEADERS => {
                    let (fields, end) = self.header_block(&f)?;
                    if !end {
                        return Err(conn_error(PROTOCOL_ERROR));
                    }
                    self.trailers = fields;
                    self.stream_ended = true;
                }
                _ => {}
            }
        }
    }

    /// The trailers of the last stream read to its end.
    pub fn take_trailers(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.trailers)
    }

    /// Sends `req` on a new stream and reads the whole response.
    pub fn request(&mut self, req: &Request) -> Result<Response> {
        let sid = self.send_request(req)?;
        let head = self.read_head(sid)?;
        let mut resp = Response {
            status: head.status,
            // Go's transport moves the `Trailer` header into `res.Trailer`.
            headers: head
                .headers
                .into_iter()
                .filter(|(k, _)| k != "trailer")
                .collect(),
            ..Response::default()
        };
        while let Some(d) = self.read_data(sid)? {
            resp.body.extend_from_slice(&d);
        }
        resp.trailers = self.take_trailers();
        Ok(resp)
    }
}

/// A response header block.
#[derive(Debug, Clone)]
pub struct Head {
    pub status: u16,
    /// The `:status` value as sent.
    pub status_raw: String,
    /// Regular fields (lower-case names), in order.
    pub headers: Vec<(String, String)>,
    /// END_STREAM was set on the header block (no body).
    pub end_stream: bool,
}

fn rst_error(f: &Frame) -> Error {
    let code = f
        .payload
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_be_bytes)
        .unwrap_or(0);
    let sid = f.stream;
    Error::Go(format!(
        "stream error: stream ID {sid}; {}; received from peer",
        code_name(code)
    ))
}

fn window_increment(p: &[u8]) -> Result<u32> {
    let b: [u8; 4] = p
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| conn_error(FRAME_SIZE_ERROR))?;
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
        // grpc-go's ALPN enforcement.
        return Err(Error::Go(
            "credentials: cannot check peer: missing selected ALPN property".into(),
        ));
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

/// Splits a gRPC response body into messages. A compressed message (flag 1) is gzip, the
/// only compressor grpc-go has registered here; a body cut inside a message is grpc-go's
/// `unexpected EOF`.
pub fn grpc_unframe(mut body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let h: [u8; 5] = body
            .get(..5)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Go("unexpected EOF".into()))?;
        let n = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
        let m = body
            .get(5..5 + n)
            .ok_or_else(|| Error::Go("unexpected EOF".into()))?;
        match h[0] {
            0 => out.push(m.to_vec()),
            1 => out.push(gunzip(m).ok_or_else(|| {
                Error::Go(
                    "grpc: failed to decompress the received message: gzip: invalid header".into(),
                )
            })?),
            f => {
                return Err(Error::Go(format!(
                    "grpc: received unexpected payload format {f}"
                )));
            }
        }
        body = body.get(5 + n..).unwrap_or_default();
    }
    Ok(out)
}

/// A gzip member's data (RFC 1952 header, raw deflate, trailer not checked).
fn gunzip(b: &[u8]) -> Option<Vec<u8>> {
    if b.get(..3)? != [0x1f, 0x8b, 8] {
        return None;
    }
    let flg = *b.get(3)?;
    let mut i = 10usize;
    if flg & 4 != 0 {
        let xlen = usize::from(u16::from_le_bytes([*b.get(10)?, *b.get(11)?]));
        i = 12 + xlen;
    }
    for bit in [8u8, 16] {
        if flg & bit != 0 {
            i += b.get(i..)?.iter().position(|&c| c == 0)? + 1;
        }
    }
    if flg & 2 != 0 {
        i += 2;
    }
    miniz_oxide::inflate::decompress_to_vec(b.get(i..)?).ok()
}
