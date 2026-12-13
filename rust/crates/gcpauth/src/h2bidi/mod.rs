//! A minimal gRPC client for bidirectional streams over HTTP/2 (h2c or an established TLS
//! connection), for the local Google services the transports talk to while setting up a
//! connection: the S2A service (`s2a.proto.v2.S2AService/SetUpSession`), the ALTS
//! handshaker service (`grpc.gcp.HandshakerService/DoHandshake`). gohttp's HTTP/2 client
//! sends a request body at once; these services need messages sent one after the other on
//! one stream, each after the previous answer.
//!
//! Errors are grpc-go's texts (`rpc error: code = Unavailable desc = ...`).

mod hpack;
mod hpack_tables;

use std::io::{Read, Write};

use hpack::Decoder;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const CONTINUATION: u8 = 0x9;
const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY: u8 = 0x20;
const ACK: u8 = 0x1;
const MAX_FRAME: usize = 16_384;

/// gRPC status code names as grpc-go prints them (`codes.Code.String`).
pub fn grpc_code_name(c: u32) -> String {
    let n = match c {
        0 => "OK",
        1 => "Canceled",
        2 => "Unknown",
        3 => "InvalidArgument",
        4 => "DeadlineExceeded",
        5 => "NotFound",
        6 => "AlreadyExists",
        7 => "PermissionDenied",
        8 => "ResourceExhausted",
        9 => "FailedPrecondition",
        10 => "Aborted",
        11 => "OutOfRange",
        12 => "Unimplemented",
        13 => "Internal",
        14 => "Unavailable",
        15 => "DataLoss",
        16 => "Unauthenticated",
        _ => return format!("Code({c})"),
    };
    n.into()
}

/// `status.Error(code, desc).Error()`.
pub fn rpc_error(code: u32, desc: &str) -> String {
    format!("rpc error: code = {} desc = {desc}", grpc_code_name(code))
}

/// grpc-go's `percentDecode` of `grpc-message`.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b.get(i).copied().unwrap_or(0);
        if c == b'%'
            && let Some(h) = b.get(i + 1..i + 3)
            && let Ok(v) = u8::from_str_radix(&String::from_utf8_lossy(h), 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One HTTP/2 connection carrying one gRPC stream at a time.
pub struct Channel<S: Read + Write> {
    sock: S,
    authority: String,
    scheme: &'static str,
    decoder: Decoder,
    next_stream: u32,
    sid: u32,
    conn_window: i64,
    stream_window: i64,
    peer_initial_window: i64,
    peer_max_frame: usize,
    /// Received DATA of the current stream not yet split into messages.
    data: Vec<u8>,
    ended: bool,
    status: Option<(u32, String)>,
    header_block: Vec<u8>,
    header_sid: u32,
    header_end_stream: bool,
}

/// How the transport failed: the connection (grpc-go's `connection error: desc = "..."`
/// prefix applies) or the stream.
fn unavailable(e: &std::io::Error) -> String {
    rpc_error(
        14,
        &format!("error reading from server: {}", gonet_io_text(e)),
    )
}

fn gonet_io_text(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        "EOF".into()
    } else {
        e.to_string()
    }
}

impl<S: Read + Write> Channel<S> {
    /// Starts HTTP/2 on `sock` (client preface and SETTINGS). `authority` is the `:authority`
    /// (grpc-go: the target address); `tls` selects the `https` scheme.
    pub fn new(sock: S, authority: &str, tls: bool) -> Result<Channel<S>, String> {
        let mut c = Channel {
            sock,
            authority: authority.into(),
            scheme: if tls { "https" } else { "http" },
            decoder: Decoder::default(),
            next_stream: 1,
            sid: 0,
            conn_window: 65_535,
            stream_window: 65_535,
            peer_initial_window: 65_535,
            peer_max_frame: MAX_FRAME,
            data: Vec::new(),
            ended: false,
            status: None,
            header_block: Vec::new(),
            header_sid: 0,
            header_end_stream: false,
        };
        let mut out = PREFACE.to_vec();
        let mut settings = Vec::new();
        // grpc-go: SETTINGS_MAX_HEADER_LIST_SIZE is not sent; no push.
        for (id, v) in [(0x2u16, 0u32), (0x4, 4 << 20)] {
            settings.extend_from_slice(&id.to_be_bytes());
            settings.extend_from_slice(&v.to_be_bytes());
        }
        frame(&mut out, SETTINGS, 0, 0, &settings);
        frame(
            &mut out,
            WINDOW_UPDATE,
            0,
            0,
            &((4u32 << 20) - 65_535).to_be_bytes(),
        );
        c.sock
            .write_all(&out)
            .and_then(|_| c.sock.flush())
            .map_err(|e| {
                rpc_error(
                    14,
                    &format!(
                        "connection error: desc = \"transport: failed to write client preface: {e}\""
                    ),
                )
            })?;
        Ok(c)
    }

    /// The socket.
    pub fn get_ref(&self) -> &S {
        &self.sock
    }

    /// Opens a stream for `path` (`/package.Service/Method`) with extra request metadata.
    pub fn start(&mut self, path: &str, metadata: &[(String, String)]) -> Result<(), String> {
        self.sid = self.next_stream;
        self.next_stream += 2;
        self.stream_window = self.peer_initial_window;
        self.data.clear();
        self.ended = false;
        self.status = None;
        let mut fields = vec![
            (":method".to_string(), "POST".to_string()),
            (":scheme".to_string(), self.scheme.to_string()),
            (":path".to_string(), path.to_string()),
            (":authority".to_string(), self.authority.clone()),
            ("content-type".to_string(), "application/grpc".to_string()),
            ("user-agent".to_string(), "grpc-go/1.84.0".to_string()),
            ("te".to_string(), "trailers".to_string()),
        ];
        fields.extend(metadata.iter().cloned());
        let block = hpack::encode(&fields);
        let mut out = Vec::new();
        let mut chunks = block.chunks(self.peer_max_frame).peekable();
        let mut first = true;
        if block.is_empty() {
            frame(&mut out, HEADERS, END_HEADERS, self.sid, &[]);
        }
        while let Some(ch) = chunks.next() {
            let last = chunks.peek().is_none();
            let flags = if last { END_HEADERS } else { 0 };
            let t = if first { HEADERS } else { CONTINUATION };
            frame(&mut out, t, flags, self.sid, ch);
            first = false;
        }
        self.write(&out)
    }

    fn write(&mut self, b: &[u8]) -> Result<(), String> {
        self.sock
            .write_all(b)
            .and_then(|_| self.sock.flush())
            .map_err(|e| rpc_error(14, &format!("connection error: desc = \"transport: {e}\"")))
    }

    /// Sends one message (length-prefixed, uncompressed).
    pub fn send(&mut self, msg: &[u8]) -> Result<(), String> {
        let mut m = Vec::with_capacity(msg.len() + 5);
        m.push(0);
        m.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        m.extend_from_slice(msg);
        let mut rest = m.as_slice();
        while !rest.is_empty() {
            while self.conn_window <= 0 || self.stream_window <= 0 {
                if self.status.is_some() || self.ended {
                    return Err(self.stream_end_error());
                }
                self.read_frame()?;
            }
            let n = rest
                .len()
                .min(self.peer_max_frame)
                .min(self.conn_window as usize)
                .min(self.stream_window as usize);
            let (now, later) = rest.split_at(n);
            let mut out = Vec::new();
            frame(&mut out, DATA, 0, self.sid, now);
            self.write(&out)?;
            self.conn_window -= n as i64;
            self.stream_window -= n as i64;
            rest = later;
        }
        Ok(())
    }

    /// `CloseSend`: ends the client's half of the stream.
    pub fn close_send(&mut self) -> Result<(), String> {
        let mut out = Vec::new();
        frame(&mut out, DATA, END_STREAM, self.sid, &[]);
        self.write(&out)
    }

    fn stream_end_error(&self) -> String {
        match &self.status {
            Some((0, _)) | None => "EOF".into(),
            Some((c, m)) => rpc_error(*c, m),
        }
    }

    /// The next message of the stream; `Err("EOF")` at a clean end (grpc-go's `io.EOF`), the
    /// status error otherwise.
    pub fn recv(&mut self) -> Result<Vec<u8>, String> {
        loop {
            if self.data.len() >= 5 {
                let n = u32::from_be_bytes([
                    self.data.get(1).copied().unwrap_or(0),
                    self.data.get(2).copied().unwrap_or(0),
                    self.data.get(3).copied().unwrap_or(0),
                    self.data.get(4).copied().unwrap_or(0),
                ]) as usize;
                if self.data.len() >= 5 + n {
                    let flag = self.data.first().copied().unwrap_or(0);
                    let msg = self.data.get(5..5 + n).unwrap_or_default().to_vec();
                    self.data.drain(..5 + n);
                    if flag != 0 {
                        return Err(rpc_error(
                            13,
                            "grpc: compressed flag set with identity or empty encoding",
                        ));
                    }
                    return Ok(msg);
                }
            }
            if self.ended || self.status.is_some() {
                if !self.data.is_empty() && self.status.as_ref().is_none_or(|s| s.0 == 0) {
                    return Err(rpc_error(13, "unexpected EOF"));
                }
                return Err(self.stream_end_error());
            }
            self.read_frame()?;
        }
    }

    fn read_exact(&mut self, b: &mut [u8]) -> Result<(), String> {
        self.sock.read_exact(b).map_err(|e| unavailable(&e))
    }

    fn read_frame(&mut self) -> Result<(), String> {
        let mut h = [0u8; 9];
        self.read_exact(&mut h)?;
        let len = (usize::from(h[0]) << 16) | (usize::from(h[1]) << 8) | usize::from(h[2]);
        let (t, flags) = (h[3], h[4]);
        let sid = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
        let mut p = vec![0u8; len];
        self.read_exact(&mut p)?;
        match t {
            SETTINGS => {
                if flags & ACK == 0 {
                    for s in p.chunks_exact(6) {
                        let id = (be32(s, 0) >> 16) as u16;
                        let v = be32(s, 2);
                        match id {
                            0x4 => {
                                let d = i64::from(v) - self.peer_initial_window;
                                self.peer_initial_window = i64::from(v);
                                self.stream_window += d;
                            }
                            0x5 => self.peer_max_frame = (v as usize).max(MAX_FRAME),
                            _ => {}
                        }
                    }
                    let mut out = Vec::new();
                    frame(&mut out, SETTINGS, ACK, 0, &[]);
                    self.write(&out)?;
                }
            }
            PING => {
                if flags & ACK == 0 {
                    let mut out = Vec::new();
                    frame(&mut out, PING, ACK, 0, &p);
                    self.write(&out)?;
                }
            }
            WINDOW_UPDATE => {
                let inc = p
                    .get(..4)
                    .map(|b| i64::from(be32(b, 0) & 0x7fff_ffff))
                    .unwrap_or(0);
                if sid == 0 {
                    self.conn_window += inc;
                } else if sid == self.sid {
                    self.stream_window += inc;
                }
            }
            GOAWAY => {
                let code = be32(&p, 4);
                let last = p.get(..4).map(|b| be32(b, 0) & 0x7fff_ffff).unwrap_or(0);
                if self.sid > last || code != 0 {
                    return Err(rpc_error(
                        14,
                        &format!(
                            "the connection is draining due to GOAWAY, debug data: \"{}\"",
                            String::from_utf8_lossy(p.get(8..).unwrap_or_default())
                        ),
                    ));
                }
            }
            RST_STREAM if sid == self.sid => {
                let code = p.get(..4).map(|b| be32(b, 0)).unwrap_or(0);
                let c = match code {
                    0x7 => 14,
                    0x8 => 1,
                    0xb => 8,
                    0xc => 7,
                    _ => 13,
                };
                self.status = Some((
                    c,
                    format!(
                        "stream terminated by RST_STREAM with error code: {}",
                        crate::h2bidi::h2_code_name(code)
                    ),
                ));
            }
            DATA if sid == self.sid => {
                let body = strip_padding(&p, flags)?;
                self.data.extend_from_slice(body);
                if flags & END_STREAM != 0 {
                    self.ended = true;
                }
                if !p.is_empty() {
                    let mut out = Vec::new();
                    let inc = (p.len() as u32).to_be_bytes();
                    frame(&mut out, WINDOW_UPDATE, 0, 0, &inc);
                    frame(&mut out, WINDOW_UPDATE, 0, self.sid, &inc);
                    self.write(&out)?;
                }
            }
            DATA => {
                if !p.is_empty() {
                    let mut out = Vec::new();
                    frame(
                        &mut out,
                        WINDOW_UPDATE,
                        0,
                        0,
                        &(p.len() as u32).to_be_bytes(),
                    );
                    self.write(&out)?;
                }
            }
            HEADERS => {
                let mut body = strip_padding(&p, flags)?;
                if flags & PRIORITY != 0 {
                    body = body.get(5..).unwrap_or_default();
                }
                self.header_block = body.to_vec();
                self.header_sid = sid;
                self.header_end_stream = flags & END_STREAM != 0;
                if flags & END_HEADERS != 0 {
                    self.finish_headers()?;
                }
            }
            CONTINUATION => {
                self.header_block.extend_from_slice(&p);
                if flags & END_HEADERS != 0 {
                    self.finish_headers()?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn finish_headers(&mut self) -> Result<(), String> {
        let block = std::mem::take(&mut self.header_block);
        let fields = self.decoder.decode(&block).map_err(|e| {
            rpc_error(
                13,
                &format!("connection error: desc = \"transport: {}\"", e.0),
            )
        })?;
        if self.header_sid != self.sid {
            return Ok(());
        }
        let get = |n: &str| {
            fields
                .iter()
                .find(|(k, _)| k.as_slice() == n.as_bytes())
                .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        };
        if let Some(st) = get(":status")
            && st != "200"
        {
            // grpc-go: an HTTP status other than 200 maps to a gRPC code.
            let code = match st.as_str() {
                "400" => 13,
                "401" => 16,
                "403" => 7,
                "404" => 12,
                "429" | "502" | "503" | "504" => 14,
                _ => 2,
            };
            let ct = get("content-type").unwrap_or_default();
            self.status = Some((
                code,
                format!(
                    "unexpected HTTP status code received from server: {st} ({}); transport: received unexpected content-type \"{ct}\"",
                    http_status_text(&st)
                ),
            ));
            return Ok(());
        }
        if let Some(code) = get("grpc-status") {
            let code = code.parse::<u32>().unwrap_or(2);
            let msg = percent_decode(&get("grpc-message").unwrap_or_default());
            self.status = Some((code, msg));
        } else if self.header_end_stream {
            self.status = Some((
                13,
                "server closed the stream without sending trailers".into(),
            ));
        }
        if self.header_end_stream {
            self.ended = true;
        }
        Ok(())
    }
}

fn http_status_text(s: &str) -> &'static str {
    match s {
        "400" => "Bad Request",
        "401" => "Unauthorized",
        "403" => "Forbidden",
        "404" => "Not Found",
        "429" => "Too Many Requests",
        "500" => "Internal Server Error",
        "502" => "Bad Gateway",
        "503" => "Service Unavailable",
        "504" => "Gateway Timeout",
        _ => "",
    }
}

/// HTTP/2 error code names (`http2.ErrCode.String`).
pub fn h2_code_name(code: u32) -> String {
    let n = match code {
        0x0 => "NO_ERROR",
        0x1 => "PROTOCOL_ERROR",
        0x2 => "INTERNAL_ERROR",
        0x3 => "FLOW_CONTROL_ERROR",
        0x4 => "SETTINGS_TIMEOUT",
        0x5 => "STREAM_CLOSED",
        0x6 => "FRAME_SIZE_ERROR",
        0x7 => "REFUSED_STREAM",
        0x8 => "CANCEL",
        0x9 => "COMPRESSION_ERROR",
        0xa => "CONNECT_ERROR",
        0xb => "ENHANCE_YOUR_CALM",
        0xc => "INADEQUATE_SECURITY",
        0xd => "HTTP_1_1_REQUIRED",
        c => return format!("unknown error code 0x{c:x}"),
    };
    n.into()
}

/// The big-endian u32 at `at` (missing bytes read as zero).
fn be32(b: &[u8], at: usize) -> u32 {
    let mut x = [0u8; 4];
    for (i, v) in x.iter_mut().enumerate() {
        *v = b.get(at + i).copied().unwrap_or(0);
    }
    u32::from_be_bytes(x)
}

fn strip_padding(p: &[u8], flags: u8) -> Result<&[u8], String> {
    if flags & PADDED == 0 {
        return Ok(p);
    }
    let pad = usize::from(p.first().copied().unwrap_or(0));
    p.get(1..p.len().saturating_sub(pad))
        .ok_or_else(|| rpc_error(13, "connection error: desc = \"transport: pad too large\""))
}

fn frame(out: &mut Vec<u8>, t: u8, flags: u8, sid: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.push(t);
    out.push(flags);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(payload);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn texts_as_grpc_go() {
        assert_eq!(rpc_error(14, "x"), "rpc error: code = Unavailable desc = x");
        assert_eq!(grpc_code_name(99), "Code(99)");
        assert_eq!(percent_decode("a%20b%zz"), "a b%zz");
    }
}
