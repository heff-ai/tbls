//! Go's `net/http` client side (Go 1.27.3) for HTTP/1.1: `http.Client` (redirects, timeouts,
//! `*url.Error` texts), `http.Transport` (`ProxyFromEnvironment`, CONNECT tunnels, TLS,
//! keep-alive pool, transparent gzip) and response parsing (`ReadResponse`, `readTransfer`,
//! chunked bodies), with Go's error texts.
//!
//! Differences from Go's `DefaultTransport`, all invisible in what tbls reads: HTTP/2 is
//! not spoken (ALPN offers only `http/1.1`, so servers answer in HTTP/1.1, where Go would
//! use HTTP/2 with servers that offer it).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::h2;
use crate::proxy::{Config as ProxyConfig, env_proxy_func};
use crate::tls::{self, Socket, go_error_of, io_err, net_op_error};
use crate::url::goquote::{go_quote, go_quote_bytes};
use crate::url::{self, Url};
use crate::{Error, Result};

/// `User-Agent` Go sends by default.
pub const DEFAULT_USER_AGENT: &str = "Go-http-client/1.1";

fn is_token_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// `textproto.CanonicalMIMEHeaderKey`.
pub fn canonical_header_key(s: &str) -> String {
    let b = s.as_bytes();
    let mut upper = true;
    for &c in b {
        if !is_token_byte(c) {
            return s.to_string();
        }
        let _ = upper;
        upper = c == b'-';
    }
    let mut out = Vec::with_capacity(b.len());
    upper = true;
    for &c in b {
        let c = if upper && c.is_ascii_lowercase() {
            c - 32
        } else if !upper && c.is_ascii_uppercase() {
            c + 32
        } else {
            c
        };
        out.push(c);
        upper = c == b'-';
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// `http.Header` (keys kept canonical; values in order).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    entries: Vec<(String, Vec<String>)>,
}

impl Header {
    /// An empty header.
    pub fn new() -> Header {
        Header::default()
    }

    fn find(&self, key: &str) -> Option<usize> {
        self.entries.iter().position(|(k, _)| k == key)
    }

    /// `Header.Add`.
    pub fn add(&mut self, key: &str, value: &str) {
        self.add_raw(canonical_header_key(key), value.to_string());
    }

    fn add_raw(&mut self, key: String, value: String) {
        match self.find(&key) {
            Some(i) => {
                if let Some((_, v)) = self.entries.get_mut(i) {
                    v.push(value);
                }
            }
            None => self.entries.push((key, vec![value])),
        }
    }

    /// `Header.Set`.
    pub fn set(&mut self, key: &str, value: &str) {
        let key = canonical_header_key(key);
        match self.find(&key) {
            Some(i) => {
                if let Some((_, v)) = self.entries.get_mut(i) {
                    *v = vec![value.to_string()];
                }
            }
            None => self.entries.push((key, vec![value.to_string()])),
        }
    }

    /// `Header.Get` ("" when absent).
    pub fn get(&self, key: &str) -> &str {
        let key = canonical_header_key(key);
        self.find(&key)
            .and_then(|i| self.entries.get(i))
            .and_then(|(_, v)| v.first())
            .map_or("", String::as_str)
    }

    /// `Header.Values`.
    pub fn values(&self, key: &str) -> &[String] {
        let key = canonical_header_key(key);
        self.find(&key)
            .and_then(|i| self.entries.get(i))
            .map_or(&[], |(_, v)| v.as_slice())
    }

    /// Whether the key is present (`_, ok := h[key]`, key canonicalized).
    pub fn has(&self, key: &str) -> bool {
        self.find(&canonical_header_key(key)).is_some()
    }

    /// `Header.Del`.
    pub fn del(&mut self, key: &str) {
        let key = canonical_header_key(key);
        self.entries.retain(|(k, _)| *k != key);
    }

    /// Entries (key, values), in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_slice()))
    }

    /// `Header.writeSubset`: keys sorted, newlines to spaces, values trimmed.
    fn write_subset(&self, out: &mut Vec<u8>, exclude: &[&str]) {
        let mut keys: Vec<&(String, Vec<String>)> = self
            .entries
            .iter()
            .filter(|(k, _)| !exclude.contains(&k.as_str()))
            .collect();
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        for (k, vs) in keys {
            for v in vs {
                let v = v.replace(['\n', '\r'], " ");
                let v = v.trim_matches(|c| c == ' ' || c == '\t');
                out.extend_from_slice(k.as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(v.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
    }
}

/// `validMethod`.
fn valid_method(m: &str) -> bool {
    !m.is_empty() && m.bytes().all(is_token_byte)
}

/// An `http.Request` for the client.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub url: Url,
    pub header: Header,
    /// The body (`None`: no body).
    pub body: Option<Vec<u8>>,
    /// `Host` (header override; "" = from the URL).
    pub host: String,
    /// `Close`.
    pub close: bool,
}

/// `removeEmptyPort`.
fn remove_empty_port(host: &str) -> String {
    if has_port(host) {
        return host.strip_suffix(':').unwrap_or(host).to_string();
    }
    host.to_string()
}

fn has_port(s: &str) -> bool {
    match (s.rfind(':'), s.rfind(']')) {
        (Some(c), Some(b)) => c > b,
        (Some(_), None) => true,
        _ => false,
    }
}

impl Request {
    /// `http.NewRequest(method, url, body)`.
    pub fn new(method: &str, url_str: &str, body: Option<Vec<u8>>) -> Result<Request> {
        let method = if method.is_empty() { "GET" } else { method };
        if !valid_method(method) {
            return Err(Error::Go(format!(
                "net/http: invalid method {}",
                go_quote(method)?
            )));
        }
        let mut u = url::parse(url_str)?;
        u.host = remove_empty_port(&u.host);
        let host = u.host.clone();
        Ok(Request {
            method: method.to_string(),
            url: u,
            header: Header::new(),
            body: body.filter(|b| !b.is_empty()),
            host,
            close: false,
        })
    }

    fn outgoing_length(&self) -> i64 {
        self.body.as_ref().map_or(0, |b| b.len() as i64)
    }
}

/// `http.Transport.Proxy`.
#[derive(Debug, Clone, Default)]
pub enum Proxy {
    /// `http.ProxyFromEnvironment` (`DefaultTransport`).
    #[default]
    FromEnvironment,
    /// No proxy (`Proxy: nil`).
    None,
    /// `http.ProxyURL(u)`.
    Url(String),
    /// A fixed `httpproxy.Config` (tests).
    Config(ProxyConfig),
}

type Pool = Arc<Mutex<HashMap<String, Vec<(PConn, Instant)>>>>;

type H2Pool = Arc<Mutex<HashMap<String, Vec<(H2Conn, Instant)>>>>;

static UNSOLICITED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `persistConn.readLoopPeekFailLocked`: bytes waiting on a connection that goes idle are
/// logged with the standard logger (`log.Printf`, `LstdFlags`: local date and time) unless
/// they start an `HTTP/1.x 408` answer (closed silently). The peek succeeded, so `err=<nil>`;
/// Go's 4096-byte read buffer bounds what it can show.
fn log_unsolicited(buf: &[u8]) {
    let buf = buf.get(..4096).unwrap_or(buf);
    if buf.len() >= 12 && buf.starts_with(b"HTTP/1.") && buf.get(9..12) == Some(b"408") {
        return;
    }
    let Ok(q) = go_quote_bytes(buf) else { return };
    let (secs, _) = crate::gotime::now();
    let t = secs + i64::from(crate::gotime::local_offset(secs).unwrap_or(0));
    let (y, m, d) = crate::gotime::civil_from_days(t.div_euclid(86_400));
    let r = t.rem_euclid(86_400);
    let line = format!(
        "{y:04}/{m:02}/{d:02} {:02}:{:02}:{:02} Unsolicited response received on idle HTTP channel starting with {q}; err=<nil>\n",
        r / 3600,
        r % 3600 / 60,
        r % 60
    );
    gostdio::print(gostdio::Stream::Stderr, line.as_bytes());
}

/// Whether, in this process, an HTTP/1.x connection went idle with bytes already waiting
/// after its response: Go's `persistConn.readLoop` then writes `Unsolicited response
/// received on idle HTTP channel starting with ...` to the standard logger (stderr), as
/// [`log_unsolicited`] does.
pub fn unsolicited_response_seen() -> bool {
    UNSOLICITED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The idle-connection pools (HTTP/1.1 and HTTP/2) of a [`Transport`], shared by its
/// clones (opaque).
#[derive(Debug, Clone, Default)]
pub struct ConnPool(Pool, H2Pool);

/// `http.Transport`, defaults as `http.DefaultTransport`.
#[derive(Debug, Clone)]
pub struct Transport {
    pub tls_client_config: Option<tls::Config>,
    pub proxy: Proxy,
    pub disable_compression: bool,
    pub disable_keep_alives: bool,
    /// `net.Dialer.Timeout` (DefaultTransport: 30s).
    pub dial_timeout: Option<Duration>,
    /// `TLSHandshakeTimeout` (DefaultTransport: 10s).
    pub tls_handshake_timeout: Option<Duration>,
    /// `ResponseHeaderTimeout` (DefaultTransport: none; `Some(0)` is none).
    pub response_header_timeout: Option<Duration>,
    /// `IdleConnTimeout` (DefaultTransport: 90s).
    pub idle_conn_timeout: Option<Duration>,
    /// `MaxIdleConnsPerHost` (default 2).
    pub max_idle_conns_per_host: usize,
    /// `ProxyConnectHeader`.
    pub proxy_connect_header: Header,
    /// Idle keep-alive connections (shared by clones; `ConnPool::default()` for a new one).
    pub pool: ConnPool,
    /// `ForceAttemptHTTP2` (DefaultTransport: true). HTTP/2 is enabled (ALPN offers `h2`,
    /// `http/1.1`; servers that pick `h2` are spoken to in HTTP/2) unless `tls_client_config`
    /// is set and this is false (Go's `Transport.protocols`; such a transport offers only the
    /// config's `next_protos`). `GODEBUG=http2client=0` is ignored (D6).
    pub force_attempt_http2: bool,
    /// The Go transport sets `DialContext` (or `Dial`): only the HTTP/2 decision reads it
    /// (with `force_attempt_http2` false, a custom dialer disables HTTP/2 as a TLS config
    /// does). DefaultTransport: false.
    pub custom_dial: bool,
    /// `ExpectContinueTimeout`: how long a request with `Expect: 100-continue` and a body
    /// waits for `100 Continue` before sending the body (`None` or zero: no wait).
    /// DefaultTransport: 1 s.
    pub expect_continue_timeout: Option<Duration>,
}

impl Default for Transport {
    fn default() -> Transport {
        Transport {
            tls_client_config: None,
            proxy: Proxy::FromEnvironment,
            disable_compression: false,
            disable_keep_alives: false,
            dial_timeout: Some(Duration::from_secs(30)),
            tls_handshake_timeout: Some(Duration::from_secs(10)),
            response_header_timeout: None,
            idle_conn_timeout: Some(Duration::from_secs(90)),
            max_idle_conns_per_host: 2,
            proxy_connect_header: Header::new(),
            pool: ConnPool::default(),
            force_attempt_http2: true,
            custom_dial: false,
            expect_continue_timeout: Some(Duration::from_secs(1)),
        }
    }
}

/// `http.Client`.
#[derive(Debug, Clone, Default)]
pub struct Client {
    pub transport: Transport,
    /// `Client.Timeout`.
    pub timeout: Option<Duration>,
}

/// A connection: plain TCP or TLS (possibly through a TLS proxy).
type BoxSock = Box<dyn Socket + Send>;

impl<S: Socket + Send> Socket for tls::Conn<S> {
    fn addrs(&self) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
        self.get_ref().addrs()
    }
    fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.get_ref().set_read_timeout(t)
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.get_ref().set_write_timeout(t)
    }
}

/// A persistent connection with its read buffer.
struct PConn {
    sock: BoxSock,
    buf: Vec<u8>,
    pos: usize,
    reused: bool,
    key: String,
    /// `persistConn.readLimit`: bytes the connection may still read while a response head
    /// is parsed (`MaxResponseHeaderBytes`); `None` outside a response head.
    read_limit: Option<usize>,
}

/// `Transport.MaxResponseHeaderBytes`' default (`10 << 20`).
const MAX_RESPONSE_HEADER_BYTES: usize = 10 << 20;

impl std::fmt::Debug for PConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PConn").field("key", &self.key).finish()
    }
}

/// Why a read from the connection failed: EOF, or an I/O error with its Go text.
#[derive(Debug, Clone)]
enum RErr {
    Eof,
    Go(Error),
}

impl PConn {
    fn buffered(&self) -> &[u8] {
        self.buf.get(self.pos..).unwrap_or_default()
    }

    /// Reads more bytes into the buffer: `Ok(0)` at EOF.
    fn fill(&mut self) -> std::result::Result<usize, RErr> {
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        let mut chunk = [0u8; 4096];
        // persistConn.Read: a read limit that is used up ends the read.
        let want = match self.read_limit {
            Some(0) => {
                return Err(RErr::Go(Error::Go(format!(
                    "read limit of {MAX_RESPONSE_HEADER_BYTES} bytes exhausted"
                ))));
            }
            Some(n) => n.min(chunk.len()),
            None => chunk.len(),
        };
        loop {
            match self.sock.read(chunk.get_mut(..want).unwrap_or_default()) {
                Ok(0) => return Ok(0),
                Ok(n) => {
                    self.buf
                        .extend_from_slice(chunk.get(..n).unwrap_or_default());
                    if let Some(l) = self.read_limit.as_mut() {
                        *l = l.saturating_sub(n);
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(RErr::Go(sock_read_error(&*self.sock, &e))),
            }
        }
    }

    /// `bufio.Reader.ReadLine` as textproto uses it: a line without `\n`/`\r\n`; at EOF a
    /// partial line is returned first, then `Eof`.
    fn read_line(&mut self) -> std::result::Result<Vec<u8>, RErr> {
        // Bytes already searched for the line end (a long line is scanned once).
        let mut from = 0usize;
        loop {
            if let Some(i) = self
                .buffered()
                .get(from..)
                .and_then(|b| b.iter().position(|&c| c == b'\n'))
                .map(|i| i + from)
            {
                let mut line = self.buffered().get(..i).unwrap_or_default().to_vec();
                self.pos += i + 1;
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(line);
            }
            from = self.buffered().len();
            if self.fill()? == 0 {
                if self.buffered().is_empty() {
                    return Err(RErr::Eof);
                }
                let line = self.buffered().to_vec();
                self.pos = self.buf.len();
                return Ok(line);
            }
        }
    }

    fn peek_byte(&mut self) -> std::result::Result<Option<u8>, RErr> {
        if self.buffered().is_empty() && self.fill()? == 0 {
            return Ok(None);
        }
        Ok(self.buffered().first().copied())
    }

    /// Reads up to `n` bytes (`Ok(empty)` at EOF).
    fn read_some(&mut self, n: usize) -> std::result::Result<Vec<u8>, RErr> {
        if self.buffered().is_empty() && self.fill()? == 0 {
            return Ok(Vec::new());
        }
        let take = n.min(self.buffered().len());
        let out = self.buffered().get(..take).unwrap_or_default().to_vec();
        self.pos += take;
        Ok(out)
    }
}

/// Go's text for a failed socket read (TLS conns carry theirs).
fn sock_read_error(sock: &(dyn Socket + Send), e: &io::Error) -> Error {
    if e.get_ref().is_some_and(|x| x.is::<tls::GoIoError>()) {
        return go_error_of(e);
    }
    net_op_error(sock, "read", e)
}

/// Converts an `RErr` while reading a response: EOF becomes `io.ErrUnexpectedEOF`.
fn unexpected(e: RErr) -> Error {
    match e {
        RErr::Eof => Error::Go("unexpected EOF".into()),
        RErr::Go(e) => e,
    }
}

/// A response body (`resp.Body`).
pub struct Body {
    inner: BodyInner,
    /// Gunzipped contents, once decoded (transparent gzip).
    gz: Option<GzState>,
    deadline: Option<Instant>,
    pool: Option<(Pool, usize, Option<Duration>)>,
    h2pool: Option<H2Pool>,
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Body").finish_non_exhaustive()
    }
}

enum GzState {
    Pending,
    /// Decoded bytes, read position, and the error Go's reader hits after them.
    Ready(Vec<u8>, usize, Option<Error>),
}

enum Framing {
    Empty,
    Length(u64),
    Chunked(ChunkState),
    UntilClose,
}

struct ChunkState {
    /// Bytes left in the current chunk; `None` before the first chunk header.
    n: u64,
    check_end: bool,
    done: bool,
    excess: i64,
}

struct BodyInner {
    conn: Option<PConn>,
    framing: Framing,
    close: bool,
    err: Option<Error>,
    eof: bool,
    /// An HTTP/2 response stream (instead of `conn`/`framing`).
    h2: Option<H2Stream>,
}

/// The body of an HTTP/2 response: DATA frames of stream `sid` on `conn`.
struct H2Stream {
    conn: Option<H2Conn>,
    sid: u32,
    key: String,
    buf: Vec<u8>,
    pos: usize,
    /// Content-Length bytes still allowed (`None`: no Content-Length).
    remain: Option<u64>,
    /// END_STREAM came with the headers although Content-Length > 0 (`missingBody`).
    missing: bool,
    /// More DATA than Content-Length arrived: once the allowed bytes are read, the body
    /// fails with Go's `truncated` error.
    truncated: bool,
}

type H2Conn = h2::Conn<BoxSock>;

impl H2Stream {
    fn read(&mut self, out: &mut [u8]) -> std::result::Result<usize, Error> {
        if self.missing {
            return Err(Error::Go("unexpected EOF".into()));
        }
        loop {
            if self.pos < self.buf.len() {
                let n = copy_into(out, self.buf.get(self.pos..).unwrap_or_default())?;
                self.pos += n;
                return Ok(n);
            }
            if self.truncated {
                self.conn = None;
                return Err(Error::Go(
                    "net/http: server replied with more than declared Content-Length; truncated"
                        .into(),
                ));
            }
            let Some(conn) = self.conn.as_mut() else {
                return Ok(0);
            };
            match conn.read_data(self.sid) {
                Ok(Some(mut d)) => {
                    if let Some(r) = &mut self.remain {
                        if (d.len() as u64) > *r {
                            // `transportResponseBody.Read`: the declared bytes, then the
                            // error (the stream is aborted).
                            d.truncate(*r as usize);
                            self.truncated = true;
                        }
                        *r -= d.len() as u64;
                    }
                    self.buf = d;
                    self.pos = 0;
                }
                Ok(None) => return Ok(0),
                Err(Error::Go(t)) => return Err(Error::Go(t)),
                Err(u) => return Err(u),
            }
        }
    }
}

impl BodyInner {
    fn read(&mut self, out: &mut [u8]) -> std::result::Result<usize, Error> {
        if let Some(e) = &self.err {
            return Err(e.clone());
        }
        if self.eof || out.is_empty() {
            return Ok(0);
        }
        let r = self.read_inner(out);
        match r {
            Ok(0) => {
                self.eof = true;
                Ok(0)
            }
            Ok(n) => Ok(n),
            Err(e) => {
                self.err = Some(e.clone());
                Err(e)
            }
        }
    }

    fn read_inner(&mut self, out: &mut [u8]) -> std::result::Result<usize, Error> {
        if let Some(h) = self.h2.as_mut() {
            return h.read(out);
        }
        let Some(conn) = self.conn.as_mut() else {
            return Ok(0);
        };
        match &mut self.framing {
            Framing::Empty => Ok(0),
            Framing::UntilClose => {
                let got = conn.read_some(out.len()).map_err(unexpected)?;
                copy_into(out, &got)
            }
            Framing::Length(left) => {
                if *left == 0 {
                    return Ok(0);
                }
                let want = usize::try_from(*left).unwrap_or(usize::MAX).min(out.len());
                let got = conn.read_some(want).map_err(unexpected)?;
                if got.is_empty() {
                    return Err(Error::Go("unexpected EOF".into()));
                }
                *left -= got.len() as u64;
                copy_into(out, &got)
            }
            Framing::Chunked(st) => read_chunked(conn, st, out),
        }
    }
}

fn copy_into(out: &mut [u8], got: &[u8]) -> std::result::Result<usize, Error> {
    let n = got.len().min(out.len());
    if let (Some(o), Some(g)) = (out.get_mut(..n), got.get(..n)) {
        o.copy_from_slice(g);
    }
    Ok(n)
}

/// `chunkedReader.Read` plus the trailer read of `body.readLocked`.
fn read_chunked(
    conn: &mut PConn,
    st: &mut ChunkState,
    out: &mut [u8],
) -> std::result::Result<usize, Error> {
    if st.done {
        return Ok(0);
    }
    loop {
        if st.check_end {
            let mut two = Vec::new();
            while two.len() < 2 {
                let g = conn.read_some(2 - two.len()).map_err(unexpected)?;
                if g.is_empty() {
                    return Err(Error::Go("unexpected EOF".into()));
                }
                two.extend_from_slice(&g);
            }
            if two != b"\r\n" {
                return Err(Error::Go("malformed chunked encoding".into()));
            }
            st.check_end = false;
        }
        if st.n == 0 {
            // beginChunk
            let line = read_chunk_line(conn)?;
            st.excess += line.len() as i64 + 2;
            let mut l: &[u8] = &line;
            while let [rest @ .., b' ' | b'\t'] = l {
                l = rest;
            }
            let l = match l.iter().position(|&c| c == b';') {
                Some(i) => l.get(..i).unwrap_or_default(),
                None => l,
            };
            let n = parse_hex_uint(l)?;
            st.excess -= 16 + 2 * i64::try_from(n).unwrap_or(i64::MAX / 4);
            st.excess = st.excess.max(0);
            if st.excess > 16 * 1024 {
                return Err(Error::Go(
                    "chunked encoding contains too much non-data".into(),
                ));
            }
            if n == 0 {
                read_trailer(conn)?;
                st.done = true;
                return Ok(0);
            }
            st.n = n;
            continue;
        }
        let want = usize::try_from(st.n).unwrap_or(usize::MAX).min(out.len());
        let got = conn.read_some(want).map_err(unexpected)?;
        if got.is_empty() {
            return Err(Error::Go("unexpected EOF".into()));
        }
        st.n -= got.len() as u64;
        if st.n == 0 {
            st.check_end = true;
        }
        return copy_into(out, &got);
    }
}

fn read_chunk_line(conn: &mut PConn) -> std::result::Result<Vec<u8>, Error> {
    loop {
        if let Some(i) = conn.buffered().iter().position(|&c| c == b'\n') {
            let p = conn.buffered().get(..=i).unwrap_or_default().to_vec();
            conn.pos += i + 1;
            return match p.iter().position(|&c| c == b'\r') {
                None => Err(Error::Go("chunked line ends with bare LF".into())),
                Some(idx) if idx != p.len() - 2 => {
                    Err(Error::Go("invalid CR in chunked line".into()))
                }
                Some(_) => {
                    let line = p.get(..p.len() - 2).unwrap_or_default().to_vec();
                    if line.len() >= 4096 {
                        return Err(Error::Go("header line too long".into()));
                    }
                    Ok(line)
                }
            };
        }
        if conn.buffered().len() >= 4096 {
            return Err(Error::Go("header line too long".into()));
        }
        if conn.fill().map_err(unexpected)? == 0 {
            return Err(Error::Go("unexpected EOF".into()));
        }
    }
}

fn parse_hex_uint(v: &[u8]) -> std::result::Result<u64, Error> {
    if v.is_empty() {
        return Err(Error::Go("empty hex number for chunk length".into()));
    }
    let mut n: u64 = 0;
    for (i, &b) in v.iter().enumerate() {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(Error::Go("invalid byte in chunk length".into())),
        };
        if i == 16 {
            return Err(Error::Go("http chunk length too large".into()));
        }
        n = (n << 4) | u64::from(d);
    }
    Ok(n)
}

/// `body.readTrailer` (trailers are read and dropped).
fn read_trailer(conn: &mut PConn) -> std::result::Result<(), Error> {
    while conn.buffered().len() < 2 {
        if conn.fill().map_err(unexpected)? == 0 {
            break;
        }
    }
    if conn.buffered().get(..2) == Some(b"\r\n") {
        conn.pos += 2;
        return Ok(());
    }
    if conn.buffered().len() < 2 {
        return Err(Error::Go("http: unexpected EOF reading trailer".into()));
    }
    match read_mime_header(conn) {
        Ok(_) => Ok(()),
        Err(RErr::Eof) => Err(Error::Go("http: unexpected EOF reading trailer".into())),
        Err(RErr::Go(e)) => Err(e),
    }
}

impl Read for Body {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if let Some(d) = self.deadline {
            if Instant::now() >= d {
                return Err(io_err(Error::Go(
                    "context deadline exceeded (Client.Timeout or context cancellation while reading body)"
                        .into(),
                )));
            }
            if let Some(c) = &self.inner.conn {
                let _ = c
                    .sock
                    .set_read_timeout(Some(d.saturating_duration_since(Instant::now())));
            }
            if let Some(c) = self.inner.h2.as_ref().and_then(|h| h.conn.as_ref()) {
                let _ = c
                    .get_ref()
                    .set_read_timeout(Some(d.saturating_duration_since(Instant::now())));
            }
        }
        let r = self.read_decoded(out);
        if let Err(Error::Go(t)) = &r
            && let Some(d) = self.deadline
            && Instant::now() >= d
            && t.ends_with("i/o timeout")
        {
            return Err(io_err(Error::Go(
                "context deadline exceeded (Client.Timeout or context cancellation while reading body)"
                    .into(),
            )));
        }
        let n = r.map_err(io_err)?;
        if n == 0 {
            self.release();
        }
        Ok(n)
    }
}

impl Body {
    fn empty() -> Body {
        Body {
            inner: BodyInner {
                conn: None,
                framing: Framing::Empty,
                close: false,
                err: None,
                eof: true,
                h2: None,
            },
            gz: None,
            deadline: None,
            pool: None,
            h2pool: None,
        }
    }

    fn read_decoded(&mut self, out: &mut [u8]) -> std::result::Result<usize, Error> {
        let Some(gz) = &mut self.gz else {
            return self.inner.read(out);
        };
        if let GzState::Pending = gz {
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            let res = loop {
                match self.inner.read(&mut buf) {
                    Ok(0) => break Ok(()),
                    Ok(n) => raw.extend_from_slice(buf.get(..n).unwrap_or_default()),
                    Err(e) => break Err(e),
                }
            };
            let (d, e) = gunzip(&raw, res.err());
            *gz = GzState::Ready(d, 0, e);
        }
        match gz {
            GzState::Ready(d, pos, err) => {
                let rest = d.get(*pos..).unwrap_or_default();
                if rest.is_empty()
                    && let Some(e) = err
                {
                    return Err(e.clone());
                }
                let n = copy_into(out, rest)?;
                *pos += n;
                Ok(n)
            }
            GzState::Pending => Ok(0),
        }
    }

    /// Returns the connection to the pool after a clean EOF.
    fn release(&mut self) {
        if !self.inner.eof || self.inner.err.is_some() || self.inner.close {
            return;
        }
        // persistConn.readLoop: bytes already waiting on a connection that goes idle are
        // logged (`Unsolicited response received on idle HTTP channel ...`) and the
        // connection closed; the log is not reproduced, only noted.
        if let Some(buf) = self
            .inner
            .conn
            .as_ref()
            .map(|c| c.buffered())
            .filter(|b| !b.is_empty())
        {
            UNSOLICITED.store(true, std::sync::atomic::Ordering::Relaxed);
            log_unsolicited(buf);
            self.inner.conn = None;
            return;
        }
        if let Some(h) = self.inner.h2.as_mut() {
            if let (Some(conn), Some(pool)) = (h.conn.take(), &self.h2pool) {
                let _ = conn.get_ref().set_read_timeout(None);
                if conn.usable()
                    && let Ok(mut p) = pool.lock()
                {
                    p.entry(h.key.clone())
                        .or_default()
                        .push((conn, Instant::now()));
                }
            }
            return;
        }
        if let (Some(conn), Some((pool, max, _))) = (self.inner.conn.take(), &self.pool) {
            let _ = conn.sock.set_read_timeout(None);
            if let Ok(mut p) = pool.lock() {
                let list = p.entry(conn.key.clone()).or_default();
                if list.len() < *max {
                    list.push((conn, Instant::now()));
                }
            }
        }
    }

    /// Whether the connection holds bytes past the end of this HTTP/1.x body (the body
    /// itself possibly still unread but already buffered). Go's transport logs such bytes
    /// once the body was read to its end ([`unsolicited_response_seen`]); a caller that
    /// stopped reading early cannot tell whether Go's reads reached the end, so this
    /// reports the bytes either way.
    pub fn has_bytes_after_body(&self) -> bool {
        if self.inner.close || self.inner.h2.is_some() {
            return false;
        }
        let Some(c) = self.inner.conn.as_ref() else {
            return false;
        };
        let buffered = c.buffered().len() as u64;
        match &self.inner.framing {
            Framing::Empty => buffered > 0,
            Framing::Length(left) => buffered > *left,
            Framing::Chunked(st) => st.done && buffered > 0,
            Framing::UntilClose => false,
        }
    }

    /// `io.ReadAll(resp.Body)` with the Go error text of a failed read.
    pub fn read_all(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match self.read(&mut buf) {
                Ok(0) => return Ok(out),
                Ok(n) => out.extend_from_slice(buf.get(..n).unwrap_or_default()),
                Err(e) => return Err(go_error_of(&e)),
            }
        }
    }
}

/// An `http.Response`.
#[derive(Debug)]
pub struct Response {
    pub status: String,
    pub status_code: u16,
    pub proto: String,
    pub proto_major: u32,
    pub proto_minor: u32,
    pub header: Header,
    pub content_length: i64,
    pub transfer_encoding: Vec<String>,
    pub close: bool,
    pub uncompressed: bool,
    pub body: Body,
    /// `resp.Request.URL.String()`.
    pub request_url: String,
    /// `Response.Trailer` as `readTransfer` leaves it: the keys a chunked response announced
    /// in its `Trailer` header (`fixTrailer`), canonical, in order, each once. Go fills in
    /// their values after the body; the trailer lines themselves are read and dropped.
    pub trailer: Vec<String>,
}

fn crc32_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, e) in t.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *e = c;
    }
    t
}

fn crc32(data: &[u8]) -> u32 {
    let t = crc32_table();
    let mut c = !0u32;
    for &b in data {
        c = t
            .get(((c ^ u32::from(b)) & 0xff) as usize)
            .copied()
            .unwrap_or(0)
            ^ (c >> 8);
    }
    !c
}

/// `gzip.NewReader` + `io.ReadAll` (multistream) over `data`: the decoded bytes, or Go's
/// error text (`gzip: invalid header`, `gzip: invalid checksum`, `unexpected EOF`, `flate:
/// corrupt input before offset N`).
pub fn gunzip_bytes(data: &[u8]) -> Result<Vec<u8>> {
    match gunzip(data, None) {
        (d, None) => Ok(d),
        (_, Some(e)) => Err(e),
    }
}

/// `compress/gzip` (multistream) over the whole raw body; `read_err` is the error that
/// ended the raw body (it surfaces where Go's reader would hit it).
fn gunzip(raw: &[u8], read_err: Option<Error>) -> (Vec<u8>, Option<Error>) {
    let mut out = Vec::new();
    let e = gunzip_into(raw, read_err, &mut out).err();
    (out, e)
}

fn gunzip_into(
    raw: &[u8],
    read_err: Option<Error>,
    out: &mut Vec<u8>,
) -> std::result::Result<(), Error> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};
    let truncated = |read_err: &Option<Error>| -> Error {
        read_err
            .clone()
            .unwrap_or_else(|| Error::Go("unexpected EOF".into()))
    };
    let mut p = 0usize;
    loop {
        let rest = raw.get(p..).unwrap_or_default();
        if rest.is_empty() {
            if let Some(e) = read_err {
                return Err(e);
            }
            // gzip.NewReader on an empty body returns io.EOF, which ReadAll treats as the
            // end; after a member, EOF ends the multistream.
            return Ok(());
        }
        // Header.
        if rest.len() < 10 {
            return Err(truncated(&read_err));
        }
        let h = rest.get(..10).unwrap_or_default();
        if h.first() != Some(&0x1f) || h.get(1) != Some(&0x8b) || h.get(2) != Some(&8) {
            return Err(Error::Go("gzip: invalid header".into()));
        }
        let flg = h.get(3).copied().unwrap_or(0);
        let mut q = 10usize;
        if flg & 0xe0 != 0 {
            return Err(Error::Go("gzip: invalid header".into()));
        }
        if flg & 0x04 != 0 {
            let xlen = rest
                .get(q..q + 2)
                .and_then(|b| <[u8; 2]>::try_from(b).ok())
                .map(|b| usize::from(u16::from_le_bytes(b)))
                .ok_or_else(|| truncated(&read_err))?;
            q += 2 + xlen;
            if rest.len() < q {
                return Err(truncated(&read_err));
            }
        }
        for bit in [0x08u8, 0x10] {
            if flg & bit != 0 {
                let z = rest
                    .get(q..)
                    .and_then(|r| r.iter().position(|&c| c == 0))
                    .ok_or_else(|| truncated(&read_err))?;
                // Go decodes the name/comment as Latin-1: no failure here.
                q += z + 1;
            }
        }
        if flg & 0x02 != 0 {
            let hc: [u8; 2] = rest
                .get(q..q + 2)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| truncated(&read_err))?;
            let want = u16::from_le_bytes(hc);
            let got = (crc32(rest.get(..q).unwrap_or_default()) & 0xffff) as u16;
            if want != got {
                return Err(Error::Go("gzip: invalid header".into()));
            }
            q += 2;
        }
        // Deflate data.
        let data = rest.get(q..).unwrap_or_default();
        let mut d = DecompressorOxide::new();
        let mut member = vec![0u8; 64 * 1024];
        let mut out_pos = 0usize;
        let mut in_pos = 0usize;
        loop {
            let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
            let (status, consumed, written) = decompress(
                &mut d,
                data.get(in_pos..).unwrap_or_default(),
                &mut member,
                out_pos,
                flags,
            );
            in_pos += consumed;
            out_pos += written;
            match status {
                TINFLStatus::Done => break,
                TINFLStatus::HasMoreOutput => {
                    let l = member.len();
                    member.resize(l * 2, 0);
                }
                TINFLStatus::FailedCannotMakeProgress | TINFLStatus::NeedsMoreInput => {
                    out.extend_from_slice(member.get(..out_pos).unwrap_or_default());
                    return Err(truncated(&read_err));
                }
                _ => {
                    // compress/flate's `CorruptInputError` (the offset is where this
                    // inflater stopped in the deflate data; Go's may stop a few bytes
                    // later). Go hands out what it inflated first.
                    out.extend_from_slice(member.get(..out_pos).unwrap_or_default());
                    return Err(Error::Go(format!(
                        "flate: corrupt input before offset {in_pos}"
                    )));
                }
            }
        }
        member.truncate(out_pos);
        // Go's reader hands out the member's data before it checks the trailer.
        out.extend_from_slice(&member);
        let t = q + in_pos;
        let le32 = |at: usize| -> Option<u32> {
            Some(u32::from_le_bytes(rest.get(at..at + 4)?.try_into().ok()?))
        };
        let (Some(crc), Some(size)) = (le32(t), le32(t + 4)) else {
            return Err(truncated(&read_err));
        };
        if crc != crc32(&member) || size != (member.len() as u32) {
            return Err(Error::Go("gzip: invalid checksum".into()));
        }
        p += t + 8;
    }
}

/// `readMIMEHeader` (no size limits of its own; the transport's `MaxResponseHeaderBytes` is
/// [`PConn::read_limit`]).
fn read_mime_header(conn: &mut PConn) -> std::result::Result<Header, RErr> {
    let mut h = Header::new();
    if let Some(c) = conn.peek_byte()?
        && (c == b' ' || c == b'\t')
    {
        let line = conn.read_line()?;
        let line: Vec<u8> = line.into_iter().take(80).collect();
        return Err(RErr::Go(Error::Go(format!(
            "malformed MIME header initial line: {}",
            go_quote_bytes(&line).map_err(RErr::Go)?
        ))));
    }
    loop {
        // readContinuedLineSlice
        let line = conn.read_line()?;
        if line.is_empty() {
            return Ok(h);
        }
        if !line.contains(&b':') {
            return Err(RErr::Go(Error::Go(format!(
                "malformed MIME header: missing colon: {}",
                go_quote_bytes(&line).map_err(RErr::Go)?
            ))));
        }
        let mut kv = trim_ows(&line).to_vec();
        loop {
            // skipSpace + continuation
            let next = conn.peek_byte()?;
            if !matches!(next, Some(b' ' | b'\t')) {
                break;
            }
            while matches!(conn.peek_byte()?, Some(b' ' | b'\t')) {
                conn.pos += 1;
            }
            kv.push(b' ');
            let l = conn.read_line()?;
            kv.extend_from_slice(trim_ows(&l));
        }
        let bad = |kv: &[u8]| -> RErr {
            match go_quote_bytes(kv) {
                Ok(q) => RErr::Go(Error::Go(format!("malformed MIME header line: {q}"))),
                Err(e) => RErr::Go(e),
            }
        };
        let Some(c) = kv.iter().position(|&b| b == b':') else {
            return Err(bad(&kv));
        };
        let (k, v) = (
            kv.get(..c).unwrap_or_default(),
            kv.get(c + 1..).unwrap_or_default(),
        );
        let Some(key) = canonical_mime_key_checked(k) else {
            return Err(bad(&kv));
        };
        if !v
            .iter()
            .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80)
        {
            return Err(bad(&kv));
        }
        let mut v: &[u8] = v;
        while let [b' ' | b'\t', rest @ ..] = v {
            v = rest;
        }
        // Go's header strings hold any bytes; invalid UTF-8 here is kept as U+FFFD.
        let value = String::from_utf8_lossy(v).into_owned();
        h.add_raw(key, value);
    }
}

fn trim_ows(s: &[u8]) -> &[u8] {
    let mut s = s;
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// `canonicalMIMEHeaderKey` (textproto's checked form).
fn canonical_mime_key_checked(a: &[u8]) -> Option<String> {
    if a.is_empty() {
        return None;
    }
    let mut no_canon = false;
    for &c in a {
        if is_token_byte(c) {
            continue;
        }
        if c == b' ' {
            no_canon = true;
            continue;
        }
        return None;
    }
    let s = String::from_utf8(a.to_vec()).ok()?;
    if no_canon {
        return Some(s);
    }
    Some(canonical_header_key(&s))
}

/// `ParseHTTPVersion`.
fn parse_http_version(v: &str) -> Option<(u32, u32)> {
    match v {
        "HTTP/1.1" => return Some((1, 1)),
        "HTTP/1.0" => return Some((1, 0)),
        _ => {}
    }
    let rest = v.strip_prefix("HTTP/")?;
    if rest.len() != 3 {
        return None;
    }
    let b = rest.as_bytes();
    let (maj, dot, min) = (*b.first()?, *b.get(1)?, *b.get(2)?);
    if dot != b'.' || !maj.is_ascii_digit() || !min.is_ascii_digit() {
        return None;
    }
    Some((u32::from(maj - b'0'), u32::from(min - b'0')))
}

fn bad_string(what: &str, val: &str) -> Error {
    match go_quote(val) {
        Ok(q) => Error::Go(format!("{what} {q}")),
        Err(e) => e,
    }
}

/// `http.ReadResponse` up to the body framing (`readTransfer`).
fn read_response(conn: &mut PConn, method: &str) -> std::result::Result<(Response, Framing), RErr> {
    let line = match conn.read_line() {
        Ok(l) => l,
        Err(RErr::Eof) => return Err(RErr::Go(Error::Go("unexpected EOF".into()))),
        Err(e) => return Err(e),
    };
    // Go's status string holds any bytes (a reason phrase in Latin-1, ...): invalid UTF-8
    // is kept as U+FFFD; the protocol and code are checked as ASCII below.
    let line = String::from_utf8_lossy(&line).into_owned();
    let Some((proto, status)) = line.split_once(' ') else {
        return Err(RErr::Go(bad_string("malformed HTTP response", &line)));
    };
    let status = status.trim_start_matches(' ').to_string();
    let code = status.split_once(' ').map_or(status.as_str(), |x| x.0);
    if code.len() != 3 {
        return Err(RErr::Go(bad_string("malformed HTTP status code", code)));
    }
    let status_code: u16 = match code.parse::<i64>() {
        Ok(n)
            if n >= 0
                && code
                    .bytes()
                    .all(|c| c.is_ascii_digit() || c == b'+' || c == b'-') =>
        {
            // Three digits: at most 999.
            u16::try_from(n).unwrap_or(u16::MAX)
        }
        _ => return Err(RErr::Go(bad_string("malformed HTTP status code", code))),
    };
    let Some((major, minor)) = parse_http_version(proto) else {
        return Err(RErr::Go(bad_string("malformed HTTP version", proto)));
    };
    let mut header = match read_mime_header(conn) {
        Ok(h) => h,
        Err(RErr::Eof) => return Err(RErr::Go(Error::Go("unexpected EOF".into()))),
        Err(e) => return Err(e),
    };
    // fixPragmaCacheControl
    if header.values("Pragma").first().map(String::as_str) == Some("no-cache")
        && !header.has("Cache-Control")
    {
        header.set("Cache-Control", "no-cache");
    }
    // readTransfer
    let mut close = should_close(major, minor, &mut header);
    let mut chunked = false;
    let mut transfer_encoding = Vec::new();
    if header.has("Transfer-Encoding") {
        let raw = header.values("Transfer-Encoding").to_vec();
        header.del("Transfer-Encoding");
        if (major, minor) >= (1, 1) {
            if raw.len() != 1 {
                let list: std::result::Result<Vec<String>, Error> =
                    raw.iter().map(|s| go_quote(s)).collect();
                return Err(RErr::Go(Error::Go(format!(
                    "too many transfer encodings: [{}]",
                    list.map_err(RErr::Go)?.join(" ")
                ))));
            }
            let te = raw.first().cloned().unwrap_or_default();
            if !te.eq_ignore_ascii_case("chunked") {
                return Err(RErr::Go(bad_string_plain(
                    "unsupported transfer encoding:",
                    &te,
                )?));
            }
            chunked = true;
            transfer_encoding = vec!["chunked".to_string()];
        }
    }
    let no_body_expected = method == "HEAD";
    let real_length = fix_length(status_code, no_body_expected, &mut header, chunked)?;
    let content_length = if method == "HEAD" {
        parse_content_length(header.values("Content-Length"))?
    } else {
        real_length
    };
    let trailer = fix_trailer(&mut header, chunked).map_err(RErr::Go)?;
    if real_length == -1 && !chunked && body_allowed_for_status(status_code) {
        close = true;
    }
    let framing = if chunked {
        if no_body_expected || !body_allowed_for_status(status_code) {
            Framing::Empty
        } else {
            Framing::Chunked(ChunkState {
                n: 0,
                check_end: false,
                done: false,
                excess: 0,
            })
        }
    } else if real_length == 0 {
        Framing::Empty
    } else if real_length > 0 {
        Framing::Length(real_length as u64)
    } else if close {
        Framing::UntilClose
    } else {
        Framing::Empty
    };
    Ok((
        Response {
            status,
            status_code,
            proto: proto.to_string(),
            proto_major: major,
            proto_minor: minor,
            header,
            content_length,
            transfer_encoding,
            close,
            uncompressed: false,
            body: Body::empty(),
            request_url: String::new(),
            trailer,
        },
        framing,
    ))
}

/// `fixTrailer`: a chunked response's `Trailer` header leaves the header and names the
/// trailer keys (`Transfer-Encoding`, `Trailer` and `Content-Length` are
/// `bad trailer key`); without chunking the header stays and there is no trailer.
fn fix_trailer(header: &mut Header, chunked: bool) -> std::result::Result<Vec<String>, Error> {
    if !header.has("Trailer") || !chunked {
        return Ok(Vec::new());
    }
    let vv = header.values("Trailer").to_vec();
    header.del("Trailer");
    let mut keys: Vec<String> = Vec::new();
    let mut err: Option<Error> = None;
    for v in &vv {
        // `foreachHeaderElement`: comma-separated, trimmed of spaces and tabs, empty skipped.
        for f in v.split(',') {
            let f = f.trim_matches(|c| c == ' ' || c == '\t');
            if f.is_empty() {
                continue;
            }
            let key = canonical_header_key(f);
            if matches!(
                key.as_str(),
                "Transfer-Encoding" | "Trailer" | "Content-Length"
            ) && err.is_none()
            {
                err = Some(bad_string("bad trailer key", &key));
                continue;
            }
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(keys),
    }
}

fn bad_string_plain(what: &str, val: &str) -> std::result::Result<Error, RErr> {
    Ok(Error::Go(format!(
        "{what} {}",
        go_quote(val).map_err(RErr::Go)?
    )))
}

fn header_contains_token(values: &[String], token: &str) -> bool {
    values.iter().any(|v| {
        v.split(',').any(|t| {
            t.trim_matches(|c| c == ' ' || c == '\t')
                .eq_ignore_ascii_case(token)
        })
    })
}

/// `shouldClose` (response: removes `Connection: close`).
fn should_close(major: u32, minor: u32, header: &mut Header) -> bool {
    if major < 1 {
        return true;
    }
    let conv = header.values("Connection").to_vec();
    let has_close = header_contains_token(&conv, "close");
    if major == 1 && minor == 0 {
        return has_close || !header_contains_token(&conv, "keep-alive");
    }
    if has_close {
        header.del("Connection");
    }
    has_close
}

fn body_allowed_for_status(s: u16) -> bool {
    !((100..=199).contains(&s) || s == 204 || s == 304)
}

fn trim_string(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t' || c == '\n' || c == '\r')
}

fn parse_content_length(cl: &[String]) -> std::result::Result<i64, RErr> {
    let Some(first) = cl.first() else {
        return Ok(-1);
    };
    let c = trim_string(first);
    if c.is_empty() {
        return Err(RErr::Go(bad_string("invalid empty Content-Length", c)));
    }
    match c.parse::<u64>() {
        Ok(n) if c.bytes().all(|b| b.is_ascii_digit()) && n < (1u64 << 63) => Ok(n as i64),
        _ => Err(RErr::Go(bad_string("bad Content-Length", c))),
    }
}

fn fix_length(
    status: u16,
    no_body_expected: bool,
    header: &mut Header,
    chunked: bool,
) -> std::result::Result<i64, RErr> {
    let mut cls = header.values("Content-Length").to_vec();
    if cls.len() > 1 {
        let first = trim_string(cls.first().map_or("", String::as_str)).to_string();
        for ct in cls.iter().skip(1) {
            if first != trim_string(ct) {
                let list: std::result::Result<Vec<String>, Error> =
                    cls.iter().map(|s| go_quote(s)).collect();
                return Err(RErr::Go(Error::Go(format!(
                    "http: message cannot contain multiple Content-Length headers; got [{}]",
                    list.map_err(RErr::Go)?.join(" ")
                ))));
            }
        }
        header.del("Content-Length");
        header.add("Content-Length", &first);
        cls = vec![first];
    }
    let mut n = -1;
    if !cls.is_empty() {
        n = parse_content_length(&cls)?;
    }
    if no_body_expected {
        return Ok(0);
    }
    if status / 100 == 1 || status == 204 || status == 304 {
        return Ok(0);
    }
    if chunked {
        header.del("Content-Length");
        return Ok(-1);
    }
    if !cls.is_empty() {
        return Ok(n);
    }
    header.del("Content-Length");
    Ok(-1)
}

/// `basicAuth`.
fn basic_auth(user: &str, pass: &str) -> String {
    base64_std(format!("{user}:{pass}").as_bytes())
}

fn base64_std(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let v = (u32::from(c.first().copied().unwrap_or(0)) << 16)
            | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(c.get(2).copied().unwrap_or(0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(
                    T.get(((v >> (18 - 6 * i)) & 63) as usize)
                        .copied()
                        .unwrap_or(b'A'),
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn scheme_port(s: &str) -> &'static str {
    match s {
        "http" => "80",
        "https" => "443",
        "socks5" | "socks5h" => "1080",
        _ => "",
    }
}

/// `canonicalAddr` (transport's).
fn canonical_addr(u: &Url) -> Result<String> {
    // `idnaASCII`: a name the Lookup profile rejects stays as it is (the dial then fails).
    let host = crate::proxy::idna_ascii(u.hostname()).unwrap_or_else(|()| u.hostname().to_string());
    let host = host.as_str();
    let mut port = u.port().to_string();
    if port.is_empty() {
        port = scheme_port(&u.scheme).to_string();
    }
    Ok(gonet::ip::join_host_port(host, &port))
}

fn remove_port(h: &str) -> &str {
    if !has_port(h) {
        return h;
    }
    h.rfind(':').and_then(|i| h.get(..i)).unwrap_or(h)
}

/// `URL.RequestURI`.
fn request_uri(u: &Url) -> String {
    let mut r = u.opaque.clone();
    if r.is_empty() {
        r = u.escaped_path();
        if r.is_empty() {
            r = "/".into();
        }
    } else if r.starts_with("//") {
        r = format!("{}:{r}", u.scheme);
    }
    if u.force_query || !u.raw_query.is_empty() {
        r.push('?');
        r.push_str(&u.raw_query);
    }
    r
}

/// `stripPassword`.
fn strip_password(u: &Url) -> String {
    let s = u.string();
    if let Some(ui) = &u.user
        && ui.password_set
    {
        return s.replacen(
            &format!("{}@", ui.string()),
            &format!("{}:***@", ui.username),
            1,
        );
    }
    s
}

/// `urlErrorOp`.
fn url_error_op(method: &str) -> String {
    if method.is_empty() {
        return "Get".into();
    }
    if !method.is_ascii() {
        return method.to_string();
    }
    let lower = method.to_ascii_lowercase();
    format!(
        "{}{}",
        method.get(..1).unwrap_or_default(),
        lower.get(1..).unwrap_or_default()
    )
}

fn url_error(method: &str, url: &str, e: Error) -> Error {
    match e {
        Error::Go(t) => match go_quote(url) {
            Ok(q) => Error::Go(format!("{} {q}: {t}", url_error_op(method))),
            Err(u) => u,
        },
        u => u,
    }
}

/// `resolvePath`.
fn resolve_path(base: &str, r: &str) -> String {
    let full = if r.is_empty() {
        base.to_string()
    } else if !r.starts_with('/') {
        let i = base.rfind('/').map_or(0, |i| i + 1);
        format!("{}{r}", base.get(..i).unwrap_or_default())
    } else {
        r.to_string()
    };
    if full.is_empty() {
        return String::new();
    }
    let mut dst: Vec<u8> = vec![b'/'];
    let mut elem = "";
    let mut first = true;
    let mut parts = full.split('/').peekable();
    while let Some(e) = parts.next() {
        elem = e;
        match e {
            "." => {
                first = false;
            }
            ".." => {
                match dst
                    .get(1..)
                    .and_then(|d| d.iter().rposition(|&c| c == b'/'))
                {
                    Some(i) => dst.truncate(i + 1),
                    None => dst.truncate(1),
                }
                first = dst.len() == 1;
            }
            _ => {
                if !first {
                    dst.push(b'/');
                }
                dst.extend_from_slice(e.as_bytes());
                first = false;
            }
        }
        let _ = parts.peek();
    }
    if elem == "." || elem == ".." {
        dst.push(b'/');
    }
    let s = String::from_utf8_lossy(&dst).into_owned();
    if s.len() > 1 && s.as_bytes().get(1) == Some(&b'/') {
        return s.get(1..).unwrap_or_default().to_string();
    }
    s
}

/// `URL.ResolveReference`.
fn resolve_reference(base: &Url, r: &Url) -> Result<Url> {
    let mut u = r.clone();
    if r.scheme.is_empty() {
        u.scheme = base.scheme.clone();
    }
    if !r.scheme.is_empty() || !r.host.is_empty() || r.user.is_some() {
        u.set_path(&resolve_path(&r.escaped_path(), ""))?;
        return Ok(u);
    }
    if !r.opaque.is_empty() {
        u.user = None;
        u.host.clear();
        u.path.clear();
        return Ok(u);
    }
    if r.path.is_empty() && !r.force_query && r.raw_query.is_empty() {
        u.raw_query = base.raw_query.clone();
        if r.fragment.is_empty() {
            u.fragment = base.fragment.clone();
            u.raw_fragment = base.raw_fragment.clone();
        }
    }
    if r.path.is_empty() && !base.opaque.is_empty() {
        u.opaque = base.opaque.clone();
        u.user = None;
        u.host.clear();
        u.path.clear();
        return Ok(u);
    }
    u.host = base.host.clone();
    u.user = base.user.clone();
    u.set_path(&resolve_path(&base.escaped_path(), &r.escaped_path()))?;
    Ok(u)
}

fn is_domain_or_subdomain(sub: &str, parent: &str) -> bool {
    if sub == parent {
        return true;
    }
    if sub.contains([':', '%']) {
        return false;
    }
    if !sub.ends_with(parent) {
        return false;
    }
    sub.len() > parent.len() && sub.as_bytes().get(sub.len() - parent.len() - 1) == Some(&b'.')
}

fn should_copy_header_on_redirect(initial: &Url, dest: &Url) -> bool {
    let (i, d) = (initial.hostname(), dest.hostname());
    if !i.is_ascii() || !d.is_ascii() {
        return false;
    }
    is_domain_or_subdomain(&d.to_ascii_lowercase(), &i.to_ascii_lowercase())
}

/// What `Transport.roundTrip` decided about the connection target.
struct ConnectMethod {
    proxy: Option<Url>,
    target_scheme: String,
    target_addr: String,
}

impl ConnectMethod {
    /// An HTTP(S) proxy (not SOCKS).
    fn is_http_proxy(&self) -> bool {
        self.proxy
            .as_ref()
            .is_some_and(|p| !matches!(p.scheme.as_str(), "socks5" | "socks5h"))
    }

    fn key(&self) -> String {
        format!(
            "{}|{}|{}",
            self.proxy.as_ref().map(Url::string).unwrap_or_default(),
            self.target_scheme,
            self.target_addr
        )
    }

    fn proxy_auth(&self) -> Option<String> {
        let ui = self.proxy.as_ref()?.user.as_ref()?;
        Some(format!("Basic {}", basic_auth(&ui.username, &ui.password)))
    }
}

/// Failure inside `roundTrip`: whether it may be retried on a fresh connection.
struct RtErr {
    err: Error,
    retryable: bool,
}

impl Transport {
    fn proxy_for(&self, u: &Url) -> Result<Option<Url>> {
        match &self.proxy {
            Proxy::None => Ok(None),
            Proxy::FromEnvironment => env_proxy_func().proxy_for_url(u),
            Proxy::Config(c) => c.proxy_func().proxy_for_url(u),
            Proxy::Url(s) => Ok(Some(url::parse(s)?)),
        }
    }

    fn tls_config(&self) -> tls::Config {
        self.tls_client_config.clone().unwrap_or_default()
    }

    /// `addTLS`: TLS over `conn` with ServerName `name` (unless set), under
    /// `TLSHandshakeTimeout`.
    /// `redial` opens the same connection again (up to where TLS starts) for the second
    /// handshake of `tls::client_redial` (ADR-031).
    fn add_tls(
        &self,
        conn: BoxSock,
        name: &str,
        deadline: Option<Instant>,
        redial: &mut dyn FnMut(&tls::HandshakeError) -> Option<Result<BoxSock>>,
    ) -> std::result::Result<(BoxSock, Option<String>), tls::HandshakeError> {
        let mut cfg = self.tls_config();
        if cfg.server_name.is_empty() {
            cfg.server_name = name.to_string();
        }
        if self.h2_enabled() {
            // configureHTTP2 → adjustNextProtos: the config's protocols, then h2, http/1.1.
            if !cfg.next_protos.iter().any(|p| p == "h2") {
                cfg.next_protos.push("h2".into());
            }
            if !cfg.next_protos.iter().any(|p| p == "http/1.1") {
                cfg.next_protos.push("http/1.1".into());
            }
        }
        let hs_deadline = self.tls_handshake_timeout.map(|d| Instant::now() + d);
        let d = match (hs_deadline, deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        match tls::client_redial(conn, &cfg, d, redial) {
            Ok(c) => {
                let alpn = c.negotiated_protocol();
                Ok((Box::new(c), alpn))
            }
            Err(mut h) => {
                if h.error == Error::Go("context deadline exceeded".into())
                    && hs_deadline.is_some_and(|hd| Instant::now() >= hd)
                    && deadline.is_none_or(|cd| hs_deadline.is_some_and(|hd| hd <= cd))
                {
                    h.error = Error::Go("net/http: TLS handshake timeout".into());
                }
                Err(h)
            }
        }
    }

    fn dial(&self, addr: &str, deadline: Option<Instant>) -> Result<TcpStream> {
        let mut timeout = self.dial_timeout;
        if let Some(d) = deadline {
            let left = d.saturating_duration_since(Instant::now());
            timeout = Some(timeout.map_or(left, |t| t.min(left)));
        }
        let s = gonet::Dialer {
            timeout,
            ..gonet::Dialer::default()
        }
        .dial("tcp", addr)?;
        Ok(s)
    }

    /// Whether HTTP/2 is enabled (`Transport.protocols()`).
    fn h2_enabled(&self) -> bool {
        // `GODEBUG=http2client=0` is ignored (D6).
        self.force_attempt_http2 || (self.tls_client_config.is_none() && !self.custom_dial)
    }

    /// `dialConn`.
    fn dial_conn(
        &self,
        cm: &ConnectMethod,
        deadline: Option<Instant>,
    ) -> std::result::Result<Dialed, (Error, Option<[u8; 5]>)> {
        let pc = match self.dial_until_tls(cm, deadline)? {
            UntilTls::Done(d) => return Ok(d),
            UntilTls::Conn(pc) => pc,
        };
        let mut pc = pc;
        if cm.target_scheme == "https" {
            let name = remove_port(&cm.target_addr).to_string();
            let PConn { sock, .. } = pc;
            // A second connection (ADR-031): the same dial, proxy and tunnel again.
            let mut redial = |_: &tls::HandshakeError| match self.dial_until_tls(cm, deadline) {
                Ok(UntilTls::Conn(pc)) => Some(Ok(pc.sock)),
                Ok(UntilTls::Done(_)) => None,
                Err((e, _)) => Some(Err(e)),
            };
            let (tls_sock, alpn) = self
                .add_tls(sock, &name, deadline, &mut redial)
                .map_err(|h| (h.error, h.record_header))?;
            // With HTTP/2 disabled Go has no `TLSNextProto["h2"]`: it speaks HTTP/1.1 on the
            // connection even when the server agreed to h2 (a `NextProtos` the caller set).
            if alpn.as_deref() == Some("h2") && self.h2_enabled() {
                let c = h2::Conn::handshake(tls_sock).map_err(|e| (h2_error(e), None))?;
                return Ok(Dialed::H2(c, false));
            }
            pc = PConn {
                sock: tls_sock,
                buf: Vec::new(),
                pos: 0,
                reused: false,
                key: cm.key(),
                read_limit: None,
            };
        }
        Ok(Dialed::H1(pc))
    }

    /// `dialConn` up to the target's TLS handshake: the TCP dial, the proxy (its TLS, SOCKS
    /// or CONNECT tunnel).
    fn dial_until_tls(
        &self,
        cm: &ConnectMethod,
        deadline: Option<Instant>,
    ) -> std::result::Result<UntilTls, (Error, Option<[u8; 5]>)> {
        let wrap = |e: Error| -> Error {
            if cm.proxy.is_some() {
                e.wrap("proxyconnect tcp: ")
            } else {
                e
            }
        };
        let addr = match &cm.proxy {
            Some(p) => canonical_addr(p).map_err(|e| (e, None))?,
            None => cm.target_addr.clone(),
        };
        let tcp = self.dial(&addr, deadline).map_err(|e| (wrap(e), None))?;
        let mut sock: BoxSock = Box::new(tls::TcpConn::new(tcp));
        let proxy_scheme = cm.proxy.as_ref().map(|p| p.scheme.clone());
        let _ = &proxy_scheme;
        match proxy_scheme.as_deref() {
            None | Some("http") => {}
            Some("https") => {
                let host = gonet::dial::split_host_port(&addr)
                    .map(|x| x.0)
                    .map_err(|e| (wrap(Error::Go(e)), None))?;
                let mut redial = |_: &tls::HandshakeError| {
                    Some(
                        self.dial(&addr, deadline)
                            .map(|t| Box::new(tls::TcpConn::new(t)) as BoxSock),
                    )
                };
                let (tls_sock, alpn) = self
                    .add_tls(sock, &host, deadline, &mut redial)
                    .map_err(|h| (wrap(h.error), None))?;
                // The proxy negotiated HTTP/2: for an http target Go hands the proxy's
                // connection to its HTTP/2 transport (`TLSNextProto["h2"]`) and sends the
                // request there; for an https target it still writes an HTTP/1.1 CONNECT on
                // it (whatever the proxy then answers decides the outcome).
                if alpn.as_deref() == Some("h2") && self.h2_enabled() && cm.target_scheme != "https"
                {
                    let c = h2::Conn::handshake(tls_sock).map_err(|e| (h2_error(e), None))?;
                    return Ok(UntilTls::Done(Dialed::H2(c, false)));
                }
                sock = tls_sock;
            }
            Some("socks5" | "socks5h") => {
                if let Some(d) = deadline {
                    let left = d
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(1));
                    let _ = sock.set_read_timeout(Some(left));
                    let _ = sock.set_write_timeout(Some(left));
                }
                let user = cm.proxy.as_ref().and_then(|p| p.user.clone());
                let r = socks_connect(&mut sock, &addr, &cm.target_addr, user.as_ref());
                let _ = sock.set_read_timeout(None);
                let _ = sock.set_write_timeout(None);
                r.map_err(|e| (e, None))?;
            }
            // Any other proxy scheme is an HTTP proxy to Go (plain TCP; absolute-form
            // requests, CONNECT for https targets).
            Some(_) => {}
        }
        let mut pc = PConn {
            sock,
            buf: Vec::new(),
            pos: 0,
            reused: false,
            key: cm.key(),
            read_limit: None,
        };
        if cm.is_http_proxy() && cm.target_scheme == "https" {
            self.connect_tunnel(&mut pc, cm, deadline)
                .map_err(|e| (e, None))?;
        }
        Ok(UntilTls::Conn(pc))
    }

    /// The CONNECT request through an HTTP(S) proxy.
    fn connect_tunnel(
        &self,
        pc: &mut PConn,
        cm: &ConnectMethod,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let mut hdr = self.proxy_connect_header.clone();
        if let Some(pa) = cm.proxy_auth() {
            hdr.set("Proxy-Authorization", &pa);
        }
        let mut out = Vec::new();
        out.extend_from_slice(
            format!(
                "CONNECT {0} HTTP/1.1\r\nHost: {0}\r\nUser-Agent: {DEFAULT_USER_AGENT}\r\n",
                cm.target_addr
            )
            .as_bytes(),
        );
        hdr.write_subset(
            &mut out,
            &[
                "Host",
                "User-Agent",
                "Content-Length",
                "Transfer-Encoding",
                "Trailer",
            ],
        );
        out.extend_from_slice(b"\r\n");
        if let Some(d) = deadline {
            let _ = pc
                .sock
                .set_read_timeout(Some(d.saturating_duration_since(Instant::now())));
        }
        if let Err(e) = pc.sock.write_all(&out).and_then(|()| pc.sock.flush()) {
            return Err(write_error(&*pc.sock, &e));
        }
        let (resp, _) = read_response(pc, "CONNECT").map_err(|e| match e {
            RErr::Eof => Error::Go("unexpected EOF".into()),
            RErr::Go(e) => e,
        })?;
        if resp.status_code != 200 {
            return match resp.status.split_once(' ') {
                Some((_, text)) => Err(Error::Go(text.to_string())),
                None => Err(Error::Go("unknown status code".into())),
            };
        }
        Ok(())
    }

    fn get_conn(
        &self,
        cm: &ConnectMethod,
        deadline: Option<Instant>,
    ) -> std::result::Result<Dialed, (Error, Option<[u8; 5]>)> {
        if !self.disable_keep_alives
            && cm.target_scheme == "https"
            && self.h2_enabled()
            && let Ok(mut pool) = self.pool.1.lock()
            && let Some(list) = pool.get_mut(&cm.key())
        {
            while let Some((c, at)) = list.pop() {
                if self.idle_conn_timeout.is_some_and(|t| at.elapsed() > t) || !c.usable() {
                    continue;
                }
                return Ok(Dialed::H2(c, true));
            }
        }
        if !self.disable_keep_alives
            && let Ok(mut pool) = self.pool.0.lock()
            && let Some(list) = pool.get_mut(&cm.key())
        {
            while let Some((mut c, at)) = list.pop() {
                if self.idle_conn_timeout.is_some_and(|t| at.elapsed() > t) {
                    continue;
                }
                c.reused = true;
                return Ok(Dialed::H1(c));
            }
        }
        self.dial_conn(cm, deadline)
    }

    /// `Transport.RoundTrip` (HTTP/1.1).
    pub fn round_trip(&self, req: &Request) -> Result<Response> {
        self.round_trip_deadline(req, None)
    }

    fn round_trip_deadline(&self, req: &Request, deadline: Option<Instant>) -> Result<Response> {
        let scheme = req.url.scheme.as_str();
        let is_http = scheme == "http" || scheme == "https";
        if is_http {
            for (k, vs) in req.header.iter() {
                if !k.bytes().all(is_token_byte) || k.is_empty() {
                    return Err(Error::Go(format!(
                        "net/http: invalid header field name {}",
                        go_quote(k)?
                    )));
                }
                for v in vs {
                    if !v
                        .bytes()
                        .all(|b| b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80)
                    {
                        return Err(Error::Go(format!(
                            "net/http: invalid header field value for {}",
                            go_quote(k)?
                        )));
                    }
                }
            }
        }
        // `GODEBUG=http2debug=1|2` (x/net/http2's verbose logs) is ignored (D6).
        if !is_http {
            return Err(bad_string("unsupported protocol scheme", scheme));
        }
        if !req.method.is_empty() && !valid_method(&req.method) {
            return Err(Error::Go(format!(
                "net/http: invalid method {}",
                go_quote(&req.method)?
            )));
        }
        if req.url.host.is_empty() {
            return Err(Error::Go("http: no Host in request URL".into()));
        }
        // x/net/http2's `RoundTripOpt` retries (`canRetryError`) on a new connection.
        let mut h2_retry = 0u32;
        loop {
            let cm = ConnectMethod {
                proxy: self.proxy_for(&req.url)?,
                target_scheme: scheme.to_string(),
                target_addr: canonical_addr(&req.url)?,
            };
            let pc = match self.get_conn(&cm, deadline) {
                Ok(Dialed::H1(p)) => p,
                Ok(Dialed::H2(c, reused)) => match self.h2_round_trip(c, req, &cm, deadline) {
                    Ok(r) => return Ok(r),
                    // A pooled connection the server closed meanwhile: Go's read loop would
                    // have noticed; dial again.
                    Err(RtErr {
                        retryable: true, ..
                    }) if reused => continue,
                    Err(RtErr { err, .. }) if h2::retryable(&err) && h2_retry <= 6 => {
                        // The first retry is immediate, then 1 s, 2 s, 4 s, ... (Go adds up
                        // to 10% random jitter; none here).
                        if h2_retry > 0 {
                            let mut wait = Duration::from_secs(1 << (h2_retry - 1));
                            if let Some(d) = deadline {
                                wait = wait.min(d.saturating_duration_since(Instant::now()));
                            }
                            std::thread::sleep(wait);
                        }
                        h2_retry += 1;
                        continue;
                    }
                    Err(RtErr { err, .. }) => return Err(err),
                },
                Err((e, hdr)) => {
                    if hdr.is_some_and(|h| &h == b"HTTP/") {
                        // Client.send turns a tls.RecordHeaderError that looks like HTTP
                        // into ErrSchemeMismatch.
                        return Err(Error::Go(
                            "http: server gave HTTP response to HTTPS client".into(),
                        ));
                    }
                    return Err(e);
                }
            };
            let reused = pc.reused;
            match self.pconn_round_trip(pc, req, &cm, deadline) {
                Ok(r) => return Ok(r),
                Err(RtErr { err, retryable }) => {
                    let idempotent = matches!(
                        req.method.as_str(),
                        "" | "GET" | "HEAD" | "OPTIONS" | "TRACE"
                    ) || req.outgoing_length() == 0;
                    if reused && retryable && idempotent {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    /// `persistConn.roundTrip` with `Request.write`.
    fn pconn_round_trip(
        &self,
        mut pc: PConn,
        req: &Request,
        cm: &ConnectMethod,
        deadline: Option<Instant>,
    ) -> std::result::Result<Response, RtErr> {
        let fatal = |err| RtErr {
            err,
            retryable: false,
        };
        let using_proxy = cm.is_http_proxy() && cm.target_scheme == "http";
        let mut extra = Header::new();
        let requested_gzip = !self.disable_compression
            && req.header.get("Accept-Encoding").is_empty()
            && req.header.get("Range").is_empty()
            && req.method != "HEAD";
        if requested_gzip {
            extra.set("Accept-Encoding", "gzip");
        }
        let wants_close =
            req.close || header_contains_token(req.header.values("Connection"), "close");
        if self.disable_keep_alives && !wants_close {
            extra.set("Connection", "close");
        }
        if using_proxy && let Some(pa) = cm.proxy_auth() {
            extra.set("Proxy-Authorization", &pa);
        }
        let out = write_request(req, using_proxy, &extra).map_err(fatal)?;
        if let Some(d) = deadline {
            let left = d.saturating_duration_since(Instant::now());
            let _ = pc.sock.set_write_timeout(Some(left));
            let _ = pc.sock.set_read_timeout(Some(left));
        }
        // `Expect: 100-continue` with a body (`expectsContinue`, HTTP/1.1): the headers go
        // first; the body follows a `100 Continue`, or the timeout, and is not sent at all
        // when the server answers with a final status first.
        let body_len = req.body.as_ref().map_or(0, Vec::len);
        let expect_continue = body_len > 0
            && header_contains_token(req.header.values("Expect"), "100-continue")
            && self.expect_continue_timeout.is_some_and(|d| !d.is_zero());
        let (head, body_out) = if expect_continue {
            let at = out.len() - body_len;
            (
                out.get(..at).unwrap_or_default(),
                out.get(at..).unwrap_or_default(),
            )
        } else {
            (out.as_slice(), &[][..])
        };
        let mut written = 0usize;
        let write_failed = |e: &io::Error, sock: &(dyn Socket + Send), written: usize| {
            // `mapRoundTripError` on a write error: nothing written is retried on a reused
            // connection (`nothingWrittenError`); otherwise the connection is broken.
            let err = write_error(sock, e);
            if written == 0 {
                RtErr {
                    err,
                    retryable: true,
                }
            } else {
                RtErr {
                    err: err.wrap("net/http: HTTP/1.x transport connection broken: "),
                    retryable: false,
                }
            }
        };
        if let Err(e) = write_counted(&mut pc, head, &mut written) {
            return Err(write_failed(&e, &*pc.sock, written));
        }
        let mut body_pending = expect_continue;
        if expect_continue {
            // `waitForContinue`: up to ExpectContinueTimeout for the server to speak.
            let wait = self.expect_continue_timeout.unwrap_or_default();
            let wait = match deadline {
                Some(d) => wait.min(d.saturating_duration_since(Instant::now())),
                None => wait,
            }
            .max(Duration::from_millis(1));
            let _ = pc.sock.set_read_timeout(Some(wait));
            let heard = pc.buffered().is_empty().then(|| pc.fill());
            if let Some(d) = deadline {
                let _ = pc
                    .sock
                    .set_read_timeout(Some(d.saturating_duration_since(Instant::now())));
            } else {
                let _ = pc.sock.set_read_timeout(None);
            }
            let timed_out = matches!(
                &heard,
                Some(Err(RErr::Go(Error::Go(t)))) if t.ends_with("i/o timeout")
            );
            if timed_out {
                if let Err(e) = write_counted(&mut pc, body_out, &mut written) {
                    return Err(write_failed(&e, &*pc.sock, written));
                }
                body_pending = false;
            }
        }
        // ResponseHeaderTimeout: a timer started once the request is written; when it fires
        // first, roundTrip closes the connection and returns errTimeout (not retried).
        let rht = self
            .response_header_timeout
            .filter(|d| !d.is_zero())
            .map(|d| Instant::now() + d);
        let rht_first = rht.is_some_and(|r| deadline.is_none_or(|d| r < d));
        if rht_first && let Some(r) = rht {
            let _ = pc.sock.set_read_timeout(Some(
                r.saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1)),
            ));
        }
        let rht_fired = || rht_first && rht.is_some_and(|r| Instant::now() >= r);
        let rht_err = || RtErr {
            err: Error::Go("net/http: timeout awaiting response headers".into()),
            retryable: false,
        };
        // readLoop: Peek(1) first.
        let peeked = pc.peek_byte();
        if peeked.is_err() && rht_fired() {
            return Err(rht_err());
        }
        match peeked {
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(RtErr {
                    err: Error::Go("EOF".into()),
                    retryable: true,
                });
            }
            Err(RErr::Go(e)) => {
                return Err(RtErr {
                    err: e,
                    retryable: true,
                });
            }
            Err(RErr::Eof) => {
                return Err(RtErr {
                    err: Error::Go("EOF".into()),
                    retryable: true,
                });
            }
        }
        let method = if req.method.is_empty() {
            "GET"
        } else {
            req.method.as_str()
        };
        // readLoop: the response head (1xx answers included) may read at most
        // MaxResponseHeaderBytes from the connection.
        pc.read_limit = Some(MAX_RESPONSE_HEADER_BYTES);
        let (mut resp, framing) = loop {
            // mapRoundTripError: the read loop closed the connection, which is broken.
            let exhausted = |pc: &PConn| pc.read_limit == Some(0);
            let (resp, framing) = read_response(&mut pc, method).map_err(|e| {
                if rht_fired() {
                    return rht_err();
                }
                let e = if exhausted(&pc) {
                    Error::Go(format!(
                        "net/http: server response headers exceeded {MAX_RESPONSE_HEADER_BYTES} bytes; aborted"
                    ))
                } else {
                    match e {
                        RErr::Eof => Error::Go("unexpected EOF".into()),
                        RErr::Go(e) => e,
                    }
                };
                fatal(e.wrap("net/http: HTTP/1.x transport connection broken: "))
            })?;
            // `100 Continue` releases a held body.
            if resp.status_code == 100 && body_pending {
                if let Err(e) = write_counted(&mut pc, body_out, &mut written) {
                    return Err(write_failed(&e, &*pc.sock, written));
                }
                body_pending = false;
                continue;
            }
            // 1xx informational responses (except 101) are skipped.
            if (100..=199).contains(&resp.status_code) && resp.status_code != 101 {
                continue;
            }
            break (resp, framing);
        };
        // pc.readLimit = maxInt64: no limit for response bodies.
        pc.read_limit = None;
        // 101 Switching Protocols: the body is the connection itself (`readWriteCloserBody`:
        // the buffered bytes, then whatever the peer sends until it closes); it is never
        // pooled. A final answer before a held body was sent also ends the connection.
        let switching = resp.status_code == 101;
        let framing = if switching {
            Framing::UntilClose
        } else {
            framing
        };
        let close =
            resp.close || wants_close || self.disable_keep_alives || switching || body_pending;
        // readLoop: hasBody := method != "HEAD" && resp.ContentLength != 0.
        let has_body = method != "HEAD" && resp.content_length != 0;
        let gz = has_body
            && requested_gzip
            && resp
                .header
                .get("Content-Encoding")
                .eq_ignore_ascii_case("gzip");
        if gz {
            resp.header.del("Content-Encoding");
            resp.header.del("Content-Length");
            resp.content_length = -1;
            resp.uncompressed = true;
        }
        let eof = matches!(framing, Framing::Empty);
        let mut body = Body {
            inner: BodyInner {
                conn: Some(pc),
                framing,
                close,
                err: None,
                eof,
                h2: None,
            },
            gz: gz.then_some(GzState::Pending),
            deadline,
            pool: Some((
                self.pool.0.clone(),
                self.max_idle_conns_per_host,
                self.idle_conn_timeout,
            )),
            h2pool: None,
        };
        if eof && !self.disable_keep_alives {
            body.release();
        }
        if let Some(c) = &body.inner.conn {
            let _ = c.sock.set_read_timeout(None);
            let _ = c.sock.set_write_timeout(None);
        }
        resp.body = body;
        Ok(resp)
    }
}

/// net/http's bundled SOCKS5 client (`socksDialer.DialWithConn`, `connect`): CONNECT to
/// `target` (host:port) over `sock`, user/password auth when the proxy URL has a userinfo.
/// Errors are `*net.OpError`s: `socks connect tcp PROXY->TARGET: cause`.
fn socks_connect(
    sock: &mut BoxSock,
    proxy_addr: &str,
    target: &str,
    user: Option<&url::Userinfo>,
) -> Result<()> {
    // `conn.RemoteAddr()` (Go keeps it from the connect; when the OS no longer reports it,
    // the address dialed).
    let proxy = match sock.addrs() {
        Some((_, remote)) => gonet::ip::sockaddr_string(&remote),
        None => proxy_addr.to_string(),
    };
    // pathAddrs: socksAddr strings (IP.String() for IP literals); a failure is an OpError
    // without Source and Addr.
    let (host, port_s) = gonet::dial::split_host_port(target)
        .map_err(|e| Error::Go(format!("socks connect tcp: {e}")))?;
    let port: u32 = match port_s.parse::<i64>() {
        Ok(p) if (1..=65535).contains(&p) => p as u32,
        Ok(_) => {
            // pathAddrs fails as validateTarget did: the OpError has neither Source nor Addr.
            return Err(Error::Go(format!(
                "socks connect tcp: port number out of range {port_s}"
            )));
        }
        // `strconv.Atoi`.
        Err(_) => {
            let q = gojson::quote::quote_str(&port_s);
            let digits = port_s.strip_prefix(['+', '-']).unwrap_or(&port_s);
            let why = if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                "value out of range"
            } else {
                "invalid syntax"
            };
            return Err(Error::Go(format!(
                "socks connect tcp: strconv.Atoi: parsing {q}: {why}"
            )));
        }
    };
    let ip = gonet::ip::parse_addr(&host).filter(|(_, zone)| zone.is_empty());
    let dst = match &ip {
        Some((ip, _)) => gonet::ip::join_host_port(&ip.go_string(), &port.to_string()),
        None => gonet::ip::join_host_port(&host, &port.to_string()),
    };
    let fail = |cause: String| Error::Go(format!("socks connect tcp {proxy}->{dst}: {cause}"));
    let io_fail = |sock: &BoxSock, op: &str, e: &io::Error| -> Error {
        match net_op_error(&**sock, op, e) {
            Error::Go(t) => fail(t),
            u => u,
        }
    };
    // io.ReadFull: EOF before any byte, unexpected EOF after some.
    let read_full = |sock: &mut BoxSock, n: usize| -> std::result::Result<Vec<u8>, Error> {
        let mut buf = vec![0u8; n];
        let mut got = 0;
        while got < n {
            match sock.read(buf.get_mut(got..).unwrap_or_default()) {
                Ok(0) => {
                    return Err(fail(if got == 0 { "EOF" } else { "unexpected EOF" }.into()));
                }
                Ok(k) => got += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_fail(sock, "read", &e)),
            }
        }
        Ok(buf)
    };
    let write = |sock: &mut BoxSock, b: &[u8]| -> std::result::Result<(), Error> {
        sock.write_all(b)
            .and_then(|()| sock.flush())
            .map_err(|e| io_fail(sock, "write", &e))
    };
    let mut greeting = vec![5u8];
    if user.is_some() {
        greeting.extend_from_slice(&[2, 0x00, 0x02]);
    } else {
        greeting.extend_from_slice(&[1, 0x00]);
    }
    write(sock, &greeting)?;
    let b = read_full(sock, 2)?;
    let (v, method) = (
        b.first().copied().unwrap_or(0),
        b.get(1).copied().unwrap_or(0),
    );
    if v != 5 {
        return Err(fail(format!("unexpected protocol version {v}")));
    }
    if method == 0xff {
        return Err(fail("no acceptable authentication methods".into()));
    }
    if let Some(u) = user {
        match method {
            0x00 => {}
            0x02 => {
                let (name, pass) = (u.username.as_bytes(), u.password.as_bytes());
                if name.is_empty() || name.len() > 255 || pass.len() > 255 {
                    return Err(fail("invalid username/password".into()));
                }
                let mut m = vec![1u8, name.len() as u8];
                m.extend_from_slice(name);
                m.push(pass.len() as u8);
                m.extend_from_slice(pass);
                write(sock, &m)?;
                let r = read_full(sock, 2)?;
                if r.first() != Some(&1) {
                    return Err(fail("invalid username/password version".into()));
                }
                if r.get(1) != Some(&0) {
                    return Err(fail("username/password authentication failed".into()));
                }
            }
            m => return Err(fail(format!("unsupported authentication method {m}"))),
        }
    }
    let mut req = vec![5u8, 1, 0];
    match &ip {
        Some((ip, _)) if ip.is4() => {
            req.push(1);
            req.extend_from_slice(ip.to16().get(12..).unwrap_or_default());
        }
        Some((ip, _)) => {
            req.push(4);
            req.extend_from_slice(&ip.to16());
        }
        None => {
            if host.len() > 255 {
                return Err(fail("FQDN too long".into()));
            }
            req.push(3);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&(port as u16).to_be_bytes());
    write(sock, &req)?;
    let r = read_full(sock, 4)?;
    let at = |i: usize| r.get(i).copied().unwrap_or(0);
    if at(0) != 5 {
        return Err(fail(format!("unexpected protocol version {}", at(0))));
    }
    if at(1) != 0 {
        let text = match at(1) {
            1 => "general SOCKS server failure".to_string(),
            2 => "connection not allowed by ruleset".into(),
            3 => "network unreachable".into(),
            4 => "host unreachable".into(),
            5 => "connection refused".into(),
            6 => "TTL expired".into(),
            7 => "command not supported".into(),
            8 => "address type not supported".into(),
            c => format!("unknown code: {c}"),
        };
        return Err(fail(format!("unknown error {text}")));
    }
    if at(2) != 0 {
        return Err(fail("non-zero reserved field".into()));
    }
    let l = match at(3) {
        1 => 2 + 4,
        4 => 2 + 16,
        3 => {
            let n = read_full(sock, 1)?;
            2 + usize::from(n.first().copied().unwrap_or(0))
        }
        t => return Err(fail(format!("unknown address type {t}"))),
    };
    read_full(sock, l)?;
    Ok(())
}

/// A connection from the pool or a dial.
/// [`Transport::dial_until_tls`]'s result: a connection ready for the target's TLS (or for
/// plain HTTP), or one already speaking HTTP/2 to the proxy.
enum UntilTls {
    Conn(PConn),
    Done(Dialed),
}

enum Dialed {
    H1(PConn),
    /// An HTTP/2 connection; `true` when taken from the pool.
    H2(H2Conn, bool),
}

/// An HTTP/2 failure as the transport returns it (the h2 module carries x/net/http2's
/// texts; i/o timeouts keep theirs, which the client maps to its deadline texts).
fn h2_error(e: Error) -> Error {
    e
}

/// `fmt.Sprintf("%q", []string)`.
fn quote_list(vv: &[String]) -> String {
    let parts: Vec<String> = vv.iter().map(|v| gojson::quote::quote_str(v)).collect();
    format!("[{}]", parts.join(" "))
}

/// `validPseudoPath`: `/` followed by anything but another `/`, or `*`.
fn valid_pseudo_path(v: &str) -> bool {
    (v.starts_with('/') && !v.starts_with("//")) || v == "*"
}

/// `httpcommon.EncodeHeaders`' header list for `req`, with its request errors.
fn h2_request(req: &Request, requested_gzip: bool) -> Result<h2::Request> {
    // checkConnHeaders.
    let vv = req.header.values("Upgrade");
    if vv.first().is_some_and(|v| !v.is_empty() && v != "chunked") {
        return Err(Error::Go(format!(
            "invalid Upgrade request header: {}",
            quote_list(vv)
        )));
    }
    let vv = req.header.values("Transfer-Encoding");
    if !vv.is_empty()
        && (vv.len() > 1 || vv.first().is_some_and(|v| !v.is_empty() && v != "chunked"))
    {
        return Err(Error::Go(format!(
            "invalid Transfer-Encoding request header: {}",
            quote_list(vv)
        )));
    }
    let vv = req.header.values("Connection");
    if !vv.is_empty()
        && (vv.len() > 1
            || vv.first().is_some_and(|v| {
                !v.is_empty()
                    && !v.eq_ignore_ascii_case("close")
                    && !v.eq_ignore_ascii_case("keep-alive")
            }))
    {
        return Err(Error::Go(format!(
            "invalid Connection request header: {}",
            quote_list(vv)
        )));
    }
    let mut host = if req.host.is_empty() {
        req.url.host.clone()
    } else {
        req.host.clone()
    };
    if !host.is_ascii() {
        host = match gonet::dial::split_host_port(&host) {
            // httpguts.PunycodeHostPort: an empty port is dropped.
            Ok((h, p)) if p.is_empty() => crate::proxy::idna_punycode(&h)?,
            Ok((h, p)) => gonet::ip::join_host_port(&crate::proxy::idna_punycode(&h)?, &p),
            Err(_) => crate::proxy::idna_punycode(&host)?,
        };
    }
    if !valid_host_header(&host) {
        return Err(Error::Go("invalid Host header".into()));
    }
    let mut path = request_uri(&req.url);
    if !valid_pseudo_path(&path) {
        let orig = path.clone();
        let prefix = format!("{}://{host}", req.url.scheme);
        path = path.strip_prefix(&prefix).unwrap_or(&path).to_string();
        if !valid_pseudo_path(&path) {
            let q = gojson::quote::quote_str(&orig);
            return Err(Error::Go(if req.url.opaque.is_empty() {
                format!("invalid request :path {q}")
            } else {
                format!(
                    "invalid request :path {q} from URL.Opaque = {}",
                    gojson::quote::quote_str(&req.url.opaque)
                )
            }));
        }
    }
    let method = if req.method.is_empty() {
        "GET".to_string()
    } else {
        req.method.clone()
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut did_ua = false;
    for (k, vs) in req.header.iter() {
        let lk = k.to_ascii_lowercase();
        match lk.as_str() {
            "host" | "content-length" => continue,
            // Connection-specific fields are never sent on HTTP/2 (checked above).
            "connection" | "proxy-connection" | "transfer-encoding" | "upgrade" | "keep-alive" => {
                continue;
            }
            "user-agent" => {
                did_ua = true;
                match vs.first() {
                    Some(v) if !v.is_empty() => headers.push((lk, v.clone())),
                    _ => {}
                }
                continue;
            }
            "cookie" => {
                for v in vs {
                    let mut v = v.as_str();
                    while let Some(p) = v.find(';') {
                        headers.push((lk.clone(), v.get(..p).unwrap_or_default().to_string()));
                        v = v.get(p + 1..).unwrap_or_default().trim_start_matches(' ');
                    }
                    if !v.is_empty() {
                        headers.push((lk.clone(), v.to_string()));
                    }
                }
                continue;
            }
            _ => {}
        }
        for v in vs {
            headers.push((lk.clone(), v.clone()));
        }
    }
    let len = req.outgoing_length();
    if len > 0 || (len == 0 && matches!(method.as_str(), "POST" | "PUT" | "PATCH")) {
        headers.push(("content-length".into(), len.to_string()));
    }
    if requested_gzip {
        headers.push(("accept-encoding".into(), "gzip".into()));
    }
    if !did_ua {
        headers.push(("user-agent".into(), "Go-http-client/2.0".into()));
    }
    Ok(h2::Request {
        method,
        scheme: req.url.scheme.clone(),
        authority: host,
        path,
        headers,
        body: req.body.clone().unwrap_or_default(),
    })
}

impl Transport {
    /// x/net/http2 `ClientConn.RoundTrip` (as bundled in net/http) for one request.
    fn h2_round_trip(
        &self,
        mut conn: H2Conn,
        req: &Request,
        cm: &ConnectMethod,
        deadline: Option<Instant>,
    ) -> std::result::Result<Response, RtErr> {
        let fatal = |err| RtErr {
            err,
            retryable: false,
        };
        let method = if req.method.is_empty() {
            "GET"
        } else {
            req.method.as_str()
        };
        let is_head = method == "HEAD";
        let requested_gzip = !self.disable_compression
            && req.header.values("Accept-Encoding").is_empty()
            && req.header.values("Range").is_empty()
            && !is_head;
        // writeRequest: `fmt.Errorf("http2: %w", err)` around encodeRequestHeaders' errors.
        let hreq = h2_request(req, requested_gzip).map_err(|e| fatal(e.wrap("http2: ")))?;
        let sock_timeout = |c: &H2Conn, until: Option<Instant>| {
            let t = until.map(|d| {
                d.saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1))
            });
            let _ = c.get_ref().set_read_timeout(t);
            let _ = c.get_ref().set_write_timeout(t);
        };
        sock_timeout(&conn, deadline);
        // Errors before the response may be retried on a fresh connection when the pooled
        // one was dead; timeouts are not.
        let rt_err = |e: Error| {
            let err = h2_error(e);
            let retryable = !matches!(&err, Error::Go(t) if t.ends_with("i/o timeout"));
            RtErr { err, retryable }
        };
        let sid = conn.send_request(&hreq).map_err(rt_err)?;
        // ResponseHeaderTimeout (x/net/http2: "http2: timeout awaiting response headers").
        let rht = self
            .response_header_timeout
            .filter(|d| !d.is_zero())
            .map(|d| Instant::now() + d);
        let rht_first = rht.is_some_and(|r| deadline.is_none_or(|d| r < d));
        if rht_first {
            sock_timeout(&conn, rht);
        }
        let head = match conn.read_head(sid) {
            Ok(h) => h,
            Err(e) => {
                if rht_first && rht.is_some_and(|r| Instant::now() >= r) {
                    return Err(fatal(Error::Go(
                        "http2: timeout awaiting response headers".into(),
                    )));
                }
                return Err(rt_err(e));
            }
        };
        let mut header = Header::new();
        for (k, v) in head.headers {
            let key = canonical_header_key(&k);
            if key == "Trailer" {
                continue;
            }
            header.add_raw(key, v);
        }
        for k in [
            "Connection",
            "Keep-Alive",
            "Proxy-Connection",
            "Transfer-Encoding",
            "Upgrade",
        ] {
            header.del(k);
        }
        let mut content_length: i64 = -1;
        let clens = header.values("Content-Length").to_vec();
        if let Some(first) = clens.first() {
            let conflicting = clens.iter().skip(1).any(|c| c != first);
            let parsed = (!first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()))
                .then(|| first.parse::<i64>().ok())
                .flatten();
            match (conflicting, parsed) {
                (false, Some(cl)) => {
                    header.set("Content-Length", first);
                    content_length = cl;
                }
                _ => header.del("Content-Length"),
            }
        }
        if content_length < 0 && head.end_stream && !is_head {
            content_length = 0;
        }
        let code = head.status;
        let mut resp = Response {
            status: format!("{} {}", head.status_raw, status_text(code)),
            status_code: code,
            proto: "HTTP/2.0".into(),
            proto_major: 2,
            proto_minor: 0,
            header,
            content_length,
            transfer_encoding: Vec::new(),
            close: false,
            uncompressed: false,
            body: Body::empty(),
            request_url: String::new(),
            trailer: Vec::new(),
        };
        let stream = |conn: Option<H2Conn>, remain: Option<u64>, missing: bool| H2Stream {
            conn,
            sid,
            key: cm.key(),
            buf: Vec::new(),
            pos: 0,
            remain,
            missing,
            truncated: false,
        };
        // `isConnectionCloseRequest`: the connection is not reused afterwards.
        let close_req =
            req.close || header_contains_token(req.header.values("Connection"), "close");
        let h2pool = (!self.disable_keep_alives && !close_req).then(|| self.pool.1.clone());
        let mut body = Body {
            inner: BodyInner {
                conn: None,
                framing: Framing::Empty,
                close: false,
                err: None,
                eof: false,
                h2: None,
            },
            gz: None,
            deadline,
            pool: None,
            h2pool,
        };
        if is_head || head.end_stream {
            // NoBody (or missingBody when Content-Length > 0); the stream is done.
            let missing = !is_head && resp.content_length > 0;
            body.inner.h2 = Some(stream(Some(conn), None, missing));
            body.inner.eof = !missing;
            if !missing {
                if is_head && !head.end_stream {
                    // The server may still send DATA for a HEAD stream: do not reuse.
                    if let Some(h) = body.inner.h2.as_mut() {
                        h.conn = None;
                    }
                }
                body.release();
            }
        } else {
            let remain = u64::try_from(resp.content_length).ok();
            body.inner.h2 = Some(stream(Some(conn), remain, false));
            if requested_gzip
                && resp
                    .header
                    .get("Content-Encoding")
                    .eq_ignore_ascii_case("gzip")
            {
                resp.header.del("Content-Encoding");
                resp.header.del("Content-Length");
                resp.content_length = -1;
                resp.uncompressed = true;
                body.gz = Some(GzState::Pending);
            }
        }
        if let Some(c) = body.inner.h2.as_ref().and_then(|h| h.conn.as_ref()) {
            let _ = c.get_ref().set_read_timeout(None);
            let _ = c.get_ref().set_write_timeout(None);
        }
        resp.body = body;
        Ok(resp)
    }
}

/// Writes `b` (then flushes), counting the bytes that left (`persistConn.nwrite`).
fn write_counted(pc: &mut PConn, mut b: &[u8], written: &mut usize) -> io::Result<()> {
    while !b.is_empty() {
        match pc.sock.write(b) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => {
                *written += n;
                b = b.get(n..).unwrap_or_default();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    pc.sock.flush()
}

fn write_error(sock: &(dyn Socket + Send), e: &io::Error) -> Error {
    if e.get_ref().is_some_and(|x| x.is::<tls::GoIoError>()) {
        return go_error_of(e);
    }
    net_op_error(sock, "write", e)
}

/// `Request.write` for the transport.
fn write_request(req: &Request, using_proxy: bool, extra: &Header) -> Result<Vec<u8>> {
    let mut host = if req.host.is_empty() {
        req.url.host.clone()
    } else {
        req.host.clone()
    };
    if !host.is_ascii() {
        // `httpguts.PunycodeHostPort`: the host (port split off when there is one) through
        // `idna.ToASCII`.
        host = match gonet::dial::split_host_port(&host) {
            // httpguts.PunycodeHostPort: an empty port is dropped.
            Ok((h, p)) if p.is_empty() => crate::proxy::idna_punycode(&h)?,
            Ok((h, p)) => gonet::ip::join_host_port(&crate::proxy::idna_punycode(&h)?, &p),
            Err(_) => crate::proxy::idna_punycode(&host)?,
        };
    }
    if !valid_host_header(&host) {
        if !using_proxy {
            host.clear();
        } else {
            return Err(Error::Go("http: invalid Host header".into()));
        }
    }
    // removeZone
    if host.starts_with('[')
        && let (Some(i), Some(j)) = (host.rfind(']'), host.rfind('%'))
        && j < i
    {
        host = format!(
            "{}{}",
            host.get(..j).unwrap_or_default(),
            host.get(i..).unwrap_or_default()
        );
    }
    let mut ruri = request_uri(&req.url);
    if using_proxy && !req.url.scheme.is_empty() && req.url.opaque.is_empty() {
        ruri = format!("{}://{host}{ruri}", req.url.scheme);
    }
    if ruri.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::Go(
            "net/http: can't write control character in Request.URL".into(),
        ));
    }
    let method = if req.method.is_empty() {
        "GET"
    } else {
        &req.method
    };
    let mut out = Vec::new();
    out.extend_from_slice(format!("{method} {ruri} HTTP/1.1\r\nHost: {host}\r\n").as_bytes());
    let ua = if req.header.has("User-Agent") {
        req.header.get("User-Agent").to_string()
    } else {
        DEFAULT_USER_AGENT.to_string()
    };
    if !ua.is_empty() {
        let ua = ua.replace(['\n', '\r'], " ");
        let ua = trim_string(&ua);
        out.extend_from_slice(format!("User-Agent: {ua}\r\n").as_bytes());
    }
    // transferWriter.writeHeader
    let len = req.outgoing_length();
    if len > 0 || (len == 0 && matches!(method, "POST" | "PUT" | "PATCH")) {
        out.extend_from_slice(format!("Content-Length: {len}\r\n").as_bytes());
    }
    req.header.write_subset(
        &mut out,
        &[
            "Host",
            "User-Agent",
            "Content-Length",
            "Transfer-Encoding",
            "Trailer",
        ],
    );
    extra.write_subset(&mut out, &[]);
    out.extend_from_slice(b"\r\n");
    if let Some(b) = &req.body {
        out.extend_from_slice(b);
    }
    Ok(out)
}

/// `httpguts.ValidHostHeader`.
fn valid_host_header(h: &str) -> bool {
    h.bytes().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'!' | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b'-'
                    | b'.'
                    | b':'
                    | b';'
                    | b'='
                    | b'['
                    | b']'
                    | b'_'
                    | b'~'
            )
    })
}

impl Client {
    /// `http.Client{}` with `DefaultTransport`.
    pub fn new() -> Client {
        Client::default()
    }

    /// `Client.Get(url)`.
    pub fn get(&self, url: &str) -> Result<Response> {
        let req = Request::new("GET", url, None)?;
        self.do_request(req)
    }

    /// `Client.Do(req)`: follows redirects as Go's default `CheckRedirect` (at most 10).
    pub fn do_request(&self, ireq: Request) -> Result<Response> {
        let deadline = self.timeout.map(|t| Instant::now() + t);
        let mut reqs: Vec<Request> = Vec::new();
        let mut req = ireq.clone();
        let mut resp: Option<Response> = None;
        let mut redirect_method = String::new();
        let mut include_body = true;
        let mut strip_sensitive = false;
        let op_method = ireq.method.clone();
        loop {
            if let Some(mut prev) = resp.take() {
                let loc = prev.header.get("Location").to_string();
                if loc.is_empty() {
                    return Ok(prev);
                }
                let parsed = url::parse(&loc).and_then(|r| resolve_reference(&req.url, &r));
                let u = match parsed {
                    Ok(u) => u,
                    Err(e) => {
                        let inner = match e {
                            Error::Go(t) => t,
                            u => return Err(u),
                        };
                        return Err(url_error(
                            &op_method,
                            &prev.request_url,
                            Error::Go(format!(
                                "failed to parse Location header {}: {inner}",
                                go_quote(&loc)?
                            )),
                        ));
                    }
                };
                let mut host = String::new();
                if !req.host.is_empty()
                    && req.host != req.url.host
                    && let Ok(lu) = url::parse(&loc)
                    && lu.scheme.is_empty()
                {
                    host = req.host.clone();
                }
                let mut next = Request {
                    method: redirect_method.clone(),
                    url: u,
                    header: Header::new(),
                    body: None,
                    host,
                    close: false,
                };
                if include_body {
                    next.body = ireq.body.clone();
                }
                if !strip_sensitive
                    && reqs.first().is_some_and(|r0| r0.url.host != next.url.host)
                    && !reqs
                        .first()
                        .is_some_and(|r0| should_copy_header_on_redirect(&r0.url, &next.url))
                {
                    strip_sensitive = true;
                }
                for (k, vs) in ireq.header.iter() {
                    let sensitive = matches!(
                        k,
                        "Authorization"
                            | "Www-Authenticate"
                            | "Cookie"
                            | "Cookie2"
                            | "Proxy-Authorization"
                            | "Proxy-Authenticate"
                    );
                    let body_h = matches!(
                        k,
                        "Content-Encoding"
                            | "Content-Language"
                            | "Content-Location"
                            | "Content-Type"
                    );
                    if !(sensitive && strip_sensitive) && !(body_h && !include_body) {
                        for v in vs {
                            next.header.add_raw(k.to_string(), v.clone());
                        }
                    }
                }
                if let Some(last) = reqs.last() {
                    let explicit = next.header.get("Referer").to_string();
                    let r = if last.url.scheme == "https" && next.url.scheme == "http" {
                        String::new()
                    } else if !explicit.is_empty() {
                        explicit
                    } else {
                        let mut r = last.url.string();
                        if let Some(ui) = &last.url.user {
                            r = r.replacen(&format!("{}@", ui.string()), "", 1);
                        }
                        r
                    };
                    if !r.is_empty() {
                        next.header.set("Referer", &r);
                    }
                }
                let check = if reqs.len() >= 10 {
                    Some("stopped after 10 redirects")
                } else {
                    None
                };
                // Drain a little of the previous body (connection reuse), then close it.
                // io.CopyN(io.Discard, resp.Body, maxBodySlurpSize): up to 2048 bytes or EOF.
                if prev.content_length == -1 || prev.content_length <= 2048 {
                    let mut sink = [0u8; 2048];
                    let mut left = sink.len();
                    while left > 0 {
                        match prev.body.read(sink.get_mut(..left).unwrap_or_default()) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => left -= n,
                        }
                    }
                }
                if let Some(c) = check {
                    return Err(url_error(&op_method, &loc, Error::Go(c.into())));
                }
                req = next;
            }
            reqs.push(req.clone());
            let r = self.send(&req, deadline);
            let r = match r {
                Ok(r) => r,
                Err(e) => {
                    let e = match e {
                        Error::Go(t) if deadline.is_some_and(|d| Instant::now() >= d) => {
                            Error::Go(format!(
                                "{} (Client.Timeout exceeded while awaiting headers)",
                                timeout_text(&t)
                            ))
                        }
                        other => other,
                    };
                    return Err(url_error(&op_method, &strip_password(&req.url), e));
                }
            };
            let (rm, should, ib) = match r.status_code {
                301..=303 => {
                    let m = if req.method != "GET" && req.method != "HEAD" {
                        "GET".to_string()
                    } else {
                        req.method.clone()
                    };
                    (m, true, false)
                }
                307 | 308 => {
                    let should = true;
                    (req.method.clone(), should, true)
                }
                _ => (String::new(), false, false),
            };
            if !should {
                return Ok(r);
            }
            redirect_method = rm;
            if !ib {
                include_body = false;
            }
            resp = Some(r);
        }
    }

    /// `Client.send`: basic auth from the URL, then the transport.
    fn send(&self, req: &Request, deadline: Option<Instant>) -> Result<Response> {
        let mut req = req.clone();
        if req.method.is_empty() {
            req.method = "GET".into();
        }
        if let Some(ui) = req.url.user.clone()
            && req.header.get("Authorization").is_empty()
        {
            req.header.set(
                "Authorization",
                &format!("Basic {}", basic_auth(&ui.username, &ui.password)),
            );
        }
        let mut resp = self.transport.round_trip_deadline(&req, deadline)?;
        resp.request_url = strip_password(&req.url);
        Ok(resp)
    }
}

/// tbls' `datasource.AnalyzeHTTPResource` request: `http.NewRequest("GET", url, nil)`, each
/// `dsn.headers` entry added with `Header.Add`, sent with `http.Client{Timeout: 10s}` on the
/// default transport. The caller decodes `resp.body` as JSON (Go: `json.NewDecoder(resp.Body)`).
pub fn analyze_http_resource_get(url: &str, headers: &[(String, String)]) -> Result<Response> {
    let mut req = Request::new("GET", url, None)?;
    for (k, v) in headers {
        req.header.add(k, v);
    }
    let client = Client {
        transport: Transport::default(),
        timeout: Some(Duration::from_secs(10)),
    };
    client.do_request(req)
}

/// The error text Go's transport reports when the client deadline cut a request short.
fn timeout_text(t: &str) -> String {
    if t.ends_with(": i/o timeout") && t.starts_with("dial ") {
        return t.to_string();
    }
    "context deadline exceeded".to_string()
}

/// `http.StatusText` (Go 1.27.3).
pub fn status_text(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Request Entity Too Large",
        414 => "Request URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Requested Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canon() {
        assert_eq!(canonical_header_key("content-type"), "Content-Type");
        assert_eq!(canonical_header_key("x-ABC-d"), "X-Abc-D");
        assert_eq!(canonical_header_key("bad key"), "bad key");
        assert_eq!(base64_std(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(resolve_path("/a/b/c", "../d"), "/a/d");
        assert_eq!(resolve_path("/a/b/", "./"), "/a/b/");
        assert_eq!(url_error_op("POST"), "Post");
    }

    #[test]
    #[allow(clippy::panic)]
    fn punycode_host_drops_empty_port() {
        // httpguts.PunycodeHostPort("ü.example:") == "xn--tda.example".
        let mut req =
            Request::new("GET", "http://example.com/", None).unwrap_or_else(|e| panic!("{e}"));
        req.host = "\u{fc}.example:".into();
        let out = write_request(&req, false, &Header::new()).unwrap_or_else(|e| panic!("{e}"));
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("Host: xn--tda.example\r\n"), "{text}");
    }

    #[test]
    fn gzip_roundtrip() {
        // gzip of "hello\n" (Go compress/gzip, default level).
        let gz: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xca, 0x48, 0xcd, 0xc9,
            0xc9, 0xe7, 0x02, 0x04, 0x00, 0x00, 0xff, 0xff, 0x20, 0x30, 0x3a, 0x36, 0x06, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(gunzip(gz, None), (b"hello\n".to_vec(), None));
        assert_eq!(gunzip(&[], None), (Vec::new(), None));
        assert_eq!(
            gunzip(b"nope-not-gzip", None).1,
            Some(Error::Go("gzip: invalid header".into()))
        );
    }
}
