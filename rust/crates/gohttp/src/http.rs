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

use crate::proxy::{Config as ProxyConfig, env_proxy_func};
use crate::tls::{self, Socket, go_error_of, io_err, net_op_error};
use crate::url::goquote::{go_quote, go_quote_bytes};
use crate::url::{self, Url};
use crate::{Error, Result, unsupported};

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

/// The idle-connection pool of a [`Transport`], shared by its clones (opaque).
#[derive(Debug, Clone, Default)]
pub struct ConnPool(Pool);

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
    /// Offer ALPN `h2`, `http/1.1` as `DefaultTransport` does (HTTP/2 enabled) and decline
    /// (`Unsupported`) when the server picks `h2`, which this transport does not speak.
    /// Off: offer `http/1.1` only (servers answer in HTTP/1.1, where Go would use HTTP/2).
    pub decline_h2: bool,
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
            decline_h2: false,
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
}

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
        loop {
            match self.sock.read(&mut chunk) {
                Ok(0) => return Ok(0),
                Ok(n) => {
                    self.buf
                        .extend_from_slice(chunk.get(..n).unwrap_or_default());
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
        loop {
            if let Some(i) = self.buffered().iter().position(|&c| c == b'\n') {
                let mut line = self.buffered().get(..i).unwrap_or_default().to_vec();
                self.pos += i + 1;
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(line);
            }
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
            },
            gz: None,
            deadline: None,
            pool: None,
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
/// error text (`gzip: invalid header`, `gzip: invalid checksum`, `unexpected EOF`; corrupt
/// deflate data declines).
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
                    return Err(unsupported(
                        "gzip: corrupt deflate data (Go's \"flate: corrupt input before offset N\" not reproduced)",
                    ));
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

/// `readMIMEHeader` (no size limits besides Go's 10 MB response header cap, declined).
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
        let value = String::from_utf8(v.to_vec())
            .map_err(|_| RErr::Go(unsupported("non-UTF-8 header value")))?;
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
    let line =
        String::from_utf8(line).map_err(|_| RErr::Go(unsupported("non-UTF-8 status line")))?;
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
            u16::try_from(n).map_err(|_| RErr::Go(unsupported("status")))?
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
    if chunked && header.has("Trailer") {
        return Err(RErr::Go(unsupported(
            "Trailer header (fixTrailer) not ported",
        )));
    }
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
        },
        framing,
    ))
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
    let host = u.hostname();
    if !host.is_ascii() {
        return Err(unsupported("IDNA host name"));
    }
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
    fn add_tls(
        &self,
        conn: BoxSock,
        name: &str,
        deadline: Option<Instant>,
    ) -> std::result::Result<BoxSock, tls::HandshakeError> {
        let mut cfg = self.tls_config();
        if cfg.server_name.is_empty() {
            cfg.server_name = name.to_string();
        }
        if cfg.next_protos.is_empty() || self.tls_client_config.is_none() {
            // HTTP/2 is not spoken: offer HTTP/1.1 only.
            cfg.next_protos = vec!["http/1.1".into()];
        }
        cfg.next_protos.retain(|p| p != "h2");
        if self.decline_h2 && self.tls_client_config.is_none() {
            cfg.next_protos = vec!["h2".into(), "http/1.1".into()];
        }
        let hs_deadline = self.tls_handshake_timeout.map(|d| Instant::now() + d);
        let d = match (hs_deadline, deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        match tls::client_detailed(conn, &cfg, d) {
            Ok(c) if self.decline_h2 && c.negotiated_protocol().as_deref() == Some("h2") => {
                Err(tls::HandshakeError {
                    error: unsupported("the server negotiated HTTP/2, which is not spoken"),
                    record_header: None,
                })
            }
            Ok(c) => Ok(Box::new(c)),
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

    /// `dialConn`.
    fn dial_conn(
        &self,
        cm: &ConnectMethod,
        deadline: Option<Instant>,
    ) -> std::result::Result<PConn, (Error, Option<[u8; 5]>)> {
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
                sock = self
                    .add_tls(sock, &host, deadline)
                    .map_err(|h| (wrap(h.error), None))?;
            }
            Some(other) => {
                return Err((unsupported(format!("proxy scheme {other}")), None));
            }
        }
        let mut pc = PConn {
            sock,
            buf: Vec::new(),
            pos: 0,
            reused: false,
            key: cm.key(),
        };
        if cm.proxy.is_some() && cm.target_scheme == "https" {
            self.connect_tunnel(&mut pc, cm, deadline)
                .map_err(|e| (e, None))?;
        }
        if cm.target_scheme == "https" {
            let name = remove_port(&cm.target_addr).to_string();
            let PConn { sock, .. } = pc;
            let tls_sock = self
                .add_tls(sock, &name, deadline)
                .map_err(|h| (h.error, h.record_header))?;
            pc = PConn {
                sock: tls_sock,
                buf: Vec::new(),
                pos: 0,
                reused: false,
                key: cm.key(),
            };
        }
        Ok(pc)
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
    ) -> std::result::Result<PConn, (Error, Option<[u8; 5]>)> {
        if !self.disable_keep_alives
            && let Ok(mut pool) = self.pool.0.lock()
            && let Some(list) = pool.get_mut(&cm.key())
        {
            while let Some((mut c, at)) = list.pop() {
                if self.idle_conn_timeout.is_some_and(|t| at.elapsed() > t) {
                    continue;
                }
                c.reused = true;
                return Ok(c);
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
        if req.header.has("Expect") {
            return Err(unsupported("Expect: 100-continue handling"));
        }
        loop {
            let cm = ConnectMethod {
                proxy: self.proxy_for(&req.url)?,
                target_scheme: scheme.to_string(),
                target_addr: canonical_addr(&req.url)?,
            };
            let pc = match self.get_conn(&cm, deadline) {
                Ok(p) => p,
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
        let using_proxy = cm.proxy.is_some() && cm.target_scheme == "http";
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
        if let Err(e) = pc.sock.write_all(&out).and_then(|()| pc.sock.flush()) {
            let err = write_error(&*pc.sock, &e);
            return Err(RtErr {
                err: unsupported(format!(
                    "request write failed ({err}); Go's writeLoop error mapping is not reproduced"
                )),
                retryable: true,
            });
        }
        // ResponseHeaderTimeout: a timer started once the request is written; when it fires
        // first, roundTrip closes the connection and returns errTimeout (not retried).
        let rht = self
            .response_header_timeout
            .filter(|d| !d.is_zero())
            .map(|d| Instant::now() + d);
        let rht_first = rht.is_some_and(|r| deadline.is_none_or(|d| r < d));
        if rht_first && let Some(r) = rht {
            let _ = pc
                .sock
                .set_read_timeout(Some(r.saturating_duration_since(Instant::now()).max(Duration::from_millis(1))));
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
        let (mut resp, framing) = loop {
            // mapRoundTripError: the read loop closed the connection, which is broken.
            let (resp, framing) = read_response(&mut pc, method).map_err(|e| {
                if rht_fired() {
                    return rht_err();
                }
                fatal(
                    match e {
                        RErr::Eof => Error::Go("unexpected EOF".into()),
                        RErr::Go(e) => e,
                    }
                    .wrap("net/http: HTTP/1.x transport connection broken: "),
                )
            })?;
            // 1xx informational responses (except 101) are skipped.
            if (100..=199).contains(&resp.status_code) && resp.status_code != 101 {
                continue;
            }
            break (resp, framing);
        };
        if resp.status_code == 101 {
            return Err(fatal(unsupported("101 Switching Protocols")));
        }
        let close = resp.close || wants_close || self.disable_keep_alives;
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
            },
            gz: gz.then_some(GzState::Pending),
            deadline,
            pool: Some((
                self.pool.0.clone(),
                self.max_idle_conns_per_host,
                self.idle_conn_timeout,
            )),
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
        return Err(unsupported("IDNA Host header (PunycodeHostPort)"));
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
        transport: Transport {
            decline_h2: true,
            ..Transport::default()
        },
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
