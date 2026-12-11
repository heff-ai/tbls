//! clickhouse-go v2.51.0's HTTP transport (`conn_http.go`, `conn_http_query.go`,
//! `conn_http_errors.go`) for `ch+http://` / `ch+https://` (`http://` / `https://` DSNs):
//! every query is a POST of the SQL text with `default_format=Native`, and the answer is
//! decoded as Native blocks. On `crates/gohttp` (Go's `net/http` client, TLS and proxies).

use std::io::Cursor;
use std::time::Duration;

use gohttp::http::{Client, Proxy, Request, Transport};
use gohttp::url::{self, Url, Userinfo, Values};
use schema_rs::{Error, Result};

use crate::dsn::{Method, Options};
use crate::native::{CLIENT_TCP_PROTOCOL_VERSION, ConnError, QueryResult, Row, decode_block};
use crate::slog::{Logger, Val};
use crate::wire::Reader;

fn from_gohttp(e: gohttp::Error) -> Error {
    match e {
        gohttp::Error::Go(t) => Error::Go(t),
        gohttp::Error::Unsupported(t) => Error::Unsupported(t),
    }
}

/// Whether an error of `net/http`'s `Client.Do` (`Post "<url>": <err>`) is one database/sql
/// retries on a new connection (`isConnBrokenError`: `io.EOF`, `EPIPE`, `ECONNRESET` or a
/// `*net.OpError` in the chain): dial, read and write errors of the socket.
fn broken_http_error(t: &str) -> bool {
    let inner = match t.find("\": ") {
        Some(i) => &t[i + 3..],
        None => t,
    };
    let inner = inner
        .strip_prefix("net/http: HTTP/1.x transport connection broken: ")
        .unwrap_or(inner);
    ["dial ", "read ", "write "].iter().any(|p| {
        inner.starts_with(p)
            && inner[p.len()..]
                .split(' ')
                .next()
                .is_some_and(|n| matches!(n, "tcp" | "tcp4" | "tcp6" | "udp" | "unix"))
    }) || inner == "EOF"
        || inner.ends_with(": EOF")
        || inner.contains("broken pipe")
        || inner.contains("connection reset by peer")
}

const MAX_ERROR_BODY: usize = 64 * 1024;
const EXCEPTION_MARKER: &str = "__exception__";

/// An HTTP "connection" (`httpConnect`).
#[derive(Debug)]
pub struct HttpConn {
    client: Client,
    url: Url,
    username: String,
    password: String,
    secure: bool,
    user_agent: String,
    compression: Method,
    level: i64,
    revision: u64,
    /// The server's `version()` (from the hello query).
    pub(crate) version: String,
    /// The server's time zone (`timezone()`), for the values of time columns.
    tz: String,
    log: Logger,
}

/// Go `strings.TrimSpace` (ASCII and Unicode white space).
fn trim_space(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace())
}

fn is_re_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

/// `^Code:\s*(\d+)\.\s*` at the start of `s`: (whole match length, digits).
fn code_prefix(s: &str) -> Option<(usize, &str)> {
    let b = s.as_bytes();
    let mut i = s.strip_prefix("Code:").map(|_| 5)?;
    while i < b.len() && is_re_space(b[i]) {
        i += 1;
    }
    let d0 = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == d0 || b.get(i) != Some(&b'.') {
        return None;
    }
    let digits = &s[d0..i];
    i += 1;
    while i < b.len() && is_re_space(b[i]) {
        i += 1;
    }
    Some((i, digits))
}

/// All non-overlapping matches of `Code:\s*(\d+)\.`: (start, digits).
fn code_matches(s: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(p) = s[i..].find("Code:") {
        let start = i + p;
        let b = s.as_bytes();
        let mut j = start + 5;
        while j < b.len() && is_re_space(b[j]) {
            j += 1;
        }
        let d0 = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j > d0 && b.get(j) == Some(&b'.') {
            out.push((start, &s[d0..j]));
            i = j + 1;
        } else {
            i = start + 5;
        }
    }
    out
}

/// `exceptionTrailerRe` (`^\d+ \S+$`).
fn is_trailer(s: &str) -> bool {
    let Some((n, t)) = s.split_once(' ') else {
        return false;
    };
    !n.is_empty()
        && n.bytes().all(|c| c.is_ascii_digit())
        && !t.is_empty()
        && !t.bytes().any(is_re_space)
}

/// `exceptionTextFromBlock`.
fn exception_text_from_block(data: &str) -> Option<String> {
    let first = data.find(EXCEPTION_MARKER)?;
    let region = &data[first + EXCEPTION_MARKER.len()..];
    let ms = code_matches(region);
    let (mut anchor, first_code) = *ms.first()?;
    for &(start, code) in ms.iter().skip(1) {
        if code == first_code {
            anchor = start;
        }
    }
    let mut msg = &region[anchor..];
    if let Some(end) = msg.rfind(EXCEPTION_MARKER) {
        let before = msg[..end].trim_end_matches(['\r', '\n']);
        if let Some(nl) = before.rfind('\n')
            && is_trailer(before[nl + 1..].trim_end_matches('\r'))
        {
            msg = &before[..nl];
        }
    }
    Some(msg.trim_end_matches(['\r', '\n']).to_string())
}

/// `parseHTTPException` → `Exception.Error()` (`code: <code>, message: <message>`).
fn parse_http_exception(text: &str, header_code: &str) -> Option<String> {
    let mut msg = trim_space(text);
    let mut code: Option<i64> = None;
    if let Some((len, digits)) = code_prefix(msg)
        && let Ok(c) = digits.parse::<i32>()
        && c > 0
    {
        code = Some(i64::from(c));
        msg = &msg[len..];
    }
    if !header_code.is_empty()
        && let Ok(c) = header_code.parse::<i32>()
        && c > 0
    {
        code = Some(i64::from(c));
    }
    let code = code?;
    let mut msg = msg.to_string();
    if let Some(idx) = msg.find(": ")
        && idx > 0
    {
        let cand = &msg[..idx];
        if !cand.contains([' ', '\t', '\r', '\n']) && cand.to_lowercase().contains("exception") {
            msg = trim_space(&msg[idx + 1..]).to_string();
        }
    }
    Some(format!("code: {code}, message: {msg}"))
}

/// `newHTTPError(...).Error()`.
fn http_error(status: u16, header_code: &str, body: &[u8]) -> Result<String> {
    // Go's string of the body: bytes that are not UTF-8 are kept (ADR-018 escapes).
    let full = schema_rs::gostr::from_go_bytes(body).into_owned();
    let mut text = full.as_str();
    let owned;
    if let Some(m) = exception_text_from_block(text) {
        owned = m;
        text = &owned;
    } else if !header_code.is_empty()
        && let Some(idx) = text.rfind(&format!("Code: {header_code}."))
    {
        text = &text[idx..];
    }
    if let Some(e) = parse_http_exception(text, header_code) {
        return Ok(format!("[HTTP {status}] {e}"));
    }
    Ok(format!(
        "[HTTP {status}] response body: {}",
        gojson::quote::quote_bytes_str(body)
    ))
}

const CONN_BROKEN: &str = "net/http: HTTP/1.x transport connection broken: ";

/// A response that failed to parse (`net/http: HTTP/1.x transport connection broken: ...`)
/// is only deterministic in Go when the server answered after reading the request: from a
/// server that speaks first (a MySQL port, SSH, SMTP, ...) Go's `readLoop` may parse it
/// before `writeLoop` writes anything, and then prints the bare error (`nothingWrittenError`),
/// `Unsolicited response received on idle HTTP channel` on stderr, or a write error, at
/// random. Kept: a TLS alert record (`\x15\x03...`, the answer of a TLS port to the request
/// bytes; TLS servers never speak first).
fn response_read_race(t: &str) -> bool {
    match t.find(CONN_BROKEN) {
        None => false,
        Some(i) => !t[i + CONN_BROKEN.len()..].starts_with("malformed HTTP response \"\\x15\\x03"),
    }
}

/// Decompress `Content-Encoding` the way `HTTPReaderWriter.NewReader` does.
fn decode_body(
    method: Method,
    content_encoding: &str,
    uncompressed: bool,
    body: Vec<u8>,
) -> Result<Vec<u8>> {
    if uncompressed || method.name() != content_encoding {
        return Ok(body);
    }
    match method {
        Method::Gzip => gohttp::http::gunzip_bytes(&body).map_err(from_gohttp),
        Method::Deflate => zlib_decode(&body),
        Method::Brotli => {
            use std::io::Read;
            let mut out = Vec::new();
            brotli_decompressor::Decompressor::new(&body[..], 4096)
                .read_to_end(&mut out)
                .map_err(|e| Error::Go(format!("brotli: {e}")))?;
            Ok(out)
        }
        _ => Ok(body),
    }
}

/// `compress/zlib` reader over a whole body: the header checks with Go's texts, then the
/// stream.
fn zlib_decode(body: &[u8]) -> Result<Vec<u8>> {
    if body.len() < 2 {
        return Err(Error::Go(if body.is_empty() {
            "EOF".into()
        } else {
            "unexpected EOF".into()
        }));
    }
    let h = u16::from_be_bytes([body[0], body[1]]);
    if body[0] & 0x0f != 8 || body[0] >> 4 > 7 || !h.is_multiple_of(31) {
        return Err(Error::Go("zlib: invalid header".into()));
    }
    if body[1] & 0x20 != 0 {
        return Err(Error::Go("zlib: invalid dictionary".into()));
    }
    miniz_oxide::inflate::decompress_to_vec_zlib(body).map_err(|e| {
        Error::Go(match e.status {
            miniz_oxide::inflate::TINFLStatus::FailedCannotMakeProgress => {
                "unexpected EOF".to_string()
            }
            miniz_oxide::inflate::TINFLStatus::Adler32Mismatch => "zlib: invalid checksum".into(),
            _ => "flate: corrupt input before offset 0".into(),
        })
    })
}

/// Read native compressed frames to the end (`io.ReadAll` over a compressed
/// `chproto.Reader`): `None` unless every frame decodes and the stream ends cleanly.
fn native_decompress_all(body: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < body.len() {
        let mut rd = |b: &mut [u8]| -> Result<()> {
            let end = pos + b.len();
            let src = body
                .get(pos..end)
                .ok_or_else(|| Error::Go("unexpected EOF".into()))?;
            b.copy_from_slice(src);
            pos = end;
            Ok(())
        };
        out.extend(crate::compress::read_frame(&mut rd).ok()?);
        if out.len() >= MAX_ERROR_BODY {
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Read a body to its end or its first error: (the bytes read, Go's error text).
fn read_partial(body: &mut gohttp::http::Body) -> (Vec<u8>, Option<String>) {
    use std::io::Read;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match body.read(&mut buf) {
            Ok(0) => return (out, None),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return (out, Some(gohttp::tls::go_error_of(&e).to_string())),
        }
    }
}

impl HttpConn {
    /// `dialHttp`: the URL, the transport and the server hello query.
    pub fn open(opt: &Options, addr: &str) -> Result<HttpConn> {
        Self::open_logged(opt, addr, 1, &Logger::new(opt.debug))
    }

    pub(crate) fn open_logged(
        opt: &Options,
        addr: &str,
        conn_id: u64,
        base: &Logger,
    ) -> Result<HttpConn> {
        let log = base.with(&[
            ("conn_id", Val::from(conn_id)),
            ("remote_addr", Val::from(addr)),
            ("protocol", Val::from("http")),
        ]);
        let mut u = Url {
            scheme: opt.scheme.clone(),
            host: addr.to_string(),
            path: opt.http_path.clone(),
            ..Default::default()
        };
        let mut q = Values::new();
        if !opt.database.is_empty() {
            url::values_set(&mut q, "database", &opt.database);
        }
        let (method, level) = match opt.compression {
            Some(c) => (c.method, c.level),
            None => (Method::None, 0),
        };
        // createCompressionPool
        match method {
            Method::Gzip if !(-2..=9).contains(&level) => {
                return Err(Error::Go(format!(
                    "gzip: invalid compression level: {level}"
                )));
            }
            Method::Deflate if !(-2..=9).contains(&level) => {
                return Err(Error::Go(format!(
                    "zlib: invalid compression level: {level}"
                )));
            }
            // brotli.NewWriterLevel clamps any level.
            _ => {}
        }
        for (k, v) in &opt.settings {
            url::values_set(&mut q, k, &v.text());
        }
        url::values_set(&mut q, "default_format", "Native");
        url::values_set(
            &mut q,
            "client_protocol_version",
            &CLIENT_TCP_PROTOCOL_VERSION.to_string(),
        );
        u.raw_query = url::values_encode(&q);

        let tls = opt.tls.as_ref().map(|t| gohttp::tls::Config {
            server_name: t.server_name.clone(),
            insecure_skip_verify: t.skip_verify,
            ..Default::default()
        });
        let lifetime = Duration::from_nanos(opt.conn_max_lifetime_ns.unsigned_abs());
        let transport = Transport {
            tls_client_config: tls,
            proxy: match &opt.http_proxy {
                Some(p) => Proxy::Url(p.clone()),
                None => Proxy::FromEnvironment,
            },
            disable_compression: true,
            // A negative DialTimeout is a deadline already past: the shortest timeout.
            dial_timeout: Some(if opt.dial_timeout_negative {
                Duration::from_nanos(1)
            } else {
                opt.dial_timeout
            }),
            tls_handshake_timeout: None,
            // ResponseHeaderTimeout: net/http ignores a value that is not positive.
            response_header_timeout: (!opt.read_timeout_negative).then_some(opt.read_timeout),
            idle_conn_timeout: (opt.conn_max_lifetime_ns > 0).then_some(lifetime),
            max_idle_conns_per_host: 1,
            force_attempt_http2: false,
            custom_dial: true,
            ..Default::default()
        };
        let mut h = HttpConn {
            client: Client {
                transport,
                timeout: None,
            },
            url: u,
            username: opt.username.clone(),
            password: opt.password.clone(),
            secure: opt.tls.is_some(),
            user_agent: crate::dsn::client_name(&opt.products),
            compression: method,
            level,
            revision: CLIENT_TCP_PROTOCOL_VERSION,
            version: String::new(),
            tz: "UTC".into(),
            log,
        };
        h.log.debug("querying server info via HTTP", &[]);
        let hello = h
            .query(
                "SELECT displayName(), version(), revision(), timezone()",
                &[],
            )
            .map_err(|e| match e {
                Error::Go(t) => Error::Go(format!(
                    "failed to query server hello: failed to query server hello info: {t}"
                )),
                other => other,
            })?;
        let Some((block, i)) = hello.rows().next() else {
            return Err(Error::Go(
                "failed to query server hello: no rows returned for server hello query".into(),
            ));
        };
        let row = Row { block, i };
        let hello_err = |t: String| Error::Go(format!("failed to query server hello: {t}"));
        if row.width() != 4 {
            return Err(hello_err(format!(
                "clickhouse [Scan]: expected {} destination arguments in Scan, not 4",
                row.width()
            )));
        }
        let scan = |r: Result<String>| r.map_err(|e| hello_err(e.to_string()));
        let _display_name = scan(row.string(0))?;
        h.version = scan(row.string(1))?;
        h.revision = u64::from(row.u32(2).map_err(|e| hello_err(e.to_string()))?);
        let tz = scan(row.string(3))?;
        h.tz = crate::native::load_timezone(&tz).map_err(|e| {
            hello_err(format!(
                "failed to load timezone from server hello query: {e}"
            ))
        })?;
        Ok(h)
    }

    /// `httpConnect.ping`.
    pub fn ping(&mut self) -> Result<()> {
        let r = self.query("SELECT 1", &[])?;
        if r.columns() == ["1"] {
            return Ok(());
        }
        Err(Error::Go(
            "clickhouse [ping]:: cannot ping clickhouse".into(),
        ))
    }

    /// `httpConnect.query` read to the end.
    pub fn query(&mut self, query: &str, args: &[&str]) -> Result<QueryResult> {
        self.query_conn(query, args).map_err(|e| e.err)
    }

    pub(crate) fn query_conn(
        &mut self,
        query: &str,
        args: &[&str],
    ) -> std::result::Result<QueryResult, ConnError> {
        self.log.debug("HTTP query", &[("sql", Val::from(query))]);
        let body = crate::bind::bind(query, args)
            .map_err(|e| Error::Go(format!("bindQueryOrAppendParameters: {e}")))?;
        let mut req = Request::new("POST", &self.url.string(), Some(body.into_bytes()))
            .map_err(from_gohttp)?;
        // applyOptionsToRequest
        if self.secure {
            if !self.username.is_empty() {
                req.header.set("X-ClickHouse-User", &self.username);
                if !self.password.is_empty() {
                    req.header.set("X-ClickHouse-Key", &self.password);
                    req.header.set("X-ClickHouse-SSL-Certificate-Auth", "off");
                } else {
                    req.header.set("X-ClickHouse-SSL-Certificate-Auth", "on");
                }
            }
        } else if !self.username.is_empty() {
            req.url.user = Some(if self.password.is_empty() {
                Userinfo::user(&self.username)
            } else {
                Userinfo::user_password(&self.username, &self.password)
            });
        }
        req.header.set("User-Agent", &self.user_agent);
        let native_compressed = matches!(self.compression, Method::Lz4 | Method::Zstd);
        match self.compression {
            Method::Gzip | Method::Deflate | Method::Brotli => {
                req.header.add("Accept-Encoding", self.compression.name());
            }
            _ => {}
        }
        // createRequest: the query settings, then Encode.
        let mut q = req.url.query().map_err(from_gohttp)?;
        if native_compressed {
            url::values_set(&mut q, "compress", "1");
            url::values_set(
                &mut q,
                "network_compression_method",
                &self.compression.name().to_uppercase(),
            );
            if self.compression == Method::Zstd && self.level > 0 {
                url::values_set(
                    &mut q,
                    "network_zstd_compression_level",
                    &self.level.to_string(),
                );
            }
        }
        req.url.raw_query = url::values_encode(&q);

        let mut res = self.client.do_request(req).map_err(|e| match e {
            gohttp::Error::Go(t) => {
                // A server that speaks first (a MySQL port, SSH, ...): Go's readLoop and
                // writeLoop race over which error is printed; the port prints the parse
                // error of what the server sent (one of Go's outcomes, ADR-026).
                let _ = response_read_race(&t);
                ConnError {
                    broken: broken_http_error(&t),
                    err: Error::Go(format!("sendQuery: {t}")),
                }
            }
            gohttp::Error::Unsupported(t) => Error::Unsupported(t).into(),
        })?;
        let encoding = res.header.get("Content-Encoding").to_string();
        if res.status_code != 200 {
            let status = res.status_code;
            let code = res.header.get("X-ClickHouse-Exception-Code").to_string();
            let read = res
                .body
                .read_all()
                .map_err(|e| Error::Go(e.to_string()))
                .and_then(|raw| decode_body(self.compression, &encoding, res.uncompressed, raw));
            let mut body = match read {
                Ok(b) => b,
                Err(e) => {
                    // readRawResponse failed: a typed exception from the header if any.
                    let text = match code.parse::<i32>() {
                        Ok(c) if c > 0 => {
                            format!("code: {c}, message: failed to read response body: {e}")
                        }
                        _ => format!("failed to read response: {e}"),
                    };
                    return Err(Error::Go(format!("sendQuery: [HTTP {status}] {text}")).into());
                }
            };
            body.truncate(MAX_ERROR_BODY);
            if native_compressed && let Some(d) = native_decompress_all(&body) {
                body = d;
                body.truncate(MAX_ERROR_BODY);
            }
            return Err(
                Error::Go(format!("sendQuery: {}", http_error(status, &code, &body)?)).into(),
            );
        }
        if res.content_length == 0 {
            return Ok(QueryResult {
                header: Vec::new(),
                blocks: Vec::new(),
            });
        }
        // A body that breaks off: what was read is decoded; the read error is the first
        // block's (or, after it, dropped by tbls; see decode).
        let (raw, read_err) = read_partial(&mut res.body);
        let body = decode_body(self.compression, &encoding, res.uncompressed, raw)
            .map_err(|e| Error::Go(format!("NewReader: {e}")))?;
        Ok(self.decode(&body, native_compressed, read_err)?)
    }

    fn decode(
        &self,
        body: &[u8],
        compressed: bool,
        read_err: Option<String>,
    ) -> Result<QueryResult> {
        let mut r = Reader::new(Cursor::new(body.to_vec()));
        let read_one = |r: &mut Reader| -> Result<Option<crate::native::Block>> {
            if r.at_eof()? {
                return Ok(None);
            }
            r.set_compressed(compressed)?;
            let b = decode_block(r, self.revision, &self.tz)?;
            r.set_compressed(false)?;
            Ok(Some(b))
        };
        // At the end of a compressed stream clickhouse-go's readData fails with a wrapped
        // io.EOF and logs it before treating it as the end (its %+v adds ch-go's stack
        // frames, file paths of Go's build machine, which are left out here).
        let end_of_compressed = || {
            if compressed {
                self.log.error(
                    "HTTP read data: decode error while parsing exception block",
                    &[(
                        "error",
                        Val::from("read: read: read next block: header: EOF"),
                    )],
                );
            }
        };
        let first = match read_one(&mut r) {
            Ok(b) => b,
            Err(e) => {
                // readData: a framed exception in what was read is the error.
                let s = String::from_utf8_lossy(body);
                if body.len() <= 32 * 1024 && s.contains("__exception__\r\n") {
                    let s = schema_rs::gostr::from_go_bytes(body).into_owned();
                    if let Some(msg) = exception_text_from_block(&s)
                        && let Some(e) = parse_http_exception(&msg, "")
                    {
                        return Err(Error::Go(format!("readData: {e}")));
                    }
                }
                let e = match (&read_err, &e) {
                    (Some(r), Error::Go(t)) if t.ends_with("EOF") => r.clone(),
                    _ => e.to_string(),
                };
                return Err(Error::Go(format!(
                    "readData: block decode for exception: {e}"
                )));
            }
        };
        let Some(first) = first else {
            end_of_compressed();
            return Ok(QueryResult {
                header: Vec::new(),
                blocks: Vec::new(),
            });
        };
        let header = first
            .columns
            .iter()
            .map(|(n, t, _)| (n.clone(), t.clone()))
            .collect();
        let mut blocks = Vec::new();
        if first.rows != 0 {
            blocks.push(first);
        }
        loop {
            match read_one(&mut r) {
                Ok(None) => {
                    end_of_compressed();
                    break;
                }
                Ok(Some(b)) => {
                    if b.rows != 0 {
                        blocks.push(b);
                    }
                }
                // After the first block the error goes to rows.Err(), which tbls never
                // reads: the result ends here (one of Go's outcomes, ADR-026).
                Err(e) => {
                    self.log.error(
                        "HTTP read data: decode error while parsing exception block",
                        &[("error", Val::from(e.to_string()))],
                    );
                    break;
                }
            }
        }
        Ok(QueryResult { header, blocks })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_responses_of_servers_that_may_speak_first() {
        let u = "Post \"http://default@127.0.0.1:33308?database=w7db\": ";
        // A MySQL greeting: Go prints this, the bare error or a write error at random.
        assert!(response_read_race(&format!(
            "{u}net/http: HTTP/1.x transport connection broken: malformed HTTP response \"J\\x00\\x00\\x00\""
        )));
        assert!(response_read_race(&format!(
            "{u}net/http: HTTP/1.x transport connection broken: unexpected EOF"
        )));
        // A TLS port's alert answers the request bytes (Go: always this text).
        assert!(!response_read_race(&format!(
            "{u}net/http: HTTP/1.x transport connection broken: malformed HTTP response \"\\x15\\x03\\x03\\x00\\x02\\x02\\x16\""
        )));
        assert!(!response_read_race(&format!("{u}EOF")));
    }

    #[test]
    fn http_error_texts() {
        let body = b"Code: 81. DB::Exception: Database nope does not exist. (UNKNOWN_DATABASE) (version 24.4.4.113 (official build))\n";
        assert_eq!(
            http_error(404, "81", body).ok(),
            Some("[HTTP 404] code: 81, message: Database nope does not exist. (UNKNOWN_DATABASE) (version 24.4.4.113 (official build))".into())
        );
        assert_eq!(
            http_error(502, "", b"bad gateway").ok(),
            Some("[HTTP 502] response body: \"bad gateway\"".into())
        );
        let framed = "xx\r\n__exception__\r\nABCDEFGHIJKLMNOP\r\nCode: 60. DB::Exception: no table. (UNKNOWN_TABLE)\n52 ABCDEFGHIJKLMNOP\r\n__exception__\r\n";
        assert_eq!(
            exception_text_from_block(framed).as_deref(),
            Some("Code: 60. DB::Exception: no table. (UNKNOWN_TABLE)")
        );
    }
}
