//! The parts of `github.com/google/go-github/v90/github` ghfs uses, on the HTTP client
//! go-github-client builds:
//!
//! ```go
//! t := &http.Transport{DialContext: (&net.Dialer{Timeout: 5s}).DialContext, TLSHandshakeTimeout: 5s}
//! client := &http.Client{Timeout: 30s, Transport: roundTripper{t, token}} // sets "Authorization: token <t>" on every request
//! ```
//!
//! That transport has no proxy (`Proxy` is nil: `HTTPS_PROXY` is ignored), no HTTP/2 (a
//! custom dialer turns it off) and no ALPN. `Client.Do` follows redirects, and the round
//! tripper sets the token on every hop. Requests: `NewRequest` (path traversal check, base URL
//! resolution, `Accept`, `User-Agent: go-github/v90.0.0`, `X-Github-Api-Version: 2022-11-28`),
//! `bareDo` (the primary rate-limit pre-check, `*url.Error` URL sanitizing, rate tracking,
//! `CheckResponse` and its error types) and `Do` (`json.NewDecoder(resp.Body).Decode(v)`).
//!
//! The client's 30 s timeout is not reproduced: a request still running after 30 s declines
//! (Go would report `... (Client.Timeout exceeded ...)`).

use std::collections::HashMap;
use std::io::Read;
use std::time::Duration;

use gohttp::http::{Header, Request, Response, Transport};
use gohttp::url::{self, Url};

use crate::Error;
use crate::godecode::{self, DecodeError, Val};
use crate::gotime;

const USER_AGENT: &str = "go-github/v90.0.0";
const MEDIA_TYPE_V3: &str = "application/vnd.github.v3+json";
const API_VERSION: &str = "2022-11-28";
const MAX_ERROR_BODY: usize = 1 << 20;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn from_http(e: gohttp::Error) -> Error {
    match e {
        gohttp::Error::Go(m) => Error::Go(m),
        gohttp::Error::Unsupported(r) => Error::Unsupported(format!("gohttp: {r}")),
    }
}

fn go_quote(s: &str) -> Result<String, Error> {
    url::goquote::go_quote(s).map_err(from_http)
}

/// The rate-limit headers (`github.Rate`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Rate {
    limit: i64,
    remaining: i64,
    /// `None`: the zero time.
    reset: Option<i64>,
}

/// `strconv.Atoi` / `ParseInt(s, 10, 64)` with the error ignored: 0 on a syntax error, the
/// clamped value on a range error.
fn atoi_lenient(s: &str) -> i64 {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..).unwrap_or_default()),
        Some(b'+') => (false, s.get(1..).unwrap_or_default()),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    match godecode::parse_int(s) {
        Some(v) => v,
        None if neg => i64::MIN,
        None => i64::MAX,
    }
}

/// `parseRate`.
fn parse_rate(h: &Header) -> Rate {
    let mut r = Rate::default();
    let l = h.get("X-Ratelimit-Limit");
    if !l.is_empty() {
        r.limit = atoi_lenient(l);
    }
    let rem = h.get("X-Ratelimit-Remaining");
    if !rem.is_empty() {
        r.remaining = atoi_lenient(rem);
    }
    let reset = h.get("X-Ratelimit-Reset");
    if !reset.is_empty() {
        let v = atoi_lenient(reset);
        if v != 0 {
            r.reset = Some(v);
        }
    }
    r
}

/// `GetRateLimitCategory(method, path)` for GET requests (the category index).
fn rate_limit_category(path: &str) -> u8 {
    if path.starts_with("/search/code") {
        9
    } else if path.starts_with("/search/") {
        1
    } else if path == "/graphql" {
        2
    } else if path.ends_with("/code-scanning/sarifs") {
        5
    } else if path.starts_with("/scim/") {
        7
    } else if path.ends_with("/audit-log") {
        10
    } else if path.starts_with("/repos/") && path.ends_with("/dependency-graph/sbom") {
        11
    } else {
        0
    }
}

/// `sanitizeURL(u).String()` for a URL text (kept as is when it does not parse).
fn sanitize_url(s: &str) -> Result<String, Error> {
    let Ok(mut u) = url::parse(s) else {
        return Ok(s.to_string());
    };
    let mut params = url::parse_query(&u.raw_query)
        .map(|x| x.0)
        .unwrap_or_default();
    let mut redacted = false;
    for p in ["client_secret", "access_token", "token"] {
        if !url::values_get(&params, p).is_empty() {
            url::values_set(&mut params, p, "REDACTED");
            redacted = true;
        }
    }
    if redacted {
        u.raw_query = url::values_encode(&params);
    }
    Ok(u.string())
}

/// Splits Go's `*url.Error` text `Op "URL": err` into (op, URL, err).
fn split_url_error(t: &str) -> Option<(&str, String, &str)> {
    let (op, rest) = t.split_once(' ')?;
    let rest = rest.strip_prefix('"')?;
    // The quoted URL ends at the first unescaped quote.
    let mut end = None;
    let mut esc = false;
    for (i, c) in rest.char_indices() {
        if esc {
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '"' {
            end = Some(i);
            break;
        }
    }
    let end = end?;
    let quoted = rest.get(..end)?;
    let tail = rest.get(end + 1..)?.strip_prefix(": ")?;
    let u = unquote_go(quoted)?;
    Some((op, u, tail))
}

/// The inverse of `strconv.Quote` for the escapes it writes (`\"`, `\\`, `\a`.., `\xNN`,
/// `\uNNNN`, `\UNNNNNNNN`); `None` for anything else.
fn unquote_go(s: &str) -> Option<String> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c != b'\\' {
            out.push(c);
            i += 1;
            continue;
        }
        let e = *b.get(i + 1)?;
        i += 2;
        let hex = |n: usize, i: usize| -> Option<u32> {
            u32::from_str_radix(std::str::from_utf8(b.get(i..i + n)?).ok()?, 16).ok()
        };
        match e {
            b'"' => out.push(b'"'),
            b'\\' => out.push(b'\\'),
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(11),
            b'x' => {
                out.push(u8::try_from(hex(2, i)?).ok()?);
                i += 2;
            }
            b'u' | b'U' => {
                let n = if e == b'u' { 4 } else { 8 };
                let ch = char::from_u32(hex(n, i)?)?;
                let mut tmp = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                i += n;
            }
            _ => return None,
        }
    }
    let s = String::from_utf8(out).ok()?;
    Some(s)
}

/// bareDo's handling of a `*url.Error` from `Client.Do`: its URL sanitized.
fn url_error_text(t: String) -> Result<Error, Error> {
    let Some((op, u, tail)) = split_url_error(&t) else {
        return Err(Error::Unsupported(format!(
            "unrecognized url.Error text {t:?}"
        )));
    };
    if tail.contains("Client.Timeout") {
        return Err(Error::Unsupported("the client timeout expired".into()));
    }
    if format!("{op} {}: {tail}", go_quote(&u)?) != t {
        return Err(Error::Unsupported(format!("url.Error URL quoting {t:?}")));
    }
    let s = sanitize_url(&u)?;
    Ok(Error::Go(format!("{op} {}: {tail}", go_quote(&s)?)))
}

/// `URL.ResolveReference` (`resolvePath`, `setPath`).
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
    for e in full.split('/') {
        elem = e;
        match e {
            "." => first = false,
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

fn set_path(u: &mut Url, p: &str) -> Result<(), Error> {
    let path = url::unescape(p, url::Mode::Path).map_err(from_http)?;
    u.raw_path = if url::escape(&path, url::Mode::Path) == p {
        String::new()
    } else {
        p.to_string()
    };
    u.path = path;
    Ok(())
}

pub(crate) fn resolve_reference(base: &Url, r: &Url) -> Result<Url, Error> {
    let mut u = r.clone();
    if r.scheme.is_empty() {
        u.scheme = base.scheme.clone();
    }
    if !r.scheme.is_empty() || !r.host.is_empty() || r.user.is_some() {
        set_path(&mut u, &resolve_path(&r.escaped_path(), ""))?;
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
    set_path(
        &mut u,
        &resolve_path(&base.escaped_path(), &r.escaped_path()),
    )?;
    Ok(u)
}

/// What one `Client.Do` (or `Transport.RoundTrip`) returned, with the body read the way the
/// caller reads it.
pub struct Sent {
    pub status_code: u16,
    pub header: Header,
    /// The URL of the last request (`resp.Request.URL`).
    pub request_url: String,
    /// The body bytes read, and the read error that ended them, if any.
    pub data: Vec<u8>,
    pub read_err: Option<Error>,
}

/// How the body is read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyRead {
    /// `json.NewDecoder(resp.Body).Decode(v)`: until the first value is complete.
    Decode,
    /// `io.ReadAll(io.LimitReader(resp.Body, 1 MiB))`.
    ErrorBody,
}

fn read_chunk(r: &mut dyn Read, buf: &mut [u8]) -> Result<usize, Error> {
    loop {
        match r.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(from_http(gohttp::tls::go_error_of(&e))),
        }
    }
}

/// Whether `json.Decoder` returns without reading more after `data`: the first value is
/// complete and either more bytes follow or it cannot grow (an object, array, string or
/// literal ends at its last byte; a number needs the next byte), or there is a syntax error
/// (`EOF` / `unexpected EOF` still wait for more).
fn decoder_done(data: &[u8]) -> bool {
    match ::gojson::decoder_first_value(data) {
        Ok((pos, end)) => {
            end < data.len() || !matches!(data.get(pos), Some(b'-' | b'0'..=b'9') | None)
        }
        Err(m) => m != "EOF" && m != "unexpected EOF",
    }
}

/// Bodies up to this size are checked after every short read (the server may stall right
/// after the value, as Go then returns without reading more); longer ones on doubling sizes.
const CHECK_EVERY_READ: usize = 1 << 20;

/// How far past the point where the decoder is done the rest of the body is still read.
const DRAIN_LIMIT: usize = 64 << 10;

/// Reads a body as `json.Decoder` does: it stops once the decoder is done (see
/// [`decoder_done`]; datasource-http-rs `decode_stream`).
///
/// Go's body signals EOF together with the bytes that end it (a Content-Length body read to
/// its end; gzip, whose reader pulls the whole raw body; a chunked body whose last chunk is
/// buffered), and that returns the connection to the pool for the next request. So when the
/// decoder is done and the body may be complete, the rest is read (up to [`DRAIN_LIMIT`]) to
/// its EOF; a Content-Length body not read to its end is left (Go reads nothing more: the
/// server may be stalling). `content_length` is `resp.ContentLength` (-1: unknown), `gzip`
/// whether the body is transparently decompressed.
fn read_for_decode(
    body: &mut dyn Read,
    content_length: i64,
    gzip: bool,
) -> (Vec<u8>, Option<Error>) {
    let mut data: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 32 << 10];
    let mut next_check = 64usize;
    let mut drain_until: Option<usize> = None;
    loop {
        match read_chunk(body, &mut buf) {
            Ok(0) => return (data, None),
            Err(e) => return (data, Some(e)),
            Ok(n) => {
                data.extend_from_slice(buf.get(..n).unwrap_or_default());
                if let Some(limit) = drain_until {
                    if data.len() > limit {
                        return (data, None);
                    }
                    continue;
                }
                let short = n < buf.len() && data.len() <= CHECK_EVERY_READ;
                if short || data.len() >= next_check {
                    if data.len() >= next_check {
                        next_check = data.len().saturating_mul(2);
                    }
                    if decoder_done(&data) {
                        let whole = gzip
                            || content_length < 0
                            || i64::try_from(data.len()).is_ok_and(|l| l == content_length);
                        if !whole {
                            return (data, None);
                        }
                        drain_until = Some(data.len().saturating_add(DRAIN_LIMIT));
                    }
                }
            }
        }
    }
}

fn read_limited(body: &mut dyn Read) -> (Vec<u8>, Option<Error>) {
    let mut data: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 32 << 10];
    while data.len() < MAX_ERROR_BODY {
        let want = (MAX_ERROR_BODY - data.len()).min(buf.len());
        match read_chunk(body, buf.get_mut(..want).unwrap_or_default()) {
            Ok(0) => break,
            Err(e) => return (data, Some(e)),
            Ok(n) => data.extend_from_slice(buf.get(..n).unwrap_or_default()),
        }
    }
    (data, None)
}

fn finish(mut resp: Response, request_url: String, how: BodyRead) -> Sent {
    let (data, read_err) = match how {
        BodyRead::Decode => read_for_decode(&mut resp.body, resp.content_length, resp.uncompressed),
        BodyRead::ErrorBody => read_limited(&mut resp.body),
    };
    Sent {
        status_code: resp.status_code,
        header: resp.header.clone(),
        request_url,
        data,
        read_err,
    }
}

fn with_token(req: &Request, token: &str) -> Request {
    let mut r = req.clone();
    r.header.set("Authorization", &format!("token {token}"));
    r
}

fn check_no_userinfo(u: &Url) -> Result<(), Error> {
    if u.user.is_some() {
        return Err(Error::Unsupported(
            "a URL with user info (net/http basic auth under the token round tripper)".into(),
        ));
    }
    Ok(())
}

/// `http.Client.Do` (redirects as Go's default `CheckRedirect`) on the token round tripper;
/// the body is read as `how` for 2xx except 202, else as an error body. Errors are Go's
/// `*url.Error` texts.
fn client_do(transport: &Transport, token: &str, ireq: Request) -> Result<Sent, Error> {
    let mut reqs: Vec<Request> = Vec::new();
    let mut req = ireq.clone();
    let mut prev: Option<Response> = None;
    loop {
        if let Some(mut p) = prev.take() {
            let loc = p.header.get("Location").to_string();
            if loc.is_empty() {
                // A 3xx without Location is returned as is (an error response).
                return Ok(finish(p, req.url.string(), BodyRead::ErrorBody));
            }
            let parsed = url::parse(&loc)
                .map_err(from_http)
                .and_then(|r| resolve_reference(&req.url, &r));
            let u = match parsed {
                Ok(u) => u,
                Err(Error::Go(inner)) => {
                    return Err(Error::Go(format!(
                        "Get {}: failed to parse Location header {}: {inner}",
                        go_quote(&req.url.string())?,
                        go_quote(&loc)?
                    )));
                }
                Err(e) => return Err(e),
            };
            check_no_userinfo(&u)?;
            let mut next = Request {
                method: "GET".into(),
                url: u,
                header: Header::new(),
                body: None,
                host: String::new(),
                close: false,
            };
            for (k, vs) in ireq.header.iter() {
                for v in vs {
                    next.header.add(k, v);
                }
            }
            if let Some(last) = reqs.last() {
                let r = if last.url.scheme == "https" && next.url.scheme == "http" {
                    String::new()
                } else {
                    last.url.string()
                };
                if !r.is_empty() {
                    next.header.set("Referer", &r);
                }
            }
            // io.CopyN(io.Discard, resp.Body, 2048) before closing (connection reuse).
            if p.content_length == -1 || p.content_length <= 2048 {
                let mut sink = [0u8; 2048];
                let mut left = sink.len();
                while left > 0 {
                    match p.body.read(sink.get_mut(..left).unwrap_or_default()) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => left -= n,
                    }
                }
            }
            drop(p);
            if reqs.len() >= 10 {
                return Err(Error::Go(format!(
                    "Get {}: stopped after 10 redirects",
                    go_quote(&loc)?
                )));
            }
            req = next;
        }
        reqs.push(req.clone());
        let sent = with_token(&req, token);
        let r = match transport.round_trip(&sent) {
            Ok(r) => r,
            Err(gohttp::Error::Go(t)) => {
                return Err(Error::Go(format!(
                    "Get {}: {t}",
                    go_quote(&req.url.string())?
                )));
            }
            Err(e) => return Err(from_http(e)),
        };
        if matches!(r.status_code, 301..=303 | 307 | 308) {
            prev = Some(r);
            continue;
        }
        let how = body_mode(r.status_code);
        return Ok(finish(r, req.url.string(), how));
    }
}

fn body_mode(status: u16) -> BodyRead {
    if (200..=299).contains(&status) && status != 202 {
        BodyRead::Decode
    } else {
        BodyRead::ErrorBody
    }
}

/// The result of `json.NewDecoder(body).Decode(&x)` for `x` of root type `root` (`**T`):
/// `Ok(None)` when `x` stays nil (`null`) and `Err(Eof)` for an empty body.
pub(crate) enum Decoded {
    Value(Option<Val>),
    Eof,
}

/// Whether Go's error text for a syntax error can depend on where the reads of the body
/// ended (datasource-http-rs `read_size_dependent`).
fn read_size_dependent(msg: &str) -> bool {
    let high_byte = msg
        .match_indices("\\x")
        .any(|(i, _)| matches!(msg.as_bytes().get(i + 2), Some(b'8'..=b'9' | b'a'..=b'f')));
    !msg.is_ascii() || high_byte || msg.contains("escape")
}

pub(crate) fn decode_body(
    data: &[u8],
    read_err: Option<Error>,
    root: usize,
) -> Result<Decoded, Error> {
    match ::gojson::decoder_first_value(data) {
        Ok((s, e)) => {
            if read_err.is_some() && e == data.len() {
                return Err(Error::Unsupported(
                    "the body failed right after a complete JSON value".into(),
                ));
            }
            let slice = data.get(s..e).unwrap_or_default();
            let node = ::gojson::parse(slice).map_err(|m| {
                Error::Unsupported(format!("first JSON value does not parse alone: {m:?}"))
            })?;
            match godecode::decode_value(slice, &node, godecode::elem(root)) {
                Ok(Val::Zero) => Ok(Decoded::Value(None)),
                Ok(v) => Ok(Decoded::Value(Some(v))),
                Err(DecodeError::Go(m)) => Err(Error::Go(m)),
                Err(DecodeError::Custom(r) | DecodeError::Unsupported(r)) => {
                    Err(Error::Unsupported(r))
                }
            }
        }
        Err(m) => {
            if let Some(re) = read_err
                && (m == "EOF" || m == "unexpected EOF")
            {
                return Err(re);
            }
            if m == "EOF" {
                return Ok(Decoded::Eof);
            }
            if m == ::gojson::UNSUPPORTED_SYNTAX || read_size_dependent(&m) {
                return Err(Error::Unsupported(format!(
                    "JSON syntax error whose text is not reproduced: {m:?}"
                )));
            }
            Err(Error::Go(m))
        }
    }
}

/// `github.Client` as go-github-client's factory builds it.
pub struct Client {
    transport: Transport,
    token: String,
    base: Url,
    /// `time.Local` is UTC (for the rate-limit pre-check message).
    local_utc: bool,
    rate: HashMap<u8, Rate>,
}

/// `ErrorResponse` decoded from an error body (empty when the body is no valid one).
#[derive(Default)]
struct ErrorBody {
    message: String,
    errors: Vec<[String; 4]>,
    documentation_url: String,
}

fn error_body(data: &[u8], read_err: &Option<Error>) -> Result<ErrorBody, Error> {
    if read_err.is_some() {
        return Ok(ErrorBody::default());
    }
    Ok(parse_error_body(data)?.unwrap_or_default())
}

/// `json.Unmarshal(data, errorResponse)`: `None` when it fails (CheckResponse then resets
/// the error response).
fn parse_error_body(data: &[u8]) -> Result<Option<ErrorBody>, Error> {
    let Ok(node) = ::gojson::parse(data) else {
        return Ok(None);
    };
    let ty = crate::gotypes::ROOT_ERRORRESPONSE;
    let v = match godecode::decode_value(data, &node, godecode::elem(ty)) {
        Ok(v) => v,
        Err(DecodeError::Go(_) | DecodeError::Custom(_)) => return Ok(None),
        Err(DecodeError::Unsupported(r)) => return Err(Error::Unsupported(r)),
    };
    let sty = godecode::elem(ty);
    let (errs, ety) = v.field(sty, "errors");
    let eelem = godecode::slice_elem(ety);
    let errors = errs
        .items()
        .iter()
        .map(|e| {
            let f = |n: &str| e.field(eelem, n).0.str().to_string();
            [f("resource"), f("field"), f("code"), f("message")]
        })
        .collect();
    Ok(Some(ErrorBody {
        message: v.field(sty, "message").0.str().to_string(),
        errors,
        documentation_url: v.field(sty, "documentation_url").0.str().to_string(),
    }))
}

/// `%+v` of `[]github.Error`.
fn format_errors(errors: &[[String; 4]]) -> String {
    let errs: Vec<String> = errors
        .iter()
        .map(|[r, f, c, m]| format!("{{Resource:{r} Field:{f} Code:{c} Message:{m}}}"))
        .collect();
    format!("[{}]", errs.join(" "))
}

/// Go `json.Marshal(s)` of a string (HTML-escaped), for the probe output.
fn json_quote(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' | '\u{0}'..='\u{1f}' => {
                let v = c as u32;
                out.push_str("\\u");
                for shift in [12, 8, 4, 0] {
                    out.push(char::from(
                        HEX.get(((v >> shift) & 0xF) as usize)
                            .copied()
                            .unwrap_or(b'0'),
                    ));
                }
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// What `tests/probes/jsoncheck.go.txt` prints for `root` and `doc` (the decoding corpus).
#[doc(hidden)]
pub fn decode_probe(root: &str, doc: &[u8]) -> String {
    use crate::gotypes as t;
    if root == "ErrorResponse" {
        return match parse_error_body(doc) {
            Ok(None) => "reset".into(),
            Ok(Some(b)) => format!(
                "ok:{},{},{}",
                json_quote(&b.message),
                json_quote(&format_errors(&b.errors)),
                json_quote(&b.documentation_url)
            ),
            Err(_) => "unsupported".into(),
        };
    }
    let ty = match root {
        "Repository" => t::ROOT_REPOSITORY,
        "Branch" => t::ROOT_BRANCH,
        "Tree" => t::ROOT_TREE,
        _ => t::ROOT_BLOB,
    };
    let v = match decode_body(doc, None, ty) {
        Ok(Decoded::Eof) => return "eof".into(),
        Ok(Decoded::Value(None)) => return "nil".into(),
        Ok(Decoded::Value(Some(v))) => v,
        Err(Error::Go(m)) => return format!("err:{m}"),
        Err(Error::Unsupported(_)) => return "unsupported".into(),
    };
    let e = godecode::elem(ty);
    match root {
        "Repository" => format!("ok:{}", json_quote(v.field(e, "default_branch").0.str())),
        "Branch" => {
            let (c, cty) = v.field(e, "commit");
            format!("ok:{}", json_quote(c.field(cty, "sha").0.str()))
        }
        "Tree" => {
            let (entries, ety) = v.field(e, "tree");
            let ety = godecode::slice_elem(ety);
            let parts: Vec<String> = entries
                .items()
                .iter()
                .map(|x| {
                    ["type", "path", "sha", "mode"]
                        .iter()
                        .map(|f| json_quote(x.field(ety, f).0.str()))
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .collect();
            format!("ok:[{}]", parts.join(";"))
        }
        _ => {
            let c = v.field(e, "content").0;
            let cs = if c.is_nil() {
                "nil".to_string()
            } else {
                json_quote(c.str())
            };
            format!("ok:{},{cs}", json_quote(v.field(e, "encoding").0.str()))
        }
    }
}

impl Client {
    /// `github.NewClient(WithHTTPClient(httpClient(c)), WithURLs(&baseURL, &uploadURL))`.
    pub fn new(token: String, base: Url, local_utc: bool) -> Result<Client, Error> {
        check_no_userinfo(&base)?;
        let transport = Transport {
            // A tls.Config without NextProtos and no ForceAttemptHTTP2: HTTP/1.1, no ALPN.
            tls_client_config: Some(gohttp::tls::Config::default()),
            proxy: gohttp::http::Proxy::None,
            dial_timeout: Some(Duration::from_secs(5)),
            tls_handshake_timeout: Some(Duration::from_secs(5)),
            idle_conn_timeout: None,
            force_attempt_http2: false,
            ..Transport::default()
        };
        Ok(Client {
            transport,
            token,
            base,
            local_utc,
            rate: HashMap::new(),
        })
    }

    /// `Client.NewRequest(ctx, "GET", u, nil)` with the given `Accept`.
    pub fn new_request(&self, u: &str, accept: &str) -> Result<Request, Error> {
        if !self.base.path.ends_with('/') {
            return Err(Error::Go(format!(
                "baseURL must have a trailing slash, but {} does not",
                go_quote(&self.base.string())?
            )));
        }
        let r = url::parse(u).map_err(from_http)?;
        if r.path.split('/').any(|s| s == "..") {
            return Err(Error::Go(
                "path must not contain '..' due to auth vulnerability issue".into(),
            ));
        }
        let resolved = resolve_reference(&self.base, &r)?;
        let mut req = Request::new("GET", &resolved.string(), None).map_err(from_http)?;
        check_no_userinfo(&req.url)?;
        req.header.set("Accept", accept);
        req.header.set("User-Agent", USER_AGENT);
        req.header.set("X-Github-Api-Version", API_VERSION);
        Ok(req)
    }

    pub fn accept_v3() -> &'static str {
        MEDIA_TYPE_V3
    }

    /// `checkRateLimitBeforeDo`.
    fn check_rate_limit(&self, req: &Request, category: u8) -> Result<(), Error> {
        let Some(rate) = self.rate.get(&category) else {
            return Ok(());
        };
        let Some(reset) = rate.reset else {
            return Ok(());
        };
        if reset > i64::MAX - 62_135_596_800 {
            // time.Unix(reset, 0) wraps into the far past: Now().Before(it) is false.
            return Ok(());
        }
        let now = gotime::now_ns();
        if rate.remaining != 0 || i128::from(reset) * 1_000_000_000 <= now {
            return Ok(());
        }
        if !self.local_utc {
            return Err(Error::Unsupported(
                "rate-limit message with a time in a non-UTC time.Local".into(),
            ));
        }
        let Some(until) = gotime::unix_string_utc(reset) else {
            return Err(Error::Unsupported(
                "rate-limit reset outside years 1-9999".into(),
            ));
        };
        let u = sanitize_url(&req.url.string())?;
        Err(Error::Go(format!(
            "GET {u}: 403 API rate limit of {} still exceeded until {until}, not making remote request. {}",
            rate.limit,
            gotime::format_rate_reset(gotime::until_now(rate.reset))
        )))
    }

    /// `Client.Do(req, &v)` with `v` of root type `root`.
    pub fn do_decode(&mut self, req: Request, root: usize) -> Result<Option<Val>, Error> {
        let category = rate_limit_category(&req.url.path);
        self.check_rate_limit(&req, category)?;
        let sent = self.do_with_timeout(req)?;
        if sent.header.get("X-From-Cache").is_empty() {
            self.rate.insert(category, parse_rate(&sent.header));
        }
        let code = sent.status_code;
        if code == 202 {
            if let Some(e) = sent.read_err {
                return Err(e);
            }
            return Err(Error::Go(
                "job scheduled on GitHub side; try again later".into(),
            ));
        }
        if (200..=299).contains(&code) {
            return match decode_body(&sent.data, sent.read_err, root)? {
                Decoded::Value(v) => Ok(v),
                Decoded::Eof => Ok(None),
            };
        }
        Err(self.check_response_error(&sent)?)
    }

    /// The error `CheckResponse` returns for a non-2xx response.
    fn check_response_error(&self, sent: &Sent) -> Result<Error, Error> {
        let body = error_body(&sent.data, &sent.read_err)?;
        let code = sent.status_code;
        let u = sanitize_url(&sent.request_url)?;
        let h = &sent.header;
        if (code == 403 || code == 429) && h.get("X-Ratelimit-Remaining") == "0" {
            let rate = parse_rate(h);
            return Ok(Error::Go(format!(
                "GET {u}: {code} {} {}",
                body.message,
                gotime::format_rate_reset(gotime::until_now(rate.reset))
            )));
        }
        if (code == 403 || code == 429)
            && (body.documentation_url.ends_with("#abuse-rate-limits")
                || body.documentation_url.ends_with("secondary-rate-limits"))
        {
            let retry = if !h.get("Retry-After").is_empty() {
                Some(atoi_lenient(h.get("Retry-After")).wrapping_mul(1_000_000_000))
            } else if !h.get("X-Ratelimit-Reset").is_empty() {
                let secs = atoi_lenient(h.get("X-Ratelimit-Reset"));
                Some(gotime::until_now(Some(secs)))
            } else {
                None
            };
            let info = match retry {
                Some(d) if d > 0 => format!(
                    " [retry after {}]",
                    gotime::duration_string(gotime::round_second(d))
                ),
                _ => String::new(),
            };
            return Ok(Error::Go(format!("GET {u}: {code} {}{info}", body.message)));
        }
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            let loc = h.get("Location");
            let l = if loc.is_empty() {
                "<nil>".to_string()
            } else {
                match url::parse(loc) {
                    Ok(p) => sanitize_url(&p.string())?,
                    Err(_) => "<nil>".to_string(),
                }
            };
            return Ok(Error::Go(format!("GET {u}: {code} location {l}")));
        }
        // ErrorResponse (and TwoFactorAuthError, same text).
        Ok(Error::Go(format!(
            "GET {u}: {code} {} {}",
            body.message,
            format_errors(&body.errors)
        )))
    }

    /// `client.Do` under the client's 30 s timeout (a request running longer declines).
    fn do_with_timeout(&self, req: Request) -> Result<Sent, Error> {
        let transport = self.transport.clone();
        let token = self.token.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(client_do(&transport, &token, req));
        });
        match rx.recv_timeout(CLIENT_TIMEOUT) {
            Ok(Ok(s)) => {
                if let Some(Error::Go(m)) = &s.read_err
                    && m.contains("Client.Timeout")
                {
                    return Err(Error::Unsupported("the client timeout expired".into()));
                }
                Ok(s)
            }
            Ok(Err(Error::Go(t))) => Err(url_error_text(t)?),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(Error::Unsupported(
                "the request outlived the client's 30 s timeout".into(),
            )),
        }
    }

    /// `c.client.Transport.RoundTrip(req)` (GetBranch: no client, no timeout, no redirects),
    /// the body read for `json.NewDecoder(resp.Body).Decode` when the status is 200 (else
    /// GetBranch closes it unread). Go has no timeout here; a round trip still running after
    /// the client's 30 s declines rather than hang.
    pub fn round_trip_decode(&self, req: &Request) -> Result<Sent, Error> {
        let transport = self.transport.clone();
        let sent_req = with_token(req, &self.token);
        let url = req.url.string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = transport.round_trip(&sent_req).map_err(from_http).map(|r| {
                if r.status_code == 200 {
                    finish(r, url, BodyRead::Decode)
                } else {
                    Sent {
                        status_code: r.status_code,
                        header: r.header.clone(),
                        request_url: url,
                        data: Vec::new(),
                        read_err: None,
                    }
                }
            });
            let _ = tx.send(r);
        });
        rx.recv_timeout(CLIENT_TIMEOUT).unwrap_or_else(|_| {
            Err(Error::Unsupported(
                "GetBranch's round trip outlived 30 s (Go has no timeout there)".into(),
            ))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn url_errors() {
        let e = url_error_text(
            "Get \"https://h/repos/o/r?token=abc\": dial tcp: lookup h: no such host".into(),
        )
        .unwrap();
        assert_eq!(
            e,
            Error::Go(
                "Get \"https://h/repos/o/r?token=REDACTED\": dial tcp: lookup h: no such host"
                    .into()
            )
        );
        assert_eq!(unquote_go("a\\\"b\\x01\\u00e9").unwrap(), "a\"b\u{1}é");
    }

    #[test]
    fn categories() {
        assert_eq!(rate_limit_category("/repos/o/r"), 0);
        assert_eq!(rate_limit_category("/search/code/x"), 9);
        assert_eq!(rate_limit_category("/repos/o/audit-log"), 10);
    }

    #[test]
    fn lenient_ints() {
        assert_eq!(atoi_lenient("12"), 12);
        assert_eq!(atoi_lenient("x"), 0);
        assert_eq!(atoi_lenient("99999999999999999999"), i64::MAX);
        assert_eq!(atoi_lenient("-99999999999999999999"), i64::MIN);
    }
}
