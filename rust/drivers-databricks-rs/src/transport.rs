//! HTTP transports: the real one (through `crates/gohttp`, Go's `net/http` + `crypto/tls`
//! in pure Rust) and a plain-HTTP/1.1 one that sends every request, whatever its URL, to
//! one local address (for mock servers in tests and differential probes).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::env::{HttpRequest, HttpResponse, TransportError, canonical_header_key};

/// Largest response body accepted.
const MAX_BODY: usize = 512 * 1024 * 1024;

/// The real round trip. Uses `crates/gohttp` once it is linked; until then every request
/// is Unsupported before anything is sent.
pub fn gohttp_round_trip(_req: &HttpRequest) -> Result<HttpResponse, TransportError> {
    Err(TransportError::Unsupported(
        "HTTPS transport (crates/gohttp) is not linked into drivers-databricks-rs yet".into(),
    ))
}

/// Split `scheme://authority/path?query` into (authority, request-target).
pub fn split_url(url: &str) -> Option<(String, String)> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let (authority, target) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let target = if target.starts_with('?') {
        format!("/{target}")
    } else {
        target.to_string()
    };
    Some((authority.to_string(), target))
}

/// Serialize a request the way Go's `net/http` HTTP/1.1 transport does (minus the
/// `Accept-Encoding` decision, which is the caller's): request line, `Host`,
/// `User-Agent`, `Content-Length`, the other fields sorted by key, `Accept-Encoding: gzip`.
pub fn serialize_request(req: &HttpRequest, add_gzip: bool) -> Option<Vec<u8>> {
    let (authority, target) = split_url(&req.url)?;
    let mut out = Vec::new();
    out.extend_from_slice(format!("{} {} HTTP/1.1\r\n", req.method, target).as_bytes());
    out.extend_from_slice(format!("Host: {authority}\r\n").as_bytes());
    let ua = req.header("User-Agent");
    let ua = if req.headers.iter().any(|(k, _)| k == "User-Agent") {
        ua.to_string()
    } else {
        "Go-http-client/1.1".to_string()
    };
    if !ua.is_empty() {
        out.extend_from_slice(format!("User-Agent: {ua}\r\n").as_bytes());
    }
    if let Some(b) = &req.body {
        out.extend_from_slice(format!("Content-Length: {}\r\n", b.len()).as_bytes());
    }
    let mut keys: Vec<&(String, String)> = req
        .headers
        .iter()
        .filter(|(k, _)| k != "User-Agent" && k != "Host" && k != "Content-Length")
        .collect();
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in keys {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if add_gzip {
        out.extend_from_slice(b"Accept-Encoding: gzip\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if let Some(b) = &req.body {
        out.extend_from_slice(b);
    }
    Some(out)
}

fn io_err(e: std::io::Error) -> TransportError {
    TransportError::Unsupported(format!("plain HTTP transport I/O error: {e}"))
}

/// Read one HTTP/1.1 response from a stream.
pub fn read_response<R: Read>(r: R, gunzip: bool) -> Result<HttpResponse, TransportError> {
    let mut r = BufReader::new(r);
    let mut line = String::new();
    r.read_line(&mut line).map_err(io_err)?;
    let line = line.trim_end_matches(['\r', '\n']);
    let mut parts = line.splitn(3, ' ');
    let _proto = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    let reason = parts.next().unwrap_or("");
    let status_code: u16 = code
        .parse()
        .map_err(|_| TransportError::Unsupported("malformed HTTP status line".into()))?;
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        let n = r.read_line(&mut h).map_err(io_err)?;
        if n == 0 {
            return Err(TransportError::Unsupported("truncated HTTP response".into()));
        }
        let h = h.trim_end_matches(['\r', '\n']);
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((canonical_header_key(k.trim()), v.trim().to_string()));
        }
    }
    let get = |k: &str| {
        headers
            .iter()
            .find(|(hk, _)| hk == k)
            .map(|(_, v)| v.clone())
    };
    let mut body = Vec::new();
    if get("Transfer-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        loop {
            let mut sz = String::new();
            r.read_line(&mut sz).map_err(io_err)?;
            let sz = sz.trim();
            let sz = sz.split(';').next().unwrap_or("");
            let n = usize::from_str_radix(sz, 16)
                .map_err(|_| TransportError::Unsupported("malformed chunk size".into()))?;
            if n == 0 {
                let mut t = String::new();
                r.read_line(&mut t).map_err(io_err)?;
                break;
            }
            if body.len() + n > MAX_BODY {
                return Err(TransportError::Unsupported("response body too large".into()));
            }
            let mut chunk = vec![0u8; n];
            r.read_exact(&mut chunk).map_err(io_err)?;
            body.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            r.read_exact(&mut crlf).map_err(io_err)?;
        }
    } else if let Some(cl) = get("Content-Length") {
        let n: usize = cl
            .parse()
            .map_err(|_| TransportError::Unsupported("malformed Content-Length".into()))?;
        if n > MAX_BODY {
            return Err(TransportError::Unsupported("response body too large".into()));
        }
        body = vec![0u8; n];
        r.read_exact(&mut body).map_err(io_err)?;
    } else {
        r.take(MAX_BODY as u64)
            .read_to_end(&mut body)
            .map_err(io_err)?;
    }
    if gunzip && get("Content-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("gzip")) {
        body = gunzip_bytes(&body)
            .ok_or_else(|| TransportError::Unsupported("malformed gzip response".into()))?;
        headers.retain(|(k, _)| k != "Content-Encoding" && k != "Content-Length");
    }
    Ok(HttpResponse {
        status_code,
        status: format!("{status_code} {reason}"),
        headers,
        body,
    })
}

/// Decode a gzip member (RFC 1952) with miniz_oxide.
pub fn gunzip_bytes(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return None;
    }
    let flg = data[3];
    let mut pos = 10usize;
    if flg & 4 != 0 {
        let xlen = usize::from(u16::from_le_bytes([*data.get(pos)?, *data.get(pos + 1)?]));
        pos += 2 + xlen;
    }
    if flg & 8 != 0 {
        while *data.get(pos)? != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 16 != 0 {
        while *data.get(pos)? != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 2 != 0 {
        pos += 2;
    }
    let deflated = data.get(pos..data.len().checked_sub(8)?)?;
    miniz_oxide::inflate::decompress_to_vec_with_limit(deflated, MAX_BODY).ok()
}

/// One request over plain HTTP/1.1 to `addr`, whatever the URL's scheme and host
/// (`Connection: close` is not sent; the connection is read until the response ends).
pub fn plain_round_trip(addr: &str, req: &HttpRequest) -> Result<HttpResponse, TransportError> {
    let bytes = serialize_request(req, true)
        .ok_or_else(|| TransportError::Unsupported(format!("unparsable URL {}", req.url)))?;
    let mut s = TcpStream::connect(addr).map_err(io_err)?;
    s.set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(io_err)?;
    s.write_all(&bytes).map_err(io_err)?;
    read_response(s, true)
}
