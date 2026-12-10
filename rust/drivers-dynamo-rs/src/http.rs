//! A minimal HTTP/1.1 client for plain `http://` endpoints (one request per connection,
//! `Content-Length` or chunked responses). TLS is not implemented: `https://` endpoints are
//! Unsupported before anything is sent.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use schema_rs::{Error, Result};

/// Largest response body accepted.
const MAX_BODY: usize = 256 * 1024 * 1024;

/// A parsed `http://host[:port][/]` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    /// The `Host` header value (`host` or `host:port` as written).
    pub authority: String,
}

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

impl Endpoint {
    /// Parse `AWS_ENDPOINT_URL` (`cfg.BaseEndpoint`). Only `http://` with a host name or IPv4
    /// address, an optional port, and an empty or `/` path.
    pub fn parse(url: &str) -> Result<Endpoint> {
        let Some(rest) = url.strip_prefix("http://") else {
            return Err(unsupported(if url.starts_with("https://") {
                "an https:// endpoint (TLS is not ported)"
            } else {
                "an endpoint URL that is not http://"
            }));
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty()
            || !authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        {
            return Err(unsupported(
                "an endpoint URL with a path, query, user info or unusual host",
            ));
        }
        let (host, port) = match authority.split_once(':') {
            None => (authority, 80),
            Some((h, p)) => {
                let digits = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
                let port = p
                    .parse::<u16>()
                    .ok()
                    .filter(|p| digits && *p > 0)
                    .ok_or_else(|| unsupported("an endpoint port that is not a plain number"))?;
                (h, port)
            }
        };
        if host.is_empty() {
            return Err(unsupported("an endpoint without a host"));
        }
        Ok(Endpoint {
            host: host.to_string(),
            port,
            authority: authority.to_string(),
        })
    }

    /// Go's `httpproxy` never proxies requests to `localhost` or loopback addresses.
    pub fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost")
            || self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }
}

/// One response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// First header with this name (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn io_err(e: std::io::Error) -> Error {
    Error::Unsupported(format!(
        "HTTP request failed ({e}); Go retries and reports it with SDK-specific text"
    ))
}

/// POST `body` to `/` with `headers` (which must include `Host`).
pub fn post(ep: &Endpoint, headers: &[(String, String)], body: &[u8]) -> Result<Response> {
    let addrs: Vec<_> = (ep.host.as_str(), ep.port)
        .to_socket_addrs()
        .map_err(io_err)?
        .collect();
    let mut last = None;
    let mut stream = None;
    for a in addrs {
        match TcpStream::connect_timeout(&a, Duration::from_secs(30)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let mut stream = match (stream, last) {
        (Some(s), _) => s,
        (None, Some(e)) => return Err(io_err(e)),
        (None, None) => return Err(unsupported("the endpoint host resolves to no address")),
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let mut req = Vec::new();
    req.extend_from_slice(b"POST / HTTP/1.1\r\n");
    for (k, v) in headers {
        if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            return Err(unsupported("a header with a line break"));
        }
        req.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    req.extend_from_slice(b"Connection: close\r\n\r\n");
    req.extend_from_slice(body);
    stream.write_all(&req).map_err(io_err)?;
    read_response(BufReader::new(stream))
}

fn read_line<R: BufRead>(r: &mut R) -> Result<String> {
    let mut line = Vec::new();
    r.read_until(b'\n', &mut line).map_err(io_err)?;
    if line.last() != Some(&b'\n') {
        return Err(unsupported("truncated HTTP response"));
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| unsupported("an HTTP response line that is not UTF-8"))
}

/// Parse a response (status line, headers, body).
pub fn read_response<R: BufRead>(mut r: R) -> Result<Response> {
    let status_line = read_line(&mut r)?;
    let mut parts = status_line.splitn(3, ' ');
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return Err(unsupported("malformed HTTP status line"));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(unsupported("not an HTTP/1.x response"));
    }
    let status: u16 = code
        .parse()
        .map_err(|_| unsupported("malformed HTTP status code"))?;
    let mut headers = Vec::new();
    loop {
        let line = read_line(&mut r)?;
        if line.is_empty() {
            break;
        }
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| unsupported("malformed HTTP header"))?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    let mut resp = Response {
        status,
        headers,
        body: Vec::new(),
    };
    let chunked = resp
        .header("Transfer-Encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    if chunked {
        loop {
            let size_line = read_line(&mut r)?;
            let size_hex = size_line.split(';').next().unwrap_or_default().trim();
            let size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| unsupported("malformed chunk size"))?;
            if size == 0 {
                // Trailers until the empty line.
                while !read_line(&mut r)?.is_empty() {}
                break;
            }
            if resp.body.len() + size > MAX_BODY {
                return Err(unsupported("HTTP response too large"));
            }
            let start = resp.body.len();
            resp.body.resize(start + size, 0);
            r.read_exact(&mut resp.body[start..]).map_err(io_err)?;
            if !read_line(&mut r)?.is_empty() {
                return Err(unsupported("malformed chunk terminator"));
            }
        }
    } else if let Some(len) = resp.header("Content-Length") {
        let len: usize = len
            .parse()
            .map_err(|_| unsupported("malformed Content-Length"))?;
        if len > MAX_BODY {
            return Err(unsupported("HTTP response too large"));
        }
        resp.body.resize(len, 0);
        r.read_exact(&mut resp.body).map_err(io_err)?;
    } else {
        r.take(MAX_BODY as u64 + 1)
            .read_to_end(&mut resp.body)
            .map_err(io_err)?;
        if resp.body.len() > MAX_BODY {
            return Err(unsupported("HTTP response too large"));
        }
    }
    Ok(resp)
}

/// CRC-32 (IEEE), for DynamoDB's `X-Amz-Crc32` response header.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for b in data {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        let e = Endpoint::parse("http://localhost:18000").unwrap();
        assert_eq!((e.host.as_str(), e.port), ("localhost", 18000));
        assert_eq!(e.authority, "localhost:18000");
        assert!(e.is_loopback());
        let e = Endpoint::parse("http://10.0.0.1/").unwrap();
        assert_eq!((e.port, e.is_loopback()), (80, false));
        assert!(
            Endpoint::parse("http://127.0.0.1:8000")
                .unwrap()
                .is_loopback()
        );
        for bad in [
            "https://dynamodb.ap-northeast-1.amazonaws.com",
            "localhost:8000",
            "http://h:8000/path",
            "http://h:8000?x=1",
            "http://u:p@h:8000",
            "http://[::1]:8000",
            "http://h:0",
            "http://h:+80",
            "http://",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn responses() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.0\r\nContent-Length: 2\r\n\r\n{}";
        let r = read_response(&raw[..]).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"{}"[..]));
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n{\"a\r\n4;x=y\r\n\":1}\r\n0\r\n\r\n";
        let r = read_response(&raw[..]).unwrap();
        assert_eq!(r.body, b"{\"a\":1}");
        let raw = b"HTTP/1.1 400 Bad Request\r\n\r\nbody";
        let r = read_response(&raw[..]).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (400, &b"body"[..]));
        assert!(read_response(&b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}"[..]).is_err());
        assert!(read_response(&b"garbage"[..]).is_err());
    }

    #[test]
    fn crc32_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }
}
