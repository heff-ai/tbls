//! HTTP transports: the real one (through `crates/gohttp`, Go's `net/http` + `crypto/tls`
//! in pure Rust) and a plain-HTTP/1.1 one that sends every request, whatever its URL, to
//! one local address (for mock servers in tests and differential probes).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::env::{ClientKind, HttpRequest, HttpResponse, TransportError, canonical_header_key};

/// Largest response body accepted.
const MAX_BODY: usize = 512 * 1024 * 1024;

/// Whether the SDK client chosen for `skip_verify` turns verification off (and only it).
#[cfg(test)]
pub(crate) fn sdk_client_skips_verify() -> bool {
    let skips = |c: &gohttp::http::Client| {
        c.transport
            .tls_client_config
            .as_ref()
            .is_some_and(|t| t.insecure_skip_verify)
    };
    skips(client_for(ClientKind::Sdk, true))
        && !skips(client_for(ClientKind::Sdk, false))
        && !skips(client_for(ClientKind::SqlDriver, true))
}

/// The Go `http.Client`s, one per kind (each keeps its own idle-connection pool, as the
/// Go program's separate clients do).
fn client_for(kind: ClientKind, insecure: bool) -> &'static gohttp::http::Client {
    use std::sync::OnceLock;
    static SDK_INSECURE: OnceLock<gohttp::http::Client> = OnceLock::new();
    if insecure && kind == ClientKind::Sdk {
        // httpclient ClientConfig.httpTransport with InsecureSkipVerify (skip_verify).
        return SDK_INSECURE.get_or_init(|| gohttp::http::Client {
            transport: gohttp::http::Transport {
                tls_handshake_timeout: Some(Duration::from_secs(30)),
                tls_client_config: Some(gohttp::tls::Config {
                    insecure_skip_verify: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
            timeout: None,
        });
    }
    static SQL: OnceLock<gohttp::http::Client> = OnceLock::new();
    static DISCOVERY: OnceLock<gohttp::http::Client> = OnceLock::new();
    static DEFAULT: OnceLock<gohttp::http::Client> = OnceLock::new();
    static SDK: OnceLock<gohttp::http::Client> = OnceLock::new();
    match kind {
        // client.PooledClient: Timeout 900s; dialer 30s; TLS handshake 10s.
        ClientKind::SqlDriver => SQL.get_or_init(|| gohttp::http::Client {
            transport: gohttp::http::Transport::default(),
            timeout: Some(Duration::from_secs(900)),
        }),
        // oauth.GetEndpoint: &http.Client{Timeout: 10s} on DefaultTransport.
        ClientKind::SqlOAuthDiscovery => DISCOVERY.get_or_init(|| gohttp::http::Client {
            transport: gohttp::http::Transport::default(),
            timeout: Some(Duration::from_secs(10)),
        }),
        // http.DefaultClient.
        ClientKind::Default => DEFAULT.get_or_init(gohttp::http::Client::default),
        // azureTenantIdFetchClient: &http.Client{CheckRedirect: ErrUseLastResponse}
        // (http.DefaultTransport); redirects are handled in gohttp_round_trip.
        ClientKind::SdkNoRedirect => DEFAULT.get_or_init(gohttp::http::Client::default),
        // databricks-sdk-go defaultTransport: TLS handshake 30s.
        ClientKind::Sdk => SDK.get_or_init(|| gohttp::http::Client {
            transport: gohttp::http::Transport {
                tls_handshake_timeout: Some(Duration::from_secs(30)),
                ..Default::default()
            },
            timeout: None,
        }),
    }
}

fn from_gohttp(e: gohttp::Error, req: &HttpRequest) -> TransportError {
    match e {
        gohttp::Error::Go(text) => {
            // Client.Do returns a *url.Error: keep the cause after `Op "url": `.
            let prefix = crate::goutil::url_error(&req.method, &req.url, "");
            match text.strip_prefix(&prefix) {
                Some(cause) => TransportError::Go(cause.to_string()),
                None => TransportError::Go(text),
            }
        }
        gohttp::Error::Unsupported(m) => TransportError::Go(m),
    }
}

/// The real round trip, through `crates/gohttp` (Go's `net/http` client and `crypto/tls`
/// in pure Rust; proxies from the environment, gzip, redirects as Go's default policy).
///
/// Not reproduced: a request body of unknown length (Go: `Transfer-Encoding: chunked`) is
/// sent with `Content-Length` (framing only; the SDK's OAuth token request), and HTTP/2
/// (Go negotiates h2 with ALPN; gohttp speaks HTTP/1.1).
pub fn gohttp_round_trip(req: &HttpRequest) -> Result<HttpResponse, TransportError> {
    let mut r = gohttp::http::Request::new(&req.method, &req.url, req.body.clone())
        .map_err(|e| from_gohttp(e, req))?;
    for (k, v) in &req.headers {
        r.header.add(k, v);
    }
    let client = client_for(req.client, req.insecure_skip_verify);
    let mut resp = if req.client == ClientKind::SdkNoRedirect {
        // CheckRedirect returning http.ErrUseLastResponse: the first response is returned
        // as is; a failed round trip is still a *url.Error.
        client.transport.round_trip(&r).map_err(|e| match e {
            gohttp::Error::Go(cause) | gohttp::Error::Unsupported(cause) => {
                TransportError::Go(cause)
            }
        })?
    } else {
        client.do_request(r).map_err(|e| from_gohttp(e, req))?
    };
    let body = resp
        .body
        .read_all()
        .map_err(|e| TransportError::Go(format!("reading the response body: {e}")))?;
    let mut headers = Vec::new();
    for (k, vs) in resp.header.iter() {
        for v in vs {
            headers.push((k.to_string(), v.clone()));
        }
    }
    Ok(HttpResponse {
        status_code: resp.status_code,
        status: resp.status.clone(),
        headers,
        body,
    })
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
        if req.chunked {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        } else {
            out.extend_from_slice(format!("Content-Length: {}\r\n", b.len()).as_bytes());
        }
    }
    // Go's transferWriter: a body-less POST/PUT/PATCH says `Content-Length: 0`.
    if req.body.is_none() && matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
        out.extend_from_slice(b"Content-Length: 0\r\n");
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
        if req.chunked {
            if !b.is_empty() {
                out.extend_from_slice(format!("{:x}\r\n", b.len()).as_bytes());
                out.extend_from_slice(b);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
        } else {
            out.extend_from_slice(b);
        }
    }
    Some(out)
}

fn io_err(e: std::io::Error) -> TransportError {
    TransportError::Go(format!("plain HTTP transport: {e}"))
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
        .map_err(|_| TransportError::Go("malformed HTTP status line".into()))?;
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        let n = r.read_line(&mut h).map_err(io_err)?;
        if n == 0 {
            return Err(TransportError::Go("truncated HTTP response".into()));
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
                .map_err(|_| TransportError::Go("malformed chunk size".into()))?;
            if n == 0 {
                let mut t = String::new();
                r.read_line(&mut t).map_err(io_err)?;
                break;
            }
            if body.len() + n > MAX_BODY {
                return Err(TransportError::Go("response body too large".into()));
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
            .map_err(|_| TransportError::Go("malformed Content-Length".into()))?;
        if n > MAX_BODY {
            return Err(TransportError::Go("response body too large".into()));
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
            .ok_or_else(|| TransportError::Go("malformed gzip response".into()))?;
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
        .ok_or_else(|| TransportError::Go(format!("unparsable URL {}", req.url)))?;
    let mut s = TcpStream::connect(addr).map_err(io_err)?;
    s.set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(io_err)?;
    s.write_all(&bytes).map_err(io_err)?;
    read_response(s, true)
}

/// `http.Client.Do` over [`plain_round_trip`]: redirects are followed as Go's default
/// `CheckRedirect` does (at most 10; 301/302/303 turn into a body-less GET except for HEAD,
/// 307/308 resend method and body; `Authorization`, `Www-Authenticate`, `Cookie` and
/// `Cookie2` are only kept for the same host or a subdomain of it; `Referer` set unless
/// leaving https for http). [`ClientKind::SdkNoRedirect`] returns the first response.
pub fn plain_client_do(addr: &str, req: &HttpRequest) -> Result<HttpResponse, TransportError> {
    let mut cur = req.clone();
    let first_host = host_of(&req.url);
    for n in 0.. {
        let r = plain_round_trip(addr, &cur)?;
        if req.client == ClientKind::SdkNoRedirect {
            return Ok(r);
        }
        let loc = r.header("Location").to_string();
        let (method, keep_body) = match r.status_code {
            301..=303 => (
                if cur.method == "HEAD" {
                    "HEAD".to_string()
                } else {
                    "GET".to_string()
                },
                false,
            ),
            307 | 308 => (cur.method.clone(), true),
            _ => return Ok(r),
        };
        if loc.is_empty() {
            return Ok(r);
        }
        if n >= 10 {
            return Err(TransportError::Go("stopped after 10 redirects".into()));
        }
        let next_url = resolve_reference(&cur.url, &loc);
        let mut next = HttpRequest::new(&method, &next_url, cur.client);
        let dest = host_of(&next_url);
        let same = dest == first_host || dest.ends_with(&format!(".{first_host}"));
        for (k, v) in &cur.headers {
            let sensitive = matches!(
                k.as_str(),
                "Authorization" | "Www-Authenticate" | "Cookie" | "Cookie2"
            );
            if k == "Referer" || (sensitive && !same) {
                continue;
            }
            if !keep_body && (k == "Content-Type" || k == "Content-Length") {
                continue;
            }
            next.headers.push((k.clone(), v.clone()));
        }
        if !(cur.url.starts_with("https://") && next_url.starts_with("http://")) {
            let referer = cur.url.split('#').next().unwrap_or("").to_string();
            next.headers.push(("Referer".into(), referer));
        }
        if keep_body {
            next.body = cur.body.clone();
            next.chunked = cur.chunked;
        }
        cur = next;
    }
    Err(TransportError::Go("stopped after 10 redirects".into()))
}

fn host_of(url: &str) -> String {
    split_url(url)
        .map(|(a, _)| {
            let h = a.rsplit('@').next().unwrap_or("").to_ascii_lowercase();
            match h.rsplit_once(':') {
                Some((h, p)) if !h.ends_with(']') || p.chars().all(|c| c.is_ascii_digit()) => {
                    h.trim_start_matches('[').trim_end_matches(']').to_string()
                }
                _ => h,
            }
        })
        .unwrap_or_default()
}

/// `URL.ResolveReference` for the Location forms servers send (absolute, scheme-relative,
/// absolute path, relative path).
fn resolve_reference(base: &str, loc: &str) -> String {
    if loc.contains("://") {
        return loc.to_string();
    }
    let scheme = if base.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    if let Some(rest) = loc.strip_prefix("//") {
        return format!("{scheme}://{rest}");
    }
    let Some((authority, target)) = split_url(base) else {
        return loc.to_string();
    };
    if loc.starts_with('/') {
        return format!("{scheme}://{authority}{loc}");
    }
    let path = target.split(['?', '#']).next().unwrap_or("/");
    let dir = match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    };
    format!("{scheme}://{authority}{dir}{loc}")
}
