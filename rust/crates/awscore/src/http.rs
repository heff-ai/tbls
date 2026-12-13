//! The SDK's HTTP client (`awshttp.BuildableClient` over `net/http`), on crates/gohttp: the
//! transport with the SDK's TLS settings (TLS 1.2 minimum, the custom CA bundle as the only
//! roots), proxies from the environment, the defaults-mode dial / TLS timeouts, and the
//! redirect policy (`limitedRedirect`: only 307/308 are followed, and only for requests
//! without a body, as smithy's requests have no `GetBody`).

use std::time::Duration;

use gohttp::http::{Header, Proxy, Request, Transport};
use gohttp::proxy::Config as ProxyConfig;
use gohttp::tls;
use gohttp::x509::CertPool;
use schema_rs::Result;

use crate::env::Env;
use crate::goerr::{GoError, Layer, url_leaf};

/// A response with its body read (`io.ReadAll`), or the read error's Go text.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub header: Header,
    pub body: std::result::Result<Vec<u8>, BodyErr>,
}

/// A failed `io.ReadAll(resp.Body)`.
#[derive(Debug, Clone)]
pub enum BodyErr {
    Go(String),
    Unsupported(String),
}

/// The HTTP client of one SDK client.
#[derive(Clone)]
pub struct HttpClient {
    transport: Transport,
}

/// `httpproxy.FromEnvironment` over `env`.
fn proxy_config(env: &Env) -> ProxyConfig {
    let pick = |a: &str, b: &str| {
        let v = env.get(a);
        if v.is_empty() { env.get(b) } else { v }
    };
    ProxyConfig {
        http_proxy: pick("HTTP_PROXY", "http_proxy"),
        https_proxy: pick("HTTPS_PROXY", "https_proxy"),
        no_proxy: pick("NO_PROXY", "no_proxy"),
        cgi: !env.get("REQUEST_METHOD").is_empty(),
    }
}

impl HttpClient {
    /// `awshttp.NewBuildableClient()` with the custom CA bundle and the defaults mode's
    /// timeouts.
    pub fn new(env: &Env, ca_bundle: Option<&[u8]>, defaults_mode: &str) -> Result<HttpClient> {
        let mut cfg = tls::Config {
            min_version: tls::VERSION_TLS12,
            ..tls::Config::default()
        };
        if let Some(pem) = ca_bundle {
            let mut pool = CertPool::new();
            pool.append_certs_from_pem(pem);
            cfg.root_cas = Some(pool);
        }
        let (dial, tls_timeout) = match defaults_mode {
            "standard" | "cross-region" => (3100, 3100),
            "in-region" => (1100, 1100),
            "mobile" => (30_000, 30_000),
            _ => (30_000, 10_000),
        };
        let transport = Transport {
            tls_client_config: Some(cfg),
            proxy: Proxy::Config(proxy_config(env)),
            dial_timeout: Some(Duration::from_millis(dial)),
            tls_handshake_timeout: Some(Duration::from_millis(tls_timeout)),
            max_idle_conns_per_host: 10,
            ..Transport::default()
        };
        Ok(HttpClient { transport })
    }

    /// `WithDialerOptions(func(d) { d.Timeout = t })`.
    pub fn set_dial_timeout(&mut self, t: Duration) {
        self.transport.dial_timeout = Some(t);
    }

    /// `WithTransportOptions(func(tr) { tr.ResponseHeaderTimeout = t })`.
    pub fn set_response_header_timeout(&mut self, t: Duration) {
        self.transport.response_header_timeout = Some(t);
    }

    /// `client.Do(req)`: transport errors become `*url.Error` texts wrapped in
    /// `smithyhttp.RequestSendError`.
    ///
    /// `awshttp.limitedRedirect`: 307 and 308 responses are followed (method, body and
    /// headers kept; `Authorization`, `Www-Authenticate`, `Cookie` and `Cookie2` dropped
    /// when the host changes to one that is not the same domain or a subdomain, `Referer`
    /// set as `net/http` does); every other status is the response.
    pub fn send(&self, req: Request) -> std::result::Result<Response, SendError> {
        let mut req = req;
        let orig_host = req.url.host.clone();
        // net/http has no limit with a custom CheckRedirect; a loop is cut here.
        for _ in 0..1000 {
            let method = req.method.clone();
            // client.Do's `uerr`: the URL with its password replaced (`stripPassword`).
            let url_text = strip_password(&req.url);
            let op = url_error_op(&method);
            let wrap = |t: String| -> String {
                let q = gcpauth::goquote::quote_str(&url_text);
                format!("{op} {q}: {t}")
            };
            match self.transport.round_trip(&req) {
                Ok(mut resp) => {
                    let loc = resp.header.get("Location").to_string();
                    // redirectBehavior: a 307/308 with a body to re-send and no GetBody
                    // (smithy never sets one) is the response.
                    let has_body = req.body.as_ref().is_some_and(|b| !b.is_empty());
                    if matches!(resp.status_code, 307 | 308) && !loc.is_empty() && !has_body {
                        let _ = resp.body.read_all();
                        let next = match gohttp::url::parse(&loc) {
                            Ok(r) => resolve(&req.url, &r),
                            Err(gohttp::Error::Go(e)) | Err(gohttp::Error::Unsupported(e)) => {
                                let q = gcpauth::goquote::quote_str(&loc);
                                return Err(SendError::Go(
                                    GoError::leaf(url_leaf(wrap(format!(
                                        "failed to parse Location header {q}: {e}"
                                    ))))
                                    .wrap(Layer::RequestSend),
                                ));
                            }
                        };
                        let mut n = req.clone();
                        n.url = next;
                        n.host = String::new();
                        if !same_or_sub_domain(&orig_host, &n.url.host) {
                            for h in ["Authorization", "Www-Authenticate", "Cookie", "Cookie2"] {
                                n.header.del(h);
                            }
                        }
                        if req.url.scheme == "https" && n.url.scheme != "https" {
                            n.header.del("Referer");
                        } else {
                            let mut r = req.url.clone();
                            r.user = None;
                            r.fragment = String::new();
                            r.raw_fragment = String::new();
                            n.header.set("Referer", &r.string());
                        }
                        req = n;
                        continue;
                    }
                    let body = resp.body.read_all().map_err(|e| match e {
                        gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => BodyErr::Go(t),
                    });
                    return Ok(Response {
                        status: resp.status_code,
                        header: resp.header,
                        body,
                    });
                }
                Err(gohttp::Error::Go(t)) | Err(gohttp::Error::Unsupported(t)) => {
                    return Err(SendError::Go(
                        GoError::leaf(url_leaf(wrap(t))).wrap(Layer::RequestSend),
                    ));
                }
            }
        }
        Err(SendError::Go(
            GoError::text("stopped after 1000 redirects").wrap(Layer::RequestSend),
        ))
    }
}

/// `URL.ResolveReference` for the `Location` of a redirect (RFC 3986 section 5.2).
fn resolve(base: &gohttp::url::Url, r: &gohttp::url::Url) -> gohttp::url::Url {
    let mut u = r.clone();
    if !r.scheme.is_empty() {
        return u;
    }
    u.scheme = base.scheme.clone();
    if !r.host.is_empty() || r.user.is_some() {
        return u;
    }
    u.host = base.host.clone();
    u.user = base.user.clone();
    if r.path.is_empty() && r.raw_path.is_empty() {
        u.path = base.path.clone();
        u.raw_path = base.raw_path.clone();
        if r.raw_query.is_empty() && !r.force_query {
            u.raw_query = base.raw_query.clone();
        }
        return u;
    }
    let merged = if r.path.starts_with('/') {
        r.path.clone()
    } else {
        let dir = base.path.rfind('/').map_or("", |i| &base.path[..=i]);
        format!("{}{}", if dir.is_empty() { "/" } else { dir }, r.path)
    };
    u.path = remove_dot_segments(&merged);
    u.raw_path = String::new();
    u
}

fn remove_dot_segments(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let segs: Vec<&str> = p.split('/').collect();
    let last = segs.len().saturating_sub(1);
    for (i, s) in segs.iter().enumerate() {
        match *s {
            "." => {
                if i == last {
                    out.push("");
                }
            }
            ".." => {
                if out.len() > 1 {
                    out.pop();
                }
                if i == last {
                    out.push("");
                }
            }
            s => out.push(s),
        }
    }
    let joined = out.join("/");
    if joined.starts_with('/') {
        joined
    } else {
        format!("/{joined}")
    }
}

/// `isDomainOrSubdomain(sub, parent)` (hosts without ports).
fn same_or_sub_domain(parent: &str, sub: &str) -> bool {
    let strip = |h: &str| -> String {
        match h.rsplit_once(':') {
            Some((a, p)) if !a.ends_with(']') || h.starts_with('[') => {
                if p.bytes().all(|c| c.is_ascii_digit()) {
                    a.trim_start_matches('[').trim_end_matches(']').to_string()
                } else {
                    h.to_string()
                }
            }
            _ => h.to_string(),
        }
    };
    let (p, s) = (strip(parent), strip(sub));
    if s == p {
        return true;
    }
    if s.contains(':') || s.contains('%') {
        return false;
    }
    s.ends_with(&format!(".{p}"))
}

/// A failed send.
#[derive(Debug)]
pub enum SendError {
    Go(GoError),
    Unsupported(String),
}

/// `urlErrorOp`: the method with only its first letter upper-cased.
/// net/http `stripPassword`: `user:***@` in place of a set password.
fn strip_password(u: &gohttp::url::Url) -> String {
    let s = u.string();
    match &u.user {
        Some(ui) if ui.password_set => s.replacen(
            &format!("{}@", ui.string()),
            &format!("{}:***@", ui.username),
            1,
        ),
        _ => s,
    }
}

fn url_error_op(method: &str) -> String {
    let mut c = method.chars();
    match c.next() {
        Some(f) => f.to_string() + &c.as_str().to_lowercase(),
        None => String::new(),
    }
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
    fn crc32_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn ops() {
        assert_eq!(url_error_op("POST"), "Post");
        assert_eq!(url_error_op("GET"), "Get");
    }

    /// A loopback server: `/one` answers 307 to `/two`, `/two` answers 200; it records the
    /// request lines it served.
    fn redirect_server() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead as _, BufReader, Read as _, Write as _};
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr").to_string();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for c in l.incoming().take(4) {
                let Ok(c) = c else { break };
                let seen = seen2.clone();
                std::thread::spawn(move || {
                    let mut r = BufReader::new(c.try_clone().expect("clone"));
                    let mut w = c;
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        let mut len = 0usize;
                        loop {
                            let mut h = String::new();
                            if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                                break;
                            }
                            if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0; len];
                        let _ = r.read_exact(&mut body);
                        seen.lock().expect("lock").push(line.trim().to_string());
                        let resp = if line.contains("/one") {
                            "HTTP/1.1 307 Temporary Redirect\r\nLocation: /two\r\nContent-Length: 0\r\n\r\n"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        };
                        let _ = w.write_all(resp.as_bytes());
                    }
                });
            }
        });
        (addr, seen)
    }

    /// limitedRedirect: a bodiless 307 is followed; one with a body (no GetBody in smithy's
    /// requests) is the response.
    #[test]
    fn redirects_as_go() {
        let (addr, seen) = redirect_server();
        let c = HttpClient::new(&Env::fixed(&[]), None, "legacy").expect("client");
        let get = Request::new("GET", &format!("http://{addr}/one"), None).expect("req");
        let r = c.send(get).expect("send");
        assert_eq!((r.status, r.body.ok()), (200, Some(b"ok".to_vec())));
        let post = Request::new("POST", &format!("http://{addr}/one"), Some(b"x=1".to_vec()))
            .expect("req");
        let r = c.send(post).expect("send");
        assert_eq!(r.status, 307);
        let seen = seen.lock().expect("lock").clone();
        assert_eq!(
            seen,
            vec![
                "GET /one HTTP/1.1",
                "GET /two HTTP/1.1",
                "POST /one HTTP/1.1"
            ]
        );
    }
}
