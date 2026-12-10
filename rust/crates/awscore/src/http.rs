//! The SDK's HTTP client (`awshttp.BuildableClient` over `net/http`), on crates/gohttp: the
//! transport with the SDK's TLS settings (TLS 1.2 minimum, the custom CA bundle as the only
//! roots), proxies from the environment, the defaults-mode dial / TLS timeouts, and the
//! redirect policy (`limitedRedirect`: only 307/308 are followed, which is declined here).

use std::time::Duration;

use gohttp::http::{Header, Proxy, Request, Transport};
use gohttp::proxy::Config as ProxyConfig;
use gohttp::tls;
use gohttp::x509::CertPool;
use schema_rs::{Error, Result};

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
    pub fn send(&self, req: Request) -> std::result::Result<Response, SendError> {
        let method = req.method.clone();
        let url_text = req.url.string();
        let op = url_error_op(&method);
        let wrap = |t: String| -> std::result::Result<String, Error> {
            let q = gohttp::url::goquote::go_quote(&url_text).map_err(|e| match e {
                gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => Error::Unsupported(t),
            })?;
            Ok(format!("{op} {q}: {t}"))
        };
        match self.transport.round_trip(&req) {
            Ok(mut resp) => {
                if matches!(resp.status_code, 307 | 308) && resp.header.has("Location") {
                    return Err(SendError::Unsupported(
                        "a 307/308 redirect (the SDK follows it)".into(),
                    ));
                }
                let body = resp.body.read_all().map_err(|e| match e {
                    gohttp::Error::Go(t) => BodyErr::Go(t),
                    gohttp::Error::Unsupported(t) => BodyErr::Unsupported(t),
                });
                Ok(Response {
                    status: resp.status_code,
                    header: resp.header,
                    body,
                })
            }
            Err(gohttp::Error::Go(t)) => match wrap(t) {
                Ok(text) => Err(SendError::Go(
                    GoError::leaf(url_leaf(text)).wrap(Layer::RequestSend),
                )),
                Err(e) => Err(SendError::Unsupported(e.to_string())),
            },
            Err(gohttp::Error::Unsupported(t)) => Err(SendError::Unsupported(t)),
        }
    }
}

/// A failed send.
#[derive(Debug)]
pub enum SendError {
    Go(GoError),
    Unsupported(String),
}

/// `urlErrorOp`: the method with only its first letter upper-cased.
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
}
