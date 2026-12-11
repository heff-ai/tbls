//! The HTTP round trip gosnowflake's `http.Client` makes, behind a trait.
//!
//! [`GoHttp`] (on gohttp) is the transport tbls uses. [`PlainHttp`] is a test double for
//! the replay suite: HTTP/1.1 over `std::net` for `http://` URLs, the way Go's
//! `http.Transport` does for what gosnowflake sends (header order, `Accept-Encoding: gzip`
//! with transparent decompression, Go's dial error texts through `gonet`, `*url.Error`
//! wrapping). What it does not cover (TLS, proxies, other URL forms) is an internal error.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::errors::{Error, Result, go, internal, unsupported};

/// One request as `http.NewRequest` + gosnowflake's headers build it.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    /// The absolute URL (`url.URL.String()`).
    pub url: String,
    /// Headers as set with `req.Header.Set` (names as gosnowflake writes them).
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// `http.Client.Timeout` (zero: none).
    pub timeout: Duration,
}

/// A response with its body read in full (gzip already undone when Go would).
#[derive(Debug, Clone, Default)]
pub struct HttpResponse {
    pub status: u16,
    /// `resp.Status` (`"200 OK"`, as the server's status line gave it).
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    /// What reading the body gave before `body_err` (all of it when that is `None`).
    pub body: Vec<u8>,
    /// Reading the body failed after `body` (Go's `Read` error, as the caller sees it when
    /// it reads that far): `Error::Go(text)` (or a shared crate's decline, passed through).
    pub body_err: Option<Error>,
}

impl HttpResponse {
    /// `io.ReadAll(resp.Body)`: the body, or the read error.
    pub fn read_all(&self) -> Result<&[u8]> {
        match &self.body_err {
            Some(e) => Err(e.clone()),
            None => Ok(&self.body),
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What `client.Do` failing looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// The `err.Error()` text of the `*url.Error` (`Post "<url>": <cause>`), and whether
    /// the cause is a timeout.
    Go { text: String, timeout: bool },
    /// A decline passed through from a shared crate (gohttp / gonet `Unsupported`); this
    /// crate creates none itself.
    Unsupported(String),
}

impl From<TransportError> for Error {
    fn from(e: TransportError) -> Self {
        match e {
            TransportError::Go { text, .. } => go(text),
            TransportError::Unsupported(r) => unsupported(r),
        }
    }
}

/// An `http.RoundTripper` (plus `http.Client` timeout and `*url.Error` wrapping).
pub trait Transport: Send + Sync {
    fn round_trip(&self, req: &HttpRequest) -> std::result::Result<HttpResponse, TransportError>;
}

/// `urlErrorOp`: "Post", "Get", ...
pub fn url_error_op(method: &str) -> String {
    let mut c = method.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + &c.as_str().to_lowercase(),
        None => String::new(),
    }
}

/// `*url.Error.Error()`: `Op "URL": err`.
pub fn url_error(method: &str, url: &str, cause: &str) -> String {
    let quoted = datasource_rs::goquote::go_quote(url).unwrap_or_else(|_| format!("\"{url}\""));
    format!("{} {}: {}", url_error_op(method), quoted, cause)
}

/// Parsed `scheme://host[:port]/path?query` of the URLs gosnowflake builds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// `host:port` as written in the URL (the `Host` header).
    pub authority: String,
    /// Path and query (`RequestURI`).
    pub request_uri: String,
}

pub fn parse_target(url: &str) -> Result<Target> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| internal(format!("URL without a scheme: {url}")))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => match rest.find('?') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        },
    };
    if authority.contains('@') || authority.starts_with('[') {
        return Err(internal(format!("URL host form not handled: {authority}")));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| internal(format!("URL port not handled: {authority}")))?,
        ),
        None => (
            authority.to_string(),
            match scheme {
                "http" => 80,
                "https" => 443,
                _ => return Err(internal(format!("URL scheme {scheme}"))),
            },
        ),
    };
    let request_uri = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    Ok(Target {
        scheme: scheme.to_string(),
        host,
        port,
        authority: authority.to_string(),
        request_uri,
    })
}

/// Go's `http.ProxyFromEnvironment` decision for an `http://` target: only "no proxy" is
/// reproduced (loopback and `localhost` never use one; otherwise no `HTTP_PROXY` may be
/// set).
fn check_no_proxy(t: &Target) -> std::result::Result<(), TransportError> {
    let host = t.host.to_ascii_lowercase();
    let loopback = host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if loopback {
        return Ok(());
    }
    for k in ["HTTP_PROXY", "http_proxy", "REQUEST_METHOD"] {
        if std::env::var_os(k).is_some_and(|v| !v.is_empty()) {
            return Err(plain(format!(
                "{k} is set: Go's ProxyFromEnvironment (with NO_PROXY) is not reproduced for http:// URLs"
            )));
        }
    }
    Ok(())
}

/// HTTP/1.1 without TLS on `std::net`, one connection per request.
#[derive(Debug, Clone, Default)]
pub struct PlainHttp {
    /// `net.Dialer.Timeout` of gosnowflake's Snowflake transport (30 s).
    pub dial_timeout: Option<Duration>,
    /// `Transport.Proxy` is nil (metadata-server clients): proxy variables are ignored.
    pub no_proxy: bool,
}

impl PlainHttp {
    pub fn new() -> Self {
        PlainHttp {
            dial_timeout: Some(Duration::from_secs(30)),
            no_proxy: false,
        }
    }
}

/// gosnowflake's `transportType`s (`defaultTransportConfigs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// Snowflake itself: 3 idle connections kept 30 minutes, 30 s dial timeout.
    Snowflake,
    /// The OAuth identity provider: 1 idle connection kept 30 s, 30 s dial timeout.
    OAuth,
    /// Workload identity metadata services: like OAuth, without a proxy.
    Wif,
    /// OCSP responders and the OCSP response cache server: 1 idle connection kept 5 s,
    /// 5 s dial timeout, never a revocation check itself.
    Ocsp,
    /// CRL downloads: as OCSP.
    Crl,
}

/// gosnowflake's transports (`createTransport` with OCSP and CRL off): Go's
/// `http.Transport` with the DSN's proxy (`proxyHost`, ...) or `ProxyFromEnvironment`, the
/// type's dial timeout and idle pool, and `SNOWFLAKE_MIN_TLS_VERSION` applied; ported by
/// `crates/gohttp` (pure Rust TLS, Go's error texts).
#[derive(Clone)]
pub struct GoHttp {
    transport: gohttp::http::Transport,
}

/// The DSN's connection proxy (`createProxy`): `None` when `proxyHost` is empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DsnProxy {
    pub host: String,
    pub port: i64,
    pub user: String,
    pub password: String,
    pub protocol: String,
    pub no_proxy: String,
}

impl DsnProxy {
    pub fn from_config(cfg: &crate::config::Config) -> Option<DsnProxy> {
        if cfg.proxy_host.is_empty() {
            return None;
        }
        Some(DsnProxy {
            host: cfg.proxy_host.clone(),
            port: cfg.proxy_port,
            user: cfg.proxy_user.clone(),
            password: cfg.proxy_password.clone(),
            protocol: cfg.proxy_protocol.clone(),
            no_proxy: cfg.no_proxy.clone(),
        })
    }

    /// `connectionProxy.String()`: `url.URL{Scheme, Host: JoinHostPort(host, port), User}`.
    pub fn url_string(&self) -> String {
        let host = self.host.trim_matches(|c| c == '[' || c == ']');
        let user = (!self.user.is_empty() && !self.password.is_empty())
            .then(|| gohttp::url::Userinfo::user_password(&self.user, &self.password));
        gohttp::url::Url {
            scheme: self.protocol.clone(),
            host: gonet::ip::join_host_port(host, &self.port.to_string()),
            user,
            ..gohttp::url::Url::default()
        }
        .string()
    }

    /// `httpproxy.Config{HTTPSProxy, HTTPProxy, NoProxy}` (CGI off).
    pub fn proxy(&self) -> gohttp::http::Proxy {
        let u = self.url_string();
        gohttp::http::Proxy::Config(gohttp::proxy::Config {
            http_proxy: u.clone(),
            https_proxy: u,
            no_proxy: self.no_proxy.clone(),
            cgi: false,
        })
    }
}

/// `sfconfig.GetMinTLSVersion`: `SNOWFLAKE_MIN_TLS_VERSION` (0: not set).
fn min_tls_version() -> Result<u16> {
    let v = std::env::var_os("SNOWFLAKE_MIN_TLS_VERSION")
        .map(|v| schema_rs::gostr::from_go_bytes(v.as_encoded_bytes()).into_owned())
        .unwrap_or_default();
    if v.is_empty() {
        return Ok(0);
    }
    let l = crate::gofmt::to_lower(v.trim());
    match l.as_str() {
        "1.2" | "tlsv1.2" => Ok(gohttp::tls::VERSION_TLS12),
        "1.3" | "tlsv1.3" => Ok(gohttp::tls::VERSION_TLS13),
        _ => Err(go(format!(
            "invalid SNOWFLAKE_MIN_TLS_VERSION value: {l}. Valid values are: 1.2, 1.3, TLSv1.2, TLSv1.3"
        ))),
    }
}

/// `sfconfig.ApplyMinTLSVersion` for `SNOWFLAKE_MIN_TLS_VERSION`.
fn min_tls_config() -> Result<Option<gohttp::tls::Config>> {
    let min = min_tls_version()?;
    if min == 0 {
        return Ok(None);
    }
    Ok(Some(gohttp::tls::Config {
        min_version: min,
        ..gohttp::tls::Config::default()
    }))
}

impl TransportKind {
    /// `transportConfig.String()` of the type's default configuration.
    pub fn config_string(self) -> &'static str {
        match self {
            TransportKind::Snowflake => {
                "{MaxIdleConns: 3, IdleConnTimeout: 30m0s, DialTimeout: 30s, KeepAlive: 0s}"
            }
            TransportKind::OAuth | TransportKind::Wif => {
                "{MaxIdleConns: 1, IdleConnTimeout: 30s, DialTimeout: 30s, KeepAlive: 0s}"
            }
            TransportKind::Ocsp | TransportKind::Crl => {
                "{MaxIdleConns: 1, IdleConnTimeout: 5s, DialTimeout: 5s, KeepAlive: -1ns}"
            }
        }
    }
}

/// The log lines of `createBaseTransport` for `kind` (gosnowflake's debug lines, the
/// minimum TLS version, the proxy), and its `SNOWFLAKE_MIN_TLS_VERSION` error.
pub fn log_base_transport(
    lg: &crate::log::Logger,
    cfg: Option<&crate::config::Config>,
    kind: TransportKind,
) -> Result<()> {
    lg.debug(
        "transport.go:104",
        &format!(
            "Create a new Base Transport with transportConfig {}",
            kind.config_string()
        ),
        None,
    );
    let min = min_tls_version()?;
    if min != 0 {
        let name = if min == gohttp::tls::VERSION_TLS13 {
            "1.3"
        } else {
            "1.2"
        };
        lg.debug(
            "min_tls_version.go:66",
            &format!("Setting minimum TLS version to {name} (from SNOWFLAKE_MIN_TLS_VERSION)"),
            None,
        );
    }
    if kind == TransportKind::Wif {
        return Ok(());
    }
    lg.debug("transport.go:69", "Initializing proxy configuration", None);
    match cfg.and_then(DsnProxy::from_config) {
        None => lg.debug(
            "transport.go:71",
            "Config is empty or ProxyHost is not set. Using proxy settings from environment variables.",
            None,
        ),
        Some(p) => {
            let host = gonet::ip::join_host_port(
                p.host.trim_matches(|c| c == '[' || c == ']'),
                &p.port.to_string(),
            );
            if !p.user.is_empty() && !p.password.is_empty() {
                lg.info(
                    "transport.go:85",
                    &format!(
                        "Connection Proxy is configured: Connection proxy {}: ****@{host} NoProxy:{}",
                        p.user, p.no_proxy
                    ),
                    None,
                );
            } else {
                lg.info(
                    "transport.go:87",
                    &format!(
                        "Connection Proxy is configured: Connection proxy: {host} NoProxy: {}",
                        p.no_proxy
                    ),
                    None,
                );
            }
        }
    }
    Ok(())
}

/// The log lines of `transportFactory.createTransport(kind)` up to the transport (the CRL
/// validator's own lines are `crate::crl`'s), and its errors in Go's order.
pub fn log_create_transport(
    lg: &crate::log::Logger,
    cfg: &crate::config::Config,
    kind: TransportKind,
) -> Result<()> {
    let ocsp = crate::config::ocsp_enabled(cfg);
    let crl = cfg.cert_revocation_check_mode != crate::config::CertRevocationCheckMode::Disabled;
    if ocsp && crl {
        return Ok(());
    }
    if crl {
        lg.debug(
            "transport.go:203",
            "createTransport: will perform CRL validation",
            None,
        );
        log_base_transport(lg, Some(cfg), TransportKind::Crl)?;
        crate::crl::log_validator_setup(lg)?;
        return log_base_transport(lg, Some(cfg), kind);
    }
    if !ocsp {
        lg.debug(
            "transport.go:225",
            "createTransport: skipping OCSP validation",
            None,
        );
        return log_base_transport(lg, Some(cfg), kind);
    }
    lg.debug(
        "transport.go:239",
        "createTransport: will perform OCSP validation",
        None,
    );
    crate::ocsp::Validator::log_new(cfg, lg);
    log_base_transport(lg, Some(cfg), kind)
}

impl GoHttp {
    /// The Snowflake transport with `ProxyFromEnvironment`, or Go's error for an invalid
    /// `SNOWFLAKE_MIN_TLS_VERSION`.
    pub fn new() -> Result<GoHttp> {
        Self::with(TransportKind::Snowflake, None)
    }

    /// The transport of `kind` with the DSN's proxy (`None`: `ProxyFromEnvironment`).
    pub fn with(kind: TransportKind, proxy: Option<&DsnProxy>) -> Result<GoHttp> {
        Self::with_revocation(kind, proxy, None)
    }

    /// The transport of `kind` with `VerifyPeerCertificate` set to `revocation` (gosnowflake's
    /// OCSP check, `createOCSPTransport`).
    pub fn with_revocation(
        kind: TransportKind,
        proxy: Option<&DsnProxy>,
        revocation: Option<gohttp::tls::VerifyPeerCertificate>,
    ) -> Result<GoHttp> {
        let (idle, per_host, dial) = match kind {
            TransportKind::Snowflake => (Duration::from_secs(30 * 60), 3, 30),
            TransportKind::OAuth | TransportKind::Wif => (Duration::from_secs(30), 1, 30),
            TransportKind::Ocsp | TransportKind::Crl => (Duration::from_secs(5), 1, 5),
        };
        let mut tls = min_tls_config()?;
        if let Some(r) = revocation {
            let mut c = tls.unwrap_or_default();
            c.verify_peer_certificate = Some(r);
            tls = Some(c);
        }
        let proxy = match (kind, proxy) {
            (TransportKind::Wif, _) => gohttp::http::Proxy::None,
            (_, Some(p)) => p.proxy(),
            (_, None) => gohttp::http::Proxy::FromEnvironment,
        };
        let t = gohttp::http::Transport {
            dial_timeout: Some(Duration::from_secs(dial)),
            // gosnowflake's &http.Transport{...} literal sets no TLSHandshakeTimeout.
            tls_handshake_timeout: None,
            idle_conn_timeout: Some(idle),
            max_idle_conns_per_host: per_host,
            proxy,
            // gosnowflake's &http.Transport{TLSClientConfig, DialContext, ...} has no
            // ForceAttemptHTTP2: HTTP/1.1 only (no ALPN), as in Go.
            force_attempt_http2: false,
            custom_dial: true,
            tls_client_config: tls,
            ..gohttp::http::Transport::default()
        };
        Ok(GoHttp { transport: t })
    }
}

impl GoHttp {
    /// The same transport without keep-alives (`DisableKeepAlives`): every request makes its
    /// own connection, so a `VerifyPeerCertificate` hook sees each response's peer.
    pub fn without_keep_alives(mut self) -> GoHttp {
        self.transport.disable_keep_alives = true;
        self
    }

    /// The transport's `Proxy` function for a request URL (`checkProxy`): the proxy URL,
    /// `None` (direct, or no `Proxy` function), or Go's error text.
    pub fn proxy_for(&self, url: &gohttp::url::Url) -> std::result::Result<Option<String>, String> {
        let text = |e: gohttp::Error| match e {
            gohttp::Error::Go(m) | gohttp::Error::Unsupported(m) => m,
        };
        let r = match &self.transport.proxy {
            gohttp::http::Proxy::None => return Ok(None),
            gohttp::http::Proxy::FromEnvironment => {
                gohttp::proxy::env_proxy_func().proxy_for_url(url)
            }
            gohttp::http::Proxy::Config(c) => c.proxy_func().proxy_for_url(url),
            gohttp::http::Proxy::Url(u) => return Ok(Some(u.clone())),
        };
        r.map(|p| p.map(|u| u.string())).map_err(text)
    }

    /// [`Transport::round_trip`] with the URL of the request that produced the response
    /// (`resp.Request.URL`, after redirects).
    pub fn round_trip_final(
        &self,
        req: &HttpRequest,
    ) -> std::result::Result<(HttpResponse, String), TransportError> {
        self.do_round_trip(req)
    }

    fn do_round_trip(
        &self,
        req: &HttpRequest,
    ) -> std::result::Result<(HttpResponse, String), TransportError> {
        let map = |e: gohttp::Error| match e {
            gohttp::Error::Go(text) => {
                let timeout = text.contains("Client.Timeout") || text.ends_with("i/o timeout");
                TransportError::Go { text, timeout }
            }
            gohttp::Error::Unsupported(r) => TransportError::Unsupported(r),
        };
        let client = gohttp::http::Client {
            transport: self.transport.clone(),
            timeout: (!req.timeout.is_zero()).then_some(req.timeout),
        };
        let mut r = gohttp::http::Request::new(&req.method, &req.url, Some(req.body.clone()))
            .map_err(map)?;
        for (k, v) in &req.headers {
            r.header.set(k, v);
        }
        let mut resp = client.do_request(r).map_err(map)?;
        // Read like Go's callers do (`io.ReadAll` / `json.Decoder`): the bytes before a
        // failing read are kept with the error, which the caller reports when it needs
        // more than those bytes.
        let mut body = Vec::new();
        let mut body_err = None;
        let mut buf = [0u8; 8192];
        loop {
            match std::io::Read::read(&mut resp.body, &mut buf) {
                Ok(0) => break,
                Ok(n) => body.extend_from_slice(buf.get(..n).unwrap_or_default()),
                Err(e) => {
                    body_err = Some(match gohttp::tls::go_error_of(&e) {
                        gohttp::Error::Go(m) => go(m),
                        gohttp::Error::Unsupported(r) => unsupported(r),
                    });
                    break;
                }
            }
        }
        let mut headers = Vec::new();
        for (k, vs) in resp.header.iter() {
            for v in vs {
                headers.push((k.to_string(), v.clone()));
            }
        }
        Ok((
            HttpResponse {
                status: resp.status_code,
                status_text: resp.status.clone(),
                headers,
                body,
                body_err,
            },
            resp.request_url.clone(),
        ))
    }
}

impl Transport for GoHttp {
    fn round_trip(&self, req: &HttpRequest) -> std::result::Result<HttpResponse, TransportError> {
        self.do_round_trip(req).map(|(r, _)| r)
    }
}

/// The request bytes Go's `http.Request.Write` + `Transport` put on the wire.
pub fn wire_request(req: &HttpRequest, t: &Target) -> Vec<u8> {
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        req.method, t.request_uri, t.authority
    );
    let ua = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("User-Agent"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| "Go-http-client/1.1".to_string());
    out.push_str(&format!("User-Agent: {ua}\r\n"));
    if req.method != "GET" || !req.body.is_empty() {
        out.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    let mut hs: Vec<(String, String)> = req
        .headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("User-Agent") && !k.eq_ignore_ascii_case("Host"))
        .map(|(k, v)| (canonical_header_key(k), v.clone()))
        .collect();
    hs.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in hs {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("Accept-Encoding: gzip\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&req.body);
    bytes
}

/// `textproto.CanonicalMIMEHeaderKey`.
pub fn canonical_header_key(k: &str) -> String {
    if !k
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
    {
        return k.to_string();
    }
    let mut upper = true;
    k.chars()
        .map(|c| {
            let r = if upper {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            upper = c == '-';
            r
        })
        .collect()
}

fn timeout_error(req: &HttpRequest) -> TransportError {
    TransportError::Go {
        text: url_error(
            &req.method,
            &req.url,
            "context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
        ),
        timeout: true,
    }
}

/// A request [`PlainHttp`] cannot make. [`PlainHttp`] is the test double of the replay
/// suite (`tests/replay.rs`); tbls itself always uses [`GoHttp`] (gohttp: TLS, proxies,
/// every URL form), so this is an internal error, never a decline to Go.
fn plain(reason: impl Into<String>) -> TransportError {
    TransportError::Go {
        text: format!(
            "internal error: snowflake driver: PlainHttp test transport: {}",
            reason.into()
        ),
        timeout: false,
    }
}

impl Transport for PlainHttp {
    fn round_trip(&self, req: &HttpRequest) -> std::result::Result<HttpResponse, TransportError> {
        let t = parse_target(&req.url).map_err(|e| plain(e.to_string()))?;
        if t.scheme != "http" {
            return Err(plain(format!(
                "{}:// needs TLS, which this transport does not have",
                t.scheme
            )));
        }
        if !self.no_proxy {
            check_no_proxy(&t)?;
        }
        let start = Instant::now();
        let deadline = (!req.timeout.is_zero()).then(|| start + req.timeout);
        let dial_timeout = match (self.dial_timeout, req.timeout.is_zero()) {
            (Some(d), true) => Some(d),
            (Some(d), false) => Some(d.min(req.timeout)),
            (None, false) => Some(req.timeout),
            (None, true) => None,
        };
        let addr = format!("{}:{}", t.host, t.port);
        let mut stream = match gonet::dial_tcp(&addr, dial_timeout) {
            Ok(s) => s,
            Err(gonet::Error::Go(m)) => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(timeout_error(req));
                }
                return Err(TransportError::Go {
                    text: url_error(&req.method, &req.url, &m),
                    timeout: m.ends_with("i/o timeout"),
                });
            }
            Err(gonet::Error::Unsupported(r)) => return Err(plain(r)),
        };
        let remaining = |d: Option<Instant>| d.map(|d| d.saturating_duration_since(Instant::now()));
        let set_timeouts =
            |s: &TcpStream, d: Option<Instant>| -> std::result::Result<(), TransportError> {
                if let Some(r) = remaining(d) {
                    if r.is_zero() {
                        return Err(timeout_error(req));
                    }
                    s.set_read_timeout(Some(r))
                        .and_then(|_| s.set_write_timeout(Some(r)))
                        .map_err(|e| plain(format!("socket timeout: {e}")))?;
                }
                Ok(())
            };
        set_timeouts(&stream, deadline)?;
        let bytes = wire_request(req, &t);
        stream.write_all(&bytes).map_err(|e| io_error(req, &e))?;
        stream.flush().map_err(|e| io_error(req, &e))?;
        let mut r = BufReader::new(stream);
        let resp = read_response(&mut r, req, deadline)?;
        Ok(resp)
    }
}

fn io_error(req: &HttpRequest, e: &std::io::Error) -> TransportError {
    if matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ) {
        return timeout_error(req);
    }
    plain(format!(
        "I/O error on {} (Go's text names local addresses): {e}",
        req.url
    ))
}

fn read_line(
    r: &mut BufReader<TcpStream>,
    req: &HttpRequest,
) -> std::result::Result<Option<String>, TransportError> {
    let mut line = Vec::new();
    let n = r
        .read_until(b'\n', &mut line)
        .map_err(|e| io_error(req, &e))?;
    if n == 0 {
        return Ok(None);
    }
    while line.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        line.pop();
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|_| plain("non-UTF-8 response header"))
}

fn read_response(
    r: &mut BufReader<TcpStream>,
    req: &HttpRequest,
    _deadline: Option<Instant>,
) -> std::result::Result<HttpResponse, TransportError> {
    let status_line = match read_line(r, req)? {
        Some(l) => l,
        None => {
            return Err(TransportError::Go {
                text: url_error(&req.method, &req.url, "EOF"),
                timeout: false,
            });
        }
    };
    let mut parts = status_line.splitn(3, ' ');
    let proto = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") || code.len() != 3 {
        return Err(plain(format!(
            "malformed HTTP status line: {status_line:?}"
        )));
    }
    let status: u16 = code
        .parse()
        .map_err(|_| plain(format!("malformed status: {status_line:?}")))?;
    let mut headers = Vec::new();
    loop {
        let Some(line) = read_line(r, req)? else {
            return Err(TransportError::Go {
                text: url_error(&req.method, &req.url, "unexpected EOF"),
                timeout: false,
            });
        };
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(plain(format!("malformed header {line:?}")));
        };
        headers.push((canonical_header_key(k.trim()), v.trim().to_string()));
    }
    if (100..200).contains(&status) {
        return Err(plain("1xx responses"));
    }
    let header = |n: &str| {
        headers
            .iter()
            .find(|(k, _): &&(String, String)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.clone())
    };
    let chunked = header("Transfer-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    let mut body = Vec::new();
    if status == 204 || status == 304 || req.method == "HEAD" {
    } else if chunked {
        loop {
            let Some(line) = read_line(r, req)? else {
                return Err(unexpected_eof_body(req));
            };
            let size_str = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_str, 16)
                .map_err(|_| plain(format!("bad chunk size {line:?}")))?;
            if size == 0 {
                // trailers
                loop {
                    match read_line(r, req)? {
                        Some(l) if !l.is_empty() => {}
                        _ => break,
                    }
                }
                break;
            }
            let mut chunk = vec![0u8; size];
            r.read_exact(&mut chunk)
                .map_err(|_| unexpected_eof_body(req))?;
            body.extend_from_slice(&chunk);
            let _ = read_line(r, req)?;
        }
    } else if let Some(cl) = header("Content-Length") {
        let n: usize = cl
            .parse()
            .map_err(|_| plain(format!("bad Content-Length {cl:?}")))?;
        body.resize(n, 0);
        r.read_exact(&mut body)
            .map_err(|_| unexpected_eof_body(req))?;
    } else {
        r.read_to_end(&mut body).map_err(|e| io_error(req, &e))?;
    }
    // Go's transport undoes gzip when it asked for it and removes the header.
    if header("Content-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("gzip")) {
        body = gunzip(&body).map_err(|e| plain(format!("gzip body: {e}")))?;
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("Content-Encoding") && !k.eq_ignore_ascii_case("Content-Length")
        });
    }
    Ok(HttpResponse {
        status,
        status_text: String::new(),
        headers,
        body,
        body_err: None,
    })
}

fn unexpected_eof_body(_req: &HttpRequest) -> TransportError {
    // Go returns the response and fails while the caller reads the body ("unexpected EOF"),
    // which the callers report differently: not reproduced.
    plain("response body shorter than announced")
}

/// Decode a gzip member (RFC 1952) with miniz_oxide.
/// Why `gunzip_go` stopped: Go's `gzip.Reader` errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GzErr {
    /// `gzip.NewReader` failed (`unexpected EOF`, `gzip: invalid header`).
    Header(String),
    /// The stream ended early (`io.ErrUnexpectedEOF`, or the body's read error).
    Truncated,
    /// Corrupt data or a bad trailer (`flate: corrupt input before offset N`,
    /// `gzip: invalid checksum`, `gzip: invalid header` of a following member).
    Data(String),
}

/// The gzip header's length, or Go's error (`Header`).
fn gzip_header_len(data: &[u8]) -> std::result::Result<usize, GzErr> {
    let eof = || GzErr::Header("unexpected EOF".into());
    if data.len() < 10 {
        return Err(if data.is_empty() {
            GzErr::Header("EOF".into())
        } else {
            eof()
        });
    }
    if data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err(GzErr::Header("gzip: invalid header".into()));
    }
    let flags = data[3];
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        let xlen = data
            .get(pos..pos + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .ok_or_else(eof)?;
        pos += 2 + xlen;
        if pos > data.len() {
            return Err(eof());
        }
    }
    for bit in [0x08u8, 0x10] {
        if flags & bit != 0 {
            let end = data
                .get(pos..)
                .and_then(|s| s.iter().position(|&b| b == 0))
                .ok_or_else(eof)?;
            pos += end + 1;
        }
    }
    if flags & 0x02 != 0 {
        if pos + 2 > data.len() {
            return Err(eof());
        }
        pos += 2;
    }
    Ok(pos)
}

/// Go's multistream `gzip.Reader` reading `data` to the end: the bytes it inflates, and
/// the error that ends the read (`None`: a clean end).
pub fn gunzip_go(data: &[u8]) -> (Vec<u8>, Option<GzErr>) {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};
    let mut out_all = Vec::new();
    let mut pos = 0usize;
    let mut first = true;
    loop {
        let hl = match gzip_header_len(&data[pos..]) {
            Ok(n) => n,
            Err(GzErr::Header(m)) if !first => {
                if m == "EOF" {
                    return (out_all, None);
                }
                return (out_all, Some(GzErr::Data(m)));
            }
            Err(e) => return (out_all, Some(e)),
        };
        first = false;
        let payload = &data[pos + hl..];
        let mut d = DecompressorOxide::new();
        let mut out = vec![0u8; payload.len().saturating_mul(4).max(1024)];
        let mut in_pos = 0usize;
        let mut out_pos = 0usize;
        let status = loop {
            let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
            let (status, n_in, n_out) =
                decompress(&mut d, &payload[in_pos..], &mut out, out_pos, flags);
            in_pos += n_in;
            out_pos += n_out;
            if status == TINFLStatus::HasMoreOutput {
                let n = out.len() * 2;
                out.resize(n, 0);
                continue;
            }
            break status;
        };
        out.truncate(out_pos);
        let crc_ok_out = out.clone();
        out_all.extend_from_slice(&out);
        match status {
            TINFLStatus::Done => {}
            TINFLStatus::NeedsMoreInput | TINFLStatus::FailedCannotMakeProgress => {
                return (out_all, Some(GzErr::Truncated));
            }
            _ => {
                return (
                    out_all,
                    Some(GzErr::Data(format!(
                        "flate: corrupt input before offset {}",
                        pos + hl + in_pos
                    ))),
                );
            }
        }
        let Some(trailer) = payload.get(in_pos..in_pos + 8) else {
            return (out_all, Some(GzErr::Truncated));
        };
        let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        if crc32(&crc_ok_out) != crc || (crc_ok_out.len() as u32) != isize {
            return (out_all, Some(GzErr::Data("gzip: invalid checksum".into())));
        }
        pos += hl + in_pos + 8;
        if pos >= data.len() {
            return (out_all, None);
        }
    }
}

pub fn gunzip(data: &[u8]) -> std::result::Result<Vec<u8>, String> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err("not a gzip stream".into());
    }
    let flags = data[3];
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        let xlen = data
            .get(pos..pos + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .ok_or("truncated gzip header")?;
        pos += 2 + xlen;
    }
    for bit in [0x08u8, 0x10] {
        if flags & bit != 0 {
            let end = data
                .get(pos..)
                .and_then(|s| s.iter().position(|&b| b == 0))
                .ok_or("truncated gzip header")?;
            pos += end + 1;
        }
    }
    if flags & 0x02 != 0 {
        pos += 2;
    }
    let payload = data.get(pos..).ok_or("truncated gzip header")?;
    let (out, consumed) = inflate_with_len(payload)?;
    let trailer = payload
        .get(consumed..consumed + 8)
        .ok_or("truncated gzip trailer")?;
    let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    if crc32(&out) != crc || (out.len() as u32) != isize {
        return Err("gzip checksum mismatch".into());
    }
    Ok(out)
}

fn inflate_with_len(data: &[u8]) -> std::result::Result<(Vec<u8>, usize), String> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};
    let mut d = DecompressorOxide::new();
    let mut out = vec![0u8; data.len().saturating_mul(4).max(1024)];
    let mut in_pos = 0;
    let mut out_pos = 0;
    loop {
        let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF
            | inflate_flags::TINFL_FLAG_HAS_MORE_INPUT;
        let (status, n_in, n_out) = decompress(&mut d, &data[in_pos..], &mut out, out_pos, flags);
        in_pos += n_in;
        out_pos += n_out;
        match status {
            TINFLStatus::Done => {
                out.truncate(out_pos);
                return Ok((out, in_pos));
            }
            TINFLStatus::HasMoreOutput => {
                let n = out.len() * 2;
                out.resize(n, 0);
            }
            TINFLStatus::NeedsMoreInput if in_pos >= data.len() => {
                return Err("truncated deflate stream".into());
            }
            TINFLStatus::NeedsMoreInput => {}
            s => return Err(format!("inflate: {s:?}")),
        }
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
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
    fn targets() {
        let t = parse_target("http://localhost:8080/session/v1/login-request?a=b").unwrap();
        assert_eq!(t.authority, "localhost:8080");
        assert_eq!(t.request_uri, "/session/v1/login-request?a=b");
        assert_eq!(canonical_header_key("CLIENT_APP_ID"), "Client_app_id");
        assert_eq!(canonical_header_key("accept"), "Accept");
        assert_eq!(
            url_error("POST", "http://h/x", "EOF"),
            "Post \"http://h/x\": EOF"
        );
    }
}
