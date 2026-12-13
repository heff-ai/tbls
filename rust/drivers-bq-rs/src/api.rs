//! The calls `cloud.google.com/go/bigquery` v1.86.2 makes for tbls, over
//! `google.golang.org/api/bigquery/v2` v0.304.0 (`DatasetsGetCall`, `TablesListCall`,
//! `TablesGetCall`): the endpoint, the request (URI template expansion, query parameters,
//! headers set by the generated code, `setClientHeader`, `httptransport`'s header and auth
//! transports), `googleapi.CheckResponse` errors, `gensupport.DecodeResponseBytes`, and
//! `runWithRetry` (gax backoff, `retryableError`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use gohttp::http::{Request, Transport};
use gohttp::url::goquote::go_quote;
use schema_rs::{Error, Result};

use crate::gojson::{self, DecodeError, JVal, Val};
use crate::gotypes;

/// `cloud.google.com/go/bigquery/internal.Version`.
pub const BIGQUERY_VERSION: &str = "1.86.2";

/// Sleeps between retries (`gax.Sleep`). Tests replace it.
pub type Sleeper = Arc<dyn Fn(Duration) + Send + Sync>;

/// A failed attempt: Go's error text and whether `retryableError` retries it.
#[derive(Debug)]
pub(crate) enum CallError {
    Go { text: String, retryable: bool },
    Unsupported(String),
}

impl CallError {
    /// A non-retryable call error from an `Error`.
    fn from_error(e: Error) -> CallError {
        match e {
            Error::Go(text) => CallError::Go {
                text,
                retryable: false,
            },
            Error::Unsupported(u) => CallError::Unsupported(u),
        }
    }
}

impl From<CallError> for Error {
    fn from(e: CallError) -> Error {
        match e {
            CallError::Go { text, .. } => Error::Go(text),
            CallError::Unsupported(u) => Error::Unsupported(u),
        }
    }
}

/// The BigQuery service as tbls' client uses it.
pub struct Api {
    /// `Service.BasePath`, e.g. `https://bigquery.googleapis.com/bigquery/v2/`.
    pub base: String,
    transport: Transport,
    auth: gcpauth::ClientAuth,
    sleep: Sleeper,
    /// Stop after this many attempts of one call (tests; Go retries until the context ends,
    /// and tbls' context never ends).
    pub max_attempts: Option<usize>,
    rng: Mutex<u64>,
    /// `GOOGLE_SDK_GO_LOGGING_LEVEL` (the service's `internallog.New(nil)`).
    pub log: goslog::internallog::Logger,
    /// The client certificate's load error, when it could not be loaded (Go's
    /// `GetClientCertificate` fails the handshake with it when the server asks for one).
    cert_error: Option<String>,
    /// `EXPERIMENTAL_GOOGLE_API_USE_S2A`: connections secured through S2A (the transport's
    /// `DialTLSContext` is `s2a.NewS2ADialTLSContextFunc`).
    s2a: Option<S2aDial>,
}

/// The S2A dialer: the S2A client configuration is fetched when a connection is first needed
/// (a failure fails that request and is tried again on the next one, as Go dials again).
struct S2aDial {
    plan: gcpauth::S2aPlan,
    env: std::sync::Arc<dyn gcpauth::Env>,
    transport: Mutex<Option<Transport>>,
}

impl S2aDial {
    fn transport(&self, base: &Transport, addr: &str) -> std::result::Result<Transport, String> {
        let mut t = self
            .transport
            .lock()
            .map_err(|_| "S2A dialer poisoned".to_string())?;
        if let Some(t) = t.as_ref() {
            return Ok(t.clone());
        }
        let opts = self.plan.options()?;
        let cfg =
            gcpauth::s2a::client_config_for(&opts, self.env.as_ref(), addr)?.tls_config(&[])?;
        let tr = Transport {
            tls_client_config: Some(cfg),
            force_attempt_http2: true,
            pool: gohttp::http::ConnPool::default(),
            ..base.clone()
        };
        *t = Some(tr.clone());
        Ok(tr)
    }
}

/// A TLS alert that a missing client certificate causes.
fn missing_cert_failure(text: &str) -> bool {
    text.contains("remote error: tls: certificate required")
        || text.contains("remote error: tls: bad certificate")
        || text.contains("remote error: tls: handshake failure")
        || text.contains("remote error: tls: unknown certificate")
}

/// `resolvedDefaultEndpoint` with `basePathTemplate` and the universe domain
/// (`GOOGLE_CLOUD_UNIVERSE_DOMAIN`, default `googleapis.com`), whatever its characters.
pub fn default_endpoint(universe_domain: &str) -> Result<String> {
    let ud = if universe_domain.is_empty() {
        "googleapis.com"
    } else {
        universe_domain
    };
    Ok(format!("https://bigquery.{ud}/bigquery/v2/"))
}

/// Go `resolvePath` (net/url; same port as datasource-github-rs).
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

fn set_path(u: &mut gohttp::url::Url, p: &str) -> gohttp::Result<()> {
    let path = gohttp::url::unescape(p, gohttp::url::Mode::Path)?;
    u.raw_path = if gohttp::url::escape(&path, gohttp::url::Mode::Path) == p {
        String::new()
    } else {
        p.to_string()
    };
    u.path = path;
    Ok(())
}

/// `URL.ResolveReference` (net/url; same port as datasource-github-rs).
fn resolve_ref(base: &gohttp::url::Url, r: &gohttp::url::Url) -> gohttp::Result<gohttp::url::Url> {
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

/// `googleapi.ResolveRelative(basePath, rel)`: `rel` (a relative path template) resolved
/// against the base URL, `%7B`, `%7D` and `%2A` turned back into `{`, `}` and `*`. A base Go
/// cannot parse makes it panic (`failed to parse "<base>"`, D7).
pub fn resolve_relative(base: &str, rel: &str) -> Result<String> {
    let Ok(mut u) = gohttp::url::parse(base) else {
        let q = go_quote(base).map_err(gohttp_err)?;
        return Err(Error::Unsupported(godiag::crash::panic(format!(
            "failed to parse {q}"
        ))));
    };
    // ref has a path only: scheme, user and host come from the base; query and fragment
    // are the reference's (empty).
    let rel_escaped = gohttp::url::escape(rel, gohttp::url::Mode::Path);
    let p = resolve_path(&u.escaped_path(), &rel_escaped);
    let unescaped = gohttp::url::unescape(&p, gohttp::url::Mode::Path).map_err(gohttp_err)?;
    u.raw_path = if gohttp::url::escape(&unescaped, gohttp::url::Mode::Path) == p {
        String::new()
    } else {
        p
    };
    u.path = unescaped;
    u.opaque.clear();
    u.raw_query.clear();
    u.force_query = false;
    u.fragment.clear();
    u.raw_fragment.clear();
    Ok(u.string()
        .replace("%7B", "{")
        .replace("%7D", "}")
        .replace("%2A", "*"))
}

/// `uritemplates` escaping: `{+var}` (reserved expansion) keeps
/// `A-Za-z0-9-._~:/?#[]@!$&'()*+,;=` and percent-encodes every other byte.
fn escape_reserved(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::new();
    for b in s.bytes() {
        let keep = b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&b);
        if keep {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    out
}

/// `googleapi.Error` as `CheckResponse` builds it.
#[derive(Debug, Clone, PartialEq)]
pub struct GoogleApiError {
    pub code: i64,
    pub message: String,
    pub details: Vec<JVal>,
    pub body: String,
    /// `(reason, message)` of `Errors`.
    pub errors: Vec<(String, String)>,
}

impl GoogleApiError {
    /// `(*googleapi.Error).Error()`.
    pub fn text(&self) -> String {
        if self.errors.is_empty() && self.message.is_empty() {
            return format!(
                "googleapi: got HTTP response code {} with body: {}",
                self.code, self.body
            );
        }
        let mut buf = format!("googleapi: Error {}: ", self.code);
        buf.push_str(&self.message);
        if !self.details.is_empty() {
            buf.push_str("\nDetails:");
            buf.push('\n');
            buf.push_str(&gojson::encode_indented(&JVal::Arr(self.details.clone())));
        }
        if self.errors.is_empty() {
            return buf.trim_matches(go_space).to_string();
        }
        if let [(reason, msg)] = self.errors.as_slice()
            && *msg == self.message
        {
            buf.push_str(", ");
            buf.push_str(reason);
            return buf;
        }
        buf.push_str("\nMore details:\n");
        for (reason, msg) in &self.errors {
            buf.push_str(&format!("Reason: {reason}, Message: {msg}\n"));
        }
        buf
    }

    /// `retryableError` for a `*googleapi.Error` (`defaultRetryReasons`, 5xx codes).
    pub fn retryable(&self) -> bool {
        if let Some((reason, _)) = self.errors.first()
            && (reason == "backendError" || reason == "rateLimitExceeded")
        {
            return true;
        }
        matches!(self.code, 500 | 502 | 503 | 504)
    }
}

/// `unicode.IsSpace` (what `strings.TrimSpace` trims).
fn go_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{85}' | '\u{a0}'
    ) || (c as u32 >= 0x1680
        && matches!(
            c,
            '\u{1680}' | '\u{2000}'
                ..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
        ))
}

/// `googleapi.CheckResponseWithBody` for a non-2xx status.
pub fn check_response_with_body(status: u16, body: &[u8]) -> Result<GoogleApiError> {
    let body_s = go_string(body);
    let generic = GoogleApiError {
        code: i64::from(status),
        message: String::new(),
        details: Vec::new(),
        body: body_s.clone(),
        errors: Vec::new(),
    };
    // Any decoding error (its text is not used) gives the generic error.
    // A body that is not UTF-8 is shown with U+FFFD where Go prints the raw bytes.
    if gcpauth::gojson::check_valid(body).is_err() {
        return Ok(generic);
    }
    let decoded = if body.first() == Some(&b'[') {
        gojson::unmarshal_into_array_first(body, gotypes::ROOT_ERRORREPLY)
    } else {
        gojson::unmarshal(body, gotypes::ROOT_ERRORREPLY)
    };
    let reply = match decoded {
        Ok(v) => v,
        Err(DecodeError::Go(_)) => return Ok(generic),
    };
    let ty = gotypes::ROOT_ERRORREPLY;
    let e = reply.field(ty, "error");
    if e.is_nil() {
        return Ok(generic);
    }
    let ety = Val::field_ty(ty, "error");
    let mut code = match e.field(ety, "code") {
        Val::Int(i) => *i,
        _ => 0,
    };
    if code == 0 {
        code = i64::from(status);
    }
    let details = e
        .field(ety, "details")
        .items()
        .iter()
        .map(|d| match d {
            Val::Iface(j) => j.clone(),
            _ => JVal::Null,
        })
        .collect();
    let errors = crate::model::V::new(e, ety)
        .f("Errors")
        .items()
        .iter()
        .map(|it| {
            (
                it.f("reason").str().to_string(),
                it.f("message").str().to_string(),
            )
        })
        .collect();
    Ok(GoogleApiError {
        code,
        message: e.field(ety, "message").str().to_string(),
        details,
        body: body_s,
        errors,
    })
}

/// Go's `string(b)` printed with `%v`/`%s` (invalid UTF-8 bytes are written as they are;
/// they cannot be kept in a Rust `String`).
fn go_string(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Whether `retryableError` retries a `*url.Error` returned by `http.Client.Do`, given its
/// text and the inner error's text (gohttp reports texts only; see the README).
fn url_error_retryable(text: &str, inner: &str) -> bool {
    text.contains("connection refused")
        || text.contains("connection reset")
        || inner == "unexpected EOF"
        || inner.ends_with("i/o timeout")
        || inner.ends_with("TLS handshake timeout")
}

impl Api {
    pub fn new(
        base: String,
        auth: gcpauth::ClientAuth,
        sleep: Sleeper,
        max_attempts: Option<usize>,
    ) -> Api {
        // httptransport's defaultBaseTransport: a clone of http.DefaultTransport with
        // MaxIdleConnsPerHost = 100 (HTTP/2 configured: gohttp speaks HTTP/1.1, see README).
        let transport = Transport {
            max_idle_conns_per_host: 100,
            ..Transport::default()
        };
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15)
            | 1;
        Api {
            base,
            transport,
            auth,
            sleep,
            max_attempts,
            rng: Mutex::new(seed),
            log: goslog::internallog::Logger::off(),
            cert_error: None,
            s2a: None,
        }
    }

    /// Secures the connections through S2A (`GetHTTPTransportConfig`'s dialer).
    pub fn set_s2a(&mut self, plan: gcpauth::S2aPlan, env: std::sync::Arc<dyn gcpauth::Env>) {
        self.s2a = Some(S2aDial {
            plan,
            env,
            transport: Mutex::new(None),
        });
    }

    /// `defaultBaseTransport(clientCertSource, ...)`: a `TLSClientConfig` whose
    /// `GetClientCertificate` gives the certificate source's certificate (HTTP/2 stays
    /// configured).
    pub fn set_client_cert(&mut self, cert: &gcpauth::cert::ClientCert) {
        let certificates = match cert.tls_certificate() {
            Ok(c) => vec![c],
            Err(e) => {
                self.cert_error = Some(e);
                Vec::new()
            }
        };
        self.transport.tls_client_config = Some(gohttp::tls::Config {
            certificates,
            get_client_certificate: true,
            ..gohttp::tls::Config::default()
        });
    }

    fn rand_below(&self, n: u64) -> u64 {
        let Ok(mut s) = self.rng.lock() else {
            return 0;
        };
        // xorshift64*: the jitter only spreads retries in time.
        *s ^= *s >> 12;
        *s ^= *s << 25;
        *s ^= *s >> 27;
        let x = s.wrapping_mul(0x2545_F491_4F6C_DD1D);
        if n == 0 { 0 } else { x % n }
    }

    /// The request URL of one call: `ResolveRelative(BasePath, template)` with the query, then
    /// `googleapi.Expand` of `{+name}` (reserved expansion) into `Path` / `RawPath`.
    fn build_url(
        &self,
        template: &str,
        vars: &[(&str, &str)],
        params: &[(&str, &str)],
    ) -> Result<gohttp::url::Url> {
        let mut q: Vec<(&str, &str)> = params.to_vec();
        q.push(("alt", "json"));
        q.push(("prettyPrint", "false"));
        q.sort_by(|a, b| a.0.cmp(b.0));
        let query: Vec<String> = q
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    gohttp::url::query_escape(k),
                    gohttp::url::query_escape(v)
                )
            })
            .collect();
        let urls = format!(
            "{}?{}",
            resolve_relative(&self.base, template)?,
            query.join("&")
        );
        let mut u = gohttp::url::parse(&urls).map_err(gohttp_err)?;
        let (mut path, mut raw) = (String::new(), String::new());
        let mut rest = u.path.as_str();
        while let Some(i) = rest.find('{') {
            let (lit, after) = rest.split_at(i);
            path.push_str(lit);
            raw.push_str(lit);
            // The templates are this crate's constants: always `{+name}` (X).
            let Some(j) = after.find('}') else {
                break;
            };
            let name = after.get(1..j).unwrap_or("");
            let name = name.strip_prefix('+').unwrap_or(name);
            if let Some((_, v)) = vars.iter().find(|(k, _)| *k == name) {
                path.push_str(v);
                raw.push_str(&escape_reserved(v));
            }
            rest = after.get(j + 1..).unwrap_or("");
        }
        path.push_str(rest);
        raw.push_str(rest);
        u.path = path;
        u.raw_path = raw;
        Ok(u)
    }

    /// One round trip of `call.Do()` through the client's transports (the auth transport
    /// sets `Authorization` on every request, redirect hops included).
    fn round_trip(
        &self,
        u: &gohttp::url::Url,
        referer: Option<&str>,
    ) -> std::result::Result<gohttp::http::Response, CallError> {
        let url_s = u.string();
        let quoted = go_quote(&url_s).map_err(|e| CallError::from_error(gohttp_err(e)))?;
        let mut req = Request::new("GET", &url_s, None).map_err(|e| match e {
            gohttp::Error::Go(t) => CallError::Go {
                text: t,
                retryable: false,
            },
            gohttp::Error::Unsupported(u) => CallError::Unsupported(u),
        })?;
        // authTransport: token (cached / refreshed) and the universe-domain check first.
        let authz = match self.auth.authorization_ex() {
            Ok(a) => a,
            Err(te) => {
                let retry_chain = te.retryable_for_bigquery();
                return Err(match te.err {
                    Error::Go(inner) => {
                        let text = format!("Get {quoted}: {inner}");
                        let retryable = retry_chain
                            || text.contains("connection refused")
                            || text.contains("connection reset");
                        CallError::Go { text, retryable }
                    }
                    Error::Unsupported(u) => CallError::Unsupported(u),
                });
            }
        };
        req.url = u.clone();
        req.header.set(
            "User-Agent",
            &format!("gcloud-golang-bigquery/{BIGQUERY_VERSION}"),
        );
        if let Some(qp) = self.auth.quota_project() {
            req.header.set("X-Goog-User-Project", qp);
        }
        if let Some(a) = authz {
            req.header.set("Authorization", &a);
            // headers.SetAuthHeader: the Regional Access Boundary header for this URL
            // (`req.URL.String()`), once the background lookup has an answer.
            if let Some(v) = self.auth.regional_access_boundary(&url_s) {
                req.header.set("x-allowed-locations", &v);
            }
        }
        if let Some(r) = referer {
            req.header.set("Referer", r);
        }
        let s2a_transport;
        let transport = match &self.s2a {
            None => &self.transport,
            Some(d) => {
                let port = if u.port().is_empty() {
                    if u.scheme == "http" { "80" } else { "443" }
                } else {
                    u.port()
                };
                let host = u.hostname();
                let addr = if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                };
                match d.transport(&self.transport, &addr) {
                    Ok(t) => {
                        s2a_transport = t;
                        &s2a_transport
                    }
                    Err(inner) => {
                        let text = format!("Get {quoted}: {inner}");
                        let retryable = url_error_retryable(&text, &inner);
                        return Err(CallError::Go { text, retryable });
                    }
                }
            }
        };
        match transport.round_trip(&req) {
            Ok(r) => Ok(r),
            Err(gohttp::Error::Go(inner)) => {
                // A handshake that failed for want of the certificate that could not be
                // loaded: Go's handshake fails with the load error.
                let inner = match &self.cert_error {
                    Some(e) if missing_cert_failure(&inner) => e.clone(),
                    _ => inner,
                };
                let text = format!("Get {quoted}: {inner}");
                let retryable = url_error_retryable(&text, &inner);
                Err(CallError::Go { text, retryable })
            }
            Err(gohttp::Error::Unsupported(u)) => Err(CallError::Unsupported(u)),
        }
    }

    /// One `call.Do()`: `http.Client.Do` (following redirects as Go's default
    /// `CheckRedirect` does: at most 10, GET, the headers of the first request, `Referer`
    /// unless https -> http), then `CheckResponse` and the decoding.
    fn attempt(
        &self,
        u: &gohttp::url::Url,
        root: usize,
        rpc: &str,
    ) -> std::result::Result<Val, CallError> {
        // doRequest: http.NewRequest, then the `api request` debug line.
        crate::logging::api_request(&self.log, rpc, &u.string());
        // ADR-019: Go also sets `X-Goog-Api-Client: gl-go/<go version> gccl/<version>`
        // (client usage metrics the BigQuery API does not need); the port does not send it.
        // The static `User-Agent` is kept.
        let mut cur = u.clone();
        let mut hops = 0usize;
        let mut referer: Option<String> = None;
        let mut resp = loop {
            let resp = self.round_trip(&cur, referer.as_deref())?;
            let loc = resp.header.get("Location").to_string();
            if !matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) || loc.is_empty() {
                break resp;
            }
            let next = match gohttp::url::parse(&loc).and_then(|r| resolve_ref(&cur, &r)) {
                Ok(n) => n,
                Err(gohttp::Error::Go(inner)) => {
                    let text = format!(
                        "Get {}: failed to parse Location header {}: {inner}",
                        go_quote(&cur.string())
                            .map_err(|e| CallError::from_error(gohttp_err(e)))?,
                        go_quote(&loc).map_err(|e| CallError::from_error(gohttp_err(e)))?
                    );
                    return Err(CallError::Go {
                        text,
                        retryable: false,
                    });
                }
                Err(e) => return Err(CallError::from_error(gohttp_err(e))),
            };
            hops += 1;
            if hops >= 11 {
                let text = format!(
                    "Get {}: stopped after 10 redirects",
                    go_quote(&loc).map_err(|e| CallError::from_error(gohttp_err(e)))?
                );
                return Err(CallError::Go {
                    text,
                    retryable: false,
                });
            }
            referer = if cur.scheme == "https" && next.scheme == "http" {
                None
            } else {
                Some(cur.string())
            };
            cur = next;
        };
        let status = resp.status_code;
        if status == 304 {
            let e = GoogleApiError {
                code: 304,
                message: String::new(),
                details: Vec::new(),
                body: String::new(),
                errors: Vec::new(),
            };
            return Err(CallError::Go {
                text: e.text(),
                retryable: false,
            });
        }
        let (body, read_err) = read_all_partial(&mut resp.body);
        if let Some(e) = read_err {
            let t = match e {
                gohttp::Error::Go(t) => t,
                gohttp::Error::Unsupported(u) => return Err(CallError::Unsupported(u)),
            };
            if !(200..=299).contains(&status) {
                // CheckResponse: &Error{Code: status, Body: string(partial)} (a body that is
                // not UTF-8 is shown with U+FFFD where Go prints the raw bytes).
                let e = GoogleApiError {
                    code: i64::from(status),
                    message: String::new(),
                    details: Vec::new(),
                    body: go_string(&body),
                    errors: Vec::new(),
                };
                return Err(CallError::Go {
                    text: e.text(),
                    retryable: e.retryable(),
                });
            }
            // DecodeResponseBytes returns the io.ReadAll error; io.ErrUnexpectedEOF is retried.
            let retryable = t == "unexpected EOF";
            return Err(CallError::Go { text: t, retryable });
        }
        if !(200..=299).contains(&status) {
            let e = check_response_with_body(status, &body).map_err(|e| match e {
                Error::Go(t) => CallError::Go {
                    text: t,
                    retryable: false,
                },
                Error::Unsupported(u) => CallError::Unsupported(u),
            })?;
            return Err(CallError::Go {
                text: e.text(),
                retryable: e.retryable(),
            });
        }
        if status == 204 {
            crate::logging::api_response(&self.log, rpc, status, &resp.header, None);
            return Ok(Val::Ptr(Box::new(Val::Zero)));
        }
        // Strings that are not valid UTF-8 decode with U+FFFD, as encoding/json does.
        let v = gojson::unmarshal(&body, root).map_err(|e| match e {
            DecodeError::Go(text) => CallError::Go {
                text,
                retryable: false,
            },
        })?;
        crate::logging::api_response(&self.log, rpc, status, &resp.header, Some(&body));
        Ok(v)
    }

    /// `runWithRetry(ctx, func() { res, err = call.Do() })`.
    pub(crate) fn get(
        &self,
        template: &str,
        vars: &[(&str, &str)],
        params: &[(&str, &str)],
        root: usize,
    ) -> Result<Val> {
        let u = self.build_url(template, vars, params)?;
        // gax.Backoff{Initial: 1s, Max: 32s, Multiplier: 2}, fresh for every call.
        let mut cur: u64 = 1_000_000_000;
        let mut attempts = 0usize;
        loop {
            attempts += 1;
            match self.attempt(&u, root, crate::logging::rpc_name(template)) {
                Ok(v) => return Ok(v),
                Err(CallError::Go {
                    text,
                    retryable: true,
                }) => {
                    // Go retries until the context ends (tbls': never); `max_attempts` is
                    // a test knob that stops with the last error.
                    if self.max_attempts.is_some_and(|m| attempts >= m) {
                        return Err(Error::Go(text));
                    }
                    let d = 1 + self.rand_below(cur);
                    cur = (cur * 2).min(32_000_000_000);
                    (self.sleep)(Duration::from_nanos(d));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// `io.ReadAll(resp.Body)`: the bytes read before an error, and the error.
fn read_all_partial(body: &mut gohttp::http::Body) -> (Vec<u8>, Option<gohttp::Error>) {
    use std::io::Read;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match body.read(&mut buf) {
            Ok(0) => return (out, None),
            Ok(n) => out.extend_from_slice(buf.get(..n).unwrap_or_default()),
            Err(e) => return (out, Some(gohttp::tls::go_error_of(&e))),
        }
    }
}

fn gohttp_err(e: gohttp::Error) -> Error {
    match e {
        gohttp::Error::Go(t) => Error::Go(t),
        gohttp::Error::Unsupported(u) => Error::Unsupported(u),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_escaping() {
        assert_eq!(escape_reserved("a b/c?d%é"), "a%20b/c?d%25%C3%A9");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod wave11_tests {
    use super::*;

    #[test]
    fn resolve_relative_as_go() {
        assert_eq!(
            resolve_relative(
                "https://bigquery.googleapis.com/bigquery/v2/",
                "projects/{+projectId}/datasets/{+datasetId}"
            )
            .unwrap(),
            "https://bigquery.googleapis.com/bigquery/v2/projects/{+projectId}/datasets/{+datasetId}"
        );
        // A universe domain with '?' moves the path into the query: Go resolves against
        // the base's (empty) path.
        assert_eq!(
            resolve_relative("https://bigquery.a?b/bigquery/v2/", "projects/{+p}").unwrap(),
            "https://bigquery.a/projects/{+p}"
        );
        // A base Go cannot parse: ResolveRelative panics (D7, first line, exit 2).
        let _ = godiag::crash::take();
        assert!(resolve_relative("https://bigquery.a b/bigquery/v2/", "x").is_err());
        assert_eq!(
            godiag::crash::take().unwrap().first_line(),
            "panic: failed to parse \"https://bigquery.a b/bigquery/v2/\""
        );
    }
}
