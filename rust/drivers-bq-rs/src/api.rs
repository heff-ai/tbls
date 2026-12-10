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

/// `runtime.Version()` of the reference build (`gl-go/` in `x-goog-api-client`).
pub const GO_VERSION: &str = "1.27.3";
/// `cloud.google.com/go/bigquery/internal.Version`.
pub const BIGQUERY_VERSION: &str = "1.86.2";

fn unsupported(m: impl Into<String>) -> Error {
    Error::Unsupported(m.into())
}

/// Sleeps between retries (`gax.Sleep`). Tests replace it.
pub type Sleeper = Arc<dyn Fn(Duration) + Send + Sync>;

/// A failed attempt: Go's error text and whether `retryableError` retries it.
#[derive(Debug)]
pub(crate) enum CallError {
    Go { text: String, retryable: bool },
    Unsupported(String),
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
}

/// `resolvedDefaultEndpoint` with `basePathTemplate` and the universe domain
/// (`GOOGLE_CLOUD_UNIVERSE_DOMAIN`, default `googleapis.com`).
pub fn default_endpoint(universe_domain: &str) -> Result<String> {
    let ud = if universe_domain.is_empty() {
        "googleapis.com"
    } else {
        universe_domain
    };
    if !ud
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(unsupported(
            "a GOOGLE_CLOUD_UNIVERSE_DOMAIN with characters other than letters, digits, '.' and '-' (url.Parse and ResolveRelative behavior not reproduced)",
        ));
    }
    Ok(format!("https://bigquery.{ud}/bigquery/v2/"))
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
    if gcpauth::gojson::check_valid(body).is_err() {
        if std::str::from_utf8(body).is_err() {
            return Err(unsupported(
                "an error response body that is not valid UTF-8 (Go prints the raw bytes)",
            ));
        }
        return Ok(generic);
    }
    let decoded = if body.first() == Some(&b'[') {
        gojson::unmarshal_into_array_first(body, gotypes::ROOT_ERRORREPLY)
    } else {
        gojson::unmarshal(body, gotypes::ROOT_ERRORREPLY)
    };
    let reply = match decoded {
        Ok(v) => v,
        Err(DecodeError::Go(_)) => {
            if std::str::from_utf8(body).is_err() {
                return Err(unsupported(
                    "an error response body that is not valid UTF-8 (Go prints the raw bytes)",
                ));
            }
            return Ok(generic);
        }
        Err(DecodeError::Unsupported(u)) => return Err(Error::Unsupported(u)),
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
        }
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
        let urls = format!("{}{}?{}", self.base, template, query.join("&"));
        let mut u = gohttp::url::parse(&urls).map_err(gohttp_err)?;
        let (mut path, mut raw) = (String::new(), String::new());
        let mut rest = u.path.as_str();
        while let Some(i) = rest.find('{') {
            let (lit, after) = rest.split_at(i);
            path.push_str(lit);
            raw.push_str(lit);
            let Some(j) = after.find('}') else {
                return Err(unsupported("a malformed URI template"));
            };
            let name = after.get(1..j).unwrap_or("");
            let Some(name) = name.strip_prefix('+') else {
                return Err(unsupported("a non-reserved URI template expression"));
            };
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

    /// One `call.Do()`.
    fn attempt(
        &self,
        u: &gohttp::url::Url,
        root: usize,
        rpc: &str,
    ) -> std::result::Result<Val, CallError> {
        let url_s = u.string();
        let quoted = go_quote(&url_s).map_err(|e| CallError::Unsupported(format!("{e:?}")))?;
        // doRequest: http.NewRequest, then the `api request` debug line.
        let mut req = Request::new("GET", &url_s, None).map_err(|e| match e {
            gohttp::Error::Go(t) => CallError::Go {
                text: t,
                retryable: false,
            },
            gohttp::Error::Unsupported(u) => CallError::Unsupported(u),
        })?;
        let api_client = format!("gl-go/{GO_VERSION} gccl/{BIGQUERY_VERSION}");
        crate::logging::api_request(&self.log, rpc, &url_s, &api_client);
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
        req.header.set("X-Goog-Api-Client", &api_client);
        req.header.set(
            "User-Agent",
            &format!("gcloud-golang-bigquery/{BIGQUERY_VERSION}"),
        );
        if let Some(qp) = self.auth.quota_project() {
            req.header.set("X-Goog-User-Project", qp);
        }
        if let Some(a) = authz {
            req.header.set("Authorization", &a);
        }
        let mut resp = match self.transport.round_trip(&req) {
            Ok(r) => r,
            Err(gohttp::Error::Go(inner)) => {
                let text = format!("Get {quoted}: {inner}");
                let retryable = url_error_retryable(&text, &inner);
                return Err(CallError::Go { text, retryable });
            }
            Err(gohttp::Error::Unsupported(u)) => return Err(CallError::Unsupported(u)),
        };
        let status = resp.status_code;
        if matches!(status, 301 | 302 | 303 | 307 | 308) && !resp.header.get("Location").is_empty()
        {
            return Err(CallError::Unsupported(
                "a redirect from the BigQuery API (Go's client re-authenticates each hop)".into(),
            ));
        }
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
                // CheckResponse: &Error{Code: status, Body: string(partial)}.
                if std::str::from_utf8(&body).is_err() {
                    return Err(CallError::Unsupported(
                        "a partial error body that is not valid UTF-8".into(),
                    ));
                }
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
        if std::str::from_utf8(&body).is_err() {
            return Err(CallError::Unsupported(
                "a response body that is not valid UTF-8".into(),
            ));
        }
        let v = gojson::unmarshal(&body, root).map_err(|e| match e {
            DecodeError::Go(text) => CallError::Go {
                text,
                retryable: false,
            },
            DecodeError::Unsupported(u) => CallError::Unsupported(u),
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
                    if self.max_attempts.is_some_and(|m| attempts >= m) {
                        return Err(unsupported(format!(
                            "still retrying after {attempts} attempts (Go retries forever): {text}"
                        )));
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
