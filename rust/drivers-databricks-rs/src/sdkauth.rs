//! databricks-sdk-go v0.199.0 `httpclient.ApiClient` (retries for up to `RetryTimeout`,
//! rate limit, error mappers) and the default credential chain (`config.DefaultCredentials`)
//! with every strategy that does not run an external program.
//!
//! Errors carry what Go's `errors.As`/`errors.Is` checks look at ([`GErr`]). Time comes
//! from [`Env::now_nanos`] and waits go through [`Env::sleep`], so tests drive a virtual
//! clock through the five-minute retry window.

use std::sync::Mutex;
use std::time::Duration;

use datasource_rs::neturl;
use schema_rs::Error;

use crate::env::{ClientKind, Env, HttpRequest, HttpResponse, TransportError};
use crate::gojson::{self, JValue};
use crate::goutil::{base64_std, go_quote, url_error};
use crate::sdkcfg::{Config, Source};

const SEC: i128 = 1_000_000_000;

/// A Go error as the SDK's retry and mapping code sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GErr {
    pub msg: String,
    /// A `*url.Error` is in the chain.
    pub url: bool,
    /// A `*httpclient.HttpError` is in the chain (status, headers).
    pub http: Option<(u16, Vec<(String, String)>)>,
    /// An `apierr` sentinel is in the chain: the HTTP status of its base category.
    pub base: Option<u16>,
    /// An `*apierr.APIError` is in the chain and `IsRetriable` holds.
    pub api_retriable: bool,
    /// `syscall.ECONNRESET` / `ECONNREFUSED` in the chain.
    pub errno: Option<&'static str>,
    /// A `net.Error` with `Timeout()`.
    pub timeout: bool,
}

impl GErr {
    pub fn new(msg: impl Into<String>) -> GErr {
        GErr {
            msg: msg.into(),
            ..Default::default()
        }
    }

    /// `fmt.Errorf("<prefix>: %w", e)`.
    pub fn wrap(mut self, prefix: &str) -> GErr {
        self.msg = format!("{prefix}: {}", self.msg);
        self
    }
}

/// A Go error, or `Unsup`: a Go panic recorded with `godiag::crash` (the front door prints
/// it; nothing is left to the Go original).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum E {
    Go(GErr),
    Unsup(String),
}

pub type R<T> = std::result::Result<T, E>;

impl E {
    pub fn go(msg: impl Into<String>) -> E {
        E::Go(GErr::new(msg))
    }

    pub fn wrap(self, prefix: &str) -> E {
        match self {
            E::Go(g) => E::Go(g.wrap(prefix)),
            u => u,
        }
    }

    pub fn into_error(self) -> Error {
        match self {
            E::Go(g) => Error::Go(g.msg),
            E::Unsup(m) => Error::Unsupported(m),
        }
    }
}

/// A failure Go reports too, with a meaningful text where Go's is an internal diagnostic.
fn unsup<T>(m: impl Into<String>) -> R<T> {
    Err(E::go(m))
}

/// `apierr` sentinel base category of an `*APIError` (error code first, then status).
fn api_base(code: &str, status: u16) -> Option<u16> {
    match code {
        "INVALID_STATE" | "INVALID_PARAMETER_VALUE" => Some(400),
        "RESOURCE_DOES_NOT_EXIST" => Some(404),
        "ABORTED" | "ALREADY_EXISTS" | "RESOURCE_ALREADY_EXISTS" => Some(409),
        "RESOURCE_EXHAUSTED" | "REQUEST_LIMIT_EXCEEDED" => Some(429),
        "UNKNOWN" | "DATA_LOSS" => Some(500),
        _ => status_sentinel(status),
    }
}

/// `apierr.ByStatusCode`.
fn status_sentinel(status: u16) -> Option<u16> {
    matches!(
        status,
        400 | 401 | 403 | 404 | 409 | 429 | 499 | 500 | 501 | 503 | 504
    )
    .then_some(status)
}

/// Messages `apierr` treats as transient (`allTransientErrors`).
fn transient_message(m: &str) -> bool {
    const T: &[&str] = &[
        "com.databricks.backend.manager.util.UnknownWorkerEnvironmentException",
        "does not have any associated worker environments",
        "There is no worker environment with id",
        "Unknown worker environment",
        "ClusterNotReadyException",
        "Timed out after ",
        "deadline exceeded",
    ];
    T.iter().any(|t| m.contains(t))
        || m.split('\n').any(|l| {
            l.find("worker env ")
                .is_some_and(|i| l[i + "worker env ".len()..].contains(" not found"))
        })
}

/// `apierr.GetAPIError` for a response with status >= 400.
pub fn api_error(resp: &HttpResponse) -> R<GErr> {
    let status = resp.status_code;
    let (msg, code) = if resp.body.is_empty() {
        (
            crate::goutil::status_text(status).to_string(),
            String::new(),
        )
    } else {
        let text = crate::arrow::go_string(&resp.body);
        parse_api_error_body(&text, &resp.body, &resp.status)?
    };
    let base = api_base(&code, status);
    let retriable = base == Some(429) || status == 503 || transient_message(&msg);
    Ok(GErr {
        msg,
        base,
        api_retriable: retriable,
        ..Default::default()
    })
}

/// `standardErrorParser`, `stringErrorParser`, `htmlErrorParser`, fallback: (message,
/// error code).
fn parse_api_error_body(text: &str, raw: &[u8], status_line: &str) -> R<(String, String)> {
    if let Some(j) = gojson::parse(raw) {
        match &j {
            JValue::Null => return Ok((String::new(), "<nil>".into())),
            JValue::Obj(_) => 'standard: {
                let s = |k: &str| gojson::string_field(&j, k);
                // json.Unmarshal fails on a field of another type: the next parsers.
                let (Ok(msg), Ok(api12), Ok(detail), Ok(stype), Ok(sstatus)) = (
                    s("message"),
                    s("error"),
                    s("detail"),
                    s("scimType"),
                    s("status"),
                ) else {
                    break 'standard;
                };
                if !matches!(
                    j.field("details"),
                    None | Some(JValue::Null) | Some(JValue::Arr(_))
                ) {
                    break 'standard;
                }
                // ErrorCode any: fmt's %v of the decoded value.
                let code = match j.field("error_code") {
                    None => "<nil>".to_string(),
                    Some(v) => go_any_v(v),
                };
                let mut message = msg.unwrap_or_default();
                let mut code = code;
                if let Some(e) = api12.filter(|e| !e.is_empty()) {
                    message = e;
                }
                if message.is_empty()
                    && let Some(d) = detail.filter(|d| !d.is_empty())
                {
                    let d = if d == "null" {
                        "SCIM API Internal Error".to_string()
                    } else {
                        d
                    };
                    message = format!("{} {d}", stype.unwrap_or_default())
                        .trim_matches(' ')
                        .to_string();
                    code = format!("SCIM_{}", sstatus.unwrap_or_default());
                }
                return Ok((message, code));
            }
            // json.Unmarshal into a struct fails for other values: next parsers.
            _ => {}
        }
    }
    // ^([A-Z_]+): (.*)$ on the whole body ('.' does not match '\n').
    if let Some((code, rest)) = text.split_once(": ")
        && !code.is_empty()
        && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
        && !rest.contains('\n')
    {
        return Ok((rest.to_string(), code.to_string()));
    }
    // <pre>(.*)</pre>: leftmost match, greedy, within one line.
    for (i, _) in text.match_indices("<pre>") {
        let after = &text[i + 5..];
        let line = after.split('\n').next().unwrap_or("");
        if let Some(end) = line.rfind("</pre>") {
            let msg = line[..end].trim_matches([' ', '.']).to_string();
            let code = match status_line.split_once(' ') {
                Some((_, reason)) => reason
                    .trim_matches([' ', '.'])
                    .to_uppercase()
                    .replace(' ', "_"),
                None => "UNKNOWN".into(),
            };
            return Ok((msg, code));
        }
    }
    Ok((text.to_string(), "UNKNOWN".into()))
}

/// `fmt.Sprintf("%v", v)` of a JSON value decoded into `any`.
fn go_any_v(v: &JValue) -> String {
    match v {
        JValue::Null => "<nil>".into(),
        JValue::Bool(b) => b.to_string(),
        JValue::Num(n) => {
            crate::govalue::format_float_g(n.parse::<f64>().unwrap_or(f64::INFINITY), false)
        }
        JValue::Str(s) => s.clone(),
        JValue::Arr(a) => format!("[{}]", a.iter().map(go_any_v).collect::<Vec<_>>().join(" ")),
        JValue::Obj(m) => {
            // map[string]any: last duplicate wins, keys sorted.
            let mut kv: Vec<(String, String)> = Vec::new();
            for (k, x) in m {
                kv.retain(|(a, _)| a != k);
                kv.push((k.clone(), go_any_v(x)));
            }
            kv.sort();
            format!(
                "map[{}]",
                kv.iter()
                    .map(|(k, x)| format!("{k}:{x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        }
    }
}

/// `golang.org/x/time/rate.Limiter` with `limit == burst`.
#[derive(Debug)]
struct Limiter {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Option<i128>,
}

impl Limiter {
    /// Reserve one token: the wait in nanoseconds.
    fn reserve(&mut self, now: i128) -> i128 {
        let tokens = match self.last {
            None => self.burst,
            Some(last) => {
                let elapsed = (now - last).max(0) as f64 / SEC as f64;
                (self.tokens + elapsed * self.rate).min(self.burst)
            }
        };
        let tokens = tokens - 1.0;
        self.last = Some(now);
        self.tokens = tokens;
        if tokens < 0.0 {
            ((-tokens / self.rate) * SEC as f64) as i128
        } else {
            0
        }
    }
}

/// Which `httpclient.ApiClient` a request goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `Config.refreshClient` through `ApiClient.Do`.
    Refresh,
    /// `Config.refreshClient` as the `http.RoundTripper` of golang.org/x/oauth2's client
    /// (`InContextForOAuth2`): the body cannot be reset, so nothing is retried.
    RefreshRoundTrip,
    /// The workspace client (`apierr` errors).
    Workspace,
}

/// `httpclient.ApiClient`.
#[derive(Debug)]
pub struct ApiClient {
    /// `RetryTimeout`; None = retry forever (negative `retry_timeout_seconds`).
    retry_timeout: Option<i128>,
    limiter: Mutex<Limiter>,
    /// A negative `rate_limit`: `rate.Limiter.Wait` fails (n=1 exceeds the burst).
    negative_rate: Option<i64>,
}

/// One built request (after visitors).
pub struct Built {
    pub req: HttpRequest,
    pub user_agent: String,
}

pub type Builder<'a> = dyn FnMut() -> R<Built> + 'a;

impl ApiClient {
    pub fn new(cfg: &Config) -> R<ApiClient> {
        let rt = cfg.int("retry_timeout_seconds");
        let retry_timeout = match rt {
            0 => Some(300 * SEC),
            n if n < 0 => None,
            n => Some(i128::from(n) * SEC),
        };
        let mut rate = cfg.int("rate_limit");
        if rate == 0 {
            rate = 15;
        }
        let negative_rate = (rate < 0).then_some(rate);
        Ok(ApiClient {
            negative_rate,
            retry_timeout,
            limiter: Mutex::new(Limiter {
                rate: rate as f64,
                burst: rate as f64,
                tokens: 0.0,
                last: None,
            }),
        })
    }

    /// `ApiClient.Do` / `RoundTrip` (`retries.Poll` around `attempt`). `deadline` is the
    /// caller's context deadline. The response is any status the mapper accepted.
    pub fn perform(
        &self,
        env: &dyn Env,
        cfg: &Config,
        mode: Mode,
        deadline: Option<i128>,
        build: &mut Builder<'_>,
    ) -> R<HttpResponse> {
        let start = env.now_nanos();
        let own = self.retry_timeout.map(|t| start + t);
        let deadline = match (deadline, own) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let mut attempt: i64 = 0;
        loop {
            attempt += 1;
            match self.attempt(env, cfg, mode, deadline, build)? {
                Ok(r) => return Ok(r),
                Err((e, false)) => return Err(E::Go(e)),
                Err((e, true)) => {
                    // retries.backoff: min(attempt, 10) s + jitter in [50 ms, 750 ms].
                    let mut b = [0u8; 8];
                    env.random_bytes(&mut b);
                    let jitter = i128::from(u64::from_le_bytes(b) % 700_000_001) + 50_000_000;
                    let wait = i128::from(attempt.min(10)) * SEC + jitter;
                    let now = env.now_nanos();
                    if let Some(d) = deadline
                        && now + wait >= d
                    {
                        if d > now {
                            env.sleep(Duration::from_nanos((d - now) as u64));
                        }
                        // ErrTimedOut: Do unwraps it; RoundTrip never retries.
                        return Err(E::Go(e));
                    }
                    env.sleep(Duration::from_nanos(wait as u64));
                }
            }
        }
    }

    /// One `attempt`: Ok(Ok(resp)), Ok(Err((err, retriable))) or Err (a recorded Go panic / halt).
    #[allow(clippy::type_complexity)]
    fn attempt(
        &self,
        env: &dyn Env,
        cfg: &Config,
        mode: Mode,
        deadline: Option<i128>,
        build: &mut Builder<'_>,
    ) -> R<std::result::Result<HttpResponse, (GErr, bool)>> {
        if let Some(b) = self.negative_rate {
            return Ok(Err((
                GErr::new(format!(
                    "failed in rate limiter: rate: Wait(n=1) exceeds limiter's burst {b}"
                )),
                false,
            )));
        }
        let wait = self
            .limiter
            .lock()
            .map(|mut l| l.reserve(env.now_nanos()))
            .unwrap_or(0);
        if wait > 0 {
            if let Some(d) = deadline
                && env.now_nanos() + wait > d
            {
                return Ok(Err((
                    GErr::new(
                        "failed in rate limiter: rate: Wait(n=1) would exceed context deadline",
                    ),
                    false,
                )));
            }
            env.sleep(Duration::from_nanos(wait as u64));
        }
        let b = match build() {
            Ok(b) => b,
            Err(E::Go(g)) => return Ok(Err((g.wrap("failed during request visitor"), false))),
            Err(u) => return Err(u),
        };
        let mut req = b.req;
        req.insecure_skip_verify = cfg.bool("skip_verify");
        req.set_header("traceparent", &traceparent(env));
        req.set_header("User-Agent", &b.user_agent);
        if mode == Mode::RefreshRoundTrip {
            req.chunked = true;
        }
        // http.Transport.RoundTrip rejects a URL without an http(s) scheme.
        let scheme = neturl::parse(&req.url)
            .map(|u| u.scheme.to_ascii_lowercase())
            .unwrap_or_else(|_| "?".into());
        let sent = if scheme != "http" && scheme != "https" && scheme != "?" {
            Err(TransportError::Go(format!(
                "unsupported protocol scheme {}",
                go_quote(&scheme)
            )))
        } else {
            env.round_trip(&req)
        };
        let err = match sent {
            Err(TransportError::Go(cause)) => net_error(&req.method, &req.url, &cause),
            Ok(resp) => {
                // Redirects were followed by the http.Client.
                if resp.status_code < 400 {
                    return Ok(Ok(resp));
                }
                match mode {
                    Mode::Workspace => api_error(&resp)?,
                    Mode::Refresh | Mode::RefreshRoundTrip => refresh_error(cfg, &req, &resp)?,
                }
            }
        };
        // isRetriable
        let retriable = match mode {
            Mode::Workspace => err.api_retriable,
            _ => err
                .http
                .as_ref()
                .is_some_and(|(s, _)| *s == 429 || *s == 504),
        } || (err.url
            && [
                "connection reset by peer",
                "TLS handshake timeout",
                "connection refused",
                "Unexpected error",
                "i/o timeout",
            ]
            .iter()
            .any(|t| err.msg.contains(t)))
            || match mode {
                Mode::Workspace => err.msg.contains("REQUEST_LIMIT_EXCEEDED"),
                _ => [
                    "throttled",
                    "too many requests",
                    "429",
                    "request limit exceeded",
                    "rate limit",
                ]
                .iter()
                .any(|t| err.msg.contains(t)),
            };
        if retriable && mode == Mode::RefreshRoundTrip {
            // body.Reset() fails: errors.Join(err, resetErr), halted.
            let mut e = err;
            e.msg = format!(
                "{}\ncannot reset reader of type io.nopCloserWriterTo",
                e.msg
            );
            return Ok(Err((e, false)));
        }
        Ok(Err((err, retriable)))
    }
}

/// A failed round trip as Go's `*url.Error`.
pub fn net_error(method: &str, url: &str, cause: &str) -> GErr {
    GErr {
        msg: url_error(method, url, cause),
        url: true,
        errno: if cause.contains("connection refused") {
            Some("ECONNREFUSED")
        } else if cause.contains("connection reset by peer") {
            Some("ECONNRESET")
        } else {
            None
        },
        timeout: cause.contains("i/o timeout")
            || cause.contains("TLS handshake timeout")
            || cause.contains("context deadline exceeded")
            || cause.contains("Client.Timeout exceeded"),
        ..Default::default()
    }
}

/// `Config.refreshTokenErrorMapper` for a response with status >= 400.
fn refresh_error(cfg: &Config, req: &HttpRequest, resp: &HttpResponse) -> R<GErr> {
    let msg = crate::arrow::go_string(&resp.body);
    let status = resp.status_code;
    let http_err = GErr {
        msg: format!("http {status}: {msg}"),
        http: Some((status, resp.headers.clone())),
        ..Default::default()
    };
    // tokenError: Unwrap is the status sentinel, else the HttpError.
    let token_error = |m: String| GErr {
        msg: m,
        http: if status_sentinel(status).is_none() {
            Some((status, resp.headers.clone()))
        } else {
            None
        },
        base: status_sentinel(status),
        ..Default::default()
    };
    if !cfg.is_azure() {
        return Ok(token_error(msg));
    }
    let env = cfg.environment();
    let host_of = |e: &str| neturl::parse(e).map(|u| u.host).unwrap_or_default();
    let req_host = neturl::parse(&req.url).map(|u| u.host).unwrap_or_default();
    if req_host == host_of(env.aad_endpoint()) {
        // mapAzureActiveDirectoryError
        let j = match gojson::parse(msg.as_bytes()) {
            Some(j @ (JValue::Obj(_) | JValue::Null)) => j,
            _ => return Ok(http_err),
        };
        let s = |k: &str| gojson::string_field(&j, k);
        let (Ok(_), Ok(_), Ok(desc), Ok(uri)) = (
            s("correlation_id"),
            s("error"),
            s("error_description"),
            s("error_uri"),
        ) else {
            return Ok(http_err);
        };
        match j.field("error_codes") {
            None | Some(JValue::Null) => {}
            Some(JValue::Arr(a))
                if a.iter().all(|x| match x {
                    JValue::Null => true,
                    JValue::Num(n) => n.parse::<i64>().is_ok(),
                    _ => false,
                }) => {}
            Some(_) => return Ok(http_err),
        }
        let desc = desc.unwrap_or_default();
        let uri = uri.unwrap_or_default();
        let mut m = desc
            .split_once(". Trace ID")
            .map_or(desc.as_str(), |(a, _)| a)
            .to_string();
        if !uri.is_empty() {
            m = format!("{}. See {uri}", m.strip_suffix('.').unwrap_or(&m));
        }
        return Ok(token_error(m));
    }
    if req_host == host_of(env.arm_endpoint()) {
        // mapAzureResourceManagerError: {"error": {"code", "message"}}.
        let j = match gojson::parse(msg.as_bytes()) {
            Some(j @ (JValue::Obj(_) | JValue::Null)) => j,
            _ => return Ok(http_err),
        };
        let m = match j.field("error") {
            None | Some(JValue::Null) => String::new(),
            Some(e @ JValue::Obj(_)) => {
                match (
                    gojson::string_field(e, "code"),
                    gojson::string_field(e, "message"),
                ) {
                    (Ok(_), Ok(m)) => m.unwrap_or_default(),
                    _ => return Ok(http_err),
                }
            }
            Some(_) => return Ok(http_err),
        };
        return Ok(token_error(m.strip_suffix('.').unwrap_or(&m).to_string()));
    }
    Ok(token_error(msg))
}

/// `traceparent.AddTraceparent`.
pub fn traceparent(env: &dyn Env) -> String {
    let mut t = [0u8; 16];
    let mut p = [0u8; 8];
    env.random_bytes(&mut t);
    env.random_bytes(&mut p);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!("00-{}-{}-01", hex(&t), hex(&p))
}

/// `WithResponseUnmarshal` into a struct: None for an empty body or `null`.
pub fn unmarshal_obj(body: &[u8]) -> R<Option<JValue>> {
    if body.is_empty() {
        return Ok(None);
    }
    match gojson::parse(body) {
        None if body.starts_with(b"<") => Err(E::go("received HTML response instead of JSON")),
        None => Err(unmarshal_error(&gojson::syntax_error(body))),
        Some(JValue::Null) => Ok(None),
        Some(j @ JValue::Obj(_)) => Ok(Some(j)),
        Some(j) => Err(unmarshal_error(&gojson::value_type_error(&j, "struct"))),
    }
}

/// `WithResponseUnmarshal`'s error. Go appends `. Request log:` and a request/response dump
/// (with the random `traceparent` of the request): the port ends the text before it
/// (documented deviation, deterministic output).
pub fn unmarshal_error(e: &str) -> E {
    E::go(format!(
        "failed to unmarshal response body: {e}. This is likely a bug in the Databricks SDK for Go or the underlying REST API. Please report this issue with the following debugging information to the SDK issue tracker at https://github.com/databricks/databricks-sdk-go/issues"
    ))
}

/// A string field of an unmarshalled struct.
pub fn str_field(j: &Option<JValue>, k: &str) -> R<String> {
    match j {
        None => Ok(String::new()),
        Some(j) => gojson::string_field(j, k)
            .map(Option::unwrap_or_default)
            .map_err(|_| unmarshal_error(&gojson::field_type_error(j.field(k), "", k, "string"))),
    }
}

/// A `json.Number` field: its literal ("" when absent).
fn number_field(j: &Option<JValue>, k: &str) -> R<String> {
    match j.as_ref().and_then(|j| j.field(k)) {
        None | Some(JValue::Null) => Ok(String::new()),
        Some(JValue::Num(n)) => Ok(n.clone()),
        Some(JValue::Str(s))
            if !s.is_empty()
                && gojson::parse(s.as_bytes()).is_some_and(|v| matches!(v, JValue::Num(_))) =>
        {
            Ok(s.clone())
        }
        Some(JValue::Str(s)) => Err(unmarshal_error(&format!(
            "json: invalid number literal, trying to unmarshal {} into Number",
            go_quote(&gojson::marshal_string(s))
        ))),
        Some(v) => Err(unmarshal_error(&gojson::field_type_error(
            Some(v),
            "",
            k,
            "json.Number",
        ))),
    }
}

/// `strconv.ParseInt(s, 10, 64)` error text.
fn parse_int(s: &str) -> std::result::Result<i64, String> {
    crate::goutil::atoi(s).map_err(|e| e.replace("strconv.Atoi", "strconv.ParseInt"))
}

/// The base `User-Agent` of the SDK (`useragent.FromContext` without request extras).
pub fn base_user_agent(env: &dyn Env) -> String {
    crate::sdk::base_user_agent(env)
}

/// `oauth2.Token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub access: String,
    pub ttype: String,
    /// Nanoseconds since the epoch; None = never expires.
    pub expiry: Option<i128>,
}

impl Token {
    /// `Token.Type()`.
    pub fn typ(&self) -> String {
        if self.ttype.eq_ignore_ascii_case("bearer") || self.ttype.is_empty() {
            "Bearer".into()
        } else if self.ttype.eq_ignore_ascii_case("mac") {
            "MAC".into()
        } else if self.ttype.eq_ignore_ascii_case("basic") {
            "Basic".into()
        } else {
            self.ttype.clone()
        }
    }

    /// `SetAuthHeader` value.
    pub fn header(&self) -> String {
        format!("{} {}", self.typ(), self.access)
    }
}

/// What token sources need.
pub struct Cx<'a> {
    pub env: &'a dyn Env,
    /// The same environment, shared (token sources that outlive a call).
    pub env_arc: std::sync::Arc<dyn Env>,
    pub cfg: &'a Config,
    pub refresh: &'a ApiClient,
    /// `azure_tenant_id` found by `loadAzureTenantId` (the caller stores it in the config).
    pub tenant: std::cell::RefCell<Option<String>>,
}

impl Cx<'_> {
    /// `refreshClient.Do(ctx, method, url, opts...)` without auth.
    pub fn refresh_do(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, String)],
        form: Option<String>,
        deadline: Option<i128>,
    ) -> R<HttpResponse> {
        let ua = base_user_agent(self.env);
        let mut build = || -> R<Built> {
            let mut req = HttpRequest::new(method, url, ClientKind::Sdk);
            for (k, v) in headers {
                req.set_header(k, v);
            }
            if let Some(f) = &form {
                req.set_header("Content-Type", "application/x-www-form-urlencoded");
                req.body = Some(f.clone().into_bytes());
            }
            Ok(Built {
                req,
                user_agent: ua.clone(),
            })
        };
        self.refresh
            .perform(self.env, self.cfg, Mode::Refresh, deadline, &mut build)
    }

    /// `u2m.BasicOAuthEndpointSupplier.GetEndpointsFromURL`: the token endpoint.
    fn endpoints_from_url(&self, url: &str, deadline: Option<i128>) -> R<String> {
        let r = self
            .refresh_do(
                "GET",
                url,
                &[("Accept", "application/json".into())],
                None,
                deadline,
            )
            .and_then(|r| unmarshal_obj(&r.body));
        match r {
            Ok(j) => str_field(&j, "token_endpoint"),
            Err(E::Go(g)) if g.base == Some(404) => {
                Err(E::go("databricks OAuth is not supported for this host"))
            }
            Err(e) => Err(e.wrap("failed to get OAuth endpoints")),
        }
    }

    /// `Config.getOidcEndpoints`: the token endpoint.
    pub fn oidc_token_endpoint(&self, deadline: Option<i128>) -> R<String> {
        let d = self.cfg.get("discovery_url");
        if !d.is_empty() {
            return self.endpoints_from_url(d, deadline);
        }
        let host = self.cfg.host();
        match self.cfg.host_type() {
            "ACCOUNT_HOST" => Ok(format!(
                "{host}/oidc/accounts/{}/v1/token",
                self.cfg.get("account_id")
            )),
            "WORKSPACE_HOST" => self.endpoints_from_url(
                &format!("{host}/oidc/.well-known/oauth-authorization-server"),
                deadline,
            ),
            t => Err(E::go(format!("unknown host type: {t}"))),
        }
    }
}

/// golang.org/x/oauth2 `clientcredentials.Config`.
#[derive(Debug, Clone)]
pub struct ClientCreds {
    pub client_id: String,
    pub client_secret: String,
    pub token_url: String,
    pub scopes: Vec<String>,
    pub params: Vec<(String, String)>,
    /// None = auto-detect (with its cache).
    pub style_header: Option<bool>,
    style_cache: Option<bool>,
}

impl ClientCreds {
    pub fn new(
        client_id: &str,
        client_secret: &str,
        token_url: &str,
        scopes: Vec<String>,
        params: Vec<(String, String)>,
        style_header: Option<bool>,
    ) -> ClientCreds {
        ClientCreds {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            token_url: token_url.into(),
            scopes,
            params,
            style_header,
            style_cache: None,
        }
    }

    fn form(&self, header: bool) -> R<String> {
        let mut v: Vec<(String, String)> = vec![("grant_type".into(), "client_credentials".into())];
        if !self.scopes.is_empty() {
            v.push(("scope".into(), self.scopes.join(" ")));
        }
        for (k, p) in &self.params {
            if k != "grant_type" && v.iter().any(|(x, _)| x == k) {
                return Err(E::go(format!(
                    "oauth2: cannot overwrite parameter {}",
                    go_quote(k)
                )));
            }
            v.retain(|(x, _)| x != k);
            v.push((k.clone(), p.clone()));
        }
        if !header {
            if !self.client_id.is_empty() {
                v.retain(|(x, _)| x != "client_id");
                v.push(("client_id".into(), self.client_id.clone()));
            }
            if !self.client_secret.is_empty() {
                v.retain(|(x, _)| x != "client_secret");
                v.push(("client_secret".into(), self.client_secret.clone()));
            }
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(v.iter()
            .map(|(k, x)| format!("{}={}", neturl::query_escape(k), neturl::query_escape(x)))
            .collect::<Vec<_>>()
            .join("&"))
    }

    /// One `doTokenRoundTrip` through the refresh client used as RoundTripper.
    fn round_trip(&self, cx: &Cx<'_>, header: bool, deadline: Option<i128>) -> R<Token> {
        let body = self.form(header)?;
        let ua = base_user_agent(cx.env);
        let mut build = || -> R<Built> {
            let mut req = HttpRequest::new("POST", &self.token_url, ClientKind::Sdk);
            req.set_header("Content-Type", "application/x-www-form-urlencoded");
            if header {
                let creds = format!(
                    "{}:{}",
                    neturl::query_escape(&self.client_id),
                    neturl::query_escape(&self.client_secret)
                );
                req.set_header(
                    "Authorization",
                    &format!("Basic {}", base64_std(creds.as_bytes())),
                );
            }
            req.body = Some(body.clone().into_bytes());
            Ok(Built {
                req,
                user_agent: ua.clone(),
            })
        };
        let resp =
            match cx
                .refresh
                .perform(cx.env, cx.cfg, Mode::RefreshRoundTrip, deadline, &mut build)
            {
                Ok(r) => r,
                // http.Client wraps the RoundTripper's error in another *url.Error.
                Err(E::Go(mut g)) => {
                    g.msg = url_error("POST", &self.token_url, &g.msg);
                    g.url = true;
                    return Err(E::Go(g));
                }
                Err(u) => return Err(u),
            };
        let (access, ttype, expires_in) =
            crate::sqlgo::parse_token_response(&resp).map_err(|e| match e {
                Error::Go(m) => E::go(m),
                Error::Unsupported(m) => E::Unsup(m),
            })?;
        Ok(Token {
            access,
            ttype,
            expiry: (expires_in > 0).then(|| cx.env.now_nanos() + i128::from(expires_in) * SEC),
        })
    }

    /// `Config.Token(ctx)` (`internal.RetrieveToken`).
    pub fn token(&mut self, cx: &Cx<'_>, deadline: Option<i128>) -> R<Token> {
        let fixed = self.style_header.or(self.style_cache);
        let probe = fixed.is_none();
        let first = fixed.unwrap_or(true);
        let mut res = self.round_trip(cx, first, deadline);
        let mut used = first;
        if probe && res.is_err() && !matches!(res, Err(E::Unsup(_))) {
            used = false;
            res = self.round_trip(cx, false, deadline);
        }
        if probe && res.is_ok() {
            self.style_cache = Some(used);
        }
        res
    }
}

/// A token source.
#[derive(Debug, Clone)]
pub enum Ts {
    ClientCreds(ClientCreds),
    /// `databricksOIDCTokenSource` with its ID token source.
    Oidc {
        id: IdSource,
        group_id: String,
    },
    MetadataService {
        url: String,
    },
    AzureMsi {
        resource: String,
        client_id: String,
    },
    AzureOidc {
        aad_endpoint: String,
        client_id: String,
        app_id: String,
        id_token: String,
    },
    /// `auth.NewRetryingTokenSource` (1 min, 429/502/503/504 and transient network errors).
    Retrying(Box<Ts>),
    /// `azureReuseTokenSource`'s early expiry (40 s).
    Early(Box<Ts>),
    /// `CliTokenSource` (`databricks auth token ...`).
    Cli(Vec<String>),
    /// `azureCliTokenSource` (`az account get-access-token ...`).
    AzCli(crate::clitoken::AzCliSource),
}

fn cli_err(e: crate::clitoken::CliError) -> E {
    match e {
        crate::clitoken::CliError::Go(m) => E::go(m),
    }
}

fn cli_token(t: crate::clitoken::CliToken) -> Token {
    Token {
        access: t.access,
        ttype: t.ttype,
        expiry: Some(t.expiry),
    }
}

/// `oidc.IDTokenSource`.
#[derive(Debug, Clone)]
pub enum IdSource {
    Github { url: String, token: String },
    AzureDevOps { url: String, token: String },
    Env(String),
    File(String),
}

impl IdSource {
    fn id_token(&self, cx: &Cx<'_>, audience: &str, deadline: Option<i128>) -> R<String> {
        match self {
            IdSource::Github { url, token } => github_id_token(cx, url, token, audience, deadline),
            IdSource::AzureDevOps { url, token } => {
                let r = cx
                    .refresh_do(
                        "POST",
                        url,
                        &[
                            ("Authorization", format!("Bearer {token}")),
                            ("Accept", "application/json".into()),
                        ],
                        None,
                        deadline,
                    )
                    .and_then(|r| unmarshal_obj(&r.body))
                    .map_err(|e| e.wrap("failed to request ID token from Azure DevOps"))?;
                let t = str_field(&r, "oidcToken")?;
                if t.is_empty() {
                    return Err(E::go("empty OIDC token received from Azure DevOps"));
                }
                Ok(t)
            }
            IdSource::Env(v) => match cx.env.getenv(v).filter(|t| !t.is_empty()) {
                Some(t) => Ok(t),
                None => Err(E::go(format!("missing env var {}", go_quote(v)))),
            },
            IdSource::File(p) => {
                if p.is_empty() {
                    return Err(E::go("missing path"));
                }
                match cx.env.read_file(p) {
                    Ok(t) if t.is_empty() => Err(E::go(format!("file {} is empty", go_quote(p)))),
                    Ok(t) => Ok(crate::arrow::go_string(&t)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        Err(E::go(format!("file {} does not exist", go_quote(p))))
                    }
                    Err(e) => {
                        match gosys::oserror::path_error_any(crate::goutil::read_file_op(&e), p, &e)
                        {
                            Ok(t) | Err(t) => Err(E::go(t)),
                        }
                    }
                }
            }
        }
    }
}

/// `githubIDTokenSource.IDToken`.
fn github_id_token(
    cx: &Cx<'_>,
    url: &str,
    token: &str,
    audience: &str,
    deadline: Option<i128>,
) -> R<String> {
    if url.is_empty() {
        return Err(E::go("missing ActionsIDTokenRequestURL"));
    }
    if token.is_empty() {
        return Err(E::go("missing ActionsIDTokenRequestToken"));
    }
    let mut req_url = url.to_string();
    if !audience.is_empty() {
        req_url = format!("{req_url}&audience={audience}");
    }
    match neturl::parse(&req_url) {
        Err(datasource_rs::Error::Go(e) | datasource_rs::Error::Unsupported(e)) => {
            return Err(E::go(e));
        }
        Ok(_) => {}
    }
    let r = cx
        .refresh_do(
            "GET",
            &req_url,
            &[
                ("Authorization", format!("Bearer {token}")),
                ("Accept", "application/json".into()),
            ],
            None,
            deadline,
        )
        .and_then(|r| unmarshal_obj(&r.body))
        .map_err(|e| e.wrap(&format!("failed to request ID token from {url}")))?;
    str_field(&r, "Value")
}

/// `msiToken.Token()`.
fn msi_token(j: &Option<JValue>) -> R<Token> {
    let access = str_field(j, "access_token")?;
    let ttype = str_field(j, "token_type")?;
    str_field(j, "refresh_token")?;
    let exp = number_field(j, "expires_on")?;
    if access.is_empty() {
        return Err(E::go("token parse: invalid token"));
    }
    let epoch = parse_int(&exp).map_err(|e| E::go(format!("invalid token expiry: {e}")))?;
    Ok(Token {
        access,
        ttype,
        expiry: Some(i128::from(epoch) * SEC),
    })
}

impl Ts {
    pub fn token(&mut self, cx: &Cx<'_>, deadline: Option<i128>) -> R<Token> {
        match self {
            Ts::ClientCreds(c) => c.token(cx, deadline),
            Ts::Oidc { id, group_id } => {
                let host = cx.cfg.host();
                if host.is_empty() {
                    return Err(E::go("missing Host"));
                }
                let endpoint = cx.oidc_token_endpoint(deadline)?;
                let mut audience = cx.cfg.get("audience").to_string();
                if audience.is_empty() && cx.cfg.host_type() != "WORKSPACE_HOST" {
                    audience = cx.cfg.get("account_id").to_string();
                }
                if audience.is_empty() {
                    audience = endpoint.clone();
                }
                let idt = id.id_token(cx, &audience, deadline)?;
                let mut params = vec![
                    (
                        "subject_token_type".to_string(),
                        "urn:ietf:params:oauth:token-type:jwt".to_string(),
                    ),
                    ("subject_token".to_string(), idt),
                    (
                        "grant_type".to_string(),
                        "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
                    ),
                ];
                if !group_id.is_empty() {
                    params.push(("assume_group".into(), group_id.clone()));
                }
                let mut c = ClientCreds::new(
                    cx.cfg.get("client_id"),
                    "",
                    &endpoint,
                    cx.cfg.get_scopes(),
                    params,
                    Some(false),
                );
                c.token(cx, deadline)
            }
            Ts::MetadataService { url } => {
                let d = Some(cx.env.now_nanos() + 10 * SEC);
                let deadline = min_deadline(deadline, d);
                let r = cx
                    .refresh_do(
                        "GET",
                        url,
                        &[
                            ("X-Databricks-Metadata-Version", "1".into()),
                            ("X-Databricks-Host", cx.cfg.host().to_string()),
                            ("Accept", "application/json".into()),
                        ],
                        None,
                        deadline,
                    )
                    .and_then(|r| unmarshal_obj(&r.body))
                    .map_err(|e| e.wrap("token request"))?;
                msi_token(&r).map_err(|e| e.wrap("token parse"))
            }
            Ts::AzureMsi {
                resource,
                client_id,
            } => {
                let deadline = min_deadline(deadline, Some(cx.env.now_nanos() + 10 * SEC));
                let qs = map_query(&[
                    ("api-version", "2018-02-01"),
                    ("resource", resource),
                    ("client_id", client_id),
                ]);
                let url = format!("http://169.254.169.254/metadata/identity/oauth2/token?{qs}");
                let r = cx
                    .refresh_do(
                        "GET",
                        &url,
                        &[
                            ("Metadata", "true".into()),
                            ("Accept", "application/json".into()),
                        ],
                        None,
                        deadline,
                    )
                    .and_then(|r| unmarshal_obj(&r.body))
                    .map_err(|e| e.wrap("token request"))?;
                msi_token(&r)
            }
            Ts::AzureOidc {
                aad_endpoint,
                client_id,
                app_id,
                id_token,
            } => {
                let deadline = min_deadline(deadline, Some(cx.env.now_nanos() + 10 * SEC));
                let form = map_query(&[
                    ("client_assertion", id_token),
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ),
                    ("client_id", client_id),
                    ("grant_type", "client_credentials"),
                    ("resource", app_id),
                ]);
                let r = cx
                    .refresh_do(
                        "POST",
                        aad_endpoint,
                        &[("Accept", "application/json".into())],
                        Some(form),
                        deadline,
                    )
                    .and_then(|r| unmarshal_obj(&r.body))?;
                let access = str_field(&r, "access_token")?;
                let ttype = str_field(&r, "token_type")?;
                str_field(&r, "refresh_token")?;
                let exp = number_field(&r, "expires_on")?;
                let epoch = parse_int(&exp)
                    .map_err(|e| E::go(format!("invalid token: cannot parse token expiry: {e}")))?;
                Ok(Token {
                    access,
                    ttype,
                    expiry: Some(i128::from(epoch) * SEC),
                })
            }
            Ts::Cli(cmd) => crate::clitoken::databricks_cli_token(cx.env, cmd)
                .map(cli_token)
                .map_err(cli_err),
            Ts::AzCli(src) => src.token(cx.env).map(cli_token).map_err(cli_err),
            Ts::Early(inner) => {
                let mut t = inner.token(cx, deadline)?;
                // time.Time{}.Add(-40s) for a zero expiry stays non-zero in Go.
                t.expiry = Some(t.expiry.unwrap_or(ZERO_TIME) - 40 * SEC);
                Ok(t)
            }
            Ts::Retrying(inner) => {
                let deadline = min_deadline(deadline, Some(cx.env.now_nanos() + 60 * SEC));
                let mut current: i128 = SEC;
                loop {
                    let err = match inner.token(cx, deadline) {
                        Ok(t) => return Ok(t),
                        Err(E::Unsup(m)) => return Err(E::Unsup(m)),
                        Err(E::Go(g)) => g,
                    };
                    // httpRetrier.IsRetriable
                    let delay = if let Some((code, headers)) = &err.http {
                        if !matches!(code, 429 | 502 | 503 | 504) {
                            return Err(E::Go(err));
                        }
                        let mut d = backoff_delay(cx.env, &mut current);
                        let ra = headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("Retry-After"))
                            .map(|(_, v)| v.as_str())
                            .unwrap_or("");
                        // parseRetryAfter: seconds, else an HTTP date (http.ParseTime).
                        if !ra.is_empty() {
                            match crate::goutil::atoi(ra) {
                                Ok(s) if s >= 0 => d = d.max(i128::from(s) * SEC),
                                _ => {
                                    if let Some(t) = crate::goutil::http_parse_time(ra) {
                                        let until = t - cx.env.now_nanos();
                                        if until > 0 {
                                            d = d.max(until);
                                        }
                                    }
                                }
                            }
                        }
                        d
                    } else if err.errno.is_some() || err.timeout {
                        backoff_delay(cx.env, &mut current)
                    } else {
                        return Err(E::Go(err));
                    };
                    let now = cx.env.now_nanos();
                    if let Some(d) = deadline
                        && now + delay >= d
                    {
                        if d > now {
                            cx.env.sleep(Duration::from_nanos((d - now) as u64));
                        }
                        return Err(E::Go(GErr {
                            msg: "context deadline exceeded".into(),
                            timeout: true,
                            ..Default::default()
                        }));
                    }
                    cx.env.sleep(Duration::from_nanos(delay as u64));
                }
            }
        }
    }
}

/// httpclient `makeQueryString` for a `map[string]string`: keys sorted, zero values
/// skipped, `url.QueryEscape` with `+` as `%20`.
fn map_query(pairs: &[(&str, &str)]) -> String {
    let mut v: Vec<&(&str, &str)> = pairs.iter().filter(|(_, x)| !x.is_empty()).collect();
    v.sort_by(|a, b| a.0.cmp(b.0));
    v.iter()
        .map(|(k, x)| {
            format!(
                "{}={}",
                neturl::query_escape(k).replace('+', "%20"),
                neturl::query_escape(x).replace('+', "%20")
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Go's zero `time.Time` in Unix nanoseconds (January 1, year 1 UTC).
const ZERO_TIME: i128 = -62_135_596_800 * SEC;

fn min_deadline(a: Option<i128>, b: Option<i128>) -> Option<i128> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

/// `api.BackoffPolicy.Delay` (1 s initial, x2, 60 s max, uniform in [0, current]).
fn backoff_delay(env: &dyn Env, current: &mut i128) -> i128 {
    let mut b = [0u8; 8];
    env.random_bytes(&mut b);
    let d = i128::from(u64::from_le_bytes(b)) % (*current + 1);
    *current = (*current * 2).min(60 * SEC);
    d
}

/// `auth.cachedTokenSource`.
#[derive(Debug, Clone)]
pub struct Cached {
    pub ts: Ts,
    token: Option<Token>,
    next_async: Option<i128>,
    async_refresh: bool,
}

impl Cached {
    pub fn new(ts: Ts, async_refresh: bool) -> Cached {
        Cached {
            ts,
            token: None,
            next_async: None,
            async_refresh,
        }
    }

    /// `auth.NewCachedTokenSource(ts, auth.WithCachedToken(t), ...)`.
    pub fn seeded(ts: Ts, async_refresh: bool, t: Token, now: i128) -> Cached {
        let mut c = Cached::new(ts, async_refresh);
        c.token = Some(t);
        c.update_next(now);
        c
    }

    fn expired(&self, now: i128) -> bool {
        match &self.token {
            None => true,
            Some(t) => t.expiry.is_some_and(|e| now > e),
        }
    }

    fn update_next(&mut self, now: i128) {
        self.next_async = self.token.as_ref().and_then(|t| t.expiry).map(|e| {
            let ttl = e - now;
            let lead = if ttl <= 0 {
                0
            } else {
                (ttl / 2).min(20 * 60 * SEC)
            };
            e - lead
        });
    }

    pub fn token(&mut self, cx: &Cx<'_>) -> R<Token> {
        let now = cx.env.now_nanos();
        if self.expired(now) {
            let t = self.ts.token(cx, None)?;
            self.token = Some(t.clone());
            self.update_next(cx.env.now_nanos());
            return Ok(t);
        }
        let t = self.token.clone().unwrap_or_else(|| Token {
            access: String::new(),
            ttype: String::new(),
            expiry: None,
        });
        if self.async_refresh && self.next_async.is_some_and(|n| now > n) {
            // The background refresh, run to completion before the request (Go races it
            // with the request, which uses the cached token either way).
            let d = Some(now + 60 * SEC);
            match self.ts.token(cx, d) {
                Ok(nt) => {
                    let earlier = matches!((nt.expiry, t.expiry), (Some(a), Some(b)) if a < b);
                    if !earlier {
                        self.token = Some(nt);
                        self.update_next(cx.env.now_nanos());
                    }
                }
                Err(E::Unsup(m)) => return Err(E::Unsup(m)),
                Err(E::Go(_)) => self.next_async = Some(cx.env.now_nanos() + 60 * SEC),
            }
        }
        Ok(t)
    }
}

/// A `credentials.CredentialsProvider`.
#[derive(Debug, Clone)]
pub enum Provider {
    /// Fixed headers (PAT, basic).
    Static(Vec<(String, String)>),
    /// `tsOAuthCredentialsProvider` / `refreshableAuthVisitor`.
    OAuth(Box<Cached>),
    /// `azureVisitor(serviceToServiceVisitor(inner, management, ...))`.
    Azure {
        resource_id: String,
        inner: Box<Cached>,
        management: Box<Cached>,
    },
    /// The Google strategies (`serviceToServiceVisitor` with the GCP SA access token).
    Google(std::sync::Arc<crate::google::GoogleProvider>),
    /// `azureVisitor(refreshableAuthVisitor(inner))` (no management token).
    AzureInner {
        resource_id: String,
        inner: Box<Cached>,
    },
}

impl Provider {
    /// `SetHeaders`.
    pub fn headers(&mut self, cx: &Cx<'_>) -> R<Vec<(String, String)>> {
        match self {
            Provider::Static(h) => Ok(h.clone()),
            Provider::Google(p) => p.headers(cx.env).map_err(E::go),
            Provider::OAuth(c) => {
                let t = c.token(cx).map_err(|e| e.wrap("error getting token"))?;
                Ok(vec![("Authorization".into(), t.header())])
            }
            Provider::Azure {
                resource_id,
                inner,
                management,
            } => {
                let mut h = Vec::new();
                if !resource_id.is_empty() {
                    h.push((
                        "X-Databricks-Azure-Workspace-Resource-Id".into(),
                        resource_id.clone(),
                    ));
                }
                let t = inner.token(cx).map_err(|e| e.wrap("inner token"))?;
                h.push(("Authorization".into(), t.header()));
                let m = management.token(cx).map_err(|e| e.wrap("cloud token"))?;
                h.push(("X-Databricks-Azure-SP-Management-Token".into(), m.access));
                Ok(h)
            }
            Provider::AzureInner { resource_id, inner } => {
                let mut h = Vec::new();
                if !resource_id.is_empty() {
                    h.push((
                        "X-Databricks-Azure-Workspace-Resource-Id".into(),
                        resource_id.clone(),
                    ));
                }
                let t = inner.token(cx).map_err(|e| e.wrap("inner token"))?;
                h.push(("Authorization".into(), t.header()));
                Ok(h)
            }
        }
    }
}

/// The strategies of `DefaultCredentials`, in order.
pub const STRATEGIES: &[&str] = &[
    "pat",
    "basic",
    "oauth-m2m",
    "databricks-cli",
    "metadata-service",
    "github-oidc",
    "azure-devops-oidc",
    "env-oidc",
    "file-oidc",
    "github-oidc-azure",
    "azure-msi",
    "azure-client-secret",
    "azure-cli",
    "google-credentials",
    "google-id",
];

fn group_check(cfg: &Config, name: &str) -> R<()> {
    if cfg.get("group_id").is_empty() {
        return Ok(());
    }
    Err(E::go(format!(
        "auth type {} does not support group role assumption. Use Databricks OAuth authentication",
        go_quote(name)
    )))
}

const DOC: &str =
    "https://docs.databricks.com/en/dev-tools/auth.html#databricks-client-unified-authentication";

/// `DefaultCredentials.Configure`: (strategy name, provider). A strategy selected by
/// `auth_type` that is not configured gives `(name, None)`.
pub fn default_credentials(cx: &Cx<'_>) -> R<(&'static str, Option<Provider>)> {
    let at = cx.cfg.get("auth_type");
    if !at.is_empty() {
        let Some(name) = STRATEGIES.iter().find(|s| **s == at) else {
            return Err(E::go(format!(
                "auth type {} not found, please check {DOC} for a list of supported auth types",
                go_quote(at)
            )));
        };
        return Ok((name, configure(cx, name)?));
    }
    for name in STRATEGIES {
        let mut p = match configure(cx, name) {
            Ok(Some(p)) => p,
            Ok(None) | Err(E::Go(_)) => continue,
            Err(u) => return Err(u),
        };
        // dryRun
        match p.headers(cx) {
            Ok(_) => return Ok((name, Some(p))),
            Err(E::Go(_)) => continue,
            Err(u) => return Err(u),
        }
    }
    Err(E::go(format!(
        "cannot configure default credentials, please check {DOC} to configure credentials for your preferred authentication method"
    )))
}

fn configure(cx: &Cx<'_>, name: &str) -> R<Option<Provider>> {
    let cfg = cx.cfg;
    let g = |k: &str| cfg.get(k).to_string();
    let host = g("host");
    match name {
        "pat" => {
            group_check(cfg, name)?;
            if host.is_empty() {
                return Err(E::go("host is required for PAT authentication"));
            }
            let t = g("token");
            if t.is_empty() {
                return Err(E::go("token is required"));
            }
            Ok(Some(Provider::Static(vec![(
                "Authorization".into(),
                format!("Bearer {t}"),
            )])))
        }
        "basic" => {
            group_check(cfg, name)?;
            let (u, p) = (g("username"), g("password"));
            if u.is_empty() || p.is_empty() || host.is_empty() {
                return Ok(None);
            }
            let b = base64_std(format!("{u}:{p}").as_bytes());
            Ok(Some(Provider::Static(vec![(
                "Authorization".into(),
                format!("Basic {b}"),
            )])))
        }
        "oauth-m2m" => {
            let (id, secret) = (g("client_id"), g("client_secret"));
            if id.is_empty() || secret.is_empty() {
                return Ok(None);
            }
            let endpoint = cx.oidc_token_endpoint(None).map_err(|e| e.wrap("oidc"))?;
            let mut params = Vec::new();
            if !g("group_id").is_empty() {
                params.push(("assume_group".to_string(), g("group_id")));
            }
            let cc = ClientCreds::new(
                &id,
                &secret,
                &endpoint,
                cfg.get_scopes(),
                params,
                Some(true),
            );
            Ok(Some(Provider::OAuth(Box::new(Cached::new(
                Ts::Retrying(Box::new(Ts::ClientCreds(cc))),
                true,
            )))))
        }
        "databricks-cli" => {
            group_check(cfg, name)?;
            if host.is_empty() {
                return Err(E::go("host is required"));
            }
            if !cfg.scopes().is_empty() && cfg.source("scopes") != Source::File {
                return Err(E::go(
                    "custom scopes are not supported with databricks-cli auth; scopes are determined by what was last used when logging in with `databricks auth login`",
                ));
            }
            // NewCliTokenSource (ADR-020: the CLI the user installed).
            let cli = find_databricks_cli(cx.env, &g("databricks_cli_path"))?;
            let cmd = crate::clitoken::resolve_cli_command(
                cx.env,
                &cli,
                &g("profile"),
                &host,
                cfg.host_type() == "ACCOUNT_HOST",
                &g("account_id"),
            )
            .map_err(cli_err)?
            .map_err(E::go)?;
            let mut ts = Ts::Cli(cmd);
            // The eager ts.Token(ctx), then a fresh cached token source.
            ts.token(cx, None)?;
            Ok(Some(Provider::OAuth(Box::new(Cached::new(ts, true)))))
        }
        "metadata-service" => {
            group_check(cfg, name)?;
            let u = g("metadata_service_url");
            if u.is_empty() || host.is_empty() {
                return Ok(None);
            }
            let parsed = match neturl::parse(&u) {
                Ok(p) => p,
                Err(datasource_rs::Error::Go(m)) => {
                    return Err(E::go(format!("invalid auth server URL: {m}")));
                }
                Err(datasource_rs::Error::Unsupported(m)) => return unsup(m),
            };
            let hn = parsed.hostname();
            if hn != "localhost" && hn != "127.0.0.1" {
                return Err(E::go(format!("only localhost URLs are allowed: {u}")));
            }
            let ts = Ts::MetadataService {
                url: parsed.string(),
            };
            // ms.Token(ctx) once, then a fresh cachedTokenSource.
            ts.clone().token(cx, None)?;
            Ok(Some(Provider::OAuth(Box::new(Cached::new(ts, true)))))
        }
        "github-oidc" | "azure-devops-oidc" | "env-oidc" | "file-oidc" => {
            let id = match name {
                "github-oidc" => IdSource::Github {
                    url: g("actions_id_token_request_url"),
                    token: g("actions_id_token_request_token"),
                },
                "azure-devops-oidc" => azure_devops_source(cx.env)?,
                "env-oidc" => {
                    let v = g("oidc_token_env");
                    IdSource::Env(if v.is_empty() {
                        "DATABRICKS_OIDC_TOKEN".into()
                    } else {
                        v
                    })
                }
                _ => IdSource::File(g("databricks_id_token_filepath")),
            };
            let mut c = Cached::new(
                Ts::Retrying(Box::new(Ts::Oidc {
                    id,
                    group_id: g("group_id"),
                })),
                true,
            );
            c.token(cx)?;
            Ok(Some(Provider::OAuth(Box::new(c))))
        }
        "github-oidc-azure" => {
            group_check(cfg, name)?;
            let (cid, tenant, url, tok) = (
                g("azure_client_id"),
                g("azure_tenant_id"),
                g("actions_id_token_request_url"),
                g("actions_id_token_request_token"),
            );
            if !cfg.is_azure()
                || cid.is_empty()
                || host.is_empty()
                || tenant.is_empty()
                || url.is_empty()
                || tok.is_empty()
            {
                return Ok(None);
            }
            let idt = github_id_token(cx, &url, &tok, "api://AzureADTokenExchange", None)?;
            if idt.is_empty() {
                return Ok(None);
            }
            let env = cfg.environment();
            let ts = Ts::AzureOidc {
                aad_endpoint: format!("{}{tenant}/oauth2/token", env.aad_endpoint()),
                client_id: cid,
                app_id: env.azure_application_id.to_string(),
                id_token: idt,
            };
            Ok(Some(Provider::OAuth(Box::new(Cached::new(ts, true)))))
        }
        "azure-msi" => {
            group_check(cfg, name)?;
            if !cfg.is_azure()
                || !cfg.bool("azure_use_msi")
                || (g("azure_workspace_resource_id").is_empty() && host.is_empty())
            {
                return Ok(None);
            }
            let env = cfg.environment();
            let mk = |res: &str| {
                Cached::new(
                    Ts::Early(Box::new(Ts::AzureMsi {
                        resource: res.to_string(),
                        client_id: g("azure_client_id"),
                    })),
                    true,
                )
            };
            Ok(Some(Provider::Azure {
                resource_id: g("azure_workspace_resource_id"),
                inner: Box::new(mk(env.azure_application_id)),
                management: Box::new(mk(env.management_endpoint())),
            }))
        }
        "azure-client-secret" => {
            group_check(cfg, name)?;
            let (cid, secret, tenant) = (
                g("azure_client_id"),
                g("azure_client_secret"),
                g("azure_tenant_id"),
            );
            if cid.is_empty() || secret.is_empty() || tenant.is_empty() || !cfg.is_azure() {
                return Ok(None);
            }
            cx.env.log(&format!(
                "[INFO] Generating AAD token for Service Principal ({cid})"
            ));
            let env = cfg.environment();
            let token_url = format!("{}{tenant}/oauth2/token", env.aad_endpoint());
            let mk = |res: &str| {
                let cc = ClientCreds::new(
                    &cid,
                    &secret,
                    &token_url,
                    Vec::new(),
                    vec![("resource".into(), res.to_string())],
                    None,
                );
                Cached::new(
                    Ts::Early(Box::new(Ts::Retrying(Box::new(Ts::ClientCreds(cc))))),
                    true,
                )
            };
            Ok(Some(Provider::Azure {
                resource_id: g("azure_workspace_resource_id"),
                inner: Box::new(mk(env.azure_application_id)),
                management: Box::new(mk(env.management_endpoint())),
            }))
        }
        "azure-cli" => {
            group_check(cfg, name)?;
            if !cfg.is_azure() {
                return Ok(None);
            }
            if g("azure_tenant_id").is_empty() && !host.is_empty() {
                load_azure_tenant_id(cx).map_err(|e| e.wrap("load tenant id"))?;
            }
            // ADR-020: the Azure CLI the user installed.
            let tenant = match cx.tenant.borrow().clone() {
                Some(t) => t,
                None => g("azure_tenant_id"),
            };
            let env = cfg.environment();
            let src = |resource: &str| crate::clitoken::AzCliSource {
                resource: resource.to_string(),
                workspace_resource_id: g("azure_workspace_resource_id"),
                tenant_id: tenant.clone(),
            };
            let ts = src(env.azure_application_id);
            let t = match ts.token(cx.env) {
                Ok(t) => cli_token(t),
                Err(crate::clitoken::CliError::Go(e)) => {
                    if e.contains("No subscription found")
                        || e.contains("executable file not found")
                    {
                        return Ok(None);
                    }
                    return Err(E::go(e));
                }
            };
            // azureEnsureWorkspaceUrl: a no-op, tbls always sets the host.
            let now = cx.env.now_nanos();
            let inner = Cached::seeded(Ts::Early(Box::new(Ts::AzCli(ts))), true, t, now);
            let mts = src(env.management_endpoint());
            let provider = match mts.token(cx.env) {
                Ok(m) => Provider::Azure {
                    resource_id: g("azure_workspace_resource_id"),
                    inner: Box::new(inner),
                    management: Box::new(Cached::seeded(
                        Ts::Early(Box::new(Ts::AzCli(mts))),
                        true,
                        cli_token(m),
                        now,
                    )),
                },
                Err(crate::clitoken::CliError::Go(_)) => Provider::AzureInner {
                    resource_id: g("azure_workspace_resource_id"),
                    inner: Box::new(inner),
                },
            };
            cx.env
                .log("[INFO] Using Azure CLI authentication with AAD tokens");
            Ok(Some(provider))
        }
        "google-credentials" => {
            group_check(cfg, name)?;
            if g("google_credentials").is_empty() || !cfg.is_gcp() {
                return Ok(None);
            }
            crate::google::google_credentials(cx.env_arc.clone(), &host, &g("google_credentials"))
                .map(|p| Some(Provider::Google(std::sync::Arc::new(p))))
                .map_err(E::go)
        }
        "google-id" => {
            group_check(cfg, name)?;
            if g("google_service_account").is_empty() || !cfg.is_gcp() {
                return Ok(None);
            }
            crate::google::google_id(cx.env_arc.clone(), &host, &g("google_service_account"))
                .map(|p| Some(Provider::Google(std::sync::Arc::new(p))))
                .map_err(E::go)
        }
        _ => Ok(None),
    }
}

/// `oidc.NewAzureDevOpsIDTokenSource`.
fn azure_devops_source(env: &dyn Env) -> R<IdSource> {
    let get = |k: &str| env.getenv(k).filter(|v| !v.is_empty());
    let Some(token) = get("SYSTEM_ACCESSTOKEN") else {
        return Err(E::go(
            "SYSTEM_ACCESSTOKEN env var not found, if calling from Azure DevOps Pipeline, please set this env var following https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables?view=azure-devops&tabs=yaml#systemaccesstoken",
        ));
    };
    let mut vals = Vec::new();
    for k in [
        "SYSTEM_TEAMFOUNDATIONCOLLECTIONURI",
        "SYSTEM_PLANID",
        "SYSTEM_JOBID",
        "SYSTEM_TEAMPROJECTID",
        "SYSTEM_HOSTTYPE",
    ] {
        match get(k) {
            Some(v) => vals.push(v),
            None => {
                return Err(E::go(format!(
                    "not calling from Azure DevOps Pipeline: missing env var {k}"
                )));
            }
        }
    }
    let url = format!(
        "{}/{}/_apis/distributedtask/hubs/{}/plans/{}/jobs/{}/oidctoken?api-version=7.2-preview.1",
        vals[0], vals[3], vals[4], vals[1], vals[2]
    );
    Ok(IdSource::AzureDevOps { url, token })
}

/// `Config.loadAzureTenantId` (tenant ID not set, host set).
fn load_azure_tenant_id(cx: &Cx<'_>) -> R<()> {
    let url = format!("{}/aad/auth", cx.cfg.host());
    let req = HttpRequest::new("GET", &url, ClientKind::SdkNoRedirect);
    let resp = match cx.env.round_trip(&req) {
        Ok(r) => r,
        Err(TransportError::Go(c)) => return Err(E::Go(net_error("GET", &url, &c))),
    };
    let loc = resp.header("Location");
    if loc.is_empty() {
        return Err(E::go("parse \"\": empty url"));
    }
    match neturl::parse(loc) {
        Ok(u) if loc.starts_with('/') || !u.scheme.is_empty() => match u.path.split('/').nth(1) {
            // strings.SplitN(path, "/", 3)[1] of an empty path.
            None => Err(E::Unsup(godiag::crash::index_out_of_range(1, 1))),
            Some(t) => {
                *cx.tenant.borrow_mut() = Some(t.to_string());
                Ok(())
            }
        },
        Err(datasource_rs::Error::Go(e) | datasource_rs::Error::Unsupported(e)) => Err(E::go(e)),
        Ok(_) => Err(E::go(format!(
            "parse {}: invalid URI for request",
            go_quote(loc)
        ))),
    }
}

/// `findDatabricksCli`: the CLI's path, or Err(Go) with Go's error.
fn find_databricks_cli(env: &dyn Env, cli_path: &str) -> R<String> {
    const NOT_FOUND: &str = "databricks CLI not found";
    let stat = |p: &str| -> R<(bool, u64)> {
        match env.stat(p) {
            Ok((true, size, _)) => Ok((true, size)),
            Ok(_) => Err(E::go(NOT_FOUND)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(E::go(NOT_FOUND)),
            Err(e) => match gosys::oserror::path_error_any("stat", p, &e) {
                Ok(t) => Err(E::go(format!("cannot stat CLI path: {t}"))),
                Err(m) => unsup(m),
            },
        }
    };
    let validate = |p: &str| -> R<()> {
        let (_, size) = stat(p)?;
        if size >= 1024 * 1024 {
            return Ok(());
        }
        match env.read_file(p) {
            Ok(b) => {
                let marker = b"from databricks_cli.cli import ";
                if b.windows(marker.len()).any(|w| w == marker) {
                    Err(E::go(
                        "legacy databricks CLI detected; upgrade to >= 0.100.0",
                    ))
                } else {
                    Ok(())
                }
            }
            Err(e) => {
                match gosys::oserror::path_error_any(crate::goutil::read_file_op(&e), p, &e) {
                    Ok(t) => Err(E::go(t)),
                    Err(m) => unsup(m),
                }
            }
        }
    };
    let find_in_path = |name: &str| -> R<String> {
        let path = env.getenv("PATH").unwrap_or_default();
        if path.is_empty() {
            return Err(E::go(NOT_FOUND));
        }
        let mut last = E::go(NOT_FOUND);
        for dir in gosys::filepath::split_list(&path) {
            let p = gosys::filepath::join(&[&dir, name]);
            match validate(&p) {
                Ok(()) => return Ok(p),
                Err(E::Go(g)) if g.msg.starts_with("legacy databricks CLI") => last = E::Go(g),
                Err(E::Unsup(m)) => return Err(E::Unsup(m)),
                Err(_) => {}
            }
        }
        Err(last)
    };
    if cli_path.is_empty() {
        let r = find_in_path("databricks");
        if r.is_err() && cfg!(windows) {
            return find_in_path("databricks.exe");
        }
        return r;
    }
    if cli_path.contains('/') || (cfg!(windows) && cli_path.contains('\\')) {
        // An explicit path is trusted without the legacy CLI check.
        stat(cli_path)?;
        return Ok(cli_path.to_string());
    }
    find_in_path(cli_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Always 503; zero random bytes (50 ms jitter); a clock advanced by sleeps.
    struct Busy {
        clock: Mutex<i128>,
        attempts: Mutex<u32>,
    }

    impl Env for Busy {
        fn round_trip(&self, _: &HttpRequest) -> std::result::Result<HttpResponse, TransportError> {
            *self.attempts.lock().unwrap() += 1;
            Ok(HttpResponse {
                status_code: 503,
                status: "503 Service Unavailable".into(),
                headers: Vec::new(),
                body: br#"{"error_code":"TEMPORARILY_UNAVAILABLE","message":"busy"}"#.to_vec(),
            })
        }
        fn sleep(&self, d: Duration) {
            *self.clock.lock().unwrap() += d.as_nanos() as i128;
        }
        fn getenv(&self, _: &str) -> Option<String> {
            None
        }
        fn now_unix(&self) -> i64 {
            0
        }
        fn now_nanos(&self) -> i128 {
            *self.clock.lock().unwrap()
        }
        fn random_bytes(&self, buf: &mut [u8]) {
            buf.fill(0);
        }
    }

    /// retries.Poll over 5 minutes: waits of min(n, 10) s + 50 ms jitter; the request
    /// that would start after the deadline is not sent and the last error is returned.
    #[test]
    fn five_minute_retry_window() {
        let env = Busy {
            clock: Mutex::new(0),
            attempts: Mutex::new(0),
        };
        let mut cfg = Config::default();
        cfg.set("host", "https://x.cloud.databricks.com");
        let api = ApiClient::new(&cfg).unwrap();
        let mut build = || -> R<Built> {
            Ok(Built {
                req: HttpRequest::new("GET", "https://x.cloud.databricks.com/api", ClientKind::Sdk),
                user_agent: "ua".into(),
            })
        };
        let r = api.perform(&env, &cfg, Mode::Workspace, None, &mut build);
        assert_eq!(
            r.unwrap_err(),
            E::Go(GErr {
                msg: "busy".into(),
                base: Some(503),
                api_retriable: true,
                ..Default::default()
            })
        );
        // 1.05 + ... + 10.05 = 55.5 s, then 10.05 s each: 24 more fit before 300 s.
        assert_eq!(*env.attempts.lock().unwrap(), 35);
        // The client slept until the deadline (rate limiter: 15 tokens, no waits).
        assert_eq!(*env.clock.lock().unwrap(), 300 * SEC);
    }

    /// `skip_verify` in the configuration: every SDK request carries the transport option
    /// (`InsecureSkipVerify` on the SDK's `http.Transport`); without it, none does.
    #[test]
    fn skip_verify_reaches_the_sdk_transport() {
        struct Rec(Mutex<Vec<bool>>);
        impl Env for Rec {
            fn round_trip(
                &self,
                r: &HttpRequest,
            ) -> std::result::Result<HttpResponse, TransportError> {
                self.0.lock().unwrap().push(r.insecure_skip_verify);
                Ok(HttpResponse {
                    status_code: 200,
                    status: "200 OK".into(),
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                })
            }
            fn sleep(&self, _: Duration) {}
            fn getenv(&self, _: &str) -> Option<String> {
                None
            }
            fn now_unix(&self) -> i64 {
                0
            }
            fn now_nanos(&self) -> i128 {
                0
            }
            fn random_bytes(&self, buf: &mut [u8]) {
                buf.fill(0);
            }
        }
        for (set, want) in [(Some("true"), true), (Some("false"), false), (None, false)] {
            let env = Rec(Mutex::new(Vec::new()));
            let mut cfg = Config::default();
            cfg.set("host", "https://x.cloud.databricks.com");
            if let Some(v) = set {
                cfg.set("skip_verify", v);
            }
            let api = ApiClient::new(&cfg).unwrap();
            let mut build = || -> R<Built> {
                Ok(Built {
                    req: HttpRequest::new(
                        "GET",
                        "https://x.cloud.databricks.com/api",
                        ClientKind::Sdk,
                    ),
                    user_agent: "ua".into(),
                })
            };
            assert!(
                api.perform(&env, &cfg, Mode::Workspace, None, &mut build)
                    .is_ok()
            );
            assert_eq!(*env.0.lock().unwrap(), vec![want], "{set:?}");
        }
        assert!(crate::transport::sdk_client_skips_verify());
    }

    /// `Config.mapAzureResourceManagerError` (databricks-sdk-go v0.199.0 config/azure.go):
    /// the ARM `error.message` without its final dot; a body `json.Unmarshal` rejects keeps
    /// the `http <status>: <body>` error.
    #[test]
    fn azure_resource_manager_errors_as_go() {
        let mut cfg = Config::default();
        cfg.set("host", "https://adb-1.2.azuredatabricks.net");
        assert!(cfg.is_azure());
        let arm = cfg.environment().arm_endpoint();
        assert!(!arm.is_empty());
        let req = HttpRequest::new(
            "GET",
            &format!("{}subscriptions/s?api-version=2018-04-01", arm),
            ClientKind::Sdk,
        );
        let msg = |body: &str| {
            let resp = HttpResponse {
                status_code: 403,
                status: "403 Forbidden".into(),
                headers: Vec::new(),
                body: body.as_bytes().to_vec(),
            };
            refresh_error(&cfg, &req, &resp).unwrap().msg
        };
        assert_eq!(
            msg(r#"{"error":{"code":"AuthorizationFailed","message":"No access."}}"#),
            "No access"
        );
        assert_eq!(msg(r#"{"error":null}"#), "");
        assert_eq!(msg("null"), "");
        assert_eq!(msg("oops"), "http 403: oops");
        assert_eq!(msg("[]"), "http 403: []");
        assert_eq!(
            msg(r#"{"error":{"code":1,"message":"x"}}"#),
            r#"http 403: {"error":{"code":1,"message":"x"}}"#
        );
    }

    /// `http.ParseTime` (Retry-After as an HTTP date): the three layouts of RFC 7231's
    /// example instant (784111777, as Go parses them), anything else is no date.
    #[test]
    fn retry_after_http_dates() {
        const T: i128 = 784_111_777 * 1_000_000_000;
        for v in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
        ] {
            assert_eq!(crate::goutil::http_parse_time(v), Some(T), "{v}");
        }
        for v in [
            "",
            "120x",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "1994-11-06T08:49:37Z",
        ] {
            assert_eq!(crate::goutil::http_parse_time(v), None, "{v}");
        }
    }

    #[test]
    fn api_error_parsers() {
        let resp = |status: u16, line: &str, body: &str| HttpResponse {
            status_code: status,
            status: line.into(),
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        };
        let e = api_error(&resp(
            500,
            "500 Internal Server Error",
            "<html><pre>Oops. </pre>",
        ))
        .unwrap();
        assert_eq!(e.msg, "Oops");
        assert_eq!(e.base, Some(500));
        let e = api_error(&resp(429, "429 Too Many Requests", "slow down")).unwrap();
        // fallback parser: ErrorCode UNKNOWN (ErrUnknown, a 500), so not retried.
        assert!(!e.api_retriable);
        let e = api_error(&resp(400, "400 Bad Request", "INVALID_STATE: x")).unwrap();
        assert_eq!((e.msg.as_str(), e.base), ("x", Some(400)));
    }
}
