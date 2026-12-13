//! gosnowflake `restful.go` and `retry.go`: URLs, headers, the retry loop and the REST
//! calls (query, renew, close session).

use crate::godur::GoDur;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use datasource_rs::neturl::{self, Url, Values};
use serde_json::Value;

use crate::errors::{
    ERR_FAILED_TO_CLOSE_SESSION, ERR_FAILED_TO_POST_QUERY, ERR_FAILED_TO_RENEW_SESSION, Error,
    QUERY_IN_PROGRESS_ASYNC_CODE, QUERY_IN_PROGRESS_CODE, Result, SESSION_EXPIRED_CODE,
    SQL_STATE_CONNECTION_FAILURE, SnowflakeError, go, unsupported,
};
use crate::gojson::{self, JsonWriter, field, field_bool, field_str};
use crate::responses::{
    EXEC_RESPONSE, EXEC_RESPONSE_DATA, EXEC_RESPONSE_TYPE, RENEW_SESSION_RESPONSE,
    RENEW_SESSION_RESPONSE_MAIN, RENEW_SESSION_RESPONSE_TYPE,
};
use crate::rng::{Rand, new_uuid};
use crate::transport::{HttpRequest, HttpResponse, Transport, TransportError};

pub const LOGIN_REQUEST_PATH: &str = "/session/v1/login-request";
pub const QUERY_REQUEST_PATH: &str = "/queries/v1/query-request";
pub const TOKEN_REQUEST_PATH: &str = "/session/token-request";
pub const AUTHENTICATOR_REQUEST_PATH: &str = "/session/authenticator-request";
pub const SESSION_REQUEST_PATH: &str = "/session";
pub const HEARTBEAT_PATH: &str = "/session/heartbeat";

pub const SNOWFLAKE_GO_DRIVER_VERSION: &str = "2.4.0";
/// The Go toolchain tbls is built with (go.mod `go 1.27.3`): gosnowflake reports
/// `runtime.Version()` in the User-Agent and the login request.
pub const GO_VERSION: &str = "go1.27.3";

/// `runtime.GOOS`.
pub fn goos() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// `runtime.GOARCH`.
pub fn goarch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "powerpc64" => "ppc64",
        "loongarch64" => "loong64",
        other => other,
    }
}

/// `userAgent`.
pub fn user_agent() -> String {
    format!(
        "Go/{SNOWFLAKE_GO_DRIVER_VERSION} ({}-{}) gc/{GO_VERSION}",
        goos(),
        goarch()
    )
}

/// `getHeaders()` (a Go map: order does not matter on the wire, Go sorts them).
pub fn get_headers() -> Vec<(String, String)> {
    vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("accept".to_string(), "application/snowflake".to_string()),
        ("CLIENT_APP_ID".to_string(), "Go".to_string()),
        (
            "CLIENT_APP_VERSION".to_string(),
            SNOWFLAKE_GO_DRIVER_VERSION.to_string(),
        ),
        ("User-Agent".to_string(), user_agent()),
    ]
}

/// `headers[k] = v` on the Go map.
pub fn set_header(h: &mut Vec<(String, String)>, k: &str, v: String) {
    if let Some(e) = h.iter_mut().find(|(n, _)| n == k) {
        e.1 = v;
    } else {
        h.push((k.to_string(), v));
    }
}

#[derive(Debug, Clone, Default)]
pub struct Tokens {
    pub token: String,
    pub master_token: String,
    pub session_id: i64,
}

/// `snowflakeRestful`.
pub struct Rest {
    pub protocol: String,
    pub host: String,
    pub port: i64,
    pub login_timeout: GoDur,
    pub request_timeout: GoDur,
    pub max_retry_count: i64,
    /// `Client.Timeout` (ClientTimeout) and `JWTClient.Timeout` (JWTClientTimeout).
    pub client_timeout: GoDur,
    pub jwt_client_timeout: GoDur,
    pub transport: Arc<dyn Transport>,
    pub tokens: Mutex<Tokens>,
    pub rand: Rand,
    pub logger: crate::log::Logger,
}

fn values_set(v: &mut Values, k: &str, val: String) {
    v.insert(k.to_string(), vec![val]);
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Which `retryHTTP` URL updaters apply (the `*Config` passed, or nil).
#[derive(Debug, Clone, Copy)]
pub enum RetryCfg {
    /// `nil`: retry reasons are added (for query requests).
    Nil,
    /// A config with `IncludeRetryReason` false or not.
    Cfg { include_retry_reason: bool },
}

impl Rest {
    pub fn tokens(&self) -> Tokens {
        match self.tokens.lock() {
            Ok(t) => t.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    pub fn set_tokens(&self, token: &str, master: &str, session_id: i64) {
        let mut t = match self.tokens.lock() {
            Ok(t) => t,
            Err(p) => p.into_inner(),
        };
        *t = Tokens {
            token: token.to_string(),
            master_token: master.to_string(),
            session_id,
        };
    }

    /// `getURL()`: `protocol://host:port`.
    pub fn base_url(&self) -> Url {
        Url {
            scheme: self.protocol.clone(),
            host: format!("{}:{}", self.host, self.port),
            ..Url::default()
        }
    }

    /// `getFullURL(path, params)`.
    pub fn full_url(&self, path: &str, params: Option<&Values>) -> Url {
        Url {
            scheme: self.protocol.clone(),
            opaque: String::new(),
            user: None,
            host: format!("{}:{}", self.host, self.port),
            path: path.to_string(),
            fragment: String::new(),
            raw_query: params.map(neturl::values_encode).unwrap_or_default(),
            raw_path: String::new(),
            raw_fragment: String::new(),
            force_query: false,
            omit_host: false,
        }
    }

    /// `retryHTTP.execute()`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute(
        &self,
        method: &str,
        url: Url,
        headers: &[(String, String)],
        body: &dyn Fn() -> Result<Vec<u8>>,
        timeout: GoDur,
        max_retry_count: i64,
        client_timeout: GoDur,
        cfg: RetryCfg,
        sid: Option<i64>,
    ) -> Result<HttpResponse> {
        retry_execute(
            &*self.transport,
            &self.rand,
            &self.logger,
            sid,
            method,
            url,
            headers,
            body,
            timeout,
            max_retry_count,
            client_timeout,
            cfg,
        )
    }
}

/// `retryHTTP.execute()` over `transport` (the client of a `newRetryHTTP` call).
#[allow(clippy::too_many_arguments)]
pub fn retry_execute(
    transport: &dyn Transport,
    rand: &Rand,
    lg: &crate::log::Logger,
    sid: Option<i64>,
    method: &str,
    mut url: Url,
    headers: &[(String, String)],
    body: &dyn Fn() -> Result<Vec<u8>>,
    timeout: GoDur,
    max_retry_count: i64,
    client_timeout: GoDur,
    cfg: RetryCfg,
) -> Result<HttpResponse> {
    let mut total_timeout = i128::from(timeout.0);
    let mut retry_counter: i64 = 0;
    let mut sleep = Duration::from_secs(1);
    let client_start_time = now_millis().to_string();
    let mut guid_replacer: Option<Option<Values>> = None;
    let mut count_updater: Option<Option<Values>> = None;
    let mut reason_updater: Option<bool> = None;
    let is_query = url.path.starts_with(QUERY_REQUEST_PATH);
    lg.debug(
        "retry.go:298",
        &format!("retryHTTP.totalTimeout: {}", timeout),
        sid,
    );
    loop {
        let timer = Instant::now();
        lg.debug(
            "retry.go:309",
            &format!("retry count: {retry_counter}"),
            sid,
        );
        let b = body()?;
        let req = HttpRequest {
            method: method.to_string(),
            url: url.string(),
            headers: headers.to_vec(),
            body: b,
            timeout: client_timeout.std(),
        };
        let (res, err) = match transport.round_trip(&req) {
            Ok(r) => {
                let retryable =
                    (500..600).contains(&r.status) || r.status == 429 || r.status == 408;
                if !retryable {
                    return Ok(r);
                }
                (Some(r), None)
            }
            Err(TransportError::Unsupported(r)) => return Err(unsupported(r)),
            Err(TransportError::Go { text, .. }) => (None, Some(text)),
        };
        lg.debug(
            "retry.go:332",
            &format!(
                "Request to {} - response received after milliseconds {} with status .",
                url.host,
                crate::gofmt::dur(since(timer))
            ),
            sid,
        );
        match (&err, &res) {
            (Some(e), _) => lg.warn(
                "retry.go:335",
                &format!("failed http connection. err: {e}. retrying...\n"),
                sid,
            ),
            (None, Some(r)) => lg.trace(
                "retry.go:338",
                &format!(
                    "failed http connection. HTTP Status: {}. retrying...\n",
                    r.status
                ),
                sid,
            ),
            _ => {}
        }
        retry_counter += 1;
        sleep = if is_login_path(&url.path) {
            wait_auth(rand, retry_counter, sleep)
        } else {
            wait(rand, sleep)
        };
        if total_timeout > 0 {
            total_timeout -= sleep.as_nanos() as i128;
        }
        if (timeout.0 > 0 && total_timeout <= 0) || retry_counter > max_retry_count {
            if let Some(e) = err {
                return Err(go(e));
            }
            if let Some(r) = res {
                return Err(go(format!(
                    "timeout after {} and {} attempts. HTTP Status: {}. Hanging?",
                    timeout, retry_counter, r.status
                )));
            }
        }
        // requestGUIDReplacer: created once, from the URL at the first retry.
        if guid_replacer.is_none() {
            let vals = match neturl::parse_query(&url.raw_query) {
                Ok((v, None)) if !neturl::values_get(&v, "request_guid").is_empty() => Some(v),
                _ => None,
            };
            guid_replacer = Some(vals);
        }
        if let Some(Some(vals)) = guid_replacer.as_mut() {
            vals.remove("request_guid");
            vals.entry("request_guid".to_string())
                .or_default()
                .push(new_uuid());
            url.raw_query = neturl::values_encode(vals);
        }
        if count_updater.is_none() {
            let vals = if is_query {
                match neturl::parse_query(&url.raw_query) {
                    Ok((v, None)) => Some(v),
                    _ => None,
                }
            } else {
                None
            };
            count_updater = Some(vals);
        }
        if let Some(Some(vals)) = count_updater.as_mut() {
            vals.remove("retryCount");
            vals.entry("retryCount".to_string())
                .or_default()
                .push(retry_counter.to_string());
            url.raw_query = neturl::values_encode(vals);
        }
        if reason_updater.is_none() {
            let on = is_query
                && !matches!(
                    cfg,
                    RetryCfg::Cfg {
                        include_retry_reason: false
                    }
                );
            reason_updater = Some(on);
        }
        if reason_updater == Some(true) {
            let reason = res.as_ref().map(|r| r.status).unwrap_or(0);
            // url.Query() drops a malformed query part silently.
            let (mut q, _) = neturl::parse_query(&url.raw_query).unwrap_or_default();
            q.remove("retryReason");
            q.entry("retryReason".to_string())
                .or_default()
                .push(reason.to_string());
            url.raw_query = neturl::values_encode(&q);
        }
        if is_query {
            let (mut q, _) = neturl::parse_query(&url.raw_query).unwrap_or_default();
            if !q.contains_key("clientStartTime") {
                q.entry("clientStartTime".to_string())
                    .or_default()
                    .push(client_start_time.clone());
                url.raw_query = neturl::values_encode(&q);
            }
        }
        let reason = res.as_ref().map(|r| r.status).unwrap_or(0);
        lg.debug(
            "retry.go:380",
            &format!(
                "sleeping {}. to timeout: {}. retrying",
                crate::gofmt::dur_std(sleep),
                crate::gofmt::dur(i64::try_from(total_timeout).unwrap_or(i64::MIN))
            ),
            sid,
        );
        lg.debug(
            "retry.go:381",
            &format!("retry count: {retry_counter}, retry reason: {reason}"),
            sid,
        );
        std::thread::sleep(sleep);
    }
}

/// `calculateWaitBeforeRetryForAuthRequest`.
fn wait_auth(rand: &Rand, attempt: i64, curr: Duration) -> Duration {
    let curr_s = curr.as_secs_f64();
    let jitter = 0.5 * curr_s * range(rand, -1.0, 1.0);
    let s = range(rand, curr_s + jitter, 2f64.powi(attempt as i32) + jitter);
    Duration::from_nanos((s * 1e9).max(0.0) as u64)
}

/// `calculateWaitBeforeRetry`.
fn wait(rand: &Rand, sleep: Duration) -> Duration {
    let base = 1000i64;
    let bound = (sleep.as_millis() as i64) * 3;
    let r = rand.int63n(bound - base) + base;
    Duration::from_millis(r.min(16_000) as u64)
}

fn range(rand: &Rand, min: f64, max: f64) -> f64 {
    rand.float64() * (max - min) + min
}

impl Rest {
    /// `postRestful`.
    pub fn post(
        &self,
        url: Url,
        headers: &[(String, String)],
        body: Vec<u8>,
        timeout: GoDur,
        cfg: RetryCfg,
        sid: Option<i64>,
    ) -> Result<HttpResponse> {
        self.execute(
            "POST",
            url,
            headers,
            &move || Ok(body.clone()),
            timeout,
            self.max_retry_count,
            self.client_timeout,
            cfg,
            sid,
        )
    }

    /// `getRestful`.
    pub fn get(
        &self,
        url: Url,
        headers: &[(String, String)],
        timeout: GoDur,
        sid: Option<i64>,
    ) -> Result<HttpResponse> {
        self.execute(
            "GET",
            url,
            headers,
            &|| Ok(Vec::new()),
            timeout,
            self.max_retry_count,
            self.client_timeout,
            RetryCfg::Nil,
            sid,
        )
    }

    /// `postRestfulQuery` (= `postRestfulQueryHelper`; the cancel branch needs a cancelled
    /// context, which this synchronous port never has).
    #[allow(clippy::too_many_arguments)]
    pub fn post_query(
        &self,
        params: &mut Values,
        headers: &mut Vec<(String, String)>,
        body: &[u8],
        timeout: GoDur,
        request_id: &str,
        cfg: RetryCfg,
        truncated_retry: bool,
        ctx_sid: Option<i64>,
    ) -> Result<Value> {
        self.logger.info(
            "restful.go:247",
            &format!("params: {}", crate::gofmt::values_ptr_v(params)),
            ctx_sid,
        );
        values_set(params, "requestId", request_id.to_string());
        values_set(params, "request_guid", new_uuid());
        let tok = self.tokens();
        if !tok.token.is_empty() {
            set_header(
                headers,
                "Authorization",
                format!("Snowflake Token=\"{}\"", tok.token),
            );
        }
        let full = self.full_url(QUERY_REQUEST_PATH, Some(params));
        self.logger.info(
            "restful.go:258",
            &format!(
                "postQuery: make a request to Host: {}, Path: {}",
                full.host, full.path
            ),
            ctx_sid,
        );
        let resp = self.post(full.clone(), headers, body.to_vec(), timeout, cfg, ctx_sid)?;
        let sid = ctx_sid;
        if resp.status == 200 {
            let mut respd = match decode_resp(&resp, &EXEC_RESPONSE_TYPE) {
                Ok(v) => v,
                Err(Error::Go(m)) if m == "unexpected EOF" && !truncated_retry => {
                    self.logger.warn(
                        "restful.go:273",
                        &format!("incomplete response body, retrying query {request_id}: {m}"),
                        sid,
                    );
                    return self.post_query(
                        params, headers, body, timeout, request_id, cfg, true, ctx_sid,
                    );
                }
                Err(Error::Go(m)) => {
                    self.logger.error(
                        "restful.go:279",
                        &format!("failed to decode JSON. err: {m}"),
                        sid,
                    );
                    return Err(go(m));
                }
                Err(e) => return Err(e),
            };
            if field_str(&respd, &EXEC_RESPONSE, "code") == SESSION_EXPIRED_CODE {
                self.renew_expired_session_token(timeout, &tok.token)?;
                return self.post_query(
                    params,
                    headers,
                    body,
                    timeout,
                    request_id,
                    cfg,
                    truncated_retry,
                    ctx_sid,
                );
            }
            let mut renewed = false;
            let mut url = full;
            loop {
                let code = field_str(&respd, &EXEC_RESPONSE, "code");
                if !(renewed
                    || code == QUERY_IN_PROGRESS_CODE
                    || code == QUERY_IN_PROGRESS_ASYNC_CODE)
                {
                    break;
                }
                if !renewed {
                    let data = field(&respd, &EXEC_RESPONSE, "Data")
                        .cloned()
                        .unwrap_or(Value::Null);
                    let path = field_str(&data, &EXEC_RESPONSE_DATA, "getResultUrl");
                    url = self.full_url(&path, None);
                }
                self.logger.info("restful.go:307", "ping pong", sid);
                let t = self.tokens();
                set_header(
                    headers,
                    "Authorization",
                    format!("Snowflake Token=\"{}\"", t.token),
                );
                respd = self.get_exec_response(url.clone(), headers, timeout, sid)?;
                if field_str(&respd, &EXEC_RESPONSE, "code") == SESSION_EXPIRED_CODE {
                    self.renew_expired_session_token(timeout, &t.token)?;
                    renewed = true;
                } else {
                    renewed = false;
                }
            }
            return Ok(respd);
        }
        self.read_body_or_log(&resp, "restful.go:328", sid)?;
        self.log_http_failure("restful.go:331", "restful.go:332", &resp, &full, sid, false);
        Err(SnowflakeError::with_state(
            ERR_FAILED_TO_POST_QUERY,
            SQL_STATE_CONNECTION_FAILURE,
            format!(
                "failed to POST. HTTP: {}, URL: {}",
                resp.status,
                full.string()
            ),
        )
        .into())
    }

    /// `getExecResponse`.
    fn get_exec_response(
        &self,
        url: Url,
        headers: &[(String, String)],
        timeout: GoDur,
        sid: Option<i64>,
    ) -> Result<Value> {
        let resp = match self.get(url, headers, timeout, sid) {
            Ok(r) => r,
            Err(Error::Go(m)) => {
                self.logger.error(
                    "restful.go:572",
                    &format!("failed to get response. err: {m}"),
                    sid,
                );
                return Err(go(m));
            }
            Err(e) => return Err(e),
        };
        match decode_resp(&resp, &EXEC_RESPONSE_TYPE) {
            Ok(v) => Ok(v),
            Err(Error::Go(m)) => {
                self.logger.error(
                    "restful.go:585",
                    &format!("failed to decode JSON. err: {m}"),
                    sid,
                );
                Err(go(m))
            }
            Err(e) => Err(e),
        }
    }

    /// `renewExpiredSessionToken`.
    pub fn renew_expired_session_token(&self, timeout: GoDur, expired: &str) -> Result<()> {
        let cur = self.tokens();
        if expired == cur.token || cur.token.is_empty() {
            return self.renew_session(timeout);
        }
        Ok(())
    }

    /// `renewRestfulSession`.
    pub fn renew_session(&self, timeout: GoDur) -> Result<()> {
        let mut params = Values::new();
        values_set(&mut params, "requestId", new_uuid());
        values_set(&mut params, "request_guid", new_uuid());
        let full = self.full_url(TOKEN_REQUEST_PATH, Some(&params));
        let t = self.tokens();
        let mut headers = get_headers();
        set_header(
            &mut headers,
            "Authorization",
            format!("Snowflake Token=\"{}\"", t.master_token),
        );
        // json.Marshal(map[string]string): keys sorted.
        let mut w = JsonWriter::new();
        w.begin_object();
        w.key("oldSessionToken");
        w.string(&t.token);
        w.key("requestType");
        w.string("RENEW");
        w.end_object();
        let sid = Some(t.session_id);
        self.logger
            .info("restful.go:410", "start renew session", sid);
        let resp = self.post(
            full.clone(),
            &headers,
            w.finish().into_bytes(),
            timeout,
            RetryCfg::Nil,
            sid,
        )?;
        if resp.status == 200 {
            let respd = match decode_resp(&resp, &RENEW_SESSION_RESPONSE_TYPE) {
                Ok(v) => v,
                Err(Error::Go(m)) => {
                    self.logger.error(
                        "restful.go:430",
                        &format!("failed to decode JSON. err: {m}"),
                        sid,
                    );
                    return Err(go(m));
                }
                Err(e) => return Err(e),
            };
            if !field_bool(&respd, &RENEW_SESSION_RESPONSE, "success") {
                let code = field_str(&respd, &RENEW_SESSION_RESPONSE, "code");
                let n = crate::gostrconv::atoi(&code)?;
                return Err(SnowflakeError::new(
                    n,
                    field_str(&respd, &RENEW_SESSION_RESPONSE, "message"),
                )
                .into());
            }
            let data = field(&respd, &RENEW_SESSION_RESPONSE, "data")
                .cloned()
                .unwrap_or(Value::Null);
            self.set_tokens(
                &field_str(&data, &RENEW_SESSION_RESPONSE_MAIN, "sessionToken"),
                &field_str(&data, &RENEW_SESSION_RESPONSE_MAIN, "masterToken"),
                gojson::field_i64(&data, &RENEW_SESSION_RESPONSE_MAIN, "sessionId"),
            );
            self.logger
                .info("restful.go:444", "successfully renewed session", sid);
            return Ok(());
        }
        self.read_body_or_log(&resp, "restful.go:449", sid)?;
        self.log_http_failure("restful.go:452", "restful.go:453", &resp, &full, sid, false);
        Err(SnowflakeError::with_state(
            ERR_FAILED_TO_RENEW_SESSION,
            SQL_STATE_CONNECTION_FAILURE,
            format!(
                "failed to renew session. HTTP: {}, URL: {}",
                resp.status,
                full.string()
            ),
        )
        .into())
    }

    /// `closeSession`.
    pub fn close_session(&self, timeout: GoDur, sid: Option<i64>) -> Result<()> {
        self.logger.info("restful.go:342", "close session", sid);
        let mut params = Values::new();
        values_set(&mut params, "delete", "true".to_string());
        values_set(&mut params, "requestId", new_uuid());
        values_set(&mut params, "request_guid", new_uuid());
        let full = self.full_url(SESSION_REQUEST_PATH, Some(&params));
        let mut headers = get_headers();
        let t = self.tokens();
        set_header(
            &mut headers,
            "Authorization",
            format!("Snowflake Token=\"{}\"", t.token),
        );
        // FuncPost with a 5 s timeout (the timeout argument is ignored) and a nil cfg.
        let _ = timeout;
        let resp = self.post(
            full.clone(),
            &headers,
            Vec::new(),
            GoDur::secs(5),
            RetryCfg::Nil,
            sid,
        )?;
        if resp.status == 200 {
            let respd = match decode_resp(&resp, &RENEW_SESSION_RESPONSE_TYPE) {
                Ok(v) => v,
                Err(Error::Go(m)) => {
                    self.logger.error(
                        "restful.go:365",
                        &format!("failed to decode JSON. err: {m}"),
                        sid,
                    );
                    return Err(go(m));
                }
                Err(e) => return Err(e),
            };
            let code = field_str(&respd, &RENEW_SESSION_RESPONSE, "code");
            if !field_bool(&respd, &RENEW_SESSION_RESPONSE, "success")
                && code != SESSION_EXPIRED_CODE
            {
                let n = crate::gostrconv::atoi(&code)?;
                return Err(SnowflakeError::new(
                    n,
                    field_str(&respd, &RENEW_SESSION_RESPONSE, "message"),
                )
                .into());
            }
            return Ok(());
        }
        self.read_body_or_log(&resp, "restful.go:382", sid)?;
        self.log_http_failure("restful.go:385", "restful.go:386", &resp, &full, sid, false);
        Err(SnowflakeError::with_state(
            ERR_FAILED_TO_CLOSE_SESSION,
            SQL_STATE_CONNECTION_FAILURE,
            format!(
                "failed to close session. HTTP: {}, URL: {}",
                resp.status,
                full.string()
            ),
        )
        .into())
    }
}

fn is_login_path(path: &str) -> bool {
    path == LOGIN_REQUEST_PATH || path == TOKEN_REQUEST_PATH || path == AUTHENTICATOR_REQUEST_PATH
}

/// `json.NewDecoder(resp.Body).Decode(&v)`: a read error surfaces only when the decoder
/// needs more bytes than were read before it (jsontext ignores an error that comes with
/// data, and v1 returns read errors unwrapped).
pub fn decode_resp(resp: &HttpResponse, t: &'static gojson::GoType) -> Result<Value> {
    match decode(&resp.body, t) {
        Err(Error::Go(m)) if m == "unexpected EOF" || m == "EOF" => match &resp.body_err {
            Some(e) => Err(e.clone()),
            None => Err(go(m)),
        },
        r => r,
    }
}

impl Rest {
    /// `logger.Infof("HTTP: %v, URL: %v, Body: %v", ...)` and `Header names: %v` after a
    /// non-200 answer (`debug`: the heartbeat logs them at debug level).
    pub fn log_http_failure(
        &self,
        src_body: &'static str,
        src_headers: &'static str,
        resp: &HttpResponse,
        url: &Url,
        sid: Option<i64>,
        debug: bool,
    ) {
        let level = if debug {
            crate::log::DEBUG
        } else {
            crate::log::INFO
        };
        if !self.logger.enabled(level) {
            return;
        }
        self.logger.log(
            level,
            src_body,
            &format!(
                "HTTP: {}, URL: {}, Body: {}",
                resp.status,
                url.string(),
                crate::gofmt::bytes_v(&resp.body)
            ),
            sid,
        );
        self.logger.log(
            level,
            src_headers,
            &format!(
                "Header names: {}",
                crate::gofmt::header_names(&resp.headers)
            ),
            sid,
        );
    }

    /// `b, err := io.ReadAll(resp.Body); if err != nil { logger.Errorf("failed to extract
    /// HTTP response body. err: %v", err); return err }` at `source`.
    pub fn read_body_or_log(
        &self,
        resp: &HttpResponse,
        source: &str,
        sid: Option<i64>,
    ) -> Result<()> {
        match &resp.body_err {
            None => Ok(()),
            Some(Error::Go(m)) => {
                self.logger.error(
                    source,
                    &format!("failed to extract HTTP response body. err: {m}"),
                    sid,
                );
                Err(go(m.clone()))
            }
            Some(e) => Err(e.clone()),
        }
    }
}

/// `json.NewDecoder(body).Decode(&v)` with `v` of Go type `t`.
pub fn decode(body: &[u8], t: &'static gojson::GoType) -> Result<Value> {
    gojson::decode_typed(body, t)
}

/// Elapsed time for log messages.
pub fn since(t: Instant) -> i64 {
    t.elapsed().as_nanos() as i64
}

#[cfg(test)]
mod url_tests {
    use super::*;

    /// `getFullURL` + `url.URL.String()` for result paths that need escaping (Go 1.27.3):
    /// the path is escaped as `URL.EscapedPath` does and a relative path gets its `/`.
    #[test]
    fn result_urls_escaped_as_go() {
        let full = |path: &str| {
            Url {
                scheme: "https".into(),
                opaque: String::new(),
                user: None,
                host: "acct.snowflakecomputing.com:443".into(),
                path: path.into(),
                fragment: String::new(),
                raw_query: String::new(),
                raw_path: String::new(),
                raw_fragment: String::new(),
                force_query: false,
                omit_host: false,
            }
            .string()
        };
        let h = "https://acct.snowflakecomputing.com:443";
        for (path, want) in [
            (
                "/queries/01a b?x#y/result",
                "/queries/01a%20b%3Fx%23y/result",
            ),
            ("/queries/%zz/\u{fc}/result", "/queries/%25zz/%C3%BC/result"),
            ("/queries/a:b@c;d=e/result", "/queries/a:b@c;d=e/result"),
            ("queries/rel", "/queries/rel"),
        ] {
            assert_eq!(full(path), format!("{h}{want}"), "{path}");
        }
    }
}
