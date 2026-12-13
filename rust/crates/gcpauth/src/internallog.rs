//! `GOOGLE_SDK_GO_LOGGING_LEVEL` (gax-go `internallog`, user-configurable logging, kept per
//! ADR-019): the debug lines `cloud.google.com/go/auth` and its metadata client write for
//! each token / metadata request, through `crates/goslog`.
//!
//! Go logs `<what> request` (method, URL, the headers the library set, the body) right before
//! `client.Do`, and `<what> response` (status, response headers, body) once the body was
//! read, whatever the status. x/oauth2 and `google.golang.org/api/impersonate` log nothing.
//! An `http.NewRequest` failure happens before Go's request line: the line is written only
//! when the transport got past building the request (the transport writes nothing itself,
//! so the order of lines is Go's).

use std::sync::Arc;

use goslog::internallog::{self, Logger, TimeFn, group_headers, http_request, http_response};
use goslog::slogjson::Attr;

use crate::Ctx;
use crate::http::{HttpError, Request, Response};

/// The process's `internallog.New(nil)` (env, sink and clock from `ctx`).
pub fn logger(ctx: &Ctx) -> Logger {
    Logger::new(
        &ctx.env.get(internallog::ENV),
        ctx.process.log_sink.clone(),
        Arc::clone(&ctx.process.log_time),
    )
}

/// `time.Now().Format(time.RFC3339)` in the local zone (UTC without the `gohttp` feature,
/// which only test builds lack).
pub fn default_time() -> TimeFn {
    Arc::new(|| {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        local_rfc3339(secs)
    })
}

#[cfg(feature = "gohttp")]
fn local_rfc3339(secs: i64) -> String {
    gohttp::gotime::format_local_rfc3339(secs).unwrap_or_else(|_| utc_rfc3339(secs))
}

#[cfg(not(feature = "gohttp"))]
fn local_rfc3339(secs: i64) -> String {
    utc_rfc3339(secs)
}

fn utc_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    )
}

/// Whether the local zone can be formatted from the system zone files (checked once before
/// logging starts; when not, the drivers format log-line times with `tbls_expr::gotime`,
/// Go's embedded tzdata, instead of printing a wrong offset).
#[cfg(feature = "gohttp")]
pub fn local_zone_supported() -> bool {
    gohttp::gotime::format_local_rfc3339(0).is_ok()
}

#[cfg(not(feature = "gohttp"))]
pub fn local_zone_supported() -> bool {
    true
}

fn headers_of(pairs: &[(String, String)]) -> Vec<(String, Vec<String>)> {
    group_headers(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
}

/// The request value of `req` (`internallog.HTTPRequest(req, body)`).
pub fn request_value(req: &Request) -> goslog::Value {
    http_request(
        &req.method,
        &req.url,
        &headers_of(&req.headers),
        req.body.as_deref(),
    )
}

/// The response value (`internallog.HTTPResponse(resp, body)`).
pub fn response_value(resp: &Response) -> goslog::Value {
    http_response(
        resp.status_code,
        &headers_of(&resp.headers),
        Some(&resp.body),
    )
}

/// `ctx.http.round_trip(req)` with the `<what> request` / `<what> response` debug lines.
pub fn round_trip_logged(
    ctx: &Ctx,
    req: &Request,
    what: &str,
) -> std::result::Result<Response, HttpError> {
    let log = logger(ctx);
    if !log.enabled(goslog::Level::Debug) {
        return ctx.http.round_trip(req);
    }
    let t = log.now();
    let r = ctx.http.round_trip(req);
    if matches!(r, Err(HttpError::NewRequest(_))) {
        return r;
    }
    log.log_at(
        &t,
        goslog::Level::Debug,
        &format!("{what} request"),
        &[Attr {
            key: "request".into(),
            value: request_value(req),
        }],
    );
    if let Ok(resp) = &r {
        log.debug(
            &format!("{what} response"),
            &[Attr {
                key: "response".into(),
                value: response_value(resp),
            }],
        );
    }
    r
}
