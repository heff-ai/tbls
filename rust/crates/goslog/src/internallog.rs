//! `github.com/googleapis/gax-go/v2/internallog` v2.27.0 (and its copy in
//! `cloud.google.com/go/compute/metadata` v0.10.0): the logger Google's Go clients create
//! when the caller passes none. `GOOGLE_SDK_GO_LOGGING_LEVEL` (case-insensitive `debug`,
//! `info`, `warn`, `error`; anything else: no logging) enables a `slog.JSONHandler` on
//! stderr whose `ReplaceAttr` renames `time`/`level`/`msg` to `timestamp`/`severity`/
//! `message` and formats the time as `time.RFC3339` (seconds, local zone).
//!
//! [`http_request`] / [`http_response`] are `internallog.HTTPRequest` / `HTTPResponse`:
//! `method`, `url` (or `status`), `headers` (Go ranges over the `http.Header` map: random
//! order; callers pass them in the order they hold them), and `payload` from
//! `processPayload`.

use std::sync::Arc;

use crate::any;
use crate::sink::Sink;
use crate::slogjson::{self, Attr, Keys, Level, Value};

/// The environment variable.
pub const ENV: &str = "GOOGLE_SDK_GO_LOGGING_LEVEL";

/// The keys `replaceAttr` uses.
pub const GOOGLE_KEYS: Keys = Keys {
    time: "timestamp",
    level: "severity",
    msg: "message",
};

/// `checkLoggingLevel`: the level `GOOGLE_SDK_GO_LOGGING_LEVEL` asks for, if any.
pub fn level_from_env(v: &str) -> Option<Level> {
    // `strings.ToLower`: Unicode simple lower-case mapping per rune. Rust's `to_lowercase`
    // is the full mapping, which differs only for U+0130 (`İ` -> `i` + U+0307; Go: `i`), so
    // `İNFO` is `info` in Go.
    let lower: String = v
        .chars()
        .map(|c| match c {
            '\u{130}' => 'i',
            c => c.to_lowercase().next().unwrap_or(c),
        })
        .collect();
    match lower.as_str() {
        "debug" => Some(Level::Debug),
        "info" => Some(Level::Info),
        "warn" => Some(Level::Warn),
        "error" => Some(Level::Error),
        _ => None,
    }
}

/// `time.Now().Format(time.RFC3339)` in the local zone; supplied by the caller (the crates
/// that log have the zone rules; this crate has no dependencies besides gojson).
pub type TimeFn = Arc<dyn Fn() -> String + Send + Sync>;

/// `internallog.New(nil)`.
#[derive(Clone)]
pub struct Logger {
    level: Option<Level>,
    sink: Sink,
    time: TimeFn,
}

impl std::fmt::Debug for Logger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logger")
            .field("level", &self.level)
            .finish()
    }
}

impl Logger {
    /// The logger for the value of `GOOGLE_SDK_GO_LOGGING_LEVEL` (`""` when unset).
    pub fn new(env_value: &str, sink: Sink, time: TimeFn) -> Logger {
        Logger {
            level: level_from_env(env_value),
            sink,
            time,
        }
    }

    /// A logger that logs nothing (`noOpHandler`).
    pub fn off() -> Logger {
        Logger {
            level: None,
            sink: Sink::Stderr,
            time: Arc::new(String::new),
        }
    }

    /// `logger.Enabled(ctx, l)`.
    pub fn enabled(&self, l: Level) -> bool {
        self.level.is_some_and(|min| l >= min)
    }

    /// Whether anything is logged at all.
    pub fn on(&self) -> bool {
        self.level.is_some()
    }

    /// `logger.Log(ctx, l, msg, attrs...)`.
    pub fn log(&self, l: Level, msg: &str, attrs: &[Attr]) {
        if !self.enabled(l) {
            return;
        }
        self.log_at(&self.now(), l, msg, attrs);
    }

    /// The record time a log call made now would carry.
    pub fn now(&self) -> String {
        (self.time)()
    }

    /// A record whose time was taken earlier (Go stamps a record when the log call is made;
    /// callers that can only decide later whether Go made the call pass that time).
    pub fn log_at(&self, time: &str, l: Level, msg: &str, attrs: &[Attr]) {
        if !self.enabled(l) {
            return;
        }
        let line = slogjson::line(GOOGLE_KEYS, Some(time), l, msg, attrs);
        self.sink.write(line.as_bytes());
    }

    /// `logger.DebugContext(ctx, msg, attrs...)`.
    pub fn debug(&self, msg: &str, attrs: &[Attr]) {
        self.log(Level::Debug, msg, attrs);
    }
}

/// `processPayload`: the `payload` attribute for a non-empty body, if any.
pub fn process_payload(payload: &[u8]) -> Option<Attr> {
    match payload.first()? {
        b'{' | b'[' => {
            // json.Unmarshal into map[string]any / []any: a body of the other shape is a
            // type error, as is any syntax error; then there is no payload attribute.
            let v = any::unmarshal(payload)?;
            let shape_ok = matches!(
                (payload.first(), &v),
                (Some(b'{'), any::Any::Obj(_)) | (Some(b'['), any::Any::Arr(_))
            );
            shape_ok.then(|| Attr::json("payload", v.encode()))
        }
        _ => {
            let b = any::compact(payload).unwrap_or_else(|| payload.to_vec());
            Some(Attr::str("payload", gojson::go_string_lossy(&b)))
        }
    }
}

fn headers_attr(headers: &[(String, Vec<String>)]) -> Option<Attr> {
    if headers.is_empty() {
        return None;
    }
    Some(Attr::group(
        "headers",
        headers
            .iter()
            .map(|(k, v)| Attr::str(k, v.join(",")))
            .collect(),
    ))
}

/// `internallog.HTTPRequest(req, body)`: `url` is `req.URL.String()`; `headers` the
/// request's `http.Header` (canonical keys, all values).
pub fn http_request(
    method: &str,
    url: &str,
    headers: &[(String, Vec<String>)],
    payload: Option<&[u8]>,
) -> Value {
    let mut g = vec![Attr::str("method", method), Attr::str("url", url)];
    g.extend(headers_attr(headers));
    if let Some(p) = payload.filter(|p| !p.is_empty()) {
        g.extend(process_payload(p));
    }
    Value::Group(g)
}

/// `internallog.HTTPResponse(resp, body)`.
pub fn http_response(
    status: u16,
    headers: &[(String, Vec<String>)],
    payload: Option<&[u8]>,
) -> Value {
    let mut g = vec![Attr::str("status", status.to_string())];
    g.extend(headers_attr(headers));
    if let Some(p) = payload.filter(|p| !p.is_empty()) {
        g.extend(process_payload(p));
    }
    Value::Group(g)
}

/// Group a header list given as (name, value) pairs into Go's `http.Header` shape (one
/// entry per canonical name, values in order).
pub fn group_headers<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for (k, v) in pairs {
        match out.iter_mut().find(|(n, _)| n == k) {
            Some((_, vs)) => vs.push(v.to_string()),
            None => out.push((k.to_string(), vec![v.to_string()])),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_levels() {
        // strings.ToLower (simple mapping): U+0130 lowers to ASCII i, the Kelvin sign to k.
        assert_eq!(level_from_env("\u{130}NFO"), Some(Level::Info));
        assert_eq!(level_from_env("DeBuG"), Some(Level::Debug));
        assert_eq!(level_from_env("\u{131}nfo"), None);
        assert_eq!(level_from_env(" debug"), None);
        assert_eq!(level_from_env("warning"), None);
    }

    #[test]
    fn payloads() {
        let p = |b: &[u8]| process_payload(b).map(|a| a.value);
        assert_eq!(
            p(b"{\"a\":1,\"a\":2}"),
            Some(Value::Json("{\"a\":2}".into()))
        );
        assert_eq!(p(b"{\"n\":1e400}"), None);
        assert_eq!(p(b"[1,2"), None);
        assert_eq!(p(b" {\"a\" : 1}"), Some(Value::Str("{\"a\":1}".into())));
        assert_eq!(p(b"1 2"), Some(Value::Str("1 2".into())));
        assert_eq!(p(b"null"), Some(Value::Str("null".into())));
        assert_eq!(p(b""), None);
    }
}
