//! User-configurable logging of the Go Spanner client (kept per ADR-019).
//!
//! `GOOGLE_SDK_GO_LOGGING_LEVEL` (gax-go `internallog`, through `crates/goslog`):
//! - `cloud.google.com/go/auth/grpctransport` warns once per process when it dials with
//!   credentials (not with the emulator): `DirectPath is disabled. ...` (WARN).
//! - The generated client (`apiv1/spanner_client.go`) logs each `CreateSession` attempt
//!   (`executeRPC`): `api request` with the outgoing metadata (`headers`: the session
//!   client's metadata and the gapic headers; not the request id, which an interceptor adds
//!   later) and the request as protojson re-encoded through `map[string]any` (`payload`),
//!   then, if the RPC succeeded, `api response` with the `Session`. Each
//!   `ExecuteStreamingSql` attempt logs `api streaming client request` /
//!   `api streaming client response` (no payload) around the stream's creation.
//! - The auth library's lines (`created self-signed JWT`, token requests) come from gcpauth.
//! - The built-in metrics exporter's `monitoring.googleapis.com` lines are not printed: the
//!   export itself is not reproduced (ADR-019).
//!
//! `GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS`: [`client_options_line`].

use std::collections::BTreeMap;

use goslog::Level;
use goslog::any::Any;
use goslog::internallog::Logger;
use goslog::slogjson::{Attr, Value};

use crate::Result;
use crate::proto::{Reader, Wire, as_bytes, as_varint};

/// `serviceName` of the generated client.
const SERVICE_NAME: &str = "spanner.googleapis.com";

/// grpctransport's `logDirectPathMisconfig` without `GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS`.
pub const DIRECTPATH_DISABLED: &str = gcpauth::DIRECTPATH_NOT_ENABLED;

/// NewClient's `logf(config.Logger, ...)` with a nil logger: `log.Printf` (standard flags:
/// local `2006/01/02 15:04:05 `, a newline added). `local_rfc3339` is the time as
/// `time.RFC3339` in the local zone.
pub fn client_options_line(
    local_rfc3339: &str,
    project: &str,
    o: crate::env::ClientOptionsLog,
) -> String {
    let date = local_rfc3339.get(..10).unwrap_or("").replace('-', "/");
    let time = local_rfc3339.get(11..19).unwrap_or("");
    format!(
        "{date} {time} \n-----Client Options--------\nProject ID: {project}\nNum of gRPC channels: 4\nLAR enabled: true\nDirectpath enabled: false\nEnd To End Tracing enabled: false\nBuilt-in metrics enabled: {}\ngRPC metrics enabled: {}\nMultiplexed session enabled: true\n-----------------------------\n",
        o.builtin_metrics, o.grpc_metrics
    )
}

/// gax-go's `IsFeatureEnabled("LOGGING")` (`GOOGLE_SDK_GO_EXPERIMENTAL_LOGGING` or
/// `GOOGLE_SDK_GO_LOGGING` set to `true`, any case): gax then logs a structured
/// `gcp.client.request` warning when a call fails for good (not reproduced).
pub fn experimental_logging() -> bool {
    std::env::vars_os().any(|(k, v)| {
        let (Some(k), Some(v)) = (k.to_str(), v.to_str()) else {
            return false;
        };
        let key = k
            .strip_prefix("GOOGLE_SDK_GO_EXPERIMENTAL_")
            .or_else(|| k.strip_prefix("GOOGLE_SDK_GO_"));
        key == Some("LOGGING") && v.eq_ignore_ascii_case("true")
    })
}

/// grpc-go `codes.Code` as gax's telemetry names it (`grpcCodeToStatusString`).
pub fn status_type(code: u32) -> String {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "UNKNOWN",
    }
    .to_string()
}

/// `google.rpc.ErrorInfo` from a status's details (apierror's view).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorInfo {
    pub reason: String,
    pub domain: String,
    /// Sorted by key (Go ranges over a map: one of its orders, D8).
    pub metadata: Vec<(String, String)>,
}

/// The first `google.rpc.ErrorInfo` in an encoded `google.rpc.Status`'s details.
pub fn error_info(details: &[u8]) -> Option<ErrorInfo> {
    let str_of = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let mut r = Reader::new(details);
    while let Ok(Some((f, w))) = r.next_field() {
        if f != 3 {
            continue;
        }
        let any = as_bytes(w).ok()?;
        let (mut type_url, mut value) = (String::new(), Vec::new());
        let mut a = Reader::new(any);
        while let Ok(Some((g, w))) = a.next_field() {
            match g {
                1 => type_url = str_of(as_bytes(w).ok()?),
                2 => value = as_bytes(w).ok()?.to_vec(),
                _ => {}
            }
        }
        if type_url != "type.googleapis.com/google.rpc.ErrorInfo" {
            continue;
        }
        let mut info = ErrorInfo::default();
        let mut e = Reader::new(&value);
        while let Ok(Some((g, w))) = e.next_field() {
            match g {
                1 => info.reason = str_of(as_bytes(w).ok()?),
                2 => info.domain = str_of(as_bytes(w).ok()?),
                3 => {
                    let (mut k, mut v) = (String::new(), String::new());
                    let mut m = Reader::new(as_bytes(w).ok()?);
                    while let Ok(Some((h, w))) = m.next_field() {
                        match h {
                            1 => k = str_of(as_bytes(w).ok()?),
                            2 => v = str_of(as_bytes(w).ok()?),
                            _ => {}
                        }
                    }
                    info.metadata.retain(|(x, _)| *x != k);
                    info.metadata.push((k, v));
                }
                _ => {}
            }
        }
        info.metadata.sort();
        return Some(info);
    }
    None
}

/// gax-go `recordActionableLog`: with `GOOGLE_SDK_GO_EXPERIMENTAL_LOGGING` (or
/// `GOOGLE_SDK_GO_LOGGING`) `=true` and the logger at warn or below, a call that fails for
/// good logs `gcp.client.request` with the client's attributes, the method, the error's type
/// and status, its text and the number of retries.
pub fn gax_actionable(
    log: &Logger,
    error_type: &str,
    status: &str,
    message: &str,
    resends: u32,
    info: Option<&ErrorInfo>,
) {
    if !experimental_logging() || !log.enabled(Level::Warn) {
        return;
    }
    let mut attrs = vec![
        Attr::str("gcp.client.artifact", "cloud.google.com/go/spanner/apiv1"),
        Attr::str("gcp.client.service", "spanner"),
        Attr::str("gcp.client.version", crate::client::SPANNER_VERSION),
        Attr::str("rpc.system.name", "grpc"),
        Attr::str("url.domain", SERVICE_NAME),
        Attr::str("rpc.method", "google.spanner.v1.Spanner/CreateSession"),
        Attr::str("error.type", error_type),
        Attr::str("rpc.response.status_code", status),
        Attr::str("error.message", message),
        Attr::int("resend_count", i64::from(resends)),
    ];
    if let Some(i) = info {
        if !i.domain.is_empty() {
            attrs.push(Attr::str("gcp.errors.domain", i.domain.as_str()));
        }
        for (k, v) in &i.metadata {
            attrs.push(Attr::str(&format!("gcp.errors.metadata.{k}"), v.as_str()));
        }
    }
    log.log(Level::Warn, "gcp.client.request", &attrs);
}

/// `logRateLimiter.Do(...)`: the first dial with credentials in the process warns.
/// The text is gcpauth's [`gcpauth::spanner_direct_path`] warning (none when DirectPath is
/// used).
pub fn directpath_warning_once(log: &Logger, warning: Option<&str>) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if let Some(w) = warning {
            log.log(Level::Warn, w, &[]);
        }
    });
}

fn headers_value(md: &[(String, String)]) -> Option<Attr> {
    let hs: Vec<(&str, &str)> = md
        .iter()
        .filter(|(k, _)| k != "x-goog-spanner-request-id")
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if hs.is_empty() {
        return None;
    }
    let grouped = goslog::internallog::group_headers(hs);
    Some(Attr::group(
        "headers",
        grouped
            .iter()
            .map(|(k, v)| Attr::str(k, v.join(",")))
            .collect(),
    ))
}

/// `api request` of one `CreateSession` attempt.
pub fn create_session_request(log: &Logger, md: &[(String, String)], database: &str) {
    if !log.enabled(Level::Debug) {
        return;
    }
    let mut session = BTreeMap::new();
    session.insert("multiplexed".to_string(), Any::Bool(true));
    let mut m = BTreeMap::new();
    if !database.is_empty() {
        m.insert("database".to_string(), Any::Str(database.to_string()));
    }
    m.insert("session".to_string(), Any::Obj(session));
    let mut g: Vec<Attr> = headers_value(md).into_iter().collect();
    g.push(Attr::json("payload", Any::Obj(m).encode()));
    log.debug(
        "api request",
        &[
            Attr::str("serviceName", SERVICE_NAME),
            Attr::str("rpcName", "CreateSession"),
            Attr {
                key: "request".into(),
                value: Value::Group(g),
            },
        ],
    );
}

/// `api response` of a successful `CreateSession` (the `Session` message bytes).
pub fn create_session_response(log: &Logger, msg: &[u8]) -> Result<()> {
    if !log.enabled(Level::Debug) {
        return Ok(());
    }
    let g = match session_json(msg)? {
        Some(v) => vec![Attr::json("payload", v.encode())],
        None => Vec::new(),
    };
    log.debug(
        "api response",
        &[
            Attr::str("serviceName", SERVICE_NAME),
            Attr::str("rpcName", "CreateSession"),
            Attr {
                key: "response".into(),
                value: Value::Group(g),
            },
        ],
    );
    Ok(())
}

/// The two lines around the creation of an `ExecuteStreamingSql` stream.
pub fn streaming(log: &Logger, response: bool) {
    let msg = if response {
        "api streaming client response"
    } else {
        "api streaming client request"
    };
    log.debug(
        msg,
        &[
            Attr::str("serviceName", SERVICE_NAME),
            Attr::str("rpcName", "ExecuteStreamingSql"),
        ],
    );
}

/// `google.protobuf.Timestamp` fields (seconds 1, nanos 2), merged as protobuf-go does.
#[derive(Default, Clone, Copy)]
struct Ts {
    seconds: i64,
    nanos: i32,
}

fn merge_ts(t: &mut Ts, b: &[u8]) -> Result<()> {
    let mut r = Reader::new(b);
    while let Some((f, w)) = r.next_field()? {
        match f {
            1 => t.seconds = as_varint(w)? as i64,
            2 => t.nanos = as_varint(w)? as i32,
            _ => {}
        }
    }
    Ok(())
}

/// protojson's Timestamp: RFC 3339 in UTC with 0, 3, 6 or 9 fractional digits; `None` when
/// protojson refuses it (out of 0001..=9999 or invalid nanos: Go then logs no payload).
fn ts_json(t: Ts) -> Option<String> {
    const MIN: i64 = -62_135_596_800;
    const MAX: i64 = 253_402_300_799;
    if t.seconds < MIN || t.seconds > MAX || !(0..1_000_000_000).contains(&t.nanos) {
        return None;
    }
    let days = t.seconds.div_euclid(86_400);
    let sod = t.seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let mut s = format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    );
    let n = t.nanos;
    if n != 0 {
        if n % 1_000_000 == 0 {
            s.push_str(&format!(".{:03}", n / 1_000_000));
        } else if n % 1000 == 0 {
            s.push_str(&format!(".{:06}", n / 1000));
        } else {
            s.push_str(&format!(".{n:09}"));
        }
    }
    s.push('Z');
    Some(s)
}

/// protobuf-go rejects invalid UTF-8 in a proto3 string while decoding: the RPC fails and
/// Go logs no `api response`; no payload here.
fn utf8(b: &[u8]) -> Result<Option<String>> {
    Ok(String::from_utf8(b.to_vec()).ok())
}

/// `Session` as protojson (`UseEnumNumbers`, `AllowPartial`) read back into
/// `map[string]any`: `Ok(None)` when Go logs no payload (protojson refuses the message).
fn session_json(msg: &[u8]) -> Result<Option<Any>> {
    let mut name = String::new();
    let mut labels: BTreeMap<String, Any> = BTreeMap::new();
    let mut create: Option<Ts> = None;
    let mut last_use: Option<Ts> = None;
    let mut role = String::new();
    let mut multiplexed = false;
    let mut r = Reader::new(msg);
    while let Some((f, w)) = r.next_field()? {
        match (f, w) {
            (1, w) => match utf8(as_bytes(w)?)? {
                Some(s) => name = s,
                None => return Ok(None),
            },
            (2, w) => {
                // map<string, string> entry: key 1, value 2.
                let (mut k, mut v) = (String::new(), String::new());
                let mut e = Reader::new(as_bytes(w)?);
                while let Some((ef, ew)) = e.next_field()? {
                    match ef {
                        1 => match utf8(as_bytes(ew)?)? {
                            Some(s) => k = s,
                            None => return Ok(None),
                        },
                        2 => match utf8(as_bytes(ew)?)? {
                            Some(s) => v = s,
                            None => return Ok(None),
                        },
                        _ => {}
                    }
                }
                labels.insert(k, Any::Str(v));
            }
            (3, w) => merge_ts(create.get_or_insert_with(Ts::default), as_bytes(w)?)?,
            (4, w) => merge_ts(last_use.get_or_insert_with(Ts::default), as_bytes(w)?)?,
            (5, w) => match utf8(as_bytes(w)?)? {
                Some(s) => role = s,
                None => return Ok(None),
            },
            (6, w) => multiplexed = as_varint(w)? != 0,
            (_, Wire::Varint(_) | Wire::Fixed32(_) | Wire::Fixed64(_) | Wire::Bytes(_)) => {}
        }
    }
    let mut m = BTreeMap::new();
    if !name.is_empty() {
        m.insert("name".to_string(), Any::Str(name));
    }
    if !labels.is_empty() {
        m.insert("labels".to_string(), Any::Obj(labels));
    }
    for (k, t) in [("createTime", create), ("approximateLastUseTime", last_use)] {
        if let Some(t) = t {
            match ts_json(t) {
                Some(s) => {
                    m.insert(k.to_string(), Any::Str(s));
                }
                None => return Ok(None),
            }
        }
    }
    if !role.is_empty() {
        m.insert("creatorRole".to_string(), Any::Str(role));
    }
    if multiplexed {
        m.insert("multiplexed".to_string(), Any::Bool(true));
    }
    Ok(Some(Any::Obj(m)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        let t = |seconds, nanos| ts_json(Ts { seconds, nanos });
        assert_eq!(t(0, 0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(
            t(1_796_941_036, 25_567_000).as_deref(),
            Some("2026-12-10T22:17:16.025567Z")
        );
        assert_eq!(
            t(1, 500_000_000).as_deref(),
            Some("1970-01-01T00:00:01.500Z")
        );
        assert_eq!(t(1, 1).as_deref(), Some("1970-01-01T00:00:01.000000001Z"));
        assert_eq!(t(-62_135_596_801, 0), None);
        assert_eq!(t(0, -1), None);
    }
}
