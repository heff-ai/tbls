//! `github.com/Azure/azure-sdk-for-go/sdk/internal/log` as the process sets it up: when
//! `AZURE_SDK_GO_LOGGING=all` is in the environment the process starts with (Go reads it in
//! the package's `init`, before tbls changes the environment), every event is written to
//! stderr as `[<time.StampMicro in the local zone>] <event>: <message>`. azcore's logging
//! policy (requests and responses, headers and query parameters redacted as Go does), its
//! retry policy and azidentity's `Authentication` events go through [`write`].
//!
//! Go's `ResponseError` lines carry a goroutine stack trace (`diag.StackTrace`): an internal
//! diagnostic of the Go runtime, not reproduced (as the D7 dumps).

use std::sync::OnceLock;

pub(crate) const REQUEST: &str = "Request";
pub(crate) const RESPONSE: &str = "Response";
pub(crate) const RETRY: &str = "Retry";
pub(crate) const AUTHENTICATION: &str = "Authentication";

/// `log.Should(cls)`: a listener is set (no class filter is ever set by tbls).
pub(crate) fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("AZURE_SDK_GO_LOGGING").is_some_and(|v| v.as_encoded_bytes() == b"all")
    })
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `time.Now().Format(time.StampMicro)` (`Jan _2 15:04:05.000000`) in the local zone.
pub(crate) fn stamp_micro(now: std::time::SystemTime) -> String {
    let d = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = i64::try_from(d.as_secs()).unwrap_or(0);
    let off = i64::from(gohttp::gotime::local_offset_at(secs).unwrap_or(0));
    let t = secs + off;
    let days = t.div_euclid(86_400);
    let sod = t.rem_euclid(86_400);
    // civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let _ = era;
    let name = MONTHS
        .get(usize::try_from(month - 1).unwrap_or(0))
        .copied()
        .unwrap_or("Jan");
    format!(
        "{name} {day:>2} {:02}:{:02}:{:02}.{:06}",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60,
        d.subsec_micros()
    )
}

/// `log.Write(cls, msg)`.
pub(crate) fn write(cls: &str, msg: &str) {
    if !enabled() {
        return;
    }
    let line = format!(
        "[{}] {cls}: {msg}\n",
        stamp_micro(std::time::SystemTime::now())
    );
    gostdio::print(gostdio::Stream::Stderr, line.as_bytes());
}

/// Headers azcore's logging policy prints unredacted.
const ALLOWED_HEADERS: &[&str] = &[
    "accept",
    "cache-control",
    "connection",
    "content-length",
    "content-type",
    "date",
    "etag",
    "expires",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-unmodified-since",
    "last-modified",
    "ms-cv",
    "pragma",
    "request-id",
    "retry-after",
    "server",
    "traceparent",
    "transfer-encoding",
    "user-agent",
    "www-authenticate",
    "x-ms-request-id",
    "x-ms-client-request-id",
    "x-ms-return-client-request-id",
];

/// `getSanitizedURL`: every query parameter but `api-version` becomes `REDACTED`
/// (`url.Values.Encode`, so the query is re-encoded and sorted).
pub(crate) fn sanitized_url(raw: &str) -> String {
    let Ok(mut u) = gohttp::url::parse(raw) else {
        return raw.to_string();
    };
    let (mut qp, _) = gohttp::url::parse_query(&u.raw_query).unwrap_or_default();
    for (k, vs) in qp.iter_mut() {
        if !k.eq_ignore_ascii_case("api-version") {
            *vs = vec!["REDACTED".to_string()];
        }
    }
    u.raw_query = gohttp::url::values_encode(&qp);
    u.string()
}

/// `writeHeader`: sorted keys, the first value, `REDACTED` unless allowed.
pub(crate) fn header_lines(out: &mut String, h: &[(String, String)]) {
    if h.is_empty() {
        out.push_str("   (no headers)\n");
        return;
    }
    let mut keys: Vec<&(String, String)> = h.iter().collect();
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in keys {
        let lower = crate::gostr::to_lower(k);
        let v = if ALLOWED_HEADERS.contains(&lower.as_str()) {
            v.as_str()
        } else {
            "REDACTED"
        };
        out.push_str(&format!("   {k}: {v}\n"));
    }
}

/// The first value of every key of a response header, as `writeHeader` reads `http.Header`.
pub(crate) fn header_pairs(h: &gohttp::http::Header) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| (k.to_string(), v.first().cloned().unwrap_or_default()))
        .collect()
}

/// A Go `time.Duration`'s `String()` (`%v`).
pub(crate) fn duration_string(d: std::time::Duration) -> String {
    let ns = d.as_nanos();
    if ns == 0 {
        return "0s".into();
    }
    if ns < 1_000 {
        return format!("{ns}ns");
    }
    let trim = |s: String| -> String {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            s
        }
    };
    if ns < 1_000_000 {
        return format!("{}µs", trim(format!("{:.3}", ns as f64 / 1e3)));
    }
    if ns < 1_000_000_000 {
        return format!("{}ms", trim(format!("{:.6}", ns as f64 / 1e6)));
    }
    let total = d.as_secs();
    let h = total / 3600;
    let m = (total / 60) % 60;
    let s = total % 60;
    let frac = d.subsec_nanos();
    let secs = if frac == 0 {
        format!("{s}")
    } else {
        trim(format!("{s}.{frac:09}"))
    };
    match (h, m) {
        (0, 0) => format!("{secs}s"),
        (0, m) => format!("{m}m{secs}s"),
        (h, m) => format!("{h}h{m}m{secs}s"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_print_as_go() {
        use std::time::Duration;
        assert_eq!(duration_string(Duration::ZERO), "0s");
        assert_eq!(duration_string(Duration::from_millis(800)), "800ms");
        assert_eq!(duration_string(Duration::from_micros(1500)), "1.5ms");
        assert_eq!(duration_string(Duration::from_secs(61)), "1m1s");
        assert_eq!(duration_string(Duration::from_millis(2500)), "2.5s");
        assert_eq!(duration_string(Duration::from_secs(3600)), "1h0m0s");
        assert_eq!(duration_string(Duration::from_nanos(1_234)), "1.234µs");
    }

    #[test]
    fn urls_are_sanitized() {
        assert_eq!(
            sanitized_url("https://h/p?resource=x&api-version=1&b=2"),
            "https://h/p?api-version=1&b=REDACTED&resource=REDACTED"
        );
        assert_eq!(sanitized_url("https://h/p"), "https://h/p");
    }

    #[test]
    fn headers_are_redacted_and_sorted() {
        let mut s = String::new();
        header_lines(
            &mut s,
            &[
                ("User-Agent".into(), "ua".into()),
                ("Client-Request-Id".into(), "x".into()),
            ],
        );
        assert_eq!(s, "   Client-Request-Id: REDACTED\n   User-Agent: ua\n");
    }
}
