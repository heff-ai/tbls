//! Small Go standard-library behaviors.

use std::time::Duration;

/// `strconv.Atoi` error text for `s` (`strconv.Atoi: parsing "s": invalid syntax` /
/// `value out of range`), or the value.
pub fn atoi(s: &str) -> Result<i64, String> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "strconv.Atoi: parsing {}: invalid syntax",
            go_quote(s)
        ));
    }
    let mut v: i128 = 0;
    for b in digits.bytes() {
        v = v * 10 + i128::from(b - b'0');
        if v > i128::from(i64::MAX) + 1 {
            break;
        }
    }
    if neg {
        v = -v;
    }
    i64::try_from(v)
        .map_err(|_| format!("strconv.Atoi: parsing {}: value out of range", go_quote(s)))
}

/// Go `strconv.Quote` for printable strings (`%q`). Non-printable characters use Go's
/// escapes for the ASCII control range; other non-printables fall back to `\u` escapes.
pub fn go_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\u{b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `strconv.ParseBool`.
pub fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// Go `time.Duration.String()` for whole milliseconds and up (used in log-free paths only
/// for tests).
pub fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Standard base64 (with padding).
pub fn base64_std(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(char::from(T[(n >> 18) as usize & 63]));
        out.push(char::from(T[(n >> 12) as usize & 63]));
        if chunk.len() > 1 {
            out.push(char::from(T[(n >> 6) as usize & 63]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(T[n as usize & 63]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Go `http.StatusText`.
pub fn status_text(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        413 => "Request Entity Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// `http.Request` method as `url.Error.Op` prints it (`Post`, `Get`).
pub fn url_error_op(method: &str) -> String {
    let lower = method.to_ascii_lowercase();
    let mut c = lower.chars();
    match c.next() {
        Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
        None => String::new(),
    }
}

/// `*url.Error` text: `Post "u": cause`.
pub fn url_error(method: &str, url: &str, cause: &str) -> String {
    format!("{} {}: {}", url_error_op(method), go_quote(url), cause)
}

/// `mime.ParseMediaType(v)` media type (lowercased), or None when it does not parse.
pub fn media_type(v: &str) -> Option<String> {
    let base = v.split(';').next().unwrap_or("").trim();
    if base.is_empty() {
        return None;
    }
    let ok = base
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~/".contains(&b));
    if !ok || base.matches('/').count() > 1 {
        return None;
    }
    Some(base.to_ascii_lowercase())
}

/// `log.LstdFlags` (`2006/01/02 15:04:05`) for unix seconds in Go's `time.Local`; UTC when
/// the local zone cannot be determined (the line is a diagnostic stamped with the wall clock).
pub fn log_stamp(secs: i64) -> String {
    if let Ok(s) = gohttp::gotime::format_local_rfc3339(secs)
        && let Some(d) = s.get(..19)
    {
        return d.replace('-', "/").replacen('T', " ", 1);
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}/{m:02}/{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The `*PathError` op of a failed Go `os.ReadFile`: `open` succeeds on a directory on Unix
/// and the read fails (`read <path>: is a directory`); every other failure is `open`.
pub fn read_file_op(e: &std::io::Error) -> &'static str {
    if cfg!(unix) && e.raw_os_error() == Some(21) {
        "read"
    } else {
        "open"
    }
}

/// Go's `time.Duration.String()` of a non-negative duration (`1.5s`, `250ms`, `2m3s`).
pub fn go_duration(d: Duration) -> String {
    let u = d.as_nanos();
    if u == 0 {
        return "0s".into();
    }
    // fmtFrac: the fraction of v / 10^prec, trailing zeros dropped.
    fn frac(v: u128, prec: u32) -> (String, u128) {
        let p = 10u128.pow(prec);
        let f = v % p;
        let s = if f == 0 {
            String::new()
        } else {
            let digits = format!("{f:0w$}", w = prec as usize);
            format!(".{}", digits.trim_end_matches('0'))
        };
        (s, v / p)
    }
    if u < 1_000_000_000 {
        let (prec, unit) = if u < 1_000 {
            (0, "ns")
        } else if u < 1_000_000 {
            (3, "µs")
        } else {
            (6, "ms")
        };
        let (f, w) = frac(u, prec);
        return format!("{w}{f}{unit}");
    }
    let (f, secs) = frac(u, 9);
    let s = secs % 60;
    let m = secs / 60;
    if m == 0 {
        return format!("{s}{f}s");
    }
    let h = m / 60;
    let m = m % 60;
    if h == 0 {
        return format!("{m}m{s}{f}s");
    }
    format!("{h}h{m}m{s}{f}s")
}

/// `http.ParseTime`: an HTTP date (`TimeFormat`, RFC 850 or ANSI C) as Unix nanoseconds.
pub fn http_parse_time(v: &str) -> Option<i128> {
    for layout in [
        &b"Mon, 02 Jan 2006 15:04:05 GMT"[..],
        b"Monday, 02-Jan-06 15:04:05 MST",
        b"Mon Jan _2 15:04:05 2006",
    ] {
        if let Ok(t) = tbls_expr::gotime::parse(layout, v.as_bytes()) {
            return Some(
                i128::from(t.unix()) * 1_000_000_000 + i128::from(t.unix_nano() % 1_000_000_000),
            );
        }
    }
    None
}
