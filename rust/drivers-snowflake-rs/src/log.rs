//! gosnowflake's default logger as tbls runs it: level `error`, Go's `log/slog` text
//! handler on stderr with `AddSource`, secret masking (`internal/logger`), RFC 3339 nano
//! timestamps in the local time zone.

use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;

/// `ERROR` lines are the only ones tbls' default level (`error`) prints, unless
/// `GITHUB_ACTIONS` is set (level `fatal`: nothing), or the DSN's `tracing` set the global
/// level since (see [`set_tracing_level`]).
fn enabled() -> bool {
    match TRACING.load(std::sync::atomic::Ordering::Relaxed) {
        TRACING_ERROR => true,
        TRACING_OFF => false,
        _ => std::env::var_os("GITHUB_ACTIONS").is_none_or(|v| v.is_empty()),
    }
}

const TRACING_UNSET: u8 = 0;
const TRACING_ERROR: u8 = 1;
const TRACING_OFF: u8 = 2;
/// The level `logger.SetLogLevel(config.Tracing)` left on gosnowflake's global logger (it
/// outlives the connection, as in Go).
static TRACING: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(TRACING_UNSET);

/// What a DSN's `tracing` does to the global logger (`rawLogger.SetLogLevel`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tracing {
    /// `ERROR`: the default lines, also under `GITHUB_ACTIONS`.
    Error,
    /// `FATAL` / `OFF`: no line on the reproduced paths.
    Off,
    /// `TRACE` / `DEBUG` / `INFO` / `WARN`: gosnowflake's other lines (not reproduced).
    Verbose,
    /// `sflog.ParseLevel` fails: the error `OpenWithConfig` returns.
    Unknown(String),
}

/// `sflog.ParseLevel(strings.ToUpper(level))` (Go's per-rune simple upper case mapping).
pub fn parse_tracing(level: &str) -> Tracing {
    let upper: String = level
        .chars()
        .map(|c| {
            let mut u = c.to_uppercase();
            match (u.next(), u.next()) {
                (Some(x), None) => x,
                _ => c,
            }
        })
        .collect();
    match upper.as_str() {
        "ERROR" => Tracing::Error,
        "FATAL" | "OFF" => Tracing::Off,
        "TRACE" | "DEBUG" | "INFO" | "WARN" => Tracing::Verbose,
        _ => Tracing::Unknown(format!(
            "error while setting log level. unknown log level: {upper}"
        )),
    }
}

/// Applies a supported `tracing` level process-wide.
pub fn set_tracing_level(t: &Tracing) {
    let v = match t {
        Tracing::Error => TRACING_ERROR,
        Tracing::Off => TRACING_OFF,
        _ => return,
    };
    TRACING.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// Where log lines go: stderr (as gosnowflake), or a buffer (tests).
#[derive(Clone, Default)]
pub struct Logger {
    sink: Option<Arc<Mutex<Vec<String>>>>,
}

impl Logger {
    /// gosnowflake's default: stderr.
    pub fn stderr() -> Self {
        Logger { sink: None }
    }

    /// Collect lines in memory.
    pub fn capture() -> (Self, Arc<Mutex<Vec<String>>>) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        (
            Logger {
                sink: Some(Arc::clone(&buf)),
            },
            buf,
        )
    }

    /// Log one `ERROR` line as `logger.WithContext(ctx).Errorf(...)` at `source`
    /// (`file.go:line`), with `LOG_SESSION_ID` when the context carries one.
    /// A capturing logger records every line the `error` level lets through, whatever
    /// `GITHUB_ACTIONS` says (that switch is applied to stderr only).
    pub fn error(&self, source: &str, msg: &str, session_id: Option<i64>) {
        if self.sink.is_none() && !enabled() {
            return;
        }
        let line = format_line(&now_rfc3339_nano(), source, msg, session_id);
        match &self.sink {
            Some(b) => match b.lock() {
                Ok(mut v) => v.push(line),
                Err(p) => p.into_inner().push(line),
            },
            None => {
                goslog::prelude::flush();
                let mut e = std::io::stderr().lock();
                let _ = e.write_all(line.as_bytes());
            }
        }
    }
}

/// The text handler's line.
pub fn format_line(time: &str, source: &str, msg: &str, session_id: Option<i64>) -> String {
    let mut out = format!(
        "time={} level=ERROR source={} msg={}",
        quote_if_needed(time),
        quote_if_needed(source),
        quote_if_needed(&mask_secrets(msg))
    );
    if let Some(id) = session_id {
        out.push_str(" LOG_SESSION_ID=");
        out.push_str(&quote_if_needed(&mask_secrets(&id.to_string())));
    }
    out.push('\n');
    out
}

/// slog's `needsQuoting` + `strconv.Quote`.
pub fn quote_if_needed(s: &str) -> String {
    let needs = s.is_empty()
        || s.chars().any(|c| {
            if c.is_ascii() {
                c != '\\' && (c == ' ' || c == '=' || c == '"' || c.is_ascii_control())
            } else {
                c.is_whitespace() || c == '\u{fffd}' || !is_print_non_ascii(c)
            }
        });
    if !needs {
        return s.to_string();
    }
    datasource_rs::goquote::go_quote(s).unwrap_or_else(|_| format!("{s:?}"))
}

/// A conservative `unicode.IsPrint` for non-ASCII runes: letters, marks, numbers,
/// punctuation and symbols of the common blocks print; other runes are treated as
/// non-printable (quoted).
fn is_print_non_ascii(c: char) -> bool {
    !c.is_control() && !matches!(c as u32, 0xad | 0x2028 | 0x2029 | 0xfeff | 0xe000..=0xf8ff)
}

fn patterns() -> &'static Vec<(Regex, &'static str)> {
    static P: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    P.get_or_init(|| {
        // internal/logger/secret_detector.go, in order (RE2's `\s` is ASCII: spelled out).
        let raw: [(&str, &str); 13] = [
            (
                r"(?i)(x-amz-server-side-encryption-customer-key)((?:[\t\n\f\r ]*,?[\t\n\f\r ]*value)?[\t\n\f\r ]*[:=][\t\n\f\r ]*)([a-z0-9+/]{16,}={0,2})",
                "${1}${2}****",
            ),
            (
                r"(?i)(x-amz-credential|x-amz-security-token)=([a-z0-9%/+=._-]{8,})",
                "${1}=****",
            ),
            (
                r"(?i)(aws_key_id|aws_secret_key|access_key_id|secret_access_key)[\t\n\f\r ]*=[\t\n\f\r ]*'([^']+)'",
                "$1=****$2",
            ),
            (
                r#"(?i)(accessToken|tempToken|keySecret)"[\t\n\f\r ]*:[\t\n\f\r ]*"([a-z0-9/+]{32,}={0,2})""#,
                "${1}XXXX$2",
            ),
            (
                r"(?i)(sig|signature|AWSAccessKeyId|password|passcode)=(?P<secret>[a-z0-9%/+]{16,})",
                "${1}=****",
            ),
            (
                r"(?im)-----BEGIN PRIVATE KEY-----\\n([a-z0-9/+=\\n]{32,})\\n-----END PRIVATE KEY-----",
                "-----BEGIN PRIVATE KEY-----\\\\\\\\nXXXX\\\\\\\\n-----END PRIVATE KEY-----",
            ),
            (
                r#"(?i)"privateKeyData": "([a-z0-9/+=\\n]{10,})""#,
                r#""privateKeyData": "XXXX""#,
            ),
            (r"(?i)privateKey=([A-Za-z0-9/+=_%-]+)(&|$|[\t\n\f\r ])", "privateKey=****$2"),
            (
                r#"(?i)(token|assertion content)(['"[\t\n\f\r ]:=]+)([a-z0-9=/_\-\+:]{8,})"#,
                "$1${2}****",
            ),
            (
                r##"(?i)(password|pwd)(['"[\t\n\f\r ]:=]+)([a-z0-9!"#\$%&\\'\(\)\*\+,\-\./:;<=>\?@\[\]\^_\{\|\}~]{8,})"##,
                "$1${2}****",
            ),
            (r"([^/:]+):([^@/:]{3,})@", "$1:****@"),
            (
                r##"(?i)(clientSecret)(['"[\t\n\f\r ]:= ]+)([a-z0-9!"#\$%&\\'\(\)\*\+,\-\./:;<=>\?@\[\]\^_\{\|\}~]+)"##,
                "$1${2}****",
            ),
            (
                r"(?i)(jwt|bearer)[[\t\n\f\r ]:=]*([a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)",
                "$1 ****",
            ),
        ];
        raw.iter()
            .filter_map(|(p, r)| Regex::new(p).ok().map(|re| (re, *r)))
            .collect()
    })
}

/// `MaskSecrets`.
pub fn mask_secrets(text: &str) -> String {
    let mut res = text.to_string();
    for (re, rep) in patterns() {
        res = re.replace_all(&res, *rep).into_owned();
    }
    res
}

/// `time.Now().Format(time.RFC3339Nano)` in the local zone.
pub fn now_rfc3339_nano() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs() as i64;
    let offset = crate::tz::local_offset(secs);
    format_rfc3339_nano(secs, d.subsec_nanos(), offset)
}

/// RFC 3339 with Go's nano formatting (trailing zeros of the fraction dropped) and `Z`
/// for a zero offset.
pub fn format_rfc3339_nano(unix: i64, nanos: u32, offset_secs: i64) -> String {
    let local = unix + offset_secs;
    let days = local.div_euclid(86_400);
    let sod = local.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let mut s = format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    );
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    if offset_secs == 0 {
        s.push('Z');
    } else {
        let sign = if offset_secs < 0 { '-' } else { '+' };
        let o = offset_secs.unsigned_abs();
        s.push_str(&format!("{sign}{:02}:{:02}", o / 3600, (o / 60) % 60));
    }
    s
}

/// Howard Hinnant's `civil_from_days`.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line() {
        assert_eq!(
            format_line(
                "2026-12-10T17:05:01.685827823Z",
                "restful.go:365",
                "failed to decode JSON. err: x",
                Some(101)
            ),
            "time=2026-12-10T17:05:01.685827823Z level=ERROR source=restful.go:365 msg=\"failed to decode JSON. err: x\" LOG_SESSION_ID=101\n"
        );
        assert_eq!(
            format_rfc3339_nano(0, 500_000_000, 0),
            "1970-01-01T00:00:00.5Z"
        );
        assert_eq!(
            format_rfc3339_nano(0, 0, 3600 * 9),
            "1970-01-01T09:00:00+09:00"
        );
    }

    #[test]
    fn masking() {
        assert_eq!(
            mask_secrets("Incorrect username or password was specified."),
            "Incorrect username or password was specified."
        );
        assert_eq!(
            mask_secrets("Snowflake Token=\"abcdefghij\""),
            "Snowflake Token=\"****\""
        );
    }
}
