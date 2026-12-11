//! clickhouse-go v2.51.0's `debug=true` logger: `newStdoutDebugLogger`, a Go 1.27.3
//! `log/slog` `TextHandler` on `os.Stdout` at level DEBUG (`logger.go`), with the attributes
//! `With` adds (`prepareConnLogger`, the std driver's `component`, `conn_num`, `addr`).
//!
//! A line is `time=<RFC 3339 local time, milliseconds> level=<LEVEL> msg=<msg> k=v ...`;
//! strings are written as `strconv.Quote` when `needsQuoting` says so. Lines are written as
//! Go writes them, one `os.Stdout.Write` per record (`gostdio`), while the driver works, so
//! they come before tbls' own output.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// An attribute value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Val {
    Str(String),
    Int(i64),
    Uint(u64),
}

impl From<&str> for Val {
    fn from(s: &str) -> Val {
        Val::Str(s.to_string())
    }
}

impl From<String> for Val {
    fn from(s: String) -> Val {
        Val::Str(s)
    }
}

impl From<&String> for Val {
    fn from(s: &String) -> Val {
        Val::Str(s.clone())
    }
}

impl From<i64> for Val {
    fn from(v: i64) -> Val {
        Val::Int(v)
    }
}

impl From<usize> for Val {
    fn from(v: usize) -> Val {
        Val::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}

impl From<u64> for Val {
    fn from(v: u64) -> Val {
        Val::Uint(v)
    }
}

/// Where lines go: Go's `os.Stdout`, or a buffer (tests).
#[derive(Debug, Clone)]
pub(crate) enum Sink {
    Stdout,
    #[allow(dead_code)]
    Capture(Arc<Mutex<Vec<u8>>>),
}

/// A `*slog.Logger`: off (`newNoopLogger`) or the stdout text logger with its `With`
/// attributes.
#[derive(Debug, Clone)]
pub(crate) struct Logger {
    sink: Option<Sink>,
    attrs: Vec<(String, Val)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    Debug,
    Warn,
    Error,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

impl Logger {
    /// `Options.logger()`: the stdout logger with `debug=true`, otherwise the no-op one.
    pub(crate) fn new(debug: bool) -> Logger {
        Logger {
            sink: debug.then_some(Sink::Stdout),
            attrs: Vec::new(),
        }
    }

    /// A logger writing to a buffer (tests).
    #[cfg(test)]
    pub(crate) fn capture() -> (Logger, Arc<Mutex<Vec<u8>>>) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        (
            Logger {
                sink: Some(Sink::Capture(buf.clone())),
                attrs: Vec::new(),
            },
            buf,
        )
    }

    /// `logger.With(attrs...)`.
    pub(crate) fn with(&self, attrs: &[(&str, Val)]) -> Logger {
        let mut l = self.clone();
        l.attrs
            .extend(attrs.iter().map(|(k, v)| (k.to_string(), v.clone())));
        l
    }

    pub(crate) fn debug(&self, msg: &str, attrs: &[(&str, Val)]) {
        self.log(Level::Debug, msg, attrs);
    }

    pub(crate) fn warn(&self, msg: &str, attrs: &[(&str, Val)]) {
        self.log(Level::Warn, msg, attrs);
    }

    pub(crate) fn error(&self, msg: &str, attrs: &[(&str, Val)]) {
        self.log(Level::Error, msg, attrs);
    }

    fn log(&self, level: Level, msg: &str, attrs: &[(&str, Val)]) {
        let Some(sink) = &self.sink else {
            return;
        };
        let line = format_line(&now_rfc3339_millis(), level, msg, &self.attrs, attrs);
        match sink {
            Sink::Stdout => gostdio::print(gostdio::Stream::Stdout, line.as_bytes()),
            Sink::Capture(b) => {
                if let Ok(mut g) = b.lock() {
                    g.extend_from_slice(line.as_bytes());
                }
            }
        }
    }
}

/// One `TextHandler` record.
pub(crate) fn format_line(
    time: &str,
    level: Level,
    msg: &str,
    with: &[(String, Val)],
    attrs: &[(&str, Val)],
) -> String {
    let mut s = String::with_capacity(96);
    s.push_str("time=");
    s.push_str(time);
    s.push_str(" level=");
    s.push_str(level.name());
    s.push_str(" msg=");
    push_string(&mut s, msg);
    for (k, v) in with
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .chain(attrs.iter().map(|(k, v)| (*k, v)))
    {
        s.push(' ');
        push_string(&mut s, k);
        s.push('=');
        match v {
            Val::Str(t) => push_string(&mut s, t),
            Val::Int(n) => s.push_str(&n.to_string()),
            Val::Uint(n) => s.push_str(&n.to_string()),
        }
    }
    s.push('\n');
    s
}

/// `appendString`: quoted when `needsQuoting`.
fn push_string(out: &mut String, s: &str) {
    if needs_quoting(s) {
        out.push_str(&gojson::quote::quote_bytes_str(s.as_bytes()));
    } else {
        out.push_str(s);
    }
}

/// slog's `needsQuoting`: empty, a space, `=`, `"`, an ASCII byte outside JSON's safe set
/// (control characters; a backslash is fine), or a rune that is invalid, white space or not
/// printable.
fn needs_quoting(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    for c in s.chars() {
        if c.is_ascii() {
            let b = c as u8;
            let safe = (0x20..0x7f).contains(&b) && b != b'"';
            if b != b'\\' && (b == b' ' || b == b'=' || !safe) {
                return true;
            }
            continue;
        }
        if c == char::REPLACEMENT_CHARACTER || c.is_whitespace() || !gojson::quote::is_print_rune(c)
        {
            return true;
        }
    }
    false
}

/// `appendRFC3339Millis` of `time.Now()` in Go's `time.Local`.
fn now_rfc3339_millis() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
    let off = gohttp::gotime::local_offset_at(secs).unwrap_or(0);
    rfc3339_millis(secs, d.subsec_millis(), off)
}

/// `2006-01-02T15:04:05.000Z07:00` for unix seconds, milliseconds and a UTC offset.
pub(crate) fn rfc3339_millis(secs: i64, millis: u32, off: i32) -> String {
    let local = secs + i64::from(off);
    let days = local.div_euclid(86_400);
    let sod = local.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let mut s = format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    );
    if off == 0 {
        s.push('Z');
    } else {
        let sign = if off < 0 { '-' } else { '+' };
        let a = off.unsigned_abs() / 60;
        s.push_str(&format!("{sign}{:02}:{:02}", a / 60, a % 60));
    }
    s
}

/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_like_go() {
        // From Go 1.27.3 ./tbls with debug=true (clickhouse-go v2.51.0).
        let with = vec![
            ("conn_id".to_string(), Val::Int(1)),
            ("remote_addr".to_string(), Val::from("127.0.0.1:9000")),
            ("protocol".to_string(), Val::from("native")),
        ];
        assert_eq!(
            format_line(
                "2026-12-11T09:25:46.241Z",
                Level::Debug,
                "handshake: sending client hello",
                &with,
                &[
                    ("protocol_version", Val::Int(54460)),
                    (
                        "client_name",
                        Val::from("clickhouse-go/2.51.0 (database/sql; lv:go/1.27.3; os:linux)")
                    )
                ]
            ),
            "time=2026-12-11T09:25:46.241Z level=DEBUG msg=\"handshake: sending client hello\" conn_id=1 remote_addr=127.0.0.1:9000 protocol=native protocol_version=54460 client_name=\"clickhouse-go/2.51.0 (database/sql; lv:go/1.27.3; os:linux)\"\n"
        );
        assert_eq!(
            format_line(
                "t",
                Level::Debug,
                "sending query",
                &with,
                &[
                    ("compression", Val::from("none")),
                    (
                        "query",
                        Val::from("\nSELECT\n    uuid\nWHERE database = 'testdb'\n")
                    )
                ]
            ),
            "time=t level=DEBUG msg=\"sending query\" conn_id=1 remote_addr=127.0.0.1:9000 protocol=native compression=none query=\"\\nSELECT\\n    uuid\\nWHERE database = 'testdb'\\n\"\n"
        );
        assert_eq!(
            format_line(
                "t",
                Level::Warn,
                "x",
                &[],
                &[
                    ("a", Val::from("")),
                    ("b", Val::from("a\\b")),
                    ("c", Val::from("é")),
                    ("d", Val::from("\u{a0}"))
                ]
            ),
            "time=t level=WARN msg=x a=\"\" b=a\\b c=é d=\"\\u00a0\"\n"
        );
    }

    #[test]
    fn with_adds_attributes_in_order() {
        let (l, buf) = Logger::capture();
        let l = l.with(&[("component", Val::from("std-driver"))]);
        l.error(
            "connection error",
            &[("addr", Val::from("h:1")), ("conn_id", Val::from(1usize))],
        );
        Logger::new(false).debug("not written", &[]);
        let out = String::from_utf8(buf.lock().map(|b| b.clone()).unwrap_or_default())
            .unwrap_or_default();
        let (_, rest) = out.split_once(' ').unwrap_or_default();
        assert_eq!(
            rest,
            "level=ERROR msg=\"connection error\" component=std-driver addr=h:1 conn_id=1\n"
        );
    }

    #[test]
    fn times_like_go() {
        assert_eq!(
            rfc3339_millis(1_796_981_146, 241, 0),
            "2026-12-11T09:25:46.241Z"
        );
        assert_eq!(
            rfc3339_millis(1_796_981_146, 5, 9 * 3600),
            "2026-12-11T18:25:46.005+09:00"
        );
        assert_eq!(
            rfc3339_millis(1_796_981_146, 0, -(3 * 3600 + 1800)),
            "2026-12-11T05:55:46.000-03:30"
        );
    }
}
