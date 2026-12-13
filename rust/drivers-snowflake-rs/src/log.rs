//! gosnowflake's logger as tbls runs it (`internal/logger`): Go's `log/slog` text handler
//! with `AddSource`, RFC 3339 nano timestamps in the local time zone, secret masking of the
//! message and of the context values (`LOG_SESSION_ID`), the level filter
//! (`levelFilteringLogger`) and the global level (`driver.go` init: `error`, `fatal` under
//! `GITHUB_ACTIONS`; the DSN's `tracing` and easy logging change it for the rest of the
//! process). Lines go to stderr (through `gostdio`, Go's `os.Stderr` writes), or where easy
//! logging points the logger (stdout or `<log_path>/snowflake.log`).

use std::io::Write;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;

/// `sflog.Level` (the values are slog's).
pub const TRACE: i64 = -8;
pub const DEBUG: i64 = -4;
pub const INFO: i64 = 0;
pub const WARN: i64 = 4;
pub const ERROR: i64 = 8;
pub const FATAL: i64 = 12;
/// `sflog.LevelOff` (`math.MaxInt`).
pub const OFF: i64 = i64::MAX;

/// Where the text handler writes.
#[derive(Clone)]
pub enum Output {
    Stderr,
    Stdout,
    /// `<log_path>/snowflake.log`, opened `O_CREATE|O_APPEND|O_WRONLY` (easy logging).
    File(Arc<std::fs::File>),
}

/// One gosnowflake logger (`rawLogger` behind the masking and level-filtering wrappers),
/// and the easy-logging bookkeeping that lives next to the global logger in Go.
pub struct State {
    level: i64,
    enabled: bool,
    output: Output,
    /// `IsEasyLoggingLogger(GetLogger())`: always true here (tbls installs no custom logger).
    pub(crate) easy: crate::easylog::InitTrials,
}

impl State {
    fn new(level: i64) -> State {
        State {
            level,
            enabled: true,
            output: Output::Stderr,
            easy: Default::default(),
        }
    }
}

/// The global logger after gosnowflake's `init` (`driver.go`): `SetLogLevel("error")`, then
/// `SetLogLevel("fatal")` when `GITHUB_ACTIONS` is not empty.
static GLOBAL: LazyLock<Arc<Mutex<State>>> = LazyLock::new(|| {
    let ga = std::env::var_os("GITHUB_ACTIONS").is_some_and(|v| !v.is_empty());
    Arc::new(Mutex::new(State::new(if ga { FATAL } else { ERROR })))
});

/// What a DSN's `tracing` does to the global logger (`rawLogger.SetLogLevel`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tracing {
    Level(i64),
    /// `sflog.ParseLevel` fails: the error `OpenWithConfig` returns.
    Unknown(String),
}

/// `sflog.ParseLevel(strings.ToUpper(level))`.
pub fn parse_tracing(level: &str) -> Tracing {
    let upper = crate::gofmt::to_upper(level);
    match upper.as_str() {
        "TRACE" => Tracing::Level(TRACE),
        "DEBUG" => Tracing::Level(DEBUG),
        "INFO" => Tracing::Level(INFO),
        "WARN" => Tracing::Level(WARN),
        "ERROR" => Tracing::Level(ERROR),
        "FATAL" => Tracing::Level(FATAL),
        "OFF" => Tracing::Level(OFF),
        _ => Tracing::Unknown(format!(
            "error while setting log level. unknown log level: {upper}"
        )),
    }
}

/// slog's `Level.String()`.
pub fn level_name(l: i64) -> String {
    let (base, delta) = if l < INFO {
        ("DEBUG", l - DEBUG)
    } else if l < WARN {
        ("INFO", l)
    } else if l < ERROR {
        ("WARN", l - WARN)
    } else {
        ("ERROR", l.saturating_sub(ERROR))
    };
    if delta == 0 {
        base.to_string()
    } else {
        format!("{base}{delta:+}")
    }
}

/// Where log lines go: the global logger (gosnowflake's), or a private one that collects
/// its lines in memory (tests).
#[derive(Clone, Default)]
pub struct Logger {
    sink: Option<Arc<Mutex<Vec<String>>>>,
    local: Option<Arc<Mutex<State>>>,
}

fn lock(s: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    match s.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

impl Logger {
    /// gosnowflake's global logger.
    pub fn stderr() -> Self {
        Logger::default()
    }

    /// A private logger at level `error` (whatever `GITHUB_ACTIONS` says) that collects its
    /// lines in memory.
    pub fn capture() -> (Self, Arc<Mutex<Vec<String>>>) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        (
            Logger {
                sink: Some(Arc::clone(&buf)),
                local: Some(Arc::new(Mutex::new(State::new(ERROR)))),
            },
            buf,
        )
    }

    pub(crate) fn state(&self) -> Arc<Mutex<State>> {
        match &self.local {
            Some(s) => Arc::clone(s),
            None => Arc::clone(&GLOBAL),
        }
    }

    /// `logger.SetLogLevel(level)` (`rawLogger.SetLogLevel`).
    pub fn set_log_level(&self, level: &str) -> std::result::Result<(), String> {
        match parse_tracing(level) {
            Tracing::Unknown(e) => Err(e),
            Tracing::Level(l) => {
                let st = self.state();
                let mut s = lock(&st);
                s.level = l;
                s.enabled = l != OFF;
                Ok(())
            }
        }
    }

    /// Replaces the global logger with a new default one at `level` writing to `output`
    /// (`reconfigureEasyLogging`; the level was validated before).
    pub(crate) fn replace(&self, level: i64, output: Output) {
        let st = self.state();
        let mut s = lock(&st);
        s.level = level;
        s.enabled = level != OFF;
        s.output = output;
    }

    /// Whether a line at `level` is written (`levelFilteringLogger.shouldLog` and the raw
    /// logger's `enabled`).
    pub fn enabled(&self, level: i64) -> bool {
        let st = self.state();
        let s = lock(&st);
        s.enabled && level >= s.level
    }

    /// One line at `level` from `source` (`file.go:line`), with `LOG_SESSION_ID` when the
    /// context carries one.
    pub fn log(&self, level: i64, source: &str, msg: &str, session_id: Option<i64>) {
        let st = self.state();
        let s = lock(&st);
        if !s.enabled || level < s.level {
            return;
        }
        drop(s);
        let kept = COLLECTED.with(|c| match c.borrow_mut().as_mut() {
            Some(v) => {
                v.push(LogEvent {
                    level,
                    source: leak_source(source),
                    msg: msg.to_string(),
                    session_id,
                });
                true
            }
            None => false,
        });
        if kept {
            return;
        }
        let s = lock(&st);
        let line = format_record(&now_rfc3339_nano(), level, source, msg, session_id);
        if let Some(b) = &self.sink {
            match b.lock() {
                Ok(mut v) => v.push(line),
                Err(p) => p.into_inner().push(line),
            }
            return;
        }
        match &s.output {
            Output::Stderr => {
                goslog::prelude::flush();
                gostdio::print(
                    gostdio::Stream::Stderr,
                    &schema_rs::gostr::unescape(&line),
                );
            }
            Output::Stdout => {
                goslog::prelude::flush();
                gostdio::print(
                    gostdio::Stream::Stdout,
                    &schema_rs::gostr::unescape(&line),
                );
            }
            Output::File(f) => {
                // Go's bytes of the line (`gostr` escapes of DSN parts).
                let _ = (&**f).write_all(&schema_rs::gostr::unescape(&line));
            }
        }
    }

    pub fn trace(&self, source: &str, msg: &str, session_id: Option<i64>) {
        self.log(TRACE, source, msg, session_id);
    }
    pub fn debug(&self, source: &str, msg: &str, session_id: Option<i64>) {
        self.log(DEBUG, source, msg, session_id);
    }
    pub fn info(&self, source: &str, msg: &str, session_id: Option<i64>) {
        self.log(INFO, source, msg, session_id);
    }
    pub fn warn(&self, source: &str, msg: &str, session_id: Option<i64>) {
        self.log(WARN, source, msg, session_id);
    }
    pub fn error(&self, source: &str, msg: &str, session_id: Option<i64>) {
        self.log(ERROR, source, msg, session_id);
    }
}

impl std::fmt::Debug for Logger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Logger")
    }
}

/// One log line kept for later: Go writes it while `rows.Next` reads a row, which the port
/// reads ahead (see `conn::Rows`).
#[derive(Debug, Clone)]
pub struct LogEvent {
    pub level: i64,
    pub source: &'static str,
    pub msg: String,
    pub session_id: Option<i64>,
}

impl Logger {
    /// Writes a kept line now.
    pub fn emit(&self, e: &LogEvent) {
        self.log(e.level, e.source, &e.msg, e.session_id);
    }
}

/// The `'static` source of a kept line (sources are literals; interned otherwise).
fn leak_source(s: &str) -> &'static str {
    static SOURCES: LazyLock<Mutex<std::collections::BTreeSet<&'static str>>> =
        LazyLock::new(|| Mutex::new(std::collections::BTreeSet::new()));
    let mut set = match SOURCES.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(x) = set.get(s) {
        return x;
    }
    let x: &'static str = Box::leak(s.to_string().into_boxed_str());
    set.insert(x);
    x
}

thread_local! {
    /// Lines the value conversions (`convert`) log at debug level, collected while a
    /// [`collect`] scope runs on this thread.
    static COLLECTED: std::cell::RefCell<Option<Vec<LogEvent>>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` collecting the conversion log lines (`convert_debug`) instead of writing them.
pub fn collect<T>(on: bool, f: impl FnOnce() -> T) -> (T, Vec<LogEvent>) {
    if !on {
        return (f(), Vec::new());
    }
    let prev = COLLECTED.with(|c| c.replace(Some(Vec::new())));
    let r = f();
    let got = COLLECTED.with(|c| c.replace(prev)).unwrap_or_default();
    (r, got)
}

/// A debug line of the value conversions (`logger.Debugf` in converter.go, no context).
pub fn convert_debug(source: &'static str, msg: impl FnOnce() -> String) {
    COLLECTED.with(|c| {
        if let Some(v) = c.borrow_mut().as_mut() {
            v.push(LogEvent {
                level: DEBUG,
                source,
                msg: msg(),
                session_id: None,
            });
        }
    });
}

/// The global logger (gosnowflake's package-level `logger`), for code without a
/// [`Logger`] at hand.
pub fn global() -> Logger {
    Logger::default()
}

/// The text handler's line at `ERROR` (tests and callers that format lines).
pub fn format_line(time: &str, source: &str, msg: &str, session_id: Option<i64>) -> String {
    format_record(time, ERROR, source, msg, session_id)
}

/// The text handler's line.
pub fn format_record(
    time: &str,
    level: i64,
    source: &str,
    msg: &str,
    session_id: Option<i64>,
) -> String {
    let mut out = format!(
        "time={} level={} source={} msg={}",
        quote_if_needed(time),
        level_name(level),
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
    if schema_rs::gostr::has_escapes(s) {
        // Go's bytes that are not UTF-8: `utf8.RuneError` needs quoting.
        return gojsonc::quote::quote_bytes_str(&schema_rs::gostr::unescape(s));
    }
    let needs = s.is_empty()
        || s.chars().any(|c| {
            if c.is_ascii() {
                c != '\\' && (c == ' ' || c == '=' || c == '"' || (c as u32) < 0x20)
            } else {
                c.is_whitespace() || c == '\u{fffd}' || !gojsonc::quote::is_print_rune(c)
            }
        });
    if !needs {
        return s.to_string();
    }
    gojsonc::quote::quote_str(s)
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
