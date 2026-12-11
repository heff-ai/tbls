//! `DATABRICKS_LOG_LEVEL`: databricks-sql-go v1.19.0's logger (`logger/logger.go`, a
//! `rs/zerolog` v1.35.1 logger on stderr, user-configurable logging kept per ADR-019).
//!
//! Its package `init` runs in every tbls process, whatever the command: with the variable
//! set, an unknown value logs `{"level":"error",...,"message":"log level <v> not
//! recognized"}` and a level at or below `info` logs `setting log level to <level>`, both as
//! JSON with the local RFC 3339 time ([`init_lines`]; the front door writes them before
//! anything else, through `goslog::prelude`). When stdout is a terminal (not on Windows)
//! zerolog's `ConsoleWriter` is used instead (`3:04PM INF message key=value`, ANSI colours
//! unless `NO_COLOR` is set): [`console_line`], [`init_lines_for`].
//!
//! The driver's own events go through [`log`]. In tbls they are never written: tbls'
//! `drivers/databricks` package `init` calls `zerolog.SetGlobalLevel(zerolog.Disabled)`
//! right after databricks-sql-go's logger `init` has written its lines, which silences
//! every later event whatever `DATABRICKS_LOG_LEVEL` says ([`GLOBAL_DISABLED`]). The events
//! are kept at their Go call sites, in the same two formats, so that a caller that does not
//! disable zerolog (tests through [`capture`]) sees them. Credentials never appear in them.

/// zerolog's levels (`Level` is an `int8`).
pub const TRACE: i32 = -1;
pub const DEBUG: i32 = 0;
pub const INFO: i32 = 1;
pub const WARN: i32 = 2;
pub const ERROR: i32 = 3;

/// `zerolog.ParseLevel`: the level, or None when Go reports an error.
fn parse_level(v: &[u8]) -> Option<i32> {
    let s = std::str::from_utf8(v).ok();
    let named = [
        ("trace", TRACE),
        ("debug", 0),
        ("info", INFO),
        ("warn", 2),
        ("error", 3),
        ("fatal", 4),
        ("panic", 5),
        ("disabled", 7),
        ("", 6),
    ];
    if let Some(s) = s {
        // strings.EqualFold against ASCII names: only the Kelvin sign folds to an ASCII
        // letter (k), which no name contains.
        if let Some((_, l)) = named.iter().find(|(n, _)| s.eq_ignore_ascii_case(n)) {
            return Some(*l);
        }
        // strconv.Atoi, then the int8 bounds.
        let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            return match s.parse::<i64>() {
                Ok(i) if (-128..=127).contains(&i) => Some(i as i32),
                _ => None,
            };
        }
    }
    None
}

/// `Level.String()`.
fn level_name(l: i32) -> String {
    match l {
        TRACE => "trace".into(),
        0 => "debug".into(),
        INFO => "info".into(),
        2 => "warn".into(),
        3 => "error".into(),
        4 => "fatal".into(),
        5 => "panic".into(),
        7 => "disabled".into(),
        6 => String::new(),
        n => n.to_string(),
    }
}

/// The JSON lines the package `init` writes for the value of `DATABRICKS_LOG_LEVEL`
/// (`None` or empty: none). `time` is `time.Now().Format(time.RFC3339)` in the local zone.
pub fn init_lines(value: Option<&[u8]>, time: &str) -> Vec<u8> {
    let Some(v) = value.filter(|v| !v.is_empty()) else {
        return Vec::new();
    };
    match parse_level(v) {
        None => {
            let mut msg = b"log level ".to_vec();
            msg.extend_from_slice(v);
            msg.extend_from_slice(b" not recognized");
            goslog::zerolog::line("error", time, &msg).into_bytes()
        }
        // Logger.Info() is written when the level lets info through.
        Some(l) if l <= INFO => goslog::zerolog::line(
            "info",
            time,
            format!("setting log level to {}", level_name(l)).as_bytes(),
        )
        .into_bytes(),
        Some(_) => Vec::new(),
    }
}

/// Whether the driver logs its info or debug events at this `DATABRICKS_LOG_LEVEL`.
pub fn verbose(value: Option<&[u8]>) -> bool {
    value
        .filter(|v| !v.is_empty())
        .and_then(parse_level)
        .is_some_and(|l| l <= INFO)
}

/// The logger's level for a value of `DATABRICKS_LOG_LEVEL` (warn when unset, empty or
/// not recognized, as the package `init` leaves it).
pub fn level_of(value: Option<&[u8]>) -> i32 {
    value
        .filter(|v| !v.is_empty())
        .and_then(parse_level)
        .unwrap_or(WARN)
}

/// [`init_lines`] in the format the process uses: zerolog's `ConsoleWriter` when `console`
/// (stdout is a terminal, not Windows), JSON otherwise. `secs` is the event time.
pub fn init_lines_for(value: Option<&[u8]>, secs: i64, console: bool) -> Vec<u8> {
    let Some(v) = value.filter(|v| !v.is_empty()) else {
        return Vec::new();
    };
    let (level, msg) = match parse_level(v) {
        None => {
            let mut msg = b"log level ".to_vec();
            msg.extend_from_slice(v);
            msg.extend_from_slice(b" not recognized");
            ("error", msg)
        }
        Some(l) if l <= INFO => (
            "info",
            format!("setting log level to {}", level_name(l)).into_bytes(),
        ),
        Some(_) => return Vec::new(),
    };
    if console {
        console_line(level, &[], secs, &msg, no_color()).into_bytes()
    } else {
        goslog::zerolog::line(level, &rfc3339_local(secs), &msg).into_bytes()
    }
}

/// A field value of an event: a string (escaped and quoted) or a JSON number/literal
/// written as is (`Dur`, `Int`).
#[derive(Debug, Clone, PartialEq)]
pub enum Fv {
    Str(String),
    Raw(String),
}

/// `time.Now().Format(time.RFC3339)` in Go's `time.Local` (UTC when the zone cannot be
/// read, as Go falls back).
pub fn rfc3339_local(secs: i64) -> String {
    gohttp::gotime::format_local_rfc3339(secs).unwrap_or_else(|_| {
        let days = secs.div_euclid(86_400);
        let rem = secs.rem_euclid(86_400);
        let (y, m, d) = civil(days);
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            rem / 3600,
            rem % 3600 / 60,
            rem % 60
        )
    })
}

fn civil(z: i64) -> (i64, i64, i64) {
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

/// `time.Kitchen` (`3:04PM`) of unix seconds in `time.Local`.
fn kitchen_local(secs: i64) -> String {
    let off = gohttp::gotime::local_offset_at(secs).unwrap_or(0);
    let t = (secs + i64::from(off)).rem_euclid(86_400);
    let (h, m) = (t / 3600, t % 3600 / 60);
    let h12 = match h % 12 {
        0 => 12,
        x => x,
    };
    format!("{h12}:{m:02}{}", if h < 12 { "AM" } else { "PM" })
}

/// zerolog's `colorize` (`NO_COLOR` disables).
fn colorize(s: &str, c: u8, no_color: bool) -> String {
    if no_color || c == 0 {
        return s.to_string();
    }
    format!("\x1b[{c}m{s}\x1b[0m")
}

/// Whether `NO_COLOR` is set to a non-empty value.
pub fn no_color() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
}

/// zerolog's `needsQuote`.
fn needs_quote(s: &str) -> bool {
    s.bytes()
        .any(|b| !(0x20..=0x7e).contains(&b) || b == b' ' || b == b'\\' || b == b'"')
}

/// One line of zerolog's default `ConsoleWriter`: `<3:04PM> <LVL> <message> <k=v ...>`.
pub fn console_line(
    level: &str,
    fields: &[(&str, Fv)],
    secs: i64,
    msg: &[u8],
    no_color: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(colorize(&kitchen_local(secs), 90, no_color));
    let (short, color) = match level {
        "trace" => ("TRC", 34),
        "debug" => ("DBG", 0),
        "info" => ("INF", 32),
        "warn" => ("WRN", 33),
        "error" => ("ERR", 31),
        "fatal" => ("FTL", 31),
        "panic" => ("PNC", 31),
        _ => ("???", 0),
    };
    parts.push(colorize(short, color, no_color));
    let msg = String::from_utf8_lossy(msg);
    if !msg.is_empty() {
        if matches!(level, "info" | "warn" | "error" | "fatal" | "panic") {
            parts.push(colorize(&msg, 1, no_color));
        } else {
            parts.push(msg.into_owned());
        }
    }
    let mut out = parts.join(" ");
    // Fields sorted by name ("error" first), JSON re-decoded: strings quoted when needed.
    let mut fs: Vec<&(&str, Fv)> = fields.iter().collect();
    fs.sort_by(|a, b| a.0.cmp(b.0));
    if let Some(i) = fs.iter().position(|f| f.0 == "error") {
        let e = fs.remove(i);
        fs.insert(0, e);
    }
    if !fs.is_empty() {
        out.push(' ');
    }
    let n = fs.len();
    for (i, (k, v)) in fs.into_iter().enumerate() {
        out.push_str(&colorize(&format!("{k}="), 36, no_color));
        let val = match v {
            Fv::Str(s) if needs_quote(s) => crate::goutil::go_quote(s),
            Fv::Str(s) => s.clone(),
            Fv::Raw(r) => r.clone(),
        };
        if *k == "error" {
            out.push_str(&colorize(&colorize(&val, 1, no_color), 31, no_color));
        } else {
            out.push_str(&val);
        }
        if i + 1 < n {
            out.push(' ');
        }
    }
    out.push('\n');
    out
}

/// One JSON line as `zerolog.New(w).With().Timestamp()` writes it: level, the fields in
/// order, time, message.
pub fn json_line(level: &str, fields: &[(&str, Fv)], time: &str, msg: &[u8]) -> String {
    use goslog::zerolog::escape_into;
    let mut out = String::from("{\"level\":\"");
    escape_into(&mut out, level.as_bytes());
    out.push('"');
    for (k, v) in fields {
        out.push_str(",\"");
        escape_into(&mut out, k.as_bytes());
        out.push_str("\":");
        match v {
            Fv::Str(s) => {
                out.push('"');
                escape_into(&mut out, s.as_bytes());
                out.push('"');
            }
            Fv::Raw(r) => out.push_str(r),
        }
    }
    out.push_str(",\"time\":\"");
    escape_into(&mut out, time.as_bytes());
    out.push('"');
    if !msg.is_empty() {
        out.push_str(",\"message\":\"");
        escape_into(&mut out, msg);
        out.push('"');
    }
    out.push_str("}\n");
    out
}

/// `zerolog.SetGlobalLevel(zerolog.Disabled)` of tbls' `drivers/databricks` `init`.
pub const GLOBAL_DISABLED: bool = true;

/// The process-wide driver logger (`logger.Logger`).
struct State {
    /// zerolog's global level is `Disabled` (tbls); tests capture with it off.
    disabled: bool,
    level: i32,
    console: bool,
    /// Tests: lines are collected instead of written.
    capture: Option<Vec<u8>>,
    /// Unix seconds for tests (None: the clock).
    fixed_time: Option<i64>,
}

static STATE: std::sync::Mutex<State> = std::sync::Mutex::new(State {
    disabled: GLOBAL_DISABLED,
    level: WARN,
    console: false,
    capture: None,
    fixed_time: None,
});

fn state() -> std::sync::MutexGuard<'static, State> {
    match STATE.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

/// Sets the level from `DATABRICKS_LOG_LEVEL` (the package `init`) and the output format
/// (console when stdout is a terminal, not on Windows).
pub fn configure(value: Option<&[u8]>) {
    use std::io::IsTerminal;
    let mut s = state();
    s.level = level_of(value);
    s.console = !cfg!(windows) && std::io::stdout().is_terminal();
}

/// Tests: collect the lines (and use a fixed time) instead of writing them.
pub fn capture(level: i32, time: i64) {
    let mut s = state();
    s.disabled = false;
    s.level = level;
    s.console = false;
    s.capture = Some(Vec::new());
    s.fixed_time = Some(time);
}

/// Whether lines are being collected (tests).
pub fn is_captured() -> bool {
    state().capture.is_some()
}

/// Tests: the collected lines (and stop collecting).
pub fn take_captured() -> Vec<u8> {
    let mut s = state();
    s.fixed_time = None;
    s.disabled = GLOBAL_DISABLED;
    s.capture.take().unwrap_or_default()
}

/// Whether events at `level` are written.
pub fn enabled(level: i32) -> bool {
    let s = state();
    !s.disabled && level >= s.level
}

/// Writes one event (when the level lets it through).
pub fn log(level: i32, fields: &[(&str, Fv)], msg: &str) {
    let mut s = state();
    if s.disabled || level < s.level {
        return;
    }
    let secs = s.fixed_time.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    });
    let name = level_name(level);
    let line = if s.console {
        console_line(&name, fields, secs, msg.as_bytes(), no_color())
    } else {
        json_line(&name, fields, &rfc3339_local(secs), msg.as_bytes())
    };
    if let Some(c) = s.capture.as_mut() {
        c.extend_from_slice(line.as_bytes());
        return;
    }
    drop(s);
    goslog::prelude::flush();
    gostdio::print(gostdio::Stream::Stderr, line.as_bytes());
}

/// The ids of the connection and query being worked on (`LoggerAndContext`'s context).
static CTX: std::sync::Mutex<(String, String)> =
    std::sync::Mutex::new((String::new(), String::new()));

/// Sets the connection id (`client.SprintGuid` of the session) and query id of the events
/// that follow.
pub fn set_ctx(conn_id: &str, query_id: &str) {
    let mut c = match CTX.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    *c = (conn_id.to_string(), query_id.to_string());
}

/// An event of a `logger.WithContext(connId, corrId, queryId)` logger: those fields first,
/// then `extra`.
pub fn log_ctx(level: i32, extra: &[(&str, Fv)], msg: &str) {
    if !enabled(level) {
        return;
    }
    let (conn, query) = match CTX.lock() {
        Ok(g) => g.clone(),
        Err(p) => p.into_inner().clone(),
    };
    let mut fields: Vec<(&str, Fv)> = ctx_fields(&conn, &query).to_vec();
    fields.extend(extra.iter().cloned());
    log(level, &fields, msg);
}

/// `client.SprintGuid`: `%x-%x-%x-%x-%x` of a 16-byte GUID, else `%x` (with a warning).
pub fn sprint_guid(b: &[u8]) -> String {
    let hex = |x: &[u8]| x.iter().map(|b| format!("{b:02x}")).collect::<String>();
    if b.len() == 16 {
        return format!(
            "{}-{}-{}-{}-{}",
            hex(&b[0..4]),
            hex(&b[4..6]),
            hex(&b[6..8]),
            hex(&b[8..10]),
            hex(&b[10..16])
        );
    }
    log(WARN, &[], &format!("GUID not valid: {}", hex(b)));
    hex(b)
}

/// `logger.WithContext(connId, corrId, queryId)` fields.
pub fn ctx_fields(conn_id: &str, query_id: &str) -> [(&'static str, Fv); 3] {
    [
        ("connId", Fv::Str(conn_id.to_string())),
        ("corrId", Fv::Str(String::new())),
        ("queryId", Fv::Str(query_id.to_string())),
    ]
}

/// Go's `time.Duration` as zerolog's `Dur` writes it (float milliseconds).
pub fn dur_ms(d: std::time::Duration) -> Fv {
    let ms = d.as_secs_f64() * 1000.0;
    Fv::Raw(goslog::any::format_float(ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let l =
            |v: &str| String::from_utf8(init_lines(Some(v.as_bytes()), "T")).unwrap_or_default();
        assert_eq!(
            l("info"),
            "{\"level\":\"info\",\"time\":\"T\",\"message\":\"setting log level to info\"}\n"
        );
        assert_eq!(
            l("TRACE"),
            "{\"level\":\"info\",\"time\":\"T\",\"message\":\"setting log level to trace\"}\n"
        );
        assert_eq!(
            l("-5"),
            "{\"level\":\"info\",\"time\":\"T\",\"message\":\"setting log level to -5\"}\n"
        );
        assert_eq!(
            l("bogus"),
            "{\"level\":\"error\",\"time\":\"T\",\"message\":\"log level bogus not recognized\"}\n"
        );
        assert_eq!(
            l("200"),
            "{\"level\":\"error\",\"time\":\"T\",\"message\":\"log level 200 not recognized\"}\n"
        );
        assert_eq!(l("warn"), "");
        assert_eq!(l("6"), "");
        assert_eq!(l(""), "");
        assert!(verbose(Some(b"Debug")));
        assert!(!verbose(Some(b"error")));
    }
}
