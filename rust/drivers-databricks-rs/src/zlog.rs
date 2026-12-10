//! `DATABRICKS_LOG_LEVEL`: databricks-sql-go v1.19.0's logger (`logger/logger.go`, a
//! `rs/zerolog` v1.35.1 logger on stderr, user-configurable logging kept per ADR-019).
//!
//! Its package `init` runs in every tbls process, whatever the command: with the variable
//! set, an unknown value logs `{"level":"error",...,"message":"log level <v> not
//! recognized"}` and a level at or below `info` logs `setting log level to <level>`, both as
//! JSON with the local RFC 3339 time ([`init_lines`]; the front door writes them before
//! anything else, through `goslog::prelude`). When stdout is a terminal zerolog's
//! `ConsoleWriter` is used instead (colours, `3:04PM`): not reproduced.
//!
//! A Databricks run at `trace`/`debug`/`info` would log the driver's info and debug events
//! (connections, operations, timings): declined ([`verbose`]). Above that the level only
//! silences lines the port does not write.

/// zerolog's levels (`Level` is an `int8`).
const TRACE: i32 = -1;
const INFO: i32 = 1;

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

/// Whether the driver would log its info or debug events (declined for Databricks runs).
pub fn verbose(value: Option<&[u8]>) -> bool {
    value
        .filter(|v| !v.is_empty())
        .and_then(parse_level)
        .is_some_and(|l| l <= INFO)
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
