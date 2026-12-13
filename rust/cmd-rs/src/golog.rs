//! What Go's package `init` functions write to stderr before tbls' `main` runs (user-
//! configurable logging, ADR-019), for the front door to write first when it answers a
//! command: databricks-sql-go's logger reports `DATABRICKS_LOG_LEVEL`
//! (`drivers_databricks_rs::zlog`), and gosnowflake's credential storage warns about an
//! unusable `SF_TEMPORARY_CREDENTIAL_CACHE_DIR` (after creating the cache directory every Go
//! tbls run creates, `drivers_snowflake_rs::credcache`). No other linked package writes at
//! init.
//!
//! It also holds lib/pq's `.pgpass` permission warnings (`pq::conn::defer_warnings`): they are
//! written with the init-time lines when the port answers (so they come before the command's
//! own output, as in Go, where they are printed while connecting) and dropped when it falls
//! back to the original, which prints its own. Each warning is printed exactly as often as
//! lib/pq prints it (once per connection that reads the file).

use std::io::IsTerminal;

/// Sets the init-time lines (`goslog::prelude`): zerolog's JSON lines, or its
/// colour `ConsoleWriter` lines when stdout is a terminal (databricks-sql-go's choice, not on
/// Windows), with the time in Go's `time.Local` (`tbls_expr::gotime`: `TZ`, `/etc/localtime`,
/// the zoneinfo directories, Go's embedded tzdata, UTC when none can be read).
pub fn init() {
    // gosnowflake's package init (`credentialsStorage = newSecureStorageManager()`) runs in
    // every Go tbls process: on Linux it creates the credential cache directory
    // (`$HOME/.cache/snowflake`, 0700, or `SF_TEMPORARY_CREDENTIAL_CACHE_DIR` /
    // `XDG_CACHE_HOME`), whatever the command.
    // Its only line (`SF_TEMPORARY_CREDENTIAL_CACHE_DIR is set but unusable`, slog WARN)
    // comes after databricks-sql-go's: Go initializes packages in import-path order.
    let snowflake = drivers_snowflake_rs::credcache::package_init();
    drivers_postgres_rs::pq::conn::defer_warnings();
    let v = std::env::var_os("DATABRICKS_LOG_LEVEL");
    let bytes = v.as_ref().map(|v| v.as_encoded_bytes());
    let console = !cfg!(windows) && std::io::stdout().is_terminal();
    let mut lines = init_lines(bytes, &tbls_expr::gotime::now(), console);
    if let Some(w) = snowflake {
        lines.extend_from_slice(&schema_rs::gostr::unescape(&w));
    }
    if lines.is_empty() {
        goslog::prelude::discard();
        return;
    }
    // Go writes them during package init, before anything else: with fd 2 a broken pipe it
    // dies of SIGPIPE here; any other outcome of that write is the same when they are written
    // later.
    gostdio::probe(gostdio::Stream::Stderr);
    goslog::prelude::set(lines);
}

/// databricks-sql-go's `init` lines for `DATABRICKS_LOG_LEVEL` = `value` at time `now` (in
/// `time.Local`): JSON (`{"level":..,"time":<RFC 3339>,"message":..}`), or zerolog's default
/// `ConsoleWriter` form (`<3:04PM> <LVL> <message>`, ANSI colours unless `NO_COLOR`).
pub fn init_lines(value: Option<&[u8]>, now: &tbls_expr::gotime::Time, console: bool) -> Vec<u8> {
    let rfc3339 = String::from_utf8_lossy(&now.format(b"2006-01-02T15:04:05Z07:00")).into_owned();
    let json = drivers_databricks_rs::zlog::init_lines(value, &rfc3339);
    if json.is_empty() || !console {
        return json;
    }
    let v = value.unwrap_or_default();
    let (level, msg) = if json.starts_with(b"{\"level\":\"error\"") {
        let mut m = b"log level ".to_vec();
        m.extend_from_slice(v);
        m.extend_from_slice(b" not recognized");
        ("error", m)
    } else {
        let name = match drivers_databricks_rs::zlog::level_of(Some(v)) {
            -1 => "trace".to_string(),
            0 => "debug".to_string(),
            1 => "info".to_string(),
            n => n.to_string(),
        };
        ("info", format!("setting log level to {name}").into_bytes())
    };
    let kitchen = String::from_utf8_lossy(&now.format(b"3:04PM")).into_owned();
    console_line(
        level,
        &kitchen,
        &msg,
        drivers_databricks_rs::zlog::no_color(),
    )
    .into_bytes()
}

/// zerolog's `colorize` (`NO_COLOR` disables).
fn colorize(s: &str, c: u8, no_color: bool) -> String {
    if no_color {
        return s.to_string();
    }
    format!("\x1b[{c}m{s}\x1b[0m")
}

/// One `ConsoleWriter` line without fields: the time (dark grey), the level (green INF, red
/// ERR) and the message (bold). The message went through zerolog's JSON encoder and back:
/// each byte that is not UTF-8 is one U+FFFD.
fn console_line(level: &str, kitchen: &str, msg: &[u8], no_color: bool) -> String {
    let (short, color) = if level == "error" {
        ("ERR", 31)
    } else {
        ("INF", 32)
    };
    let mut text = String::new();
    let mut i = 0;
    while let Some(rest) = msg.get(i..).filter(|r| !r.is_empty()) {
        let (c, w) = config_rs::argbytes::decode_rune(rest);
        text.push(c.unwrap_or('\u{FFFD}'));
        i += w;
    }
    let mut parts = vec![
        colorize(kitchen, 90, no_color),
        colorize(short, color, no_color),
    ];
    if !text.is_empty() {
        parts.push(colorize(&text, 1, no_color));
    }
    let mut out = parts.join(" ");
    out.push('\n');
    out
}

/// Writes the pending init-time lines (before the command's own stderr and stdout).
pub fn flush() {
    goslog::prelude::flush();
    let warnings = drivers_postgres_rs::pq::conn::take_warnings();
    if !warnings.is_empty() {
        gostdio::print(gostdio::Stream::Stderr, warnings.concat().as_bytes());
    }
}

/// Drops them (the command falls back to the original, which writes its own).
pub fn discard() {
    goslog::prelude::discard();
    let _ = drivers_postgres_rs::pq::conn::take_warnings();
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use tbls_expr::gotime::{ClockReading, local_for_tz, now, set_context};

    fn clock() -> ClockReading {
        // 2026-12-12T06:07:08Z
        ClockReading {
            sec: 1_797_055_628,
            nsec: 0,
            mono: None,
        }
    }

    fn at(tz: &str) -> tbls_expr::gotime::Time {
        set_context(Arc::new(local_for_tz(Some(tz))), Some(clock));
        now()
    }

    #[test]
    fn json_lines_in_local_time() {
        let t = at("Asia/Tokyo");
        assert_eq!(
            super::init_lines(Some(b"debug"), &t, false),
            b"{\"level\":\"info\",\"time\":\"2026-12-12T15:07:08+09:00\",\"message\":\"setting log level to debug\"}\n"
        );
        assert_eq!(super::init_lines(Some(b"warn"), &t, false), b"");
        assert_eq!(super::init_lines(None, &t, false), b"");
        // A zone Go cannot load: Local is UTC.
        let t = at("No/Such_Zone");
        assert_eq!(
            super::init_lines(Some(b"x\xff"), &t, false),
            b"{\"level\":\"error\",\"time\":\"2026-12-12T06:07:08Z\",\"message\":\"log level x\\ufffd not recognized\"}\n"
        );
    }

    #[test]
    fn console_writer_lines() {
        let t = at("America/New_York");
        assert_eq!(
            super::console_line("info", "1:07AM", b"setting log level to trace", false),
            "\x1b[90m1:07AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1msetting log level to trace\x1b[0m\n"
        );
        assert_eq!(
            super::console_line(
                "error",
                "1:07AM",
                b"log level \xf0\x9f\x98 not recognized",
                true
            ),
            "1:07AM ERR log level \u{FFFD}\u{FFFD}\u{FFFD} not recognized\n"
        );
        let line = String::from_utf8(super::init_lines(Some(b"-3"), &t, true)).unwrap_or_default();
        assert!(line.contains("1:07AM"), "{line}");
        assert!(line.contains("setting log level to -3"), "{line}");
    }
}
