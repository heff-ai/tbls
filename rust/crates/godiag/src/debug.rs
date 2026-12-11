//! `DEBUG=1`: Rust-native diagnostics in place of Go stack frames (D5, ADR-025).
//!
//! Go's `printError` prints `fmt.Println(err, errors.StackTraces(err))` when `DEBUG` parses as
//! true: the error, then `k1LoW/errors` stack frames of the Go program (`file.go:123`), all on
//! stdout. A Rust binary has no Go frames, so the Rust tbls prints on stdout exactly what it
//! prints without `DEBUG` (Go's error line, so scripts that read it see the same text), and
//! then on stderr a diagnostic from [`report`]:
//!
//! ```text
//! DEBUG: Rust diagnostic (the Go original printed Go stack frames here)
//! error chain (outermost first):
//!   0: failed to load config file: ...
//!   1: ...
//! backtrace (captured where the innermost error was raised):
//!    3: config_rs::config::Config::load
//!              at ./src/config.rs:120:9
//!    ...
//! ```
//!
//! Errors are recorded where they are raised with [`raised`] (a no-op unless `DEBUG` is on):
//! the message and a [`Backtrace`] captured with `force_capture`, so `RUST_BACKTRACE` does not
//! matter. [`report`] builds the cause chain from the recorded messages that the final message
//! ends with (each layer of Go's `fmt.Errorf("...: %w", err)` wrapping adds a prefix), and
//! prints the backtrace of the innermost one. Every line goes through
//! [`crate::redact::redact`] first.
//!
//! Release builds keep the symbol table (Cargo's default `strip = "none"` with `debug = 0`):
//! frames carry function names but no file/line. A build with `strip = "symbols"` (or `true`)
//! loses the names (frames print as `<unknown>`); see ADR-025 for the size trade-off.

use std::backtrace::Backtrace;
use std::sync::Mutex;

use crate::redact::redact;

/// `printError`: `env := os.Getenv("DEBUG"); debug, _ := strconv.ParseBool(env)` and
/// `env != "" && debug`. A value that is not UTF-8 never parses as true.
pub fn enabled() -> bool {
    std::env::var_os("DEBUG")
        .is_some_and(|v| matches!(v.to_str(), Some("1" | "t" | "T" | "TRUE" | "true" | "True")))
}

struct Event {
    message: String,
    backtrace: Backtrace,
}

static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());

/// Recorded raise sites kept per process (the oldest are dropped first).
const MAX_EVENTS: usize = 64;

/// Records that an error with `message` was raised here (with `DEBUG` on only).
pub fn raised(message: &str) {
    if enabled() {
        record(message);
    }
}

fn record(message: &str) {
    let event = Event {
        message: message.to_string(),
        backtrace: Backtrace::force_capture(),
    };
    let mut events = EVENTS.lock().unwrap_or_else(|e| e.into_inner());
    if events.len() >= MAX_EVENTS {
        events.remove(0);
    }
    events.push(event);
}

/// [`raised`] for a message that holds Go string bytes.
pub fn raised_bytes(message: &[u8]) {
    if enabled() {
        raised(&String::from_utf8_lossy(message));
    }
}

/// The diagnostic printed on stderr after the error line `message` (stdout) when `DEBUG` is
/// on; empty otherwise.
pub fn report(message: &[u8]) -> Vec<u8> {
    if !enabled() {
        return Vec::new();
    }
    diagnostic(message)
}

/// The diagnostic for `message` whether or not `DEBUG` is set in this process (for callers
/// that read `DEBUG` themselves).
pub fn diagnostic(message: &[u8]) -> Vec<u8> {
    let message = String::from_utf8_lossy(message).into_owned();
    let events = EVENTS.lock().unwrap_or_else(|e| e.into_inner());
    // Recorded messages the final one ends with, longest (outermost) first.
    let mut chain: Vec<&Event> = events
        .iter()
        .filter(|e| !e.message.is_empty() && message.ends_with(e.message.as_str()))
        .collect();
    chain.sort_by_key(|e| std::cmp::Reverse(e.message.len()));
    chain.dedup_by(|a, b| a.message == b.message);
    let mut out =
        String::from("DEBUG: Rust diagnostic (the Go original printed Go stack frames here)\n");
    out.push_str("error chain (outermost first):\n");
    let mut links: Vec<String> = Vec::new();
    if chain.first().is_none_or(|e| e.message != message) {
        links.push(message.clone());
    }
    links.extend(chain.iter().map(|e| e.message.clone()));
    for (i, link) in links.iter().enumerate() {
        out.push_str(&format!("  {i}: {}\n", one_line(&redact(link))));
    }
    // The innermost recorded raise site: the shortest message of the chain, and among equal
    // messages the first recorded (where it was raised, not where it was passed on).
    let innermost = chain.last().and_then(|last| {
        events
            .iter()
            .find(|e| e.message == last.message)
            .map(|e| &e.backtrace)
    });
    match innermost {
        Some(bt) => {
            out.push_str("backtrace (captured where the innermost error was raised):\n");
            out.push_str(&trim_backtrace(&redact(&bt.to_string())));
        }
        None => {
            let here = Backtrace::force_capture();
            out.push_str(
                "backtrace (captured where the error was printed; no raise site was recorded):\n",
            );
            out.push_str(&trim_backtrace(&redact(&here.to_string())));
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.into_bytes()
}

/// A chain link on one line: newlines inside a message are shown as `\n`.
fn one_line(s: &str) -> String {
    s.replace('\n', "\\n")
}

/// Drops the frames of the capture itself (std's backtrace machinery and this crate) at the
/// top and the runtime's start-up frames after `main` at the bottom.
fn trim_backtrace(text: &str) -> String {
    let mut frames: Vec<Vec<&str>> = Vec::new();
    for line in text.lines() {
        let is_head = line
            .trim_start()
            .split_once(": ")
            .is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        match frames.last_mut() {
            Some(f) if !is_head => f.push(line),
            _ => frames.push(vec![line]),
        }
    }
    let name = |f: &Vec<&str>| {
        f.first()
            .and_then(|l| l.trim_start().split_once(": ").map(|(_, n)| n.to_string()))
            .unwrap_or_default()
    };
    let start = frames
        .iter()
        .position(|f| {
            let n = name(f);
            !(n.starts_with("std::backtrace")
                || n.starts_with("<std::backtrace")
                || n.starts_with("godiag::"))
        })
        .unwrap_or(0);
    let mut end = frames
        .iter()
        .position(|f| {
            let n = name(f);
            n.starts_with("std::rt::") || n.contains("__rust_begin_short_backtrace")
        })
        .unwrap_or(frames.len());
    // The `FnOnce::call_once` shim that calls `main`.
    if end > start
        && frames
            .get(end - 1)
            .is_some_and(|f| name(f).contains("as core::ops::function::FnOnce<()>>::call_once"))
    {
        end -= 1;
    }
    let mut out = String::new();
    for f in frames.get(start..end.max(start)).unwrap_or_default() {
        for l in f {
            out.push_str(l);
            out.push('\n');
        }
    }
    if out.is_empty() {
        out.push_str("   <no frames>\n");
    }
    out
}

/// With `DEBUG` on, a Rust panic (a bug in the port: Go-side panics are [`crate::crash`]
/// paths, not Rust panics) prints its message and a backtrace, both redacted, regardless of
/// `RUST_BACKTRACE`. Without `DEBUG` the default hook stays.
pub fn install_panic_hook() {
    if !enabled() {
        return;
    }
    std::panic::set_hook(Box::new(|info| {
        let bt = Backtrace::force_capture();
        let text = format!(
            "DEBUG: the Rust tbls panicked (a bug in the port): {}\nbacktrace:\n{}",
            redact(&info.to_string()),
            trim_backtrace(&redact(&bt.to_string()))
        );
        let _ = std::io::Write::write_all(&mut std::io::stderr(), text.as_bytes());
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_and_innermost_backtrace() {
        record("connect: connection refused");
        record("dial tcp 127.0.0.1:1: connect: connection refused");
        record("unrelated");
        let text = String::from_utf8_lossy(&diagnostic(
            b"failed to open postgres://u:secretpw@h/d: dial tcp 127.0.0.1:1: connect: connection refused",
        ))
        .into_owned();
        assert!(text.starts_with("DEBUG: Rust diagnostic"), "{text}");
        assert!(
            text.contains(
                "  0: failed to open postgres://u:xxxxx@h/d: dial tcp 127.0.0.1:1: connect: connection refused\n  1: dial tcp 127.0.0.1:1: connect: connection refused\n  2: connect: connection refused\n"
            ),
            "{text}"
        );
        assert!(!text.contains("secretpw"), "{text}");
        assert!(!text.contains("unrelated"), "{text}");
        assert!(
            text.contains("captured where the innermost error was raised"),
            "{text}"
        );
        assert!(text.contains("chain_and_innermost_backtrace"), "{text}");
    }

    #[test]
    fn no_recorded_site() {
        let text = String::from_utf8_lossy(&diagnostic(b"zz-nothing-recorded")).into_owned();
        assert!(text.contains("  0: zz-nothing-recorded\n"), "{text}");
        assert!(text.contains("no raise site was recorded"), "{text}");
    }

    #[test]
    fn trims_capture_and_runtime_frames() {
        let bt = "   0: std::backtrace::Backtrace::force_capture\n             at /rustc/x/backtrace.rs:1:1\n   1: godiag::debug::raised\n   2: cmd_rs::commands::out\n             at ./src/commands.rs:10:5\n   3: tbls::main\n   4: <fn() -> std::process::ExitCode as core::ops::function::FnOnce<()>>::call_once\n   5: std::sys::backtrace::__rust_begin_short_backtrace\n   6: std::rt::lang_start::{{closure}}\n   7: main\n";
        assert_eq!(
            trim_backtrace(bt),
            "   2: cmd_rs::commands::out\n             at ./src/commands.rs:10:5\n   3: tbls::main\n"
        );
    }
}
