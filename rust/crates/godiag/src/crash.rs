//! Go panics and fatal runtime errors as ordinary Rust error paths (D7, ADR-024).
//!
//! Where the Go original panics (an index out of range, a nil dereference, `panic(err)`) or
//! dies of a fatal runtime error (unbounded recursion), Go prints on stderr
//!
//! ```text
//! panic: runtime error: index out of range [1] with length 1
//! [signal SIGSEGV: ...]                 (nil dereferences only; holds addresses)
//!
//! goroutine 1 [running]:
//! github.com/k1LoW/tbls/datasource.NewBigqueryClient(...)
//! ...
//! ```
//!
//! and exits 2. The Rust tbls does not crash: the site calls [`raise`] (or one of the helpers
//! below), which records the first crash of the process and returns a reason text, and returns
//! its crate's "stop here" error with it (`Unsupported(reason)`, which every layer passes up
//! unchanged). The front door asks [`take`] before printing anything else and, when a crash
//! was recorded, prints [`Crash::stderr`] (Go's first line, `panic: <message>` with Go's
//! formatting of the value) and exits [`EXIT_CODE`]. The goroutine dump is dropped on purpose:
//! it is Go's internal diagnostic (Go file names, goroutine ids, addresses that differ between
//! runs), not user-facing output.
//!
//! The first recorded crash wins, as in Go (the first panic ends the process).

use std::sync::Mutex;

/// Go's exit status after an unrecovered panic or a fatal runtime error.
pub const EXIT_CODE: u8 = 2;

/// What Go would have died of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Crash {
    /// `panic(v)` (or a runtime error): `v` as Go's `printpanicval` prints it (a string or an
    /// error's `Error()` text; [`Crash::stderr`] indents its newlines as Go does).
    Panic(String),
    /// A panic re-raised after `recover()` (Go appends ` [recovered]` to the first panic and
    /// prints the second on the next line after a tab). Holds both values.
    Recovered { first: String, second: String },
    /// Unbounded recursion: `runtime: goroutine stack exceeds 1000000000-byte limit`, then
    /// (after a line of stack addresses, which is not reproduced) `fatal error: stack overflow`.
    StackOverflow,
}

impl Crash {
    /// What the Rust tbls prints on stderr: Go's first line (and, for a stack overflow, Go's
    /// `fatal error:` line), without the goroutine dump.
    pub fn stderr(&self) -> Vec<u8> {
        let mut out = String::new();
        match self {
            Crash::Panic(v) => {
                out.push_str("panic: ");
                out.push_str(&indented(v));
                out.push('\n');
            }
            Crash::Recovered { first, second } => {
                out.push_str("panic: ");
                out.push_str(&indented(first));
                out.push_str(" [recovered]\n\tpanic: ");
                out.push_str(&indented(second));
                out.push('\n');
            }
            Crash::StackOverflow => {
                out.push_str("runtime: goroutine stack exceeds 1000000000-byte limit\n");
                out.push_str("fatal error: stack overflow\n");
            }
        }
        out.into_bytes()
    }

    /// The first line Go prints (what proofs compare).
    pub fn first_line(&self) -> String {
        let text = String::from_utf8_lossy(&self.stderr()).into_owned();
        text.lines().next().unwrap_or_default().to_string()
    }
}

/// Go's `printindented`: every newline in a panic value is followed by a tab.
fn indented(v: &str) -> String {
    v.replace('\n', "\n\t")
}

static CRASH: Mutex<Option<Crash>> = Mutex::new(None);

/// Records `crash` (unless an earlier one was recorded: the first panic ends a Go process) and
/// returns the reason text for the site's `Unsupported`/stop error.
pub fn raise(crash: Crash) -> String {
    let reason = format!("Go crashes here ({})", crash.first_line());
    let mut slot = CRASH.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() {
        *slot = Some(crash);
    }
    reason
}

/// `panic(v)` with `v`'s text.
pub fn panic(value: impl Into<String>) -> String {
    raise(Crash::Panic(value.into()))
}

/// `runtime error: index out of range [i] with length n`.
pub fn index_out_of_range(index: impl std::fmt::Display, len: usize) -> String {
    panic(format!(
        "runtime error: index out of range [{index}] with length {len}"
    ))
}

/// `runtime error: slice bounds out of range [:hi] with length n` (or `with capacity n`, as
/// Go words the bound it checked: pass the whole tail).
pub fn slice_bounds(detail: impl std::fmt::Display) -> String {
    panic(format!("runtime error: slice bounds out of range {detail}"))
}

/// A nil pointer or nil map/interface method dereference (Go's SIGSEGV panic; its
/// `[signal SIGSEGV ... addr=... pc=...]` line holds addresses and is not printed).
pub fn nil_dereference() -> String {
    panic("runtime error: invalid memory address or nil pointer dereference")
}

/// Unbounded recursion (Go's goroutine stack limit).
pub fn stack_overflow() -> String {
    raise(Crash::StackOverflow)
}

/// The crash recorded so far, if any, without clearing it.
pub fn peek() -> Option<Crash> {
    CRASH.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Whether a crash was recorded.
pub fn raised() -> bool {
    peek().is_some()
}

/// Takes the recorded crash (the front door prints it once).
pub fn take() -> Option<Crash> {
    CRASH.lock().unwrap_or_else(|e| e.into_inner()).take()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_text_is_gos_first_line() {
        let c = Crash::Panic("runtime error: index out of range [1] with length 1".into());
        assert_eq!(
            c.stderr(),
            b"panic: runtime error: index out of range [1] with length 1\n"
        );
    }

    #[test]
    fn newlines_are_indented_like_printindented() {
        let c = Crash::Panic("a\nb".into());
        assert_eq!(c.stderr(), b"panic: a\n\tb\n");
        assert_eq!(c.first_line(), "panic: a");
    }

    #[test]
    fn recovered_and_stack_overflow() {
        let c = Crash::Recovered {
            first: "x".into(),
            second: "y".into(),
        };
        assert_eq!(c.stderr(), b"panic: x [recovered]\n\tpanic: y\n");
        assert_eq!(
            Crash::StackOverflow.stderr(),
            b"runtime: goroutine stack exceeds 1000000000-byte limit\nfatal error: stack overflow\n"
        );
    }

    #[test]
    fn first_crash_wins() {
        let _ = take();
        let r = index_out_of_range(1, 1);
        assert!(r.contains("index out of range [1] with length 1"));
        nil_dereference();
        assert!(raised());
        assert_eq!(
            take(),
            Some(Crash::Panic(
                "runtime error: index out of range [1] with length 1".into()
            ))
        );
        assert_eq!(take(), None);
    }
}
