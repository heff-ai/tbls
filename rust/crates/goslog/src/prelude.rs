//! Lines Go writes to stderr while the process initializes (package `init` functions), before
//! `main` runs. The front door sets them when it starts answering a command in Rust; whatever
//! writes to stderr first ([`crate::Sink`], the drivers' own loggers, the final output)
//! calls [`flush`], so they come first, once. A command that falls back to the original
//! before anything was written leaves them to the original.

use std::sync::Mutex;

static PRELUDE: Mutex<Option<Vec<u8>>> = Mutex::new(None);

/// Sets the pending init-time lines (empty: none).
pub fn set(lines: Vec<u8>) {
    let mut g = match PRELUDE.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    *g = (!lines.is_empty()).then_some(lines);
}

/// Writes the pending init-time lines to stderr, once.
pub fn flush() {
    let pending = match PRELUDE.lock() {
        Ok(mut g) => g.take(),
        Err(p) => p.into_inner().take(),
    };
    if let Some(b) = pending {
        // `os.Stderr.Write` (gostdio): errors dropped, EPIPE kills as in Go.
        gostdio::print(gostdio::Stream::Stderr, &b);
    }
}

/// Drops the pending lines without writing them (the original will write its own).
pub fn discard() {
    set(Vec::new());
}
