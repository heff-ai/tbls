//! Where log lines go: the process's stderr through `gostdio` (one `write` per line, as Go's
//! handlers do, with Go's `os.Stderr` semantics), or a
//! buffer (tests).

use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub enum Sink {
    /// `os.Stderr`.
    #[default]
    Stderr,
    /// Lines collected in memory.
    Buffer(Arc<Mutex<Vec<u8>>>),
}

impl Sink {
    /// A capturing sink and its buffer.
    pub fn capture() -> (Sink, Arc<Mutex<Vec<u8>>>) {
        let b = Arc::new(Mutex::new(Vec::new()));
        (Sink::Buffer(Arc::clone(&b)), b)
    }

    pub fn write(&self, line: &[u8]) {
        match self {
            Sink::Stderr => {
                crate::prelude::flush();
                // `os.Stderr.Write`: errors dropped, EPIPE kills (gostdio).
                gostdio::print(gostdio::Stream::Stderr, line);
            }
            Sink::Buffer(b) => match b.lock() {
                Ok(mut v) => v.extend_from_slice(line),
                Err(p) => p.into_inner().extend_from_slice(line),
            },
        }
    }
}

impl std::fmt::Debug for Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Sink::Stderr => f.write_str("Stderr"),
            Sink::Buffer(_) => f.write_str("Buffer"),
        }
    }
}
