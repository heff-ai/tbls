//! Go 1.27.3's writes to `os.Stdout` and `os.Stderr`, as tbls makes them, for a port that
//! buffers its output and writes it later.
//!
//! - [`write`] is `(*os.File).Write` on fd 1 or 2: `poll.FD.Write`'s loop (retries `EINTR`,
//!   continues after a partial write, chunks of 1 GiB), `EAGAIN` waits for the descriptor only
//!   when it was non-blocking when the process started (`os.NewFile` makes such a file
//!   pollable; a blocking one returns the error), `os.epipecheck` (`EPIPE` on fd 1 or 2 kills
//!   the process with `SIGPIPE`, whatever the inherited disposition: `sigpipe` →
//!   `dieFromSignal`), and the `*PathError` text (`write /dev/stdout: <errno text>`).
//! - [`print`] is `fmt.Fprint` and friends: the error is dropped (EPIPE still kills).
//! - [`probe`] stands for a write Go makes at this point while the port writes the bytes later
//!   (`tbls doc` prints each path as it writes the file; init-time log lines): when the write
//!   would meet `EPIPE` now (the reader of the pipe is gone), the process dies here, as Go
//!   would, before the side effects that follow. Any other outcome of Go's write is either
//!   ignored by Go or the same when the port writes later.
//! - [`init`] installs what Go's runtime does for the signals writes raise: a `SIGPIPE`
//!   handler that dies when fd 1 or 2 is a broken pipe (a write to them through `std::io`
//!   in a crate that does not use this one) and returns otherwise (`EPIPE` on other
//!   descriptors), and a `SIGXFSZ` handler that does nothing (writes past `RLIMIT_FSIZE` fail
//!   with `EFBIG` instead of killing the process; exec resets it to the default in children,
//!   as Go's handler is).
//! - [`die_of_signal`] ends the process with a signal (the Go original that a front door ran
//!   died of it).
//!
//! On windows the writes go through `std::io` (Go has no SIGPIPE there); not verified on a
//! windows machine.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::fmt;

#[cfg(unix)]
mod sys;

/// fd 1 or fd 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

impl Stream {
    /// The file's name in Go's errors: `os.NewFile(uintptr(syscall.Stdout), "/dev/stdout")`
    /// (the same name on windows).
    pub fn name(self) -> &'static str {
        match self {
            Stream::Stdout => "/dev/stdout",
            Stream::Stderr => "/dev/stderr",
        }
    }

    #[cfg(unix)]
    fn fd(self) -> i32 {
        match self {
            Stream::Stdout => 1,
            Stream::Stderr => 2,
        }
    }
}

/// A failed write: `written` bytes reached the file before it failed, `text` is Go's
/// `*PathError` text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteError {
    pub written: usize,
    pub errno: Option<i32>,
    pub text: String,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for WriteError {}

impl WriteError {
    fn errno(stream: Stream, written: usize, errno: i32) -> WriteError {
        let text = gosys::errno::errno_text(i64::from(errno))
            .unwrap_or_else(|| std::io::Error::from_raw_os_error(errno).to_string());
        WriteError {
            written,
            errno: Some(errno),
            text: format!("write {}: {text}", stream.name()),
        }
    }
}

/// Records whether fd 1 and 2 are non-blocking (Go's `os` package does at init) and installs
/// the `SIGPIPE` and `SIGXFSZ` handlers. Call it first thing; calling it again does nothing.
pub fn init() {
    #[cfg(unix)]
    sys::init();
}

/// `os.Stdout.Write(buf)` / `os.Stderr.Write(buf)`. Never returns on `EPIPE`.
pub fn write(stream: Stream, buf: &[u8]) -> Result<(), WriteError> {
    #[cfg(unix)]
    {
        sys::write(stream, buf)
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let r = match stream {
            Stream::Stdout => {
                let mut o = std::io::stdout().lock();
                o.write_all(buf).and_then(|()| o.flush())
            }
            Stream::Stderr => {
                let mut e = std::io::stderr().lock();
                e.write_all(buf).and_then(|()| e.flush())
            }
        };
        r.map_err(|e| match e.raw_os_error() {
            Some(n) => WriteError::errno(stream, 0, n),
            None => WriteError {
                written: 0,
                errno: None,
                text: format!("write {}: {e}", stream.name()),
            },
        })
    }
}

/// `fmt.Fprint(os.Stdout, ...)` and the like: the write error is ignored (`EPIPE` kills).
pub fn print(stream: Stream, buf: &[u8]) {
    let _ = write(stream, buf);
}

/// Go writes to `stream` here; the port writes the bytes later. Dies of `SIGPIPE` when that
/// write would meet `EPIPE` now.
pub fn probe(stream: Stream) {
    #[cfg(unix)]
    sys::probe(stream);
    #[cfg(not(unix))]
    let _ = stream;
}

/// Runs `f`, whose writes go to files Go opens itself (`out -o`, `completion -o`, `tbls doc`'s
/// files, `BASH_COMP_DEBUG_FILE`): Go's `EPIPE` there is the write's error (`epipecheck` only
/// kills for fd 1 and 2), even when the path names a broken fd 1 or 2 (`-o /dev/stderr`), so a
/// `SIGPIPE` the kernel raises on this thread meanwhile does not end the process.
pub fn file_writes<T>(f: impl FnOnce() -> T) -> T {
    #[cfg(unix)]
    let _scope = sys::FileWrites::enter();
    f()
}

/// Whether a write to `stream` would meet `EPIPE` now: a pipe or FIFO without a reader, or a
/// socket whose peer is gone.
pub fn broken_pipe(stream: Stream) -> bool {
    #[cfg(unix)]
    {
        sys::broken(stream.fd())
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
        false
    }
}

/// Whether `RLIMIT_FSIZE` limits the files this process writes (writes past it fail with
/// `EFBIG`, see [`init`]): callers whose file writes under the limit are not reproduced
/// decline.
pub fn file_size_limited() -> bool {
    #[cfg(unix)]
    {
        sys::file_size_limited()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Ends the process with signal `sig` (default disposition, unblocked, raised); if the signal
/// does not end it, exits with `128 + sig` as Go's `dieFromSignal` does.
#[cfg(unix)]
pub fn die_of_signal(sig: i32) -> ! {
    sys::die_of_signal(sig)
}

/// A buffer for what Go writes to `stream` as it goes, which the port writes at the end: each
/// write [`probe`]s the stream first.
pub struct Deferred<'a> {
    stream: Stream,
    buf: &'a mut Vec<u8>,
}

impl<'a> Deferred<'a> {
    pub fn new(stream: Stream, buf: &'a mut Vec<u8>) -> Self {
        Deferred { stream, buf }
    }
}

impl std::io::Write for Deferred<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        probe(self.stream);
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_text_is_go_path_error() {
        let e = WriteError::errno(Stream::Stdout, 3, 28);
        #[cfg(target_os = "linux")]
        assert_eq!(e.text, "write /dev/stdout: no space left on device");
        assert_eq!(e.written, 3);
        #[cfg(unix)]
        assert_eq!(
            WriteError::errno(Stream::Stderr, 0, 9).text,
            "write /dev/stderr: bad file descriptor"
        );
    }

    #[test]
    fn deferred_buffers() {
        let mut v = Vec::new();
        {
            use std::io::Write;
            let mut d = Deferred::new(Stream::Stderr, &mut v);
            d.write_all(b"a").ok();
            d.write_all(b"b").ok();
        }
        assert_eq!(v, b"ab");
    }
}
