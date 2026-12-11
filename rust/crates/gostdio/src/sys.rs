//! The Unix side, on libc: `write`, `fcntl(F_GETFL)`, `fstat`, `poll`, `sigaction`,
//! `pthread_sigmask`, `raise` and `_exit`. The only `unsafe` code of the crate: libc calls
//! with valid arguments, and the two signal handlers, which make async-signal-safe calls only
//! and keep `errno`.
#![allow(unsafe_code)]

use std::cell::Cell;
use std::sync::Once;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::{Stream, WriteError};

/// `poll.FD.Write` writes at most this much per call to a stream (`maxRW`).
const MAX_RW: usize = 1 << 30;

const UNKNOWN: u8 = 0;
const BLOCKING: u8 = 1;
const NONBLOCKING: u8 = 2;

/// Whether fd 1 and fd 2 were non-blocking at start (`os.NewFile`: `kindNonBlock`, which
/// makes the file pollable, so `EAGAIN` waits instead of failing).
static MODE: [AtomicU8; 2] = [AtomicU8::new(UNKNOWN), AtomicU8::new(UNKNOWN)];

fn slot(stream: Stream) -> &'static AtomicU8 {
    match stream {
        Stream::Stdout => &MODE[0],
        Stream::Stderr => &MODE[1],
    }
}

fn record_mode(stream: Stream) -> u8 {
    // SAFETY: fcntl(F_GETFL) on any number only reads the descriptor's flags.
    let fl = unsafe { libc::fcntl(stream.fd(), libc::F_GETFL) };
    let mode = if fl != -1 && fl & libc::O_NONBLOCK != 0 {
        NONBLOCKING
    } else {
        BLOCKING
    };
    slot(stream).store(mode, Ordering::Relaxed);
    mode
}

fn nonblocking_at_start(stream: Stream) -> bool {
    match slot(stream).load(Ordering::Relaxed) {
        UNKNOWN => record_mode(stream) == NONBLOCKING,
        m => m == NONBLOCKING,
    }
}

pub(crate) fn init() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        record_mode(Stream::Stdout);
        record_mode(Stream::Stderr);
        install(libc::SIGPIPE, on_sigpipe);
        install(libc::SIGXFSZ, on_sigxfsz);
    });
}

fn install(sig: libc::c_int, handler: extern "C" fn(libc::c_int)) {
    // SAFETY: a zeroed sigaction is a valid value (empty mask, no flags); the handler is an
    // `extern "C" fn(c_int)` that lives for the whole program.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as usize;
        sa.sa_flags = libc::SA_RESTART | libc::SA_ONSTACK;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(sig, &sa, std::ptr::null_mut());
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn errno_location() -> *mut libc::c_int {
    // SAFETY: returns the calling thread's errno slot.
    unsafe { libc::__errno_location() }
}

#[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
fn errno_location() -> *mut libc::c_int {
    // SAFETY: returns the calling thread's errno slot.
    unsafe { libc::__error() }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd"
)))]
fn errno_location() -> *mut libc::c_int {
    std::ptr::null_mut()
}

thread_local! {
    /// How many [`crate::file_writes`] scopes this thread is in. Read by the `SIGPIPE`
    /// handler, which the kernel runs on the thread whose write raised it (a const
    /// initializer and no destructor: a plain thread-local read).
    static FILE_WRITES: Cell<u32> = const { Cell::new(0) };
}

pub(crate) struct FileWrites;

impl FileWrites {
    pub(crate) fn enter() -> FileWrites {
        FILE_WRITES.with(|c| c.set(c.get().saturating_add(1)));
        FileWrites
    }
}

impl Drop for FileWrites {
    fn drop(&mut self) {
        FILE_WRITES.with(|c| c.set(c.get().saturating_sub(1)));
    }
}

fn in_file_writes() -> bool {
    FILE_WRITES.try_with(|c| c.get() > 0).unwrap_or(false)
}

/// Go dies of `SIGPIPE` when a write to fd 1 or 2 meets `EPIPE` and ignores it for every other
/// descriptor. The kernel does not say which descriptor raised it: when fd 1 or 2 is a broken
/// pipe, the write was to it (or Go would meet it at its next write there).
extern "C" fn on_sigpipe(_: libc::c_int) {
    let e = errno_location();
    // SAFETY: `e` is this thread's errno slot (or null).
    let saved = if e.is_null() { 0 } else { unsafe { *e } };
    // A write in a `file_writes` scope is to a file Go opened itself: its EPIPE is an error.
    if !in_file_writes() && (broken(1) || broken(2)) {
        die_in_handler(libc::SIGPIPE);
    }
    if !e.is_null() {
        // SAFETY: as above.
        unsafe { *e = saved };
    }
}

/// Go's runtime handles `SIGXFSZ` (`_SigNotify`) and, without `signal.Notify`, drops it.
extern "C" fn on_sigxfsz(_: libc::c_int) {}

/// Whether a write to `fd` would meet `EPIPE` now: a pipe or FIFO whose read end is closed
/// (poll reports `POLLERR`; darwin may report `POLLHUP`), or a socket whose peer is gone.
/// Async-signal-safe (`fstat`, `poll`).
pub(crate) fn broken(fd: libc::c_int) -> bool {
    // SAFETY: fstat fills the zeroed struct; poll reads one pollfd and returns at once.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) != 0 {
            return false;
        }
        let kind = st.st_mode & libc::S_IFMT;
        if kind != libc::S_IFIFO && kind != libc::S_IFSOCK {
            return false;
        }
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        if libc::poll(&mut p, 1, 0) != 1 {
            return false;
        }
        p.revents & (libc::POLLERR | libc::POLLHUP) != 0
    }
}

pub(crate) fn probe(stream: Stream) {
    if broken(stream.fd()) {
        die_of_signal(libc::SIGPIPE);
    }
}

fn unblock_default(sig: libc::c_int) {
    // SAFETY: signal/sigset calls with a valid signal number and a local set.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
    }
}

fn die_in_handler(sig: libc::c_int) -> ! {
    unblock_default(sig);
    // SAFETY: raise and _exit are async-signal-safe.
    unsafe {
        libc::raise(sig);
        libc::_exit(128 + sig)
    }
}

pub(crate) fn die_of_signal(sig: i32) -> ! {
    unblock_default(sig);
    // SAFETY: raise with the default disposition ends the process for a terminating signal.
    unsafe {
        libc::raise(sig);
    }
    std::process::exit(128 + sig)
}

pub(crate) fn write(stream: Stream, buf: &[u8]) -> Result<(), WriteError> {
    let fd = stream.fd();
    let mut nn = 0usize;
    loop {
        let max = buf.len().min(nn.saturating_add(MAX_RW));
        let chunk = buf.get(nn..max).unwrap_or(&[]);
        // SAFETY: `chunk` is a valid slice for the length passed.
        let n = unsafe { libc::write(fd, chunk.as_ptr().cast(), chunk.len()) };
        if n >= 0 {
            nn += n.unsigned_abs();
            if nn == buf.len() {
                return Ok(());
            }
            if n == 0 {
                // io.ErrUnexpectedEOF
                return Err(WriteError {
                    written: nn,
                    errno: None,
                    text: format!("write {}: unexpected EOF", stream.name()),
                });
            }
            continue;
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        match errno {
            libc::EINTR => {}
            libc::EAGAIN if nonblocking_at_start(stream) => wait_writable(fd),
            libc::EPIPE => die_of_signal(libc::SIGPIPE),
            _ => return Err(WriteError::errno(stream, nn, errno)),
        }
    }
}

/// `fd.pd.waitWrite`: until the descriptor can take more (or reports an error, which the next
/// write returns).
fn wait_writable(fd: libc::c_int) {
    loop {
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut p, 1, -1) };
        if r >= 0 {
            return;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return;
        }
    }
}

pub(crate) fn file_size_limited() -> bool {
    // SAFETY: getrlimit fills the zeroed struct.
    unsafe {
        let mut r: libc::rlimit = std::mem::zeroed();
        libc::getrlimit(libc::RLIMIT_FSIZE, &mut r) == 0 && r.rlim_cur != libc::RLIM_INFINITY
    }
}

#[cfg(test)]
mod tests {
    /// In a forked child with fd 2 a broken pipe: a write to another broken pipe inside
    /// `file_writes` returns EPIPE (Go's error for a file it opened, `-o /dev/stderr`);
    /// outside it, the process dies of SIGPIPE (a `std::io` write to fd 2 elsewhere).
    #[cfg(target_os = "linux")]
    #[test]
    fn file_writes_keep_epipe_an_error() {
        fn child(scoped: bool) -> libc::c_int {
            // SAFETY: fork, then only raw syscalls and the handler's async-signal-safe calls
            // in the child, which ends with _exit.
            unsafe {
                let pid = libc::fork();
                assert!(pid >= 0);
                if pid == 0 {
                    let mut a = [0; 2];
                    let mut b = [0; 2];
                    libc::pipe(a.as_mut_ptr());
                    libc::pipe(b.as_mut_ptr());
                    libc::close(a[0]);
                    libc::close(b[0]);
                    libc::dup2(a[1], 2);
                    crate::init();
                    let w = || libc::write(b[1], b"x".as_ptr().cast(), 1);
                    let n = if scoped { crate::file_writes(w) } else { w() };
                    let errno = *libc::__errno_location();
                    libc::_exit(if n == -1 && errno == libc::EPIPE {
                        7
                    } else {
                        8
                    });
                }
                let mut status = 0;
                libc::waitpid(pid, &mut status, 0);
                status
            }
        }
        let s = child(true);
        assert!(libc::WIFEXITED(s) && libc::WEXITSTATUS(s) == 7, "{s}");
        let s = child(false);
        assert!(
            libc::WIFSIGNALED(s) && libc::WTERMSIG(s) == libc::SIGPIPE,
            "{s}"
        );
    }
}
