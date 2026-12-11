//! `net.Dial("unix", name)` (`unixsock_posix.go`, `sock_posix.go`) on every OS tbls is
//! released for, with Go's `socket:` / `connect:` texts after `dial unix <name>: `.
//!
//! - linux: `socket(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC)`; a name longer than
//!   `sun_path` (108), or exactly as long without a leading `@`, is `EINVAL`; a leading `@`
//!   (or NUL) is the abstract namespace;
//! - darwin: `socket` then close-on-exec (error ignored) and non-blocking mode
//!   (`setnonblock: ...`); a name of 104 bytes or more, or an empty one, is `EINVAL`; `@` is
//!   an ordinary (relative) file name;
//! - windows: `AF_UNIX` through Winsock (`crate::windows`), `@` or NUL for abstract names.
//!
//! The connect is non-blocking as in Go (`EINPROGRESS`, `EALREADY`, `EINTR`: wait for
//! writability and read `SO_ERROR`; `EAGAIN` from a full backlog is an error, as in Go).

use std::io::{self, Read, Write};
use std::time::Duration;

use crate::Result;

/// A connected unix-domain stream socket.
#[derive(Debug)]
pub struct UnixStream {
    #[cfg(unix)]
    inner: std::os::unix::net::UnixStream,
    #[cfg(windows)]
    inner: std::net::TcpStream,
}

impl UnixStream {
    /// `SetReadDeadline` as a timeout (`None`: no deadline).
    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(d)
    }

    /// `SetWriteDeadline` as a timeout (`None`: no deadline).
    pub fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(d)
    }

    /// Another handle to the same socket.
    pub fn try_clone(&self) -> io::Result<UnixStream> {
        Ok(UnixStream {
            inner: self.inner.try_clone()?,
        })
    }
}

impl Read for UnixStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for UnixStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(unix)]
fn einval() -> String {
    format!(
        "connect: {}",
        gosys::errno::errno_text(gosys::errno::consts::EINVAL).unwrap_or_default()
    )
}

/// `Dial("unix", name)`: the stream, or Go's text after `dial unix <name>: `
/// (`connect: no such file or directory`, ...).
pub fn dial(name: &str) -> Result<std::result::Result<UnixStream, String>> {
    #[cfg(windows)]
    {
        Ok(crate::windows::dial_unix(name)?.map(|inner| UnixStream { inner }))
    }
    #[cfg(unix)]
    {
        Ok(dial_unix(name)?.map(|inner| UnixStream { inner }))
    }
}

#[cfg(unix)]
fn dial_unix(name: &str) -> Result<std::result::Result<std::os::unix::net::UnixStream, String>> {
    use nix::errno::Errno;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::socket::{
        AddressFamily, SockFlag, SockType, UnixAddr, connect, getsockopt, socket, sockopt,
    };
    use std::os::fd::{AsFd, AsRawFd};

    let b = name.as_bytes();
    let n = b.len();
    let text = |call: &str, e: Errno| format!("{call}: {}", crate::errno::errno_text(e as i32));
    #[cfg(target_os = "macos")]
    let addr = {
        if n >= 104 || n == 0 {
            return Ok(Err(einval()));
        }
        if b.contains(&0) {
            return Err(crate::unsupported("a unix socket name with a NUL byte"));
        }
        UnixAddr::new(name).map_err(|e| crate::unsupported(format!("unix address: {e}")))?
    };
    #[cfg(not(target_os = "macos"))]
    let addr = {
        let abstract_ = matches!(b.first(), Some(b'@' | 0));
        if n > 108 || (n == 108 && b.first() != Some(&b'@')) {
            return Ok(Err(einval()));
        }
        if abstract_ {
            let rest = b.get(1..).unwrap_or_default();
            UnixAddr::new_abstract(rest)
                .map_err(|e| crate::unsupported(format!("unix address: {e}")))?
        } else {
            if n == 0 || b.contains(&0) {
                return Err(crate::unsupported(
                    "an empty unix socket name or one with NUL",
                ));
            }
            UnixAddr::new(name).map_err(|e| crate::unsupported(format!("unix address: {e}")))?
        }
    };
    #[cfg(not(target_os = "macos"))]
    let fd = match socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        None,
    ) {
        Ok(fd) => fd,
        Err(e) => return Ok(Err(text("socket", e))),
    };
    #[cfg(target_os = "macos")]
    let fd = {
        use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
        let fd = match socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::empty(),
            None,
        ) {
            Ok(fd) => fd,
            Err(e) => return Ok(Err(text("socket", e))),
        };
        let _ = fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC));
        let flags = match fcntl(&fd, FcntlArg::F_GETFL) {
            Ok(f) => f,
            Err(e) => return Ok(Err(text("setnonblock", e))),
        };
        if let Err(e) = fcntl(
            &fd,
            FcntlArg::F_SETFL(OFlag::from_bits_retain(flags) | OFlag::O_NONBLOCK),
        ) {
            return Ok(Err(text("setnonblock", e)));
        }
        fd
    };
    match connect(fd.as_raw_fd(), &addr) {
        Ok(()) | Err(Errno::EISCONN) => {}
        Err(Errno::EINPROGRESS | Errno::EALREADY | Errno::EINTR) => loop {
            let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLOUT)];
            match poll(&mut fds, PollTimeout::NONE) {
                Ok(_) | Err(Errno::EINTR) => {}
                Err(e) => return Ok(Err(text("poll", e))),
            }
            match getsockopt(&fd, sockopt::SocketError) {
                Ok(0) => break,
                Ok(n) => match Errno::from_raw(n) {
                    Errno::EINPROGRESS | Errno::EALREADY | Errno::EINTR => {}
                    Errno::EISCONN => break,
                    e => return Ok(Err(text("connect", e))),
                },
                Err(e) => return Ok(Err(text("getsockopt", e))),
            }
        },
        Err(e) => return Ok(Err(text("connect", e))),
    }
    let s = std::os::unix::net::UnixStream::from(fd);
    s.set_nonblocking(false)
        .map_err(|e| crate::unsupported(format!("dial unix {name}: {e}")))?;
    Ok(Ok(s))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn missing_and_too_long() {
        let dir = std::env::temp_dir().join(format!("gonet-unix-{}", std::process::id()));
        let p = dir.join("nope.sock");
        let p = p.to_string_lossy().into_owned();
        assert!(matches!(dial(&p), Ok(Err(t)) if t == "connect: no such file or directory"));
        let long = format!("/{}", "x".repeat(120));
        assert!(matches!(dial(&long), Ok(Err(t)) if t == "connect: invalid argument"));
    }

    #[test]
    fn connects_to_a_listener() {
        let dir = std::env::temp_dir().join(format!("gonet-unix-l-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("s.sock");
        let _ = std::fs::remove_file(&p);
        let Ok(l) = std::os::unix::net::UnixListener::bind(&p) else {
            return;
        };
        let r = dial(&p.to_string_lossy());
        assert!(matches!(r, Ok(Ok(_))), "{r:?}");
        drop(l);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
