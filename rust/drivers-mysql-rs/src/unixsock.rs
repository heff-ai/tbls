//! `net.Dialer{}.DialContext(ctx, "unix", addr)` with Go's error texts, and the socket under
//! TLS for `gohttp::tls`.

#[cfg(unix)]
pub(crate) use imp::*;
#[cfg(not(unix))]
pub(crate) use stub::*;

#[cfg(unix)]
mod imp {
    use std::io::{self, Read, Write};
    pub(crate) use std::os::unix::net::UnixStream;

    use schema_rs::{Error, Result};

    /// `sizeof(sockaddr_un.sun_path)` on Linux: Go returns `EINVAL` for names this long.
    const SUN_PATH_LEN: usize = 108;

    /// Dial a unix socket like Go (`@name` is Linux's abstract namespace).
    pub(crate) fn dial(addr: &str) -> Result<UnixStream> {
        let op = |text: &str| Error::Go(format!("dial unix {addr}: connect: {text}"));
        if addr.contains('\0') || addr == "@" {
            return Err(Error::Unsupported(format!("unix socket name {addr:?}")));
        }
        if addr.len() >= SUN_PATH_LEN {
            return Err(op("invalid argument"));
        }
        let r = if let Some(name) = addr.strip_prefix('@') {
            abstract_connect(name)
        } else {
            UnixStream::connect(addr)
        };
        r.map_err(|e| match e.raw_os_error() {
            Some(n) => op(&gonet::errno::errno_text(n)),
            None => Error::Unsupported(format!("dial unix {addr}: {e}")),
        })
    }

    #[cfg(target_os = "linux")]
    fn abstract_connect(name: &str) -> io::Result<UnixStream> {
        use std::os::linux::net::SocketAddrExt;
        let a = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
        UnixStream::connect_addr(&a)
    }

    #[cfg(not(target_os = "linux"))]
    fn abstract_connect(_name: &str) -> io::Result<UnixStream> {
        Err(io::Error::other("abstract unix sockets are Linux only"))
    }

    /// A duplicate of the socket (go-sql-driver's liveness check reads the raw socket).
    pub(crate) fn try_clone(s: &UnixStream) -> io::Result<UnixStream> {
        s.try_clone()
    }

    /// A unix stream as a `gohttp::tls::Socket` (no addresses: gohttp declines the texts that
    /// would need them).
    #[derive(Debug)]
    pub(crate) struct UnixSock(pub(crate) UnixStream);

    impl Read for UnixSock {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for UnixSock {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    impl gohttp::tls::Socket for UnixSock {
        fn set_read_timeout(&self, t: Option<std::time::Duration>) -> io::Result<()> {
            self.0.set_read_timeout(t)
        }
        fn set_write_timeout(&self, t: Option<std::time::Duration>) -> io::Result<()> {
            self.0.set_write_timeout(t)
        }
    }
}

/// Other platforms: unix sockets decline.
#[cfg(not(unix))]
mod stub {
    use std::io::{self, Read, Write};

    use schema_rs::{Error, Result};

    /// Never constructed.
    #[derive(Debug)]
    pub(crate) enum UnixStream {}

    impl UnixStream {
        pub(crate) fn set_read_timeout(&self, _: Option<std::time::Duration>) -> io::Result<()> {
            match *self {}
        }
        pub(crate) fn set_write_timeout(&self, _: Option<std::time::Duration>) -> io::Result<()> {
            match *self {}
        }
    }

    impl Read for UnixStream {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            match *self {}
        }
    }

    impl Write for UnixStream {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            match *self {}
        }
        fn flush(&mut self) -> io::Result<()> {
            match *self {}
        }
    }

    /// Never constructed.
    #[derive(Debug)]
    pub(crate) struct UnixSock(pub(crate) UnixStream);

    impl Read for UnixSock {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            match self.0 {}
        }
    }

    impl Write for UnixSock {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            match self.0 {}
        }
        fn flush(&mut self) -> io::Result<()> {
            match self.0 {}
        }
    }

    impl gohttp::tls::Socket for UnixSock {}

    pub(crate) fn try_clone(s: &UnixStream) -> io::Result<UnixStream> {
        match *s {}
    }

    pub(crate) fn dial(addr: &str) -> Result<UnixStream> {
        Err(Error::Unsupported(format!(
            "unix socket {addr} on this platform"
        )))
    }
}
