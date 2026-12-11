//! `net.Dialer{}.DialContext(ctx, "unix", addr)` through `gonet::unix` (Go's texts; linux and
//! windows abstract `@` names, darwin `@` as a file name, NUL bytes and names too long for
//! `sun_path` as Go reports them), and the socket under TLS for `gohttp::tls`.

use std::io::{self, Read, Write};

pub(crate) use gonet::unix::UnixStream;
use schema_rs::{Error, Result};

/// Dial a unix socket like Go.
pub(crate) fn dial(addr: &str) -> Result<UnixStream> {
    match gonet::unix::dial(addr) {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(t)) => Err(Error::Go(format!("dial unix {addr}: {t}"))),
        Err(gonet::Error::Go(t)) => Err(Error::Go(t)),
        // gonet's own site, passed on unchanged.
        Err(gonet::Error::Unsupported(t)) => Err(Error::Unsupported(t)),
    }
}

/// A duplicate of the socket (go-sql-driver's liveness check reads the raw socket).
pub(crate) fn try_clone(s: &UnixStream) -> io::Result<UnixStream> {
    s.try_clone()
}

/// A unix stream as a `gohttp::tls::Socket` (no addresses).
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
