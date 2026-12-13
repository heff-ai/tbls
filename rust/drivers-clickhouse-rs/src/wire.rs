//! Native-protocol primitives (ch-go `proto.Buffer` / `proto.Reader`): unsigned LEB128
//! varints, length-prefixed strings, little-endian integers and bytes as booleans.

use std::io::{BufReader, Read};

use schema_rs::{Error, Result};

fn bad(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

/// Strings longer than this are refused (a broken stream, not data).
const MAX_STRING: u64 = 1 << 30;

/// An outgoing packet (`proto.Buffer`).
#[derive(Debug, Default)]
pub(crate) struct Buffer {
    pub(crate) buf: Vec<u8>,
}

impl Buffer {
    pub(crate) fn byte(&mut self, b: u8) {
        self.buf.push(b);
    }

    pub(crate) fn uvarint(&mut self, mut v: u64) {
        while v >= 0x80 {
            // Truncation is the encoding: the low 7 bits with the continuation bit.
            self.buf.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    /// A Go string: escapes (`schema_rs::gostr`, one per byte that is not UTF-8) are written
    /// as their bytes.
    pub(crate) fn string(&mut self, s: &str) {
        let b = schema_rs::gostr::unescape(s);
        self.uvarint(b.len() as u64);
        self.buf.extend_from_slice(&b);
    }

    pub(crate) fn bool(&mut self, b: bool) {
        self.buf.push(u8::from(b));
    }

    pub(crate) fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn extend(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    pub(crate) fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
}

/// An incoming stream (`proto.Reader`). Read errors carry Go's texts (`EOF`,
/// `unexpected EOF`, a `net.OpError` such as `read tcp L->R: i/o timeout`); the callers add
/// clickhouse-go's prefixes with the connection id and address. With compression enabled,
/// bytes come from ClickHouse compressed frames (`proto.Reader.EnableCompression`).
pub(crate) struct Reader {
    r: BufReader<Box<dyn Read + Send>>,
    compressed: bool,
    frame: Vec<u8>,
    pos: usize,
    /// `local->remote` of the socket, for `net.OpError` texts.
    addrs: Option<String>,
    /// The read deadline is already past (a negative `read_timeout`).
    past_deadline: bool,
    /// The last error was `io.EOF` or a `net.OpError` (`isConnBrokenError`).
    pub(crate) broken: bool,
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Reader")
    }
}

/// Bytes read at most per step when the length comes from the stream.
const CHUNK: usize = 1 << 16;

impl Reader {
    pub(crate) fn new(r: impl Read + Send + 'static) -> Self {
        Reader {
            r: BufReader::new(Box::new(r)),
            compressed: false,
            frame: Vec::new(),
            pos: 0,
            addrs: None,
            past_deadline: false,
            broken: false,
        }
    }

    /// A socket reader: `local->remote` for `net.OpError` texts.
    pub(crate) fn with_addrs(mut self, addrs: String) -> Self {
        self.addrs = Some(addrs);
        self
    }

    /// `SetReadDeadline` in the past (true) or a real timeout again (false).
    pub(crate) fn set_past_deadline(&mut self, past: bool) {
        self.past_deadline = past;
    }

    /// Go's text of a read error on the socket.
    fn io_text(&mut self, e: &std::io::Error) -> String {
        self.broken = true;
        let op = match &self.addrs {
            Some(a) => format!("read tcp {a}"),
            None => return e.to_string(),
        };
        if gonet::is_deadline_error(e) {
            return format!("{op}: i/o timeout");
        }
        match e.raw_os_error() {
            Some(n) => format!(
                "{op}: {}: {}",
                gonet::READ_SYSCALL,
                gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| e.to_string())
            ),
            None => format!("{op}: {e}"),
        }
    }

    /// `EnableCompression` / `DisableCompression`.
    pub(crate) fn set_compressed(&mut self, on: bool) -> Result<()> {
        if !on && self.pos < self.frame.len() {
            // ch-go drops what is left of the frame; the block decoded short of it.
            return Err(bad("compressed frame not read to its end"));
        }
        self.compressed = on;
        self.frame.clear();
        self.pos = 0;
        Ok(())
    }

    /// Nothing left to read (a clean end of stream).
    pub(crate) fn at_eof(&mut self) -> Result<bool> {
        if self.compressed && self.pos < self.frame.len() {
            return Ok(false);
        }
        use std::io::BufRead;
        if self.past_deadline {
            let e = std::io::Error::from(std::io::ErrorKind::TimedOut);
            return Err(bad(self.io_text(&e)));
        }
        match self.r.fill_buf() {
            Ok(b) => Ok(b.is_empty()),
            Err(e) => Err(bad(self.io_text(&e))),
        }
    }

    /// `io.ReadFull`: `EOF` when nothing was read, `unexpected EOF` when part was.
    fn raw_fill(&mut self, buf: &mut [u8]) -> Result<()> {
        if self.past_deadline && !buf.is_empty() {
            let e = std::io::Error::from(std::io::ErrorKind::TimedOut);
            return Err(bad(self.io_text(&e)));
        }
        let mut got = 0;
        while got < buf.len() {
            match self.r.read(&mut buf[got..]) {
                Ok(0) => {
                    if got == 0 {
                        self.broken = true;
                        return Err(bad("EOF"));
                    }
                    self.broken = false;
                    return Err(bad("unexpected EOF"));
                }
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(bad(self.io_text(&e))),
            }
        }
        Ok(())
    }

    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        if !self.compressed {
            return self.raw_fill(buf);
        }
        let mut done = 0;
        while done < buf.len() {
            if self.pos >= self.frame.len() {
                self.frame = crate::compress::read_frame(&mut |b| self.raw_fill(b))?;
                self.pos = 0;
                continue;
            }
            let n = (buf.len() - done).min(self.frame.len() - self.pos);
            buf[done..done + n].copy_from_slice(&self.frame[self.pos..self.pos + n]);
            done += n;
            self.pos += n;
        }
        Ok(())
    }

    /// ch-go `Reader.ReadByte` (its errors read `read: <err>`).
    pub(crate) fn byte(&mut self) -> Result<u8> {
        let mut b = [0u8; 1];
        self.fill(&mut b).map_err(|e| match e {
            Error::Go(t) => bad(format!("read: {t}")),
            other => other,
        })?;
        Ok(b[0])
    }

    pub(crate) fn uvarint(&mut self) -> Result<u64> {
        let mut x = 0u64;
        let mut s = 0u32;
        for i in 0..10 {
            let b = self.byte()?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    return Err(bad("binary: varint overflows a 64-bit integer"));
                }
                return Ok(x | (u64::from(b) << s));
            }
            x |= u64::from(b & 0x7f) << s;
            s += 7;
        }
        Err(bad("binary: varint overflows a 64-bit integer"))
    }

    pub(crate) fn str_bytes(&mut self) -> Result<Vec<u8>> {
        let n = self.uvarint()?;
        if n > MAX_STRING {
            return Err(bad(format!("invalid string length: {n}")));
        }
        self.bytes(usize::try_from(n).map_err(|_| bad(format!("invalid string length: {n}")))?)
    }

    pub(crate) fn string(&mut self) -> Result<String> {
        // A Go string holds any bytes; where the port needs text, invalid UTF-8 reads as
        // U+FFFD (names, types and messages are printed through strconv.Quote or %s).
        Ok(String::from_utf8_lossy(&self.str_bytes()?).into_owned())
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Result<Vec<u8>> {
        let mut v = Vec::with_capacity(n.min(CHUNK));
        while v.len() < n {
            let start = v.len();
            let step = (n - start).min(CHUNK);
            v.resize(start + step, 0);
            self.fill(&mut v[start..])?;
        }
        Ok(v)
    }

    pub(crate) fn skip(&mut self, n: usize) -> Result<()> {
        let mut buf = vec![0u8; n.min(CHUNK)];
        let mut left = n;
        while left > 0 {
            let step = left.min(CHUNK);
            self.fill(&mut buf[..step])?;
            left -= step;
        }
        Ok(())
    }

    pub(crate) fn bool(&mut self) -> Result<bool> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(bad(format!("unexpected value {b} for boolean"))),
        }
    }

    pub(crate) fn i32(&mut self) -> Result<i32> {
        let mut b = [0u8; 4];
        self.fill(&mut b)?;
        Ok(i32::from_le_bytes(b))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        let mut b = [0u8; 8];
        self.fill(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip() {
        for v in [0u64, 1, 127, 128, 300, 54460, u64::MAX] {
            let mut b = Buffer::default();
            b.uvarint(v);
            let mut r = Reader::new(std::io::Cursor::new(b.buf));
            assert_eq!(r.uvarint().ok(), Some(v));
        }
    }

    #[test]
    fn string_round_trip() {
        let mut b = Buffer::default();
        b.string("héllo");
        b.bool(true);
        b.i32(-1);
        let mut r = Reader::new(std::io::Cursor::new(b.buf));
        assert_eq!(r.string().ok().as_deref(), Some("héllo"));
        assert_eq!(r.bool().ok(), Some(true));
        assert_eq!(r.i32().ok(), Some(-1));
        assert!(r.byte().is_err());
    }
}
