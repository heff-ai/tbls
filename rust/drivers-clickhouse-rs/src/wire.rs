//! Native-protocol primitives (ch-go `proto.Buffer` / `proto.Reader`): unsigned LEB128
//! varints, length-prefixed strings, little-endian integers and bytes as booleans.

use std::io::{BufReader, Read};

use schema_rs::{Error, Result};

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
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

    pub(crate) fn string(&mut self, s: &str) {
        self.uvarint(s.len() as u64);
        self.buf.extend_from_slice(s.as_bytes());
    }

    pub(crate) fn bool(&mut self, b: bool) {
        self.buf.push(u8::from(b));
    }

    pub(crate) fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
}

/// An incoming stream (`proto.Reader`). Any read error is `Unsupported`: clickhouse-go's
/// texts for them carry connection ids and addresses.
pub(crate) struct Reader {
    r: BufReader<Box<dyn Read + Send>>,
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Reader")
    }
}

impl Reader {
    pub(crate) fn new(r: impl Read + Send + 'static) -> Self {
        Reader {
            r: BufReader::new(Box::new(r)),
        }
    }

    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        self.r
            .read_exact(buf)
            .map_err(|e| unsupported(format!("reading from the server: {e}")))
    }

    pub(crate) fn byte(&mut self) -> Result<u8> {
        let mut b = [0u8; 1];
        self.fill(&mut b)?;
        Ok(b[0])
    }

    pub(crate) fn uvarint(&mut self) -> Result<u64> {
        let mut x = 0u64;
        let mut s = 0u32;
        for i in 0..10 {
            let b = self.byte()?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    return Err(unsupported("varint overflows a 64-bit integer"));
                }
                return Ok(x | (u64::from(b) << s));
            }
            x |= u64::from(b & 0x7f) << s;
            s += 7;
        }
        Err(unsupported("varint overflows a 64-bit integer"))
    }

    pub(crate) fn str_bytes(&mut self) -> Result<Vec<u8>> {
        let n = self.uvarint()?;
        if n > MAX_STRING {
            return Err(unsupported("string too long"));
        }
        self.bytes(usize::try_from(n).map_err(|_| unsupported("string too long"))?)
    }

    pub(crate) fn string(&mut self) -> Result<String> {
        String::from_utf8(self.str_bytes()?).map_err(|_| unsupported("a string is not UTF-8"))
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        let got = (&mut self.r)
            .take(n as u64)
            .read_to_end(&mut v)
            .map_err(|e| unsupported(format!("reading from the server: {e}")))?;
        if got != n {
            return Err(unsupported("reading from the server: unexpected EOF"));
        }
        Ok(v)
    }

    pub(crate) fn skip(&mut self, n: usize) -> Result<()> {
        let got = std::io::copy(&mut (&mut self.r).take(n as u64), &mut std::io::sink())
            .map_err(|e| unsupported(format!("reading from the server: {e}")))?;
        if got != n as u64 {
            return Err(unsupported("reading from the server: unexpected EOF"));
        }
        Ok(())
    }

    pub(crate) fn bool(&mut self) -> Result<bool> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(unsupported(format!("invalid bool {b}"))),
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
