//! TLS presentation-language helpers: a bounds-checked reader and a length-prefix writer.
//!
//! Every handshake codec in the crate reads through [`Reader`] and writes through [`Writer`], so a short or
//! over-long field is always `Error::Truncated` or `Error::Invalid` and never a panic. The multi-octet integers are
//! big-endian (network order), and vector lengths are the 1, 2 or 3 octet prefixes the TLS specifications use.

use alloc::vec::Vec;

use crate::error::{Error, Result};

/// A cursor over a borrowed octet string. Reads advance it; a failed read leaves the cursor where it was.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `buf`.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Octets not yet read.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// True when everything has been read.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The unread octets, without consuming them.
    #[must_use]
    pub const fn peek_rest(&self) -> &'a [u8] {
        self.buf
    }

    /// Reads exactly `n` octets.
    ///
    /// # Errors
    ///
    /// `Error::Truncated` when fewer than `n` remain.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    /// Reads everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.buf)
    }

    /// Reads one octet.
    ///
    /// # Errors
    ///
    /// `Error::Truncated` at the end of input.
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// Reads a big-endian `u16`.
    ///
    /// # Errors
    ///
    /// `Error::Truncated` when fewer than two octets remain.
    pub fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Reads a big-endian 24-bit integer.
    ///
    /// # Errors
    ///
    /// `Error::Truncated` when fewer than three octets remain.
    pub fn u24(&mut self) -> Result<u32> {
        let b = self.take(3)?;
        Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }

    /// Reads a big-endian `u32`.
    ///
    /// # Errors
    ///
    /// `Error::Truncated` when fewer than four octets remain.
    pub fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a vector with a one-octet length prefix and returns a reader over its contents.
    ///
    /// # Errors
    ///
    /// `Error::Truncated` when the prefix or the contents are cut short.
    pub fn vec8(&mut self) -> Result<Reader<'a>> {
        let saved = *self;
        let n = usize::from(self.u8()?);
        self.take(n).map(Reader::new).inspect_err(|_| *self = saved)
    }

    /// Reads a vector with a two-octet length prefix.
    ///
    /// # Errors
    ///
    /// `Error::Truncated` when the prefix or the contents are cut short.
    pub fn vec16(&mut self) -> Result<Reader<'a>> {
        let saved = *self;
        let n = usize::from(self.u16()?);
        self.take(n).map(Reader::new).inspect_err(|_| *self = saved)
    }

    /// Reads a vector with a three-octet length prefix.
    ///
    /// # Errors
    ///
    /// `Error::Truncated` when the prefix or the contents are cut short; `Error::TooLong` when the length does not
    /// fit `usize` (not possible on supported targets).
    pub fn vec24(&mut self) -> Result<Reader<'a>> {
        let saved = *self;
        let n = usize::try_from(self.u24()?).map_err(|_| Error::TooLong("length"))?;
        self.take(n).map(Reader::new).inspect_err(|_| *self = saved)
    }

    /// Requires that the input is exhausted.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when octets remain.
    pub fn finish(&self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid("trailing octets"))
        }
    }
}

/// An output buffer with big-endian integer writers and length-prefixed vectors.
#[derive(Clone, Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// The octets written so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Number of octets written so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// True when nothing has been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Consumes the writer and returns the octets.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// Appends one octet.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Appends a big-endian `u16`.
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Appends a big-endian 24-bit integer.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when `v` needs more than 24 bits.
    pub fn u24(&mut self, v: u32) -> Result<()> {
        if v > 0x00ff_ffff {
            return Err(Error::TooLong("u24"));
        }
        self.buf.extend_from_slice(&v.to_be_bytes()[1..]);
        Ok(())
    }

    /// Appends a big-endian `u32`.
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Appends raw octets.
    pub fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// Writes a vector with a one-octet length prefix; `body` writes the contents.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the contents exceed 255 octets; any error `body` returns.
    pub fn vec8(&mut self, body: impl FnOnce(&mut Writer) -> Result<()>) -> Result<()> {
        let at = self.buf.len();
        self.buf.push(0);
        body(self)?;
        let n = self.buf.len() - at - 1;
        self.buf[at] = u8::try_from(n).map_err(|_| Error::TooLong("vector of 8-bit length"))?;
        Ok(())
    }

    /// Writes a vector with a two-octet length prefix; `body` writes the contents.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the contents exceed 65535 octets; any error `body` returns.
    pub fn vec16(&mut self, body: impl FnOnce(&mut Writer) -> Result<()>) -> Result<()> {
        let at = self.buf.len();
        self.buf.extend_from_slice(&[0, 0]);
        body(self)?;
        let n = self.buf.len() - at - 2;
        let n = u16::try_from(n).map_err(|_| Error::TooLong("vector of 16-bit length"))?;
        self.buf[at..at + 2].copy_from_slice(&n.to_be_bytes());
        Ok(())
    }

    /// Writes a vector with a three-octet length prefix; `body` writes the contents.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the contents exceed 2^24 - 1 octets; any error `body` returns.
    pub fn vec24(&mut self, body: impl FnOnce(&mut Writer) -> Result<()>) -> Result<()> {
        let at = self.buf.len();
        self.buf.extend_from_slice(&[0, 0, 0]);
        body(self)?;
        let n = self.buf.len() - at - 3;
        let n = u32::try_from(n)
            .ok()
            .filter(|n| *n <= 0x00ff_ffff)
            .ok_or(Error::TooLong("vector of 24-bit length"))?;
        self.buf[at..at + 3].copy_from_slice(&n.to_be_bytes()[1..]);
        Ok(())
    }
}
