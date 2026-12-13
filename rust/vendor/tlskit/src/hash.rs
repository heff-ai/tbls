//! The hash-function trait shared by SHA-1, the SHA-2 family, HMAC, HKDF and the TLS 1.2 PRF.

use crate::ct;
use core::fmt;

/// The largest block size of any hash in this crate (SHA-384 and SHA-512).
pub const MAX_BLOCK_LEN: usize = 128;

/// The largest output size of any hash in this crate (SHA-512).
pub const MAX_OUTPUT_LEN: usize = 64;

/// A hash value held in a fixed buffer.
///
/// A digest can be secret (an HMAC tag, an HKDF output), so it is overwritten on drop (best effort,
/// see [`ct`]), `Debug` shows only its length, and equality is constant-time.
#[derive(Clone)]
pub struct Digest {
    buf: [u8; MAX_OUTPUT_LEN],
    len: usize,
}

impl Digest {
    /// Build a digest from `bytes`. Internal callers only; `bytes.len()` is at most [`MAX_OUTPUT_LEN`].
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        let mut buf = [0u8; MAX_OUTPUT_LEN];
        buf[..bytes.len()].copy_from_slice(bytes);
        Self {
            buf,
            len: bytes.len(),
        }
    }

    /// The digest octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// The number of octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when the digest has no octets (never the case for a real hash).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl PartialEq for Digest {
    fn eq(&self, other: &Self) -> bool {
        ct::eq(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for Digest {}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({} bytes, redacted)", self.len)
    }
}

impl Drop for Digest {
    fn drop(&mut self) {
        ct::zeroize(&mut self.buf);
    }
}

/// A streaming hash function.
///
/// Implementations overwrite their internal state when dropped (best effort, see [`ct`]) because the
/// absorbed data may be a key.
pub trait Hash: Clone {
    /// The block size in octets (the HMAC key-padding size).
    const BLOCK_LEN: usize;
    /// The output size in octets.
    const OUTPUT_LEN: usize;

    /// A fresh hash state.
    #[must_use]
    fn new() -> Self;

    /// Absorb `data`.
    fn update(&mut self, data: &[u8]);

    /// Finish and return the digest.
    #[must_use]
    fn finalize(self) -> Digest;

    /// Hash `data` in one call.
    #[must_use]
    fn digest(data: &[u8]) -> Digest {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// Block buffering shared by the Merkle-Damgard hashes in this crate.
#[derive(Clone)]
pub(crate) struct Block<const N: usize> {
    buf: [u8; N],
    used: usize,
    total: u128,
}

impl<const N: usize> Block<N> {
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0; N],
            used: 0,
            total: 0,
        }
    }

    /// Absorb `data`. `compress` receives a run of whole blocks (a multiple of `N` octets): either the
    /// internal buffer, or the longest block-aligned prefix of `data`, straight from the caller's slice.
    pub(crate) fn update(&mut self, mut data: &[u8], mut compress: impl FnMut(&[u8])) {
        self.total = self.total.wrapping_add(data.len() as u128);
        if self.used > 0 {
            let take = (N - self.used).min(data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == N {
                compress(&self.buf);
                self.used = 0;
            }
        }
        let whole = data.len() - data.len() % N;
        if whole > 0 {
            compress(&data[..whole]);
            data = &data[whole..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    /// Pad (0x80, zeros, big-endian bit length in the last `len_bytes` octets) and compress.
    pub(crate) fn finish(&mut self, len_bytes: usize, mut compress: impl FnMut(&[u8])) {
        let bits = self.total.wrapping_mul(8).to_be_bytes();
        self.buf[self.used] = 0x80;
        self.used += 1;
        if self.used > N - len_bytes {
            self.buf[self.used..].fill(0);
            compress(&self.buf);
            self.used = 0;
        }
        self.buf[self.used..N - len_bytes].fill(0);
        self.buf[N - len_bytes..].copy_from_slice(&bits[16 - len_bytes..]);
        compress(&self.buf);
        ct::zeroize(&mut self.buf);
        self.used = 0;
    }
}

impl<const N: usize> Drop for Block<N> {
    fn drop(&mut self) {
        ct::zeroize(&mut self.buf);
    }
}
