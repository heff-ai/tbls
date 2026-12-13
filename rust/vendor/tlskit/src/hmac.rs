//! HMAC (RFC 2104), generic over [`Hash`].
//!
//! The keyed inner and outer states are computed once in [`Hmac::new`], so a keyed value can be
//! cloned cheaply for each message (HKDF-Expand and the TLS 1.2 PRF do this). Key-derived state is
//! overwritten on drop, best effort (see [`crate::ct`]).

use crate::ct;
use crate::hash::{Digest, Hash, MAX_BLOCK_LEN};

/// A keyed HMAC state.
#[derive(Clone)]
pub struct Hmac<H: Hash> {
    inner: H,
    outer: H,
}

impl<H: Hash> Hmac<H> {
    /// Key an HMAC. Keys longer than the block size are hashed first; shorter keys are zero-padded
    /// (RFC 2104, section 2). Any key length is accepted, including none.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let block_len = H::BLOCK_LEN;
        let mut pad = [0u8; MAX_BLOCK_LEN];
        if key.len() > block_len {
            let d = H::digest(key);
            pad[..d.len()].copy_from_slice(d.as_bytes());
        } else {
            pad[..key.len()].copy_from_slice(key);
        }
        for b in &mut pad[..block_len] {
            *b ^= 0x36;
        }
        let mut inner = H::new();
        inner.update(&pad[..block_len]);
        // Turn the ipad into the opad: (k ^ 0x36) ^ (0x36 ^ 0x5c) = k ^ 0x5c.
        for b in &mut pad[..block_len] {
            *b ^= 0x36 ^ 0x5c;
        }
        let mut outer = H::new();
        outer.update(&pad[..block_len]);
        ct::zeroize(&mut pad);
        Self { inner, outer }
    }

    /// Absorb message data.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finish and return the tag.
    #[must_use]
    pub fn finalize(self) -> Digest {
        let Self { inner, mut outer } = self;
        let inner_digest = inner.finalize();
        outer.update(inner_digest.as_bytes());
        outer.finalize()
    }

    /// Finish and compare against `expected` in constant time. A wrong length is simply false.
    #[must_use]
    pub fn verify(self, expected: &[u8]) -> bool {
        ct::eq(self.finalize().as_bytes(), expected)
    }

    /// One-shot MAC.
    #[must_use]
    pub fn mac(key: &[u8], data: &[u8]) -> Digest {
        let mut h = Self::new(key);
        h.update(data);
        h.finalize()
    }
}
