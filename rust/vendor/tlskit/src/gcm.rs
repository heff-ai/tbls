//! AES-GCM authenticated encryption (NIST SP 800-38D), with 96-bit nonces and 128-bit tags, as TLS uses it
//! (the `AEAD_AES_128_GCM` and `AEAD_AES_256_GCM` of RFC 5116 sections 5.1 and 5.2).
//!
//! # Limits enforced
//!
//! SP 800-38D section 5.2.1.1 bounds the plaintext at `2^39 - 256` bits, that is `2^36 - 32` bytes, and the AAD at
//! `2^64 - 1` bits. RFC 5116 section 5.1 states `P_MAX = 2^36 - 31`; this crate applies the tighter NIST figure.
//! The IV is exactly 12 bytes (the length SP 800-38D recommends restricting to), the tag exactly 16 bytes.
//! The specification contains no "all-zero" rejection rule that applies to this profile; the only failure
//! outcome of decryption is `FAIL` on a tag mismatch, here [`Error::Invalid`].
//!
//! # Side channels
//!
//! The AES layer is the bitsliced constant-time implementation of [`crate::aes`], run four counter blocks at a
//! time. GHASH multiplies in GF(2^128) with 64-bit carry-less products built from integer multiplications over
//! operands masked to every fourth bit (so the partial sums cannot carry into each other), as in `BearSSL`'s
//! `ghash_ctmul64`: Karatsuba over 64-bit halves, bit reversal for the high half, a fixed shift-and-xor reduction.
//! Multiplication instructions are assumed to take operand-independent time (true of the 64-bit multipliers of
//! current x86-64 and `AArch64` cores; not guaranteed by Rust). There is no table indexed by the hash subkey `H`,
//! no branch on key, data or tag bits. The tag comparison is constant time.
//! The nonce must never repeat under one key; this type cannot enforce it (SP 800-38D section 8).

use crate::{aead::Aead, aes::Aes, ct, error::Error};

/// The GCM tag length used here.
pub const TAG_LEN: usize = 16;
/// The GCM nonce (IV) length used here.
pub const NONCE_LEN: usize = 12;
/// Maximum plaintext length in bytes: `2^36 - 32` (SP 800-38D section 5.2.1.1).
pub const MAX_PLAINTEXT_LEN: u64 = (1 << 36) - 32;
/// Maximum AAD length in bytes (`2^64 - 1` bits, rounded down to whole bytes, never reachable by a slice).
pub const MAX_AAD_LEN: u64 = (1 << 61) - 1;

/// Bit classes `k, k + 4, ...` of a 128-bit value (the columns of a 4-way split product).
const CLASS: [u128; 4] = [
    0x1111_1111_1111_1111_1111_1111_1111_1111,
    0x2222_2222_2222_2222_2222_2222_2222_2222,
    0x4444_4444_4444_4444_4444_4444_4444_4444,
    0x8888_8888_8888_8888_8888_8888_8888_8888,
];

/// The same classes of a 64-bit value.
const CLASS64: [u64; 4] = [
    0x1111_1111_1111_1111,
    0x2222_2222_2222_2222,
    0x4444_4444_4444_4444,
    0x8888_8888_8888_8888,
];

/// The right operand of a carry-less product, prepared once. Its bits are split into the four classes `k mod 4`,
/// and the top bit of each class (bits 60 to 63) is set aside, so that every class has 15 bits and a column of the
/// integer product of two classes sums at most 15 terms: it fits its 4-bit field and cannot carry into the next
/// kept bit. The four set-aside bits are applied by masked shifts instead.
#[derive(Clone, Copy, Default)]
struct Operand {
    classes: [u64; 4],
    top: [u128; 4],
}

impl Operand {
    fn new(y: u64) -> Self {
        let mut o = Self::default();
        for k in 0..4 {
            o.classes[k] = y & CLASS64[k] & !(0xf << 60);
            o.top[k] = 0u128.wrapping_sub(u128::from((y >> (60 + k)) & 1));
        }
        o
    }

    fn wipe(&mut self) {
        self.classes = [0; 4];
        self.top = [0; 4];
        core::hint::black_box(&*self);
    }
}

/// The full 128-bit carry-less product of `x` and the prepared `y`: sixteen widening integer multiplications of
/// bit classes (a class of `x` times a class of `y` lands in the class that is the sum of the two, modulo 4), then
/// the four top bits of `y` by masked shifts. No branch and no index depends on the operands.
fn clmul(x: u64, y: &Operand) -> u128 {
    let xs = [
        x & CLASS64[0],
        x & CLASS64[1],
        x & CLASS64[2],
        x & CLASS64[3],
    ];
    let mut out = 0u128;
    for k in 0..4 {
        let mut z = 0u128;
        for i in 0..4 {
            z ^= u128::from(xs[i]) * u128::from(y.classes[(k + 4 - i) % 4]);
        }
        out |= z & CLASS[k];
    }
    for (t, mask) in (0u32..).zip(&y.top) {
        out ^= (u128::from(x) << (60 + t)) & mask;
    }
    out
}

/// The hash subkey prepared as the three right operands of the Karatsuba split.
#[derive(Clone, Copy, Default)]
struct HKey {
    b0: Operand,
    b1: Operand,
    bm: Operand,
}

/// Low and high 64-bit halves.
#[allow(clippy::cast_possible_truncation)] // the halves are the point
const fn halves(x: u128) -> (u64, u64) {
    (x as u64, (x >> 64) as u64)
}

impl HKey {
    fn new(h: u128) -> Self {
        let (b0, b1) = halves(h);
        Self {
            b0: Operand::new(b0),
            b1: Operand::new(b1),
            bm: Operand::new(b0 ^ b1),
        }
    }

    fn wipe(&mut self) {
        self.b0.wipe();
        self.b1.wipe();
        self.bm.wipe();
    }
}

/// Multiplication in GF(2^128) of a block `a` in the *reflected* representation (`u128::from_be_bytes` of the block,
/// then `reverse_bits`, so that the coefficient of `x^i` is bit `i`) by the prepared hash subkey: a carry-less
/// product, Karatsuba over 64-bit halves, and reduction modulo `x^128 + x^7 + x^2 + x + 1` (SP 800-38D section 6.3).
fn gf_mul(a: u128, h: &HKey) -> u128 {
    let (a0, a1) = halves(a);
    let lo = clmul(a0, &h.b0);
    let hi = clmul(a1, &h.b1);
    let mid = clmul(a0 ^ a1, &h.bm) ^ lo ^ hi;
    let p_lo = lo ^ (mid << 64);
    let p_hi = hi ^ (mid >> 64);
    // x^128 = x^7 + x^2 + x + 1: fold the high half in, then the few bits that overflowed.
    let fold = p_hi ^ (p_hi << 1) ^ (p_hi << 2) ^ (p_hi << 7);
    let over = (p_hi >> 127) ^ (p_hi >> 126) ^ (p_hi >> 121);
    p_lo ^ fold ^ over ^ (over << 1) ^ (over << 2) ^ (over << 7)
}

/// A block as the reflected field element.
fn to_field(block: u128) -> u128 {
    block.reverse_bits()
}

struct Ghash<'a> {
    h: &'a HKey,
    y: u128,
}

impl<'a> Ghash<'a> {
    const fn new(h: &'a HKey) -> Self {
        Self { h, y: 0 }
    }

    /// Absorbs `data`, zero-padded to a whole block at its end.
    fn update_padded(&mut self, data: &[u8]) {
        let mut blocks = data.chunks_exact(16);
        for chunk in &mut blocks {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            self.y = gf_mul(self.y ^ to_field(u128::from_be_bytes(block)), self.h);
        }
        let rest = blocks.remainder();
        if !rest.is_empty() {
            let mut block = [0u8; 16];
            block[..rest.len()].copy_from_slice(rest);
            self.y = gf_mul(self.y ^ to_field(u128::from_be_bytes(block)), self.h);
        }
    }

    fn finish(mut self, aad_len: u64, ct_len: u64) -> u128 {
        let lens = (u128::from(aad_len) * 8) << 64 | (u128::from(ct_len) * 8);
        self.y = gf_mul(self.y ^ to_field(lens), self.h);
        to_field(self.y)
    }
}

/// AES-GCM over any AES key size, shared by the typed wrappers.
struct Gcm {
    aes: Aes,
    h: HKey,
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl Gcm {
    fn new(key: &[u8]) -> Result<Self, Error> {
        let aes = Aes::new(key)?;
        let mut zero = [0u8; 16];
        aes.encrypt_block(&mut zero);
        let h = to_field(u128::from_be_bytes(zero));
        ct::zeroize(&mut zero);
        Ok(Self {
            aes,
            h: HKey::new(h),
        })
    }

    fn check(nonce: &[u8], aad: &[u8], data: &[u8], tag_len: usize) -> Result<(), Error> {
        if nonce.len() != NONCE_LEN {
            return Err(Error::Invalid("GCM nonce must be 12 bytes"));
        }
        if tag_len != TAG_LEN {
            return Err(Error::Invalid("GCM tag must be 16 bytes"));
        }
        if len_u64(data.len()) > MAX_PLAINTEXT_LEN {
            return Err(Error::TooLong("GCM plaintext"));
        }
        if len_u64(aad.len()) > MAX_AAD_LEN {
            return Err(Error::TooLong("GCM additional data"));
        }
        Ok(())
    }

    /// `GCTR` from the counter block after J0, i.e. starting at inc32(J0); eight blocks per AES pass. With
    /// `with_mask`, the block `E(K, J0)` that masks the tag rides in the first pass (the first group then carries
    /// seven data blocks), saving a pass; it is returned, and is zero otherwise.
    fn ctr_xor(&self, nonce: &[u8], data: &mut [u8], with_mask: bool) -> [u8; 16] {
        const GROUP: usize = 8;
        let mut mask = [0u8; 16];
        let mut ctr = if with_mask { 1u32 } else { 2u32 };
        let mut rest = data;
        let mut lead = usize::from(with_mask);
        loop {
            let take = rest.len().min((GROUP - lead) * 16);
            let (group, tail) = rest.split_at_mut(take);
            let mut blocks = [[0u8; 16]; GROUP];
            let n = lead + take.div_ceil(16);
            for block in &mut blocks[..n] {
                block[..12].copy_from_slice(nonce);
                block[12..].copy_from_slice(&ctr.to_be_bytes());
                ctr = ctr.wrapping_add(1);
            }
            self.aes.encrypt_blocks(&mut blocks[..n]);
            if lead == 1 {
                mask = blocks[0];
            }
            for (d, k) in group.iter_mut().zip(blocks[lead..].iter().flatten()) {
                *d ^= k;
            }
            for block in &mut blocks {
                ct::zeroize(block);
            }
            rest = tail;
            lead = 0;
            if rest.is_empty() {
                return mask;
            }
        }
    }

    /// The tag over `aad` and `ct`, masked with `E(K, J0)`.
    fn tag_with(&self, mask: [u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut gh = Ghash::new(&self.h);
        gh.update_padded(aad);
        gh.update_padded(ct);
        let s = gh.finish(len_u64(aad.len()), len_u64(ct.len()));
        (s ^ u128::from_be_bytes(mask)).to_be_bytes()
    }

    /// `E(K, J0)`, for a caller that verifies before it decrypts.
    fn j0_mask(&self, nonce: &[u8]) -> [u8; 16] {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        self.aes.encrypt_block(&mut j0);
        j0
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &mut [u8]) -> Result<(), Error> {
        Self::check(nonce, aad, data, tag.len())?;
        let mask = self.ctr_xor(nonce, data, true);
        tag.copy_from_slice(&self.tag_with(mask, aad, data));
        Ok(())
    }

    fn open(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &[u8]) -> Result<(), Error> {
        Self::check(nonce, aad, data, tag.len())?;
        let expected = ct::Secret::new(self.tag_with(self.j0_mask(nonce), aad, data));
        if !ct::eq(&*expected, tag) {
            return Err(Error::Invalid("authentication failed"));
        }
        drop(expected);
        self.ctr_xor(nonce, data, false);
        Ok(())
    }
}

impl Drop for Gcm {
    fn drop(&mut self) {
        self.h.wipe();
    }
}

macro_rules! gcm_type {
    ($(#[$doc:meta])* $name:ident, $key_len:expr) => {
        $(#[$doc])*
        pub struct $name(Gcm);

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "{ key: <redacted> }"))
            }
        }

        impl $name {
            /// The key length in bytes.
            pub const KEY_LEN: usize = $key_len;

            /// Builds the cipher from `key`.
            ///
            /// # Errors
            ///
            /// [`Error::Invalid`] unless `key` has exactly [`Self::KEY_LEN`] bytes.
            pub fn new(key: &[u8]) -> Result<Self, Error> {
                if key.len() != Self::KEY_LEN {
                    return Err(Error::Invalid("AEAD key length"));
                }
                Gcm::new(key).map(Self)
            }
        }

        impl Aead for $name {
            fn key_len(&self) -> usize {
                Self::KEY_LEN
            }
            fn nonce_len(&self) -> usize {
                NONCE_LEN
            }
            fn tag_len(&self) -> usize {
                TAG_LEN
            }
            fn seal_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                data: &mut [u8],
                tag: &mut [u8],
            ) -> Result<(), Error> {
                self.0.seal(nonce, aad, data, tag)
            }
            fn open_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                data: &mut [u8],
                tag: &[u8],
            ) -> Result<(), Error> {
                self.0.open(nonce, aad, data, tag)
            }
        }
    };
}

gcm_type!(
    /// AES-128-GCM (`AEAD_AES_128_GCM`).
    Aes128Gcm,
    16
);
gcm_type!(
    /// AES-256-GCM (`AEAD_AES_256_GCM`).
    Aes256Gcm,
    32
);

#[cfg(test)]
mod tests {
    use super::*;

    /// The recomputed tag (valid for the supplied data) is wiped after the comparison, on both outcomes.
    #[test]
    fn open_wipes_the_expected_tag() {
        let g = Aes128Gcm::new(&[3u8; 16]).unwrap();
        let (nonce, mut data, mut tag) = ([1u8; 12], *b"some plaintext!!", [0u8; 16]);
        g.seal_detached(&nonce, b"aad", &mut data, &mut tag)
            .unwrap();
        let mut bad = tag;
        bad[0] ^= 1;
        let before = ct::observe::nonzero_drops();
        assert!(
            g.open_detached(&nonce, b"aad", &mut data.clone(), &bad)
                .is_err()
        );
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
        g.open_detached(&nonce, b"aad", &mut data, &tag).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 2);
        assert_eq!(&data, b"some plaintext!!");
    }

    #[test]
    fn gf_mul_identity_and_zero() {
        // The multiplicative identity (the polynomial 1) is the lowest bit of the reflected representation.
        let one = 1u128;
        let x = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
        assert_eq!(gf_mul(x, &HKey::new(one)), x);
        assert_eq!(gf_mul(one, &HKey::new(x)), x);
        assert_eq!(gf_mul(x, &HKey::new(0)), 0);
    }

    #[test]
    fn clmul_matches_shift_and_xor() {
        let vals = [
            0u64,
            1,
            u64::MAX,
            0x8000_0000_0000_0001,
            0xf000_0000_0000_0000,
            0x0123_4567_89ab_cdef,
            0xdead_beef_f00d_cafe,
        ];
        for &x in &vals {
            for &y in &vals {
                let mut want = 0u128;
                for i in 0..64 {
                    if (y >> i) & 1 == 1 {
                        want ^= u128::from(x) << i;
                    }
                }
                assert_eq!(clmul(x, &Operand::new(y)), want, "{x:#x} * {y:#x}");
            }
        }
    }
}
