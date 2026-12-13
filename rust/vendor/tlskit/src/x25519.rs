//! X25519 (RFC 7748 section 5): the Montgomery ladder over GF(2^255 - 19), with the all-zero shared-secret
//! rejection that TLS 1.3 requires (RFC 9846 7.4.2, same number in the obsolete RFC 8446; RFC 7748 6.1).
//!
//! Field arithmetic is the crate's generic Montgomery code instantiated at four limbs for `p = 2^255 - 19`; it
//! is not specialised for that prime, so it is slower than a dedicated 51-bit-limb implementation and is
//! chosen for having one audited multiplier. The ladder performs the same field operations for every scalar and
//! swaps with masks (see `mont.rs` for what Rust does and does not promise).

// Justified allows for this module: names such as `a`, `b`, `x2` mirror the published formulas so the code can
// be read against them line by line; the `as` casts split a wide product into limbs or take one octet of a limb
// and are lossless by construction (the discarded bits are handled by the paired high half); `from_mont` and
// `to_mont` are field operations taking `&self` (the modulus), not conversions of `self`.
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::wrong_self_convention
)]

use crate::error::Error;
use crate::mont::{Field, cswap, limbs_from_le, limbs_to_le, mask, wipe};

/// Octets in a scalar, a u-coordinate and a shared secret.
pub const KEY_LEN: usize = 32;

/// The u-coordinate of the base point: 9 followed by 31 zero octets.
pub const BASEPOINT: [u8; KEY_LEN] = {
    let mut b = [0u8; KEY_LEN];
    b[0] = 9;
    b
};

const P: Field<4> = Field::new(crate::mont::hex_limbs::<4>(
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
));

/// The raw `X25519(k, u)` function of RFC 7748: clamps `k`, masks the top bit of `u`, accepts non-canonical
/// `u`, and returns the 32-octet little-endian u-coordinate. The result may be all zeros for a low-order `u`;
/// use [`diffie_hellman`] for key agreement.
#[must_use]
pub fn x25519(k: &[u8; KEY_LEN], u: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut kc = *k;
    kc[0] &= 0xf8;
    kc[31] &= 0x7f;
    kc[31] |= 0x40;
    let mut ub = *u;
    ub[31] &= 0x7f;

    let f = &P;
    let x1 = f.to_mont(&limbs_from_le::<4>(&ub));
    let mut a24 = [0u64; 4];
    a24[0] = 0x1_db41;
    let a24 = f.to_mont(&a24);

    let mut x2 = f.one();
    let mut z2 = [0u64; 4];
    let mut x3 = x1;
    let mut z3 = f.one();
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let kt = u64::from((kc[t / 8] >> (t % 8)) & 1);
        swap ^= kt;
        let m = mask(swap);
        cswap(m, &mut x2, &mut x3);
        cswap(m, &mut z2, &mut z3);
        swap = kt;

        let a = f.add(&x2, &z2);
        let aa = f.sqr(&a);
        let b = f.sub(&x2, &z2);
        let bb = f.sqr(&b);
        let e = f.sub(&aa, &bb);
        let c = f.add(&x3, &z3);
        let d = f.sub(&x3, &z3);
        let da = f.mul(&d, &a);
        let cb = f.mul(&c, &b);
        x3 = f.sqr(&f.add(&da, &cb));
        z3 = f.mul(&x1, &f.sqr(&f.sub(&da, &cb)));
        x2 = f.mul(&aa, &bb);
        z2 = f.mul(&e, &f.add(&aa, &f.mul(&a24, &e)));
    }
    let m = mask(swap);
    cswap(m, &mut x2, &mut x3);
    cswap(m, &mut z2, &mut z3);
    let mut out = f.from_mont(&f.mul(&x2, &f.inv(&z2)));
    let mut bytes = [0u8; KEY_LEN];
    limbs_to_le(&out, &mut bytes);
    wipe(&mut kc);
    // Ladder state and the unreduced result are functions of the scalar.
    for limbs in [&mut x2, &mut z2, &mut x3, &mut z3, &mut out] {
        crate::ct::zeroize_u64(limbs);
    }
    bytes
}

/// A private key: 32 random octets, clamped when used. Redacted from `Debug`, overwritten on drop (best effort).
pub struct SecretKey([u8; KEY_LEN]);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519 SecretKey(..)")
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl SecretKey {
    /// Takes 32 octets from a cryptographically secure source supplied by the caller (this crate has none).
    /// Every 32-octet string is a valid key; clamping happens in the ladder.
    #[must_use]
    pub fn from_random_octets(octets: [u8; KEY_LEN]) -> Self {
        Self(octets)
    }

    /// The matching public u-coordinate, `X25519(k, 9)`.
    #[must_use]
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        x25519(&self.0, &BASEPOINT)
    }
}

/// The shared secret `X25519(k, peer)`, never all zero. Redacted from `Debug`, overwritten on drop.
pub struct SharedSecret([u8; KEY_LEN]);

impl SharedSecret {
    /// The secret octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519 SharedSecret(..)")
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// X25519 key agreement. Aborts with an error when the result is all zero, which happens exactly when `peer`
/// has small order (RFC 7748 6.1, a MAY there; a MUST in TLS 1.3 by RFC 9846 7.4.2). The test ORs every octet together
/// so the check itself does not branch per octet.
///
/// # Errors
///
/// [`Error::Invalid`] for an all-zero result.
pub fn diffie_hellman(secret: &SecretKey, peer: &[u8; KEY_LEN]) -> Result<SharedSecret, Error> {
    let mut out = x25519(&secret.0, peer);
    let acc = out.iter().fold(0u8, |a, b| a | b);
    if acc == 0 {
        wipe(&mut out);
        return Err(Error::Invalid("all-zero X25519 shared secret"));
    }
    let shared = SharedSecret(out);
    wipe(&mut out); // `out` is `Copy`: the guard holds its own copy, this one is cleared here
    Ok(shared)
}
