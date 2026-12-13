//! Unsigned big integers for RSA and, later, elliptic-curve support.
//!
//! [`Uint`] is a little-endian vector of 64-bit limbs with no most-significant zero limb. Every
//! operation that can grow a number returns [`Result`] instead of panicking, and refuses results
//! beyond [`WORK_BITS`]. Numbers read from the wire are refused beyond [`MAX_BITS`].
//!
//! # Timing
//!
//! Stated plainly, because "constant time" is easy to overclaim:
//!
//! * [`Uint::mod_exp_secret`] is built to avoid secret-dependent branches and secret-dependent
//!   memory addresses: fixed 4-bit windows over a trip count fixed by the *modulus* width, a table
//!   select that reads and masks all 16 entries (so no address depends on a secret digit, though the
//!   whole table is touched on every window), and a branch-free final subtraction in every Montgomery
//!   product. The work done is the same for every exponent (a unit test counts the Montgomery products and
//!   table selects for exponents of every weight and shape) and `tests/constant_time.rs` measures it, but
//!   the compiler is free to undo it and the `u128` multiply used for limb products is not guaranteed
//!   constant time on every target. There is no base blinding (this crate has no randomness source).
//!   The *result* of [`Uint::mod_exp_secret`] is a trimmed [`Uint`]: building it branches on the number of
//!   leading zero limbs of the result, so it must be public (a signature, a DH public value). A secret
//!   result (an RSA decryption) is produced by the crate-private fixed-width path `rsa_private_block`
//!   instead, which never builds a [`Uint`] (`docs/notes/secret-flow.md`, finding R2).
//! * Everything else (`add`, `sub`, `mul`, `divrem`, `mod_inverse`, [`Uint::mod_exp`], comparison,
//!   `Ord`, `PartialEq`) is variable time and must only be given public values. `mod_inverse` and
//!   `divrem` in particular branch on their operands.
//! * The *length* of a number is never hidden: limb vectors are trimmed, and
//!   [`Uint::to_be_bytes`] reveals the bit length of the value.
//!
//! [`Uint`] zeroes its limbs on drop on a best-effort basis (`Vec` growth and moves may leave
//! copies behind); its `Debug` shows only the bit length.

use crate::ct::{self, Secret};
use crate::error::{Error, Result};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

/// The largest number accepted from outside, in bits.
pub const MAX_BITS: usize = 16384;

/// The largest result any arithmetic operation will produce, in bits.
pub const WORK_BITS: usize = 2 * MAX_BITS;

const LIMB_BITS: usize = 64;

/// The low 64 bits of a double limb.
#[allow(clippy::cast_possible_truncation)] // truncation is the point
const fn lo(x: u128) -> u64 {
    x as u64
}

/// The high 64 bits of a double limb.
const fn hi(x: u128) -> u64 {
    lo(x >> 64)
}

/// An unsigned big integer.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Uint {
    limbs: Vec<u64>,
}

impl fmt::Debug for Uint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uint(<{} bits>)", self.bits())
    }
}

impl Drop for Uint {
    fn drop(&mut self) {
        self.limbs.fill(0);
        core::hint::black_box(&self.limbs);
    }
}

impl PartialOrd for Uint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Uint {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_limbs(&self.limbs, &other.limbs)
    }
}

/// Compare two trimmed limb slices.
fn cmp_limbs(a: &[u64], b: &[u64]) -> Ordering {
    a.len()
        .cmp(&b.len())
        .then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

fn trim(v: &mut Vec<u64>) {
    while v.last() == Some(&0) {
        v.pop();
    }
}

impl Uint {
    /// Zero.
    #[must_use]
    pub const fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    /// One.
    #[must_use]
    pub fn one() -> Self {
        Self::from_u64(1)
    }

    /// A small value.
    #[must_use]
    pub fn from_u64(v: u64) -> Self {
        let mut limbs = Vec::new();
        if v != 0 {
            limbs.push(v);
        }
        Self { limbs }
    }

    /// Build from limbs (little endian), trimming and applying the working-size limit.
    fn from_limbs(mut limbs: Vec<u64>) -> Result<Self> {
        trim(&mut limbs);
        let n = Self { limbs };
        if n.bits() > WORK_BITS {
            return Err(Error::TooLong("integer exceeds the working size"));
        }
        Ok(n)
    }

    /// Read a big-endian unsigned integer. Leading zero octets are ignored (so a DER INTEGER with
    /// its sign octet can be passed as is). More than [`MAX_BITS`] significant bits is
    /// [`Error::TooLong`].
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if the value has more than [`MAX_BITS`] bits.
    pub fn from_be_bytes(bytes: &[u8]) -> Result<Self> {
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        let bytes = &bytes[skip..];
        if bytes.len() > MAX_BITS / 8 {
            return Err(Error::TooLong("integer exceeds the maximum accepted size"));
        }
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
        for chunk in bytes.rchunks(8) {
            let mut v = 0u64;
            for &b in chunk {
                v = (v << 8) | u64::from(b);
            }
            limbs.push(v);
        }
        trim(&mut limbs);
        Ok(Self { limbs })
    }

    /// The minimal big-endian encoding; zero is the empty string.
    #[must_use]
    pub fn to_be_bytes(&self) -> Vec<u8> {
        let len = self.bits().div_ceil(8);
        self.encode(len)
    }

    /// Big-endian, left-padded with zeros to exactly `len` octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the value does not fit.
    pub fn to_be_bytes_padded(&self, len: usize) -> Result<Vec<u8>> {
        if self.bits().div_ceil(8) > len {
            return Err(Error::Invalid("integer does not fit the requested length"));
        }
        Ok(self.encode(len))
    }

    fn encode(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, byte) in out.iter_mut().rev().enumerate() {
            let limb = self.limbs.get(i / 8).copied().unwrap_or(0);
            *byte = limb.to_le_bytes()[i % 8];
        }
        out
    }

    /// The number of significant bits (zero has none).
    #[must_use]
    pub fn bits(&self) -> usize {
        self.limbs.last().map_or(0, |&top| {
            self.limbs.len() * LIMB_BITS - top.leading_zeros() as usize
        })
    }

    /// Is this zero?
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// Is this one?
    #[must_use]
    pub fn is_one(&self) -> bool {
        self.limbs == [1]
    }

    /// Is the low bit set?
    #[must_use]
    pub fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|l| l & 1 == 1)
    }

    /// Bit `i`, counting from the least significant; bits past the top are zero.
    #[must_use]
    pub fn bit(&self, i: usize) -> bool {
        self.limbs
            .get(i / LIMB_BITS)
            .is_some_and(|l| (l >> (i % LIMB_BITS)) & 1 == 1)
    }

    /// `self + other`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] past [`WORK_BITS`].
    pub fn add(&self, other: &Self) -> Result<Self> {
        let (a, b) = if self.limbs.len() >= other.limbs.len() {
            (&self.limbs, &other.limbs)
        } else {
            (&other.limbs, &self.limbs)
        };
        let mut out = Vec::with_capacity(a.len() + 1);
        let mut carry = false;
        for (i, &x) in a.iter().enumerate() {
            let y = b.get(i).copied().unwrap_or(0);
            let (s1, c1) = x.overflowing_add(y);
            let (s2, c2) = s1.overflowing_add(u64::from(carry));
            out.push(s2);
            carry = c1 | c2;
        }
        if carry {
            out.push(1);
        }
        Self::from_limbs(out)
    }

    /// `self - other`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `other > self`.
    pub fn sub(&self, other: &Self) -> Result<Self> {
        if self < other {
            return Err(Error::Invalid("subtraction would be negative"));
        }
        let mut out = self.limbs.clone();
        sub_in_place(&mut out, &other.limbs);
        Self::from_limbs(out)
    }

    /// `self * other`, schoolbook.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if the product could exceed [`WORK_BITS`].
    pub fn mul(&self, other: &Self) -> Result<Self> {
        if self.is_zero() || other.is_zero() {
            return Ok(Self::zero());
        }
        let (al, bl) = (self.limbs.len(), other.limbs.len());
        // The product has at least `a + b - 1` bits; refuse before allocating if that is too many.
        if self.bits() + other.bits() > WORK_BITS + 1 {
            return Err(Error::TooLong("integer exceeds the working size"));
        }
        let mut out = vec![0u64; al + bl];
        for (i, &x) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &y) in other.limbs.iter().enumerate() {
                let t = u128::from(out[i + j]) + u128::from(x) * u128::from(y) + u128::from(carry);
                out[i + j] = lo(t);
                carry = hi(t);
            }
            out[i + bl] = carry;
        }
        Self::from_limbs(out)
    }

    /// `self << n`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] past [`WORK_BITS`].
    pub fn shl(&self, n: usize) -> Result<Self> {
        if self.is_zero() {
            return Ok(Self::zero());
        }
        if self.bits().saturating_add(n) > WORK_BITS {
            return Err(Error::TooLong("integer exceeds the working size"));
        }
        let (limb_shift, bit_shift) = (n / LIMB_BITS, n % LIMB_BITS);
        let mut out = vec![0u64; limb_shift];
        let mut carry = 0u64;
        for &x in &self.limbs {
            if bit_shift == 0 {
                out.push(x);
            } else {
                out.push((x << bit_shift) | carry);
                carry = x >> (LIMB_BITS - bit_shift);
            }
        }
        if carry != 0 {
            out.push(carry);
        }
        Self::from_limbs(out)
    }

    /// `self >> n`.
    #[must_use]
    pub fn shr(&self, n: usize) -> Self {
        let (limb_shift, bit_shift) = (n / LIMB_BITS, n % LIMB_BITS);
        if limb_shift >= self.limbs.len() {
            return Self::zero();
        }
        let src = &self.limbs[limb_shift..];
        let mut out = Vec::with_capacity(src.len());
        for (i, &x) in src.iter().enumerate() {
            if bit_shift == 0 {
                out.push(x);
            } else {
                let next = src.get(i + 1).copied().unwrap_or(0);
                out.push((x >> bit_shift) | (next << (LIMB_BITS - bit_shift)));
            }
        }
        trim(&mut out);
        Self { limbs: out }
    }

    /// Quotient and remainder by binary long division. Variable time, `O(bits * limbs)`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] on division by zero.
    pub fn divrem(&self, d: &Self) -> Result<(Self, Self)> {
        if d.is_zero() {
            return Err(Error::Invalid("division by zero"));
        }
        if self < d {
            return Ok((Self::zero(), self.clone()));
        }
        let dl = d.limbs.len();
        let mut r = vec![0u64; dl + 1];
        let mut q = vec![0u64; self.limbs.len()];
        for i in (0..self.bits()).rev() {
            let mut carry = u64::from(self.bit(i));
            for x in &mut r {
                let next = *x >> 63;
                *x = (*x << 1) | carry;
                carry = next;
            }
            if ge_wide(&r, &d.limbs) {
                sub_in_place(&mut r, &d.limbs);
                q[i / LIMB_BITS] |= 1 << (i % LIMB_BITS);
            }
        }
        Ok((Self::from_limbs(q)?, Self::from_limbs(r)?))
    }

    /// `self mod m`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `m` is zero.
    pub fn rem(&self, m: &Self) -> Result<Self> {
        self.divrem(m).map(|(_, r)| r)
    }

    /// `self * other mod m`. Variable time.
    ///
    /// # Errors
    ///
    /// As [`Uint::mul`] and [`Uint::rem`].
    pub fn mod_mul(&self, other: &Self, m: &Self) -> Result<Self> {
        self.mul(other)?.rem(m)
    }

    /// The inverse of `self` modulo `m` (`m > 1`), by the extended Euclidean algorithm. Variable
    /// time: use it only on public values or where timing is not a concern (key generation in
    /// tests, curve parameters).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `m <= 1` or `self` is not invertible modulo `m`.
    pub fn mod_inverse(&self, m: &Self) -> Result<Self> {
        if m.bits() < 2 {
            return Err(Error::Invalid("modulus must exceed one"));
        }
        let mut r0 = m.clone();
        let mut r1 = self.rem(m)?;
        let mut t0 = Self::zero();
        let mut t1 = Self::one();
        while !r1.is_zero() {
            let (q, r) = r0.divrem(&r1)?;
            let qt = q.mod_mul(&t1, m)?;
            // t0 - q*t1 (mod m)
            let t2 = if t0 >= qt {
                t0.sub(&qt)?
            } else {
                t0.add(m)?.sub(&qt)?
            };
            r0 = r1;
            r1 = r;
            t0 = t1;
            t1 = t2;
        }
        if r0.is_one() {
            Ok(t0)
        } else {
            Err(Error::Invalid("value is not invertible"))
        }
    }

    /// `self ^ exp mod m` for an odd modulus `m > 1`. **Variable time** in `exp` (and everything else):
    /// this is the path for a **public** exponent such as 65537, where it costs about `bits(exp)` Montgomery
    /// squarings and one multiplication per set bit plus a few setup products, with no allocation per
    /// product. Exponents wider than 32 bits use 4-bit windows and skip zero digits.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an even modulus; [`Error::Invalid`] for `m <= 1`.
    pub fn mod_exp(&self, exp: &Self, m: &Self) -> Result<Self> {
        let mont = Mont::new(m)?;
        let k = mont.k;
        let mut scratch = vec![0u64; 3 * k + 2];
        let base = mont.to_mont(&self.rem(m)?, &mut scratch);
        let mut acc = mont.one.clone();
        let mut tmp = vec![0u64; k];
        if exp.bits() <= 32 {
            for i in (0..exp.bits()).rev() {
                mont.sqr(&acc, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
                if exp.bit(i) {
                    mont.mul(&acc, &base, &mut tmp, &mut scratch);
                    core::mem::swap(&mut acc, &mut tmp);
                }
            }
        } else {
            let table = mont.window_table(&base, &mut scratch);
            for w in (0..exp.bits().div_ceil(WINDOW)).rev() {
                for _ in 0..WINDOW {
                    mont.sqr(&acc, &mut tmp, &mut scratch);
                    core::mem::swap(&mut acc, &mut tmp);
                }
                let digit = (0..WINDOW).fold(0usize, |d, b| {
                    d | (usize::from(exp.bit(w * WINDOW + b)) << b)
                });
                if digit != 0 {
                    mont.mul(
                        &acc,
                        &table[digit * k..(digit + 1) * k],
                        &mut tmp,
                        &mut scratch,
                    );
                    core::mem::swap(&mut acc, &mut tmp);
                }
            }
        }
        mont.finish(&acc, &mut scratch)
    }

    /// `self ^ exp mod m` for an odd modulus `m > 1` with a **secret** exponent: fixed 4-bit windows with a
    /// trip count fixed by the width of `m`. Each window is four Montgomery squarings, one constant-time
    /// table select that reads and masks all 16 entries (no secret-indexed address, no secret branch) and one
    /// Montgomery multiplication; a zero digit multiplies by one, so every window does the same work. See
    /// the module documentation for what this does and does not promise.
    ///
    /// The exponent may be secret; the **result must not be**: it is returned as a trimmed [`Uint`], and
    /// trimming branches on the number of leading zero limbs of the result (about 2^-64 per limb for a
    /// random residue, certain for a small one). Use it where the result is public. The fixed-width form
    /// that keeps a secret result secret is crate-private (`rsa_private_block`, used by
    /// [`crate::rsa::RsaPrivateKey::decrypt_pkcs1_v15_fixed`]).
    ///
    /// `self` must already be reduced (`self < m`) and `exp` must have at most as many bits as
    /// `m`; neither is reduced here, because reducing a secret would branch on it.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an even modulus; [`Error::Invalid`] for `m <= 1`, an unreduced
    /// base or an over-long exponent.
    pub fn mod_exp_secret(&self, exp: &Self, m: &Self) -> Result<Self> {
        let mont = Mont::new(m)?;
        let limbs = self.secret_pow(&mont, exp, m)?;
        Self::from_limbs(limbs.to_vec())
    }

    /// The core of [`Uint::mod_exp_secret`]: the result as exactly `k` limbs (no trimming, so no length
    /// depends on the value), in a guard that wipes it. Every intermediate that holds the exponent, the
    /// window table, the running product or the scratch space is also in a guard, so an early `?` return
    /// and a panic wipe them too. The exponent copy is allocated at its final width, so no earlier,
    /// shorter copy of it is left behind by a reallocation.
    fn secret_pow(&self, mont: &Mont, exp: &Self, m: &Self) -> Result<Secret<Vec<u64>>> {
        self.secret_pow_bits(mont, exp, m, m.bits())
    }

    /// [`Uint::secret_pow`] with the number of exponent bits the ladder walks fixed by the caller (a public width)
    /// instead of by the width of `m`: the work depends on `exp_bits` only, never on the value of `exp`. `exp_bits`
    /// must not exceed the width of `m`, and `exp` must have at most `exp_bits` bits.
    fn secret_pow_bits(
        &self,
        mont: &Mont,
        exp: &Self,
        m: &Self,
        exp_bits: usize,
    ) -> Result<Secret<Vec<u64>>> {
        if self >= m {
            return Err(Error::Invalid("base is not reduced"));
        }
        if exp_bits == 0 || exp_bits > m.bits() {
            return Err(Error::Invalid("exponent width outside the modulus width"));
        }
        let nbits = exp_bits;
        if exp.bits() > nbits {
            return Err(Error::Invalid("exponent longer than the modulus"));
        }
        let k = mont.k;
        let mut e = Secret::new(vec![0u64; k]);
        e[..exp.limbs.len()].copy_from_slice(&exp.limbs);
        let mut scratch = Secret::new(vec![0u64; 3 * k + 2]);
        let base = Secret::new(mont.to_mont(self, &mut scratch));
        let table = Secret::new(mont.window_table(&base, &mut scratch));
        let digit = |w: usize| (e[(w * WINDOW) / LIMB_BITS] >> ((w * WINDOW) % LIMB_BITS)) & 0xf;
        let top = nbits.div_ceil(WINDOW) - 1;
        let mut sel = Secret::new(vec![0u64; k]);
        let mut acc = Secret::new(vec![0u64; k]);
        let mut tmp = Secret::new(vec![0u64; k]);
        ct_select(&table, digit(top), &mut acc);
        for w in (0..top).rev() {
            for _ in 0..WINDOW {
                mont.sqr(&acc, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
            ct_select(&table, digit(w), &mut sel);
            mont.mul(&acc, &sel, &mut tmp, &mut scratch);
            core::mem::swap(&mut acc, &mut tmp);
        }
        Ok(Secret::new(mont.finish_fixed(&acc, &mut scratch)))
    }

    /// `self ^ exp mod m` for a **secret** exponent of at most `exp_bits` bits (a public width) and a result that is
    /// public (a finite-field Diffie-Hellman public value): [`Uint::mod_exp_secret`] with the ladder length set by
    /// `exp_bits`, not by the width of `m`, so a short exponent does not pay for the full modulus width.
    ///
    /// # Errors
    ///
    /// As [`Uint::mod_exp_secret`]; [`Error::Invalid`] when `exp_bits` is zero or wider than `m`.
    pub(crate) fn mod_exp_secret_bits(
        &self,
        exp: &Self,
        exp_bits: usize,
        m: &Self,
    ) -> Result<Self> {
        let mont = Mont::new(m)?;
        let limbs = self.secret_pow_bits(&mont, exp, m, exp_bits)?;
        Self::from_limbs(limbs.to_vec())
    }

    /// `self ^ exp mod m` for a secret exponent of at most `exp_bits` bits and a **secret result** (a finite-field
    /// Diffie-Hellman shared secret): exactly `ceil(bits(m) / 8)` big-endian octets in a guard that wipes them. The
    /// result is never built as a [`Uint`], so nothing trims or branches on it.
    ///
    /// # Errors
    ///
    /// As [`Uint::mod_exp_secret_bits`].
    pub(crate) fn mod_exp_secret_block(
        &self,
        exp: &Self,
        exp_bits: usize,
        m: &Self,
    ) -> Result<Secret<Vec<u8>>> {
        let mont = Mont::new(m)?;
        let limbs = self.secret_pow_bits(&mont, exp, m, exp_bits)?;
        Ok(Secret::new(encode_limbs_be(&limbs, m.bits().div_ceil(8))))
    }

    /// The RSA private operation `self ^ d mod n` followed by the public re-check `x ^ e == self`, with the
    /// result as exactly `ceil(bits(n) / 8)` big-endian octets in a guard that wipes it.
    ///
    /// For a decryption the result is the padded plaintext, a secret, so nothing here treats it as a
    /// [`Uint`]: no compare against `n`, no `rem`, no trim, no `bits()`. The value stays a fixed-width limb
    /// vector from the ladder through the re-check (a public-exponent Montgomery exponentiation of the
    /// limbs, branching on the bits of `e` only) to the encoding, and the re-check compares fixed-width
    /// encodings with [`ct::eq`]. `self` is the (public) ciphertext or encoded message, `e` and `n` are
    /// public. The one branch that depends on the secret is the outcome of the re-check, which only
    /// reports a fault.
    ///
    /// # Errors
    ///
    /// As [`Uint::mod_exp_secret`]; [`Error::Invalid`] when the re-check fails.
    #[allow(clippy::many_single_char_names)] // RSA notation: `d`, `e`, `n`, `m`
    pub(crate) fn rsa_private_block(
        &self,
        d: &Self,
        e: &Self,
        n: &Self,
    ) -> Result<Secret<Vec<u8>>> {
        let mont = Mont::new(n)?;
        let k = mont.k;
        let m = self.secret_pow(&mont, d, n)?;
        let mut scratch = Secret::new(vec![0u64; 3 * k + 2]);
        let mut padded = Secret::new(vec![0u64; k]);
        padded.copy_from_slice(&m);
        let base = Secret::new(mont.to_mont_limbs(&padded, &mut scratch));
        let mut acc = Secret::new(mont.one.clone());
        let mut tmp = Secret::new(vec![0u64; k]);
        for i in (0..e.bits()).rev() {
            mont.sqr(&acc, &mut tmp, &mut scratch);
            core::mem::swap(&mut acc, &mut tmp);
            if e.bit(i) {
                mont.mul(&acc, &base, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
        }
        let back = Secret::new(mont.finish_fixed(&acc, &mut scratch));
        let len = n.bits().div_ceil(8);
        let mut c_limbs = vec![0u64; k];
        c_limbs[..self.limbs.len()].copy_from_slice(&self.limbs);
        let back_bytes = Secret::new(encode_limbs_be(&back, len));
        let ok = ct::eq(&back_bytes, &encode_limbs_be(&c_limbs, len));
        if !ok {
            return Err(Error::Invalid(
                "rsa private operation failed its self-check",
            ));
        }
        Ok(Secret::new(encode_limbs_be(&m, len)))
    }
}

/// Big-endian encoding of fixed-width limbs into exactly `len` octets (`len` at most `8 * limbs.len()`).
fn encode_limbs_be(limbs: &[u64], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, byte) in out.iter_mut().rev().enumerate() {
        *byte = limbs[i / 8].to_le_bytes()[i % 8];
    }
    out
}

/// Window width in bits of the exponentiation routines.
const WINDOW: usize = 4;

/// Writes entry `digit` of the flat 16-entry `table` into `out`, reading every entry and combining them with
/// masks: the addresses touched do not depend on `digit`, and nothing branches on it.
fn ct_select(table: &[u64], digit: u64, out: &mut [u64]) {
    #[cfg(test)]
    crate::mont::trace::event(9);
    let k = out.len();
    out.fill(0);
    for (i, entry) in (0u64..16).zip(table.chunks_exact(k)) {
        // 1 when `digit == i`; both are below 16, so `(digit ^ i) - 1` only wraps when they are equal.
        let mask = ((digit ^ i).wrapping_sub(1) >> 63).wrapping_neg();
        let mask = core::hint::black_box(mask);
        for (o, &t) in out.iter_mut().zip(entry) {
            *o |= t & mask;
        }
    }
}

/// Is the (dl+1)-limb `r` at least the dl-limb `d`?
fn ge_wide(r: &[u64], d: &[u64]) -> bool {
    let dl = d.len();
    if r[dl] != 0 {
        return true;
    }
    for i in (0..dl).rev() {
        if r[i] != d[i] {
            return r[i] > d[i];
        }
    }
    true
}

/// `a -= b` in place, where `a >= b` numerically and `a.len() >= b.len()`.
fn sub_in_place(a: &mut [u64], b: &[u64]) {
    let mut borrow = false;
    for (i, x) in a.iter_mut().enumerate() {
        let y = b.get(i).copied().unwrap_or(0);
        let (d1, b1) = x.overflowing_sub(y);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        *x = d2;
        borrow = b1 | b2;
    }
}

/// Montgomery arithmetic modulo an odd `n`, with `R = 2^(64 k)`.
struct Mont {
    n: Vec<u64>,
    k: usize,
    /// `-n^{-1} mod 2^64`.
    n0inv: u64,
    /// `R^2 mod n`.
    rr: Vec<u64>,
    /// `R mod n`, that is, one in the Montgomery domain.
    one: Vec<u64>,
}

impl Mont {
    fn new(m: &Uint) -> Result<Self> {
        if m.bits() < 2 {
            return Err(Error::Invalid("modulus must exceed one"));
        }
        if !m.is_odd() {
            return Err(Error::Unsupported("even modulus"));
        }
        let n = m.limbs.clone();
        let k = n.len();
        let mut inv = n[0];
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inv)));
        }
        let n0inv = inv.wrapping_neg();
        // `R mod n` and `2^64 R mod n` by doubling from `2^(bits - 1)`, which is below `n`: at most
        // `64 k + 64` doublings of a `k`-limb number, instead of the `2 * 64 k` of starting from one.
        let nbits = m.bits();
        let mut x = vec![0u64; k + 1];
        x[(nbits - 1) / LIMB_BITS] = 1 << ((nbits - 1) % LIMB_BITS);
        let double_mod = |x: &mut Vec<u64>| {
            let mut carry = 0u64;
            for l in x.iter_mut() {
                let next = *l >> 63;
                *l = (*l << 1) | carry;
                carry = next;
            }
            if ge_wide(x, &n) {
                sub_in_place(x, &n);
            }
        };
        for _ in 0..k * LIMB_BITS - (nbits - 1) {
            double_mod(&mut x);
        }
        let one = x[..k].to_vec();
        for _ in 0..LIMB_BITS {
            double_mod(&mut x);
        }
        let two64 = x[..k].to_vec();
        let mut mont = Self {
            n,
            k,
            n0inv,
            rr: Vec::new(),
            one,
        };
        // `R^2 mod n` is the Montgomery form of `(2^64)^k = R`: raise the Montgomery form of `2^64` to the
        // power `k` by square-and-multiply, `O(log k)` products. The modulus is public.
        let mut scratch = vec![0u64; 3 * k + 2];
        let mut acc = two64.clone();
        let mut tmp = vec![0u64; k];
        for i in (0..usize::BITS - k.leading_zeros() - 1).rev() {
            mont.sqr(&acc, &mut tmp, &mut scratch);
            core::mem::swap(&mut acc, &mut tmp);
            if (k >> i) & 1 == 1 {
                mont.mul(&acc, &two64, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
        }
        mont.rr = acc;
        Ok(mont)
    }

    #[allow(clippy::many_single_char_names)] // the CIOS algorithm's own notation
    /// Montgomery product `a * b / R mod n` (CIOS), with a branch-free final subtraction. `a`, `b` and `out`
    /// are `k` limbs and `out` must not alias them; `scratch` is at least `3 k + 2` limbs and is clobbered, so
    /// no product allocates.
    fn mul(&self, a: &[u64], b: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        #[cfg(test)]
        crate::mont::trace::event(7);
        let k = self.k;
        let (t, diff) = scratch[..2 * k + 2].split_at_mut(k + 2);
        t.fill(0);
        for &ai in a {
            let mut carry = 0u64;
            for (tj, &bj) in t.iter_mut().zip(b) {
                let v = u128::from(*tj) + u128::from(ai) * u128::from(bj) + u128::from(carry);
                *tj = lo(v);
                carry = hi(v);
            }
            let v = u128::from(t[k]) + u128::from(carry);
            t[k] = lo(v);
            t[k + 1] = hi(v);
            let m = t[0].wrapping_mul(self.n0inv);
            let v = u128::from(t[0]) + u128::from(m) * u128::from(self.n[0]);
            let mut carry = hi(v);
            for j in 1..k {
                let v =
                    u128::from(t[j]) + u128::from(m) * u128::from(self.n[j]) + u128::from(carry);
                t[j - 1] = lo(v);
                carry = hi(v);
            }
            let v = u128::from(t[k]) + u128::from(carry);
            t[k - 1] = lo(v);
            t[k] = t[k + 1] + hi(v);
        }
        // t < 2n: subtract n once, keeping the subtraction iff t >= n, with masks.
        let mut borrow = 0u64;
        for j in 0..k {
            let (d1, b1) = t[j].overflowing_sub(self.n[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = u64::from(b1 | b2);
        }
        let keep_diff = t[k] | (borrow ^ 1);
        let mask = core::hint::black_box(keep_diff.wrapping_neg());
        for j in 0..k {
            out[j] = (diff[j] & mask) | (t[j] & !mask);
        }
    }

    /// Montgomery square `a * a / R mod n`: the off-diagonal products are computed once and doubled, then
    /// one word-by-word reduction. Same contract as [`Mont::mul`]; `scratch` is at least `3 k + 2` limbs.
    #[allow(clippy::many_single_char_names)] // the algorithm's own notation
    fn sqr(&self, a: &[u64], out: &mut [u64], scratch: &mut [u64]) {
        #[cfg(test)]
        crate::mont::trace::event(8);
        let k = self.k;
        let (t, diff) = scratch[..=3 * k].split_at_mut(2 * k + 1);
        t.fill(0);
        for i in 0..k {
            let mut carry = 0u64;
            for j in i + 1..k {
                let v =
                    u128::from(t[i + j]) + u128::from(a[i]) * u128::from(a[j]) + u128::from(carry);
                t[i + j] = lo(v);
                carry = hi(v);
            }
            t[i + k] = carry;
        }
        let mut top = 0u64;
        for x in &mut t[..2 * k] {
            let next = *x >> 63;
            *x = (*x << 1) | top;
            top = next;
        }
        let mut carry = 0u64;
        for i in 0..k {
            let sq = u128::from(a[i]) * u128::from(a[i]);
            let v = u128::from(t[2 * i]) + u128::from(lo(sq)) + u128::from(carry);
            t[2 * i] = lo(v);
            let v = u128::from(t[2 * i + 1]) + u128::from(hi(sq)) + u128::from(hi(v));
            t[2 * i + 1] = lo(v);
            carry = hi(v);
        }
        // Reduction: add `m_i * n << (64 i)` for each limb; the carry out of the top limb lands in t[2k].
        for i in 0..k {
            let m = t[i].wrapping_mul(self.n0inv);
            let mut carry = 0u64;
            for (tj, &nj) in t[i..i + k].iter_mut().zip(&self.n) {
                let v = u128::from(*tj) + u128::from(m) * u128::from(nj) + u128::from(carry);
                *tj = lo(v);
                carry = hi(v);
            }
            for x in &mut t[i + k..=2 * k] {
                let v = u128::from(*x) + u128::from(carry);
                *x = lo(v);
                carry = hi(v);
            }
        }
        let mut borrow = 0u64;
        for j in 0..k {
            let (d1, b1) = t[k + j].overflowing_sub(self.n[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = u64::from(b1 | b2);
        }
        let keep_diff = t[2 * k] | (borrow ^ 1);
        let mask = core::hint::black_box(keep_diff.wrapping_neg());
        for j in 0..k {
            out[j] = (diff[j] & mask) | (t[k + j] & !mask);
        }
    }

    /// `[1, x, x^2, ..., x^15]` in the Montgomery domain, as one flat `16 k`-limb vector.
    fn window_table(&self, x: &[u64], scratch: &mut [u64]) -> Vec<u64> {
        let k = self.k;
        let mut table = vec![0u64; 16 * k];
        table[..k].copy_from_slice(&self.one);
        table[k..2 * k].copy_from_slice(x);
        let mut tmp = vec![0u64; k];
        for i in 2..16 {
            self.mul(&table[(i - 1) * k..i * k], x, &mut tmp, scratch);
            table[i * k..(i + 1) * k].copy_from_slice(&tmp);
        }
        table
    }

    /// Into the Montgomery domain; `x` must be reduced.
    fn to_mont(&self, x: &Uint, scratch: &mut [u64]) -> Vec<u64> {
        let mut padded = Secret::new(vec![0u64; self.k]);
        padded[..x.limbs.len()].copy_from_slice(&x.limbs);
        self.to_mont_limbs(&padded, scratch)
    }

    /// Into the Montgomery domain from exactly `k` limbs (no `Uint`, so no trimming of the value).
    fn to_mont_limbs(&self, x: &[u64], scratch: &mut [u64]) -> Vec<u64> {
        let mut out = vec![0u64; self.k];
        self.mul(x, &self.rr, &mut out, scratch);
        out
    }

    /// Out of the Montgomery domain, as exactly `k` limbs (leading zero limbs kept).
    fn finish_fixed(&self, x: &[u64], scratch: &mut [u64]) -> Vec<u64> {
        let mut one = vec![0u64; self.k];
        one[0] = 1;
        let mut out = vec![0u64; self.k];
        self.mul(x, &one, &mut out, scratch);
        out
    }

    /// Out of the Montgomery domain.
    fn finish(&self, x: &[u64], scratch: &mut [u64]) -> Result<Uint> {
        Uint::from_limbs(self.finish_fixed(x, scratch))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::many_single_char_names)] // RSA notation
    use super::*;

    /// `2^61 - 1` and `2^89 - 1` are prime: a 150-bit modulus of three limbs whose RSA exponent pair is
    /// computed here with the (variable-time, public-value) `mod_inverse`, so no outside tool is involved.
    fn key() -> (Uint, Uint, Uint) {
        let one = Uint::one();
        let p = Uint::one().shl(61).unwrap().sub(&one).unwrap();
        let q = Uint::one().shl(89).unwrap().sub(&one).unwrap();
        let n = p.mul(&q).unwrap();
        let phi = p.sub(&one).unwrap().mul(&q.sub(&one).unwrap()).unwrap();
        let e = Uint::from_u64(65537);
        let d = e.mod_inverse(&phi).unwrap();
        (n, e, d)
    }

    #[test]
    fn the_private_block_has_fixed_width_and_keeps_leading_zeros() {
        let (n, e, d) = key();
        let len = n.bits().div_ceil(8);
        assert_eq!(len, 19);
        // A small message: the result has two zero limbs on top and several zero octets in front.
        let m = Uint::from_u64(0x0102_0304_0506);
        let c = m.mod_exp(&e, &n).unwrap();
        let block = c.rsa_private_block(&d, &e, &n).unwrap();
        let mut want = vec![0u8; len - 6];
        want.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
        assert_eq!(&**block, &want);
        // Agrees with the variable-time public path on a full-width message too.
        let m2 = n.sub(&Uint::from_u64(12345)).unwrap();
        let c2 = m2.mod_exp(&e, &n).unwrap();
        let block2 = c2.rsa_private_block(&d, &e, &n).unwrap();
        assert_eq!(&**block2, &m2.to_be_bytes_padded(len).unwrap());
    }

    #[test]
    fn the_private_block_reports_a_failed_self_check_and_bad_inputs() {
        let (n, e, d) = key();
        let c = Uint::from_u64(0xdead_beef);
        // A wrong public exponent: the re-check cannot reproduce `c`.
        assert!(c.rsa_private_block(&d, &Uint::from_u64(65539), &n).is_err());
        // Not reduced.
        assert!(n.rsa_private_block(&d, &e, &n).is_err());
        // An exponent wider than the modulus.
        let wide = n.shl(1).unwrap();
        assert!(c.rsa_private_block(&wide, &e, &n).is_err());
    }

    #[test]
    fn a_short_exponent_works_without_a_reallocation_copy() {
        // `d` has one limb, the modulus three: the exponent copy is allocated at its final width.
        let (n, _, _) = key();
        let base = Uint::from_u64(0x1234_5678_9abc);
        let exp = Uint::from_u64(0xffff_fff1);
        assert_eq!(
            base.mod_exp_secret(&exp, &n).unwrap(),
            base.mod_exp(&exp, &n).unwrap()
        );
    }

    /// The ladder's exponent copy, window table, base, selected entry, accumulator, spare accumulator and
    /// scratch space, and the result, are all in guards (`secret_pow`), plus the padded base in `to_mont`.
    /// `rsa_private_block` adds the re-check's scratch, padded input, base, accumulators, the re-encrypted
    /// block, and the result bytes. A guard removed from either lowers the count.
    #[test]
    fn the_secret_exponentiation_wipes_every_intermediate() {
        let (n, e, d) = key();
        let c = Uint::from_u64(0xdead_beef);
        let before = ct::observe::nonzero_drops();
        let _ = c.mod_exp_secret(&d, &n).unwrap();
        let ladder = ct::observe::nonzero_drops() - before;
        // e, scratch, base, table, sel, acc, tmp, result, and `to_mont`'s padded base.
        assert_eq!(ladder, 9);
        let before = ct::observe::nonzero_drops();
        let block = c.rsa_private_block(&d, &e, &n).unwrap();
        let all = ct::observe::nonzero_drops() - before;
        // the ladder's 9 (its result is the `m` limbs, dropped inside), then scratch, padded, base, acc, tmp,
        // back, back_bytes; the output block is still alive.
        assert_eq!(all, 9 + 7);
        let live = block.iter().any(|&b| b != 0);
        assert!(live);
        let before = ct::observe::nonzero_drops();
        drop(block);
        assert_eq!(ct::observe::nonzero_drops() - before, 1, "the result block");
    }

    /// The Montgomery products, squarings and table selects `secret_pow` and `rsa_private_block` perform, as a
    /// count and a hash of their order, are the same for every exponent and every base: weight 0, weight 1,
    /// all ones, a single top bit, alternating bits and a scatter, against bases 0, 1, 2, `n - 1` and a
    /// scatter. A secret-dependent skipped multiplication or select changes the trace. The control is the
    /// public-exponent `mod_exp`, whose trace does depend on its exponent, so the probe can see a difference.
    #[test]
    fn secret_exponentiation_performs_the_same_operations_for_every_secret() {
        use crate::mont::trace;
        let (n, e, d) = key();
        let top = n.bits() - 1;
        let all_ones = Uint::one().shl(top).unwrap().sub(&Uint::one()).unwrap();
        let exps = [
            Uint::zero(),
            Uint::one(),
            Uint::from_u64(2),
            Uint::from_u64(0xf),
            Uint::from_u64(0xaaaa_aaaa_aaaa_aaaa),
            Uint::one().shl(top - 1).unwrap(),
            all_ones,
            d.clone(),
        ];
        let bases = [
            Uint::zero(),
            Uint::one(),
            Uint::from_u64(2),
            n.sub(&Uint::one()).unwrap(),
            Uint::from_u64(0xdead_beef_0bad_cafe).shl(40).unwrap(),
        ];
        let (reference, _) = trace::of(|| bases[2].mod_exp_secret(&exps[1], &n).unwrap());
        assert!(
            reference.0 > 4 * 37,
            "the trace must see the ladder: {reference:?}"
        );
        for x in &bases {
            for ex in &exps {
                let (t, _) = trace::of(|| x.mod_exp_secret(ex, &n).unwrap());
                assert_eq!(t, reference, "exponent {ex:?} base {x:?}");
            }
        }
        // The RSA private block: the ladder, the re-check over the public exponent, the encoding.
        let (reference, _) = trace::of(|| bases[2].rsa_private_block(&d, &e, &n));
        for x in [&bases[1], &bases[3], &bases[4]] {
            // Only a value that is a valid private-operation input matters here: a self-check failure is the
            // same trace as a success, because the check runs to its end either way.
            let (t, _) = trace::of(|| x.rsa_private_block(&d, &e, &n));
            assert_eq!(t, reference, "base {x:?}");
        }
        // Control: the public path does different work for different exponents.
        let b = Uint::from_u64(3);
        let (t_low, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0x10001), &n).unwrap());
        let (t_high, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0xffff_ffff), &n).unwrap());
        assert_ne!(t_low, t_high);
    }
}
