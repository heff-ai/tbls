//! Fixed-width Montgomery arithmetic over an odd modulus, shared by X25519, P-256 and P-384.
//!
//! Elements are `[u64; N]` little-endian limbs. Values held in Montgomery form are only produced and consumed
//! through [`Field`]; plain integers (scalars, encodings) enter through [`Field::to_mont`].
//!
//! Side channels: every loop here runs a number of iterations fixed by `N`, indices never depend on element
//! values, and selection is done with full-width masks rather than branches. Rust gives no guarantee that the
//! optimiser keeps masked code branch-free, and `u64` multiplication is variable-time on a few embedded cores;
//! the masks are passed through [`core::hint::black_box`] as a best-effort barrier. The exponent in [`Field::pow`]
//! is always a public modulus-derived constant, so its digit-dependent branch and table index leak nothing.

// Justified allows for this module: names such as `a`, `b`, `x2` mirror the published formulas so the code can
// be read against them line by line; the `as` casts split a wide product into limbs or take one octet of a limb
// and are lossless by construction (the discarded bits are handled by the paired high half); `from_mont` and
// `to_mont` are field operations taking `&self` (the modulus), not conversions of `self`.
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::wrong_self_convention
)]

use core::hint::black_box;

/// `a + b + carry`, returning `(sum, carry_out)`.
const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = a as u128 + b as u128 + carry as u128;
    (t as u64, (t >> 64) as u64)
}

/// `a - b - borrow`, returning `(difference, borrow_out)` with `borrow_out` in `{0, 1}`.
const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = (a as u128).wrapping_sub(b as u128 + borrow as u128);
    (t as u64, ((t >> 64) as u64) & 1)
}

/// `a + b * c + d`; the result always fits in 128 bits.
const fn mac(a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    let t = a as u128 + (b as u128) * (c as u128) + d as u128;
    (t as u64, (t >> 64) as u64)
}

pub(crate) const fn add_n<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut out = [0u64; N];
    let mut carry = 0;
    let mut i = 0;
    while i < N {
        let (s, c) = adc(a[i], b[i], carry);
        out[i] = s;
        carry = c;
        i += 1;
    }
    (out, carry)
}

const fn sub_n<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut out = [0u64; N];
    let mut borrow = 0;
    let mut i = 0;
    while i < N {
        let (d, br) = sbb(a[i], b[i], borrow);
        out[i] = d;
        borrow = br;
        i += 1;
    }
    (out, borrow)
}

/// `2 * x mod m` for `x < m`, evaluated at compile time for constants only.
const fn dbl_mod<const N: usize>(x: &[u64; N], m: &[u64; N]) -> [u64; N] {
    let mut r = [0u64; N];
    let mut carry = 0;
    let mut i = 0;
    while i < N {
        r[i] = (x[i] << 1) | carry;
        carry = x[i] >> 63;
        i += 1;
    }
    let (d, borrow) = sub_n(&r, m);
    if carry == 1 || borrow == 0 { d } else { r }
}

const fn hex_digit(c: u8) -> u64 {
    match c {
        b'0'..=b'9' => (c - b'0') as u64,
        b'a'..=b'f' => (c - b'a' + 10) as u64,
        b'A'..=b'F' => (c - b'A' + 10) as u64,
        _ => panic!("not a hex digit"),
    }
}

/// Parses exactly `16 * N` big-endian hex digits into limbs. Compile-time use only.
pub(crate) const fn hex_limbs<const N: usize>(s: &str) -> [u64; N] {
    let b = s.as_bytes();
    assert!(b.len() == 16 * N, "wrong hex length");
    let mut out = [0u64; N];
    let mut i = 0;
    while i < b.len() {
        let from_end = b.len() - 1 - i;
        out[from_end / 16] |= hex_digit(b[i]) << (4 * (from_end % 16));
        i += 1;
    }
    out
}

/// `x * 2^(64 N) mod m` for `x < m`: the Montgomery form of a compile-time constant.
pub(crate) const fn to_mont_const<const N: usize>(x: &[u64; N], m: &[u64; N]) -> [u64; N] {
    let mut r = *x;
    let mut i = 0;
    while i < 64 * N {
        r = dbl_mod(&r, m);
        i += 1;
    }
    r
}

/// All-ones when `bit == 1`, all-zeros when `bit == 0`.
#[inline]
pub(crate) fn mask(bit: u64) -> u64 {
    black_box(0u64.wrapping_sub(bit & 1))
}

/// `a` when `m` is all-ones, `b` when it is all-zeros.
#[inline]
pub(crate) fn select<const N: usize>(m: u64, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
    let mut out = [0u64; N];
    let mut i = 0;
    while i < N {
        out[i] = (a[i] & m) | (b[i] & !m);
        i += 1;
    }
    out
}

/// Swaps `a` and `b` when `m` is all-ones.
#[inline]
pub(crate) fn cswap<const N: usize>(m: u64, a: &mut [u64; N], b: &mut [u64; N]) {
    #[cfg(test)]
    trace::event(5);
    let mut i = 0;
    while i < N {
        let t = m & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
        i += 1;
    }
}

/// `1` when every limb is zero, else `0`, without branching.
#[inline]
pub(crate) fn is_zero_bit<const N: usize>(a: &[u64; N]) -> u64 {
    let mut acc = 0u64;
    let mut i = 0;
    while i < N {
        acc |= a[i];
        i += 1;
    }
    ((acc | acc.wrapping_neg()) >> 63) ^ 1
}

/// Reads a big-endian integer of at most `8 N` octets.
pub(crate) fn limbs_from_be<const N: usize>(bytes: &[u8]) -> [u64; N] {
    assert!(bytes.len() <= 8 * N, "integer too wide");
    let mut out = [0u64; N];
    for (i, b) in bytes.iter().rev().enumerate() {
        out[i / 8] |= u64::from(*b) << (8 * (i % 8));
    }
    out
}

/// Reads a little-endian integer of at most `8 N` octets.
pub(crate) fn limbs_from_le<const N: usize>(bytes: &[u8]) -> [u64; N] {
    assert!(bytes.len() <= 8 * N, "integer too wide");
    let mut out = [0u64; N];
    for (i, b) in bytes.iter().enumerate() {
        out[i / 8] |= u64::from(*b) << (8 * (i % 8));
    }
    out
}

/// Writes limbs as big-endian into `out`: the low `out.len()` octets, which may be fewer than `8 N` when the integer is
/// known to fit (a 521-bit value in 66 octets); the dropped high octets are zero by the callers' construction.
pub(crate) fn limbs_to_be<const N: usize>(x: &[u64; N], out: &mut [u8]) {
    assert!(out.len() <= 8 * N, "output width");
    for (i, o) in out.iter_mut().rev().enumerate() {
        *o = (x[i / 8] >> (8 * (i % 8))) as u8;
    }
}

/// Writes limbs as little-endian into `out`, which must be exactly `8 N` octets.
pub(crate) fn limbs_to_le<const N: usize>(x: &[u64; N], out: &mut [u8]) {
    assert!(out.len() == 8 * N, "output width");
    for (i, o) in out.iter_mut().enumerate() {
        *o = (x[i / 8] >> (8 * (i % 8))) as u8;
    }
}

/// `true` when `a < b` as integers. The body is one fixed-length subtraction with no data-dependent branch
/// (it used to be named `lt_vartime`, which overstated the leak); callers branch on the result, so they
/// may only do so to reject.
pub(crate) fn lt<const N: usize>(a: &[u64; N], b: &[u64; N]) -> bool {
    sub_n(a, b).1 == 1
}

/// Overwrites a buffer with zeros in a way the optimiser is asked not to elide. Best effort: safe Rust has
/// no volatile write, so this relies on [`black_box`].
pub(crate) fn wipe(buf: &mut [u8]) {
    crate::ct::zeroize(buf);
}

/// Secret limbs (a private scalar, a nonce, an inverse of a nonce, a shared coordinate), overwritten when the
/// guard drops, on every exit path. Best effort, see [`crate::ct`]: copies made into registers or temporaries
/// by the arithmetic are not reached.
pub(crate) type SecretLimbs<const N: usize> = crate::ct::Secret<[u64; N]>;

/// An odd prime modulus with its Montgomery constants.
#[derive(Clone, Copy)]
pub(crate) struct Field<const N: usize> {
    pub(crate) m: [u64; N],
    n0: u64,
    r2: [u64; N],
    one: [u64; N],
    m_minus_2: [u64; N],
}

impl<const N: usize> Field<N> {
    /// Builds the constants for the odd modulus `m`, at compile time.
    pub(crate) const fn new(m: [u64; N]) -> Self {
        assert!(m[0] & 1 == 1, "modulus must be odd");
        // Newton iteration for m0^-1 modulo 2^64; m0 * m0 == 1 (mod 8) gives three correct bits to start.
        let mut inv = m[0];
        let mut i = 0;
        while i < 6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inv)));
            i += 1;
        }
        let n0 = inv.wrapping_neg();
        let mut one = [0u64; N];
        one[0] = 1;
        let mut r = one;
        let mut i = 0;
        while i < 64 * N {
            r = dbl_mod(&r, &m);
            i += 1;
        }
        let mont_one = r;
        let mut i = 0;
        while i < 64 * N {
            r = dbl_mod(&r, &m);
            i += 1;
        }
        let mut two = [0u64; N];
        two[0] = 2;
        let (m_minus_2, _) = sub_n(&m, &two);
        Self {
            m,
            n0,
            r2: r,
            one: mont_one,
            m_minus_2,
        }
    }

    /// The Montgomery form of 1.
    pub(crate) const fn one(&self) -> [u64; N] {
        self.one
    }

    /// Montgomery product `a * b / R mod m`, for `a * b < m * R`.
    pub(crate) fn mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        #[cfg(test)]
        trace::event(1);
        let mut t = [0u64; N];
        let mut hi = 0u64;
        for &ai in a {
            let mut carry = 0;
            for j in 0..N {
                (t[j], carry) = mac(t[j], ai, b[j], carry);
            }
            let (h, hi2) = adc(hi, carry, 0);
            let mi = t[0].wrapping_mul(self.n0);
            let (_, mut carry) = mac(t[0], mi, self.m[0], 0);
            for j in 1..N {
                (t[j - 1], carry) = mac(t[j], mi, self.m[j], carry);
            }
            let (top, c) = adc(h, carry, 0);
            t[N - 1] = top;
            hi = hi2 + c;
        }
        let (d, borrow) = sub_n(&t, &self.m);
        let take_d = mask(hi | (borrow ^ 1));
        select(take_d, &d, &t)
    }

    /// Montgomery square. A dedicated squaring (off-diagonal products doubled, then a separate reduction) was
    /// written and measured: with this module's fixed-size array loops it came out slower than `mul(a, a)` on
    /// x86-64 (about 20 to 25 percent on P-256 ECDH), so squaring is the multiplier.
    pub(crate) fn sqr(&self, a: &[u64; N]) -> [u64; N] {
        self.mul(a, a)
    }

    pub(crate) fn add(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        #[cfg(test)]
        trace::event(2);
        let (s, carry) = add_n(a, b);
        let (d, borrow) = sub_n(&s, &self.m);
        select(mask(carry | (borrow ^ 1)), &d, &s)
    }

    pub(crate) fn sub(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        #[cfg(test)]
        trace::event(3);
        let (d, borrow) = sub_n(a, b);
        let (e, _) = add_n(&d, &self.m);
        select(mask(borrow), &e, &d)
    }

    /// Subtracts the modulus once if `x >= m`. Valid for `x < 2 m`.
    pub(crate) fn reduce_once(&self, x: &[u64; N]) -> [u64; N] {
        #[cfg(test)]
        trace::event(4);
        let (d, borrow) = sub_n(x, &self.m);
        select(mask(borrow ^ 1), &d, x)
    }

    /// Enters Montgomery form. Accepts any `x < 2^(64 N)`; the result is fully reduced.
    pub(crate) fn to_mont(&self, x: &[u64; N]) -> [u64; N] {
        self.mul(x, &self.r2)
    }

    /// Leaves Montgomery form, returning the canonical integer.
    pub(crate) fn from_mont(&self, x: &[u64; N]) -> [u64; N] {
        let mut one = [0u64; N];
        one[0] = 1;
        self.mul(x, &one)
    }

    /// `a ^ e` for a public exponent `e`: fixed 4-bit windows. Which table entry is read, and whether a
    /// multiplication happens, depend on the bits of `e` only; `a` may be secret.
    pub(crate) fn pow(&self, a: &[u64; N], e: &[u64; N]) -> [u64; N] {
        let mut table = [self.one; 16];
        table[1] = *a;
        for i in 2..16 {
            table[i] = if i % 2 == 0 {
                self.sqr(&table[i / 2])
            } else {
                self.mul(&table[i - 1], a)
            };
        }
        let mut r = self.one;
        for w in (0..16 * N).rev() {
            for _ in 0..4 {
                r = self.sqr(&r);
            }
            let digit = ((e[w / 16] >> (4 * (w % 16))) & 15) as usize;
            if digit != 0 {
                r = self.mul(&r, &table[digit]);
            }
        }
        r
    }

    /// `a ^ -1` by Fermat's little theorem; the inverse of zero is zero. The modulus must be prime.
    pub(crate) fn inv(&self, a: &[u64; N]) -> [u64; N] {
        self.pow(a, &self.m_minus_2)
    }
}

/// The sequence of field and table operations a computation performs, as an event count and a rolling hash, so
/// that a unit test can assert that two secret inputs make the same sequence. A secret-dependent branch that
/// skips or adds a field operation, a table select or a swap changes it; a branch that only changes which
/// operands an operation reads does not (the timing harness and the source review cover that). Per thread.
#[cfg(test)]
pub(crate) mod trace {
    extern crate std;
    use core::cell::Cell;

    std::thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
        static HASH: Cell<u64> = const { Cell::new(0xcbf2_9ce4_8422_2325) };
    }

    /// Records one operation of kind `op` (FNV-1a over the kinds, in order).
    pub(crate) fn event(op: u8) {
        COUNT.with(|c| c.set(c.get() + 1));
        HASH.with(|h| h.set((h.get() ^ u64::from(op)).wrapping_mul(0x0100_0000_01b3)));
    }

    /// Runs `f` and returns the `(count, hash)` of the operations it recorded on this thread.
    pub(crate) fn of<R>(f: impl FnOnce() -> R) -> ((u64, u64), R) {
        let (c0, h0) = (COUNT.with(Cell::get), HASH.with(Cell::get));
        COUNT.with(|c| c.set(0));
        HASH.with(|h| h.set(0xcbf2_9ce4_8422_2325));
        let r = f();
        let out = (COUNT.with(Cell::get), HASH.with(Cell::get));
        COUNT.with(|c| c.set(c0));
        HASH.with(|h| h.set(h0));
        (out, r)
    }
}
