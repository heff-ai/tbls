//! Short Weierstrass curves with `a = -3` (P-256, P-384) over [`crate::mont::Field`].
//!
//! Points are projective `(X : Y : Z)` and use the complete addition and doubling formulas of Renes, Costello and
//! Batina (EUROCRYPT 2016, algorithms 4 and 6 for `a = -3`). Complete means one formula covers every pair of inputs,
//! including doubling, the identity and inverses, so no input needs a special case and none can steer control flow.
//! The identity is `(0 : 1 : 0)`.
//!
//! Secret-scalar multiplication ([`Curve::mul`]) is a fixed 4-bit window over all `64 N` bits with a constant-time
//! table select, so the sequence of field operations and memory accesses does not depend on the scalar.
//! [`Curve::mul_add_vartime`] is the separate, variable-time double-scalar path for signature verification.

// Justified allows for this module: names such as `a`, `b`, `x2` mirror the published formulas so the code can
// be read against them line by line; the `as` casts split a wide product into limbs or take one octet of a limb
// and are lossless by construction (the discarded bits are handled by the paired high half); `from_mont` and
// `to_mont` are field operations taking `&self` (the modulus), not conversions of `self`.
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::wrong_self_convention
)]

use crate::mont::{Field, hex_limbs, is_zero_bit, mask, to_mont_const};

/// A projective point with coordinates in Montgomery form.
#[derive(Clone, Copy)]
pub(crate) struct Proj<const N: usize> {
    pub(crate) x: [u64; N],
    pub(crate) y: [u64; N],
    pub(crate) z: [u64; N],
}

impl<const N: usize> crate::ct::Wipe for Proj<N> {
    fn wipe(&mut self) {
        crate::ct::zeroize_u64(&mut self.x);
        crate::ct::zeroize_u64(&mut self.y);
        crate::ct::zeroize_u64(&mut self.z);
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        [&self.x, &self.y, &self.z]
            .iter()
            .all(|l| l.iter().all(|&w| w == 0))
    }
}

/// Curve constants. `fp` is the base field, `fnn` the field of scalars modulo the group order `n`.
pub(crate) struct Curve<const N: usize> {
    pub(crate) fp: Field<N>,
    pub(crate) fnn: Field<N>,
    /// `b`, Montgomery form.
    b: [u64; N],
    /// Base point, Montgomery form.
    gx: [u64; N],
    gy: [u64; N],
}

impl<const N: usize> Curve<N> {
    /// All arguments are big-endian hex of exactly `16 N` digits, as printed in SP 800-186.
    pub(crate) const fn new(p: &str, n: &str, b: &str, gx: &str, gy: &str) -> Self {
        let pl = hex_limbs::<N>(p);
        Self {
            fp: Field::new(pl),
            fnn: Field::new(hex_limbs::<N>(n)),
            b: to_mont_const(&hex_limbs::<N>(b), &pl),
            gx: to_mont_const(&hex_limbs::<N>(gx), &pl),
            gy: to_mont_const(&hex_limbs::<N>(gy), &pl),
        }
    }

    /// The group order `n`.
    pub(crate) const fn order(&self) -> &[u64; N] {
        &self.fnn.m
    }

    pub(crate) fn infinity(&self) -> Proj<N> {
        Proj {
            x: [0; N],
            y: self.fp.one(),
            z: [0; N],
        }
    }

    pub(crate) fn generator(&self) -> Proj<N> {
        Proj {
            x: self.gx,
            y: self.gy,
            z: self.fp.one(),
        }
    }

    /// Lifts affine coordinates (Montgomery form) to a projective point.
    pub(crate) fn from_affine(&self, x: &[u64; N], y: &[u64; N]) -> Proj<N> {
        Proj {
            x: *x,
            y: *y,
            z: self.fp.one(),
        }
    }

    /// `y^2 == x^3 - 3 x + b` for affine coordinates in Montgomery form.
    pub(crate) fn on_curve(&self, x: &[u64; N], y: &[u64; N]) -> bool {
        let f = &self.fp;
        let y2 = f.sqr(y);
        let x2 = f.sqr(x);
        let x3 = f.mul(&x2, x);
        let three_x = f.add(&f.add(x, x), x);
        let rhs = f.add(&f.sub(&x3, &three_x), &self.b);
        let diff = f.sub(&y2, &rhs);
        is_zero_bit(&diff) == 1
    }

    /// Complete addition (RCB 2016, algorithm 4, `a = -3`).
    pub(crate) fn add(&self, p: &Proj<N>, q: &Proj<N>) -> Proj<N> {
        let f = &self.fp;
        let b = &self.b;
        let (x1, y1, z1) = (&p.x, &p.y, &p.z);
        let (x2, y2, z2) = (&q.x, &q.y, &q.z);
        let mut t0 = f.mul(x1, x2);
        let mut t1 = f.mul(y1, y2);
        let mut t2 = f.mul(z1, z2);
        let mut t3 = f.add(x1, y1);
        let mut t4 = f.add(x2, y2);
        t3 = f.mul(&t3, &t4);
        t4 = f.add(&t0, &t1);
        t3 = f.sub(&t3, &t4);
        t4 = f.add(y1, z1);
        let mut x3 = f.add(y2, z2);
        t4 = f.mul(&t4, &x3);
        x3 = f.add(&t1, &t2);
        t4 = f.sub(&t4, &x3);
        x3 = f.add(x1, z1);
        let mut y3 = f.add(x2, z2);
        x3 = f.mul(&x3, &y3);
        y3 = f.add(&t0, &t2);
        y3 = f.sub(&x3, &y3);
        let mut z3 = f.mul(b, &t2);
        x3 = f.sub(&y3, &z3);
        z3 = f.add(&x3, &x3);
        x3 = f.add(&x3, &z3);
        z3 = f.sub(&t1, &x3);
        x3 = f.add(&t1, &x3);
        y3 = f.mul(b, &y3);
        t1 = f.add(&t2, &t2);
        t2 = f.add(&t1, &t2);
        y3 = f.sub(&y3, &t2);
        y3 = f.sub(&y3, &t0);
        t1 = f.add(&y3, &y3);
        y3 = f.add(&t1, &y3);
        t1 = f.add(&t0, &t0);
        t0 = f.add(&t1, &t0);
        t0 = f.sub(&t0, &t2);
        t1 = f.mul(&t4, &y3);
        t2 = f.mul(&t0, &y3);
        y3 = f.mul(&x3, &z3);
        y3 = f.add(&y3, &t2);
        x3 = f.mul(&t3, &x3);
        x3 = f.sub(&x3, &t1);
        z3 = f.mul(&t4, &z3);
        t1 = f.mul(&t3, &t0);
        z3 = f.add(&z3, &t1);
        Proj {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete doubling (RCB 2016, algorithm 6, `a = -3`).
    pub(crate) fn double(&self, p: &Proj<N>) -> Proj<N> {
        let f = &self.fp;
        let b = &self.b;
        let (x, y, z) = (&p.x, &p.y, &p.z);
        let mut t0 = f.sqr(x);
        let t1 = f.sqr(y);
        let mut t2 = f.sqr(z);
        let mut t3 = f.mul(x, y);
        t3 = f.add(&t3, &t3);
        let mut z3 = f.mul(x, z);
        z3 = f.add(&z3, &z3);
        let mut y3 = f.mul(b, &t2);
        y3 = f.sub(&y3, &z3);
        let mut x3 = f.add(&y3, &y3);
        y3 = f.add(&x3, &y3);
        x3 = f.sub(&t1, &y3);
        y3 = f.add(&t1, &y3);
        y3 = f.mul(&x3, &y3);
        x3 = f.mul(&x3, &t3);
        t3 = f.add(&t2, &t2);
        t2 = f.add(&t2, &t3);
        z3 = f.mul(b, &z3);
        z3 = f.sub(&z3, &t2);
        z3 = f.sub(&z3, &t0);
        t3 = f.add(&z3, &z3);
        z3 = f.add(&z3, &t3);
        t3 = f.add(&t0, &t0);
        t0 = f.add(&t3, &t0);
        t0 = f.sub(&t0, &t2);
        t0 = f.mul(&t0, &z3);
        y3 = f.add(&y3, &t0);
        t0 = f.mul(y, z);
        t0 = f.add(&t0, &t0);
        z3 = f.mul(&t0, &z3);
        x3 = f.sub(&x3, &z3);
        z3 = f.mul(&t0, &t1);
        z3 = f.add(&z3, &z3);
        z3 = f.add(&z3, &z3);
        Proj {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `[0 * p, 1 * p, ..., 15 * p]`. The sequence of operations does not depend on `p`.
    fn window_table(&self, p: &Proj<N>) -> [Proj<N>; 16] {
        let mut t = [self.infinity(); 16];
        t[1] = *p;
        for i in 2..16 {
            t[i] = if i % 2 == 0 {
                self.double(&t[i / 2])
            } else {
                self.add(&t[i - 1], p)
            };
        }
        t
    }

    /// `t[digit]` for `digit < 16`, reading every entry and combining them with masks, so the memory
    /// access pattern does not depend on `digit`.
    fn select_entry(t: &[Proj<N>; 16], digit: u64) -> Proj<N> {
        #[cfg(test)]
        crate::mont::trace::event(6);
        let mut out = Proj {
            x: [0; N],
            y: [0; N],
            z: [0; N],
        };
        for (i, e) in (0u64..).zip(t.iter()) {
            // 1 when `digit == i`; both are below 16, so `(digit ^ i) - 1` only wraps when they are equal.
            let m = mask((digit ^ i).wrapping_sub(1) >> 63);
            for j in 0..N {
                out.x[j] |= e.x[j] & m;
                out.y[j] |= e.y[j] & m;
                out.z[j] |= e.z[j] & m;
            }
        }
        out
    }

    /// `k * p` for a plain-integer scalar `k` (little-endian limbs), which may be **secret**.
    ///
    /// Fixed 4-bit windows over all `64 N` bits, most significant first: every window is four doublings, one
    /// constant-time table select over all 16 entries and one complete addition (digit zero selects the
    /// identity, which the complete formula absorbs). The sequence of field operations, the branches and the
    /// memory addresses depend only on `N`, never on `k` or `p`.
    pub(crate) fn mul(&self, k: &[u64; N], p: &Proj<N>) -> Proj<N> {
        let table = self.window_table(p);
        let digit = |w: usize| (k[w / 16] >> (4 * (w % 16))) & 15;
        let top = 16 * N - 1;
        let mut acc = Self::select_entry(&table, digit(top));
        for w in (0..top).rev() {
            for _ in 0..4 {
                acc = self.double(&acc);
            }
            acc = self.add(&acc, &Self::select_entry(&table, digit(w)));
        }
        acc
    }

    /// `u * p + v * q` for **public** scalars (Shamir's trick: one shared chain of doublings, 4-bit windows
    /// of both scalars interleaved).
    ///
    /// Variable time on purpose: it skips zero windows and starts at the first non-zero one, and indexes the
    /// tables by the digits. Only signature verification uses it, where `u`, `v`, `p` and `q` are all derived
    /// from public values. Never call it with a secret scalar; [`Curve::mul`] is the secret path.
    pub(crate) fn mul_add_vartime(
        &self,
        u: &[u64; N],
        p: &Proj<N>,
        v: &[u64; N],
        q: &Proj<N>,
    ) -> Proj<N> {
        let tp = self.window_table(p);
        let tq = self.window_table(q);
        let digit = |k: &[u64; N], w: usize| ((k[w / 16] >> (4 * (w % 16))) & 15) as usize;
        let mut acc = self.infinity();
        let mut started = false;
        for w in (0..16 * N).rev() {
            if started {
                for _ in 0..4 {
                    acc = self.double(&acc);
                }
            }
            for (k, t) in [(u, &tp), (v, &tq)] {
                let d = digit(k, w);
                if d != 0 {
                    acc = if started { self.add(&acc, &t[d]) } else { t[d] };
                    started = true;
                }
            }
        }
        acc
    }

    /// Affine coordinates in Montgomery form, or `None` for the identity.
    pub(crate) fn to_affine(&self, p: &Proj<N>) -> Option<([u64; N], [u64; N])> {
        if is_zero_bit(&p.z) == 1 {
            return None;
        }
        let zi = self.fp.inv(&p.z);
        Some((self.fp.mul(&p.x, &zi), self.fp.mul(&p.y, &zi)))
    }
}

/// Generates the key and ECDH API of one NIST curve in the module that invokes it. The module must define
/// `CURVE: Curve<$n>` and use the lengths given here.
macro_rules! nist_curve_api {
    ($n:literal, $scalar_len:literal, $point_len:literal, $name:literal, $top_mask:literal) => {
        use crate::ct::Secret;
        use crate::error::Error;
        use crate::mont::{SecretLimbs, limbs_from_be, limbs_to_be, lt, wipe};

        /// Length in octets of a private scalar, a coordinate and the ECDH shared secret.
        pub const SCALAR_LEN: usize = $scalar_len;
        /// Length in octets of an uncompressed SEC1 point: `0x04 || X || Y`.
        pub const POINT_LEN: usize = $point_len;

        /// A private key: an integer `d` with `1 <= d <= n - 1`, held as big-endian octets.
        ///
        /// The value is never printed by `Debug` and is overwritten when dropped (best effort: see the crate's
        /// side-channel notes in `docs/notes/ec.md`).
        pub struct SecretKey([u8; SCALAR_LEN]);

        impl core::fmt::Debug for SecretKey {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!($name, " SecretKey(..)"))
            }
        }

        impl Drop for SecretKey {
            fn drop(&mut self) {
                wipe(&mut self.0);
            }
        }

        impl SecretKey {
            /// Accepts `bytes` as a private key when it is exactly [`SCALAR_LEN`] octets and in `[1, n - 1]`.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`] or [`Error::TooLong`] for a wrong length, [`Error::Invalid`] when the
            /// integer is zero or not below the group order.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() < SCALAR_LEN {
                    return Err(Error::Truncated);
                }
                if bytes.len() > SCALAR_LEN {
                    return Err(Error::TooLong("private scalar"));
                }
                let d = limbs_from_be::<$n>(bytes);
                if is_zero_bit(&d) == 1 || !lt(&d, CURVE.order()) {
                    return Err(Error::Invalid("private scalar outside [1, n-1]"));
                }
                let mut out = [0u8; SCALAR_LEN];
                out.copy_from_slice(bytes);
                Ok(Self(out))
            }

            /// Key generation by rejection sampling (FIPS 186-5 A.2.2, which converts by the discard method of A.4.2 so
            /// that `d = x + 1` for `x` in `[0, n-2]`; this code instead takes the octets as `d` and accepts `[1, n-1]`,
            /// an equivalent-distribution process with a different mapping): the caller supplies
            /// [`SCALAR_LEN`] octets from a cryptographically secure source, and this crate has no source of
            /// its own. The octets are used as the key when they fall in `[1, n - 1]`. For P-521 the order has 521 bits
            /// and the octets 528, so the seven high bits of the first octet are discarded before the range check
            /// (rejection sampling on 521 bits); for P-256 and P-384 nothing is discarded.
            ///
            /// # Errors
            ///
            /// [`Error::Invalid`] when the octets are out of range (about 2^-32 for P-256, about 2^-194 for P-384, about
            /// 2^-260 for P-521); the caller draws fresh octets and calls again. Never reuse rejected octets.
            pub fn from_random_octets(octets: &[u8]) -> Result<Self, Error> {
                if octets.len() != SCALAR_LEN {
                    return Self::from_bytes(octets);
                }
                let mut masked = [0u8; SCALAR_LEN];
                masked.copy_from_slice(octets);
                masked[0] &= $top_mask;
                let key = Self::from_bytes(&masked);
                wipe(&mut masked);
                key
            }

            /// The private scalar as big-endian octets. Handle with the care owed to the key itself.
            #[must_use]
            pub fn expose_bytes(&self) -> [u8; SCALAR_LEN] {
                self.0
            }

            /// The scalar as limbs, wiped when the returned guard drops.
            pub(crate) fn limbs(&self) -> SecretLimbs<$n> {
                Secret::new(limbs_from_be::<$n>(&self.0))
            }

            /// The matching public key `d * G`.
            #[must_use]
            pub fn public_key(&self) -> PublicKey {
                let q = CURVE.mul(&self.limbs(), &CURVE.generator());
                let (x, y) = CURVE
                    .to_affine(&q)
                    .expect("d in [1, n-1] cannot give the identity");
                PublicKey::from_affine_mont(&x, &y)
            }
        }

        /// A validated public key: an uncompressed point that is on the curve and is not the identity.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct PublicKey([u8; POINT_LEN]);

        impl PublicKey {
            fn from_affine_mont(x: &[u64; $n], y: &[u64; $n]) -> Self {
                let mut out = [0u8; POINT_LEN];
                out[0] = 4;
                let (xb, yb) = out[1..].split_at_mut(SCALAR_LEN);
                limbs_to_be(&CURVE.fp.from_mont(x), xb);
                limbs_to_be(&CURVE.fp.from_mont(y), yb);
                Self(out)
            }

            /// Parses and validates a SEC1 uncompressed point, the only form TLS 1.3 carries for this curve
            /// (RFC 8446 4.2.8.2).
            ///
            /// Checks, in order: exact length, the `0x04` form octet, both coordinates below `p`, and that
            /// `(x, y)` satisfies the curve equation. The identity has no uncompressed encoding and is
            /// refused by the form octet and length checks. Subgroup membership needs no check: the
            /// cofactor is 1.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`], [`Error::TooLong`] or [`Error::Invalid`].
            pub fn from_sec1_uncompressed(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() < POINT_LEN {
                    return Err(Error::Truncated);
                }
                if bytes.len() > POINT_LEN {
                    return Err(Error::TooLong("uncompressed point"));
                }
                if bytes[0] != 4 {
                    return Err(Error::Invalid("not an uncompressed point"));
                }
                let x = limbs_from_be::<$n>(&bytes[1..=SCALAR_LEN]);
                let y = limbs_from_be::<$n>(&bytes[1 + SCALAR_LEN..]);
                if !lt(&x, &CURVE.fp.m) || !lt(&y, &CURVE.fp.m) {
                    return Err(Error::Invalid("coordinate not below p"));
                }
                if !CURVE.on_curve(&CURVE.fp.to_mont(&x), &CURVE.fp.to_mont(&y)) {
                    return Err(Error::Invalid("point not on the curve"));
                }
                let mut out = [0u8; POINT_LEN];
                out.copy_from_slice(bytes);
                Ok(Self(out))
            }

            /// The SEC1 uncompressed encoding `0x04 || X || Y`.
            #[must_use]
            pub fn to_sec1_uncompressed(&self) -> [u8; POINT_LEN] {
                self.0
            }

            /// Affine coordinates in Montgomery form.
            pub(crate) fn affine_mont(&self) -> ([u64; $n], [u64; $n]) {
                let x = limbs_from_be::<$n>(&self.0[1..=SCALAR_LEN]);
                let y = limbs_from_be::<$n>(&self.0[1 + SCALAR_LEN..]);
                (CURVE.fp.to_mont(&x), CURVE.fp.to_mont(&y))
            }
        }

        /// The ECDH shared secret `Z`: the x-coordinate of the shared point, always [`SCALAR_LEN`] octets with
        /// leading zeros kept (RFC 8446 7.4.2). It is redacted from `Debug` and overwritten when dropped.
        pub struct SharedSecret([u8; SCALAR_LEN]);

        impl SharedSecret {
            /// The secret octets.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8; SCALAR_LEN] {
                &self.0
            }
        }

        impl core::fmt::Debug for SharedSecret {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!($name, " SharedSecret(..)"))
            }
        }

        impl Drop for SharedSecret {
            fn drop(&mut self) {
                wipe(&mut self.0);
            }
        }

        /// ECDH (ECKAS-DH1 with the identity KDF, as TLS 1.3 uses it): the x-coordinate of `d * Q`.
        ///
        /// The peer key is already validated by [`PublicKey`]. Because `n` is prime and the cofactor is 1, a
        /// valid `Q` and `d` in `[1, n - 1]` never produce the identity; that case is still checked.
        ///
        /// # Errors
        ///
        /// [`Error::Invalid`] if the product is the identity (unreachable for validated inputs).
        pub fn ecdh(secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret, Error> {
            let (x, y) = peer.affine_mont();
            let shared = Secret::new(CURVE.mul(&secret.limbs(), &CURVE.from_affine(&x, &y)));
            let Some((sx, sy)) = CURVE.to_affine(&shared) else {
                return Err(Error::Invalid("shared point is the identity"));
            };
            let (sx, _sy) = (SecretLimbs::<$n>::new(sx), SecretLimbs::<$n>::new(sy));
            let plain = SecretLimbs::<$n>::new(CURVE.fp.from_mont(&sx));
            let mut out = [0u8; SCALAR_LEN];
            limbs_to_be(&plain, &mut out);
            let shared_secret = SharedSecret(out);
            wipe(&mut out);
            Ok(shared_secret)
        }
    };
}

pub(crate) use nist_curve_api;
