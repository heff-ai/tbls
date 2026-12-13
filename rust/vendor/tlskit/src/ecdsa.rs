//! ECDSA over P-256 and P-384 (FIPS 186-5 6.4): verification, signing with a caller-supplied nonce, and
//! deterministic signing per RFC 6979.
//!
//! The crate has no hash function here: callers pass the already-computed digest `H(M)`. Digests longer than the
//! group order are truncated to the leftmost bits and shorter ones are zero-extended on the left (FIPS 186-5
//! 6.4.1 step 2, RFC 6979 2.3.2). Signatures are the raw fixed-width `r || s` or the DER `ECDSA-Sig-Value`
//! (RFC 3279 2.2.3, RFC 5480), parsed here by hand under strict DER rules.

use alloc::vec::Vec;

/// A keyed MAC supplied by the caller for RFC 6979 deterministic signing. It must be HMAC over the same hash
/// that produced the digest being signed (RFC 6979 3.2 uses one hash for everything).
///
/// The `key` and the `parts` handed to [`Hmac::mac`] include the private scalar and the RFC 6979 state `K`
/// and `V`; this crate wipes its own copies, but what the implementation keeps (its key schedule, its
/// buffers, the returned `Vec` before this crate wipes it) is out of this crate's hands, so an implementation
/// should wipe its own state too.
pub trait Hmac {
    /// Output length in octets, the hash length.
    fn output_len(&self) -> usize;
    /// HMAC of the concatenation of `parts` under `key`.
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8>;
}

/// Generates the ECDSA API of one curve as a module of this one.
macro_rules! ecdsa_curve {
    ($modname:ident, $curve:ident, $n:literal, $len:literal, $qbits:literal, $top:literal) => {
        /// ECDSA over the curve of the same name.
        pub mod $modname {
            use super::Hmac;
            use crate::$curve::{CURVE, PublicKey, SecretKey};
            use crate::ct::Secret;
            use crate::error::Error;
            use crate::mont::{
                SecretLimbs, is_zero_bit, limbs_from_be, limbs_to_be, lt, wipe,
            };
            use alloc::vec::Vec;

            /// Octets in `r`, in `s`, and in a digest-sized integer on this curve.
            pub const SCALAR_LEN: usize = $len;
            /// Octets in a raw `r || s` signature.
            pub const SIGNATURE_LEN: usize = 2 * $len;
            /// Largest DER `ECDSA-Sig-Value` for this curve (both integers full width with a pad octet, and the
            /// one-octet long-form length of the SEQUENCE when the body reaches 128 octets, as on P-521).
            pub const MAX_DER_LEN: usize = 2 * (2 + $len + 1) + if 2 * (2 + $len + 1) >= 0x80 { 3 } else { 2 };

            /// Bits of the last octet of an order-sized integer that exceed the order's bit length (0 for P-256 and
            /// P-384, 7 for P-521, whose order has 521 bits in 66 octets).
            const EXCESS_BITS: u32 = 8 * $len as u32 - $qbits;

            /// `x >> EXCESS_BITS` for a whole-width integer: `bits2int` of RFC 6979 2.3.2 keeps the leftmost
            /// `qlen` bits of an input that is longer than `qlen`.
            fn drop_excess_bits(mut x: [u64; $n]) -> [u64; $n] {
                if EXCESS_BITS == 0 {
                    return x;
                }
                for i in 0..$n {
                    let hi = if i + 1 < $n { x[i + 1] } else { 0 };
                    x[i] = (x[i] >> EXCESS_BITS) | (hi << (64 - EXCESS_BITS));
                }
                x
            }

            /// `bits2int` of RFC 6979 2.3.2 followed by one conditional subtraction of `n`. An input of at least
            /// [`SCALAR_LEN`] octets keeps its leftmost `qlen` bits (the first [`SCALAR_LEN`] octets, shifted right by
            /// the excess); a shorter one is taken as it is.
            fn digest_to_scalar(digest: &[u8]) -> [u64; $n] {
                let e = if digest.len() >= $len {
                    drop_excess_bits(limbs_from_be::<$n>(&digest[..$len]))
                } else {
                    limbs_from_be::<$n>(digest)
                };
                CURVE.fnn.reduce_once(&e)
            }

            fn x_mod_n(x_mont: &[u64; $n]) -> [u64; $n] {
                CURVE.fnn.reduce_once(&CURVE.fp.from_mont(x_mont))
            }

            /// Core of FIPS 186-5 6.4.1 steps 4 to 9 for a given `k`; `None` when `r` or `s` is zero.
            fn sign_scalar(d: &SecretKey, e: &[u64; $n], k: &[u64; $n]) -> Option<([u64; $n], [u64; $n])> {
                // `rp = k * G` and its affine y are functions of the nonce; only `x` (as `r`) is published.
                let rp = Secret::new(CURVE.mul(k, &CURVE.generator()));
                let (x, y) = CURVE.to_affine(&rp)?;
                let _y = SecretLimbs::<$n>::new(y);
                let r = x_mod_n(&x);
                if is_zero_bit(&r) == 1 {
                    return None;
                }
                let f = &CURVE.fnn;
                let km = SecretLimbs::<$n>::new(f.to_mont(k));
                let kinv = SecretLimbs::<$n>::new(f.inv(&km));
                let rm = f.to_mont(&r);
                let dm = SecretLimbs::<$n>::new(f.to_mont(&d.limbs()));
                let em = f.to_mont(e);
                let sm = SecretLimbs::<$n>::new(f.mul(&kinv, &f.add(&em, &f.mul(&rm, &dm))));
                let s = f.from_mont(&sm);
                if is_zero_bit(&s) == 1 {
                    return None;
                }
                Some((r, s))
            }

            fn pack(r: &[u64; $n], s: &[u64; $n]) -> [u8; SIGNATURE_LEN] {
                let mut out = [0u8; SIGNATURE_LEN];
                let (rb, sb) = out.split_at_mut($len);
                limbs_to_be(r, rb);
                limbs_to_be(s, sb);
                out
            }

            fn in_range(v: &[u64; $n]) -> bool {
                is_zero_bit(v) == 0 && lt(v, CURVE.order())
            }

            /// Signs `digest` with the caller-chosen nonce `k` (big-endian, [`SCALAR_LEN`] octets).
            ///
            /// The nonce must be uniformly random and secret, or derived by RFC 6979; reusing or biasing it
            /// reveals the private key. Prefer [`sign_deterministic`].
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`]/[`Error::TooLong`] for the wrong nonce width, [`Error::Invalid`] when `k`
            /// is outside `[1, n-1]` or yields `r = 0` or `s = 0` (choose another nonce).
            pub fn sign_with_nonce(
                key: &SecretKey,
                digest: &[u8],
                k: &[u8],
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                if k.len() < $len {
                    return Err(Error::Truncated);
                }
                if k.len() > $len {
                    return Err(Error::TooLong("nonce"));
                }
                let kl = SecretLimbs::<$n>::new(limbs_from_be::<$n>(k));
                if !in_range(&kl) {
                    return Err(Error::Invalid("nonce outside [1, n-1]"));
                }
                let e = digest_to_scalar(digest);
                match sign_scalar(key, &e, &kl) {
                    Some((r, s)) => Ok(pack(&r, &s)),
                    None => Err(Error::Invalid("nonce gives r or s equal to zero")),
                }
            }

            /// Deterministic ECDSA (RFC 6979 3.2) using the caller's HMAC. Like RFC 6979 3.4 it loops on `r = 0`, and
            /// it also loops on `s = 0`, where FIPS 186-5 6.4.1 step 11 says to output failure (both about 2^-256). `digest` is `H(M)` and `hmac` must
            /// be HMAC with the same `H`.
            ///
            /// # Errors
            ///
            /// [`Error::Unsupported`] when the HMAC output length is zero.
            pub fn sign_deterministic<H: Hmac>(
                key: &SecretKey,
                digest: &[u8],
                hmac: &H,
            ) -> Result<[u8; SIGNATURE_LEN], Error> {
                let hlen = hmac.output_len();
                if hlen == 0 {
                    return Err(Error::Unsupported("zero-length HMAC"));
                }
                // A full copy of the private scalar; wiped when `x` drops, on every exit.
                let x = Secret::new(key.expose_bytes());
                let e = digest_to_scalar(digest);
                let mut h_oct = [0u8; $len];
                limbs_to_be(&e, &mut h_oct);

                let mut v = alloc::vec![1u8; hlen];
                let mut kk = alloc::vec![0u8; hlen];
                for tag in [0u8, 1u8] {
                    let nk = hmac.mac(&kk, &[&v, &[tag], &x[..], &h_oct]);
                    wipe(&mut kk);
                    kk = nk;
                    let nv = hmac.mac(&kk, &[&v]);
                    wipe(&mut v);
                    v = nv;
                }
                let result = loop {
                    let mut t: Vec<u8> = Vec::with_capacity($len + hlen);
                    while t.len() < $len {
                        let nv = hmac.mac(&kk, &[&v]);
                        wipe(&mut v);
                        v = nv;
                        t.extend_from_slice(&v);
                    }
                    // RFC 6979 3.2 step h.3: `k = bits2int(T)`, the leftmost `qlen` bits of `T`.
                    let k = SecretLimbs::<$n>::new(drop_excess_bits(limbs_from_be::<$n>(&t[..$len])));
                    wipe(&mut t);
                    if in_range(&k) {
                        if let Some((r, s)) = sign_scalar(key, &e, &k) {
                            break pack(&r, &s);
                        }
                    }
                    let nk = hmac.mac(&kk, &[&v, &[0u8]]);
                    wipe(&mut kk);
                    kk = nk;
                    let nv = hmac.mac(&kk, &[&v]);
                    wipe(&mut v);
                    v = nv;
                };
                wipe(&mut kk);
                wipe(&mut v);
                Ok(result)
            }

            /// Verifies a raw `r || s` signature over `digest` (FIPS 186-5 6.4.2).
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`]/[`Error::TooLong`] for a wrong signature width and [`Error::Invalid`]
            /// when `r` or `s` is outside `[1, n-1]` or the signature does not verify.
            pub fn verify(key: &PublicKey, digest: &[u8], signature: &[u8]) -> Result<(), Error> {
                if signature.len() < SIGNATURE_LEN {
                    return Err(Error::Truncated);
                }
                if signature.len() > SIGNATURE_LEN {
                    return Err(Error::TooLong("signature"));
                }
                let r = limbs_from_be::<$n>(&signature[..$len]);
                let s = limbs_from_be::<$n>(&signature[$len..]);
                if !in_range(&r) || !in_range(&s) {
                    return Err(Error::Invalid("r or s outside [1, n-1]"));
                }
                let f = &CURVE.fnn;
                let e = digest_to_scalar(digest);
                let sinv = f.inv(&f.to_mont(&s));
                let u = f.from_mont(&f.mul(&f.to_mont(&e), &sinv));
                let v = f.from_mont(&f.mul(&f.to_mont(&r), &sinv));
                let (qx, qy) = key.affine_mont();
                // Everything here is public, so the variable-time double-scalar path is used (see
                // `Curve::mul_add_vartime`): u * G + v * Q in one chain of doublings.
                let sum = CURVE.mul_add_vartime(
                    &u,
                    &CURVE.generator(),
                    &v,
                    &CURVE.from_affine(&qx, &qy),
                );
                if x_matches_r(&sum, &r) {
                    Ok(())
                } else {
                    Err(Error::Invalid("signature rejected"))
                }
            }

            /// `x(P) mod n == r` for a projective `P`, without inverting `Z`: `x = X / Z`, and `x mod n` is
            /// `r` exactly when `x == r` or `x == r + n` (the latter only when `r + n < p`). The identity
            /// (`Z == 0`) never matches. Public data only.
            fn x_matches_r(p: &crate::weier::Proj<$n>, r: &[u64; $n]) -> bool {
                let fp = &CURVE.fp;
                if is_zero_bit(&p.z) == 1 {
                    return false;
                }
                if fp.mul(&fp.to_mont(r), &p.z) == p.x {
                    return true;
                }
                let (rn, carry) = crate::mont::add_n(r, CURVE.order());
                carry == 0
                    && lt(&rn, &fp.m)
                    && fp.mul(&fp.to_mont(&rn), &p.z) == p.x
            }

            #[cfg(test)]
            mod tests {
                use super::{CURVE, x_matches_r};
                use crate::weier::Proj;

                /// The `r + n` branch of the inversion-free check needs a point whose x lies in `[n, p)`, which
                /// a real signature reaches with probability about 2^-128 on these curves; so the function is
                /// driven directly with a projective `(X : Y : Z)` built from chosen values.
                #[test]
                fn x_matches_r_accepts_r_and_r_plus_n_only() {
                    let fp = &CURVE.fp;
                    let at = |v: &[u64; $n], z: &[u64; $n]| Proj {
                        x: fp.mul(&fp.to_mont(v), z),
                        y: fp.one(),
                        z: *z,
                    };
                    let mut r = [0u64; $n];
                    r[0] = 5;
                    let mut zl = [0u64; $n];
                    zl[0] = 7;
                    zl[1] = 3;
                    let z = fp.to_mont(&zl);
                    assert!(x_matches_r(&at(&r, &z), &r), "x == r");
                    let (rn, carry) = crate::mont::add_n(&r, CURVE.order());
                    assert_eq!(carry, 0);
                    assert!(x_matches_r(&at(&rn, &z), &r), "x == r + n");
                    let mut r2 = r;
                    r2[0] += 1;
                    assert!(!x_matches_r(&at(&r, &z), &r2));
                    assert!(!x_matches_r(&at(&rn, &z), &r2));
                    let mut big = *CURVE.order();
                    big[0] -= 1; // n - 1: n - 1 + n is not below p, so only x == r can match
                    assert!(x_matches_r(&at(&big, &z), &big));
                    let mut inf = at(&r, &z);
                    inf.z = [0; $n];
                    assert!(!x_matches_r(&inf, &r), "the identity never matches");
                }

                /// A deterministic stand-in MAC (not HMAC: only the signing control flow is under test here).
                struct FakeMac;

                impl super::Hmac for FakeMac {
                    fn output_len(&self) -> usize {
                        32
                    }
                    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> alloc::vec::Vec<u8> {
                        let mut out = [0u8; 32];
                        let mut s = 0x9e37_79b9_7f4a_7c15u64;
                        for b in key.iter().chain(parts.iter().flat_map(|p| p.iter())) {
                            s = (s ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3).rotate_left(13);
                        }
                        for (i, o) in out.iter_mut().enumerate() {
                            s = s.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(i as u64 + 1);
                            *o = (s >> 56) as u8;
                        }
                        out.to_vec()
                    }
                }

                fn test_key() -> super::SecretKey {
                    let mut d = [0x5au8; $len];
                    d[0] = 0x11 & $top;
                    super::SecretKey::from_bytes(&d).expect("in range")
                }

                /// The secret values `sign_deterministic` holds are in wiping guards: the copy of the private
                /// scalar, the nonce, its inverse, `d` and the products in Montgomery form, and the point
                /// `k * G`. Each guard that drops holding a non-zero value is counted (see `ct::observe`), so
                /// removing a guard from `sign_scalar` or `sign_deterministic` lowers the count. Wiping itself is
                /// not observable from safe Rust except through the guard's own post-condition, which the guard
                /// asserts in test builds.
                #[test]
                fn deterministic_signing_wipes_key_nonce_and_inverse() {
                    let key = test_key();
                    let digest = [0xa5u8; 32];
                    let before = crate::ct::observe::nonzero_drops();
                    let sig = super::sign_deterministic(&key, &digest, &FakeMac).expect("signs");
                    let wiped = crate::ct::observe::nonzero_drops() - before;
                    // x (key copy), k, rp, y, km, kinv, dm and the `limbs()` it came from, sm.
                    assert_eq!(wiped, 9, "guards that held a secret when dropped");
                    let again = super::sign_deterministic(&key, &digest, &FakeMac).expect("signs");
                    assert_eq!(sig, again, "deterministic");
                    assert!(super::verify(&key.public_key(), &digest, &sig).is_ok());
                }

                #[test]
                fn signing_with_a_nonce_wipes_the_nonce_and_its_inverse() {
                    let key = test_key();
                    let mut k = [0x33u8; $len];
                    k[0] = 0x01;
                    let before = crate::ct::observe::nonzero_drops();
                    let sig = super::sign_with_nonce(&key, &[7u8; 32], &k).expect("signs");
                    let wiped = crate::ct::observe::nonzero_drops() - before;
                    // kl, rp, y, km, kinv, dm and its `limbs()`, sm.
                    assert_eq!(wiped, 8);
                    assert!(super::verify(&key.public_key(), &[7u8; 32], &sig).is_ok());
                }

                /// Scalars as big-endian octets for the trace tests: one, two, `n - 1`, the weight-one top bit, all
                /// bits set below the top byte, an alternating pattern and a scatter.
                fn shapes() -> alloc::vec::Vec<[u8; $len]> {
                    let mut out = alloc::vec::Vec::new();
                    for last in [1u8, 2] {
                        let mut v = [0u8; $len];
                        v[$len - 1] = last;
                        out.push(v);
                    }
                    let mut nm1 = *CURVE.order();
                    nm1[0] -= 1;
                    let mut v = [0u8; $len];
                    crate::mont::limbs_to_be(&nm1, &mut v);
                    out.push(v);
                    let mut v = [0u8; $len];
                    v[0] = ($top >> 1) + 1;
                    out.push(v);
                    let mut v = [0xffu8; $len];
                    v[0] = $top >> 1;
                    out.push(v);
                    let mut v = [0xa5u8; $len];
                    v[0] &= $top;
                    out.push(v);
                    let mut v = [0u8; $len];
                    for (i, b) in v.iter_mut().enumerate() {
                        *b = u8::try_from(i & 0xff).unwrap().wrapping_mul(37).wrapping_add(11);
                    }
                    v[0] = 0x31 & $top;
                    out.push(v);
                    out
                }

                /// The secret-scalar operations (the multiplier, the nonce inversion by a fixed exponent, the
                /// signature scalars) perform the same sequence of field operations and table selects for every
                /// private key, nonce and digest: the trace of `sign_with_nonce`, `ecdh` and `public_key` is
                /// the same for scalars of every shape. A skipped addition on a zero window digit, a
                /// short-cut inversion or a conditional field operation changes it. The control is
                /// `mul_add_vartime`, which does depend on its (public) scalars.
                #[test]
                fn secret_scalar_operations_perform_the_same_operations_for_every_secret() {
                    use crate::mont::trace;
                    let shapes = shapes();
                    let peer = test_key().public_key();
                    let digest = [0x42u8; 32];
                    let (sign_ref, _) = trace::of(|| super::sign_with_nonce(&test_key(), &digest, &shapes[2]).unwrap());
                    let (ecdh_ref, _) = trace::of(|| crate::$curve::ecdh(&test_key(), &peer).unwrap());
                    let (pub_ref, _) = trace::of(|| test_key().public_key());
                    assert!(sign_ref.0 > 1000 && ecdh_ref.0 > 1000 && pub_ref.0 > 1000, "the trace must see the multiplier");
                    for d in &shapes {
                        let key = super::SecretKey::from_bytes(d).expect("in range");
                        let (t, _) = trace::of(|| crate::$curve::ecdh(&key, &peer).unwrap());
                        assert_eq!(t, ecdh_ref, "ecdh, scalar {d:?}");
                        let (t, _) = trace::of(|| key.public_key());
                        assert_eq!(t, pub_ref, "public_key, scalar {d:?}");
                        for k in &shapes {
                            let (t, r) = trace::of(|| super::sign_with_nonce(&key, &digest, k));
                            r.expect("signs");
                            assert_eq!(t, sign_ref, "sign, key {d:?} nonce {k:?}");
                        }
                    }
                    for dg in [&[0u8; 32][..], &[0xffu8; 32][..], &[1u8][..], &[]] {
                        let (t, r) = trace::of(|| super::sign_with_nonce(&test_key(), dg, &shapes[5]));
                        r.expect("signs");
                        assert_eq!(t, sign_ref, "digest {dg:?}");
                    }
                    // Control: the verification path skips zero windows, so its work depends on its scalars.
                    let g = CURVE.generator();
                    let (lo, _) = trace::of(|| CURVE.mul_add_vartime(&[1; $n], &g, &[1; $n], &g));
                    let (hi, _) = trace::of(|| CURVE.mul_add_vartime(&[u64::MAX; $n], &g, &[u64::MAX; $n], &g));
                    assert_ne!(lo, hi);
                }

                #[test]
                fn ecdh_wipes_the_scalar_copy_and_the_shared_point() {
                    let a = test_key();
                    let mut other = [0x77u8; $len];
                    other[0] = 0x01;
                    let b = super::SecretKey::from_bytes(&other).expect("in range");
                    let before = crate::ct::observe::nonzero_drops();
                    let s1 = crate::$curve::ecdh(&a, &b.public_key()).expect("agrees");
                    let wiped = crate::ct::observe::nonzero_drops() - before - 1; // minus `b.public_key()`'s scalar copy
                    // the scalar limbs, the shared point, its affine x and y, the plain x.
                    assert_eq!(wiped, 5);
                    let s2 = crate::$curve::ecdh(&b, &a.public_key()).expect("agrees");
                    assert_eq!(s1.as_bytes(), s2.as_bytes());
                }
            }

            /// Verifies a DER `ECDSA-Sig-Value` signature; see [`parse_der`] for the strictness applied.
            ///
            /// # Errors
            ///
            /// Everything [`parse_der`] and [`verify`] return.
            pub fn verify_der(key: &PublicKey, digest: &[u8], der: &[u8]) -> Result<(), Error> {
                verify(key, digest, &parse_der(der)?)
            }

            /// Decodes `SEQUENCE { INTEGER r, INTEGER s }` to raw `r || s` under strict DER.
            ///
            /// Refused: any tag other than `30`/`02`; non-minimal lengths and every long form but the one-octet `81 LL` of a
            /// SEQUENCE body of at least 128 octets (only P-521 reaches it; INTEGER lengths are always short form); length mismatches and trailing
            /// octets; empty integers; negative integers; redundant leading zero octets; integers wider than
            /// the group order. Range (`1..n-1`) is checked by [`verify`].
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`] or [`Error::Invalid`].
            pub fn parse_der(der: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
                if der.len() < 2 {
                    return Err(Error::Truncated);
                }
                if der[0] != 0x30 {
                    return Err(Error::Invalid("signature is not a SEQUENCE"));
                }
                // Short form below 128; the one-octet long form `81 LL` only for LL >= 128 (minimal DER), which a
                // P-521 signature needs (its body can reach 138 octets). Anything else is refused.
                let (body_len, header) = if der[1] & 0x80 == 0 {
                    (usize::from(der[1]), 2)
                } else {
                    if der[1] != 0x81 {
                        return Err(Error::Invalid("non-minimal or oversized DER length"));
                    }
                    if der.len() < 3 {
                        return Err(Error::Truncated);
                    }
                    if der[2] < 0x80 {
                        return Err(Error::Invalid("non-minimal or oversized DER length"));
                    }
                    (usize::from(der[2]), 3)
                };
                let body = &der[header..];
                if body.len() < body_len {
                    return Err(Error::Truncated);
                }
                if body.len() > body_len {
                    return Err(Error::Invalid("trailing octets after signature"));
                }
                let (r, rest) = take_integer(body)?;
                let (s, rest) = take_integer(rest)?;
                if !rest.is_empty() {
                    return Err(Error::Invalid("trailing octets inside signature"));
                }
                let mut out = [0u8; SIGNATURE_LEN];
                out[$len - r.len()..$len].copy_from_slice(r);
                out[SIGNATURE_LEN - s.len()..].copy_from_slice(s);
                Ok(out)
            }

            /// One DER INTEGER; returns its magnitude without the pad octet, and the remainder.
            fn take_integer(input: &[u8]) -> Result<(&[u8], &[u8]), Error> {
                if input.len() < 2 {
                    return Err(Error::Truncated);
                }
                if input[0] != 0x02 {
                    return Err(Error::Invalid("expected INTEGER"));
                }
                if input[1] & 0x80 != 0 {
                    return Err(Error::Invalid("non-minimal or oversized DER length"));
                }
                let len = usize::from(input[1]);
                if input.len() < 2 + len {
                    return Err(Error::Truncated);
                }
                if len == 0 {
                    return Err(Error::Invalid("empty INTEGER"));
                }
                let (content, rest) = input[2..].split_at(len);
                if content[0] & 0x80 != 0 {
                    return Err(Error::Invalid("negative INTEGER"));
                }
                let mag = if content[0] == 0 && len > 1 {
                    if content[1] & 0x80 == 0 {
                        return Err(Error::Invalid("non-minimal INTEGER"));
                    }
                    &content[1..]
                } else {
                    content
                };
                if mag.len() > $len {
                    return Err(Error::Invalid("INTEGER wider than the group order"));
                }
                Ok((mag, rest))
            }

            /// Encodes a raw `r || s` signature as DER `ECDSA-Sig-Value`.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`]/[`Error::TooLong`] for the wrong width.
            pub fn encode_der(signature: &[u8]) -> Result<Vec<u8>, Error> {
                if signature.len() < SIGNATURE_LEN {
                    return Err(Error::Truncated);
                }
                if signature.len() > SIGNATURE_LEN {
                    return Err(Error::TooLong("signature"));
                }
                let mut body = Vec::with_capacity(MAX_DER_LEN);
                for part in signature.chunks($len) {
                    let first = part.iter().position(|b| *b != 0).unwrap_or($len - 1);
                    let mag = &part[first..];
                    body.push(0x02);
                    let pad = mag[0] & 0x80 != 0;
                    body.push(u8::try_from(mag.len() + usize::from(pad)).expect("short length"));
                    if pad {
                        body.push(0);
                    }
                    body.extend_from_slice(mag);
                }
                let mut out = Vec::with_capacity(body.len() + 3);
                out.push(0x30);
                if body.len() >= 0x80 {
                    out.push(0x81);
                }
                out.push(u8::try_from(body.len()).expect("one-octet length"));
                out.extend_from_slice(&body);
                Ok(out)
            }
        }
    };
}

ecdsa_curve!(p256, p256, 4, 32, 256, 0xff);
ecdsa_curve!(p384, p384, 6, 48, 384, 0xff);
ecdsa_curve!(p521, p521, 9, 66, 521, 0x01);
