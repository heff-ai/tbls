//! RSA for TLS: signature verification, encryption to a public key and, for a later server role,
//! the private-key operations.
//!
//! Schemes (RFC 8017): RSASSA-PKCS1-v1_5 (section 8.2), RSASSA-PSS (section 8.1, EMSA-PSS in
//! section 9.1, MGF1 in appendix B.2.1) and RSAES-PKCS1-v1_5 (section 7.2). The caller extracts the
//! modulus and exponent from the certificate; this crate parses no X.509.
//!
//! # Design
//!
//! * Verification is **re-encode and compare**: the expected encoded message is built from the
//!   claimed hash and compared whole with the one recovered from the signature. Nothing is ever
//!   parsed out of the recovered block, which is what defeats Bleichenbacher-style forgeries with
//!   a small public exponent. All verification failures return one error value, so the caller
//!   cannot tell padding failures from digest failures.
//! * Verification functions take the **message digest** the caller computed, plus the [`HashAlg`]
//!   that names it. RSASSA-PSS must hash internally (MGF1 and the salted hash), so those functions
//!   also take an [`RsaHasher`], a one-method trait the caller implements over its hash module.
//! * There is no randomness here. Encryption and PSS signing take the random bytes (`PS`, the
//!   salt) from the caller.
//! * Keys are checked on construction: odd modulus of 1024 to 16384 bits, odd public exponent of
//!   at least 3 and at most 256 bits, below the modulus. Exponent 3 is accepted (certificates
//!   with it exist and must verify); [`RsaPublicKey::has_conventional_exponent`] lets a policy
//!   layer refuse it.
//!
//! RSA key exchange in TLS 1.2 is deprecated (RFC 10015, section 4: clients MUST NOT offer and
//! servers MUST NOT select RSA cipher suites). [`RsaPublicKey::encrypt_pkcs1_v15`] and the matching
//! decrypt are kept as primitives only; a handshake engine should refuse that key exchange unless
//! the caller sets an explicit flag.
//!
//! # Private keys and timing
//!
//! [`RsaPrivateKey`] holds `(n, e, d)` and exponentiates with [`Uint::mod_exp_secret`]. No CRT,
//! so a fault cannot reveal a factor; the result is re-checked with the public exponent before it
//! is released. No blinding. See [`crate::bignum`] for the honest limits of the constant-time
//! claim; padding checks in [`RsaPrivateKey::decrypt_pkcs1_v15_fixed`] are mask based, the generic
//! [`RsaPrivateKey::decrypt_pkcs1_v15`] is not and is an oracle if misused.
//!
//! The private operation keeps the decrypted block on fixed-width limbs from the exponentiation through
//! the public-exponent re-check to its encoding: no comparison against `n`, no `rem`, no trimming and no
//! `bits()` is applied to it, so none of those variable-time `Uint` operations sees a plaintext. The block,
//! the exponent copy and every intermediate of the ladder live in guards that overwrite them when they drop
//! (`fill(0)` plus [`core::hint::black_box`]; safe Rust has no volatile store, so this is best effort and does
//! not reach copies in registers or earlier stack slots). The one branch that depends on the secret is
//! the outcome of the re-check, which reports a fault and nothing about the plaintext.

use crate::bignum::{MAX_BITS, Uint};
use crate::ct::{self, Secret};
use crate::error::{Error, Result};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// The smallest modulus accepted, in bits.
pub const MIN_MODULUS_BITS: usize = 1024;

/// The longest public exponent accepted, in bits.
pub const MAX_EXPONENT_BITS: usize = 256;

const BAD_SIGNATURE: Error = Error::Invalid("rsa signature invalid");

/// A hash function named in a `DigestInfo` or used inside RSASSA-PSS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    /// SHA-1 (legacy; certificates only).
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl HashAlg {
    /// The digest length in octets.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// The DER `DigestInfo` up to, but excluding, the digest (RFC 8017 section 9.2, note 1).
    #[must_use]
    pub const fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha1 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ],
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }

    /// The DER `DigestInfo` up to, but excluding, the digest, with the `AlgorithmIdentifier.parameters` field absent
    /// (RFC 5246 section 4.7): the same as [`HashAlg::digest_info_prefix`] without the two octets `05 00`, and the two
    /// enclosing lengths two less.
    #[must_use]
    pub const fn digest_info_prefix_without_null(self) -> &'static [u8] {
        match self {
            Self::Sha1 => &[
                0x30, 0x1f, 0x30, 0x07, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x04, 0x14,
            ],
            Self::Sha256 => &[
                0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x3f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x4f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x04, 0x40,
            ],
        }
    }
}

/// How [`RsaPublicKey::verify_pkcs1_v15_with_policy`] treats the `DigestInfo` of an RSASSA-PKCS1-v1_5 signature.
///
/// RFC 5246 section 4.7 says an implementation MUST accept a `DigestInfo` whose `AlgorithmIdentifier.parameters` are
/// absent as well as the NULL that RFC 8017 section 9.2 writes (a statement of TLS 1.2; RFC 9846 Appendix D keeps the
/// TLS 1.2 wire text). Accepting the absent form is also what lets a forger widen the set of blocks a verifier takes,
/// and the Wycheproof suite files the case under `acceptable` with the flag `MissingNull`. The default is therefore
/// [`RsaVerifyPolicy::Strict`], a documented deviation from RFC 5246 section 4.7 (decision D23) until the owner flips
/// it. Under either value the check stays a whole-block comparison against the canonical encoding(s): there is no
/// `DigestInfo` parser, so no other deviation (BER lengths, extra fields, trailing data) is ever accepted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RsaVerifyPolicy {
    /// Only the DER block of RFC 8017 section 9.2 with the explicit NULL parameters verifies (the default).
    #[default]
    Strict,
    /// Also accept the one other canonical DER encoding, with the `parameters` field absent (RFC 5246 section 4.7).
    AcceptMissingNullParameters,
}

/// The hashing RSASSA-PSS needs, supplied by the caller from its hash implementations.
pub trait RsaHasher {
    /// The digest of the concatenation of `parts` under `alg`. It must return exactly
    /// [`HashAlg::digest_len`] octets; the RSA code refuses anything else.
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8>;
}

/// An RSA public key.
#[derive(Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    n: Uint,
    e: Uint,
    k: usize,
}

impl fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RsaPublicKey {{ modulus_bits: {}, exponent: {:?} }}",
            self.n.bits(),
            self.e
        )
    }
}

impl RsaPublicKey {
    /// Build a key from the big-endian modulus and exponent as they appear in a certificate (a
    /// leading zero octet is fine).
    ///
    /// # Errors
    ///
    /// As [`RsaPublicKey::new`], plus [`Error::TooLong`] for oversized integers.
    pub fn from_be_bytes(n: &[u8], e: &[u8]) -> Result<Self> {
        Self::new(Uint::from_be_bytes(n)?, Uint::from_be_bytes(e)?)
    }

    /// Build a key, applying the size and exponent rules in the module documentation.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a modulus under [`MIN_MODULUS_BITS`]; [`Error::Invalid`] for an
    /// even modulus, an even or tiny exponent, or an exponent not below the modulus;
    /// [`Error::TooLong`] for a modulus over [`MAX_BITS`] or an exponent over
    /// [`MAX_EXPONENT_BITS`].
    pub fn new(n: Uint, e: Uint) -> Result<Self> {
        let bits = n.bits();
        if bits > MAX_BITS {
            return Err(Error::TooLong("rsa modulus"));
        }
        if bits < MIN_MODULUS_BITS {
            return Err(Error::Unsupported("rsa modulus under 1024 bits"));
        }
        if !n.is_odd() {
            return Err(Error::Invalid("rsa modulus is even"));
        }
        if e.bits() > MAX_EXPONENT_BITS {
            return Err(Error::TooLong("rsa public exponent"));
        }
        if !e.is_odd() || e.bits() < 2 {
            return Err(Error::Invalid(
                "rsa public exponent must be odd and at least 3",
            ));
        }
        if e >= n {
            return Err(Error::Invalid("rsa public exponent not below the modulus"));
        }
        Ok(Self {
            k: bits.div_ceil(8),
            n,
            e,
        })
    }

    /// The modulus length in bits.
    #[must_use]
    pub fn modulus_bits(&self) -> usize {
        self.n.bits()
    }

    /// The modulus length in octets (`k` in RFC 8017).
    #[must_use]
    pub const fn modulus_len(&self) -> usize {
        self.k
    }

    /// Is the exponent 65537 or larger, as every current certificate authority issues?
    #[must_use]
    pub fn has_conventional_exponent(&self) -> bool {
        self.e >= Uint::from_u64(65537)
    }

    /// RSAEP / RSAVP1: `x ^ e mod n` for `0 <= x < n`.
    fn public_op(&self, x: &Uint) -> Result<Uint> {
        if *x >= self.n {
            return Err(Error::Invalid("rsa representative out of range"));
        }
        x.mod_exp(&self.e, &self.n)
    }

    /// Steps 1 and 2 of the verification operations: length check, OS2IP, RSAVP1.
    fn recover(&self, sig: &[u8]) -> Result<Uint> {
        if sig.len() != self.k {
            return Err(BAD_SIGNATURE);
        }
        let s = Uint::from_be_bytes(sig)?;
        if s.is_zero() {
            return Err(BAD_SIGNATURE);
        }
        self.public_op(&s).map_err(|_| BAD_SIGNATURE)
    }

    /// RSASSA-PKCS1-v1_5-VERIFY (RFC 8017 section 8.2.2) over a digest the caller computed.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the signature does not verify or the digest length does not match
    /// `alg`; [`Error::Unsupported`] if the modulus is too short for the encoding.
    pub fn verify_pkcs1_v15(&self, alg: HashAlg, digest: &[u8], sig: &[u8]) -> Result<()> {
        self.verify_pkcs1_v15_with_policy(alg, digest, sig, RsaVerifyPolicy::Strict)
    }

    /// As [`RsaPublicKey::verify_pkcs1_v15`], with the `DigestInfo` policy chosen by the caller: under
    /// [`RsaVerifyPolicy::AcceptMissingNullParameters`] the block with absent hash parameters also verifies
    /// (RFC 5246 section 4.7, which says a TLS 1.2 implementation MUST accept it). The two canonical blocks are
    /// compared in full and in constant time; nothing else is parsed or accepted.
    ///
    /// # Errors
    ///
    /// As [`RsaPublicKey::verify_pkcs1_v15`].
    pub fn verify_pkcs1_v15_with_policy(
        &self,
        alg: HashAlg,
        digest: &[u8],
        sig: &[u8],
        policy: RsaVerifyPolicy,
    ) -> Result<()> {
        let expected = emsa_pkcs1_v15(alg.digest_info_prefix(), alg, digest, self.k)?;
        let absent = match policy {
            RsaVerifyPolicy::Strict => None,
            RsaVerifyPolicy::AcceptMissingNullParameters => Some(emsa_pkcs1_v15(
                alg.digest_info_prefix_without_null(),
                alg,
                digest,
                self.k,
            )?),
        };
        let m = self.recover(sig)?;
        let em = m.to_be_bytes_padded(self.k).map_err(|_| BAD_SIGNATURE)?;
        let with_null = crate::ct::eq(&em, &expected);
        let without_null = absent.is_some_and(|a| crate::ct::eq(&em, &a));
        if with_null | without_null {
            Ok(())
        } else {
            Err(BAD_SIGNATURE)
        }
    }

    /// PKCS #1 v1.5 block-type-1 verification of `data` **without** a `DigestInfo` (RFC 2246 section 4.7: TLS 1.0
    /// and 1.1 sign the 36 octets `MD5(m) || SHA-1(m)` this way). Block type 0 is not accepted (erratum 1075 of
    /// RFC 4346). Only the legacy TLS engines call it; it is no general signature scheme.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the signature does not verify; [`Error::Unsupported`] if the modulus is too short.
    pub fn verify_pkcs1_v15_raw(&self, data: &[u8], sig: &[u8]) -> Result<()> {
        let expected = emsa_pkcs1_v15_raw(data, self.k)?;
        let m = self.recover(sig)?;
        let em = m.to_be_bytes_padded(self.k).map_err(|_| BAD_SIGNATURE)?;
        if crate::ct::eq(&em, &expected) {
            Ok(())
        } else {
            Err(BAD_SIGNATURE)
        }
    }

    /// RSASSA-PSS-VERIFY (RFC 8017 section 8.1.2) over a digest the caller computed.
    ///
    /// `alg` hashes the message and the salted block, `mgf_alg` is the hash inside MGF1 and
    /// `salt_len` the salt length. TLS 1.3 (RFC 9846 section 4.3.3) uses the same hash for both
    /// and a salt as long as the digest.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the signature does not verify or the digest or hasher output has the
    /// wrong length.
    pub fn verify_pss<H: RsaHasher>(
        &self,
        hasher: &H,
        alg: HashAlg,
        mgf_alg: HashAlg,
        salt_len: usize,
        digest: &[u8],
        sig: &[u8],
    ) -> Result<()> {
        let hlen = alg.digest_len();
        if digest.len() != hlen {
            return Err(Error::Invalid("digest length does not match the hash"));
        }
        let m = self.recover(sig)?;
        let em_bits = self.n.bits() - 1;
        let em_len = em_bits.div_ceil(8);
        let em = m.to_be_bytes_padded(em_len).map_err(|_| BAD_SIGNATURE)?;
        // Steps 3 to 14 of EMSA-PSS-VERIFY.
        if em_len < hlen.saturating_add(salt_len).saturating_add(2) || em[em_len - 1] != 0xbc {
            return Err(BAD_SIGNATURE);
        }
        let (masked_db, rest) = em.split_at(em_len - hlen - 1);
        let h = &rest[..hlen];
        let top_mask = 0xffu8 >> (8 * em_len - em_bits);
        if masked_db[0] & !top_mask != 0 {
            return Err(BAD_SIGNATURE);
        }
        let mut db = mgf1(hasher, mgf_alg, h, masked_db.len())?;
        for (d, m) in db.iter_mut().zip(masked_db) {
            *d ^= m;
        }
        db[0] &= top_mask;
        let sep = em_len - hlen - salt_len - 2;
        if db[..sep].iter().any(|&b| b != 0) || db[sep] != 1 {
            return Err(BAD_SIGNATURE);
        }
        let salt = &db[sep + 1..];
        let h2 = hash_checked(hasher, alg, &[&[0u8; 8], digest, salt])?;
        if crate::ct::eq(h, &h2) {
            Ok(())
        } else {
            Err(BAD_SIGNATURE)
        }
    }

    /// RSAES-PKCS1-V1_5-ENCRYPT (RFC 8017 section 7.2.1). Kept as a primitive; see the module
    /// documentation on the deprecation of RSA key exchange.
    ///
    /// `ps` is the padding string: exactly `k - msg.len() - 3` octets, all nonzero and, by the
    /// caller's duty, random. It is a parameter because this crate has no randomness source.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if `msg` is longer than `k - 11`; [`Error::Invalid`] if `ps` has the
    /// wrong length or contains a zero octet.
    pub fn encrypt_pkcs1_v15(&self, msg: &[u8], ps: &[u8]) -> Result<Vec<u8>> {
        if msg.len() + 11 > self.k {
            return Err(Error::TooLong("message for rsa encryption"));
        }
        if ps.len() != self.k - msg.len() - 3 || ps.contains(&0) {
            return Err(Error::Invalid("rsa padding string"));
        }
        let mut em = Vec::with_capacity(self.k);
        em.extend_from_slice(&[0, 2]);
        em.extend_from_slice(ps);
        em.push(0);
        em.extend_from_slice(msg);
        let c = self.public_op(&Uint::from_be_bytes(&em)?)?;
        c.to_be_bytes_padded(self.k)
    }
}

/// EMSA-PKCS1-v1_5-ENCODE (RFC 8017 section 9.2) over a digest.
fn emsa_pkcs1_v15(prefix: &[u8], alg: HashAlg, digest: &[u8], em_len: usize) -> Result<Vec<u8>> {
    if digest.len() != alg.digest_len() {
        return Err(Error::Invalid("digest length does not match the hash"));
    }
    let t_len = prefix.len() + digest.len();
    if em_len < t_len + 11 {
        return Err(Error::Unsupported("rsa modulus too short for the encoding"));
    }
    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&[0, 1]);
    em.resize(em_len - t_len - 1, 0xff);
    em.push(0);
    em.extend_from_slice(prefix);
    em.extend_from_slice(digest);
    Ok(em)
}

/// The block-type-1 encoding of RFC 2246 section 4.7 and RFC 8017 section 9.2 **without** a `DigestInfo`: `00 01 FF..FF
/// 00 || data`, with at least eight `FF` octets. TLS 1.0 and 1.1 sign the 36 octets `MD5 || SHA-1` this way.
fn emsa_pkcs1_v15_raw(data: &[u8], em_len: usize) -> Result<Vec<u8>> {
    if em_len < data.len() + 11 {
        return Err(Error::Unsupported("rsa modulus too short for the encoding"));
    }
    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&[0, 1]);
    em.resize(em_len - data.len() - 1, 0xff);
    em.push(0);
    em.extend_from_slice(data);
    Ok(em)
}

fn hash_checked<H: RsaHasher>(hasher: &H, alg: HashAlg, parts: &[&[u8]]) -> Result<Vec<u8>> {
    let out = hasher.digest(alg, parts);
    if out.len() == alg.digest_len() {
        Ok(out)
    } else {
        Err(Error::Invalid("hasher returned the wrong digest length"))
    }
}

/// MGF1 (RFC 8017 appendix B.2.1).
fn mgf1<H: RsaHasher>(hasher: &H, alg: HashAlg, seed: &[u8], len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len + alg.digest_len());
    let mut counter = 0u32;
    while out.len() < len {
        out.extend_from_slice(&hash_checked(hasher, alg, &[seed, &counter.to_be_bytes()])?);
        counter = counter.checked_add(1).ok_or(Error::TooLong("mgf1 mask"))?;
    }
    out.truncate(len);
    Ok(out)
}

/// The low octet of a word; the callers have masked it already.
#[allow(clippy::cast_possible_truncation)]
const fn lo8(x: u32) -> u8 {
    x as u8
}

/// An RSA private key `(n, e, d)`. `Debug` prints nothing secret.
#[derive(Clone)]
pub struct RsaPrivateKey {
    public: RsaPublicKey,
    d: Uint,
}

impl fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RsaPrivateKey {{ modulus_bits: {}, d: <redacted> }}",
            self.public.modulus_bits()
        )
    }
}

impl RsaPrivateKey {
    /// Build from big-endian `n`, `e` and `d`.
    ///
    /// # Errors
    ///
    /// As [`RsaPublicKey::new`]; [`Error::Invalid`] if `d` is even (it is coprime to an even
    /// group order, so it must be odd) or not below `n`. Consistency of `d` with the unknown
    /// factorisation cannot be checked here; use [`RsaPrivateKey::check_pair`].
    pub fn from_be_bytes(n: &[u8], e: &[u8], d: &[u8]) -> Result<Self> {
        let public = RsaPublicKey::from_be_bytes(n, e)?;
        let d = Uint::from_be_bytes(d)?;
        if !d.is_odd() || d >= public.n {
            return Err(Error::Invalid("rsa private exponent"));
        }
        Ok(Self { public, d })
    }

    /// The matching public key.
    #[must_use]
    pub const fn public_key(&self) -> &RsaPublicKey {
        &self.public
    }

    /// Run a private operation on a fixed sample and the public operation back, returning
    /// whether `(n, e, d)` are mutually consistent for that sample.
    ///
    /// # Errors
    ///
    /// Only for internal size failures.
    pub fn check_pair(&self) -> Result<bool> {
        let probe = Uint::from_u64(0x0123_4567_89ab_cdef);
        match self.private_op(&probe) {
            Ok(back) => Ok(self.public.public_op(&back)? == probe),
            Err(_) => Ok(false),
        }
    }

    /// RSADP / RSASP1: `c ^ d mod n` for `0 <= c < n`, re-checked with the public exponent.
    ///
    /// The result is the fixed-width encoding of the representative, in a guard that wipes it. For a
    /// decryption it is the padded plaintext, so it is never handed to a variable-time [`Uint`] operation:
    /// the ladder, the re-check and the encoding stay on fixed-width limbs (`Uint::rsa_private_block`).
    fn private_block(&self, c: &Uint) -> Result<Secret<Vec<u8>>> {
        c.rsa_private_block(&self.d, &self.public.e, &self.public.n)
    }

    /// [`RsaPrivateKey::private_block`] as a [`Uint`], for callers whose result is public (a signature, the
    /// key-pair probe). Never use it on a decrypted block: `Uint` trims and compares in variable time.
    fn private_op(&self, c: &Uint) -> Result<Uint> {
        Uint::from_be_bytes(&self.private_block(c)?)
    }

    /// RSASSA-PKCS1-v1_5-SIGN over a digest.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a digest of the wrong length or a failed self-check;
    /// [`Error::Unsupported`] if the modulus is too short.
    pub fn sign_pkcs1_v15(&self, alg: HashAlg, digest: &[u8]) -> Result<Vec<u8>> {
        let k = self.public.k;
        let em = emsa_pkcs1_v15(alg.digest_info_prefix(), alg, digest, k)?;
        let s = self.private_block(&Uint::from_be_bytes(&em)?)?;
        Ok(s.to_vec()) // a signature: public
    }

    /// The signing counterpart of [`RsaPublicKey::verify_pkcs1_v15_raw`]: a block-type-1 signature over `data` with
    /// no `DigestInfo`, for the legacy TLS test peer.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the modulus is too short; [`Error::Invalid`] for a failed self-check.
    pub fn sign_pkcs1_v15_raw(&self, data: &[u8]) -> Result<Vec<u8>> {
        let k = self.public.k;
        let em = emsa_pkcs1_v15_raw(data, k)?;
        let s = self.private_block(&Uint::from_be_bytes(&em)?)?;
        Ok(s.to_vec())
    }

    /// RSASSA-PSS-SIGN over a digest, with the salt supplied by the caller.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong digest length, a modulus too short for the salt, or a
    /// failed self-check.
    pub fn sign_pss<H: RsaHasher>(
        &self,
        hasher: &H,
        alg: HashAlg,
        mgf_alg: HashAlg,
        digest: &[u8],
        salt: &[u8],
    ) -> Result<Vec<u8>> {
        let hlen = alg.digest_len();
        if digest.len() != hlen {
            return Err(Error::Invalid("digest length does not match the hash"));
        }
        let em_bits = self.public.n.bits() - 1;
        let em_len = em_bits.div_ceil(8);
        if em_len < hlen + salt.len() + 2 {
            return Err(Error::Invalid("rsa modulus too short for the salt"));
        }
        let h = hash_checked(hasher, alg, &[&[0u8; 8], digest, salt])?;
        let sep = em_len - hlen - salt.len() - 2;
        let mut db = vec![0u8; sep];
        db.push(1);
        db.extend_from_slice(salt);
        let mask = mgf1(hasher, mgf_alg, &h, db.len())?;
        for (d, m) in db.iter_mut().zip(&mask) {
            *d ^= m;
        }
        db[0] &= 0xffu8 >> (8 * em_len - em_bits);
        let mut em = db;
        em.extend_from_slice(&h);
        em.push(0xbc);
        let s = self.private_block(&Uint::from_be_bytes(&em)?)?;
        Ok(s.to_vec()) // a signature: public
    }

    /// RSAES-PKCS1-V1_5-DECRYPT (RFC 8017 section 7.2.2) with a single verdict.
    ///
    /// **Oracle-shaped by its interface: do not use this on ciphertext from a peer.** The padding is checked
    /// by a scan that visits every octet of the block with masks (no `position`, no early return), so the
    /// time of the parse does not depend on where the separator is or on which check failed; what is left is
    /// the verdict itself. The single error says only that the padding was bad, which is exactly the
    /// success-or-failure bit a Bleichenbacher attacker needs, and the length of the message is the length of
    /// the returned vector. Both are the interface, not the timing: any caller that acts on them hands them to
    /// whoever can observe the action. For TLS, where the peer chooses the ciphertext, use
    /// [`RsaPrivateKey::decrypt_pkcs1_v15_fixed`], the form that returns a fallback instead of an error.
    /// RSA key exchange is itself refused by default (decision D9, RFC 10015).
    ///
    /// # Errors
    ///
    /// One [`Error::Invalid`] for every malformed ciphertext or padding.
    #[allow(
        clippy::needless_bitwise_bool,
        reason = "`&` computes every term: `&&` could branch on a value derived from the decrypted block"
    )]
    pub fn decrypt_pkcs1_v15(&self, ct: &[u8]) -> Result<Vec<u8>> {
        const BAD: Error = Error::Invalid("rsa decryption error");
        let k = self.public.k;
        if ct.len() != k || k < 11 {
            return Err(BAD);
        }
        let c = Uint::from_be_bytes(ct)?;
        let em = self.private_block(&c).map_err(|_| BAD)?;
        // The first zero octet after the two header octets, by a masked scan of the whole block.
        let mut sep = 0u64;
        let mut seen = false;
        for (i, &b) in (2u64..).zip(&em[2..]) {
            let zero = ct::is_zero_u8(b);
            sep = ct::select_u64(zero & !seen, i, sep);
            seen |= zero;
        }
        // `sep >= 10` (at least eight padding octets) without a comparison branch: `sep` is below 2^63.
        let long_enough = (sep.wrapping_sub(10) >> 63) == 0;
        let header = ct::is_zero_u8(em[0] | (em[1] ^ 2));
        // `&`, not `&&`: every term is computed.
        if !(header & seen & long_enough) {
            return Err(BAD);
        }
        let sep = usize::try_from(sep).map_err(|_| BAD)?;
        Ok(em[sep + 1..].to_vec())
    }

    /// Decrypt a message of known length, returning `fallback` (same length) instead of any
    /// error, as TLS 1.2 requires for the premaster secret (RFC 5246 section 7.4.7.1, unverified
    /// in detail; that RFC is obsoleted by RFC 9846). The padding is checked with masks, with no
    /// branch on the decrypted bytes; whether the ciphertext length and range are acceptable is
    /// public.
    ///
    /// The caller must make `fallback` fresh random per connection.
    ///
    /// This is the documented safe form: the one to use for ciphertext chosen by a peer. The decrypted
    /// block is wiped before this returns; only the returned copy of the message (or the fallback) outlives
    /// the call, and it is the caller's to wipe.
    #[must_use]
    pub fn decrypt_pkcs1_v15_fixed(&self, ct: &[u8], fallback: &[u8]) -> Vec<u8> {
        let k = self.public.k;
        let l = fallback.len();
        if ct.len() != k || l + 11 > k {
            return fallback.to_vec();
        }
        let em = Uint::from_be_bytes(ct).and_then(|c| self.private_block(&c));
        let Ok(em) = em else {
            return fallback.to_vec();
        };
        let sep = k - l - 1;
        let mut bad = u32::from(em[0]) | u32::from(em[1] ^ 2) | u32::from(em[sep]);
        for &b in &em[2..sep] {
            bad |= (u32::from(b).wrapping_sub(1) >> 8) & 1;
        }
        // 0xff if anything was wrong, else 0x00, without branching.
        let mask = lo8(core::hint::black_box(
            ((bad | bad.wrapping_neg()) >> 31).wrapping_neg(),
        ));
        fallback
            .iter()
            .zip(&em[k - l..])
            .map(|(&f, &m)| (f & mask) | (m & !mask))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 1128-bit modulus from two Mersenne primes (`2^521 - 1`, `2^607 - 1`), 141 octets, with the exponent
    /// pair from the variable-time `mod_inverse` on public values (no outside tool).
    fn key() -> RsaPrivateKey {
        let one = Uint::one();
        let p = Uint::one().shl(521).unwrap().sub(&one).unwrap();
        let q = Uint::one().shl(607).unwrap().sub(&one).unwrap();
        let phi = p.sub(&one).unwrap().mul(&q.sub(&one).unwrap()).unwrap();
        let e = Uint::from_u64(65537);
        let d = e.mod_inverse(&phi).unwrap();
        RsaPrivateKey::from_be_bytes(
            &p.mul(&q).unwrap().to_be_bytes(),
            &e.to_be_bytes(),
            &d.to_be_bytes(),
        )
        .unwrap()
    }

    fn encrypt_block(key: &RsaPrivateKey, em: &[u8]) -> Vec<u8> {
        let public = key.public_key();
        let c = Uint::from_be_bytes(em)
            .unwrap()
            .mod_exp(&public.e, &public.n)
            .unwrap();
        c.to_be_bytes_padded(public.k).unwrap()
    }

    /// The decrypted block (the whole padded plaintext, premaster secret included) is held in a guard that
    /// wipes it, on the success path and on the substitution path, and the decryption is correct.
    #[test]
    fn decryption_wipes_the_decrypted_block() {
        let key = key();
        assert_eq!(key.public.k, 141);
        let mut em = vec![0u8, 2];
        em.extend_from_slice(&[0x11; 130]);
        em.push(0);
        em.extend_from_slice(b"secret!!");
        let c = encrypt_block(&key, &em);
        let fallback = [0xeeu8; 8];
        let before = crate::ct::observe::nonzero_drops();
        assert_eq!(key.decrypt_pkcs1_v15_fixed(&c, &fallback), b"secret!!");
        let blocks = crate::ct::observe::nonzero_drops() - before;
        // The ladder and re-check guards (16) plus the decrypted block itself.
        assert_eq!(blocks, 17);
        let mut bad = em.clone();
        bad[1] = 1;
        let c = encrypt_block(&key, &bad);
        let before = crate::ct::observe::nonzero_drops(); // after the public-key encryption, which has guards too
        assert_eq!(key.decrypt_pkcs1_v15_fixed(&c, &fallback), fallback);
        assert_eq!(crate::ct::observe::nonzero_drops() - before, 17);
        // The generic form decrypts the same block and also wipes it.
        let c = encrypt_block(&key, &em);
        assert_eq!(key.decrypt_pkcs1_v15(&c).unwrap(), b"secret!!");
    }

    /// The private operation performs the same Montgomery products and selects whatever the padded block
    /// holds: a valid block with the separator early or late, a bad header, no separator, a short padding
    /// string, an empty message, and for both decrypting forms and for signing. (The masked parse after the
    /// private operation does no field work; its structure is in the source and is measured in
    /// `tests/constant_time.rs`.) The trace is of the whole call, so a branch that skipped the private
    /// operation for a block that is going to be rejected would change it.
    #[test]
    fn the_private_operation_performs_the_same_operations_for_every_block() {
        use crate::mont::trace;
        let key = key();
        let k = key.public.k;
        let block = |kind: u8, sep: usize| {
            let mut em = vec![0u8, 2];
            em.extend_from_slice(&vec![0x11; sep - 2]);
            em.push(0);
            em.resize(k, 0x77);
            match kind {
                1 => em[1] = 1,
                2 => em[0] = 1,
                3 => em[2..].fill(0x11),
                _ => {}
            }
            em
        };
        let fallback = [0xeeu8; 8];
        let blocks = [
            block(0, k - 9),
            block(0, 10),
            block(0, 9),
            block(0, 2),
            block(0, k - 1),
            block(1, 40),
            block(2, 40),
            block(3, 40),
        ];
        let mut reference = None;
        for em in &blocks {
            let c = encrypt_block(&key, em);
            let (t, _) = trace::of(|| key.decrypt_pkcs1_v15_fixed(&c, &fallback));
            let (t2, _) = trace::of(|| key.decrypt_pkcs1_v15(&c));
            assert_eq!(t, t2, "the two forms do the same private operation");
            assert_eq!(*reference.get_or_insert(t), t, "block {:?}", &em[..12]);
            assert!(t.0 > 100);
        }
        let digest = [0x5au8; 32];
        let (a, _) = trace::of(|| key.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap());
        let (b, _) = trace::of(|| key.sign_pkcs1_v15(HashAlg::Sha256, &[0u8; 32]).unwrap());
        assert_eq!(a, b);
    }
}
