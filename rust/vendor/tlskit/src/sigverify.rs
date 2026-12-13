//! Signature verification for an [`Authenticator`](crate::auth::Authenticator), without parsing X.509.
//!
//! The caller extracts the signer's public key from the certificate (RSA modulus and exponent octets, or an
//! uncompressed SEC1 point) and hands it, with the [`SignatureScheme`], the signed content and the signature, to
//! [`verify`]. The helper hashes the content with the scheme's hash, checks that the scheme is allowed for the
//! protocol version and matches the key, and verifies with this crate's [`rsa`](crate::rsa) and
//! [`ecdsa`] modules.
//!
//! # Rules applied
//!
//! * TLS 1.3 (RFC 9846 section 4.3.3 and 4.5.2): only `rsa_pss_rsae_*`, `rsa_pss_pss_*` and the ECDSA schemes are
//!   valid in a `CertificateVerify`; `rsa_pkcs1_*` and the SHA-1 schemes are not, whatever the flag. RSASSA-PSS uses
//!   the scheme's hash for the message and for MGF1 and a salt as long as the digest. An ECDSA scheme names its
//!   curve and the key must be on it. The ECDSA signature is a DER `ECDSA-Sig-Value`.
//! * TLS 1.2 (and DTLS 1.2, which has the same rules): `rsa_pkcs1_sha256/384/512` and the same ECDSA schemes; RSASSA-PSS
//!   must also be accepted (RFC 9846 section 4.3.3, last bullets); an ECDSA signature may use any curve (the old
//!   semantics did not constrain it), so the key's curve is not compared with the scheme's. SHA-1 schemes are refused
//!   unless [`Policy::allow_legacy`] is set. So is an ECDSA pair where the hash is weaker than the key's curve
//!   (SHA-256 on P-384); this is a policy choice of this helper, not a rule of the RFC.
//!   MD5 and SHA-224 pairs are not implemented and not recognised (RFC 9846 section 4.3.3: MUST NOT be used).
//! * `ecdsa_secp521r1_sha512` is verified over P-521 (a 133-octet point) with SHA-512; with SHA-256 or SHA-384 on a P-521
//!   key, TLS 1.2 refuses the pair unless [`Policy::allow_legacy`] is set, as for P-384. The `EdDSA` schemes are
//!   recognised and refused with [`Error::Unsupported`]: the crate has no Edwards arithmetic.
//!
//! # Errors
//!
//! A signature that does not verify, including one of the wrong length or malformed DER, is
//! `Error::Alert(Alert::DecryptError)` (RFC 9846 section 6.2: a handshake cryptographic operation failed; RFC 5246
//! section 7.2.2 says the same for a signature that cannot be verified). A scheme that is not permitted for the
//! version, is unknown, or does not fit the key type, curve or policy is `Error::Alert(Alert::IllegalParameter)`
//! (a field in the handshake was incorrect). A key the caller handed over that cannot be parsed is
//! `Error::Alert(Alert::BadCertificate)`; that alert choice is unverified (see `docs/notes/sigverify.md`).

//!
//! # Example
//!
//! Sign with a P-256 key (the way a test peer would) and verify through the helper, as an Authenticator does with the
//! `signed_content` and `signature` it is handed. The fixed nonce is for the example only.
//!
//! ```
//! use tlskit::auth::SignatureScheme;
//! use tlskit::hash::Hash;
//! use tlskit::sha2::Sha256;
//! use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
//! use tlskit::{Alert, Error, ecdsa, p256};
//!
//! let key = p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap();
//! let point = key.public_key().to_sec1_uncompressed();
//! let content = b"64 spaces, a context string, a zero octet and a transcript hash";
//!
//! let digest = Sha256::digest(content);
//! let raw = ecdsa::p256::sign_with_nonce(&key, digest.as_bytes(), &[0x33; 32]).unwrap();
//! let der = ecdsa::p256::encode_der(&raw).unwrap();
//!
//! let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
//! let public = PublicKeyMaterial::Ec(&point);
//! sigverify::verify(scheme, &public, content, &der, ProtocolVersion::Tls13).unwrap();
//!
//! // A bad signature is `decrypt_error`.
//! let mut bad = der.clone();
//! let last = bad.len() - 1;
//! bad[last] ^= 1;
//! assert_eq!(
//!     sigverify::verify(scheme, &public, content, &bad, ProtocolVersion::Tls13),
//!     Err(Error::Alert(Alert::DecryptError))
//! );
//!
//! // A SHA-1 scheme is never valid in a TLS 1.3 CertificateVerify: `illegal_parameter`, before any key is looked at.
//! assert_eq!(
//!     sigverify::verify(sigverify::ECDSA_SHA1, &public, content, &der, ProtocolVersion::Tls13),
//!     Err(Error::Alert(Alert::IllegalParameter))
//! );
//! // In TLS 1.2 it is refused too, unless the caller's policy allows legacy schemes (this signature is SHA-256, so it
//! // then fails as a bad signature instead).
//! let legacy = sigverify::Policy { allow_legacy: true, ..Default::default() };
//! assert_eq!(
//!     sigverify::verify(sigverify::ECDSA_SHA1, &public, content, &der, ProtocolVersion::Tls12),
//!     Err(Error::Alert(Alert::IllegalParameter))
//! );
//! assert_eq!(
//!     sigverify::verify_with_policy(sigverify::ECDSA_SHA1, &public, content, &der, ProtocolVersion::Tls12, legacy),
//!     Err(Error::Alert(Alert::DecryptError))
//! );
//! ```

use alloc::vec::Vec;

use crate::auth::SignatureScheme;
use crate::ecdsa;
use crate::error::{Alert, Error};
use crate::hash::Hash;
use crate::md5::Md5;
use crate::rsa::{HashAlg, RsaHasher, RsaPublicKey, RsaVerifyPolicy};
use crate::sha1::Sha1;
use crate::sha2::{Sha256, Sha384, Sha512};
use crate::{p256, p384, p521};

/// `rsa_pss_pss_sha256` (RFC 9846 section 4.3.3).
pub const RSA_PSS_PSS_SHA256: SignatureScheme = SignatureScheme(0x0809);
/// `rsa_pss_pss_sha384`.
pub const RSA_PSS_PSS_SHA384: SignatureScheme = SignatureScheme(0x080a);
/// `rsa_pss_pss_sha512`.
pub const RSA_PSS_PSS_SHA512: SignatureScheme = SignatureScheme(0x080b);
/// `ecdsa_secp521r1_sha512`.
pub const ECDSA_SECP521R1_SHA512: SignatureScheme = SignatureScheme(0x0603);
/// `ed25519`; recognised, not supported.
pub const ED25519: SignatureScheme = SignatureScheme(0x0807);
/// `ed448`; recognised, not supported.
pub const ED448: SignatureScheme = SignatureScheme(0x0808);
/// `rsa_pkcs1_sha1` (legacy; never valid in TLS 1.3, TLS 1.2 only under [`Policy::allow_legacy`]).
pub const RSA_PKCS1_SHA1: SignatureScheme = SignatureScheme(0x0201);
/// `ecdsa_sha1` (legacy, as above).
pub const ECDSA_SHA1: SignatureScheme = SignatureScheme(0x0203);

/// The signature of an RSA `ServerKeyExchange` in TLS 1.0 and 1.1: PKCS #1 block type 1 over the 36 octets
/// `MD5(m) || SHA-1(m)` with no `DigestInfo` (RFC 2246 sections 4.7 and 7.4.3). The value is a private-use code point
/// of this crate (`0xFE01`), **never sent on the wire**: those versions have no `signature_algorithms`. It is valid
/// only under [`ProtocolVersion::Tls10`] and [`ProtocolVersion::Tls11`]; under TLS 1.2 and 1.3 it is
/// `illegal_parameter`.
pub const LEGACY_RSA_MD5_SHA1: SignatureScheme = SignatureScheme(0xFE01);

pub use crate::auth::ProtocolVersion;

/// The signer's public key, extracted by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKeyMaterial<'a> {
    /// RSA: big-endian modulus and public exponent octets (leading zeros allowed).
    Rsa {
        /// The modulus `n`.
        modulus: &'a [u8],
        /// The public exponent `e`.
        exponent: &'a [u8],
    },
    /// An uncompressed SEC1 point (`04 || X || Y`), 65 octets for P-256 and 97 for P-384.
    Ec(&'a [u8]),
}

/// What the helper tolerates beyond the defaults.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// Accept SHA-1 schemes and ECDSA pairs whose hash is weaker than the curve, in TLS 1.2 only.
    pub allow_legacy: bool,
    /// How an RSASSA-PKCS1-v1_5 `DigestInfo` is read in TLS 1.2: [`RsaVerifyPolicy::Strict`] (the default, a
    /// documented deviation from RFC 5246 section 4.7) or [`RsaVerifyPolicy::AcceptMissingNullParameters`], which
    /// also accepts the block with absent hash parameters, as that section requires. No effect on TLS 1.3 (which
    /// refuses PKCS#1 v1.5 here) or on the legacy versions (no `DigestInfo`).
    pub rsa: RsaVerifyPolicy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Pkcs1,
    Pss,
    Ecdsa(Curve),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
    P521,
}

const ILLEGAL: Error = Error::Alert(Alert::IllegalParameter);
const DECRYPT: Error = Error::Alert(Alert::DecryptError);
const BAD_KEY: Error = Error::Alert(Alert::BadCertificate);

struct Spec {
    kind: Kind,
    hash: HashAlg,
    /// Valid in a TLS 1.3 `CertificateVerify`.
    tls13: bool,
}

fn classify(scheme: SignatureScheme) -> Result<Spec, Error> {
    let (kind, hash, tls13) = match scheme.0 {
        0x0401 => (Kind::Pkcs1, HashAlg::Sha256, false),
        0x0501 => (Kind::Pkcs1, HashAlg::Sha384, false),
        0x0601 => (Kind::Pkcs1, HashAlg::Sha512, false),
        0x0201 => (Kind::Pkcs1, HashAlg::Sha1, false),
        0x0403 => (Kind::Ecdsa(Curve::P256), HashAlg::Sha256, true),
        0x0503 => (Kind::Ecdsa(Curve::P384), HashAlg::Sha384, true),
        0x0603 => (Kind::Ecdsa(Curve::P521), HashAlg::Sha512, true),
        0x0203 => (Kind::Ecdsa(Curve::P256), HashAlg::Sha1, false),
        0x0804 | 0x0809 => (Kind::Pss, HashAlg::Sha256, true),
        0x0805 | 0x080a => (Kind::Pss, HashAlg::Sha384, true),
        0x0806 | 0x080b => (Kind::Pss, HashAlg::Sha512, true),
        0x0807 | 0x0808 => return Err(Error::Unsupported("signature scheme")),
        _ => return Err(ILLEGAL),
    };
    Ok(Spec { kind, hash, tls13 })
}

/// An [`RsaHasher`] over the crate's own SHA-1 and SHA-2.
pub(crate) struct Hasher;

impl RsaHasher for Hasher {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
        fn run<H: Hash>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = H::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().as_bytes().to_vec()
        }
        match alg {
            HashAlg::Sha1 => run::<Sha1>(parts),
            HashAlg::Sha256 => run::<Sha256>(parts),
            HashAlg::Sha384 => run::<Sha384>(parts),
            HashAlg::Sha512 => run::<Sha512>(parts),
        }
    }
}

fn strength(h: HashAlg) -> u32 {
    match h {
        HashAlg::Sha1 => 0,
        HashAlg::Sha256 => 256,
        HashAlg::Sha384 => 384,
        HashAlg::Sha512 => 512,
    }
}

/// The signatures of TLS 1.0 and 1.1: [`LEGACY_RSA_MD5_SHA1`] with an RSA key and [`ECDSA_SHA1`] (RFC 4492 section
/// 5.4, SHA-1 over the signed content, any curve) with an EC key. Nothing else is valid there. The version is the
/// caller's opt-in, so [`Policy::allow_legacy`] is not consulted.
fn verify_legacy(
    scheme: SignatureScheme,
    key: &PublicKeyMaterial<'_>,
    content: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    match (scheme, key) {
        (LEGACY_RSA_MD5_SHA1, PublicKeyMaterial::Rsa { modulus, exponent }) => {
            let k = RsaPublicKey::from_be_bytes(modulus, exponent).map_err(|_| BAD_KEY)?;
            let mut block = [0u8; 36];
            block[..16].copy_from_slice(Md5::digest(content).as_bytes());
            block[16..].copy_from_slice(Sha1::digest(content).as_bytes());
            k.verify_pkcs1_v15_raw(&block, sig).map_err(|_| DECRYPT)
        }
        (ECDSA_SHA1, PublicKeyMaterial::Ec(point)) => {
            let digest = Sha1::digest(content);
            let r = match point.len() {
                65 => {
                    let q = p256::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p256::verify_der(&q, digest.as_bytes(), sig)
                }
                97 => {
                    let q = p384::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p384::verify_der(&q, digest.as_bytes(), sig)
                }
                // Vendored patch (tbls, `rust/vendor/PATCHES.md`): a P-521 server key over TLS 1.0/1.1 (Go 1.27.3
                // accepts it; the SHA-1 digest is zero-extended on the left).
                133 => {
                    let q = p521::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p521::verify_der(&q, digest.as_bytes(), sig)
                }
                _ => return Err(BAD_KEY),
            };
            r.map_err(|_| DECRYPT)
        }
        _ => Err(ILLEGAL),
    }
}

/// Verifies `sig` over `content` with the strict [`Policy`].
///
/// # Errors
///
/// See the module documentation.
pub fn verify(
    scheme: SignatureScheme,
    key: &PublicKeyMaterial<'_>,
    content: &[u8],
    sig: &[u8],
    version: ProtocolVersion,
) -> Result<(), Error> {
    verify_with_policy(scheme, key, content, sig, version, Policy::default())
}

/// Verifies `sig` over `content` under `policy`.
///
/// # Errors
///
/// See the module documentation.
pub fn verify_with_policy(
    scheme: SignatureScheme,
    key: &PublicKeyMaterial<'_>,
    content: &[u8],
    sig: &[u8],
    version: ProtocolVersion,
    policy: Policy,
) -> Result<(), Error> {
    if version < ProtocolVersion::Tls12 {
        return verify_legacy(scheme, key, content, sig);
    }
    let spec = classify(scheme)?;
    let legacy_hash = spec.hash == HashAlg::Sha1;
    match version {
        ProtocolVersion::Tls13 if !spec.tls13 => return Err(ILLEGAL),
        ProtocolVersion::Tls12 if legacy_hash && !policy.allow_legacy => return Err(ILLEGAL),
        _ => {}
    }
    let hasher = Hasher;
    let digest = hasher.digest(spec.hash, &[content]);
    match (spec.kind, key) {
        (Kind::Pkcs1 | Kind::Pss, PublicKeyMaterial::Rsa { modulus, exponent }) => {
            let k = RsaPublicKey::from_be_bytes(modulus, exponent).map_err(|_| BAD_KEY)?;
            let r = if spec.kind == Kind::Pkcs1 {
                k.verify_pkcs1_v15_with_policy(spec.hash, &digest, sig, policy.rsa)
            } else {
                let salt = spec.hash.digest_len();
                k.verify_pss(&hasher, spec.hash, spec.hash, salt, &digest, sig)
            };
            r.map_err(|_| DECRYPT)
        }
        (Kind::Ecdsa(want), PublicKeyMaterial::Ec(point)) => {
            let have = match point.len() {
                65 => Curve::P256,
                97 => Curve::P384,
                133 => Curve::P521,
                _ => return Err(BAD_KEY),
            };
            if version == ProtocolVersion::Tls13 && have != want {
                return Err(ILLEGAL);
            }
            let weak = match have {
                Curve::P256 => false,
                Curve::P384 => strength(spec.hash) < 384,
                Curve::P521 => strength(spec.hash) < 512,
            };
            if version == ProtocolVersion::Tls12 && weak && !policy.allow_legacy {
                return Err(ILLEGAL);
            }
            let r = match have {
                Curve::P256 => {
                    let q = p256::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p256::verify_der(&q, &digest, sig)
                }
                Curve::P384 => {
                    let q = p384::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p384::verify_der(&q, &digest, sig)
                }
                Curve::P521 => {
                    let q = p521::PublicKey::from_sec1_uncompressed(point).map_err(|_| BAD_KEY)?;
                    ecdsa::p521::verify_der(&q, &digest, sig)
                }
            };
            r.map_err(|_| DECRYPT)
        }
        _ => Err(ILLEGAL),
    }
}
