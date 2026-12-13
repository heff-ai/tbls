//! `golang.org/x/crypto/ocsp` v0.58.0 (the version tbls' go.mod pins) for OCSP consumers:
//! mongo-go-driver's OCSP verification and gosnowflake's OCSP modes port their policies on top
//! of these primitives.
//!
//! - [`parse_response`] / [`parse_response_for_cert`]: `ocsp.ParseResponse(ForCert)`, with
//!   Go's `ParseError`/`ResponseError` texts and Go's signature checks
//!   (`issuer.CheckSignature`, `bad OCSP signature: ...`, `bad signature on embedded
//!   certificate: ...`).
//! - [`create_request`], [`Request::marshal`], [`parse_request`]: `ocsp.CreateRequest`,
//!   `Request.Marshal`, `ocsp.ParseRequest` (byte-identical DER).
//! - [`check_signature`]: `x509.Certificate.CheckSignature(algo, signed, signature)` (SHA-1
//!   allowed, as for OCSP), and [`GoTime`] for the `time.Time` values (`String()`,
//!   `IsZero()`).
//!
//! Go decodes with `encoding/asn1`; DER this reader rejects is reported as
//! `asn1: structure error: malformed DER` (both fail; Go's exact asn1 text is not
//! reproduced). The differential corpus (`tests/ocsp_corpus.rs`) has no input Go accepts
//! and this reader rejects.

use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::gotime::{civil_from_days, days_from_civil};
use crate::x509::{self, Certificate, Extension, PublicKeyAlgorithm};
use crate::{Error, Result};

/// `ocsp.Good`.
pub const GOOD: i32 = 0;
/// `ocsp.Revoked`.
pub const REVOKED: i32 = 1;
/// `ocsp.Unknown`.
pub const UNKNOWN: i32 = 2;
/// `ocsp.ServerFailed`.
pub const SERVER_FAILED: i32 = 3;

/// `crypto.Hash` values OCSP uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn oid(self) -> &'static [u8] {
        match self {
            Hash::Sha1 => &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
            Hash::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            Hash::Sha384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
            Hash::Sha512 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        }
    }

    fn from_oid(oid: &[u8]) -> Option<Hash> {
        [Hash::Sha1, Hash::Sha256, Hash::Sha384, Hash::Sha512]
            .into_iter()
            .find(|h| h.oid() == oid)
    }

    /// The digest of `data`.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha1 => Sha1::digest(data).to_vec(),
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha384 => Sha384::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// `x509.SignatureAlgorithm` (same numbering as Go).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    Unknown = 0,
    Md2WithRsa,
    Md5WithRsa,
    Sha1WithRsa,
    Sha256WithRsa,
    Sha384WithRsa,
    Sha512WithRsa,
    DsaWithSha1,
    DsaWithSha256,
    EcdsaWithSha1,
    EcdsaWithSha256,
    EcdsaWithSha384,
    EcdsaWithSha512,
    Sha256WithRsaPss,
    Sha384WithRsaPss,
    Sha512WithRsaPss,
    PureEd25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyAlg {
    None,
    Rsa,
    Dsa,
    Ecdsa,
    Ed25519,
    MlDsa,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigHash {
    Zero,
    Md5,
    H(Hash),
}

impl SignatureAlgorithm {
    /// `SignatureAlgorithm.String()`.
    pub fn name(self) -> String {
        use SignatureAlgorithm as S;
        let n = match self {
            S::Md5WithRsa => "MD5-RSA",
            S::Sha1WithRsa => "SHA1-RSA",
            S::Sha256WithRsa => "SHA256-RSA",
            S::Sha384WithRsa => "SHA384-RSA",
            S::Sha512WithRsa => "SHA512-RSA",
            S::Sha256WithRsaPss => "SHA256-RSAPSS",
            S::Sha384WithRsaPss => "SHA384-RSAPSS",
            S::Sha512WithRsaPss => "SHA512-RSAPSS",
            S::DsaWithSha1 => "DSA-SHA1",
            S::DsaWithSha256 => "DSA-SHA256",
            S::EcdsaWithSha1 => "ECDSA-SHA1",
            S::EcdsaWithSha256 => "ECDSA-SHA256",
            S::EcdsaWithSha384 => "ECDSA-SHA384",
            S::EcdsaWithSha512 => "ECDSA-SHA512",
            S::PureEd25519 => "Ed25519",
            S::MlDsa44 => "ML-DSA-44",
            S::MlDsa65 => "ML-DSA-65",
            S::MlDsa87 => "ML-DSA-87",
            S::Unknown | S::Md2WithRsa => return (self as i32).to_string(),
        };
        n.to_string()
    }

    /// x509's `signatureAlgorithmDetails` (hash, key algorithm); not in the table: (0, none).
    fn details(self) -> (SigHash, KeyAlg) {
        use SignatureAlgorithm as S;
        match self {
            S::Md5WithRsa => (SigHash::Md5, KeyAlg::Rsa),
            S::Sha1WithRsa => (SigHash::H(Hash::Sha1), KeyAlg::Rsa),
            S::Sha256WithRsa | S::Sha256WithRsaPss => (SigHash::H(Hash::Sha256), KeyAlg::Rsa),
            S::Sha384WithRsa | S::Sha384WithRsaPss => (SigHash::H(Hash::Sha384), KeyAlg::Rsa),
            S::Sha512WithRsa | S::Sha512WithRsaPss => (SigHash::H(Hash::Sha512), KeyAlg::Rsa),
            S::DsaWithSha1 => (SigHash::H(Hash::Sha1), KeyAlg::Dsa),
            S::DsaWithSha256 => (SigHash::H(Hash::Sha256), KeyAlg::Dsa),
            S::EcdsaWithSha1 => (SigHash::H(Hash::Sha1), KeyAlg::Ecdsa),
            S::EcdsaWithSha256 => (SigHash::H(Hash::Sha256), KeyAlg::Ecdsa),
            S::EcdsaWithSha384 => (SigHash::H(Hash::Sha384), KeyAlg::Ecdsa),
            S::EcdsaWithSha512 => (SigHash::H(Hash::Sha512), KeyAlg::Ecdsa),
            S::PureEd25519 => (SigHash::Zero, KeyAlg::Ed25519),
            S::MlDsa44 | S::MlDsa65 | S::MlDsa87 => (SigHash::Zero, KeyAlg::MlDsa),
            S::Unknown | S::Md2WithRsa => (SigHash::Zero, KeyAlg::None),
        }
    }
}

const RSA_PREFIX: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];

/// ocsp's `getSignatureAlgorithmFromOID` (its own table: no PSS, no Ed25519).
fn ocsp_signature_algorithm(oid: &[u8]) -> SignatureAlgorithm {
    use SignatureAlgorithm as S;
    if let Some(last) = oid.strip_prefix(RSA_PREFIX) {
        return match last {
            [2] => S::Md2WithRsa,
            [4] => S::Md5WithRsa,
            [5] => S::Sha1WithRsa,
            [11] => S::Sha256WithRsa,
            [12] => S::Sha384WithRsa,
            [13] => S::Sha512WithRsa,
            _ => S::Unknown,
        };
    }
    match oid {
        [0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03] => S::DsaWithSha1,
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x02] => S::DsaWithSha256,
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01] => S::EcdsaWithSha1,
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => S::EcdsaWithSha256,
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] => S::EcdsaWithSha384,
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04] => S::EcdsaWithSha512,
        _ => S::Unknown,
    }
}

/// x509's `getSignatureAlgorithmFromAI` for a certificate's signatureAlgorithm (the
/// AlgorithmIdentifier's content), RSA-PSS parameters included.
pub fn certificate_signature_algorithm(c: &Certificate) -> Result<SignatureAlgorithm> {
    use SignatureAlgorithm as S;
    let mut r = Reader::new(&c.signature_alg);
    let oid = r.tlv().ok_or_else(malformed_der)?;
    if oid.tag != 0x06 {
        return Err(malformed_der());
    }
    let has_params = !r.is_empty();
    let o = oid.content;
    let no_params = |a| if has_params { S::Unknown } else { a };
    if o == [0x2b, 0x65, 0x70] {
        return Ok(no_params(S::PureEd25519));
    }
    let mldsa = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
    if let Some(last) = o.strip_prefix(mldsa.as_slice()) {
        match last {
            [0x11] => return Ok(no_params(S::MlDsa44)),
            [0x12] => return Ok(no_params(S::MlDsa65)),
            [0x13] => return Ok(no_params(S::MlDsa87)),
            _ => {}
        }
    }
    if o.strip_prefix(RSA_PREFIX) == Some(&[10]) {
        return Ok(pss_algorithm(r.rest()));
    }
    if o.strip_prefix(RSA_PREFIX) == Some(&[2]) {
        // MD2 is not in Go 1.27's x509 table.
        return Ok(S::Unknown);
    }
    // ISO SHA1-RSA 1.3.14.3.2.29.
    if o == [0x2b, 0x0e, 0x03, 0x02, 0x1d] {
        return Ok(S::Sha1WithRsa);
    }
    Ok(ocsp_signature_algorithm(o))
}

/// `getSignatureAlgorithmFromAI` for RSA-PSS: the `pssParameters` (hash `[0]`, MGF `[1]`
/// and salt length `[2]` present, trailer `[3]` 1 by default) must name MGF1 with the same
/// hash, NULL or absent hash parameters, and a salt as long as the hash.
fn pss_algorithm(params: &[u8]) -> SignatureAlgorithm {
    const MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
    let unknown = SignatureAlgorithm::Unknown;
    let alg_id = |b: &[u8]| -> Option<(Vec<u8>, Vec<u8>)> {
        let mut r = Reader::new(b);
        let seq = r.expect(0x30)?;
        if !r.is_empty() {
            return None;
        }
        let mut s = Reader::new(seq.content);
        let oid = s.expect(0x06)?.content.to_vec();
        Some((oid, s.rest().to_vec()))
    };
    let null_or_none = |p: &[u8]| p.is_empty() || p == [0x05, 0x00];
    let parse = || -> Option<SignatureAlgorithm> {
        let mut r = Reader::new(params);
        let seq = r.expect(0x30)?;
        let mut s = Reader::new(seq.content);
        let (hash, hparams) = alg_id(s.expect(0xa0)?.content)?;
        let (mgf, mparams) = alg_id(s.expect(0xa1)?.content)?;
        let salt = s.expect(0xa2)?;
        let salt = Reader::new(salt.content).expect(0x02)?.content.to_vec();
        let mut trailer: Vec<u8> = vec![1];
        if !s.is_empty() {
            let t = s.expect(0xa3)?;
            trailer = Reader::new(t.content).expect(0x02)?.content.to_vec();
        }
        if !s.is_empty() {
            return None;
        }
        let (mhash, mhparams) = alg_id(&mparams)?;
        if !null_or_none(&hparams)
            || mgf != MGF1
            || mhash != hash
            || !null_or_none(&mhparams)
            || trailer != [1]
        {
            return Some(unknown);
        }
        Some(match (Hash::from_oid(&hash), salt.as_slice()) {
            (Some(Hash::Sha256), [32]) => SignatureAlgorithm::Sha256WithRsaPss,
            (Some(Hash::Sha384), [48]) => SignatureAlgorithm::Sha384WithRsaPss,
            (Some(Hash::Sha512), [64]) => SignatureAlgorithm::Sha512WithRsaPss,
            _ => unknown,
        })
    };
    parse().unwrap_or(unknown)
}

/// DER this strict reader rejects. In the differential corpus Go's `encoding/asn1` rejects
/// the same inputs (541 of 542 cases, with texts such as `asn1: syntax error: data
/// truncated`), so this is reported as a malformed-DER error rather than Go's exact text.
fn malformed_der() -> Error {
    Error::Go("asn1: structure error: malformed DER".into())
}

/// `x509.InsecureAlgorithmError` / `ErrUnsupportedAlgorithm` / mismatch texts, then the
/// signature check of `checkSignature(algo, signed, signature, c.PublicKey, true)`.
pub fn check_signature(
    c: &Certificate,
    algo: SignatureAlgorithm,
    signed: &[u8],
    signature: &[u8],
) -> Result<()> {
    const UNIMPLEMENTED: &str = "x509: cannot verify signature: algorithm unimplemented";
    let (hash, key_alg) = algo.details();
    let digest = match hash {
        SigHash::Zero => {
            if key_alg != KeyAlg::Ed25519 && key_alg != KeyAlg::MlDsa {
                return Err(Error::Go(UNIMPLEMENTED.into()));
            }
            None
        }
        SigHash::Md5 => {
            return Err(Error::Go(format!(
                "x509: cannot verify signature: insecure algorithm {}",
                algo.name()
            )));
        }
        SigHash::H(h) => Some((h, h.digest(signed))),
    };
    let mismatch = |want: &str, have: &str| {
        Err(Error::Go(format!(
            "x509: signature algorithm specifies an {want} public key, but have public key of type {have}"
        )))
    };
    let want = match key_alg {
        KeyAlg::Rsa => "RSA",
        KeyAlg::Dsa => "DSA",
        KeyAlg::Ecdsa => "ECDSA",
        KeyAlg::Ed25519 => "Ed25519",
        KeyAlg::MlDsa => "ML-DSA",
        KeyAlg::None => "",
    };
    match c.public_key_algorithm {
        PublicKeyAlgorithm::Rsa => {
            if key_alg != KeyAlg::Rsa {
                return mismatch(want, "*rsa.PublicKey");
            }
            let Some((h, d)) = digest else {
                return Err(Error::Go(UNIMPLEMENTED.into()));
            };
            let pss = algo == SignatureAlgorithm::Sha256WithRsaPss
                || algo == SignatureAlgorithm::Sha384WithRsaPss
                || algo == SignatureAlgorithm::Sha512WithRsaPss;
            verify_rsa(&c.public_key, h, &d, signature, pss)
        }
        PublicKeyAlgorithm::Ecdsa => {
            if key_alg != KeyAlg::Ecdsa {
                return mismatch(want, "*ecdsa.PublicKey");
            }
            let Some((_, d)) = digest else {
                return Err(Error::Go(UNIMPLEMENTED.into()));
            };
            verify_ecdsa(c, &d, signature)
        }
        PublicKeyAlgorithm::Ed25519 => {
            if key_alg != KeyAlg::Ed25519 {
                return mismatch(want, "ed25519.PublicKey");
            }
            let fail = || Error::Go("x509: Ed25519 verification failure".into());
            let pk: [u8; 32] = c
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Go("ed25519: bad public key length".into()))?;
            let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else {
                return Err(fail());
            };
            let Ok(sig) = ed25519_dalek::Signature::from_slice(signature) else {
                return Err(fail());
            };
            // Go's ed25519.Verify: canonical S, cofactorless equation, small-order points
            // allowed (dalek's `verify`, not `verify_strict`).
            ed25519_dalek::Verifier::verify(&vk, signed, &sig).map_err(|_| fail())
        }
        PublicKeyAlgorithm::MlDsa => {
            if key_alg != KeyAlg::MlDsa {
                return mismatch(want, "*mldsa.PublicKey");
            }
            let have = crate::tls::mldsa_parameters(&c.spki_alg).unwrap_or("ML-DSA");
            if algo.name() != have {
                return Err(Error::Go(format!(
                    "x509: signature algorithm specifies an ML-DSA public key with {} parameters, but have a public key with {have} parameters",
                    algo.name()
                )));
            }
            crate::tls::mldsa_verify(&c.spki_alg, &c.public_key, signed, signature)
                .map_err(|e| Error::Go(format!("x509: ML-DSA verification failure: {e}")))
        }
        // *dsa.PublicKey and *ecdh.PublicKey have no case in checkSignature.
        PublicKeyAlgorithm::Dsa | PublicKeyAlgorithm::X25519 => {
            Err(Error::Go(UNIMPLEMENTED.into()))
        }
        // Keys of unknown type.
        PublicKeyAlgorithm::Unknown => Err(Error::Go(UNIMPLEMENTED.into())),
    }
}

/// `rsa.VerifyPKCS1v15`, or `rsa.VerifyPSS` with `PSSSaltLengthEqualsHash` (Go 1.27.3:
/// key checks, then the signature check).
pub(crate) fn verify_rsa(
    spki_key: &[u8],
    h: Hash,
    digest: &[u8],
    sig: &[u8],
    pss: bool,
) -> Result<()> {
    let mut r = Reader::new(spki_key);
    let seq = r.expect(0x30).ok_or_else(malformed_der)?;
    let mut s = Reader::new(seq.content);
    let n = s.expect(0x02).ok_or_else(malformed_der)?.content;
    let e = s.expect(0x02).ok_or_else(malformed_der)?.content;
    // x509's parsePublicKey rejects these before any signature check.
    if n.first().is_none_or(|b| b & 0x80 != 0) {
        return Err(Error::Go(
            "x509: RSA modulus is not a positive number".into(),
        ));
    }
    if e.first().is_none_or(|b| b & 0x80 != 0) {
        return Err(Error::Go(
            "x509: RSA public exponent is not a positive number".into(),
        ));
    }
    let n = strip_zeros(n);
    let e = strip_zeros(e);
    let bits = n.len() * 8 - n.first().map_or(8, |b| b.leading_zeros() as usize);
    if bits < 1024 {
        return Err(Error::Go(format!(
            "crypto/rsa: {bits}-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)"
        )));
    }
    let ev = e.iter().fold(0u64, |a, &b| {
        a.saturating_mul(256).saturating_add(u64::from(b))
    });
    // crypto/internal/fips140/rsa's checkPublicKey.
    if n.last().is_none_or(|b| b & 1 == 0) {
        return Err(Error::Go("crypto/rsa: public modulus is even".into()));
    }
    if ev < 2 {
        return Err(Error::Go(
            "crypto/rsa: public exponent too small or negative".into(),
        ));
    }
    if ev & 1 == 0 {
        return Err(Error::Go("crypto/rsa: public exponent is even".into()));
    }
    if e.len() > 4 || ev > (1 << 31) - 1 {
        return Err(Error::Go("crypto/rsa: public exponent too large".into()));
    }
    let Ok(key) = rsa::PublicKey::new_with_size_limits(
        rsa::BoxedUint::from_be_slice_vartime(n),
        rsa::BoxedUint::from_be_slice_vartime(e),
        1024..=(1 << 20),
    ) else {
        return Err(Error::Go("crypto/rsa: verification error".into()));
    };
    if pss {
        use rsa::signature::hazmat::PrehashVerifier;
        let fail = || Error::Go("crypto/rsa: verification error".into());
        let s = rsa::pss::Signature::try_from(sig).map_err(|_| fail())?;
        let salt = digest.len();
        let ok = match h {
            Hash::Sha1 => rsa::pss::VerifyingKey::<Sha1>::new_with_salt_len(key, salt)
                .verify_prehash(digest, &s),
            Hash::Sha256 => rsa::pss::VerifyingKey::<Sha256>::new_with_salt_len(key, salt)
                .verify_prehash(digest, &s),
            Hash::Sha384 => rsa::pss::VerifyingKey::<Sha384>::new_with_salt_len(key, salt)
                .verify_prehash(digest, &s),
            Hash::Sha512 => rsa::pss::VerifyingKey::<Sha512>::new_with_salt_len(key, salt)
                .verify_prehash(digest, &s),
        };
        return ok.map_err(|_| fail());
    }
    let scheme = match h {
        Hash::Sha1 => rsa::Pkcs1v15Sign::new::<Sha1>(),
        Hash::Sha256 => rsa::Pkcs1v15Sign::new::<Sha256>(),
        Hash::Sha384 => rsa::Pkcs1v15Sign::new::<Sha384>(),
        Hash::Sha512 => rsa::Pkcs1v15Sign::new::<Sha512>(),
    };
    key.verify(scheme, digest, sig)
        .map_err(|_| Error::Go("crypto/rsa: verification error".into()))
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b.get(i..).unwrap_or_default()
}

/// `ecdsa.VerifyASN1` on the curves Go's x509 parses (P-224, P-256, P-384, P-521).
pub(crate) fn verify_ecdsa(c: &Certificate, digest: &[u8], sig: &[u8]) -> Result<()> {
    use ecdsa::signature::hazmat::PrehashVerifier;
    let fail = || Error::Go("x509: ECDSA verification failure".into());
    let mut r = Reader::new(&c.spki_alg);
    let _ = r.tlv();
    let curve = r.tlv().ok_or_else(malformed_der)?;
    let bad_key = || Error::Go("x509: failed to unmarshal elliptic curve point".into());
    macro_rules! verify {
        ($c:ident) => {{
            let vk =
                $c::ecdsa::VerifyingKey::from_sec1_bytes(&c.public_key).map_err(|_| bad_key())?;
            if c.public_key.first() != Some(&0x04) {
                return Err(bad_key());
            }
            let Ok(s) = $c::ecdsa::DerSignature::from_bytes(sig) else {
                return Err(fail());
            };
            vk.verify_prehash(digest, &s).map_err(|_| fail())
        }};
    }
    match curve.content {
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => verify!(p256),
        [0x2b, 0x81, 0x04, 0x00, 0x22] => verify!(p384),
        [0x2b, 0x81, 0x04, 0x00, 0x23] => verify!(p521),
        [0x2b, 0x81, 0x04, 0x00, 0x21] => {
            use p224::ecdsa::signature::hazmat::PrehashVerifier as _;
            let vk =
                p224::ecdsa::VerifyingKey::from_sec1_bytes(&c.public_key).map_err(|_| bad_key())?;
            if c.public_key.first() != Some(&0x04) {
                return Err(bad_key());
            }
            let Ok(s) = p224::ecdsa::DerSignature::from_bytes(sig) else {
                return Err(fail());
            };
            vk.verify_prehash(digest, &s).map_err(|_| fail())
        }
        // x509's parser only accepts the four NIST curves.
        _ => Err(Error::Go("x509: unsupported elliptic curve".into())),
    }
}

// ---- a strict reader for Go's encoding/asn1 ------------------------------------------------

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    raw: &'a [u8],
}

/// A cursor over a SEQUENCE's content with `encoding/asn1`'s field rules. Every place where
/// Go's decoder fails returns `None` (malformed DER); where this reader is stricter it also
/// returns `None`, never a different success.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

/// A parsed header: tag byte, header end, content length (not yet bounds-checked).
fn header(d: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *d.get(pos)?;
    if tag & 0x1f == 0x1f {
        return None; // high tag numbers: malformed here
    }
    let l0 = *d.get(pos + 1)?;
    if l0 < 0x80 {
        return Some((tag, pos + 2, usize::from(l0)));
    }
    let n = usize::from(l0 & 0x7f);
    if n == 0 || n > 3 {
        return None;
    }
    let mut len = 0usize;
    for i in 0..n {
        let b = *d.get(pos + 2 + i)?;
        if i == 0 && b == 0 {
            return None;
        }
        len = (len << 8) | usize::from(b);
    }
    if len < 0x80 {
        return None;
    }
    Some((tag, pos + 2 + n, len))
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// The bytes not read yet.
    fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or_default()
    }

    /// Any element (RawValue).
    fn tlv(&mut self) -> Option<Tlv<'a>> {
        let (tag, h, len) = header(self.data, self.pos)?;
        let end = h.checked_add(len)?;
        let raw = self.data.get(self.pos..end)?;
        let content = self.data.get(h..end)?;
        self.pos = end;
        Some(Tlv { tag, content, raw })
    }

    /// A mandatory field with tag byte `tag` (Go: "sequence truncated", "tags don't match").
    fn expect(&mut self, tag: u8) -> Option<Tlv<'a>> {
        let save = self.pos;
        let t = self.tlv()?;
        if t.tag != tag {
            self.pos = save;
            return None;
        }
        Some(t)
    }

    /// An optional implicitly tagged / universal field: `Ok(None)` when absent (nothing
    /// consumed), `Err` when Go's decoder fails.
    fn optional(&mut self, tag: u8) -> std::result::Result<Option<Tlv<'a>>, ()> {
        if self.is_empty() {
            return Ok(None);
        }
        let (t, _, _) = header(self.data, self.pos).ok_or(())?;
        if t != tag {
            return Ok(None);
        }
        self.tlv().map(Some).ok_or(())
    }

    /// An optional EXPLICIT [n] field; returns the inner element, read as Go reads it
    /// (from the enclosing bytes, whatever the wrapper's length says).
    fn optional_explicit(&mut self, n: u8) -> std::result::Result<Option<Tlv<'a>>, ()> {
        if self.is_empty() {
            return Ok(None);
        }
        let (t, h, len) = header(self.data, self.pos).ok_or(())?;
        if h == self.data.len() {
            return Err(()); // "explicit tag has no child"
        }
        let ctx_constructed = 0xa0 | n;
        let ctx_primitive = 0x80 | n;
        if t == ctx_primitive && len == 0 {
            return Err(()); // "zero length explicit tag was not an asn1.Flag"
        }
        if t != ctx_constructed {
            return Ok(None);
        }
        if len == 0 {
            return Err(()); // "zero length explicit tag was not an asn1.Flag"
        }
        // encoding/asn1's parseField reads the child right after the wrapper's header, from
        // the enclosing bytes, without checking it against the wrapper's length; parsing
        // continues after the child.
        let mut inner = Reader {
            data: self.data,
            pos: h,
        };
        let e = inner.tlv().ok_or(())?;
        self.pos = inner.pos;
        Ok(Some(e))
    }
}

/// `checkInteger`.
fn check_integer(b: &[u8]) -> Option<()> {
    match b {
        [] => None,
        [0, x, ..] if x & 0x80 == 0 => None,
        [0xff, x, ..] if x & 0x80 != 0 => None,
        _ => Some(()),
    }
}

/// The minimal two's-complement encoding of an INTEGER's content (`[0]` for empty).
fn minimal_integer(b: &[u8]) -> Vec<u8> {
    let mut b = b;
    while let [x, y, rest @ ..] = b {
        if (*x == 0 && y & 0x80 == 0) || (*x == 0xff && y & 0x80 != 0) {
            b = b.get(1..).unwrap_or_default();
            let _ = rest;
        } else {
            break;
        }
    }
    if b.is_empty() { vec![0] } else { b.to_vec() }
}

/// `parseInt64`.
fn parse_int64(b: &[u8]) -> Option<i64> {
    check_integer(b)?;
    if b.len() > 8 {
        return None;
    }
    let mut v: i64 = 0;
    for &x in b {
        v = (v << 8) | i64::from(x);
    }
    let shift = 64 - 8 * b.len() as u32;
    if shift < 64 {
        v = (v << shift) >> shift;
    }
    Some(v)
}

/// `parseInt32`.
fn parse_int32(b: &[u8]) -> Option<i32> {
    i32::try_from(parse_int64(b)?).ok()
}

/// `parseObjectIdentifier`'s validation.
fn valid_oid(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        let mut v: u64 = 0;
        let mut shifted = 0;
        loop {
            if shifted == 5 {
                return false;
            }
            let Some(&x) = b.get(i) else { return false };
            if shifted == 0 && x == 0x80 {
                return false;
            }
            v = (v << 7) | u64::from(x & 0x7f);
            i += 1;
            shifted += 1;
            if x & 0x80 == 0 {
                if v > i32::MAX as u64 {
                    return false;
                }
                break;
            }
        }
    }
    true
}

fn oid_field(t: &Tlv<'_>) -> Option<Vec<u8>> {
    (t.tag == 0x06 && valid_oid(t.content)).then(|| t.content.to_vec())
}

/// `parseBool`.
fn parse_bool(b: &[u8]) -> Option<bool> {
    match b {
        [0] => Some(false),
        [0xff] => Some(true),
        _ => None,
    }
}

/// `parseBitString` + `RightAlign` (padding bits: malformed).
fn bit_string(b: &[u8]) -> Option<Vec<u8>> {
    let (&pad, rest) = b.split_first()?;
    (pad == 0).then(|| rest.to_vec())
}

/// A `pkix.AlgorithmIdentifier`'s algorithm OID (parameters: any element or absent).
fn algorithm_identifier(t: &Tlv<'_>) -> Option<Vec<u8>> {
    if t.tag != 0x30 {
        return None;
    }
    let mut r = Reader::new(t.content);
    let oid = oid_field(&r.expect(0x06)?)?;
    if !r.is_empty() {
        r.tlv()?; // Parameters asn1.RawValue `optional`
    }
    Some(oid)
}

/// A Go `time.Time` as `encoding/asn1` returns it (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct GoTime {
    /// Unix seconds.
    pub secs: i64,
    pub nanos: u32,
}

/// Unix seconds of Go's zero `time.Time` (January 1, year 1, UTC).
const ZERO_SECS: i64 = -62_135_596_800;

impl GoTime {
    /// The zero `time.Time`.
    pub fn zero() -> GoTime {
        GoTime {
            secs: ZERO_SECS,
            nanos: 0,
        }
    }

    /// `IsZero()`.
    pub fn is_zero(&self) -> bool {
        self.secs == ZERO_SECS && self.nanos == 0
    }

    /// `String()` of a UTC time: `2006-01-02 15:04:05.999999999 +0000 UTC`.
    pub fn string(&self) -> String {
        let days = self.secs.div_euclid(86_400);
        let sod = self.secs.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        let mut frac = String::new();
        if self.nanos > 0 {
            frac = format!(".{:09}", self.nanos);
            while frac.ends_with('0') {
                frac.pop();
            }
        }
        format!(
            "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}{frac} +0000 UTC",
            sod / 3600,
            (sod / 60) % 60,
            sod % 60
        )
    }
}

fn digits(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

fn civil(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo)
        || d < 1
        || d > *mdays.get(mo as usize - 1)?
        || h > 23
        || mi > 59
        || s > 59
    {
        return None;
    }
    Some(
        days_from_civil(y, mo, d) * 86_400
            + i64::from(h) * 3600
            + i64::from(mi) * 60
            + i64::from(s),
    )
}

/// A UTCTime or GeneralizedTime field (Go accepts either for `time.Time`), `Z` zone only.
fn time_field(t: &Tlv<'_>) -> Option<GoTime> {
    let s = t.content;
    match t.tag {
        0x17 => {
            // "0601021504Z0700" or "060102150405Z0700"
            let (body, secs) = match s.len() {
                11 => (s.get(..10)?, false),
                13 => (s.get(..12)?, true),
                _ => return None,
            };
            if s.last() != Some(&b'Z') {
                return None;
            }
            let yy = i64::from(digits(body.get(0..2)?)?);
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let sec = if secs { digits(body.get(10..12)?)? } else { 0 };
            Some(GoTime {
                secs: civil(
                    y,
                    digits(body.get(2..4)?)?,
                    digits(body.get(4..6)?)?,
                    digits(body.get(6..8)?)?,
                    digits(body.get(8..10)?)?,
                    sec,
                )?,
                nanos: 0,
            })
        }
        0x18 => {
            // "20060102150405.999999999Z0700"
            if s.len() < 15 || s.last() != Some(&b'Z') {
                return None;
            }
            let body = s.get(..s.len() - 1)?;
            let (main, frac) = match body.get(14..) {
                Some([]) => (body, &[][..]),
                Some([b'.', f @ ..]) => (body.get(..14)?, f),
                _ => return None,
            };
            if main.len() != 14 {
                return None;
            }
            let mut nanos = 0u32;
            if !frac.is_empty() {
                if frac.len() > 9 || frac.last() == Some(&b'0') {
                    return None;
                }
                nanos = digits(frac)? * 10u32.pow(9 - frac.len() as u32);
            }
            let secs = civil(
                i64::from(digits(main.get(0..4)?)?),
                digits(main.get(4..6)?)?,
                digits(main.get(6..8)?)?,
                digits(main.get(8..10)?)?,
                digits(main.get(10..12)?)?,
                digits(main.get(12..14)?)?,
            )?;
            Some(GoTime { secs, nanos })
        }
        _ => None,
    }
}

/// Whether `asn1.Unmarshal(b, &rdn)` succeeds with nothing left over (`pkix.RDNSequence`):
/// `Some(true)` yes, `Some(false)` Go certainly fails, `None` not decided here (malformed).
fn rdn_check(b: &[u8]) -> Option<bool> {
    // A well-formed element with tag byte `tag` at the start of `r`; `Some(None)` when the
    // bytes there certainly fail Go's checks for that tag.
    fn elem<'a>(r: &mut Reader<'a>, tag: u8) -> Option<Option<Tlv<'a>>> {
        let first = *r.data.get(r.pos)?;
        if first & 0x1f == 0x1f && tag & 0x1f != 0x1f {
            // A high-tag-number form never equals a low universal tag: Go fails either way.
            return Some(None);
        }
        match r.tlv() {
            Some(t) if t.tag == tag => Some(Some(t)),
            _ => Some(None),
        }
    }
    let mut top = Reader::new(b);
    if b.is_empty() {
        return Some(false);
    }
    let Some(seq) = elem(&mut top, 0x30)? else {
        return Some(false);
    };
    if !top.is_empty() {
        return Some(false);
    }
    let mut sets = Reader::new(seq.content);
    while !sets.is_empty() {
        let Some(set) = elem(&mut sets, 0x31)? else {
            return Some(false);
        };
        let mut atvs = Reader::new(set.content);
        while !atvs.is_empty() {
            let Some(atv) = elem(&mut atvs, 0x30)? else {
                return Some(false);
            };
            let mut a = Reader::new(atv.content);
            if a.is_empty() {
                return Some(false);
            }
            let Some(oid) = elem(&mut a, 0x06)? else {
                return Some(false);
            };
            if !valid_oid(oid.content) {
                return Some(false);
            }
            if a.is_empty() {
                return Some(false); // Value: "sequence truncated"
            }
            let first = *a.data.get(a.pos)?;
            if first & 0x1f == 0x1f {
                return None; // a high-tag value: Go parses the tag number
            }
            let Some(v) = a.tlv() else {
                return Some(false);
            };
            if !valid_any(&v)? {
                return Some(false);
            }
        }
    }
    Some(true)
}

/// Whether `asn1.Unmarshal(b, &[]byte)` succeeds with nothing left over.
fn key_hash_check(b: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(b);
    let t = r.tlv()?;
    (t.tag == 0x04 && r.is_empty()).then(|| t.content.to_vec())
}

/// The interface{} case of `parseField` for universal primitive values: `None` when not
/// decided here (times).
fn valid_any(v: &Tlv<'_>) -> Option<bool> {
    let c = v.content;
    Some(match v.tag {
        0x01 => parse_bool(c).is_some(),
        0x02 => parse_int64(c).is_some(),
        0x03 => match c.split_first() {
            Some((&p, rest)) => {
                p <= 7
                    && !(rest.is_empty() && p > 0)
                    && rest.last().is_none_or(|l| l & ((1u8 << p) - 1) == 0)
            }
            None => false,
        },
        0x06 => valid_oid(c),
        0x0c => std::str::from_utf8(c).is_ok(),
        0x12 => c.iter().all(|&b| b.is_ascii_digit() || b == b' '),
        0x13 => c.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b' ' | b'\''
                        | b'('
                        | b')'
                        | b'+'
                        | b','
                        | b'-'
                        | b'.'
                        | b'/'
                        | b':'
                        | b'='
                        | b'?'
                        | b'*'
                        | b'&'
                )
        }),
        0x16 => c.is_ascii(),
        0x1e => c.len().is_multiple_of(2),
        // UTCTime / GeneralizedTime values: Go parses them; not ported.
        0x17 | 0x18 => return None,
        // T61String, OCTET STRING, other primitives, constructed or non-universal: no check.
        _ => true,
    })
}

// ---- requests ------------------------------------------------------------------------------

/// `ocsp.Request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub hash_algorithm: Hash,
    pub issuer_name_hash: Vec<u8>,
    pub issuer_key_hash: Vec<u8>,
    /// The serial number INTEGER's content (two's complement, minimal).
    pub serial_number: Vec<u8>,
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

impl Request {
    /// `Request.Marshal()`.
    pub fn marshal(&self) -> Result<Vec<u8>> {
        // Go marshals a `*big.Int`: always the minimal two's-complement encoding.
        let serial = minimal_integer(&self.serial_number);
        let mut alg = der(0x06, self.hash_algorithm.oid());
        alg.extend_from_slice(&[0x05, 0x00]);
        let mut cert_id = der(0x30, &alg);
        cert_id.extend(der(0x04, &self.issuer_name_hash));
        cert_id.extend(der(0x04, &self.issuer_key_hash));
        cert_id.extend(der(0x02, &serial));
        let request = der(0x30, &der(0x30, &cert_id));
        let list = der(0x30, &request);
        let tbs = der(0x30, &list);
        Ok(der(0x30, &tbs))
    }
}

/// `ocsp.CreateRequest(cert, issuer, &RequestOptions{Hash: hash})` (`None`: SHA-1).
pub fn create_request(
    cert: &Certificate,
    issuer: &Certificate,
    hash: Option<Hash>,
) -> Result<Vec<u8>> {
    let h = hash.unwrap_or(Hash::Sha1);
    Request {
        hash_algorithm: h,
        issuer_name_hash: h.digest(&issuer.raw_subject),
        issuer_key_hash: h.digest(&issuer.public_key),
        serial_number: cert.serial.clone(),
    }
    .marshal()
}

/// `ocsp.ParseRequest`.
pub fn parse_request(b: &[u8]) -> Result<Request> {
    let pe = |s: &str| Err(Error::Go(s.into()));
    let mut top = Reader::new(b);
    let req = top.expect(0x30).ok_or_else(malformed_der)?;
    let mut r = Reader::new(req.content);
    let tbs = r.expect(0x30).ok_or_else(malformed_der)?;
    let sig = r.optional_explicit_raw(0).map_err(|()| malformed_der())?;
    // tbsRequest
    let mut t = Reader::new(tbs.content);
    if let Some(v) = t.optional_explicit(0).map_err(|()| malformed_der())?
        && (v.tag != 0x02 || parse_int64(v.content).is_none())
    {
        return Err(malformed_der());
    }
    if let Some(n) = t.optional_explicit(1).map_err(|()| malformed_der())?
        && rdn_check(n.raw) != Some(true)
    {
        return Err(malformed_der());
    }
    let list = t.expect(0x30).ok_or_else(malformed_der)?;
    let mut items = Vec::new();
    let mut l = Reader::new(list.content);
    while !l.is_empty() {
        let item = l.expect(0x30).ok_or_else(malformed_der)?;
        let mut it = Reader::new(item.content);
        let cert_id = it.expect(0x30).ok_or_else(malformed_der)?;
        items.push(parse_cert_id(&cert_id).ok_or_else(malformed_der)?);
    }
    if !top.is_empty() {
        return pe("trailing data in OCSP request");
    }
    if sig {
        return pe("signed OCSP requests are not supported");
    }
    let Some(first) = items.into_iter().next() else {
        return pe("OCSP request contains no request body");
    };
    let Some(h) = Hash::from_oid(&first.hash_oid) else {
        return pe("OCSP request uses unknown hash function");
    };
    Ok(Request {
        hash_algorithm: h,
        issuer_name_hash: first.name_hash,
        issuer_key_hash: first.key_hash,
        serial_number: first.serial,
    })
}

impl<'a> Reader<'a> {
    /// An optional EXPLICIT [n] `asn1.RawValue` field: present when the tag matches.
    fn optional_explicit_raw(&mut self, n: u8) -> std::result::Result<bool, ()> {
        if self.is_empty() {
            return Ok(false);
        }
        let (t, h, len) = header(self.data, self.pos).ok_or(())?;
        if h == self.data.len() {
            return Err(());
        }
        if t == (0xa0 | n) || (t == (0x80 | n) && len == 0) {
            self.tlv().ok_or(())?;
            return Ok(true);
        }
        Ok(false)
    }
}

struct CertId {
    hash_oid: Vec<u8>,
    name_hash: Vec<u8>,
    key_hash: Vec<u8>,
    serial: Vec<u8>,
}

fn parse_cert_id(t: &Tlv<'_>) -> Option<CertId> {
    let mut r = Reader::new(t.content);
    let hash_oid = algorithm_identifier(&r.tlv()?)?;
    let name_hash = r.expect(0x04)?.content.to_vec();
    let key_hash = r.expect(0x04)?.content.to_vec();
    let serial = r.expect(0x02)?.content;
    check_integer(serial)?;
    Some(CertId {
        hash_oid,
        name_hash,
        key_hash,
        serial: serial.to_vec(),
    })
}

// ---- responses -----------------------------------------------------------------------------

/// `ocsp.Response`.
#[derive(Debug, Clone)]
pub struct Response {
    pub raw: Vec<u8>,
    /// [`GOOD`], [`REVOKED`] or [`UNKNOWN`].
    pub status: i32,
    /// The serial number INTEGER's content.
    pub serial_number: Vec<u8>,
    pub produced_at: GoTime,
    pub this_update: GoTime,
    /// Zero when absent.
    pub next_update: GoTime,
    /// Zero unless revoked.
    pub revoked_at: GoTime,
    pub revocation_reason: i32,
    /// The embedded responder certificate (the first of `certs`).
    pub certificate: Option<Certificate>,
    pub tbs_response_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub signature_algorithm: SignatureAlgorithm,
    pub issuer_hash: Hash,
    /// `RawResponderName` (`None`: nil).
    pub raw_responder_name: Option<Vec<u8>>,
    /// `ResponderKeyHash` (`None`: nil).
    pub responder_key_hash: Option<Vec<u8>>,
    /// `Extensions` (the single response's).
    pub extensions: Vec<Extension>,
}

impl Response {
    /// `Response.CheckSignatureFrom(issuer)`.
    pub fn check_signature_from(&self, issuer: &Certificate) -> Result<()> {
        check_signature(
            issuer,
            self.signature_algorithm,
            &self.tbs_response_data,
            &self.signature,
        )
    }
}

/// `ocsp.ResponseStatus.String()`.
fn status_text(s: i32) -> String {
    match s {
        1 => "malformed".into(),
        2 => "internal error".into(),
        3 => "try later".into(),
        5 => "signature required".into(),
        6 => "unauthorized".into(),
        _ => format!("unknown OCSP status: {s}"),
    }
}

/// `ocsp.ParseResponse(bytes, issuer)`.
pub fn parse_response(b: &[u8], issuer: Option<&Certificate>) -> Result<Response> {
    parse_response_for_cert(b, None, issuer)
}

struct Single<'a> {
    cert_id: CertId,
    good: bool,
    revoked: Option<(GoTime, i32)>,
    unknown: bool,
    this_update: GoTime,
    next_update: GoTime,
    extensions: Vec<Extension>,
    _raw: Tlv<'a>,
}

fn parse_extensions(t: &Tlv<'_>) -> Option<Vec<Extension>> {
    if t.tag != 0x30 {
        return None;
    }
    let mut out = Vec::new();
    let mut r = Reader::new(t.content);
    while !r.is_empty() {
        let e = r.expect(0x30)?;
        let mut x = Reader::new(e.content);
        let id = oid_field(&x.expect(0x06)?)?;
        let critical = match x.optional(0x01).ok()? {
            Some(b) => parse_bool(b.content)?,
            None => false,
        };
        let value = x.expect(0x04)?.content.to_vec();
        out.push(Extension {
            id,
            critical,
            value,
        });
    }
    Some(out)
}

fn parse_single(t: Tlv<'_>) -> Option<Single<'_>> {
    if t.tag != 0x30 {
        return None;
    }
    let mut r = Reader::new(t.content);
    let cert_id = parse_cert_id(&r.expect(0x30)?)?;
    let good = r.optional(0x80).ok()?.is_some();
    let revoked = match r.optional(0xa1).ok()? {
        Some(rv) => {
            let mut ri = Reader::new(rv.content);
            let at = time_field(&ri.tlv()?)?;
            let reason = match ri.optional_explicit(0).ok()? {
                Some(e) if e.tag == 0x0a => parse_int32(e.content)?,
                Some(_) => return None,
                None => 0,
            };
            Some((at, reason))
        }
        None => None,
    };
    let unknown = r.optional(0x82).ok()?.is_some();
    let this_update = time_field(&r.tlv()?)?;
    let next_update = match r.optional_explicit(0).ok()? {
        Some(e) => time_field(&e)?,
        None => GoTime::zero(),
    };
    let extensions = match r.optional_explicit(1).ok()? {
        Some(e) => parse_extensions(&e)?,
        None => Vec::new(),
    };
    Some(Single {
        cert_id,
        good,
        revoked,
        unknown,
        this_update,
        next_update,
        extensions,
        _raw: t,
    })
}

/// `ocsp.ParseResponseForCert(bytes, cert, issuer)`.
pub fn parse_response_for_cert(
    b: &[u8],
    cert: Option<&Certificate>,
    issuer: Option<&Certificate>,
) -> Result<Response> {
    let pe = |s: &str| Err(Error::Go(s.to_string()));
    // responseASN1
    let mut top = Reader::new(b);
    let outer = top.expect(0x30).ok_or_else(malformed_der)?;
    let mut r = Reader::new(outer.content);
    let status_t = r.expect(0x0a).ok_or_else(malformed_der)?;
    let status = parse_int32(status_t.content).ok_or_else(malformed_der)?;
    let rb = r.optional_explicit(0).map_err(|()| malformed_der())?;
    let (rtype, rbytes) = match rb {
        Some(t) => {
            if t.tag != 0x30 {
                return Err(malformed_der());
            }
            let mut x = Reader::new(t.content);
            let ty =
                oid_field(&x.expect(0x06).ok_or_else(malformed_der)?).ok_or_else(malformed_der)?;
            let body = x.expect(0x04).ok_or_else(malformed_der)?.content;
            (Some(ty), body)
        }
        None => (None, &[][..]),
    };
    if !top.is_empty() {
        return pe("trailing data in OCSP response");
    }
    if status != 0 {
        return Err(Error::Go(format!(
            "ocsp: error from server: {}",
            status_text(status)
        )));
    }
    if rtype.as_deref() != Some(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01][..]) {
        return pe("bad OCSP response type");
    }
    // basicResponse
    let mut top = Reader::new(rbytes);
    let basic = top.expect(0x30).ok_or_else(malformed_der)?;
    let mut br = Reader::new(basic.content);
    let tbs = br.expect(0x30).ok_or_else(malformed_der)?;
    let sig_alg =
        algorithm_identifier(&br.tlv().ok_or_else(malformed_der)?).ok_or_else(malformed_der)?;
    let sig_t = br.expect(0x03).ok_or_else(malformed_der)?;
    let signature = bit_string(sig_t.content).ok_or_else(malformed_der)?;
    let mut certs: Vec<Tlv<'_>> = Vec::new();
    if let Some(c) = br.optional_explicit(0).map_err(|()| malformed_der())? {
        if c.tag != 0x30 {
            return Err(malformed_der());
        }
        let mut cr = Reader::new(c.content);
        while !cr.is_empty() {
            certs.push(cr.tlv().ok_or_else(malformed_der)?);
        }
    }
    // responseData
    let mut tr = Reader::new(tbs.content);
    if let Some(v) = tr.optional_explicit(0).map_err(|()| malformed_der())?
        && (v.tag != 0x02 || parse_int64(v.content).is_none())
    {
        return Err(malformed_der());
    }
    let responder_id = tr.tlv().ok_or_else(malformed_der)?;
    let produced_at = time_field(&tr.tlv().ok_or_else(malformed_der)?).ok_or_else(malformed_der)?;
    let list = tr.expect(0x30).ok_or_else(malformed_der)?;
    let mut singles = Vec::new();
    let mut lr = Reader::new(list.content);
    while !lr.is_empty() {
        let t = lr.expect(0x30).ok_or_else(malformed_der)?;
        singles.push(t);
    }
    let singles: Vec<Single<'_>> = singles
        .into_iter()
        .map(parse_single)
        .collect::<Option<_>>()
        .ok_or_else(malformed_der)?;
    if !top.is_empty() {
        return pe("trailing data in OCSP response");
    }
    let n = singles.len();
    if n == 0 || (cert.is_none() && n > 1) {
        return pe("OCSP response contains bad number of responses");
    }
    let single = match cert {
        None => singles.into_iter().next(),
        Some(c) => singles
            .into_iter()
            .find(|s| big_eq(&c.serial, &s.cert_id.serial)),
    };
    let Some(single) = single else {
        return pe("no response matching the supplied certificate");
    };
    let mut ret = Response {
        raw: b.to_vec(),
        status: GOOD,
        serial_number: single.cert_id.serial.clone(),
        produced_at,
        this_update: single.this_update,
        next_update: single.next_update,
        revoked_at: GoTime::zero(),
        revocation_reason: 0,
        certificate: None,
        tbs_response_data: tbs.raw.to_vec(),
        signature,
        signature_algorithm: ocsp_signature_algorithm(&sig_alg),
        issuer_hash: Hash::Sha1,
        raw_responder_name: None,
        responder_key_hash: None,
        extensions: single.extensions.clone(),
    };
    match responder_id.tag & 0x1f {
        1 => match rdn_check(responder_id.content) {
            Some(true) => ret.raw_responder_name = Some(responder_id.content.to_vec()),
            Some(false) => return pe("invalid responder name"),
            None => return Err(malformed_der()),
        },
        2 => match key_hash_check(responder_id.content) {
            Some(k) => ret.responder_key_hash = Some(k),
            None => return pe("invalid responder key hash"),
        },
        _ => return pe("invalid responder id tag"),
    }
    if let Some(first) = certs.first() {
        let rc = x509::parse_certificate(first.raw)?;
        if let Err(e) = ret.check_signature_from(&rc) {
            return Err(e.wrap("bad signature on embedded certificate: "));
        }
        if let Some(iss) = issuer {
            let algo = certificate_signature_algorithm(&rc)?;
            if let Err(e) = check_signature(iss, algo, &rc.raw_tbs, &rc.signature) {
                return Err(e.wrap("bad OCSP signature: "));
            }
        }
        ret.certificate = Some(rc);
    } else if let Some(iss) = issuer
        && let Err(e) = ret.check_signature_from(iss)
    {
        return Err(e.wrap("bad OCSP signature: "));
    }
    if single.extensions.iter().any(|e| e.critical) {
        return pe("unsupported critical extension");
    }
    let Some(h) = Hash::from_oid(&single.cert_id.hash_oid) else {
        return pe("unsupported issuer hash algorithm");
    };
    ret.issuer_hash = h;
    if single.good {
        ret.status = GOOD;
    } else if single.unknown {
        ret.status = UNKNOWN;
    } else {
        ret.status = REVOKED;
        if let Some((at, reason)) = single.revoked {
            ret.revoked_at = at;
            ret.revocation_reason = reason;
        }
    }
    Ok(ret)
}

/// `big.Int.Cmp == 0` for two minimal two's-complement INTEGER contents.
fn big_eq(a: &[u8], b: &[u8]) -> bool {
    a == b
}
