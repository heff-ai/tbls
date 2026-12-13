//! ML-DSA client keys (G2): Go 1.27.3 `tls.X509KeyPair` accepts an ML-DSA-44/65/87 private
//! key (`x509.ParsePKCS8PrivateKey`, seed-only form, RFC 9881) for an ML-DSA leaf, and
//! crypto/tls signs a TLS 1.3 `CertificateVerify` with it (schemes 0x0904-0x0906, pure ML-DSA
//! with an empty context) when the server's CertificateRequest lists the key's scheme.

use ml_dsa::signature::Keypair as _;
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, SigningKey};
use rustls::SignatureScheme;
use rustls::sign::{Signer, SigningKey as RustlsSigningKey};

use super::der_next;

/// `id-ml-dsa-44/65/87` (2.16.840.1.101.3.4.3.17-19) without the last arc.
const OID_PREFIX: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

/// An ML-DSA parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Level {
    L44,
    L65,
    L87,
}

impl Level {
    /// The parameter set of an algorithm OID (content bytes).
    pub(super) fn of_oid(oid: &[u8]) -> Option<Level> {
        match oid.strip_prefix(OID_PREFIX)? {
            [0x11] => Some(Level::L44),
            [0x12] => Some(Level::L65),
            [0x13] => Some(Level::L87),
            _ => None,
        }
    }

    /// The parameter set of a leaf's SubjectPublicKeyInfo AlgorithmIdentifier (content).
    pub(super) fn of_spki_alg(alg: &[u8]) -> Option<Level> {
        let (t, oid, _) = der_next(alg)?;
        if t != 0x06 {
            return None;
        }
        Level::of_oid(oid)
    }

    fn scheme(self) -> SignatureScheme {
        match self {
            Level::L44 => SignatureScheme::ML_DSA_44,
            Level::L65 => SignatureScheme::ML_DSA_65,
            Level::L87 => SignatureScheme::ML_DSA_87,
        }
    }
}

/// The encoded public key of the key pair `seed` generates.
pub(super) fn public_of(level: Level, seed: &[u8; 32]) -> Vec<u8> {
    let seed = ml_dsa::Seed::from(*seed);
    match level {
        Level::L44 => SigningKey::<MlDsa44>::from_seed(&seed)
            .verifying_key()
            .encode()
            .to_vec(),
        Level::L65 => SigningKey::<MlDsa65>::from_seed(&seed)
            .verifying_key()
            .encode()
            .to_vec(),
        Level::L87 => SigningKey::<MlDsa87>::from_seed(&seed)
            .verifying_key()
            .encode()
            .to_vec(),
    }
}

/// `x509.ParsePKCS8PrivateKey`'s ML-DSA branch on the AlgorithmIdentifier parameters
/// (`params`: what follows the OID) and the privateKey OCTET STRING content: the seed, or
/// Go's error text.
pub(super) fn parse_private(params: &[u8], private: &[u8]) -> Result<[u8; 32], String> {
    if !params.is_empty() {
        return Err("x509: invalid ML-DSA private key parameters".into());
    }
    match private.first() {
        None => return Err("x509: invalid ML-DSA private key length: 0".into()),
        Some(0x80) => {}
        Some(0x04) => {
            return Err(
                "x509: semi-expanded ML-DSA private keys without seed are not supported".into(),
            );
        }
        Some(0x30) => {
            return Err("x509: ML-DSA private keys with both seed and expanded key are not supported, use e.g. \"openssl pkey -provparam ml-dsa.output_formats=seed-only\" to convert to a seed-only key".into());
        }
        Some(t) => {
            return Err(format!(
                "x509: invalid ML-DSA private key: invalid ASN.1 tag {t:02x}"
            ));
        }
    }
    if private.len() != 2 + 32 {
        return Err(format!(
            "x509: invalid ML-DSA private key length: {}",
            private.len()
        ));
    }
    if private.get(1) != Some(&32) {
        return Err("x509: invalid ML-DSA private key ASN.1 encoding".into());
    }
    private
        .get(2..)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| "x509: invalid ML-DSA private key ASN.1 encoding".into())
}

/// The ML-DSA key of a PKCS #8 document (`None`: not one).
pub(super) fn from_pkcs8(der: &[u8]) -> Option<(Level, [u8; 32])> {
    let (t, seq, _) = der_next(der)?;
    if t != 0x30 {
        return None;
    }
    let (_, _ver, r) = der_next(seq)?;
    let (t, alg, r) = der_next(r)?;
    if t != 0x30 {
        return None;
    }
    let (t, key, _) = der_next(r)?;
    if t != 0x04 {
        return None;
    }
    let (t, oid, params) = der_next(alg)?;
    if t != 0x06 {
        return None;
    }
    let level = Level::of_oid(oid)?;
    parse_private(params, key).ok().map(|seed| (level, seed))
}

/// An ML-DSA private key as a rustls signing key (TLS 1.3 only: rustls offers no TLS 1.2
/// scheme for it, as Go).
#[derive(Clone)]
pub(super) struct MlDsaKey {
    level: Level,
    seed: [u8; 32],
}

impl std::fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaKey")
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl MlDsaKey {
    pub(super) fn new(level: Level, seed: [u8; 32]) -> MlDsaKey {
        MlDsaKey { level, seed }
    }

    /// `mldsa.PrivateKey.Sign(rand, message, crypto.Hash(0))`: pure ML-DSA, empty context
    /// (deterministic here; Go's hedged signature verifies the same way).
    fn sign_message(&self, m: &[u8]) -> Option<Vec<u8>> {
        let seed = ml_dsa::Seed::from(self.seed);
        Some(match self.level {
            Level::L44 => SigningKey::<MlDsa44>::from_seed(&seed)
                .expanded_key()
                .sign_deterministic(m, &[])
                .ok()?
                .encode()
                .to_vec(),
            Level::L65 => SigningKey::<MlDsa65>::from_seed(&seed)
                .expanded_key()
                .sign_deterministic(m, &[])
                .ok()?
                .encode()
                .to_vec(),
            Level::L87 => SigningKey::<MlDsa87>::from_seed(&seed)
                .expanded_key()
                .sign_deterministic(m, &[])
                .ok()?
                .encode()
                .to_vec(),
        })
    }
}

impl Level {
    /// Go's `Parameters.String()`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Level::L44 => "ML-DSA-44",
            Level::L65 => "ML-DSA-65",
            Level::L87 => "ML-DSA-87",
        }
    }
}

/// `mldsa.Verify(pub, message, sig, nil)` (pure ML-DSA, empty context) for a key given by
/// its SubjectPublicKeyInfo AlgorithmIdentifier (content) and encoded public key; Go's
/// error texts (`mldsa: invalid signature length`, `mldsa: invalid signature`).
pub(crate) fn verify(
    spki_alg: &[u8],
    public: &[u8],
    message: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    use ml_dsa::signature::Verifier as _;
    let bad_len = || "mldsa: invalid signature length".to_string();
    let bad = || "mldsa: invalid signature".to_string();
    macro_rules! check {
        ($p:ty) => {{
            let enc = ml_dsa::EncodedVerifyingKey::<$p>::try_from(public)
                .map_err(|_| "mldsa: invalid public key length".to_string())?;
            let vk = ml_dsa::VerifyingKey::<$p>::decode(&enc);
            let sig = ml_dsa::Signature::<$p>::try_from(sig).map_err(|_| {
                if sig.len() == ml_dsa::EncodedSignature::<$p>::default().len() {
                    bad()
                } else {
                    bad_len()
                }
            })?;
            vk.verify(message, &sig).map_err(|_| bad())
        }};
    }
    match Level::of_spki_alg(spki_alg) {
        Some(Level::L44) => check!(MlDsa44),
        Some(Level::L65) => check!(MlDsa65),
        Some(Level::L87) => check!(MlDsa87),
        None => Err("mldsa: nil public key".into()),
    }
}

impl RustlsSigningKey for MlDsaKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.level.scheme())
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::Unknown(0x09)
    }
}

impl Signer for MlDsaKey {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        self.sign_message(message)
            .ok_or_else(|| rustls::Error::General("crypto/mldsa: signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.level.scheme()
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use ml_dsa::signature::Verifier as _;

    #[test]
    fn signatures_verify_with_the_derived_public_key() {
        let seed = [7u8; 32];
        let key = MlDsaKey::new(Level::L65, seed);
        let sig = key.sign_message(b"tls13 content").unwrap_or_default();
        let pk = public_of(Level::L65, &seed);
        let enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_slice())
            .unwrap_or_else(|_| panic!("public key size"));
        let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
        let sig = ml_dsa::Signature::<MlDsa65>::try_from(sig.as_slice())
            .unwrap_or_else(|_| panic!("signature"));
        assert!(vk.verify(b"tls13 content", &sig).is_ok());
        assert!(
            key.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_none()
        );
        assert!(key.choose_scheme(&[SignatureScheme::ML_DSA_65]).is_some());
    }

    #[test]
    fn go_pkcs8_texts() {
        let mut ok = vec![0x80, 32];
        ok.extend([1u8; 32]);
        assert_eq!(parse_private(&[], &ok), Ok([1u8; 32]));
        assert_eq!(
            parse_private(&[0x05, 0x00], &ok),
            Err("x509: invalid ML-DSA private key parameters".into())
        );
        assert_eq!(
            parse_private(&[], &[0x81, 1, 0]),
            Err("x509: invalid ML-DSA private key: invalid ASN.1 tag 81".into())
        );
        assert_eq!(
            parse_private(&[], &[0x80, 1, 0]),
            Err("x509: invalid ML-DSA private key length: 3".into())
        );
        let mut bad = ok.clone();
        bad[1] = 33;
        assert_eq!(
            parse_private(&[], &bad),
            Err("x509: invalid ML-DSA private key ASN.1 encoding".into())
        );
    }
}
