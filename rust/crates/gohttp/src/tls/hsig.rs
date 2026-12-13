//! The server's handshake signature as Go 1.27.3's crypto/tls checks it
//! (`key_agreement.go` `processServerKeyExchange` for TLS 1.2, `handshake_client_tls13.go`
//! `readServerCertificate` for TLS 1.3, `auth.go` `verifyHandshakeSignature`): the schemes
//! Go offers (`defaultSupportedSignatureAlgorithms`, ML-DSA and P-521 included), ECDSA over
//! any curve with the scheme's hash in TLS 1.2, the TLS 1.3 key/scheme pairing
//! (`signatureSchemesForPublicKey`), and Go's error texts.

use rustls::SignatureScheme;

use crate::ocsp::Hash;
use crate::x509::{Certificate, PublicKeyAlgorithm};

/// `defaultSupportedSignatureAlgorithms()` in Go's order (the ClientHello's
/// `signature_algorithms`); the ML-DSA schemes only when TLS 1.3 can be negotiated.
pub(crate) fn go_schemes(tls13: bool) -> Vec<SignatureScheme> {
    let mut v = Vec::new();
    if tls13 {
        v.extend([
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]);
    }
    v.extend([
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ED25519,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
    ]);
    v
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigType {
    Pkcs1,
    Pss,
    Ecdsa,
    Ed25519,
    MlDsa,
}

/// `typeAndHashFromSignatureScheme` (`None` hash: direct signing).
fn type_and_hash(s: u16) -> Option<(SigType, Option<Hash>)> {
    Some(match s {
        0x0201 => (SigType::Pkcs1, Some(Hash::Sha1)),
        0x0401 => (SigType::Pkcs1, Some(Hash::Sha256)),
        0x0501 => (SigType::Pkcs1, Some(Hash::Sha384)),
        0x0601 => (SigType::Pkcs1, Some(Hash::Sha512)),
        0x0804 => (SigType::Pss, Some(Hash::Sha256)),
        0x0805 => (SigType::Pss, Some(Hash::Sha384)),
        0x0806 => (SigType::Pss, Some(Hash::Sha512)),
        0x0203 => (SigType::Ecdsa, Some(Hash::Sha1)),
        0x0403 => (SigType::Ecdsa, Some(Hash::Sha256)),
        0x0503 => (SigType::Ecdsa, Some(Hash::Sha384)),
        0x0603 => (SigType::Ecdsa, Some(Hash::Sha512)),
        0x0807 => (SigType::Ed25519, None),
        0x0904..=0x0906 => (SigType::MlDsa, None),
        _ => return None,
    })
}

/// Go's `%T` of a certificate's public key.
fn key_type(c: &Certificate) -> &'static str {
    match c.public_key_algorithm {
        PublicKeyAlgorithm::Rsa => "*rsa.PublicKey",
        PublicKeyAlgorithm::Ecdsa => "*ecdsa.PublicKey",
        PublicKeyAlgorithm::Ed25519 => "ed25519.PublicKey",
        PublicKeyAlgorithm::MlDsa => "*mldsa.PublicKey",
        PublicKeyAlgorithm::Dsa => "*dsa.PublicKey",
        PublicKeyAlgorithm::X25519 => "*ecdh.PublicKey",
        PublicKeyAlgorithm::Unknown => "<nil>",
    }
}

/// `verifyHandshakeSignature(sigType, pub, hash, signed, sig)`: the inner error text.
fn verify_handshake_signature(
    t: SigType,
    hash: Option<Hash>,
    c: &Certificate,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    let digest = hash.map(|h| (h, h.digest(signed)));
    let expect = |what: &str| format!("expected an {what} public key, got {}", key_type(c));
    match t {
        SigType::Ecdsa => {
            if c.public_key_algorithm != PublicKeyAlgorithm::Ecdsa {
                return Err(expect("ECDSA"));
            }
            let (_, d) = digest.ok_or("internal error: unknown signature type")?;
            crate::ocsp::verify_ecdsa(c, &d, sig).map_err(|_| "ECDSA verification failure".into())
        }
        SigType::Ed25519 => {
            if c.public_key_algorithm != PublicKeyAlgorithm::Ed25519 {
                return Err(expect("Ed25519"));
            }
            let fail = || "Ed25519 verification failure".to_string();
            let pk: [u8; 32] = c.public_key.as_slice().try_into().map_err(|_| fail())?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|_| fail())?;
            let s = ed25519_dalek::Signature::from_slice(sig).map_err(|_| fail())?;
            ed25519_dalek::Verifier::verify(&vk, signed, &s).map_err(|_| fail())
        }
        SigType::MlDsa => {
            if c.public_key_algorithm != PublicKeyAlgorithm::MlDsa {
                return Err(expect("ML-DSA"));
            }
            super::mldsa::verify(&c.spki_alg, &c.public_key, signed, sig)
                .map_err(|e| format!("ML-DSA verification failure: {e}"))
        }
        SigType::Pkcs1 | SigType::Pss => {
            if c.public_key_algorithm != PublicKeyAlgorithm::Rsa {
                return Err(expect("RSA"));
            }
            let (h, d) = digest.ok_or("internal error: unknown signature type")?;
            crate::ocsp::verify_rsa(&c.public_key, h, &d, sig, t == SigType::Pss).map_err(|e| {
                match e {
                    crate::Error::Go(t) | crate::Error::Unsupported(t) => t,
                }
            })
        }
    }
}

const INVALID_ALG: &str = "tls: certificate used with invalid signature algorithm";

fn invalid_signature(inner: &str) -> String {
    format!("tls: invalid signature by the server certificate: {inner}")
}

/// The ServerKeyExchange signature of TLS 1.2 (`ecdheKeyAgreement.processServerKeyExchange`):
/// `offered` is the ClientHello's list; `signed` is client random || server random || params.
pub(crate) fn verify_tls12(
    c: &Certificate,
    scheme: u16,
    offered: &[SignatureScheme],
    signed: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    if !offered.iter().any(|s| u16::from(*s) == scheme) {
        return Err(INVALID_ALG.into());
    }
    let (t, hash) = type_and_hash(scheme)
        .ok_or_else(|| format!("unsupported signature algorithm: {}", scheme_name(scheme)))?;
    verify_handshake_signature(t, hash, c, signed, sig).map_err(|e| invalid_signature(&e))
}

/// The CertificateVerify signature of TLS 1.3 (`readServerCertificate`): the scheme must be
/// one Go supports in TLS 1.3 and one the leaf's key can make (`signatureSchemesForPublicKey`).
pub(crate) fn verify_tls13(
    c: &Certificate,
    scheme: u16,
    signed: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    let supported13 = go_schemes(true)
        .into_iter()
        .filter(|s| !matches!(u16::from(*s), 0x0401 | 0x0501 | 0x0601))
        .any(|s| u16::from(s) == scheme);
    if !supported13 || !schemes_for_key_tls13(c).contains(&scheme) {
        return Err(INVALID_ALG.into());
    }
    let (t, hash) = type_and_hash(scheme).ok_or_else(|| "tls: internal error".to_string())?;
    verify_handshake_signature(t, hash, c, signed, sig).map_err(|e| invalid_signature(&e))
}

/// `signatureSchemesForPublicKey(VersionTLS13, pub)`.
fn schemes_for_key_tls13(c: &Certificate) -> Vec<u16> {
    match c.public_key_algorithm {
        PublicKeyAlgorithm::Ecdsa => {
            let curve = c.spki_alg.get(9..).unwrap_or_default();
            match curve {
                [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => vec![0x0403],
                [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22] => vec![0x0503],
                [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23] => vec![0x0603],
                _ => Vec::new(),
            }
        }
        PublicKeyAlgorithm::Rsa => {
            // rsaSignatureSchemes with their minimum modulus sizes (bytes).
            let size = rsa_modulus_bytes(&c.public_key);
            [
                (0x0804, 32 * 2 + 2),
                (0x0805, 48 * 2 + 2),
                (0x0806, 64 * 2 + 2),
                (0x0401, 19 + 32 + 11),
                (0x0501, 19 + 48 + 11),
                (0x0601, 19 + 64 + 11),
                (0x0201, 15 + 20 + 11),
            ]
            .into_iter()
            .filter(|&(_, min)| size >= min)
            .map(|(s, _)| s)
            .collect()
        }
        PublicKeyAlgorithm::Ed25519 => vec![0x0807],
        PublicKeyAlgorithm::MlDsa => match super::mldsa::Level::of_spki_alg(&c.spki_alg) {
            Some(super::mldsa::Level::L44) => vec![0x0904],
            Some(super::mldsa::Level::L65) => vec![0x0905],
            Some(super::mldsa::Level::L87) => vec![0x0906],
            None => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// `rsa.PublicKey.Size()` of an RSAPublicKey (DER SEQUENCE { n, e }).
fn rsa_modulus_bytes(der: &[u8]) -> usize {
    let Some((0x30, seq, _)) = super::der_next(der) else {
        return 0;
    };
    let Some((0x02, n, _)) = super::der_next(seq) else {
        return 0;
    };
    let i = n.iter().position(|&b| b != 0).unwrap_or(n.len());
    n.len() - i
}

/// `SignatureScheme.String()` for the schemes this file can meet.
fn scheme_name(s: u16) -> String {
    format!("SignatureScheme({s})")
}

#[cfg(test)]
#[allow(clippy::panic, clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn go_scheme_lists_match_the_recorded_client_hellos() {
        // kx_hello.json (Go 1.27.3 ClientHello): max0 and max303.
        let max0: Vec<u16> = go_schemes(true).into_iter().map(u16::from).collect();
        assert_eq!(
            max0,
            [
                2308, 2309, 2310, 2052, 1027, 2055, 2053, 2054, 1025, 1281, 1537, 1283, 1539
            ]
        );
        let max303: Vec<u16> = go_schemes(false).into_iter().map(u16::from).collect();
        assert_eq!(
            max303,
            [2052, 1027, 2055, 2053, 2054, 1025, 1281, 1537, 1283, 1539]
        );
    }

    #[test]
    fn scheme_types_and_hashes_as_go() {
        assert_eq!(
            type_and_hash(0x0603),
            Some((SigType::Ecdsa, Some(Hash::Sha512)))
        );
        assert_eq!(type_and_hash(0x0905), Some((SigType::MlDsa, None)));
        assert_eq!(type_and_hash(0x0807), Some((SigType::Ed25519, None)));
        assert_eq!(type_and_hash(0x0808), None);
    }
}
