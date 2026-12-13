//! Client keys for the TLS 1.0/1.1 `CertificateVerify` (vendored tlskit patch, ADR-031 point 2).
//!
//! Go 1.27.3 `handshake_client.go`: before TLS 1.2 the signature algorithm comes from the
//! public key (`legacyTypeAndHashFromPublicKey`): RSA signs `MD5 || SHA-1` of the handshake
//! messages with PKCS #1 v1.5 and no `DigestInfo` (`crypto.MD5SHA1`), ECDSA signs the SHA-1
//! digest (DER signature); an Ed25519 key fails with `tls: Ed25519 public keys are not
//! supported before TLS 1.2`. The certificate is offered when the request lists the key's
//! certificate type (`certificateRequestInfoFromMsg` + `SupportsCertificate`: `rsa_sign` = 1,
//! `ecdsa_sign` = 64), or always for a `GetClientCertificate` callback (lib/pq).

use super::super::{Certificate, OID_EC, OID_RSA, der_next};

/// The private key of a client certificate, as the TLS 1.0/1.1 signature needs it.
pub(in crate::tls) enum LegacyKey {
    Rsa(Box<rsa::PrivateKey>),
    P224(p224::ecdsa::SigningKey),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
    /// A key crypto/tls cannot use before TLS 1.2: Go's error text.
    Refused(String),
}

/// `certTypeRSASign`, `certTypeECDSASign`.
const RSA_SIGN: u8 = 1;
const ECDSA_SIGN: u8 = 64;

impl LegacyKey {
    /// The key of `c` (a local key; a remote key is signed by its callback elsewhere).
    pub(in crate::tls) fn of(c: &Certificate) -> LegacyKey {
        let der = c.key.secret_der();
        match c.leaf.public_key_algorithm {
            crate::x509::PublicKeyAlgorithm::Ed25519 => LegacyKey::Refused(
                "tls: Ed25519 public keys are not supported before TLS 1.2".into(),
            ),
            crate::x509::PublicKeyAlgorithm::Rsa => rsa_key(der)
                .map(|k| LegacyKey::Rsa(Box::new(k)))
                .unwrap_or_else(|| LegacyKey::Refused("tls: unsupported public key".into())),
            crate::x509::PublicKeyAlgorithm::Ecdsa => ec_key(der)
                .unwrap_or_else(|| LegacyKey::Refused("tls: unsupported public key".into())),
            _ => LegacyKey::Refused(format!(
                "tls: unsupported public key: {}",
                go_public_key_type(c)
            )),
        }
    }

    /// The certificate type the key signs for (`None`: none before TLS 1.2).
    pub(in crate::tls) fn certificate_type(&self) -> Option<u8> {
        match self {
            LegacyKey::Rsa(_) => Some(RSA_SIGN),
            LegacyKey::P224(_) | LegacyKey::P256(_) | LegacyKey::P384(_) | LegacyKey::P521(_) => {
                Some(ECDSA_SIGN)
            }
            LegacyKey::Refused(_) => None,
        }
    }

    /// `key.Sign(rand, digest, opts)` with the digest crypto/tls computes: `md5_sha1` for RSA,
    /// its SHA-1 half for ECDSA.
    pub(in crate::tls) fn sign(&self, md5_sha1: &[u8; 36]) -> Result<Vec<u8>, String> {
        let sha1 = md5_sha1.get(16..).unwrap_or_default();
        macro_rules! ecdsa {
            ($k:expr, $c:ident, $n:expr) => {{
                // `hashToNat`: a digest shorter than the order is the same integer; the
                // RustCrypto prehash signer gets the digest left-padded to `$n` octets (same
                // value). P-521: 65, not its 66-octet field size: `bits2int` keeps only the
                // leftmost 521 bits of a 66-octet input (a 7-bit shift of the value).
                let mut d = vec![0u8; $n - sha1.len()];
                d.extend_from_slice(sha1);
                let sig: $c::ecdsa::Signature =
                    $c::ecdsa::signature::hazmat::PrehashSigner::sign_prehash($k, &d)
                        .map_err(|e| format!("crypto/ecdsa: {e}"))?;
                Ok(sig.to_der().as_bytes().to_vec())
            }};
        }
        match self {
            LegacyKey::Rsa(k) => {
                let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
                k.sign_with_rng(&mut rng, rsa::Pkcs1v15Sign::new_unprefixed(), md5_sha1)
                    .map_err(|e| format!("crypto/rsa: {e}"))
            }
            LegacyKey::P224(k) => ecdsa!(k, p224, 28),
            LegacyKey::P256(k) => ecdsa!(k, p256, 32),
            LegacyKey::P384(k) => ecdsa!(k, p384, 48),
            LegacyKey::P521(k) => ecdsa!(k, p521, 65),
            LegacyKey::Refused(e) => Err(e.clone()),
        }
    }
}

/// Whether a request with `certificate_types` accepts a key of `certificate_type`
/// (`SupportsCertificate` before TLS 1.2; always with a `GetClientCertificate` callback).
pub(in crate::tls) fn fits(
    certificate_type: Option<u8>,
    certificate_types: &[u8],
    callback: bool,
) -> bool {
    callback || certificate_type.is_some_and(|t| certificate_types.contains(&t))
}

/// `%T` of the public key Go's `x509.ParseCertificate` returns for other key types.
fn go_public_key_type(c: &Certificate) -> &'static str {
    const MLDSA: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
    match c.leaf.public_key_algorithm {
        crate::x509::PublicKeyAlgorithm::Dsa => "*dsa.PublicKey",
        crate::x509::PublicKeyAlgorithm::X25519 => "*ecdh.PublicKey",
        _ if c.leaf.spki_alg.starts_with(MLDSA) => "*mldsa.PublicKey",
        _ => "<nil>",
    }
}

/// The PKCS #1 RSAPrivateKey inside PKCS #8 (or as is).
fn rsa_key(der: &[u8]) -> Option<rsa::PrivateKey> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    let inner = pkcs8_inner(der, OID_RSA).map_or(der, |(k, _)| k);
    // Data after the structure (PKCS #8 wrapper) was cut by `parse_private_key`.
    rsa::PrivateKey::from_pkcs1_der(inner).ok()
}

/// `(privateKey OCTET STRING content, AlgorithmIdentifier parameters)` of a PKCS #8 key with
/// algorithm `oid`.
fn pkcs8_inner<'a>(der: &'a [u8], oid: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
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
    let (t2, o, params) = der_next(alg)?;
    (t == 0x04 && t2 == 0x06 && o == oid).then_some((key, params))
}

/// The SEC 1 ECPrivateKey (or one inside PKCS #8): the scalar and the curve.
fn ec_key(der: &[u8]) -> Option<LegacyKey> {
    let (sec1, mut curve) = match pkcs8_inner(der, OID_EC) {
        Some((k, params)) => (k, der_next(params).map(|(_, oid, _)| oid.to_vec())),
        None => (der, None),
    };
    let (t, seq, _) = der_next(sec1)?;
    if t != 0x30 {
        return None;
    }
    let (_, _ver, r) = der_next(seq)?;
    let (t, scalar, mut r) = der_next(r)?;
    if t != 0x04 {
        return None;
    }
    while !r.is_empty() {
        let (t, c, rest) = der_next(r)?;
        r = rest;
        if t == 0xa0
            && let Some((0x06, oid, _)) = der_next(c)
        {
            curve = Some(oid.to_vec());
        }
    }
    // `ParseECPrivateKey` left-pads a short scalar to the curve size.
    let pad = |n: usize| -> Option<Vec<u8>> {
        let s = scalar.strip_prefix(&[0u8][..]).filter(|s| s.len() == n);
        let s = s.unwrap_or(scalar);
        (s.len() <= n).then(|| {
            let mut v = vec![0u8; n - s.len()];
            v.extend_from_slice(s);
            v
        })
    };
    Some(match curve?.as_slice() {
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => {
            LegacyKey::P256(p256::ecdsa::SigningKey::from_slice(&pad(32)?).ok()?)
        }
        [0x2b, 0x81, 0x04, 0x00, 0x22] => {
            LegacyKey::P384(p384::ecdsa::SigningKey::from_slice(&pad(48)?).ok()?)
        }
        [0x2b, 0x81, 0x04, 0x00, 0x23] => {
            LegacyKey::P521(p521::ecdsa::SigningKey::from_slice(&pad(66)?).ok()?)
        }
        [0x2b, 0x81, 0x04, 0x00, 0x21] => {
            LegacyKey::P224(p224::ecdsa::SigningKey::from_slice(&pad(28)?).ok()?)
        }
        _ => return None,
    })
}
