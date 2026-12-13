//! Client certificates whose private key is held elsewhere (Go's `tls.Certificate` with a
//! `crypto.Signer` that is not a local key): the Enterprise Certificate Proxy signer and
//! S2A-issued certificates in `cloud.google.com/go/auth`. crypto/tls hashes the handshake
//! content, then calls `Sign(rand, digest, opts)`; here the callback gets the same digest and
//! options, and its error fails the handshake with Go's text.

use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::sign::{Signer as RustlsSigner, SigningKey};
use sha2::Digest as _;

use crate::x509::{self, PublicKeyAlgorithm};
use crate::{Error, Result};

/// The `crypto.Hash` crypto/tls passes as `opts.HashFunc()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignHash {
    /// `crypto.Hash(0)`: Ed25519, the message is passed unhashed.
    None,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    /// `crypto.MD5SHA1`: the 36-byte `MD5 || SHA-1` digest crypto/tls signs with an RSA key in
    /// TLS 1.0 and 1.1 (PKCS #1 v1.5 without a DigestInfo prefix).
    Md5Sha1,
}

impl SignHash {
    /// `crypto.Hash.Size()`.
    pub fn size(self) -> usize {
        match self {
            SignHash::None => 0,
            SignHash::Sha1 => 20,
            SignHash::Sha256 => 32,
            SignHash::Sha384 => 48,
            SignHash::Sha512 => 64,
            SignHash::Md5Sha1 => 36,
        }
    }

    fn digest(self, m: &[u8]) -> Vec<u8> {
        match self {
            SignHash::None => m.to_vec(),
            SignHash::Sha1 => sha1::Sha1::digest(m).to_vec(),
            SignHash::Sha256 => sha2::Sha256::digest(m).to_vec(),
            SignHash::Sha384 => sha2::Sha384::digest(m).to_vec(),
            SignHash::Sha512 => sha2::Sha512::digest(m).to_vec(),
            SignHash::Md5Sha1 => {
                let mut d = tlskit::md5::md5(m).to_vec();
                d.extend_from_slice(&sha1::Sha1::digest(m));
                d
            }
        }
    }
}

/// The `crypto.SignerOpts` crypto/tls passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerOpts {
    /// A `crypto.Hash` (PKCS #1 v1.5, ECDSA, Ed25519 with `SignHash::None`).
    Hash(SignHash),
    /// `&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}`.
    Pss(SignHash),
}

impl SignerOpts {
    /// `opts.HashFunc()`.
    pub fn hash(self) -> SignHash {
        match self {
            SignerOpts::Hash(h) | SignerOpts::Pss(h) => h,
        }
    }
}

/// The signing callback: `Sign(rand, digest, opts)` of the remote key; its error is Go's
/// `err.Error()`.
pub type SignFn = dyn Fn(&[u8], SignerOpts) -> std::result::Result<Vec<u8>, String> + Send + Sync;

/// A remote private key: the callback and what crypto/tls reads from `Public()` (taken from
/// the leaf certificate).
#[derive(Clone)]
pub(crate) struct Remote {
    sign: Arc<SignFn>,
    kind: PubKind,
}

impl std::fmt::Debug for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Remote")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
    P521,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PubKind {
    /// The modulus size in bytes (`rsa.PublicKey.Size()`).
    Rsa(usize),
    Ecdsa(Curve),
    Ed25519,
    Other,
}

impl Remote {
    pub(crate) fn new(leaf: &x509::Certificate, sign: Arc<SignFn>) -> Remote {
        let kind = match leaf.public_key_algorithm {
            PublicKeyAlgorithm::Rsa => PubKind::Rsa(rsa_size(&leaf.public_key).unwrap_or(0)),
            PublicKeyAlgorithm::Ecdsa => PubKind::Ecdsa(curve_of(&leaf.spki_alg)),
            PublicKeyAlgorithm::Ed25519 => PubKind::Ed25519,
            _ => PubKind::Other,
        };
        Remote { sign, kind }
    }

    /// Go's `signatureSchemesForCertificate(version, cert)`.
    fn schemes(&self, tls12: bool) -> Vec<SignatureScheme> {
        use SignatureScheme as S;
        match self.kind {
            PubKind::Ecdsa(_) if tls12 => vec![
                S::ECDSA_NISTP256_SHA256,
                S::ECDSA_NISTP384_SHA384,
                S::ECDSA_NISTP521_SHA512,
                S::ECDSA_SHA1_Legacy,
            ],
            PubKind::Ecdsa(Curve::P256) => vec![S::ECDSA_NISTP256_SHA256],
            PubKind::Ecdsa(Curve::P384) => vec![S::ECDSA_NISTP384_SHA384],
            PubKind::Ecdsa(Curve::P521) => vec![S::ECDSA_NISTP521_SHA512],
            PubKind::Ecdsa(Curve::Other) | PubKind::Other => Vec::new(),
            PubKind::Rsa(size) => [
                (S::RSA_PSS_SHA256, 32 * 2 + 2, false),
                (S::RSA_PSS_SHA384, 48 * 2 + 2, false),
                (S::RSA_PSS_SHA512, 64 * 2 + 2, false),
                (S::RSA_PKCS1_SHA256, 19 + 32 + 11, true),
                (S::RSA_PKCS1_SHA384, 19 + 48 + 11, true),
                (S::RSA_PKCS1_SHA512, 19 + 64 + 11, true),
                (S::RSA_PKCS1_SHA1, 15 + 20 + 11, true),
            ]
            .into_iter()
            .filter(|(_, min, tls12_only)| size >= *min && (tls12 || !tls12_only))
            .map(|(s, _, _)| s)
            .collect(),
            PubKind::Ed25519 => vec![S::ED25519],
        }
    }

    /// The rustls signing key. `conn`: the connection's verifier, which knows whether the
    /// handshake is TLS 1.2 (ECDSA schemes are then not tied to the curve, and the signer's
    /// error is returned as is; in TLS 1.3 it is wrapped in `tls: failed to sign
    /// handshake: `) and keeps the signer's error for the handshake's error text. `None`:
    /// TLS 1.2 or earlier (the legacy path).
    pub(crate) fn key(&self, conn: Option<Arc<super::GoVerifier>>) -> RemoteKey {
        RemoteKey {
            remote: self.clone(),
            conn,
        }
    }
}

impl Remote {
    /// The TLS 1.0/1.1 `CertificateVerify` (legacy path, G2): `Sign(rand, digest, opts)` with
    /// crypto/tls's digest: the whole `MD5 || SHA-1` with `crypto.MD5SHA1` for RSA, the SHA-1
    /// half with `crypto.SHA1` for ECDSA. `None` for keys Go cannot use before TLS 1.2
    /// (`legacyTypeAndHashFromPublicKey`).
    pub(crate) fn legacy_type(&self) -> Option<u8> {
        match self.kind {
            PubKind::Rsa(_) => Some(1),
            PubKind::Ecdsa(_) => Some(64),
            PubKind::Ed25519 | PubKind::Other => None,
        }
    }

    /// See [`Remote::legacy_type`]; the error is Go's text.
    pub(crate) fn sign_legacy(&self, md5_sha1: &[u8; 36]) -> std::result::Result<Vec<u8>, String> {
        match self.kind {
            PubKind::Rsa(_) => (self.sign)(md5_sha1, SignerOpts::Hash(SignHash::Md5Sha1)),
            PubKind::Ecdsa(_) => (self.sign)(
                md5_sha1.get(16..).unwrap_or_default(),
                SignerOpts::Hash(SignHash::Sha1),
            ),
            PubKind::Ed25519 => {
                Err("tls: Ed25519 public keys are not supported before TLS 1.2".into())
            }
            PubKind::Other => Err("tls: unsupported public key".into()),
        }
    }
}

/// `rsa.PublicKey.Size()` from the subjectPublicKey (PKCS #1 RSAPublicKey).
fn rsa_size(spk: &[u8]) -> Option<usize> {
    let (t, seq, _) = der_next(spk)?;
    if t != 0x30 {
        return None;
    }
    let (t, n, _) = der_next(seq)?;
    if t != 0x02 {
        return None;
    }
    let mut n = n;
    while let [0, rest @ ..] = n {
        n = rest;
    }
    Some(n.len())
}

/// The named curve of an EC SubjectPublicKeyInfo AlgorithmIdentifier (content).
fn curve_of(alg: &[u8]) -> Curve {
    const P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    const P521: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    if alg.ends_with(P256) {
        Curve::P256
    } else if alg.ends_with(P384) {
        Curve::P384
    } else if alg.ends_with(P521) {
        Curve::P521
    } else {
        Curve::Other
    }
}

fn der_next(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *d.first()?;
    let l0 = *d.get(1)?;
    let (len, hdr) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*d.get(2 + i)?);
        }
        (len, 2 + n)
    };
    let body = d.get(hdr..hdr.checked_add(len)?)?;
    Some((tag, body, d.get(hdr + len..)?))
}

/// The rustls view of a remote key.
pub(crate) struct RemoteKey {
    remote: Remote,
    conn: Option<Arc<super::GoVerifier>>,
}

impl std::fmt::Debug for RemoteKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteKey")
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

/// Whether the handshake is TLS 1.2 or earlier, as far as the verifier has seen.
fn is_tls12(conn: Option<&Arc<super::GoVerifier>>) -> bool {
    conn.is_none_or(|v| v.tls12.load(std::sync::atomic::Ordering::Relaxed))
}

impl SigningKey for RemoteKey {
    /// Go's `selectSignatureScheme`: the first of the peer's schemes the key supports.
    /// rustls asks at the CertificateRequest, before any server signature is checked: a list
    /// with a scheme TLS 1.3 forbids (rustls removes those in TLS 1.3) is a TLS 1.2 one.
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn RustlsSigner>> {
        let tls12 = is_tls12(self.conn.as_ref()) || offered.iter().any(|s| !tls13_scheme(*s));
        let ours = self.remote.schemes(tls12);
        let scheme = offered.iter().find(|s| ours.contains(s)).copied()?;
        Some(Box::new(RemoteSigner {
            remote: self.remote.clone(),
            scheme,
            conn: self.conn.clone(),
        }))
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        match self.remote.kind {
            PubKind::Rsa(_) => rustls::SignatureAlgorithm::RSA,
            PubKind::Ecdsa(_) => rustls::SignatureAlgorithm::ECDSA,
            PubKind::Ed25519 => rustls::SignatureAlgorithm::ED25519,
            PubKind::Other => rustls::SignatureAlgorithm::Unknown(255),
        }
    }
}

/// rustls' `SignatureScheme::supported_in_tls13` (a denylist, RFC 8446 section 4.2.3: no
/// NONE/MD5/SHA-1/SHA-224 hash, no PKCS #1 v1.5, DSA or anonymous signature).
fn tls13_scheme(s: SignatureScheme) -> bool {
    let [hash, sign] = u16::from(s).to_be_bytes();
    !matches!(hash, 0..=3) && !matches!(sign, 0..=2)
}

struct RemoteSigner {
    remote: Remote,
    scheme: SignatureScheme,
    conn: Option<Arc<super::GoVerifier>>,
}

impl std::fmt::Debug for RemoteSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

/// `typeAndHashFromSignatureScheme` as signer options.
fn opts_of(s: SignatureScheme) -> Option<SignerOpts> {
    use SignatureScheme as S;
    Some(match s {
        S::RSA_PSS_SHA256 => SignerOpts::Pss(SignHash::Sha256),
        S::RSA_PSS_SHA384 => SignerOpts::Pss(SignHash::Sha384),
        S::RSA_PSS_SHA512 => SignerOpts::Pss(SignHash::Sha512),
        S::RSA_PKCS1_SHA256 | S::ECDSA_NISTP256_SHA256 => SignerOpts::Hash(SignHash::Sha256),
        S::RSA_PKCS1_SHA384 | S::ECDSA_NISTP384_SHA384 => SignerOpts::Hash(SignHash::Sha384),
        S::RSA_PKCS1_SHA512 | S::ECDSA_NISTP521_SHA512 => SignerOpts::Hash(SignHash::Sha512),
        S::RSA_PKCS1_SHA1 | S::ECDSA_SHA1_Legacy => SignerOpts::Hash(SignHash::Sha1),
        S::ED25519 => SignerOpts::Hash(SignHash::None),
        _ => return None,
    })
}

impl RustlsSigner for RemoteSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        let Some(opts) = opts_of(self.scheme) else {
            return Err(rustls::Error::General(
                "unsupported signature scheme".into(),
            ));
        };
        let digest = opts.hash().digest(message);
        (self.remote.sign)(&digest, opts).map_err(|e| {
            // TLS 1.2: `key.Sign`'s error as is; TLS 1.3: wrapped (both send internal_error).
            // The client signs after checking the server's signature, so the version is known.
            let text = if is_tls12(self.conn.as_ref()) {
                e
            } else {
                format!("tls: failed to sign handshake: {e}")
            };
            if let Some(v) = &self.conn
                && let Ok(mut o) = v.outcome.lock()
            {
                *o = Some(Error::Go(text.clone()));
            }
            rustls::Error::General(text)
        })
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// Checks a chain for [`crate::tls::Certificate::with_signer`]: the parsed leaf.
pub(crate) fn parse_leaf(chain: &[Vec<u8>]) -> Result<x509::Certificate> {
    let Some(leaf) = chain.first() else {
        return Err(Error::Go("tls: certificate chain is empty".into()));
    };
    x509::parse_certificate(leaf)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn remote(kind: PubKind) -> Remote {
        Remote {
            sign: Arc::new(|d: &[u8], _| Ok(d.to_vec())),
            kind,
        }
    }

    #[test]
    fn schemes_as_go() {
        use SignatureScheme as S;
        // signatureSchemesForCertificate: RSA 2048 in TLS 1.3 and 1.2.
        let r = remote(PubKind::Rsa(256));
        assert_eq!(
            r.schemes(false),
            [S::RSA_PSS_SHA256, S::RSA_PSS_SHA384, S::RSA_PSS_SHA512]
        );
        assert_eq!(r.schemes(true).len(), 7);
        // A 1024-bit key cannot do PSS-SHA512 (2*64+2 = 130 > 128).
        assert!(
            !remote(PubKind::Rsa(128))
                .schemes(true)
                .contains(&S::RSA_PSS_SHA512)
        );
        let e = remote(PubKind::Ecdsa(Curve::P384));
        assert_eq!(e.schemes(false), [S::ECDSA_NISTP384_SHA384]);
        assert_eq!(e.schemes(true)[0], S::ECDSA_NISTP256_SHA256);
        assert!(
            remote(PubKind::Ecdsa(Curve::Other))
                .schemes(false)
                .is_empty()
        );
    }

    #[test]
    fn peer_order_and_errors() {
        use SignatureScheme as S;
        let v = Arc::new(super::super::GoVerifier {
            cfg: super::super::Config::default(),
            outcome: std::sync::Mutex::new(None),
            state: std::sync::Mutex::new((Vec::new(), Vec::new())),
            tls12: std::sync::atomic::AtomicBool::new(false),
        });
        let r = Remote {
            sign: Arc::new(|_: &[u8], _| Err("boom".to_string())),
            kind: PubKind::Rsa(256),
        };
        let k = r.key(Some(v.clone()));
        // The peer's order wins (selectSignatureScheme).
        let signer = k
            .choose_scheme(&[S::RSA_PSS_SHA512, S::RSA_PSS_SHA256])
            .unwrap();
        assert_eq!(signer.scheme(), S::RSA_PSS_SHA512);
        assert!(signer.sign(b"x").is_err());
        assert_eq!(
            v.take(),
            Some(Error::Go("tls: failed to sign handshake: boom".into()))
        );
        assert!(k.choose_scheme(&[S::ED25519]).is_none());
        // TLS 1.2 (the server signed a ServerKeyExchange): the error as is.
        v.tls12.store(true, std::sync::atomic::Ordering::Relaxed);
        let signer = k.choose_scheme(&[S::RSA_PKCS1_SHA256]).unwrap();
        assert!(signer.sign(b"x").is_err());
        assert_eq!(v.take(), Some(Error::Go("boom".into())));
    }

    #[test]
    fn tls13_schemes_as_rustls() {
        use SignatureScheme as S;
        assert!(tls13_scheme(S::RSA_PSS_SHA256) && tls13_scheme(S::ED25519));
        // A scheme rustls does not know (ML-DSA, offered by Go 1.27 servers) stays in a
        // TLS 1.3 list.
        assert!(tls13_scheme(S::from(0x0905)));
        assert!(!tls13_scheme(S::RSA_PKCS1_SHA256) && !tls13_scheme(S::ECDSA_SHA1_Legacy));
    }

    /// TLS 1.0/1.1 (`crypto/tls` `signedKeyAgreement` / `CertificateVerify` before TLS 1.2):
    /// RSA keys are asked for `crypto.MD5SHA1` over the whole 36-byte digest, ECDSA keys for
    /// `crypto.SHA1` over its SHA-1 half (R2).
    #[test]
    fn legacy_digests_as_go() {
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let g2 = got.clone();
        let sign: Arc<SignFn> = Arc::new(move |d: &[u8], o| {
            g2.lock().unwrap().push((d.to_vec(), o));
            Ok(vec![7])
        });
        let mut digest = [0u8; 36];
        for (i, b) in digest.iter_mut().enumerate() {
            *b = i as u8;
        }
        let rsa = Remote {
            sign: sign.clone(),
            kind: PubKind::Rsa(256),
        };
        assert_eq!(rsa.legacy_type(), Some(1));
        assert_eq!(rsa.sign_legacy(&digest).unwrap(), vec![7]);
        let ec = Remote {
            sign,
            kind: PubKind::Ecdsa(Curve::P256),
        };
        assert_eq!(ec.sign_legacy(&digest).unwrap(), vec![7]);
        let got = got.lock().unwrap();
        assert_eq!(
            got[0],
            (digest.to_vec(), SignerOpts::Hash(SignHash::Md5Sha1))
        );
        assert_eq!(
            got[1],
            (digest[16..].to_vec(), SignerOpts::Hash(SignHash::Sha1))
        );
        assert_eq!(SignHash::Md5Sha1.size(), 36);
        // crypto.MD5SHA1's digest: MD5 then SHA-1 of the message.
        let d = SignHash::Md5Sha1.digest(b"abc");
        assert_eq!(&d[..16], &tlskit::md5::md5(b"abc"));
        assert_eq!(&d[16..], sha1::Sha1::digest(b"abc").as_slice());
    }

    #[test]
    fn digests_passed() {
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let g2 = got.clone();
        let r = Remote {
            sign: Arc::new(move |d: &[u8], o| {
                g2.lock().unwrap().push((d.len(), o));
                Ok(vec![1])
            }),
            kind: PubKind::Ecdsa(Curve::P256),
        };
        let k = r.key(None);
        let s = k
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
            .unwrap();
        assert_eq!(s.sign(b"abc").unwrap(), vec![1]);
        assert_eq!(
            got.lock().unwrap()[0],
            (48, SignerOpts::Hash(SignHash::Sha384))
        );
    }
}
