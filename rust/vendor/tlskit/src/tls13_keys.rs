//! The TLS 1.3 key schedule (RFC 9846, section 7.1), traffic keys (section 7.3), the transcript hash (section 4.1)
//! and the Finished MAC (section 4.5.3), over the two hashes the three cipher suites use.
//!
//! Nothing here touches the wire: it is plain functions over secrets, shared by the client engine in [`crate::tls13`]
//! and, later, a server. The labels are the ones of RFC 9846 section 7.1 (checked against RFC 8448 section 3 in
//! `tests/traces.rs`).
#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code

use alloc::vec::Vec;
use core::fmt;

use crate::ct;
use crate::error::Error;
use crate::hash::Hash;
use crate::hkdf;
use crate::hmac::Hmac;
use crate::sha2::{Sha256, Sha384};

/// The hash of a cipher suite: the HKDF hash and the transcript hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    /// `Hash.length`.
    pub(crate) const fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).as_bytes().to_vec(),
            Self::Sha384 => Sha384::digest(data).as_bytes().to_vec(),
        }
    }

    /// `HKDF-Extract(salt, ikm)`.
    pub(crate) fn extract(self, salt: &[u8], ikm: &[u8]) -> Secret {
        let d = match self {
            Self::Sha256 => hkdf::extract::<Sha256>(salt, ikm),
            Self::Sha384 => hkdf::extract::<Sha384>(salt, ikm),
        };
        Secret(d.as_bytes().to_vec())
    }

    /// `HKDF-Expand-Label(secret, label, context, length)`.
    pub(crate) fn expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Secret, Error> {
        let mut out = alloc::vec![0u8; length];
        let r = match self {
            Self::Sha256 => hkdf::expand_label::<Sha256>(secret, label, context, &mut out),
            Self::Sha384 => hkdf::expand_label::<Sha384>(secret, label, context, &mut out),
        };
        match r {
            Ok(()) => Ok(Secret(out)),
            Err(e) => {
                ct::zeroize(&mut out);
                Err(e)
            }
        }
    }

    /// `Derive-Secret(secret, label, Messages)` where the caller supplies `Transcript-Hash(Messages)`.
    pub(crate) fn derive(
        self,
        secret: &[u8],
        label: &[u8],
        transcript_hash: &[u8],
    ) -> Result<Secret, Error> {
        self.expand_label(secret, label, transcript_hash, self.len())
    }

    pub(crate) fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Hmac::<Sha256>::mac(key, data).as_bytes().to_vec(),
            Self::Sha384 => Hmac::<Sha384>::mac(key, data).as_bytes().to_vec(),
        }
    }
}

/// Secret octets: redacted in `Debug`, overwritten when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl Secret {
    pub(crate) fn zeros(n: usize) -> Self {
        Self(alloc::vec![0u8; n])
    }

    pub(crate) fn from_slice(b: &[u8]) -> Self {
        Self(b.to_vec())
    }

    /// The secret octets. Handle with the care owed to a key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        ct::zeroize(&mut self.0);
    }
}

/// A running transcript hash (RFC 9846, section 4.1).
#[derive(Clone)]
pub(crate) enum Transcript {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    pub(crate) fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => Self::Sha256(Sha256::new()),
            HashAlg::Sha384 => Self::Sha384(Sha384::new()),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    /// `Transcript-Hash` of everything absorbed so far; the running state is kept.
    pub(crate) fn current(&self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.clone().finalize().as_bytes().to_vec(),
            Self::Sha384(h) => h.clone().finalize().as_bytes().to_vec(),
        }
    }
}

/// A write or read key with its IV (RFC 9846, section 7.3).
pub(crate) fn traffic_key_and_iv(
    alg: HashAlg,
    secret: &[u8],
    key_len: usize,
) -> Result<(Secret, [u8; 12]), Error> {
    let key = alg.expand_label(secret, b"key", b"", key_len)?;
    let iv = alg.expand_label(secret, b"iv", b"", 12)?;
    let mut out = [0u8; 12];
    out.copy_from_slice(iv.as_bytes());
    Ok((key, out))
}

/// `finished_key` and the `verify_data` over `transcript_hash` (RFC 9846, section 4.5.3).
pub(crate) fn finished_verify_data(
    alg: HashAlg,
    base_key: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>, Error> {
    let fk = alg.expand_label(base_key, b"finished", b"", alg.len())?;
    Ok(alg.hmac(fk.as_bytes(), transcript_hash))
}

/// The octets a CertificateVerify signature covers (RFC 9846, section 4.5.2): 64 spaces, the context string, a zero
/// octet and the transcript hash.
pub(crate) fn certificate_verify_content(server: bool, transcript_hash: &[u8]) -> Vec<u8> {
    let context: &[u8] = if server {
        b"TLS 1.3, server CertificateVerify"
    } else {
        b"TLS 1.3, client CertificateVerify"
    };
    let mut v = alloc::vec![0x20u8; 64];
    v.extend_from_slice(context);
    v.push(0);
    v.extend_from_slice(transcript_hash);
    v
}
