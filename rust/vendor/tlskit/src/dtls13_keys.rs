//! The key material of one DTLS 1.3 epoch and direction (RFC 9147 sections 4.2.3, 4.5.3 and 5.9; RFC 9846 sections
//! 5.3, 5.5 and 7.3): the write key, the static IV and the record number encryption key `sn_key`, all from one traffic
//! secret with `HKDF-Expand-Label` under the `dtls13` prefix, the per-record nonce and the record number mask.
//!
//! Private to [`crate::dtls13`]. Nothing here frames a record or keeps a counter.

use alloc::boxed::Box;

use crate::aead::Aead;
use crate::aes::Aes;
use crate::chacha::{ChaCha20Poly1305, chacha20_block};
use crate::ct;
use crate::error::{Error, Result};
use crate::gcm::{Aes128Gcm, Aes256Gcm};
use crate::hkdf::{DTLS13_PREFIX, expand_label_with_prefix};
use crate::record::Tls13Suite;
use crate::sha2::{Sha256, Sha384};

/// How many records before the hard limit the sender says a key update is due (the value of
/// `record_tls13`, which the TLS 1.3 sender uses).
pub(crate) const KEY_UPDATE_MARGIN: u64 = 1024;
/// 2^24.5, the AES-GCM confidentiality limit of RFC 9846 section 5.5 as an integer (the value of `record_tls13`).
const AES_GCM_RECORD_LIMIT: u64 = 23_726_566;
/// RFC 9147 section 4.5.3 paragraph 5: the number of records that fail authentication under one key may not pass
/// 2^36 for AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305.
pub(crate) const FORGERY_LIMIT: u64 = 1 << 36;

/// The number of records the sending half may protect under one key (RFC 9846 section 5.5; RFC 9147 section 4.5.3
/// paragraph 1 applies it to DTLS). For ChaCha20-Poly1305 the sequence number would wrap first.
pub(crate) const fn send_limit(suite: Tls13Suite) -> u64 {
    match suite {
        Tls13Suite::Aes128GcmSha256 | Tls13Suite::Aes256GcmSha384 => AES_GCM_RECORD_LIMIT,
        _ => u64::MAX,
    }
}

/// The index of the last non-zero octet of `buf`, found by visiting every octet with arithmetic only: each octet
/// contributes `(index + 1)` when it is non-zero and `0` otherwise, and the answer is the maximum, so the time depends
/// on `buf.len()` (public: it is on the wire) and not on where the padding starts (the same function as `record_tls13`,
/// `docs/notes/secret-flow.md` R1). The one branch is on whether any non-zero octet exists, a violation by the
/// authenticated sender. `buf` is at most 2^14 + 1 octets here, so `index + 1` fits a `u32`.
pub(crate) fn last_nonzero(buf: &[u8]) -> Option<usize> {
    let mut best = 0u32;
    for (i, &b) in (1u32..).zip(buf) {
        // 1 when `b != 0`: adding 255 carries into bit 8 exactly then.
        let nonzero = (u32::from(b) + 255) >> 8;
        best = best.max(i * nonzero);
    }
    best.checked_sub(1).map(|at| at as usize)
}

enum AeadKey {
    Gcm128(Aes128Gcm),
    Gcm256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

/// The record number encryption key: AES for the AES-GCM suites, the raw `ChaCha20` key for ChaCha20-Poly1305.
enum SnKey {
    Aes(Box<Aes>),
    ChaCha([u8; 32]),
}

/// The keys of one direction in one epoch.
pub(crate) struct Protection {
    suite: Tls13Suite,
    aead: AeadKey,
    iv: [u8; 12],
    sn: SnKey,
}

impl core::fmt::Debug for Protection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Protection")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl Protection {
    /// Overwrites the IV and the raw `sn_key` (the AEAD and AES keys wipe themselves when they drop).
    fn wipe(&mut self) {
        ct::zeroize(&mut self.iv);
        if let SnKey::ChaCha(k) = &mut self.sn {
            ct::zeroize(k);
        }
    }
}

impl Drop for Protection {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn expand(suite: Tls13Suite, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<()> {
    match suite {
        Tls13Suite::Aes256GcmSha384 => {
            expand_label_with_prefix::<Sha384>(secret, DTLS13_PREFIX, label, &[], out)
        }
        _ => expand_label_with_prefix::<Sha256>(secret, DTLS13_PREFIX, label, &[], out),
    }
}

impl Protection {
    /// `[sender]_write_key`, `[sender]_write_iv` (RFC 9846 section 7.3) and `[sender]_sn_key` (RFC 9147 section
    /// 4.2.3) of `traffic_secret`, with the `dtls13` label prefix (RFC 9147 section 5.9).
    pub(crate) fn new(suite: Tls13Suite, traffic_secret: &[u8]) -> Result<Self> {
        if traffic_secret.len() != suite.hash_len() {
            return Err(Error::Invalid("traffic secret length"));
        }
        let mut key = [0u8; 32];
        let mut sn = [0u8; 32];
        let mut iv = [0u8; 12];
        let n = suite.key_len();
        let r = expand(suite, traffic_secret, b"key", &mut key[..n])
            .and_then(|()| expand(suite, traffic_secret, b"iv", &mut iv))
            .and_then(|()| expand(suite, traffic_secret, b"sn", &mut sn[..n]));
        let built = r.and_then(|()| {
            let aead = match suite {
                Tls13Suite::Aes128GcmSha256 => Aes128Gcm::new(&key[..n]).map(AeadKey::Gcm128),
                Tls13Suite::Aes256GcmSha384 => Aes256Gcm::new(&key[..n]).map(AeadKey::Gcm256),
                _ => ChaCha20Poly1305::new(&key[..n]).map(AeadKey::ChaCha),
            }?;
            let snk = match suite {
                Tls13Suite::ChaCha20Poly1305Sha256 => SnKey::ChaCha(sn),
                _ => SnKey::Aes(Box::new(Aes::new(&sn[..n])?)),
            };
            Ok((aead, snk))
        });
        ct::zeroize(&mut key);
        if !matches!(suite, Tls13Suite::ChaCha20Poly1305Sha256) {
            ct::zeroize(&mut sn);
        }
        let (aead, sn) = built?;
        Ok(Self {
            suite,
            aead,
            iv,
            sn,
        })
    }

    pub(crate) const fn suite(&self) -> Tls13Suite {
        self.suite
    }

    pub(crate) fn aead(&self) -> &dyn Aead {
        match &self.aead {
            AeadKey::Gcm128(a) => a,
            AeadKey::Gcm256(a) => a,
            AeadKey::ChaCha(a) => a,
        }
    }

    /// RFC 9846 section 5.3 with RFC 9147 section 4 paragraph 16: the 64-bit record sequence number (no epoch) padded
    /// on the left to the IV length, `XOR`ed with the static IV.
    pub(crate) fn nonce(&self, seq: u64) -> [u8; 12] {
        let mut n = self.iv;
        for (b, s) in n[4..].iter_mut().zip(seq.to_be_bytes()) {
            *b ^= s;
        }
        n
    }

    /// RFC 9147 section 4.2.3: AES-ECB of the first 16 octets of the ciphertext, or `ChaCha20` with the first four of
    /// them as the block counter (little endian, as in RFC 8439 section 2.3, RFC 9001 section 5.4.4) and the next
    /// twelve as the nonce. Only the leading octets of the 16 returned are used.
    pub(crate) fn mask(&self, sample: &[u8; 16]) -> [u8; 16] {
        match &self.sn {
            SnKey::Aes(aes) => {
                let mut block = *sample;
                aes.encrypt_block(&mut block);
                block
            }
            SnKey::ChaCha(key) => {
                let mut counter = [0u8; 4];
                counter.copy_from_slice(&sample[..4]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&sample[4..]);
                let block = chacha20_block(key, u32::from_le_bytes(counter), &nonce);
                let mut out = [0u8; 16];
                out.copy_from_slice(&block[..16]);
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn the_iv_and_the_chacha_sn_key_are_wiped() {
        for suite in [
            Tls13Suite::Aes128GcmSha256,
            Tls13Suite::ChaCha20Poly1305Sha256,
        ] {
            let mut p = Protection::new(suite, &[0x42; 32]).unwrap();
            assert!(p.iv.iter().any(|&b| b != 0));
            if let SnKey::ChaCha(k) = &p.sn {
                assert!(k.iter().any(|&b| b != 0));
            }
            p.wipe();
            assert_eq!(p.iv, [0u8; 12]);
            if let SnKey::ChaCha(k) = &p.sn {
                assert_eq!(k, &[0u8; 32]);
            }
        }
    }

    #[test]
    fn last_nonzero_agrees_with_rposition() {
        let mut buf = vec![0u8; 16_641];
        assert_eq!(last_nonzero(&[]), None);
        assert_eq!(last_nonzero(&buf), None);
        for at in [0usize, 1, 2, 255, 256, 8_000, 16_639, 16_640] {
            buf.fill(0);
            buf[at] = 0x17;
            assert_eq!(last_nonzero(&buf), Some(at));
            buf[0] = 0x01;
            assert_eq!(last_nonzero(&buf), buf.iter().rposition(|&b| b != 0));
        }
        for shape in [
            &[1u8][..],
            &[0, 0, 5, 0, 0],
            &[9, 0, 9],
            &[0xFF, 0xFF],
            &[0, 0x80],
        ] {
            assert_eq!(last_nonzero(shape), shape.iter().rposition(|&b| b != 0));
        }
    }

    #[test]
    fn the_limits_are_the_published_figures() {
        // Literals, not the constants: 2^24.5 of RFC 9846 section 5.5, 2^36 of RFC 9147 section 4.5.3.
        assert_eq!(send_limit(Tls13Suite::Aes128GcmSha256), 23_726_566);
        assert_eq!(send_limit(Tls13Suite::Aes256GcmSha384), 23_726_566);
        assert_eq!(send_limit(Tls13Suite::ChaCha20Poly1305Sha256), u64::MAX);
        assert_eq!(FORGERY_LIMIT, 68_719_476_736);
        assert_eq!(KEY_UPDATE_MARGIN, 1024);
    }
}
