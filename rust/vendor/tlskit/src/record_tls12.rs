//! TLS 1.2 record protection (RFC 5246 section 6.2, RFC 5288 section 3, RFC 7905 section 2), also used by DTLS 1.2.
//!
//! The suites here are the ECDHE ones of RFC 5289 section 3 (GCM and CBC with SHA-256/384), RFC 7905 section 2
//! (ChaCha20-Poly1305) and RFC 8422 section 6 (CBC with SHA-1). Nothing here knows the key exchange: the handshake
//! engine derives the key block (RFC 5246 section 6.3) and hands the split keys to [`Tls12Sender::install`] and
//! [`Tls12Receiver::install`].
//!
//! # CBC and `Lucky13`
//!
//! Decryption of a CBC record does the padding check and the MAC over the same amount of data whatever the padding
//! claims: the padding scan covers a fixed 255 positions (`cbc::check_tls12_padding`), and the MAC is computed for
//! **every** content length the padding could imply (up to 256 candidates, public in the record length) by one
//! running HMAC that is cloned and finalised at each candidate end; the candidate that matches the real length is
//! selected with masks. The number of hash compressions, the memory access pattern and the control flow therefore
//! depend only on the (public) record length. The padding verdict and the MAC verdict are combined and a failure
//! of either is the same `bad_record_mac`. What this does **not** give: no claim is made about the timing of the
//! AES, SHA and mask code on a real CPU (Rust has no constant-time semantics and nothing was measured with a
//! cycle counter); `ct::eq` and the mask helpers are best effort; the cost is about 256 extra hash finalisations
//! per CBC record, which is the price of not having block-level access to the hash. AEAD suites avoid the problem.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::aead::Aead;
use crate::aes::Aes;
use crate::cbc;
use crate::chacha::ChaCha20Poly1305;
use crate::ct;
use crate::error::{Alert, Error, Result};
use crate::gcm::{Aes128Gcm, Aes256Gcm};
use crate::hash::{Hash, MAX_OUTPUT_LEN};
use crate::hmac::Hmac;
use crate::record::{
    ContentType, Endpoint, Entropy, MAX_PLAINTEXT_LEN, Received, RecordVersionPolicy,
    TLS_HEADER_LEN, TLS12_MAX_CIPHERTEXT_LEN, TLS12_VERSION, parse_tls_header, put_tls_header,
    tls12_version_accepted,
};
use crate::sha1::Sha1;
use crate::sha2::{Sha256, Sha384};

/// Reborrows an owned entropy source for one call (the trait object's lifetime bound is shortened here).
pub(crate) fn entropy_ref(e: &mut Option<Box<dyn Entropy + Send>>) -> Option<&mut dyn Entropy> {
    match e {
        Some(b) => Some(&mut **b),
        None => None,
    }
}

/// The one error every failed TLS 1.2 record check yields.
pub(crate) const BAD_MAC: Error = Error::Alert(Alert::BadRecordMac);

/// The HMAC hash of a CBC suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacAlg {
    /// HMAC-SHA-1 (20-octet MAC and MAC key).
    Sha1,
    /// HMAC-SHA-256 (32 octets).
    Sha256,
    /// HMAC-SHA-384 (48 octets).
    Sha384,
}

impl MacAlg {
    /// The MAC length, which is also the MAC key length (RFC 5246 section 6.3, implementation note).
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// Never empty; present because `len` is.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
}

/// How a TLS 1.2 or DTLS 1.2 record is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Tls12Protection {
    /// `AEAD_AES_128_GCM` with the 4+8 octet nonce of RFC 5288 section 3.
    AesGcm128,
    /// `AEAD_AES_256_GCM`, same nonce.
    AesGcm256,
    /// `AEAD_CHACHA20_POLY1305` with the 12-octet implicit nonce of RFC 7905 section 2.
    ChaCha20Poly1305,
    /// AES in CBC mode with an explicit IV, HMAC, MAC-then-encrypt (RFC 5246 section 6.2.3.2).
    AesCbcHmac {
        /// The AES key length, 16 or 32.
        aes_key_len: usize,
        /// The HMAC hash.
        mac: MacAlg,
    },
}

impl Tls12Protection {
    /// `(mac_key_length, enc_key_length, fixed_iv_length)` of RFC 5246 section 6.3.
    #[must_use]
    pub const fn key_lengths(self) -> (usize, usize, usize) {
        match self {
            Self::AesGcm128 => (0, 16, 4),
            Self::AesGcm256 => (0, 32, 4),
            Self::ChaCha20Poly1305 => (0, 32, 12),
            Self::AesCbcHmac { aes_key_len, mac } => (mac.len(), aes_key_len, 0),
        }
    }

    /// The length of the key block to ask the PRF for (RFC 5246 section 6.3): two of each key.
    #[must_use]
    pub const fn key_block_len(self) -> usize {
        let (m, e, i) = self.key_lengths();
        2 * (m + e + i)
    }

    /// Splits `key_block` into the client and the server write keys, in the order of RFC 5246 section 6.3:
    /// client MAC key, server MAC key, client key, server key, client IV, server IV.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` unless `key_block` is exactly [`Tls12Protection::key_block_len`] octets.
    pub fn split_key_block(self, key_block: &[u8]) -> Result<Tls12KeyBlock> {
        if key_block.len() != self.key_block_len() {
            return Err(Error::Invalid("key block length"));
        }
        let (m, e, i) = self.key_lengths();
        let (c_mac, rest) = key_block.split_at(m);
        let (s_mac, rest) = rest.split_at(m);
        let (c_key, rest) = rest.split_at(e);
        let (s_key, rest) = rest.split_at(e);
        let (c_iv, s_iv) = rest.split_at(i);
        Ok(Tls12KeyBlock {
            client: Tls12WriteKeys::new(self, c_mac, c_key, c_iv)?,
            server: Tls12WriteKeys::new(self, s_mac, s_key, s_iv)?,
        })
    }

    /// The fragment length (after the record header) for a plaintext of `plaintext_len` octets: the explicit nonce
    /// or IV, the ciphertext, the tag or MAC, and for CBC the minimal padding this crate always writes.
    #[must_use]
    pub const fn fragment_len(self, plaintext_len: usize) -> usize {
        match self {
            Self::AesGcm128 | Self::AesGcm256 => 8 + plaintext_len + 16,
            Self::ChaCha20Poly1305 => plaintext_len + 16,
            Self::AesCbcHmac { mac, .. } => {
                let before = plaintext_len + mac.len();
                16 + before + cbc::tls12_min_padding_len(before, 16) + 1
            }
        }
    }

    /// The largest plaintext whose fragment fits in `fragment_len` octets, or `None` when none does.
    #[must_use]
    pub const fn max_plaintext_for_fragment(self, fragment_len: usize) -> Option<usize> {
        let p = match self {
            Self::AesGcm128 | Self::AesGcm256 => fragment_len.checked_sub(24),
            Self::ChaCha20Poly1305 => fragment_len.checked_sub(16),
            Self::AesCbcHmac { mac, .. } => {
                let Some(body) = fragment_len.checked_sub(16) else {
                    return None;
                };
                (body / 16 * 16).checked_sub(mac.len() + 1)
            }
        };
        match p {
            Some(p) if p > MAX_PLAINTEXT_LEN => Some(MAX_PLAINTEXT_LEN),
            other => other,
        }
    }
}

macro_rules! tls12_suites {
    ($($name:ident = $code:literal, $doc:literal, $prot:expr;)*) => {
        /// The TLS 1.2 cipher suites this record layer can protect, with the code points of the RFC that
        /// defines each (RFC 5289 section 3, RFC 7905 section 2, RFC 8422 section 6).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum Tls12Suite {
            $(#[doc = $doc] $name,)*
        }

        impl Tls12Suite {
            /// Every suite, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$name,)*];

            /// The two-octet cipher suite value.
            #[must_use]
            pub const fn code(self) -> u16 {
                match self { $(Self::$name => $code,)* }
            }

            /// The suite for a wire value, or `None`.
            #[must_use]
            pub const fn from_code(code: u16) -> Option<Self> {
                match code { $($code => Some(Self::$name),)* _ => None }
            }

            /// How records of this suite are protected.
            #[must_use]
            pub const fn protection(self) -> Tls12Protection {
                match self { $(Self::$name => $prot,)* }
            }
        }
    };
}

const fn cbc(aes_key_len: usize, mac: MacAlg) -> Tls12Protection {
    Tls12Protection::AesCbcHmac { aes_key_len, mac }
}

tls12_suites! {
    EcdheEcdsaAes128GcmSha256 = 0xC02B, "`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` {0xC0,0x2B}", Tls12Protection::AesGcm128;
    EcdheEcdsaAes256GcmSha384 = 0xC02C, "`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` {0xC0,0x2C}", Tls12Protection::AesGcm256;
    EcdheRsaAes128GcmSha256 = 0xC02F, "`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` {0xC0,0x2F}", Tls12Protection::AesGcm128;
    EcdheRsaAes256GcmSha384 = 0xC030, "`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` {0xC0,0x30}", Tls12Protection::AesGcm256;
    EcdheRsaChaCha20Poly1305Sha256 = 0xCCA8, "`TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` {0xCC,0xA8}", Tls12Protection::ChaCha20Poly1305;
    EcdheEcdsaChaCha20Poly1305Sha256 = 0xCCA9, "`TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` {0xCC,0xA9}", Tls12Protection::ChaCha20Poly1305;
    EcdheEcdsaAes128CbcSha = 0xC009, "`TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA` {0xC0,0x09}", cbc(16, MacAlg::Sha1);
    EcdheEcdsaAes256CbcSha = 0xC00A, "`TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA` {0xC0,0x0A}", cbc(32, MacAlg::Sha1);
    EcdheRsaAes128CbcSha = 0xC013, "`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` {0xC0,0x13}", cbc(16, MacAlg::Sha1);
    EcdheRsaAes256CbcSha = 0xC014, "`TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA` {0xC0,0x14}", cbc(32, MacAlg::Sha1);
    EcdheEcdsaAes128CbcSha256 = 0xC023, "`TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256` {0xC0,0x23}", cbc(16, MacAlg::Sha256);
    EcdheEcdsaAes256CbcSha384 = 0xC024, "`TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384` {0xC0,0x24}", cbc(32, MacAlg::Sha384);
    EcdheRsaAes128CbcSha256 = 0xC027, "`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` {0xC0,0x27}", cbc(16, MacAlg::Sha256);
    EcdheRsaAes256CbcSha384 = 0xC028, "`TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384` {0xC0,0x28}", cbc(32, MacAlg::Sha384);
}

/// The keys of one direction of a TLS 1.2 or DTLS 1.2 connection: the MAC key (CBC only), the encryption key
/// and the fixed IV or salt (AEAD only). Overwritten on drop, best effort; `Debug` prints nothing secret.
pub struct Tls12WriteKeys {
    protection: Tls12Protection,
    mac_key: Vec<u8>,
    enc_key: Vec<u8>,
    fixed_iv: Vec<u8>,
}

impl core::fmt::Debug for Tls12WriteKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tls12WriteKeys")
            .field("protection", &self.protection)
            .finish_non_exhaustive()
    }
}

impl Drop for Tls12WriteKeys {
    fn drop(&mut self) {
        ct::zeroize(&mut self.mac_key);
        ct::zeroize(&mut self.enc_key);
        ct::zeroize(&mut self.fixed_iv);
    }
}

impl Tls12WriteKeys {
    /// Builds the keys from the three pieces of the key block.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when a piece does not have the length `protection.key_lengths()` gives, or the AES key
    /// length of a CBC protection is not 16 or 32.
    pub fn new(
        protection: Tls12Protection,
        mac_key: &[u8],
        enc_key: &[u8],
        fixed_iv: &[u8],
    ) -> Result<Self> {
        let (m, e, i) = protection.key_lengths();
        if mac_key.len() != m || enc_key.len() != e || fixed_iv.len() != i {
            return Err(Error::Invalid("TLS 1.2 write key length"));
        }
        if matches!(protection, Tls12Protection::AesCbcHmac { aes_key_len, .. } if aes_key_len != 16 && aes_key_len != 32)
        {
            return Err(Error::Invalid("AES key length"));
        }
        Ok(Self {
            protection,
            mac_key: mac_key.to_vec(),
            enc_key: enc_key.to_vec(),
            fixed_iv: fixed_iv.to_vec(),
        })
    }

    /// The protection these keys are for.
    #[must_use]
    pub const fn protection(&self) -> Tls12Protection {
        self.protection
    }
}

/// The two directions' keys of a key block, from [`Tls12Protection::split_key_block`]. The client sends with
/// `client` and receives with `server`; the server the reverse.
#[derive(Debug)]
pub struct Tls12KeyBlock {
    /// `client_write_MAC_key`, `client_write_key`, `client_write_IV`.
    pub client: Tls12WriteKeys,
    /// `server_write_MAC_key`, `server_write_key`, `server_write_IV`.
    pub server: Tls12WriteKeys,
}

enum Kind {
    Gcm128(Aes128Gcm),
    Gcm256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
    Cbc { aes: Aes, mac: MacAlg },
}

/// The keyed state of one direction and epoch. The sequence number is the caller's (the TLS 1.2 implicit counter
/// or the DTLS epoch and sequence number).
pub(crate) struct Tls12Cipher {
    kind: Kind,
    mac_key: Vec<u8>,
    fixed_iv: [u8; 12],
}

impl Drop for Tls12Cipher {
    fn drop(&mut self) {
        ct::zeroize(&mut self.mac_key);
        ct::zeroize(&mut self.fixed_iv);
    }
}

/// `seq_num + type + version + length`, the AEAD additional data and the MAC header (RFC 5246 sections 6.2.3.1 and
/// 6.2.3.3).
pub(crate) fn header13(seq: u64, ct: ContentType, version: u16, len: u16) -> [u8; 13] {
    let mut h = [0u8; 13];
    h[..8].copy_from_slice(&seq.to_be_bytes());
    h[8] = ct.to_u8();
    h[9..11].copy_from_slice(&version.to_be_bytes());
    h[11..].copy_from_slice(&len.to_be_bytes());
    h
}

impl Tls12Cipher {
    pub(crate) fn new(keys: &Tls12WriteKeys) -> Result<Self> {
        let kind = match keys.protection {
            Tls12Protection::AesGcm128 => Kind::Gcm128(Aes128Gcm::new(&keys.enc_key)?),
            Tls12Protection::AesGcm256 => Kind::Gcm256(Aes256Gcm::new(&keys.enc_key)?),
            Tls12Protection::ChaCha20Poly1305 => {
                Kind::ChaCha(ChaCha20Poly1305::new(&keys.enc_key)?)
            }
            Tls12Protection::AesCbcHmac { mac, .. } => Kind::Cbc {
                aes: Aes::new(&keys.enc_key)?,
                mac,
            },
        };
        let mut fixed_iv = [0u8; 12];
        fixed_iv[..keys.fixed_iv.len()].copy_from_slice(&keys.fixed_iv);
        Ok(Self {
            kind,
            mac_key: keys.mac_key.clone(),
            fixed_iv,
        })
    }

    pub(crate) const fn protection(&self) -> Tls12Protection {
        match &self.kind {
            Kind::Gcm128(_) => Tls12Protection::AesGcm128,
            Kind::Gcm256(_) => Tls12Protection::AesGcm256,
            Kind::ChaCha(_) => Tls12Protection::ChaCha20Poly1305,
            Kind::Cbc { aes, mac } => Tls12Protection::AesCbcHmac {
                aes_key_len: aes.key_len(),
                mac: *mac,
            },
        }
    }

    /// The AEAD and the length of the explicit nonce, for the AEAD kinds.
    fn aead(&self) -> Option<(&dyn Aead, usize)> {
        match &self.kind {
            Kind::Gcm128(a) => Some((a as &dyn Aead, 8)),
            Kind::Gcm256(a) => Some((a as &dyn Aead, 8)),
            Kind::ChaCha(a) => Some((a as &dyn Aead, 0)),
            Kind::Cbc { .. } => None,
        }
    }

    /// The 12-octet nonce: RFC 5288 section 3 (salt then explicit part) or RFC 7905 section 2 (IV XOR the padded
    /// sequence number).
    fn nonce(&self, explicit: &[u8], seq: u64) -> [u8; 12] {
        let mut n = self.fixed_iv;
        if explicit.is_empty() {
            for (b, s) in n[4..].iter_mut().zip(seq.to_be_bytes()) {
                *b ^= s;
            }
        } else {
            n[4..].copy_from_slice(explicit);
        }
        n
    }

    /// Appends the fragment (explicit nonce or IV, ciphertext, tag or MAC) of `plaintext` to `out`. On error
    /// `out` is unchanged.
    pub(crate) fn seal(
        &self,
        seq: u64,
        ct: ContentType,
        version: u16,
        plaintext: &[u8],
        entropy: Option<&mut dyn Entropy>,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let mark = out.len();
        let r = self.seal_inner(seq, ct, version, plaintext, entropy, out);
        if r.is_err() {
            out.truncate(mark);
        }
        r
    }

    fn seal_inner(
        &self,
        seq: u64,
        ct: ContentType,
        version: u16,
        plaintext: &[u8],
        entropy: Option<&mut dyn Entropy>,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::TooLong("record plaintext exceeds 2^14"));
        }
        let len = u16::try_from(plaintext.len()).map_err(|_| Error::TooLong("record plaintext"))?;
        let header = header13(seq, ct, version, len);
        if let Some((aead, explicit_len)) = self.aead() {
            let explicit = &seq.to_be_bytes()[..explicit_len.min(8)];
            let explicit = if explicit_len == 0 { &[][..] } else { explicit };
            let nonce = self.nonce(explicit, seq);
            out.extend_from_slice(explicit);
            let start = out.len();
            out.extend_from_slice(plaintext);
            out.resize(start + plaintext.len() + aead.tag_len(), 0);
            return aead.seal(&nonce, &header, &mut out[start..]);
        }
        let Kind::Cbc { aes, mac } = &self.kind else {
            return Err(Error::Invalid("record protection"));
        };
        let Some(entropy) = entropy else {
            return Err(Error::Invalid("a CBC record needs an entropy source"));
        };
        let mut iv = [0u8; 16];
        entropy.fill(&mut iv);
        out.extend_from_slice(&iv);
        let start = out.len();
        out.extend_from_slice(plaintext);
        let tag = hmac_dispatch(*mac, &self.mac_key, &[&header, plaintext]);
        out.extend_from_slice(&tag[..mac.len()]);
        let pad = cbc::tls12_min_padding_len(plaintext.len() + mac.len(), 16);
        let at = out.len();
        out.resize(at + pad + 1, 0);
        cbc::write_tls12_padding(&mut out[at..])?;
        cbc::encrypt_in_place(aes, &iv, &mut out[start..])
    }

    /// Verifies and decrypts a fragment. Every authentication failure is [`BAD_MAC`]; a verified plaintext longer
    /// than 2^14 is `record_overflow`.
    pub(crate) fn open(
        &self,
        seq: u64,
        ct: ContentType,
        version: u16,
        fragment: &[u8],
    ) -> Result<Vec<u8>> {
        let plain = if let Some((aead, explicit_len)) = self.aead() {
            let Some(body_len) = fragment.len().checked_sub(explicit_len + aead.tag_len()) else {
                return Err(BAD_MAC);
            };
            let (explicit, body) = fragment.split_at(explicit_len);
            let nonce = self.nonce(explicit, seq);
            let len = u16::try_from(body_len).map_err(|_| BAD_MAC)?;
            let header = header13(seq, ct, version, len);
            let mut buf = body.to_vec();
            aead.open(&nonce, &header, &mut buf).map_err(|_| BAD_MAC)?;
            buf.truncate(body_len);
            buf
        } else {
            let Kind::Cbc { aes, mac } = &self.kind else {
                return Err(Error::Invalid("record protection"));
            };
            match mac {
                MacAlg::Sha1 => open_cbc::<Sha1>(aes, &self.mac_key, seq, ct, version, fragment)?,
                MacAlg::Sha256 => {
                    open_cbc::<Sha256>(aes, &self.mac_key, seq, ct, version, fragment)?
                }
                MacAlg::Sha384 => {
                    open_cbc::<Sha384>(aes, &self.mac_key, seq, ct, version, fragment)?
                }
            }
        };
        if plain.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::Alert(Alert::RecordOverflow));
        }
        Ok(plain)
    }
}

/// One-shot HMAC over the concatenation of `parts`, as a fixed buffer (the first `mac.len()` octets are the tag).
pub(crate) fn hmac_dispatch(mac: MacAlg, key: &[u8], parts: &[&[u8]]) -> [u8; MAX_OUTPUT_LEN] {
    fn run<H: Hash>(key: &[u8], parts: &[&[u8]]) -> [u8; MAX_OUTPUT_LEN] {
        let mut h = Hmac::<H>::new(key);
        for p in parts {
            h.update(p);
        }
        let d = h.finalize();
        let mut out = [0u8; MAX_OUTPUT_LEN];
        out[..d.len()].copy_from_slice(d.as_bytes());
        out
    }
    match mac {
        MacAlg::Sha1 => run::<Sha1>(key, parts),
        MacAlg::Sha256 => run::<Sha256>(key, parts),
        MacAlg::Sha384 => run::<Sha384>(key, parts),
    }
}

/// CBC-HMAC decryption with the padding and MAC checks done over a data-independent amount of work (see the module
/// documentation for what that does and does not mean).
fn open_cbc<H: Hash>(
    aes: &Aes,
    mac_key: &[u8],
    seq: u64,
    ct: ContentType,
    version: u16,
    fragment: &[u8],
) -> Result<Vec<u8>> {
    // These checks look at the public length only.
    let Some((iv, body)) = fragment.split_first_chunk::<16>() else {
        return Err(BAD_MAC);
    };
    open_cbc_body::<H>(aes, iv, mac_key, seq, ct, version, body)
}

/// The decryption of [`open_cbc`] with the IV given by the caller: the explicit IV of TLS 1.1 and 1.2 is split off
/// the fragment, the implicit IV of TLS 1.0 (the last ciphertext block of the previous record, RFC 2246 section
/// 6.2.3.2) is held by the record layer. `body` is the ciphertext after any IV. The padding and MAC work is the same
/// data-independent amount (see the module documentation), so the TLS 1.0 and 1.1 receivers share it.
pub(crate) fn open_cbc_body<H: Hash>(
    aes: &Aes,
    iv: &[u8; 16],
    mac_key: &[u8],
    seq: u64,
    ct: ContentType,
    version: u16,
    body: &[u8],
) -> Result<Vec<u8>> {
    let mac_len = H::OUTPUT_LEN;
    if body.len() % 16 != 0 || body.len() < mac_len + 1 || body.len() < 16 {
        return Err(BAD_MAC);
    }
    let mut plain = body.to_vec();
    cbc::decrypt_in_place(aes, iv, &mut plain)?;
    let n = plain.len();
    let pad = cbc::check_tls12_padding(&plain, mac_len);
    // The content ends `1 + padding_len + mac_len` octets before the end; padding_len is at most `pmax`. Candidate
    // `i` is a content length of `base + i`; `want` is the candidate the padding claims (zero padding when the
    // padding was invalid, as RFC 5246 section 6.2.3.2 advises).
    let cmax = n - 1 - mac_len;
    let pmax = cmax.min(255);
    let base = cmax - pmax;
    let want = pmax - pad.padding_len;
    let content_len = base + want;
    let header_len = u16::try_from(content_len).map_err(|_| BAD_MAC)?;
    let mut running = Hmac::<H>::new(mac_key);
    running.update(&header13(seq, ct, version, header_len));
    running.update(&plain[..base]);
    let mut expected = [0u8; MAX_OUTPUT_LEN];
    let mut got = [0u8; MAX_OUTPUT_LEN];
    for i in 0..=pmax {
        if i > 0 {
            running.update(&plain[base + i - 1..base + i]);
        }
        let digest = running.clone().finalize();
        let hit = u8::try_from(ct::mask_u64(i == want) & 0xff).unwrap_or(0);
        for k in 0..mac_len {
            expected[k] |= digest.as_bytes()[k] & hit;
            got[k] |= plain[base + i + k] & hit;
        }
    }
    let mac_ok = ct::eq(&expected[..mac_len], &got[..mac_len]);
    ct::zeroize(&mut expected);
    ct::zeroize(&mut got);
    // `&`, not `&&`: both verdicts are always computed.
    if !(mac_ok & pad.valid) {
        ct::zeroize(&mut plain);
        return Err(BAD_MAC);
    }
    plain.truncate(content_len);
    Ok(plain)
}

/// The sending half of a TLS 1.2 connection.
///
/// Starts in plaintext (the null cipher). After the engine writes its `ChangeCipherSpec` record (a `write` under the
/// old state), [`Tls12Sender::install`] switches to the new keys and restarts the sequence number at zero.
pub struct Tls12Sender {
    cipher: Option<Tls12Cipher>,
    seq: u64,
    max_fragment: usize,
    plaintext_version: u16,
    entropy: Option<Box<dyn Entropy + Send>>,
}

impl core::fmt::Debug for Tls12Sender {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tls12Sender")
            .field("protected", &self.cipher.is_some())
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Default for Tls12Sender {
    fn default() -> Self {
        Self::new()
    }
}

impl Tls12Sender {
    /// A sender in the plaintext state, fragmenting at 2^14 and writing record version `{3,3}`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cipher: None,
            seq: 0,
            max_fragment: MAX_PLAINTEXT_LEN,
            plaintext_version: TLS12_VERSION,
            entropy: None,
        }
    }

    /// Supplies the random source for CBC explicit IVs. Required before a CBC suite is used to write.
    pub fn set_entropy(&mut self, entropy: Box<dyn Entropy + Send>) {
        self.entropy = Some(entropy);
    }

    /// Sets the largest plaintext fragment written, for example from a `max_fragment_length` or
    /// `record_size_limit` extension.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` unless `n` is between 1 and 2^14.
    pub fn set_max_fragment(&mut self, n: usize) -> Result<()> {
        if !(1..=MAX_PLAINTEXT_LEN).contains(&n) {
            return Err(Error::Invalid("maximum fragment length"));
        }
        self.max_fragment = n;
        Ok(())
    }

    /// Sets the version field of plaintext records (the `ClientHello` may use `0x0301`, RFC 5246 Appendix E, not
    /// read). Protected records always carry `0x0303`.
    pub fn set_plaintext_version(&mut self, version: u16) {
        self.plaintext_version = version;
    }

    /// Switches to protected records with `keys` and restarts the sequence number at zero.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` or `Error::Unsupported` when the keys cannot build a cipher.
    pub fn install(&mut self, keys: &Tls12WriteKeys) -> Result<()> {
        self.cipher = Some(Tls12Cipher::new(keys)?);
        self.seq = 0;
        Ok(())
    }

    /// True once keys are installed.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.cipher.is_some()
    }

    /// The sequence number the next record will use.
    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.seq
    }

    /// Moves the sequence number forward to `seq`, so that a test can reach the end of the sequence space
    /// without writing 2^64 records. It never moves backwards (that would reuse a nonce). Hidden from the
    /// documentation: it is not part of the API.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when `seq` is below the current sequence number.
    #[doc(hidden)]
    pub fn fast_forward_sequence(&mut self, seq: u64) -> Result<()> {
        if seq < self.seq {
            return Err(Error::Invalid("sequence number cannot move backwards"));
        }
        self.seq = seq;
        Ok(())
    }

    /// Fragments `data` into records of at most the maximum fragment length and appends them to `out`.
    ///
    /// Empty `data` is one empty record for `ApplicationData` and an error for every other type (RFC 5246
    /// section 6.2.1: zero-length fragments of the others MUST NOT be sent). Nothing is appended on error.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for empty non-application data or a CBC suite without an entropy source;
    /// `Error::TooLong` when the sequence number would wrap (the connection must be closed).
    pub fn write(&mut self, ct: ContentType, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.write_inner(ct, data, out, None)
    }

    /// As [`Tls12Sender::write`], drawing the CBC explicit IVs from `entropy` for this call instead of from the
    /// source set by [`Tls12Sender::set_entropy`]. The client engine lends its own random source this way.
    pub(crate) fn write_with_entropy(
        &mut self,
        ct: ContentType,
        data: &[u8],
        out: &mut Vec<u8>,
        entropy: &mut dyn Entropy,
    ) -> Result<()> {
        self.write_inner(ct, data, out, Some(entropy))
    }

    fn write_inner(
        &mut self,
        ct: ContentType,
        data: &[u8],
        out: &mut Vec<u8>,
        mut entropy: Option<&mut dyn Entropy>,
    ) -> Result<()> {
        // Reborrows the lent source for one record (the trait object's lifetime bound is shortened here).
        fn lend<'a>(e: &'a mut Option<&mut dyn Entropy>) -> Option<&'a mut dyn Entropy> {
            match e {
                Some(b) => Some(&mut **b),
                None => None,
            }
        }
        if data.is_empty() && ct != ContentType::ApplicationData {
            return Err(Error::Invalid("zero-length fragment"));
        }
        let mut staged = Vec::with_capacity(data.len() + 64);
        if data.is_empty() {
            self.write_one(ct, &[], &mut staged, lend(&mut entropy))?;
        } else {
            for chunk in data.chunks(self.max_fragment) {
                self.write_one(ct, chunk, &mut staged, lend(&mut entropy))?;
            }
        }
        out.extend_from_slice(&staged);
        Ok(())
    }

    fn write_one(
        &mut self,
        ct: ContentType,
        chunk: &[u8],
        out: &mut Vec<u8>,
        lent: Option<&mut dyn Entropy>,
    ) -> Result<()> {
        let Some(cipher) = &self.cipher else {
            let len = u16::try_from(chunk.len()).map_err(|_| Error::TooLong("record"))?;
            put_tls_header(out, ct, self.plaintext_version, len);
            out.extend_from_slice(chunk);
            return Ok(());
        };
        if self.seq == u64::MAX {
            return Err(Error::TooLong("sequence number would wrap"));
        }
        let mut frag = Vec::new();
        cipher.seal(
            self.seq,
            ct,
            TLS12_VERSION,
            chunk,
            match lent {
                Some(e) => Some(e),
                None => entropy_ref(&mut self.entropy),
            },
            &mut frag,
        )?;
        let len = u16::try_from(frag.len()).map_err(|_| Error::TooLong("record"))?;
        put_tls_header(out, ct, TLS12_VERSION, len);
        out.extend_from_slice(&frag);
        self.seq += 1;
        Ok(())
    }
}

/// The receiving half of a TLS 1.2 connection.
///
/// Starts in plaintext. After the engine has seen the peer's `ChangeCipherSpec`, [`Tls12Receiver::install`] switches
/// to the new keys; from then on every record is deprotected. Any failure is fatal and sticky.
pub struct Tls12Receiver {
    cipher: Option<Tls12Cipher>,
    seq: u64,
    failed: Option<Error>,
    policy: RecordVersionPolicy,
    endpoint: Endpoint,
    negotiated: bool,
}

impl core::fmt::Debug for Tls12Receiver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tls12Receiver")
            .field("protected", &self.cipher.is_some())
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Default for Tls12Receiver {
    fn default() -> Self {
        Self::new()
    }
}

impl Tls12Receiver {
    /// A receiver in the plaintext state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cipher: None,
            seq: 0,
            failed: None,
            policy: RecordVersionPolicy::Strict,
            endpoint: Endpoint::Client,
            negotiated: false,
        }
    }

    /// Chooses how the record version field is checked (default [`RecordVersionPolicy::Strict`]).
    pub fn set_version_policy(&mut self, policy: RecordVersionPolicy) {
        self.policy = policy;
    }

    /// The version policy in force.
    #[must_use]
    pub const fn version_policy(&self) -> RecordVersionPolicy {
        self.policy
    }

    /// Says which side this receiver reads for (default [`Endpoint::Client`]: it reads a server's records).
    pub fn set_endpoint(&mut self, endpoint: Endpoint) {
        self.endpoint = endpoint;
    }

    /// The engine calls this once it has processed the `ServerHello` (client) or the `ClientHello` (server): from
    /// then on [`RecordVersionPolicy::Strict`] accepts exactly `0x0303`. It never goes back.
    pub fn set_version_negotiated(&mut self) {
        self.negotiated = true;
    }

    /// Switches to protected records with `keys` and restarts the sequence number at zero.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` or `Error::Unsupported` when the keys cannot build a cipher.
    pub fn install(&mut self, keys: &Tls12WriteKeys) -> Result<()> {
        self.cipher = Some(Tls12Cipher::new(keys)?);
        self.seq = 0;
        Ok(())
    }

    /// True once keys are installed.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.cipher.is_some()
    }

    /// The sequence number the next record is expected to have.
    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.seq
    }

    /// Reads one record from the start of `input` and returns it with the number of octets consumed.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`]: `input` holds less than one record; keep it, append, call again. Otherwise the
    /// error is fatal and the engine sends its alert: `Alert(RecordOverflow)` for a length over the limit (checked
    /// as soon as the header is in, before the body is awaited), `Alert(BadRecordMac)` for every failure of the
    /// protection check (one error for all of them), `Alert(UnexpectedMessage)` or `Alert(ProtocolVersion)` for a
    /// bad header. A wrapped sequence number is `Error::Invalid`.
    pub fn read(&mut self, input: &[u8]) -> Result<(Received, usize)> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        match self.read_inner(input) {
            Err(Error::Truncated) => Err(Error::Truncated),
            Err(e) => {
                self.failed = Some(e);
                Err(e)
            }
            ok => ok,
        }
    }

    fn read_inner(&mut self, input: &[u8]) -> Result<(Received, usize)> {
        let h = parse_tls_header(input)?;
        if !tls12_version_accepted(self.policy, self.endpoint, self.negotiated, h.version) {
            return Err(Error::Alert(Alert::ProtocolVersion));
        }
        let len = usize::from(h.length);
        let limit = if self.cipher.is_some() {
            TLS12_MAX_CIPHERTEXT_LEN
        } else {
            MAX_PLAINTEXT_LEN
        };
        if len > limit {
            return Err(Error::Alert(Alert::RecordOverflow));
        }
        // Plaintext application data is refused as soon as the header is in: the receiver never takes data that is
        // not under record protection (a client that did lets a network attacker inject it before the handshake ends).
        if self.cipher.is_none() && h.content_type == ContentType::ApplicationData {
            return Err(Error::Alert(Alert::UnexpectedMessage));
        }
        let end = TLS_HEADER_LEN + len;
        let fragment = input.get(TLS_HEADER_LEN..end).ok_or(Error::Truncated)?;
        let data = if let Some(cipher) = &self.cipher {
            if self.seq == u64::MAX {
                return Err(Error::Invalid("sequence number would wrap"));
            }
            let d = cipher.open(self.seq, h.content_type, h.version, fragment)?;
            self.seq += 1;
            d
        } else {
            fragment.to_vec()
        };
        // RFC 5246 section 6.2.1: zero-length Handshake, Alert and ChangeCipherSpec fragments MUST NOT be sent.
        if data.is_empty() && h.content_type != ContentType::ApplicationData {
            return Err(Error::Alert(Alert::UnexpectedMessage));
        }
        Ok((
            Received {
                content_type: h.content_type,
                version: h.version,
                data,
            },
            end,
        ))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::hash::Digest;
    use alloc::format;
    use alloc::vec;
    use core::cell::Cell;

    std::thread_local! {
        static ABSORBED: Cell<usize> = const { Cell::new(0) };
        static FINISHED: Cell<usize> = const { Cell::new(0) };
    }

    /// A hash that counts the octets it absorbs and the finalisations it does (so the number of compression
    /// blocks, a function of the two, as well).
    #[derive(Clone)]
    struct Counting<H: Hash>(H);

    impl<H: Hash> Hash for Counting<H> {
        const BLOCK_LEN: usize = H::BLOCK_LEN;
        const OUTPUT_LEN: usize = H::OUTPUT_LEN;
        fn new() -> Self {
            Self(H::new())
        }
        fn update(&mut self, data: &[u8]) {
            ABSORBED.with(|c| c.set(c.get() + data.len()));
            self.0.update(data);
        }
        fn finalize(self) -> Digest {
            FINISHED.with(|c| c.set(c.get() + 1));
            self.0.finalize()
        }
    }

    /// `(octets absorbed, finalisations, padding positions scanned)` since the last call, which resets them.
    fn take_counts() -> (usize, usize, usize) {
        (
            ABSORBED.with(|c| c.replace(0)),
            FINISHED.with(|c| c.replace(0)),
            cbc::probe::take_scanned(),
        )
    }

    const MAC_KEY: [u8; 48] = [9u8; 48];

    /// A genuine record body (the decrypted `content || MAC || padding || padding_length`, then CBC-encrypted under
    /// a fresh IV) for a `n`-octet body with `pad` padding octets, built with the plain hash `H`.
    fn cbc_fragment<H: Hash>(
        aes: &Aes,
        n: usize,
        pad: usize,
        tweak: impl FnOnce(&mut [u8]),
    ) -> (Vec<u8>, Vec<u8>) {
        let mac_len = H::OUTPUT_LEN;
        let content_len = n - 1 - mac_len - pad;
        let content: Vec<u8> = (0..content_len)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let mut mac = Hmac::<H>::new(&MAC_KEY[..H::OUTPUT_LEN]);
        mac.update(&header13(
            5,
            ContentType::ApplicationData,
            TLS12_VERSION,
            u16::try_from(content_len).unwrap(),
        ));
        mac.update(&content);
        let mut plain = content.clone();
        plain.extend_from_slice(mac.finalize().as_bytes());
        plain.extend(core::iter::repeat_n(u8::try_from(pad).unwrap(), pad + 1));
        assert_eq!(plain.len(), n);
        tweak(&mut plain);
        let iv = [1u8; 16];
        cbc::encrypt_in_place(aes, &iv, &mut plain).unwrap();
        let mut fragment = iv.to_vec();
        fragment.extend_from_slice(&plain);
        (fragment, content)
    }

    /// Runs `open_cbc::<Counting<H>>` and returns its verdict and the work it did.
    fn counted_open<H: Hash>(
        aes: &Aes,
        fragment: &[u8],
    ) -> (Result<Vec<u8>>, (usize, usize, usize)) {
        let _ = take_counts();
        let r = open_cbc::<Counting<H>>(
            aes,
            &MAC_KEY[..H::OUTPUT_LEN],
            5,
            ContentType::ApplicationData,
            TLS12_VERSION,
            fragment,
        );
        (r, take_counts())
    }

    /// For one hash and one body length `n`: every class of record does exactly the same work as the success path.
    fn equal_work_for<H: Hash>(aes: &Aes, n: usize) {
        let mac_len = H::OUTPUT_LEN;
        let max_pad = n - 1 - mac_len;
        let pads: Vec<usize> = [0usize, 1, 2, 15, 16, 17, 31, 100, 254, 255, max_pad]
            .into_iter()
            .filter(|p| *p <= max_pad.min(255))
            .collect();
        // The reference: a genuine record, success. Every other record of this length must cost the same.
        let (frag, content) = cbc_fragment::<H>(aes, n, pads[0], |_| {});
        let (ok, reference) = counted_open::<H>(aes, &frag);
        assert_eq!(ok, Ok(content), "n {n}: the success path succeeds");
        // One finalisation per candidate content length (`pmax + 1` of them, a function of `n` alone), and the scan
        // looks at every position it may need to: 255, fewer only when the record is shorter.
        let pmax = (n - 1 - mac_len).min(255);
        assert_eq!(
            reference.1,
            2 * (pmax + 1),
            "n {n}: finalisations (HMAC inner and outer, per candidate)"
        );
        assert_eq!(
            reference.2,
            255.min(n - 1),
            "n {n}: padding positions scanned"
        );
        assert!(reference.0 > 0);
        let same = |what: &str, frag: &[u8], want: bool| {
            let (r, c) = counted_open::<H>(aes, frag);
            assert_eq!(r.is_ok(), want, "n {n}: {what}");
            assert_eq!(c, reference, "n {n}: {what} did different work");
        };
        for &pad in &pads {
            let (frag, _) = cbc_fragment::<H>(aes, n, pad, |_| {});
            same(&format!("valid padding {pad}"), &frag, true);
            // A bad MAC: the content is changed, the padding is right.
            if n - 1 - mac_len - pad > 0 {
                let (frag, _) = cbc_fragment::<H>(aes, n, pad, |p| p[0] ^= 1);
                same(&format!("bad MAC, padding {pad}"), &frag, false);
            }
            // A bad padding octet at every position of the padding, the farthest one (index n - 2 - (pad - 1)
            // from the front, i.e. the first octet of the padding) included.
            for pos in 0..pad {
                let (frag, _) = cbc_fragment::<H>(aes, n, pad, |p| p[n - 2 - pos] ^= 0x80);
                same(&format!("padding {pad} bad at {pos}"), &frag, false);
            }
            // The padding length octet itself changed to another in-range value: the padding octets disagree.
            let (frag, _) = cbc_fragment::<H>(aes, n, pad, |p| p[n - 1] ^= 1);
            same(
                &format!("padding {pad} length octet off by one"),
                &frag,
                false,
            );
        }
        // Claims larger than the record can hold, every value above the maximum up to 255.
        for claim in (max_pad + 1)..=255usize {
            let (frag, _) = cbc_fragment::<H>(aes, n, 0, |p| {
                p[n - 1] = u8::try_from(claim).unwrap();
            });
            same(&format!("oversized claim {claim}"), &frag, false);
        }
    }

    fn lens(mac_len: usize) -> Vec<usize> {
        let shortest = (mac_len + 1).div_ceil(16) * 16;
        let for_255 = (mac_len + 256).div_ceil(16) * 16;
        // the shortest record, the next, one that fits padding 255 exactly or nearly, and a long one
        vec![shortest, shortest + 16, for_255, for_255 + 16, 1024]
    }

    /// The work `open_cbc` does on a record of `n` decrypted octets is the same whatever the padding is: for SHA-1,
    /// SHA-256 and SHA-384, for the success path against every failure path (bad padding at every position, bad
    /// MAC, a claim the record cannot hold, the farthest padding position at the maximum padding of 255), and for
    /// the shortest legal record. Counted: octets absorbed and finalisations by the hash, padding positions scanned
    /// by `check_tls12_padding` (the scan is not a hash operation). A record the receiver refuses on its public
    /// length alone never reaches the work (checked at the end).
    #[test]
    fn cbc_work_does_not_depend_on_the_padding() {
        let aes = Aes::new(&[7u8; 16]).unwrap();
        for n in lens(Sha1::OUTPUT_LEN) {
            equal_work_for::<Sha1>(&aes, n);
        }
        for n in lens(Sha256::OUTPUT_LEN) {
            equal_work_for::<Sha256>(&aes, n);
        }
        for n in lens(Sha384::OUTPUT_LEN) {
            equal_work_for::<Sha384>(&aes, n);
        }
        // Short records and bad lengths are decided on the public length: no hash, no scan.
        for len in [0usize, 15, 16, 17, 32, 16 + 16 * 2 + 1, 16 + 32 - 16] {
            let (r, c) = counted_open::<Sha256>(&aes, &vec![0u8; len]);
            assert_eq!(r, Err(BAD_MAC), "length {len}");
            assert_eq!(c, (0, 0, 0), "length {len}");
        }
    }

    #[test]
    fn sequence_number_wrap_is_refused() {
        let keys = Tls12WriteKeys::new(Tls12Protection::AesGcm128, &[], &[1; 16], &[2; 4]).unwrap();
        let mut tx = Tls12Sender::new();
        tx.install(&keys).unwrap();
        tx.seq = u64::MAX - 1;
        let mut out = Vec::new();
        tx.write(ContentType::ApplicationData, b"last", &mut out)
            .unwrap();
        assert_eq!(tx.next_sequence(), u64::MAX);
        let n = out.len();
        assert!(matches!(
            tx.write(ContentType::ApplicationData, b"one too many", &mut out),
            Err(Error::TooLong(_))
        ));
        assert_eq!(out.len(), n, "nothing is appended");
        // A write that needs two records when only one sequence number is left appends nothing.
        tx.seq = u64::MAX - 1;
        let mut out = Vec::new();
        tx.set_max_fragment(1).unwrap();
        assert!(
            tx.write(ContentType::ApplicationData, b"ab", &mut out)
                .is_err()
        );
        assert_eq!(out, Vec::<u8>::new());

        let mut rx = Tls12Receiver::new();
        rx.install(&keys).unwrap();
        rx.seq = u64::MAX;
        assert!(matches!(rx.read(&[23, 3, 3, 0, 0]), Err(Error::Invalid(_))));
    }

    #[test]
    fn fragment_length_helpers_are_inverse() {
        let all = [
            Tls12Protection::AesGcm128,
            Tls12Protection::ChaCha20Poly1305,
            Tls12Protection::AesCbcHmac {
                aes_key_len: 16,
                mac: MacAlg::Sha1,
            },
            Tls12Protection::AesCbcHmac {
                aes_key_len: 32,
                mac: MacAlg::Sha384,
            },
        ];
        for p in all {
            for f in 0..2000 {
                match p.max_plaintext_for_fragment(f) {
                    Some(m) => {
                        assert!(p.fragment_len(m) <= f, "{p:?} {f}");
                        assert!(
                            m == MAX_PLAINTEXT_LEN || p.fragment_len(m + 1) > f,
                            "{p:?} {f}"
                        );
                    }
                    None => assert!(p.fragment_len(0) > f, "{p:?} {f}"),
                }
            }
        }
    }
}
