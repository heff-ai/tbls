//! TLS 1.3 record protection (RFC 9846 sections 5.1 to 5.5 and 7.2, 7.3).
//!
//! A protected record is `opaque_type 23`, `legacy_record_version 0x0303`, a length, and the AEAD output over a
//! `TLSInnerPlaintext` (content, real content type, optional zero padding). The nonce is the static IV XOR the
//! 64-bit sequence number padded on the left; the additional data is the 5-octet record header. Keys and IV come
//! from a traffic secret with `HKDF-Expand-Label(secret, "key" | "iv", "", length)`; a key update replaces the
//! secret with `HKDF-Expand-Label(secret, "traffic upd", "", Hash.length)`.
//!
//! # Limits
//!
//! The sending half refuses to protect a record once the suite's key usage limit is reached (RFC 9846 section 5.5:
//! for AES-GCM 2^24.5 records, here the integer 23,726,566; for ChaCha20-Poly1305 the sequence number would wrap
//! first, so the limit is `u64::MAX`), and [`Tls13Sender::needs_key_update`] turns true 1024 records earlier so the
//! engine can send its `KeyUpdate` (which is itself a record under the old key). The receiving half does not
//! enforce the limit: the RFC says receivers SHOULD NOT. A sending half also refuses to count more than 2^48-1
//! key updates (section 4.7.3); the receiving half does not enforce that either.

use alloc::vec::Vec;

use crate::aead::Aead;
use crate::chacha::ChaCha20Poly1305;
use crate::ct;
use crate::error::{Alert, Error, Result};
use crate::gcm::{Aes128Gcm, Aes256Gcm};
use crate::hkdf::expand_label;
use crate::record::{
    ContentType, Endpoint, MAX_PLAINTEXT_LEN, Received, RecordVersionPolicy, TLS_HEADER_LEN,
    TLS12_VERSION, TLS13_MAX_CIPHERTEXT_LEN, parse_tls_header, put_tls_header,
    tls13_version_accepted,
};
use crate::sha2::{Sha256, Sha384};

/// The TLS 1.3 cipher suites with a record protection here (RFC 9846 appendix B.4 lists the code points; the two
/// `CCM` suites it also lists are not implemented).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Tls13Suite {
    /// `TLS_AES_128_GCM_SHA256` {0x13,0x01}.
    Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` {0x13,0x02}.
    Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` {0x13,0x03}.
    ChaCha20Poly1305Sha256,
}

/// How many records before the hard limit [`Tls13Sender::needs_key_update`] starts to say true.
const KEY_UPDATE_MARGIN: u64 = 1024;
/// 2^24.5, the AES-GCM limit of RFC 9846 section 5.5, rounded down to an integer.
const AES_GCM_RECORD_LIMIT: u64 = 23_726_566;
/// RFC 9846 section 4.7.3: a sender MUST NOT exceed 2^48-1 key updates.
const MAX_GENERATION: u64 = (1 << 48) - 1;

impl Tls13Suite {
    /// The two-octet cipher suite value.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    /// The suite for a wire value, or `None`.
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    /// The AEAD key length.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    /// The length of the HKDF hash, which is the length of a traffic secret.
    #[must_use]
    pub const fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    /// The sequence number at which the sending half stops (RFC 9846 section 5.5).
    const fn hard_limit(self) -> u64 {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => AES_GCM_RECORD_LIMIT,
            Self::ChaCha20Poly1305Sha256 => u64::MAX,
        }
    }
}

enum AeadKey {
    Gcm128(Aes128Gcm),
    Gcm256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl AeadKey {
    fn get(&self) -> &dyn Aead {
        match self {
            Self::Gcm128(a) => a,
            Self::Gcm256(a) => a,
            Self::ChaCha(a) => a,
        }
    }
}

/// `HKDF-Expand-Label(secret, label, "", out.len())` with the suite's hash.
fn expand(suite: Tls13Suite, secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<()> {
    match suite {
        Tls13Suite::Aes256GcmSha384 => expand_label::<Sha384>(secret, label, &[], out),
        Tls13Suite::Aes128GcmSha256 | Tls13Suite::ChaCha20Poly1305Sha256 => {
            expand_label::<Sha256>(secret, label, &[], out)
        }
    }
}

/// The traffic keys of one direction.
struct Keys {
    suite: Tls13Suite,
    secret: [u8; 48],
    aead: AeadKey,
    iv: [u8; 12],
    seq: u64,
    generation: u64,
}

impl Drop for Keys {
    fn drop(&mut self) {
        ct::zeroize(&mut self.secret);
        ct::zeroize(&mut self.iv);
    }
}

impl Keys {
    fn new(suite: Tls13Suite, traffic_secret: &[u8]) -> Result<Self> {
        if traffic_secret.len() != suite.hash_len() {
            return Err(Error::Invalid("traffic secret length"));
        }
        let mut secret = [0u8; 48];
        secret[..traffic_secret.len()].copy_from_slice(traffic_secret);
        let (aead, iv) = Self::derive(suite, &secret[..suite.hash_len()])?;
        Ok(Self {
            suite,
            secret,
            aead,
            iv,
            seq: 0,
            generation: 0,
        })
    }

    /// RFC 9846 section 7.3: the write key and IV of a traffic secret.
    fn derive(suite: Tls13Suite, secret: &[u8]) -> Result<(AeadKey, [u8; 12])> {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        let key = &mut key[..suite.key_len()];
        let r =
            expand(suite, secret, b"key", key).and_then(|()| expand(suite, secret, b"iv", &mut iv));
        let aead = r.and_then(|()| match suite {
            Tls13Suite::Aes128GcmSha256 => Aes128Gcm::new(key).map(AeadKey::Gcm128),
            Tls13Suite::Aes256GcmSha384 => Aes256Gcm::new(key).map(AeadKey::Gcm256),
            Tls13Suite::ChaCha20Poly1305Sha256 => ChaCha20Poly1305::new(key).map(AeadKey::ChaCha),
        });
        ct::zeroize(key);
        aead.map(|a| (a, iv))
    }

    /// RFC 9846 section 7.2: the next generation of the traffic secret, keys and IV, sequence number zero.
    fn ratchet(&mut self) -> Result<()> {
        let n = self.suite.hash_len();
        let mut next = [0u8; 48];
        expand(
            self.suite,
            &self.secret[..n],
            b"traffic upd",
            &mut next[..n],
        )?;
        let (aead, iv) = Self::derive(self.suite, &next[..n])?;
        ct::zeroize(&mut self.secret);
        self.secret = next;
        self.aead = aead;
        self.iv = iv;
        self.seq = 0;
        self.generation += 1;
        Ok(())
    }

    /// RFC 9846 section 5.3: the static IV XOR the sequence number padded on the left.
    fn nonce(&self) -> [u8; 12] {
        let mut n = self.iv;
        for (b, s) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *b ^= s;
        }
        n
    }
}

/// The sending half of a TLS 1.3 connection.
///
/// Starts in plaintext (before the first key is installed, `ClientHello` and `ServerHello` and plaintext alerts go
/// out as `TLSPlaintext`). [`Tls13Sender::install`] switches to a traffic secret: handshake keys, then application
/// keys; the sequence number restarts at zero with every install and every key update.
pub struct Tls13Sender {
    keys: Option<Keys>,
    max_fragment: usize,
    plaintext_version: u16,
}

impl core::fmt::Debug for Tls13Sender {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tls13Sender")
            .field("protected", &self.keys.is_some())
            .field("seq", &self.next_sequence())
            .finish_non_exhaustive()
    }
}

impl Default for Tls13Sender {
    fn default() -> Self {
        Self::new()
    }
}

impl Tls13Sender {
    /// A sender in the plaintext state, fragmenting at 2^14.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: None,
            max_fragment: MAX_PLAINTEXT_LEN,
            plaintext_version: TLS12_VERSION,
        }
    }

    /// Sets the largest plaintext fragment, for example from a `record_size_limit` extension (which counts the
    /// inner content type and padding too; the caller subtracts).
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

    /// Sets the `legacy_record_version` of plaintext records: `0x0303`, or `0x0301` for an initial `ClientHello`
    /// (RFC 9846 section 5.1). Protected records always carry `0x0303`.
    pub fn set_plaintext_version(&mut self, version: u16) {
        self.plaintext_version = version;
    }

    /// Installs a traffic secret: derives the key and IV (RFC 9846 section 7.3) and restarts at sequence number
    /// zero, key update generation zero.
    ///
    /// The engine must have written (and the handshake messages before must end on) a whole record before
    /// calling this.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` unless `traffic_secret` is `suite.hash_len()` octets.
    pub fn install(&mut self, suite: Tls13Suite, traffic_secret: &[u8]) -> Result<()> {
        self.keys = Some(Keys::new(suite, traffic_secret)?);
        Ok(())
    }

    /// Ratchets the sending traffic secret (RFC 9846 sections 4.7.3 and 7.2). Call it right after writing the
    /// `KeyUpdate` handshake message, which must have gone out under the old key.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no key is installed; `Error::TooLong` when 2^48-1 updates were done already (the
    /// engine then ignores a peer's `update_requested` and does not start one).
    pub fn key_update(&mut self) -> Result<()> {
        let k = self
            .keys
            .as_mut()
            .ok_or(Error::Invalid("no traffic key installed"))?;
        if k.generation >= MAX_GENERATION {
            return Err(Error::TooLong("key update limit"));
        }
        k.ratchet()
    }

    /// Moves the sequence number forward to `seq`, as if that many records had been written, so that a test can
    /// reach the key usage limit without writing 2^24.5 records. It never moves backwards (that would reuse a
    /// nonce). Not part of the API: it exists for the audit tests and is hidden from the documentation.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no key is installed or `seq` is below the current sequence number.
    #[doc(hidden)]
    pub fn fast_forward_sequence(&mut self, seq: u64) -> Result<()> {
        let k = self
            .keys
            .as_mut()
            .ok_or(Error::Invalid("no traffic key installed"))?;
        if seq < k.seq {
            return Err(Error::Invalid("sequence number cannot move backwards"));
        }
        k.seq = seq;
        Ok(())
    }

    /// True once keys are installed.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.keys.is_some()
    }

    /// The sequence number the next protected record will use (zero in the plaintext state).
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        self.keys.as_ref().map_or(0, |k| k.seq)
    }

    /// How many key updates this sending half has done under the last installed secret.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.keys.as_ref().map_or(0, |k| k.generation)
    }

    /// True when the key usage limit is near: the engine should send a `KeyUpdate` now (RFC 9846 section 5.5).
    #[must_use]
    pub fn needs_key_update(&self) -> bool {
        self.keys
            .as_ref()
            .is_some_and(|k| k.seq >= k.suite.hard_limit() - KEY_UPDATE_MARGIN)
    }

    /// Appends the dummy `change_cipher_spec` record of the middlebox compatibility mode (RFC 9846 appendix E.4):
    /// a plaintext record holding the single octet 1, legal at any time, never counted against the keys.
    pub fn write_compat_change_cipher_spec(&self, out: &mut Vec<u8>) {
        put_tls_header(out, ContentType::ChangeCipherSpec, TLS12_VERSION, 1);
        out.push(1);
    }

    /// Fragments `data` into records of at most the maximum fragment length, protects them (when keys are
    /// installed) and appends them to `out`. Nothing is appended on error.
    ///
    /// Empty `data` is one empty record for `ApplicationData` and an error for every other type (RFC 9846
    /// sections 5.1 and 5.4). `ChangeCipherSpec` is refused (use
    /// [`Tls13Sender::write_compat_change_cipher_spec`]), as is plaintext `ApplicationData`.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for those refusals; `Error::TooLong` when the key usage limit is reached (send a
    /// `KeyUpdate` before, see [`Tls13Sender::needs_key_update`]).
    pub fn write(&mut self, ct: ContentType, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.write_padded(ct, data, 0, out)
    }

    /// As [`Tls13Sender::write`], with `padding` zero octets added after the content type of every record
    /// (RFC 9846 section 5.4). Each record's inner plaintext must stay within 2^14 + 1 octets, so `padding` plus
    /// the maximum fragment length must be at most 2^14.
    ///
    /// # Errors
    ///
    /// As [`Tls13Sender::write`], and `Error::TooLong` when content plus padding would exceed the limit, and
    /// `Error::Invalid` for non-zero padding in the plaintext state.
    pub fn write_padded(
        &mut self,
        ct: ContentType,
        data: &[u8],
        padding: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if ct == ContentType::ChangeCipherSpec {
            return Err(Error::Invalid(
                "change_cipher_spec is written by the compat helper",
            ));
        }
        if data.is_empty() && ct != ContentType::ApplicationData {
            return Err(Error::Invalid("zero-length fragment"));
        }
        if self.keys.is_none() && (ct == ContentType::ApplicationData || padding != 0) {
            return Err(Error::Invalid(
                "application data and padding need protection",
            ));
        }
        // Records go straight into `out`; a failure part-way cuts `out` back to where it was.
        let start = out.len();
        let r = if data.is_empty() {
            self.write_one(ct, &[], padding, out)
        } else {
            data.chunks(self.max_fragment)
                .try_for_each(|chunk| self.write_one(ct, chunk, padding, out))
        };
        if r.is_err() {
            out.truncate(start);
        }
        r
    }

    fn write_one(
        &mut self,
        ct: ContentType,
        chunk: &[u8],
        padding: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let Some(k) = &mut self.keys else {
            let len = u16::try_from(chunk.len()).map_err(|_| Error::TooLong("record"))?;
            put_tls_header(out, ct, self.plaintext_version, len);
            out.extend_from_slice(chunk);
            return Ok(());
        };
        if k.seq >= k.suite.hard_limit() {
            return Err(Error::TooLong(
                "key usage limit reached: a key update is required",
            ));
        }
        let inner_len = chunk.len() + 1 + padding;
        if inner_len > MAX_PLAINTEXT_LEN + 1 {
            return Err(Error::TooLong("inner plaintext exceeds 2^14 + 1"));
        }
        let aead = k.aead.get();
        let total = inner_len + aead.tag_len();
        let len = u16::try_from(total).map_err(|_| Error::TooLong("record"))?;
        let start = out.len();
        put_tls_header(out, ContentType::ApplicationData, TLS12_VERSION, len);
        let mut header = [0u8; TLS_HEADER_LEN];
        header.copy_from_slice(&out[start..]);
        out.extend_from_slice(chunk);
        out.push(ct.to_u8());
        out.resize(start + TLS_HEADER_LEN + total, 0);
        let (body, tag) = out[start + TLS_HEADER_LEN..].split_at_mut(inner_len);
        let sealed = aead.seal_detached(&k.nonce(), &header, body, tag);
        if sealed.is_err() {
            out.truncate(start);
            return sealed;
        }
        k.seq += 1;
        Ok(())
    }
}

/// The receiving half of a TLS 1.3 connection.
///
/// Starts in plaintext. After [`Tls13Receiver::install`] every record must be a protected record: a plaintext
/// record of any other type is refused, except the dummy `change_cipher_spec` of the compatibility mode while
/// [`Tls13Receiver::set_compat_ccs_allowed`] says so. Any failure is fatal and sticky.
pub struct Tls13Receiver {
    keys: Option<Keys>,
    failed: Option<Error>,
    compat_ccs: bool,
    policy: RecordVersionPolicy,
    endpoint: Endpoint,
    first_flight: bool,
    legacy_peer: bool,
}

impl core::fmt::Debug for Tls13Receiver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tls13Receiver")
            .field("protected", &self.keys.is_some())
            .field("seq", &self.keys.as_ref().map_or(0, |k| k.seq))
            .finish_non_exhaustive()
    }
}

impl Default for Tls13Receiver {
    fn default() -> Self {
        Self::new()
    }
}

impl Tls13Receiver {
    /// A receiver in the plaintext state; the compatibility `change_cipher_spec` is not yet allowed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: None,
            failed: None,
            compat_ccs: false,
            policy: RecordVersionPolicy::Strict,
            endpoint: Endpoint::Client,
            first_flight: true,
            legacy_peer: false,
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

    /// A client that also offered TLS 1.2 calls this: until the server's first handshake record, a plaintext alert
    /// may be a TLS 1.2 server's and then carries `0x0301` to `0x0303` (see [`crate::record::tls13_version_accepted`]).
    pub fn set_legacy_peer_possible(&mut self, possible: bool) {
        self.legacy_peer = possible;
    }

    /// A server calls this once the first `ClientHello` has been processed: from then on every record must carry
    /// `0x0303` under [`RecordVersionPolicy::Strict`] (a second `ClientHello` after a `HelloRetryRequest` included).
    /// A client's receiver does the same by itself on the first plaintext handshake record. It never goes back.
    pub fn set_version_negotiated(&mut self) {
        self.first_flight = false;
    }

    /// Installs a traffic secret and restarts at sequence number zero.
    ///
    /// The engine calls [`crate::record::HandshakeBuffer::require_aligned`] first: handshake messages must not
    /// span key changes (RFC 9846 section 5.1).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` unless `traffic_secret` is `suite.hash_len()` octets.
    pub fn install(&mut self, suite: Tls13Suite, traffic_secret: &[u8]) -> Result<()> {
        self.keys = Some(Keys::new(suite, traffic_secret)?);
        Ok(())
    }

    /// Ratchets the receiving traffic secret after a `KeyUpdate` message was received (RFC 9846 sections 4.7.3 and
    /// 7.2). The `KeyUpdate` was in a record under the old key, so no record under the new key is accepted before
    /// it. The engine calls `require_aligned` on its handshake buffer first.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no key is installed.
    pub fn key_update(&mut self) -> Result<()> {
        let k = self
            .keys
            .as_mut()
            .ok_or(Error::Invalid("no traffic key installed"))?;
        k.ratchet()
    }

    /// Moves the expected sequence number forward to `seq`; the receiving twin of
    /// [`Tls13Sender::fast_forward_sequence`], hidden from the documentation for the same reason.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no key is installed or `seq` is below the current sequence number.
    #[doc(hidden)]
    pub fn fast_forward_sequence(&mut self, seq: u64) -> Result<()> {
        let k = self
            .keys
            .as_mut()
            .ok_or(Error::Invalid("no traffic key installed"))?;
        if seq < k.seq {
            return Err(Error::Invalid("sequence number cannot move backwards"));
        }
        k.seq = seq;
        Ok(())
    }

    /// Allows (or stops allowing) the dummy `change_cipher_spec` record, which RFC 9846 section 5 says to drop
    /// at any time after the first `ClientHello` and before the peer's `Finished`. The engine sets it after it
    /// has sent or received the first `ClientHello` and clears it when the peer's `Finished` is processed.
    pub fn set_compat_ccs_allowed(&mut self, allowed: bool) {
        self.compat_ccs = allowed;
    }

    /// True once keys are installed.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.keys.is_some()
    }

    /// The sequence number the next record is expected to have (zero in the plaintext state).
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        self.keys.as_ref().map_or(0, |k| k.seq)
    }

    /// Reads one record from the start of `input`, returning `(Some(record), consumed)`, or `(None, consumed)` for
    /// a dropped compatibility `change_cipher_spec`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`]: less than one record is present; keep `input`, append, call again. Otherwise fatal:
    /// `Alert(RecordOverflow)` for a ciphertext over 2^14 + 256 (plaintext: 2^14) or an inner plaintext over
    /// 2^14 octets (checked as soon as the header is in, before the body is awaited); `Alert(BadRecordMac)` when
    /// the AEAD fails; `Alert(UnexpectedMessage)` for a plaintext record after keys are installed, plaintext
    /// application data, a `change_cipher_spec` that is not the allowed dummy, a protected `change_cipher_spec`,
    /// an inner plaintext without a content type, an undefined type, or an empty handshake or alert fragment;
    /// `Error::Invalid` when the sequence number is exhausted.
    pub fn read(&mut self, input: &[u8]) -> Result<(Option<Received>, usize)> {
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

    fn read_inner(&mut self, input: &[u8]) -> Result<(Option<Received>, usize)> {
        let h = parse_tls_header(input)?;
        if !tls13_version_accepted(
            self.policy,
            self.endpoint,
            self.first_flight,
            self.legacy_peer,
            h.content_type,
            h.version,
        ) {
            return Err(Error::Alert(Alert::ProtocolVersion));
        }
        let len = usize::from(h.length);
        let limit = if self.keys.is_some() {
            TLS13_MAX_CIPHERTEXT_LEN
        } else {
            MAX_PLAINTEXT_LEN
        };
        if len > limit {
            return Err(Error::Alert(Alert::RecordOverflow));
        }
        let end = TLS_HEADER_LEN + len;
        let fragment = input.get(TLS_HEADER_LEN..end).ok_or(Error::Truncated)?;
        let unexpected = Error::Alert(Alert::UnexpectedMessage);
        if h.content_type == ContentType::ChangeCipherSpec {
            return if self.compat_ccs && fragment == [1] {
                Ok((None, end))
            } else {
                Err(unexpected)
            };
        }
        let Some(k) = &mut self.keys else {
            if h.content_type == ContentType::ApplicationData {
                return Err(unexpected);
            }
            // RFC 9846 section 5.1: no zero-length handshake fragment; an alert record holds exactly one alert.
            if (h.content_type == ContentType::Handshake && fragment.is_empty())
                || (h.content_type == ContentType::Alert && fragment.len() != 2)
            {
                return Err(
                    if h.content_type == ContentType::Alert && !fragment.is_empty() {
                        Error::Alert(Alert::DecodeError)
                    } else {
                        unexpected
                    },
                );
            }
            if self.endpoint == Endpoint::Client && h.content_type == ContentType::Handshake {
                self.first_flight = false;
            }
            return Ok((
                Some(Received {
                    content_type: h.content_type,
                    version: h.version,
                    data: fragment.to_vec(),
                }),
                end,
            ));
        };
        if h.content_type != ContentType::ApplicationData {
            return Err(unexpected);
        }
        if k.seq == u64::MAX {
            return Err(Error::Invalid("sequence number would wrap"));
        }
        let mut buf = fragment.to_vec();
        let n = k
            .aead
            .get()
            .open(&k.nonce(), &input[..TLS_HEADER_LEN], &mut buf)
            .map_err(|_| Error::Alert(Alert::BadRecordMac))?;
        k.seq += 1;
        buf.truncate(n);
        // RFC 9846 section 5.4: the content type is the last non-zero octet of the AEAD output. The scan
        // visits every octet, so its time does not reveal the padding length (docs/notes/secret-flow.md R1).
        let Some(at) = last_nonzero(&buf) else {
            return Err(unexpected);
        };
        let ct = ContentType::from_u8(buf[at]).ok_or(unexpected)?;
        buf.truncate(at);
        if buf.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::Alert(Alert::RecordOverflow));
        }
        if ct == ContentType::ChangeCipherSpec
            || (buf.is_empty() && matches!(ct, ContentType::Handshake | ContentType::Alert))
        {
            return Err(unexpected);
        }
        if ct == ContentType::Alert && buf.len() != 2 {
            return Err(Error::Alert(Alert::DecodeError));
        }
        Ok((
            Some(Received {
                content_type: ct,
                version: h.version,
                data: buf,
            }),
            end,
        ))
    }
}

/// The index of the last non-zero octet of `buf`, found by visiting every octet with arithmetic only: each
/// octet contributes `(index + 1)` when it is non-zero and `0` otherwise, and the answer is the maximum. No
/// branch and no address depends on an octet, so the time depends on `buf.len()` only, not on where the padding
/// starts; the loop is also vectorisable, which a per-octet mask behind `black_box` is not. The one branch is on
/// whether any non-zero octet exists, which is a protocol violation by the (authenticated) sender. `buf` is at
/// most 2^14 + 1 octets here, so `index + 1` fits a `u32`.
fn last_nonzero(buf: &[u8]) -> Option<usize> {
    let mut best = 0u32;
    for (i, &b) in (1u32..).zip(buf) {
        // 1 when `b != 0`: adding 255 carries into bit 8 exactly then.
        let nonzero = (u32::from(b) + 255) >> 8;
        best = best.max(i * nonzero);
    }
    best.checked_sub(1).map(|at| at as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_nonzero_agrees_with_rposition() {
        let cases: [&[u8]; 8] = [
            &[],
            &[0],
            &[0, 0, 0],
            &[23],
            &[1, 0, 0, 0],
            &[0, 0, 5, 0],
            &[7, 0, 9],
            &[0, 255, 0, 255],
        ];
        for c in cases {
            assert_eq!(last_nonzero(c), c.iter().rposition(|&b| b != 0), "{c:?}");
        }
        let mut long = alloc::vec![0u8; 16_641];
        assert_eq!(last_nonzero(&long), None);
        for at in [0usize, 1, 255, 256, 16_384, 16_640] {
            long[at] = 22;
            assert_eq!(last_nonzero(&long), Some(at));
            long[at] = 0;
        }
    }

    #[test]
    fn key_usage_limits_and_key_update_signal() {
        for (suite, hard) in [
            (Tls13Suite::Aes128GcmSha256, AES_GCM_RECORD_LIMIT),
            (Tls13Suite::Aes256GcmSha384, AES_GCM_RECORD_LIMIT),
            (Tls13Suite::ChaCha20Poly1305Sha256, u64::MAX),
        ] {
            let secret = alloc::vec![9u8; suite.hash_len()];
            let mut tx = Tls13Sender::new();
            tx.install(suite, &secret).unwrap();
            let seq = |tx: &mut Tls13Sender, v: u64| tx.keys.as_mut().unwrap().seq = v;
            seq(&mut tx, hard - KEY_UPDATE_MARGIN - 1);
            assert!(!tx.needs_key_update(), "{suite:?}");
            seq(&mut tx, hard - KEY_UPDATE_MARGIN);
            assert!(tx.needs_key_update(), "{suite:?}");
            // Between the signal and the limit records still go out (the KeyUpdate itself is one).
            let mut out = Vec::new();
            seq(&mut tx, hard - 1);
            tx.write(ContentType::Handshake, &[24, 0, 0, 1, 0], &mut out)
                .unwrap();
            assert_eq!(tx.next_sequence(), hard);
            // At the limit nothing is protected any more, and nothing is appended.
            let n = out.len();
            assert!(matches!(
                tx.write(ContentType::ApplicationData, b"x", &mut out),
                Err(Error::TooLong(_))
            ));
            assert_eq!(out.len(), n);
            // A key update gives a fresh key.
            tx.key_update().unwrap();
            assert!(!tx.needs_key_update());
            tx.write(ContentType::ApplicationData, b"x", &mut out)
                .unwrap();
        }
    }

    #[test]
    fn max_generation_is_2_pow_48_minus_1() {
        // The constant itself, against a literal (RFC 9846 section 7.2 allows 2^48-1 updates): the test below
        // reads the constant, so it cannot tell `(1 << 48) - 2` or `1 << 48` from the right value.
        assert_eq!(MAX_GENERATION, 281_474_976_710_655);
        let mut tx = Tls13Sender::new();
        tx.install(Tls13Suite::Aes128GcmSha256, &[1; 32]).unwrap();
        tx.keys.as_mut().unwrap().generation = 281_474_976_710_654;
        tx.key_update().unwrap();
        assert_eq!(tx.generation(), 281_474_976_710_655);
        assert!(matches!(tx.key_update(), Err(Error::TooLong(_))));
        assert_eq!(tx.generation(), 281_474_976_710_655);
    }

    #[test]
    fn the_usage_limit_and_the_margin_are_the_published_figures() {
        // Literals, not the constants (the test above reads the constants): 2^24.5 records of RFC 9846 section
        // 5.5 and the margin of 1024.
        assert_eq!(AES_GCM_RECORD_LIMIT, 23_726_566);
        assert_eq!(KEY_UPDATE_MARGIN, 1024);
        let mut tx = Tls13Sender::new();
        tx.install(Tls13Suite::Aes128GcmSha256, &[9; 32]).unwrap();
        tx.fast_forward_sequence(23_726_566 - 1024 - 1).unwrap();
        assert!(!tx.needs_key_update());
        tx.fast_forward_sequence(23_726_566 - 1024).unwrap();
        assert!(tx.needs_key_update());
        assert!(tx.fast_forward_sequence(5).is_err(), "never backwards");
    }

    #[test]
    fn the_receiver_does_not_enforce_the_limits() {
        // RFC 9846 section 5.5: receivers SHOULD NOT enforce the usage limit; the sequence number is only
        // refused when it would wrap.
        let secret = [3u8; 32];
        let mut tx = Tls13Sender::new();
        tx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
        let mut rx = Tls13Receiver::new();
        rx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
        let at = AES_GCM_RECORD_LIMIT + 10;
        rx.keys.as_mut().unwrap().seq = at;
        // The sender refuses to get there, so build the record with the limit lifted by hand.
        tx.keys.as_mut().unwrap().seq = AES_GCM_RECORD_LIMIT - 1;
        let mut wire = Vec::new();
        tx.write(ContentType::ApplicationData, b"x", &mut wire)
            .unwrap();
        rx.keys.as_mut().unwrap().seq = AES_GCM_RECORD_LIMIT - 1;
        assert!(rx.read(&wire).unwrap().0.is_some());
        assert_eq!(
            rx.next_sequence(),
            AES_GCM_RECORD_LIMIT,
            "the receiver goes on past the limit"
        );
        let mut rx = Tls13Receiver::new();
        rx.install(Tls13Suite::Aes128GcmSha256, &secret).unwrap();
        rx.keys.as_mut().unwrap().seq = u64::MAX;
        assert!(matches!(rx.read(&wire), Err(Error::Invalid(_))));
    }

    #[test]
    fn at_most_2_pow_48_minus_1_key_updates_are_sent() {
        let mut tx = Tls13Sender::new();
        tx.install(Tls13Suite::Aes128GcmSha256, &[1; 32]).unwrap();
        tx.keys.as_mut().unwrap().generation = MAX_GENERATION - 1;
        tx.key_update().unwrap();
        assert_eq!(tx.generation(), MAX_GENERATION);
        assert!(matches!(tx.key_update(), Err(Error::TooLong(_))));
        // The receiver does not enforce it.
        let mut rx = Tls13Receiver::new();
        rx.install(Tls13Suite::Aes128GcmSha256, &[1; 32]).unwrap();
        rx.keys.as_mut().unwrap().generation = MAX_GENERATION;
        rx.key_update().unwrap();
    }
}
