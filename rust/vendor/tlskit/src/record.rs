//! The record layer: TLS 1.2, TLS 1.3 and DTLS 1.2 record framing, record protection and handshake reassembly.
//!
//! Sans-I/O. Every function takes octets and returns octets; nothing reads a socket, a clock or a random source. A
//! connection holds one **sending half** and one **receiving half**, each with its own keys and sequence number
//! (and, for DTLS, epoch), so the two directions can be re-keyed independently.
//!
//! | Protocol | Sending half | Receiving half | Suites |
//! |---|---|---|---|
//! | TLS 1.2 | [`Tls12Sender`] | [`Tls12Receiver`] | [`Tls12Suite`], [`Tls12WriteKeys`] |
//! | TLS 1.3 | [`Tls13Sender`] | [`Tls13Receiver`] | [`Tls13Suite`] |
//! | DTLS 1.2 | [`DtlsSender`] | [`DtlsReceiver`] | [`Tls12Suite`], [`Tls12WriteKeys`] |
//!
//! `docs/notes/record.md` ("API for the handshake engines") is the contract the engines code against; this module
//! documentation is its summary.
//!
//! # What is implemented, by section
//!
//! - TLS 1.2 fragmentation (RFC 5246 section 6.2.1), AEAD records with the AES-GCM explicit nonce (RFC 5288
//!   section 3) and the ChaCha20-Poly1305 implicit nonce (RFC 7905 section 2), and CBC with HMAC, MAC-then-encrypt with
//!   an explicit IV (RFC 5246 sections 6.2.3.2 and 6.2.3.3). TLS compression is not implemented and is never
//!   negotiated, so `TLSCompressed.fragment` is the plaintext.
//! - TLS 1.3 records (RFC 9846 sections 5.1 to 5.5), traffic key derivation (section 7.3) and the key update ratchet
//!   (sections 4.7.3 and 7.2).
//! - DTLS 1.2 records (RFC 6347 section 4.1): epoch and 48-bit sequence number, the anti-replay window
//!   (section 4.1.2.6), silent discard of invalid records (section 4.1.2.7) and the mapping to datagrams
//!   (section 4.1.1). RFC 6347 is obsolete by RFC 9147, which specifies DTLS 1.3 only, so no current text restates
//!   DTLS 1.2.
//!
//! # What is refused
//!
//! TLS compression, stream ciphers, `CCM` suites, and the TLS 1.3 server-side skip of undecryptable early data
//! records (an open row in `ROADMAP.md`).
//!
//! # Errors
//!
//! Every failure of a TLS receiving half is an [`Error`]; the ones the engine must turn into a fatal alert carry the
//! alert (`Error::Alert(..)`). A receiving half that has failed once returns the same error for every later call, so
//! an engine that ignores an error cannot read on. [`Error::Truncated`] is the only error that is not sticky: it
//! means the input holds less than one whole record, the caller keeps the unconsumed octets and appends more.
//! A DTLS receiving half never fails a datagram; it discards invalid records and says so in its result.

use alloc::vec::Vec;

use crate::error::{Alert, Error, Result};

pub use crate::record_dtls::{
    DatagramOutput, DiscardReason, DtlsHeader, DtlsReceived, DtlsReceiver, DtlsRecords, DtlsSender,
    ReplayCheck, ReplayWindow, parse_dtls_header, split_datagram,
};
pub use crate::record_tls12::{
    MacAlg, Tls12KeyBlock, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12Suite, Tls12WriteKeys,
};
pub use crate::record_tls13::{Tls13Receiver, Tls13Sender, Tls13Suite};

/// The largest TLS or DTLS plaintext fragment, 2^14 octets (RFC 9846 section 5.1; RFC 5246 section 6.2.1).
pub const MAX_PLAINTEXT_LEN: usize = 1 << 14;
/// The largest TLS 1.2 ciphertext fragment, 2^14 + 2048 octets (RFC 5246 section 6.2.3).
pub const TLS12_MAX_CIPHERTEXT_LEN: usize = (1 << 14) + 2048;
/// The largest TLS 1.3 ciphertext fragment, 2^14 + 256 octets (RFC 9846 section 5.2).
pub const TLS13_MAX_CIPHERTEXT_LEN: usize = (1 << 14) + 256;
/// The length of a TLS record header.
pub const TLS_HEADER_LEN: usize = 5;
/// The length of a DTLS 1.2 record header (RFC 6347 section 4.1).
pub const DTLS_HEADER_LEN: usize = 13;
/// The TLS 1.2 record version, `{3, 3}`, also the TLS 1.3 `legacy_record_version` of protected records.
pub const TLS12_VERSION: u16 = 0x0303;
/// The DTLS 1.2 record version, `{254, 253}` (RFC 6347 section 4.1).
pub const DTLS12_VERSION: u16 = 0xFEFD;

/// The record content types of RFC 9846 section 5.1 and RFC 5246 section 6.2.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    /// `change_cipher_spec` (20).
    ChangeCipherSpec,
    /// `alert` (21).
    Alert,
    /// `handshake` (22).
    Handshake,
    /// `application_data` (23).
    ApplicationData,
}

impl ContentType {
    /// The content type for a wire octet, or `None` for a value this crate does not define.
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            20 => Some(Self::ChangeCipherSpec),
            21 => Some(Self::Alert),
            22 => Some(Self::Handshake),
            23 => Some(Self::ApplicationData),
            _ => None,
        }
    }

    /// The wire octet.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::ChangeCipherSpec => 20,
            Self::Alert => 21,
            Self::Handshake => 22,
            Self::ApplicationData => 23,
        }
    }
}

/// How strictly a receiving half checks the version field of a record header.
///
/// Two layers. The **always-checked** layer does not depend on the policy: the major version octet must be 3 (TLS) or
/// 254 (DTLS), the content type must be defined, the length must be within the limit, and the semantic rules
/// (no zero-length handshake fragment, an alert record holds exactly one two-octet alert in TLS 1.3, no application
/// data before keys). The **version** layer is the policy: [`RecordVersionPolicy::Strict`] (the default) accepts
/// exactly the minor values the RFCs allow in the connection state the engine reported; [`RecordVersionPolicy::Lenient`]
/// ignores the minor octet, the behaviour before this policy existed and the literal reading of RFC 9846 section 5.1
/// ("MUST be ignored for all purposes"). `docs/notes/record-version.md` has the accepted sets and the reasoning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecordVersionPolicy {
    /// Accept only the version values the specifications allow in the current state.
    #[default]
    Strict,
    /// Accept any minor version (TLS) or either DTLS version, as long as the major octet is right.
    Lenient,
}

/// Which side of the connection a receiving half belongs to. The first records a client reads (the server's flight)
/// and the first records a server reads (the `ClientHello`) are allowed different version values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// The receiver reads what a server sent.
    Client,
    /// The receiver reads what a client sent.
    Server,
}

/// The record version values a TLS 1.2 receiver accepts under `policy`, as a predicate (major 3 is checked first and
/// always). `negotiated` is false until the engine has processed the `ServerHello` (client) or the `ClientHello`
/// (server).
///
/// Strict: a client before the `ServerHello` accepts `0x0301` to `0x0303` (a server echoes or lowers the version,
/// RFC 9846 appendix E: SHOULD use the negotiated version from the `ServerHello` on; RFC 5246 section 6.2.1 says
/// `{3,3}`); a server before the `ClientHello` is complete accepts any `{3,XX}` (RFC 5246 appendix E.1: MUST);
/// afterwards exactly `0x0303`.
#[must_use]
pub const fn tls12_version_accepted(
    policy: RecordVersionPolicy,
    endpoint: Endpoint,
    negotiated: bool,
    version: u16,
) -> bool {
    if version >> 8 != 3 {
        return false;
    }
    match policy {
        RecordVersionPolicy::Lenient => true,
        RecordVersionPolicy::Strict => {
            if negotiated {
                version == TLS12_VERSION
            } else {
                match endpoint {
                    Endpoint::Server => true,
                    Endpoint::Client => version >= 0x0301 && version <= TLS12_VERSION,
                }
            }
        }
    }
}

/// The record version values a TLS 1.3 receiver accepts under `policy`, as a predicate (major 3 is checked first and
/// always). `first_flight` is true until the first `ClientHello` has been processed (server) or the first handshake
/// record was read (client). `legacy_peer` says the client also offered TLS 1.2, so a plaintext alert before the
/// `ServerHello` may come from a TLS 1.2 server and carry `0x0301` to `0x0303`.
///
/// Strict: a server in its first flight accepts `0x0301` and `0x0303` (RFC 9846 section 5.1: an initial
/// `ClientHello` MAY use `0x0301`); every other record must be exactly `0x0303` (section 5.1: MUST be `0x0303` for
/// everything but the initial `ClientHello`; section 5.2: always `0x0303` on a protected record).
#[must_use]
pub const fn tls13_version_accepted(
    policy: RecordVersionPolicy,
    endpoint: Endpoint,
    first_flight: bool,
    legacy_peer: bool,
    content_type: ContentType,
    version: u16,
) -> bool {
    if version >> 8 != 3 {
        return false;
    }
    match policy {
        RecordVersionPolicy::Lenient => true,
        RecordVersionPolicy::Strict => {
            if version == TLS12_VERSION {
                return true;
            }
            if !first_flight {
                return false;
            }
            match endpoint {
                Endpoint::Server => version == 0x0301,
                Endpoint::Client => {
                    legacy_peer
                        && matches!(content_type, ContentType::Alert)
                        && version >= 0x0301
                        && version <= 0x0302
                }
            }
        }
    }
}

/// The record version values a DTLS 1.2 receiver accepts under `policy` (the major octet 254 is checked first and
/// always). Strict: epoch 0 accepts `{254,255}` (DTLS 1.0, which RFC 6347 section 4.2.1 has servers use in the
/// `HelloVerifyRequest` and a DTLS 1.0 client use in its `ClientHello`) and `{254,253}` until the engine calls
/// [`DtlsReceiver::set_version_negotiated`]; a protected epoch (and epoch 0 after that call) accepts exactly
/// `{254,253}`.
#[must_use]
pub const fn dtls_version_accepted(
    policy: RecordVersionPolicy,
    epoch: u16,
    negotiated: bool,
    version: u16,
) -> bool {
    if version >> 8 != 0xFE {
        return false;
    }
    match policy {
        RecordVersionPolicy::Lenient => true,
        RecordVersionPolicy::Strict => {
            version == DTLS12_VERSION || (epoch == 0 && !negotiated && version == 0xFEFF)
        }
    }
}

/// A source of random octets, supplied by the caller. Only the TLS 1.2 CBC record needs one (the explicit IV must
/// be unpredictable, RFC 5246 section 6.2.3.2); a closure `FnMut(&mut [u8])` implements it.
pub trait Entropy {
    /// Fills `out` with unpredictable octets.
    fn fill(&mut self, out: &mut [u8]);
}

impl<F: FnMut(&mut [u8])> Entropy for F {
    fn fill(&mut self, out: &mut [u8]) {
        self(out);
    }
}

/// A record handed up by a TLS receiving half: the real content type (for TLS 1.3 the inner one), the version
/// field as received (TLS 1.3: `legacy_record_version`, to be ignored) and the plaintext fragment.
#[derive(Clone, PartialEq, Eq)]
pub struct Received {
    /// The content type of the record.
    pub content_type: ContentType,
    /// The record version field as received.
    pub version: u16,
    /// The plaintext fragment. Zero-length only for application data (TLS 1.3) or when the peer sent such a
    /// record (TLS 1.2 plaintext, which the engine may reject).
    pub data: Vec<u8>,
}

impl core::fmt::Debug for Received {
    /// The plaintext is application data or a decrypted handshake message: only its length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Received")
            .field("content_type", &self.content_type)
            .field("version", &self.version)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// A parsed TLS record header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    /// The (outer) content type.
    pub content_type: ContentType,
    /// The version field as received.
    pub version: u16,
    /// The length of the fragment that follows.
    pub length: u16,
}

/// Parses the 5-octet TLS record header at the start of `buf`.
///
/// # Errors
///
/// [`Error::Truncated`] when fewer than 5 octets are present (the caller keeps `buf` and waits for more);
/// `Error::Alert(UnexpectedMessage)` for an undefined content type and `Error::Alert(ProtocolVersion)` when the
/// major version octet is not 3. Which alert RFC 5246 wants for these is unverified (not read).
pub fn parse_tls_header(buf: &[u8]) -> Result<RecordHeader> {
    let Some(h) = buf.first_chunk::<TLS_HEADER_LEN>() else {
        return Err(Error::Truncated);
    };
    let content_type = ContentType::from_u8(h[0]).ok_or(Error::Alert(Alert::UnexpectedMessage))?;
    if h[1] != 3 {
        return Err(Error::Alert(Alert::ProtocolVersion));
    }
    Ok(RecordHeader {
        content_type,
        version: u16::from_be_bytes([h[1], h[2]]),
        length: u16::from_be_bytes([h[3], h[4]]),
    })
}

/// Appends a TLS record header.
pub(crate) fn put_tls_header(out: &mut Vec<u8>, ct: ContentType, version: u16, len: u16) {
    out.push(ct.to_u8());
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
}

/// The default cap on one buffered handshake message, header included: 2^18 octets.
pub const DEFAULT_HANDSHAKE_LIMIT: usize = 1 << 18;

/// One handshake message cut out of the record stream.
#[derive(Clone, PartialEq, Eq)]
pub struct HandshakeMessage {
    /// The `HandshakeType` octet.
    pub msg_type: u8,
    /// The whole encoding: type, 24-bit length and body. This is what the transcript hash covers.
    pub encoded: Vec<u8>,
}

impl core::fmt::Debug for HandshakeMessage {
    /// A decrypted message may be a TLS 1.3 `NewSessionTicket`: only the type and the length are shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandshakeMessage")
            .field("msg_type", &self.msg_type)
            .field("encoded_len", &self.encoded.len())
            .finish_non_exhaustive()
    }
}

impl HandshakeMessage {
    /// The body, after the 4-octet header.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.encoded[4..]
    }
}

/// Reassembly of TLS handshake messages from record fragments: a message may be split over several records and
/// several messages may share one record (RFC 5246 section 6.2.1; RFC 9846 section 5.1).
///
/// Push the plaintext of every `Handshake` record, then call [`HandshakeBuffer::next_message`] until it returns
/// `None`. The buffer is capped (see [`HandshakeBuffer::with_limit`]) so a peer cannot make it grow without bound.
/// TLS only: DTLS handshake messages carry their own fragment offsets and are reassembled by the DTLS engine.
#[derive(Clone)]
pub struct HandshakeBuffer {
    buf: Vec<u8>,
    limit: usize,
}

impl core::fmt::Debug for HandshakeBuffer {
    /// The buffer holds decrypted handshake records: only the lengths are shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HandshakeBuffer")
            .field("buffered", &self.buf.len())
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl Default for HandshakeBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakeBuffer {
    /// An empty buffer with the [`DEFAULT_HANDSHAKE_LIMIT`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            limit: DEFAULT_HANDSHAKE_LIMIT,
        }
    }

    /// An empty buffer that accepts messages of at most `limit` octets, header included (at least 4).
    #[must_use]
    pub fn with_limit(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit: limit.max(4),
        }
    }

    /// Appends the fragment of a handshake record.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the buffered octets would exceed the limit, or when the length the buffered header
    /// announces exceeds it (so an oversize message is refused at its first record, not after it has been
    /// buffered).
    pub fn push(&mut self, fragment: &[u8]) -> Result<()> {
        if self.buf.len().saturating_add(fragment.len()) > self.limit {
            return Err(Error::TooLong("handshake data exceeds the buffer limit"));
        }
        self.buf.extend_from_slice(fragment);
        match self.announced_len() {
            Some(len) if len > self.limit => {
                Err(Error::TooLong("handshake message exceeds the buffer limit"))
            }
            _ => Ok(()),
        }
    }

    fn announced_len(&self) -> Option<usize> {
        let h = self.buf.first_chunk::<4>()?;
        Some(4 + ((usize::from(h[1]) << 16) | (usize::from(h[2]) << 8) | usize::from(h[3])))
    }

    /// Removes and returns the next complete message, or `None` when more octets are needed.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the next message is longer than the limit.
    pub fn next_message(&mut self) -> Result<Option<HandshakeMessage>> {
        let Some(len) = self.announced_len() else {
            return Ok(None);
        };
        if len > self.limit {
            return Err(Error::TooLong("handshake message exceeds the buffer limit"));
        }
        if self.buf.len() < len {
            return Ok(None);
        }
        let rest = self.buf.split_off(len);
        let encoded = core::mem::replace(&mut self.buf, rest);
        Ok(Some(HandshakeMessage {
            msg_type: encoded[0],
            encoded,
        }))
    }

    /// True when no partial message is buffered: the last record ended on a message boundary.
    #[must_use]
    pub fn is_aligned(&self) -> bool {
        self.buf.is_empty()
    }

    /// The number of octets buffered.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Checks that nothing is buffered before a key change.
    ///
    /// Call before installing new read keys or ratcheting them: handshake messages must not span key changes and
    /// the messages before one must end on a record boundary (RFC 9846 section 5.1).
    ///
    /// # Errors
    ///
    /// `Error::Alert(UnexpectedMessage)` when a partial message is buffered.
    pub fn require_aligned(&self) -> Result<()> {
        if self.is_aligned() {
            Ok(())
        } else {
            Err(Error::Alert(Alert::UnexpectedMessage))
        }
    }

    /// Checks that a record of type `ct` does not interrupt a split handshake message (RFC 9846 section 5.1: no other
    /// record type between the records of one message). Call it for every record that is not a handshake record.
    ///
    /// # Errors
    ///
    /// `Error::Alert(UnexpectedMessage)` when a partial message is buffered and `ct` is not `Handshake`.
    pub fn reject_interleaving(&self, ct: ContentType) -> Result<()> {
        if ct != ContentType::Handshake && !self.is_aligned() {
            Err(Error::Alert(Alert::UnexpectedMessage))
        } else {
            Ok(())
        }
    }
}
