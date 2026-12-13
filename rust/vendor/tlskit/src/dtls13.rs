//! DTLS 1.3 record layer (RFC 9147 section 4, with section 6.1 for the epoch values, section 8 for the epoch limit and
//! RFC 9846 sections 5.2 to 5.5 for the protection it shares with TLS 1.3): the `DTLSPlaintext` record, the
//! `DTLSCiphertext` record with its unified header, demultiplexing by the first octet, the 64-bit epoch and sequence
//! number and their reconstruction from the few bits on the wire, record number encryption, AEAD protection with the
//! unified header as additional data, one anti-replay window per epoch, and the AEAD usage and forgery limits.
//!
//! Sans-I/O: [`Dtls13Sender`] appends records to a [`Datagram`], [`Dtls13Receiver::open_datagram`] takes the octets of
//! one datagram. The caller supplies traffic secrets (the handshake of a later row derives them) and the epoch
//! numbers; nothing here reads a clock, a socket or a source of randomness.
//!
//! What a receiver does with a bad record: it discards it and says why in [`Datagram13Output::discarded`]. It never
//! produces an alert (RFC 9147 section 4.5.2: invalid records SHOULD be silently discarded, any alert MUST be fatal and
//! is NOT RECOMMENDED over UDP), and nothing it discards moves a replay window. The one exception is the count of
//! records that fail authentication under a key (section 4.5.3): past the limit the receiver sets
//! [`Datagram13Output::close_required`] and stops opening records.
//!
//! The key material is derived in the private module `dtls13_keys` with the `dtls13` label prefix.
//!
//! Not here: handshake messages, ACK, retransmission, `KeyUpdate`, Connection ID negotiation (the `connection_id` field
//! of the header is carried when [`Dtls13Sender::set_connection_id`] and [`Dtls13Receiver::set_connection_id`] are
//! given a value), the cookie exchange and the path MTU.

use alloc::vec;
use alloc::vec::Vec;

use crate::dtls13_keys::{FORGERY_LIMIT, KEY_UPDATE_MARGIN, Protection, last_nonzero, send_limit};
use crate::error::{Error, Result};
use crate::record::{
    MAX_PLAINTEXT_LEN, ReplayCheck, ReplayWindow, TLS13_MAX_CIPHERTEXT_LEN, Tls13Suite,
};

/// The largest 48-bit sequence number of a `DTLSPlaintext` record (RFC 9147 section 4 paragraph 2, item 3).
pub const MAX_PLAINTEXT_SEQUENCE: u64 = (1 << 48) - 1;
/// The largest epoch a sender uses (RFC 9147 section 8 paragraph 6: sending implementations MUST NOT allow the epoch to
/// exceed 2^48-1). A receiver does not enforce it.
pub const MAX_SENDER_EPOCH: u64 = (1 << 48) - 1;
/// `legacy_record_version` {254, 253} (RFC 9147 section 4 paragraph 6).
pub const LEGACY_RECORD_VERSION: u16 = 0xFEFD;
/// The other value an initial `ClientHello` may carry, {254, 255} (RFC 9147 section 4 paragraph 6).
pub const LEGACY_CLIENT_HELLO_VERSION: u16 = 0xFEFF;
/// The length of a `DTLSPlaintext` header: type, version, epoch, sequence number, length.
pub const PLAINTEXT_HEADER_LEN: usize = 13;
/// The shortest `encrypted_record` that record number encryption can sample (RFC 9147 section 4.2.3 paragraph 10).
pub const MIN_CIPHERTEXT_LEN: usize = 16;
/// The default size of the replay window of each epoch.
pub const DEFAULT_WINDOW_SIZE: usize = 64;

/// The fixed bits `001` of the first octet of a unified header (RFC 9147 section 4 paragraph 8).
const FIXED_BITS: u8 = 0x20;
const C_BIT: u8 = 0x10;
const S_BIT: u8 = 0x08;
const L_BIT: u8 = 0x04;
const E_BITS: u8 = 0x03;

/// The content types of DTLS 1.3 records, outer for a plaintext record and inner (`DTLSInnerPlaintext.type`) for a
/// protected one (RFC 9147 section 4.1, Figure 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType13 {
    /// `alert` (21).
    Alert,
    /// `handshake` (22).
    Handshake,
    /// `application_data` (23), protected records only.
    ApplicationData,
    /// `ack` (26).
    Ack,
}

impl ContentType13 {
    /// The content type for a wire octet, or `None` (20, 24 and 25 belong to earlier DTLS versions or other
    /// protocols and are not DTLS 1.3 content types here).
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            21 => Some(Self::Alert),
            22 => Some(Self::Handshake),
            23 => Some(Self::ApplicationData),
            26 => Some(Self::Ack),
            _ => None,
        }
    }

    /// The wire octet.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Alert => 21,
            Self::Handshake => 22,
            Self::ApplicationData => 23,
            Self::Ack => 26,
        }
    }
}

/// What the first octet of a record says it is (RFC 9147 section 4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstOctet {
    /// 21, 22 or 26: a `DTLSPlaintext` record of that type. The RFC says MUST interpret it so.
    Plaintext(ContentType13),
    /// `001xxxxx` and not one of the plaintext types: a `DTLSCiphertext` record.
    Ciphertext,
    /// 20, 23, 24 or 25: a record of DTLS before 1.3 (Figure 5). The RFC rejects it like any other value; the variant
    /// only lets a caller that multiplexes DTLS 1.2 and 1.3 on one port tell the two apart.
    Legacy(u8),
    /// Anything else: rejected as if it had failed deprotection.
    Reject,
}

/// Demultiplexes a record by its first octet (RFC 9147 section 4.1, with erratum 8100 naming ack(26) as allocated).
#[must_use]
pub const fn classify_first_octet(first: u8) -> FirstOctet {
    match first {
        21 => FirstOctet::Plaintext(ContentType13::Alert),
        22 => FirstOctet::Plaintext(ContentType13::Handshake),
        26 => FirstOctet::Plaintext(ContentType13::Ack),
        20 | 23..=25 => FirstOctet::Legacy(first),
        b if b & 0xE0 == FIXED_BITS => FirstOctet::Ciphertext,
        _ => FirstOctet::Reject,
    }
}

/// A parsed `DTLSPlaintext` record (RFC 9147 section 4, Figure 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaintextRecord<'a> {
    /// The content type (alert, handshake or ack).
    pub content_type: ContentType13,
    /// `legacy_record_version` as received. It MUST be ignored for all purposes, so nothing here checks it.
    pub legacy_version: u16,
    /// The epoch field, which is 0 in a `DTLSPlaintext`.
    pub epoch: u16,
    /// The 48-bit sequence number.
    pub sequence: u64,
    /// The fragment.
    pub fragment: &'a [u8],
}

/// A parsed `DTLSCiphertext` record: the unified header (RFC 9147 section 4, Figure 3) and the still protected body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CiphertextRecord<'a> {
    /// The first octet of the header as received.
    pub first_octet: u8,
    /// The two low bits of the epoch.
    pub epoch_bits: u8,
    /// The connection ID, when the C bit is set.
    pub connection_id: Option<&'a [u8]>,
    /// Whether the sequence number is 16 bits (S bit set) or 8 bits.
    pub sequence_16: bool,
    /// The sequence number octets as received, which are encrypted (one or two).
    pub encrypted_sequence: &'a [u8],
    /// The length field, when the L bit is set.
    pub length_field: Option<u16>,
    /// The `encrypted_record`: `length_field` octets, or the rest of the datagram when the L bit is clear.
    pub body: &'a [u8],
}

/// One record of a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record13<'a> {
    /// A `DTLSPlaintext` record.
    Plaintext(PlaintextRecord<'a>),
    /// A `DTLSCiphertext` record.
    Ciphertext(CiphertextRecord<'a>),
}

/// Parses the record at the start of `buf` and returns it with the number of octets it takes. `cid_len` is the length
/// of the connection ID negotiated for this direction (0 when none): a unified header with the C bit set while none
/// is negotiated, or without it while one is, does not parse (RFC 9147 section 4 paragraph 13, section 9.1).
///
/// # Errors
///
/// [`Error::Truncated`] when the record is cut short; `Error::Invalid` for a first octet that is not a DTLS 1.3 record
/// type, a plaintext record with a non-zero epoch or a fragment over 2^14, or a connection ID mismatch.
pub fn parse_record(buf: &[u8], cid_len: usize) -> Result<(Record13<'_>, usize)> {
    let first = *buf.first().ok_or(Error::Truncated)?;
    match classify_first_octet(first) {
        FirstOctet::Plaintext(content_type) => {
            let h = buf
                .first_chunk::<PLAINTEXT_HEADER_LEN>()
                .ok_or(Error::Truncated)?;
            let epoch = u16::from_be_bytes([h[3], h[4]]);
            if epoch != 0 {
                return Err(Error::Invalid("plaintext record with a non-zero epoch"));
            }
            let mut seq = [0u8; 8];
            seq[2..].copy_from_slice(&h[5..11]);
            let len = usize::from(u16::from_be_bytes([h[11], h[12]]));
            if len > MAX_PLAINTEXT_LEN {
                return Err(Error::Invalid("plaintext record over 2^14"));
            }
            let end = PLAINTEXT_HEADER_LEN + len;
            let fragment = buf.get(PLAINTEXT_HEADER_LEN..end).ok_or(Error::Truncated)?;
            Ok((
                Record13::Plaintext(PlaintextRecord {
                    content_type,
                    legacy_version: u16::from_be_bytes([h[1], h[2]]),
                    epoch,
                    sequence: u64::from_be_bytes(seq),
                    fragment,
                }),
                end,
            ))
        }
        FirstOctet::Ciphertext => parse_ciphertext(buf, first, cid_len),
        FirstOctet::Legacy(_) | FirstOctet::Reject => {
            Err(Error::Invalid("not a DTLS 1.3 record type"))
        }
    }
}

fn parse_ciphertext(buf: &[u8], first: u8, cid_len: usize) -> Result<(Record13<'_>, usize)> {
    let mut at = 1usize;
    let connection_id = if first & C_BIT != 0 {
        if cid_len == 0 {
            return Err(Error::Invalid("connection id present but none negotiated"));
        }
        let cid = buf.get(at..at + cid_len).ok_or(Error::Truncated)?;
        at += cid_len;
        Some(cid)
    } else {
        if cid_len != 0 {
            return Err(Error::Invalid("connection id negotiated but absent"));
        }
        None
    };
    let sequence_16 = first & S_BIT != 0;
    let seq_len = if sequence_16 { 2 } else { 1 };
    let encrypted_sequence = buf.get(at..at + seq_len).ok_or(Error::Truncated)?;
    at += seq_len;
    let (length_field, end) = if first & L_BIT != 0 {
        let l = buf.get(at..at + 2).ok_or(Error::Truncated)?;
        at += 2;
        let l = u16::from_be_bytes([l[0], l[1]]);
        (Some(l), at + usize::from(l))
    } else {
        (None, buf.len())
    };
    let body = buf.get(at..end).ok_or(Error::Truncated)?;
    Ok((
        Record13::Ciphertext(CiphertextRecord {
            first_octet: first,
            epoch_bits: first & E_BITS,
            connection_id,
            sequence_16,
            encrypted_sequence,
            length_field,
            body,
        }),
        end,
    ))
}

/// The records of one datagram, in order (RFC 9147 section 4.3: encoded consecutively, the first octet of the datagram
/// begins a record, no record spans datagrams; a record without a length field takes the rest). After the first `Err`
/// the iterator ends: the rest of the datagram cannot be framed.
#[derive(Clone, Debug)]
pub struct Dtls13Records<'a> {
    rest: &'a [u8],
    cid_len: usize,
}

impl<'a> Iterator for Dtls13Records<'a> {
    type Item = Result<Record13<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        match parse_record(self.rest, self.cid_len) {
            Ok((r, used)) => {
                self.rest = &self.rest[used..];
                Some(Ok(r))
            }
            Err(e) => {
                self.rest = &[];
                Some(Err(e))
            }
        }
    }
}

/// Splits a datagram into records without deprotecting them; `cid_len` as for [`parse_record`].
#[must_use]
pub const fn split_datagram(datagram: &[u8], cid_len: usize) -> Dtls13Records<'_> {
    Dtls13Records {
        rest: datagram,
        cid_len,
    }
}

/// The epoch for the two low bits on the wire, given the newest epoch the receiver has keys for (RFC 9147 section
/// 4.2.2 paragraph 3): the newest epoch whose low two bits match and that is not above `newest`. `None` when there is
/// none (for example bits 3 while the newest epoch is 2).
#[must_use]
pub const fn reconstruct_epoch(epoch_bits: u8, newest: u64) -> Option<u64> {
    let candidate = (newest & !3) | (epoch_bits & 3) as u64;
    if candidate <= newest {
        Some(candidate)
    } else {
        candidate.checked_sub(4)
    }
}

/// The full sequence number for the low 8 or 16 bits on the wire (RFC 9147 section 4.2.2 paragraph 2): the number with
/// those low bits that is numerically closest to one plus `highest`, the highest successfully deprotected number of the
/// epoch (`None`: nothing yet, so 0). A number exactly half a window away on both sides (the RFC does not say) takes
/// the higher one, as RFC 9000 appendix A.3 does for QUIC. `None` when the result would not fit 64 bits.
#[must_use]
pub fn reconstruct_sequence(wire: u16, sequence_16: bool, highest: Option<u64>) -> Option<u64> {
    let window: u128 = if sequence_16 { 1 << 16 } else { 1 << 8 };
    let half = window / 2;
    let expected: u128 = highest.map_or(0, |h| u128::from(h) + 1);
    let mut candidate = (expected & !(window - 1)) | (u128::from(wire) & (window - 1));
    if candidate + half <= expected {
        candidate += window;
    } else if candidate > expected + half && candidate >= window {
        candidate -= window;
    }
    u64::try_from(candidate).ok()
}

/// How many zero octets of padding a sender must add so that the `encrypted_record` reaches 16 octets (RFC 9147 section
/// 4.2.3 paragraph 10). `inner_len` is the length of `DTLSInnerPlaintext` (content, type, padding so far) and `tag_len`
/// the AEAD tag length: 16 for every suite here, so 0; 8 for `TLS_AES_128_CCM_8_SHA256`, which is not built.
#[must_use]
pub const fn required_padding(inner_len: usize, tag_len: usize) -> usize {
    MIN_CIPHERTEXT_LEN.saturating_sub(inner_len + tag_len)
}

/// Options for one protected record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealOptions {
    /// Send a 16-bit sequence number (S bit set) instead of the low 8 bits. A receiver can rebuild the full number
    /// only while records arrive within half the window of the highest one, which the sender cannot know.
    pub sequence_16: bool,
    /// Clear the L bit: the record takes the rest of the datagram, so nothing may follow it ([`Datagram`] enforces
    /// that).
    pub omit_length: bool,
    /// Zero octets of padding after the content type, at least (more are added when the record would be shorter than
    /// 16 octets).
    pub padding: usize,
}

impl Default for SealOptions {
    fn default() -> Self {
        Self {
            sequence_16: true,
            omit_length: false,
            padding: 0,
        }
    }
}

/// A datagram being built: records are appended consecutively, and after a record without a length field nothing more
/// may be appended (RFC 9147 section 4 paragraph 12 and section 4.3 paragraph 2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Datagram {
    buf: Vec<u8>,
    closed: bool,
}

impl Datagram {
    /// An empty datagram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            closed: false,
        }
    }

    /// The octets so far.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// The number of octets so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether no record was appended.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The octets, consuming the datagram.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    fn open_for_append(&self) -> Result<()> {
        if self.closed {
            Err(Error::Invalid(
                "a record without a length field ends the datagram",
            ))
        } else {
            Ok(())
        }
    }
}

struct TxEpoch {
    epoch: u64,
    /// `None` only in epoch 0, which is plaintext.
    keys: Option<Protection>,
    /// The sequence number of the next record, which is also the number of records protected under the keys.
    seq: u64,
}

/// The sending half of a DTLS 1.3 association.
///
/// It keeps one state per epoch, each with its own keys and sequence number starting at zero (RFC 9147 section 4.2
/// paragraph 1), because a flight is retransmitted with the epoch and keys of the original (section 4.2.1 paragraph 3).
/// Epoch 0 is plaintext and exists from the start; [`Dtls13Sender::install_epoch`] adds the protected epochs, which
/// are not necessarily consecutive (epoch 1 is skipped without early data, RFC 9147 section 6.1).
pub struct Dtls13Sender {
    epochs: Vec<TxEpoch>,
    cid: Vec<u8>,
}

impl core::fmt::Debug for Dtls13Sender {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Dtls13Sender")
            .field("current_epoch", &self.current_epoch())
            .finish_non_exhaustive()
    }
}

impl Default for Dtls13Sender {
    fn default() -> Self {
        Self::new()
    }
}

impl Dtls13Sender {
    /// A sender in epoch 0.
    #[must_use]
    pub fn new() -> Self {
        Self {
            epochs: vec![TxEpoch {
                epoch: 0,
                keys: None,
                seq: 0,
            }],
            cid: Vec::new(),
        }
    }

    /// Sets the connection ID that goes in every unified header from now on (the CID the peer asked to receive;
    /// RFC 9146 is not read, so the 255-octet bound is an assumption). An empty value clears it.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` for more than 255 octets.
    pub fn set_connection_id(&mut self, cid: &[u8]) -> Result<()> {
        if cid.len() > 255 {
            return Err(Error::TooLong("connection id"));
        }
        self.cid = cid.to_vec();
        Ok(())
    }

    /// The newest epoch.
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.epochs.last().map_or(0, |e| e.epoch)
    }

    /// The epoch that [`Dtls13Sender::install_epoch`] would take next.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the newest epoch is already 2^48-1: the epoch never wraps and never passes the limit of
    /// RFC 9147 section 8 paragraph 6; the association has to end (section 4.2.1 paragraph 5, section 6.1 paragraph 5).
    pub fn next_epoch(&self) -> Result<u64> {
        let n = self.current_epoch();
        if n >= MAX_SENDER_EPOCH {
            return Err(Error::TooLong("epoch limit reached: end the association"));
        }
        Ok(n + 1)
    }

    /// Installs the keys of `epoch` from its traffic secret. The sequence number of the epoch starts at zero.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` unless `epoch` is above every installed epoch and `traffic_secret` has the hash length of the
    /// suite; `Error::TooLong` above 2^48-1.
    pub fn install_epoch(
        &mut self,
        epoch: u64,
        suite: Tls13Suite,
        traffic_secret: &[u8],
    ) -> Result<()> {
        if epoch > MAX_SENDER_EPOCH {
            return Err(Error::TooLong("epoch limit reached: end the association"));
        }
        if epoch <= self.current_epoch() {
            return Err(Error::Invalid("epoch must increase"));
        }
        let keys = Protection::new(suite, traffic_secret)?;
        self.epochs.push(TxEpoch {
            epoch,
            keys: Some(keys),
            seq: 0,
        });
        Ok(())
    }

    /// Drops the state of every epoch below `epoch` (the newest epoch is never dropped).
    pub fn retire_epochs_before(&mut self, epoch: u64) {
        let newest = self.current_epoch();
        self.epochs
            .retain(|e| e.epoch >= epoch || e.epoch == newest);
    }

    fn find(&mut self, epoch: u64) -> Result<&mut TxEpoch> {
        self.epochs
            .iter_mut()
            .find(|e| e.epoch == epoch)
            .ok_or(Error::Invalid("no state for the epoch"))
    }

    /// The sequence number the next record of `epoch` gets, which is also the number of records protected under its
    /// keys; `None` for an epoch with no state.
    #[must_use]
    pub fn next_sequence(&self, epoch: u64) -> Option<u64> {
        self.epochs.iter().find(|e| e.epoch == epoch).map(|e| e.seq)
    }

    /// Moves the sequence number of `epoch` forward (never back: that would reuse a nonce). For a caller that restores
    /// state, and for tests that must reach the usage limit without writing 23 million records.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for an unknown epoch or a number below the current one.
    pub fn fast_forward_sequence(&mut self, epoch: u64, seq: u64) -> Result<()> {
        let e = self.find(epoch)?;
        if seq < e.seq {
            return Err(Error::Invalid("the sequence number never moves back"));
        }
        e.seq = seq;
        Ok(())
    }

    /// True when `epoch` is within 1024 records of the usage limit of its AEAD (RFC 9147 section 4.5.3 paragraph 1:
    /// initiate a key update before reaching the limit; the limits are those of RFC 9846 section 5.5). The engine should
    /// send its `KeyUpdate` now; it is itself a record under this epoch.
    #[must_use]
    pub fn needs_key_update(&self, epoch: u64) -> bool {
        self.epochs
            .iter()
            .find(|e| e.epoch == epoch)
            .and_then(|e| e.keys.as_ref().map(|k| (e.seq, send_limit(k.suite()))))
            .is_some_and(|(seq, limit)| seq >= limit - KEY_UPDATE_MARGIN)
    }

    /// Appends one `DTLSPlaintext` record (epoch 0) to `out`.
    ///
    /// `initial_client_hello` allows `legacy_record_version` {254, 255} (RFC 9147 section 4 paragraph 6); every other
    /// record carries {254, 253}. Only alert, handshake and ack records are plaintext.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for application data, an empty alert or handshake fragment, a datagram that ended in a record
    /// without a length, or epoch 0 retired; `Error::TooLong` for a fragment over 2^14 or when the 48-bit sequence
    /// number is used up (a plaintext record is never sent with a number above 2^48-1).
    pub fn write_plaintext(
        &mut self,
        content_type: ContentType13,
        data: &[u8],
        initial_client_hello: bool,
        out: &mut Datagram,
    ) -> Result<()> {
        out.open_for_append()?;
        if content_type == ContentType13::ApplicationData {
            return Err(Error::Invalid("application data is never plaintext"));
        }
        if data.is_empty() && content_type != ContentType13::Ack {
            return Err(Error::Invalid("empty handshake or alert fragment"));
        }
        let len = u16::try_from(data.len())
            .ok()
            .filter(|&l| usize::from(l) <= MAX_PLAINTEXT_LEN)
            .ok_or(Error::TooLong("record"))?;
        let e = self.find(0)?;
        if e.seq > MAX_PLAINTEXT_SEQUENCE {
            return Err(Error::TooLong("plaintext sequence number used up"));
        }
        let version = if initial_client_hello {
            LEGACY_CLIENT_HELLO_VERSION
        } else {
            LEGACY_RECORD_VERSION
        };
        out.buf.push(content_type.to_u8());
        out.buf.extend_from_slice(&version.to_be_bytes());
        out.buf.extend_from_slice(&0u16.to_be_bytes());
        out.buf.extend_from_slice(&e.seq.to_be_bytes()[2..]);
        out.buf.extend_from_slice(&len.to_be_bytes());
        out.buf.extend_from_slice(data);
        e.seq += 1;
        Ok(())
    }

    /// Appends one protected record of `epoch` to `out`: the `DTLSInnerPlaintext` (content, type, zero padding) sealed
    /// with the AEAD under the nonce of the record's sequence number and the unified header as additional data, then
    /// the sequence number encrypted (RFC 9147 sections 4 and 4.2.3, RFC 9846 sections 5.2 to 5.4).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for an epoch without keys, a plaintext-only content type misuse (an empty alert or handshake
    /// content) or a datagram that ended in a record without a length; `Error::TooLong` for content over 2^14, an
    /// inner plaintext over 2^14 + 1, or when the usage limit of the AEAD is reached (send a `KeyUpdate` before, see
    /// [`Dtls13Sender::needs_key_update`]). On error nothing is appended and no sequence number is used.
    pub fn write(
        &mut self,
        epoch: u64,
        content_type: ContentType13,
        data: &[u8],
        options: SealOptions,
        out: &mut Datagram,
    ) -> Result<()> {
        out.open_for_append()?;
        if data.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::TooLong("record"));
        }
        if data.is_empty()
            && matches!(
                content_type,
                ContentType13::Alert | ContentType13::Handshake
            )
        {
            return Err(Error::Invalid("empty handshake or alert content"));
        }
        let inner_len = data
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(options.padding))
            .filter(|&n| n <= MAX_PLAINTEXT_LEN + 1)
            .ok_or(Error::TooLong("inner plaintext exceeds 2^14 + 1"))?;
        let cid = self.cid.clone();
        let e = self.find(epoch)?;
        let keys = e
            .keys
            .as_ref()
            .ok_or(Error::Invalid("epoch has no protection keys"))?;
        if e.seq >= send_limit(keys.suite()) {
            return Err(Error::TooLong(
                "key usage limit reached: a key update is required",
            ));
        }
        let tag_len = keys.aead().tag_len();
        let padding = options.padding + required_padding(inner_len, tag_len);
        let body_len = data.len() + 1 + padding + tag_len;
        let length = u16::try_from(body_len).map_err(|_| Error::TooLong("record"))?;
        let seq = e.seq;

        let mut first = FIXED_BITS | (epoch & 3) as u8;
        if !cid.is_empty() {
            first |= C_BIT;
        }
        if options.sequence_16 {
            first |= S_BIT;
        }
        if !options.omit_length {
            first |= L_BIT;
        }
        let seq_bytes = seq.to_be_bytes();
        let seq_wire: &[u8] = if options.sequence_16 {
            &seq_bytes[6..]
        } else {
            &seq_bytes[7..]
        };
        let mut header = Vec::with_capacity(1 + cid.len() + 2 + 2);
        header.push(first);
        header.extend_from_slice(&cid);
        header.extend_from_slice(seq_wire);
        if !options.omit_length {
            header.extend_from_slice(&length.to_be_bytes());
        }

        let mut body = Vec::with_capacity(body_len);
        body.extend_from_slice(data);
        body.push(content_type.to_u8());
        body.resize(data.len() + 1 + padding, 0);
        body.resize(body_len, 0);
        let nonce = keys.nonce(seq);
        keys.aead().seal(&nonce, &header, &mut body)?;
        let mut sample = [0u8; MIN_CIPHERTEXT_LEN];
        sample.copy_from_slice(&body[..MIN_CIPHERTEXT_LEN]);
        let mask = keys.mask(&sample);
        let at = 1 + cid.len();
        for (h, m) in header[at..at + seq_wire.len()].iter_mut().zip(mask) {
            *h ^= m;
        }

        out.buf.extend_from_slice(&header);
        out.buf.extend_from_slice(&body);
        out.closed = options.omit_length;
        e.seq += 1;
        Ok(())
    }
}

struct RxEpoch {
    epoch: u64,
    keys: Protection,
    window: ReplayWindow,
    /// The records that failed authentication under these keys (RFC 9147 section 4.5.3 paragraph 4).
    forgeries: u64,
}

/// A record accepted by [`Dtls13Receiver`].
#[derive(Clone, PartialEq, Eq)]
pub struct Dtls13Received {
    /// The connection epoch it was protected in (0 for plaintext).
    pub epoch: u64,
    /// Its sequence number.
    pub sequence: u64,
    /// The content type: the inner one for a protected record.
    pub content_type: ContentType13,
    /// The content (padding removed). Application data or a decrypted handshake fragment.
    pub data: Vec<u8>,
    /// Whether the record was protected. A plaintext record is unauthenticated, whatever it says.
    pub protected: bool,
}

impl core::fmt::Debug for Dtls13Received {
    /// The content is application data or a decrypted handshake fragment: only its length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Dtls13Received")
            .field("epoch", &self.epoch)
            .field("sequence", &self.sequence)
            .field("content_type", &self.content_type)
            .field("protected", &self.protected)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// Why a record was discarded (RFC 9147 section 4.5.2: silently, preserving the association). For logging and for the
/// engine's buffering decisions only; nothing here is ever sent to the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Discard13 {
    /// The framing was invalid or the datagram ended inside a record; the rest of the datagram is dropped.
    Malformed,
    /// A first octet that is not a DTLS 1.3 record type (RFC 9147 section 4.1: rejected as if it failed deprotection);
    /// the rest of the datagram is dropped.
    UnknownRecordType,
    /// The connection ID is not the one expected for this association; the rest of the datagram is dropped (RFC 9147
    /// section 4 paragraph 13).
    ConnectionId,
    /// A `DTLSCiphertext` with fewer than 16 octets of `encrypted_record` (section 4.2.3 paragraph 10).
    TooShort,
    /// An `encrypted_record` over 2^14 + 256.
    Overflow,
    /// No cipher state for the epoch the record names (section 6.1 paragraph 4): not installed yet, already retired,
    /// or not one the header can name.
    NoCipherState,
    /// The sequence number cannot be rebuilt (it would not fit 64 bits).
    SequenceOutOfRange,
    /// Authentication failed (every cause alike).
    AuthenticationFailed,
    /// Already received in this epoch.
    Replay,
    /// Left of the replay window of its epoch.
    TooOld,
    /// The inner plaintext is invalid: no content type (all zero), a type that is not a DTLS 1.3 content type, or an
    /// empty alert or handshake content.
    BadInnerPlaintext,
    /// The count of records that failed authentication under these keys passed the limit and the receiver stopped.
    ForgeryLimit,
}

/// The result of [`Dtls13Receiver::open_datagram`]. A datagram never fails as a whole.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Datagram13Output {
    /// The accepted records, in datagram order.
    pub records: Vec<Dtls13Received>,
    /// One entry per discarded record (a malformed tail counts once).
    pub discarded: Vec<Discard13>,
    /// The forgery limit of some key was passed (RFC 9147 section 4.5.3 paragraph 4: SHOULD close the connection at
    /// once). Stays true on every later datagram.
    pub close_required: bool,
}

/// How near the forgery count of a key is to its limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgeryStatus {
    /// Below half the limit.
    Ok,
    /// At half the limit or more: initiate a key update with `update_requested` (RFC 9147 section 4.5.3 paragraph 4: SHOULD
    /// do so before the limit; "before" is not quantified there, half is this crate's choice).
    KeyUpdateAdvised,
    /// Past the limit: close the connection, or, after a key update was initiated, drop the previous keys.
    Exceeded,
}

/// The receiving half of a DTLS 1.3 association: per-epoch keys, replay windows and forgery counters.
///
/// Epoch 0 is plaintext and has **no replay window in effect**: nothing there is authenticated, and a record nobody
/// authenticated must not be able to move a window. [`Dtls13Receiver::install_epoch`] adds the keys of a protected
/// epoch; older epochs stay until [`Dtls13Receiver::retire_epochs_before`] (RFC 9147 section 4.2.1: SHOULD discard
/// earlier epochs, MAY keep their keys for up to the MSL; section 8 paragraph 3: keep the pre-update keys until a
/// record under the new keys has decrypted, which is the engine's call). A receiver does not enforce the 2^48-1 epoch
/// limit of section 8.
pub struct Dtls13Receiver {
    epochs: Vec<RxEpoch>,
    window_size: usize,
    cid: Vec<u8>,
    forgery_limit: u64,
    closed: bool,
}

impl core::fmt::Debug for Dtls13Receiver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Dtls13Receiver")
            .field("current_epoch", &self.current_epoch())
            .finish_non_exhaustive()
    }
}

impl Default for Dtls13Receiver {
    fn default() -> Self {
        Self::new()
    }
}

impl Dtls13Receiver {
    /// A receiver in epoch 0 with replay windows of 64 records.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            epochs: Vec::new(),
            window_size: DEFAULT_WINDOW_SIZE,
            cid: Vec::new(),
            forgery_limit: FORGERY_LIMIT,
            closed: false,
        }
    }

    /// A receiver whose replay windows hold `size` records (RFC 9147 section 4.5.1: large enough for the plausible
    /// reordering).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` unless `size` is between 64 and 65536.
    pub fn with_window_size(size: usize) -> Result<Self> {
        ReplayWindow::with_size(size)?;
        let mut r = Self::new();
        r.window_size = size;
        Ok(r)
    }

    /// Sets the connection ID this receiver expects in every unified header (empty: none negotiated, and a header that
    /// carries one is discarded). A record with another connection ID discards the rest of its datagram.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` for more than 255 octets (RFC 9146 is not read: the bound is an assumption).
    pub fn set_connection_id(&mut self, cid: &[u8]) -> Result<()> {
        if cid.len() > 255 {
            return Err(Error::TooLong("connection id"));
        }
        self.cid = cid.to_vec();
        Ok(())
    }

    /// Lowers the number of authentication failures a key may see before the receiver closes. The RFC limit is 2^36
    /// and cannot be raised.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` unless `limit` is between 1 and 2^36.
    pub fn set_forgery_limit(&mut self, limit: u64) -> Result<()> {
        if limit == 0 || limit > FORGERY_LIMIT {
            return Err(Error::Invalid("forgery limit"));
        }
        self.forgery_limit = limit;
        Ok(())
    }

    /// The newest epoch with keys (0 when none).
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.epochs.last().map_or(0, |e| e.epoch)
    }

    /// The epoch that [`Dtls13Receiver::install_epoch`] would take next.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the epoch counter would wrap (RFC 9147 section 6.1 paragraph 5: the connection must end).
    pub fn next_epoch(&self) -> Result<u64> {
        self.current_epoch()
            .checked_add(1)
            .ok_or(Error::TooLong("epoch wrap: end the association"))
    }

    /// Installs the keys of `epoch` from its traffic secret, with a fresh replay window.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` unless `epoch` is at least 1 and above every installed epoch, and `traffic_secret` has the hash
    /// length of the suite.
    pub fn install_epoch(
        &mut self,
        epoch: u64,
        suite: Tls13Suite,
        traffic_secret: &[u8],
    ) -> Result<()> {
        if epoch == 0 || epoch <= self.current_epoch() {
            return Err(Error::Invalid("epoch must increase"));
        }
        let keys = Protection::new(suite, traffic_secret)?;
        self.epochs.push(RxEpoch {
            epoch,
            keys,
            window: ReplayWindow::with_size(self.window_size)?,
            forgeries: 0,
        });
        Ok(())
    }

    /// Drops the state of every epoch below `epoch` (the newest epoch is never dropped).
    pub fn retire_epochs_before(&mut self, epoch: u64) {
        let newest = self.current_epoch();
        self.epochs
            .retain(|e| e.epoch >= epoch || e.epoch == newest);
    }

    /// The replay window of a protected epoch.
    #[must_use]
    pub fn window(&self, epoch: u64) -> Option<&ReplayWindow> {
        self.epochs
            .iter()
            .find(|e| e.epoch == epoch)
            .map(|e| &e.window)
    }

    /// The records that failed authentication under the keys of `epoch`.
    #[must_use]
    pub fn forgery_count(&self, epoch: u64) -> Option<u64> {
        self.epochs
            .iter()
            .find(|e| e.epoch == epoch)
            .map(|e| e.forgeries)
    }

    /// How near the forgery count of `epoch` is to the limit.
    #[must_use]
    pub fn forgery_status(&self, epoch: u64) -> Option<ForgeryStatus> {
        let n = self.forgery_count(epoch)?;
        Some(if n > self.forgery_limit {
            ForgeryStatus::Exceeded
        } else if n >= self.forgery_limit.div_ceil(2) {
            ForgeryStatus::KeyUpdateAdvised
        } else {
            ForgeryStatus::Ok
        })
    }

    /// Records that `sequence` of `epoch` was received, without a record: for a caller that restores the state of a
    /// connection, and for tests that must put the window at a high number without sending that many records.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for an epoch with no keys.
    pub fn mark_received(&mut self, epoch: u64, sequence: u64) -> Result<()> {
        let e = self
            .epochs
            .iter_mut()
            .find(|e| e.epoch == epoch)
            .ok_or(Error::Invalid("no state for the epoch"))?;
        e.window.mark(sequence);
        Ok(())
    }

    /// Whether the forgery limit was passed and the receiver stopped opening records.
    #[must_use]
    pub const fn closed(&self) -> bool {
        self.closed
    }

    /// Splits `datagram` into records and deprotects each one. Invalid records are discarded without any other effect;
    /// the replay window of an epoch advances only after a record of it authenticated and is checked after
    /// deprotection (RFC 9147 section 4.5.1). Never fails and never yields an alert.
    pub fn open_datagram(&mut self, datagram: &[u8]) -> Datagram13Output {
        let mut out = Datagram13Output::default();
        let mut rest = datagram;
        while let Some(&first) = rest.first() {
            match parse_record(rest, self.cid.len()) {
                Err(_) => {
                    out.discarded.push(match classify_first_octet(first) {
                        FirstOctet::Legacy(_) | FirstOctet::Reject => Discard13::UnknownRecordType,
                        _ => Discard13::Malformed,
                    });
                    break;
                }
                Ok((record, used)) => {
                    rest = &rest[used..];
                    match record {
                        Record13::Plaintext(p) => out.records.push(Dtls13Received {
                            epoch: 0,
                            sequence: p.sequence,
                            content_type: p.content_type,
                            data: p.fragment.to_vec(),
                            protected: false,
                        }),
                        Record13::Ciphertext(c) => {
                            if c.connection_id.is_some_and(|id| id != self.cid.as_slice()) {
                                out.discarded.push(Discard13::ConnectionId);
                                break;
                            }
                            match self.open_ciphertext(&c) {
                                Ok(r) => out.records.push(r),
                                Err(why) => out.discarded.push(why),
                            }
                        }
                    }
                }
            }
        }
        out.close_required = self.closed;
        out
    }

    fn open_ciphertext(
        &mut self,
        c: &CiphertextRecord<'_>,
    ) -> core::result::Result<Dtls13Received, Discard13> {
        if self.closed {
            return Err(Discard13::ForgeryLimit);
        }
        if c.body.len() < MIN_CIPHERTEXT_LEN {
            return Err(Discard13::TooShort);
        }
        if c.body.len() > TLS13_MAX_CIPHERTEXT_LEN {
            return Err(Discard13::Overflow);
        }
        let newest = self.current_epoch();
        let epoch = reconstruct_epoch(c.epoch_bits, newest).ok_or(Discard13::NoCipherState)?;
        let limit = self.forgery_limit;
        let e = self
            .epochs
            .iter_mut()
            .find(|e| e.epoch == epoch)
            .ok_or(Discard13::NoCipherState)?;

        // RFC 9147 section 4.2.3: the mask comes from the first 16 octets of the ciphertext, and decrypts the
        // sequence number octets.
        let mut sample = [0u8; MIN_CIPHERTEXT_LEN];
        sample.copy_from_slice(&c.body[..MIN_CIPHERTEXT_LEN]);
        let mask = e.keys.mask(&sample);
        let mut plain_seq = [0u8; 2];
        for ((p, enc), m) in plain_seq.iter_mut().zip(c.encrypted_sequence).zip(mask) {
            *p = enc ^ m;
        }
        let seq_len = c.encrypted_sequence.len();
        let wire = if c.sequence_16 {
            u16::from_be_bytes(plain_seq)
        } else {
            u16::from(plain_seq[0])
        };
        let sequence = reconstruct_sequence(wire, c.sequence_16, e.window.highest())
            .ok_or(Discard13::SequenceOutOfRange)?;

        // The additional data is the whole unified header as it was before record number encryption.
        let mut aad = Vec::with_capacity(1 + c.connection_id.map_or(0, <[u8]>::len) + 4);
        aad.push(c.first_octet);
        if let Some(id) = c.connection_id {
            aad.extend_from_slice(id);
        }
        aad.extend_from_slice(&plain_seq[..seq_len]);
        if let Some(l) = c.length_field {
            aad.extend_from_slice(&l.to_be_bytes());
        }

        let tag_len = e.keys.aead().tag_len();
        let split = c.body.len().saturating_sub(tag_len);
        let (ciphertext, tag) = c.body.split_at(split);
        let mut data = ciphertext.to_vec();
        let nonce = e.keys.nonce(sequence);
        if e.keys
            .aead()
            .open_detached(&nonce, &aad, &mut data, tag)
            .is_err()
        {
            e.forgeries = e.forgeries.saturating_add(1);
            if e.forgeries > limit {
                self.closed = true;
            }
            return Err(Discard13::AuthenticationFailed);
        }
        // Only now the window: the check after deprotection, the update after success (RFC 9147 section 4.5.1).
        match e.window.check(sequence) {
            ReplayCheck::Fresh => {}
            ReplayCheck::Duplicate => return Err(Discard13::Replay),
            ReplayCheck::TooOld => return Err(Discard13::TooOld),
        }
        e.window.mark(sequence);

        // RFC 9846 section 5.4: scan from the end for the first non-zero octet, which is the content type.
        let end = last_nonzero(&data).ok_or(Discard13::BadInnerPlaintext)?;
        let content_type = ContentType13::from_u8(data[end]).ok_or(Discard13::BadInnerPlaintext)?;
        data.truncate(end);
        if data.len() > MAX_PLAINTEXT_LEN
            || (data.is_empty()
                && matches!(
                    content_type,
                    ContentType13::Alert | ContentType13::Handshake
                ))
        {
            return Err(Discard13::BadInnerPlaintext);
        }
        Ok(Dtls13Received {
            epoch,
            sequence,
            content_type,
            data,
            protected: true,
        })
    }
}
