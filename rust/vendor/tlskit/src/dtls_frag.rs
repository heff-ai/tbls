//! DTLS 1.2 handshake message framing: the 12-octet handshake header, fragmentation, reassembly and the
//! transcript form (RFC 6347 sections 4.2.2, 4.2.3 and 4.2.6).
//!
//! RFC 6347 is obsolete by status (RFC 9147 describes DTLS 1.3 only), and no current text restates DTLS 1.2, so
//! this module follows RFC 6347 as read. What it implements:
//!
//! - [`Fragment`]: `msg_type`, `length`, `message_seq`, `fragment_offset`, `fragment_length` and the fragment body.
//!   The parser refuses a fragment that runs past `length` and a body shorter than `fragment_length`.
//! - [`fragment_message`]: divides a message into contiguous, non-overlapping fragments, each at most a
//!   caller-supplied size (header included); [`max_fragment_for_mtu`] derives that size from the path MTU and the
//!   record overhead, both supplied by the caller.
//! - [`Reassembler`]: accepts fragments in any order, duplicated or overlapping, and delivers complete messages
//!   strictly in `message_seq` order (`next_receive_seq`). A message below `next_receive_seq` is discarded, one
//!   beyond the window is dropped (the RFC permits both), and memory is bounded by [`Limits`].
//! - [`FlightBuffer`]: the already-fragmented octets of the last flight, for retransmission.
//! - [`transcript_form`]: the message as the handshake hash covers it (fragment offset 0, fragment length equal to
//!   length).
//!
//! The RFC does not say what to do with overlapping fragments whose bytes differ; this module refuses the fragment
//! with an error and leaves the buffered message unchanged. It does not pack several messages into a record, does
//! not read a clock and does no I/O.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::wire::{Reader, Writer};

/// Length of the DTLS handshake header in octets.
pub const HEADER_LEN: usize = 12;

/// Largest handshake message length the 24-bit `length` field can carry.
pub const MAX_LENGTH: usize = 0x00ff_ffff;

/// Most disjoint received ranges the reassembler keeps for one message; a fragment that would exceed it is dropped.
pub const MAX_RANGES: usize = 256;

/// One handshake fragment: the header fields and the fragment body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fragment<'a> {
    /// The handshake message type octet.
    pub msg_type: u8,
    /// Length of the whole (unfragmented) message body.
    pub length: u32,
    /// Message sequence number.
    pub message_seq: u16,
    /// Offset of this fragment within the message body.
    pub fragment_offset: u32,
    /// The fragment octets (`fragment_length` of them).
    pub body: &'a [u8],
}

impl<'a> Fragment<'a> {
    /// Parses one fragment from the front of `data` and returns it with the remaining octets (a record may hold
    /// several fragments).
    ///
    /// # Errors
    ///
    /// `Error::Truncated` when the header or the body is cut short; `Error::Invalid` when the fragment would end
    /// past the declared message length.
    pub fn parse_next(data: &'a [u8]) -> Result<(Self, &'a [u8])> {
        let mut r = Reader::new(data);
        let msg_type = r.u8()?;
        let length = r.u24()?;
        let message_seq = r.u16()?;
        let fragment_offset = r.u24()?;
        let fragment_length = r.u24()?;
        let body = r.take(fragment_length as usize)?;
        if u64::from(fragment_offset) + u64::from(fragment_length) > u64::from(length) {
            return Err(Error::Invalid("fragment past message length"));
        }
        Ok((
            Self {
                msg_type,
                length,
                message_seq,
                fragment_offset,
                body,
            },
            r.rest(),
        ))
    }

    /// Parses `data` as exactly one fragment.
    ///
    /// # Errors
    ///
    /// As [`Fragment::parse_next`], and `Error::Invalid` for trailing octets.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let (f, rest) = Self::parse_next(data)?;
        if rest.is_empty() {
            Ok(f)
        } else {
            Err(Error::Invalid("trailing octets"))
        }
    }

    /// Parses every fragment in `data` (the payload of one record).
    ///
    /// # Errors
    ///
    /// The first error of [`Fragment::parse_next`].
    pub fn parse_all(mut data: &'a [u8]) -> Result<Vec<Self>> {
        let mut out = Vec::new();
        while !data.is_empty() {
            let (f, rest) = Self::parse_next(data)?;
            out.push(f);
            data = rest;
        }
        Ok(out)
    }

    /// Encodes the fragment, header then body.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when a field does not fit its width; `Error::Invalid` when the fragment would end past
    /// `length`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let flen = u32::try_from(self.body.len()).map_err(|_| Error::TooLong("fragment"))?;
        if u64::from(self.fragment_offset) + u64::from(flen) > u64::from(self.length) {
            return Err(Error::Invalid("fragment past message length"));
        }
        let mut w = Writer::new();
        w.u8(self.msg_type);
        w.u24(self.length)?;
        w.u16(self.message_seq);
        w.u24(self.fragment_offset)?;
        w.u24(flen)?;
        w.bytes(self.body);
        Ok(w.into_vec())
    }
}

/// The largest handshake fragment (header included) that fits a datagram of `pmtu` octets when the record layer
/// adds `record_overhead` octets (record header, explicit nonce, tag, padding, and any lower-layer headers the
/// caller counts in `pmtu`).
///
/// # Errors
///
/// `Error::Invalid` when nothing is left after the overhead or what is left cannot hold the header and one octet.
pub fn max_fragment_for_mtu(pmtu: usize, record_overhead: usize) -> Result<usize> {
    let room = pmtu
        .checked_sub(record_overhead)
        .ok_or(Error::Invalid("record overhead exceeds path MTU"))?;
    if room <= HEADER_LEN {
        return Err(Error::Invalid("no room for a handshake fragment"));
    }
    Ok(room)
}

/// Divides one handshake message into encoded fragments, each at most `max_fragment` octets with its header. The
/// ranges are contiguous and do not overlap; an empty message yields one fragment with no body.
///
/// # Errors
///
/// `Error::Invalid` when `max_fragment` leaves no room for a body octet; `Error::TooLong` when the message exceeds
/// [`MAX_LENGTH`].
pub fn fragment_message(
    msg_type: u8,
    message_seq: u16,
    body: &[u8],
    max_fragment: usize,
) -> Result<Vec<Vec<u8>>> {
    if body.len() > MAX_LENGTH {
        return Err(Error::TooLong("handshake message"));
    }
    if max_fragment <= HEADER_LEN {
        return Err(Error::Invalid("no room for a handshake fragment"));
    }
    let step = max_fragment - HEADER_LEN;
    let length = u32::try_from(body.len()).map_err(|_| Error::TooLong("handshake message"))?;
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        let end = body.len().min(offset + step);
        let frag = Fragment {
            msg_type,
            length,
            message_seq,
            fragment_offset: u32::try_from(offset).map_err(|_| Error::TooLong("offset"))?,
            body: &body[offset..end],
        };
        out.push(frag.encode()?);
        offset = end;
        if offset >= body.len() {
            return Ok(out);
        }
    }
}

/// The message as the handshake hash covers it (RFC 6347 section 4.2.6): the DTLS header with `message_seq`,
/// fragment offset 0 and fragment length equal to the length, then the whole body, whatever the fragmentation.
///
/// # Errors
///
/// `Error::TooLong` when the body exceeds [`MAX_LENGTH`].
pub fn transcript_form(msg_type: u8, message_seq: u16, body: &[u8]) -> Result<Vec<u8>> {
    let length = u32::try_from(body.len()).map_err(|_| Error::TooLong("handshake message"))?;
    Fragment {
        msg_type,
        length,
        message_seq,
        fragment_offset: 0,
        body,
    }
    .encode()
}

/// Memory bounds of a [`Reassembler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest message length a fragment may declare.
    pub max_message_len: usize,
    /// Most octets buffered across all partial messages (each charged at its declared length).
    pub max_buffered_bytes: usize,
    /// How many messages beyond the next expected one are kept; also the sequence window.
    pub max_future_messages: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message_len: 1 << 17,
            max_buffered_bytes: 1 << 18,
            max_future_messages: 8,
        }
    }
}

/// What [`Reassembler::accept`] did with a well-formed fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// The fragment was recorded (it may have added nothing new).
    Buffered,
    /// `message_seq` is below `next_receive_seq`: discarded, as the RFC requires.
    Stale,
    /// Beyond the sequence window, over a memory bound, or too fragmented: dropped (the RFC permits it; the
    /// peer's retransmission delivers it later).
    Dropped,
}

/// A complete handshake message delivered in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The handshake message type octet.
    pub msg_type: u8,
    /// Message sequence number.
    pub message_seq: u16,
    /// The reassembled body.
    pub body: Vec<u8>,
}

#[derive(Debug)]
struct Partial {
    msg_type: u8,
    data: Vec<u8>,
    /// Sorted, disjoint, non-adjacent half-open ranges already received.
    ranges: Vec<(usize, usize)>,
}

impl Partial {
    fn complete(&self) -> bool {
        self.ranges
            .first()
            .is_some_and(|&(s, e)| s == 0 && e == self.data.len())
            || self.data.is_empty()
    }
}

/// Reassembles handshake fragments and delivers messages in `message_seq` order, within [`Limits`].
#[derive(Debug)]
pub struct Reassembler {
    limits: Limits,
    next_receive_seq: u16,
    partial: BTreeMap<u16, Partial>,
    buffered: usize,
}

impl Reassembler {
    /// A reassembler expecting `message_seq` 0 first.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when a limit is zero or one message could not fit the byte bound.
    pub fn new(limits: Limits) -> Result<Self> {
        if limits.max_message_len == 0
            || limits.max_message_len > MAX_LENGTH
            || limits.max_message_len > limits.max_buffered_bytes
            || limits.max_future_messages == 0
            || limits.max_future_messages >= 0x8000
        {
            return Err(Error::Invalid("reassembler limits"));
        }
        Ok(Self {
            limits,
            next_receive_seq: 0,
            partial: BTreeMap::new(),
            buffered: 0,
        })
    }

    /// The `message_seq` the next delivered message will carry.
    #[must_use]
    pub const fn next_receive_seq(&self) -> u16 {
        self.next_receive_seq
    }

    /// Octets currently charged against `max_buffered_bytes`.
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.buffered
    }

    /// Number of partial messages held.
    #[must_use]
    pub fn buffered_messages(&self) -> usize {
        self.partial.len()
    }

    /// Takes one fragment.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when the fragment changes the `length` or `msg_type` recorded for its `message_seq`, runs
    /// past its length, or overlaps received octets with different values (the buffered message is left as it was);
    /// `Error::TooLong` when the declared length exceeds `max_message_len`.
    pub fn accept(&mut self, f: &Fragment<'_>) -> Result<Accepted> {
        let end = u64::from(f.fragment_offset) + f.body.len() as u64;
        if end > u64::from(f.length) {
            return Err(Error::Invalid("fragment past message length"));
        }
        let dist = usize::from(f.message_seq.wrapping_sub(self.next_receive_seq));
        if dist >= 0x8000 {
            return Ok(Accepted::Stale);
        }
        let length = f.length as usize;
        if length > self.limits.max_message_len {
            return Err(Error::TooLong("handshake message"));
        }
        if dist > self.limits.max_future_messages {
            return Ok(Accepted::Dropped);
        }
        let off = f.fragment_offset as usize;
        let fend = off + f.body.len();

        if let Some(p) = self.partial.get(&f.message_seq) {
            if p.data.len() != length {
                return Err(Error::Invalid("message length changed"));
            }
            if p.msg_type != f.msg_type {
                return Err(Error::Invalid("message type changed"));
            }
            for &(s, e) in &p.ranges {
                let (a, b) = (s.max(off), e.min(fend));
                if a < b && p.data[a..b] != f.body[a - off..b - off] {
                    return Err(Error::Invalid("conflicting overlapping fragments"));
                }
            }
        } else {
            if f.body.is_empty() && length > 0 {
                return Ok(Accepted::Buffered);
            }
            if dist > 0 {
                let future = self
                    .partial
                    .keys()
                    .filter(|&&k| k != self.next_receive_seq)
                    .count();
                if future >= self.limits.max_future_messages
                    || self.buffered + length > self.limits.max_buffered_bytes
                {
                    return Ok(Accepted::Dropped);
                }
            } else {
                // The message the engine waits for must always fit: make room by evicting the farthest
                // future messages, which the peer retransmits.
                while self.buffered + length > self.limits.max_buffered_bytes {
                    let far = self
                        .partial
                        .keys()
                        .max_by_key(|&&k| k.wrapping_sub(self.next_receive_seq))
                        .copied();
                    match far.and_then(|k| self.partial.remove(&k)) {
                        Some(p) => self.buffered -= p.data.len(),
                        None => break,
                    }
                }
            }
            self.partial.insert(
                f.message_seq,
                Partial {
                    msg_type: f.msg_type,
                    data: vec![0; length],
                    ranges: Vec::new(),
                },
            );
            self.buffered += length;
        }

        let p = self
            .partial
            .get_mut(&f.message_seq)
            .ok_or(Error::Invalid("reassembler state"))?;
        if f.body.is_empty() {
            return Ok(Accepted::Buffered);
        }
        let merged = merge(&p.ranges, off, fend);
        if merged.len() > MAX_RANGES {
            return Ok(Accepted::Dropped);
        }
        p.data[off..fend].copy_from_slice(f.body);
        p.ranges = merged;
        Ok(Accepted::Buffered)
    }

    /// Delivers the next message in `message_seq` order when it is complete.
    pub fn pop(&mut self) -> Option<Message> {
        let seq = self.next_receive_seq;
        if !self.partial.get(&seq)?.complete() {
            return None;
        }
        let p = self.partial.remove(&seq)?;
        self.buffered -= p.data.len();
        self.next_receive_seq = seq.wrapping_add(1);
        Some(Message {
            msg_type: p.msg_type,
            message_seq: seq,
            body: p.data,
        })
    }
}

fn merge(ranges: &[(usize, usize)], a: usize, b: usize) -> Vec<(usize, usize)> {
    let (mut s, mut e) = (a, b);
    let mut out = Vec::with_capacity(ranges.len() + 1);
    let mut placed = false;
    for &(rs, re) in ranges {
        if re < s {
            out.push((rs, re));
        } else if rs > e {
            if !placed {
                out.push((s, e));
                placed = true;
            }
            out.push((rs, re));
        } else {
            s = s.min(rs);
            e = e.max(re);
        }
    }
    if !placed {
        out.push((s, e));
    }
    out
}

/// The encoded fragments of the last flight, kept for retransmission.
///
/// Retransmission resends the same fragments (the same `message_seq`, as RFC 6347 section 4.2.2 requires); the
/// caller wraps each in a new record.
#[derive(Clone, Debug, Default)]
pub struct FlightBuffer {
    fragments: Vec<Vec<u8>>,
}

impl FlightBuffer {
    /// An empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fragments: Vec::new(),
        }
    }

    /// Forgets the previous flight; the next pushes belong to a new one.
    pub fn begin_flight(&mut self) {
        self.fragments.clear();
    }

    /// Fragments one message of the current flight and remembers the result.
    ///
    /// # Errors
    ///
    /// As [`fragment_message`]; the buffer is unchanged on error.
    pub fn push_message(
        &mut self,
        msg_type: u8,
        message_seq: u16,
        body: &[u8],
        max_fragment: usize,
    ) -> Result<()> {
        let frags = fragment_message(msg_type, message_seq, body, max_fragment)?;
        self.fragments.extend(frags);
        Ok(())
    }

    /// The encoded fragments of the flight, in sending order.
    #[must_use]
    pub fn fragments(&self) -> &[Vec<u8>] {
        &self.fragments
    }

    /// True when no flight is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fragments.is_empty()
    }
}
