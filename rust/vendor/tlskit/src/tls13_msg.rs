//! TLS 1.3 handshake message codecs (RFC 9846, sections 4 and 4.2 to 4.7) and the handshake message reassembler.
//!
//! The functions here decode one message body into borrowed views and never allocate more than the length of the
//! input. A message that cannot be parsed is `Error::Truncated` or `Error::Invalid` (the engine sends
//! `decode_error`); a message that parses but breaks a rule that has its own alert is `Error::Alert`.
#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code

use alloc::vec::Vec;

use crate::error::{Alert, Error, Result};
use crate::wire::{Reader, Writer};

/// Handshake message types (RFC 9846, section 4).
pub(crate) mod ht {
    pub(crate) const CLIENT_HELLO: u8 = 1;
    pub(crate) const SERVER_HELLO: u8 = 2;
    pub(crate) const NEW_SESSION_TICKET: u8 = 4;
    pub(crate) const END_OF_EARLY_DATA: u8 = 5;
    pub(crate) const ENCRYPTED_EXTENSIONS: u8 = 8;
    pub(crate) const CERTIFICATE: u8 = 11;
    pub(crate) const CERTIFICATE_REQUEST: u8 = 13;
    pub(crate) const CERTIFICATE_VERIFY: u8 = 15;
    pub(crate) const FINISHED: u8 = 20;
    pub(crate) const KEY_UPDATE: u8 = 24;
    pub(crate) const MESSAGE_HASH: u8 = 254;
}

/// Extension types (RFC 9846, section 4.3).
pub(crate) mod ext {
    pub(crate) const SERVER_NAME: u16 = 0;
    pub(crate) const STATUS_REQUEST: u16 = 5;
    pub(crate) const SUPPORTED_GROUPS: u16 = 10;
    pub(crate) const SIGNATURE_ALGORITHMS: u16 = 13;
    pub(crate) const USE_SRTP: u16 = 14;
    pub(crate) const HEARTBEAT: u16 = 15;
    pub(crate) const ALPN: u16 = 16;
    pub(crate) const CLIENT_CERTIFICATE_TYPE: u16 = 19;
    pub(crate) const SERVER_CERTIFICATE_TYPE: u16 = 20;
    pub(crate) const PADDING: u16 = 21;
    pub(crate) const COMPRESS_CERTIFICATE: u16 = 27;
    pub(crate) const RECORD_SIZE_LIMIT: u16 = 28;
    pub(crate) const DELEGATED_CREDENTIAL: u16 = 34;
    pub(crate) const SUPPORTED_EKT_CIPHERS: u16 = 39;
    pub(crate) const PRE_SHARED_KEY: u16 = 41;
    pub(crate) const EARLY_DATA: u16 = 42;
    pub(crate) const SUPPORTED_VERSIONS: u16 = 43;
    pub(crate) const COOKIE: u16 = 44;
    pub(crate) const PSK_KEY_EXCHANGE_MODES: u16 = 45;
    pub(crate) const CERTIFICATE_AUTHORITIES: u16 = 47;
    pub(crate) const OID_FILTERS: u16 = 48;
    pub(crate) const POST_HANDSHAKE_AUTH: u16 = 49;
    pub(crate) const SIGNATURE_ALGORITHMS_CERT: u16 = 50;
    pub(crate) const KEY_SHARE: u16 = 51;
    pub(crate) const TRANSPARENCY_INFO: u16 = 52;
    pub(crate) const EXTERNAL_ID_HASH: u16 = 55;
    pub(crate) const EXTERNAL_SESSION_ID: u16 = 56;
    pub(crate) const QUIC_TRANSPORT_PARAMETERS: u16 = 57;
    pub(crate) const TICKET_REQUEST: u16 = 58;
    pub(crate) const ECH_OUTER_EXTENSIONS: u16 = 64768;
    pub(crate) const ENCRYPTED_CLIENT_HELLO: u16 = 65037;

    /// Every extension the table in RFC 9846, section 4.3 lists.
    pub(crate) const KNOWN: &[u16] = &[
        SERVER_NAME,
        STATUS_REQUEST,
        SUPPORTED_GROUPS,
        SIGNATURE_ALGORITHMS,
        USE_SRTP,
        HEARTBEAT,
        ALPN,
        CLIENT_CERTIFICATE_TYPE,
        SERVER_CERTIFICATE_TYPE,
        PADDING,
        COMPRESS_CERTIFICATE,
        RECORD_SIZE_LIMIT,
        DELEGATED_CREDENTIAL,
        SUPPORTED_EKT_CIPHERS,
        PRE_SHARED_KEY,
        EARLY_DATA,
        SUPPORTED_VERSIONS,
        COOKIE,
        PSK_KEY_EXCHANGE_MODES,
        CERTIFICATE_AUTHORITIES,
        OID_FILTERS,
        POST_HANDSHAKE_AUTH,
        SIGNATURE_ALGORITHMS_CERT,
        KEY_SHARE,
        TRANSPARENCY_INFO,
        EXTERNAL_ID_HASH,
        EXTERNAL_SESSION_ID,
        QUIC_TRANSPORT_PARAMETERS,
        TICKET_REQUEST,
        ECH_OUTER_EXTENSIONS,
        ENCRYPTED_CLIENT_HELLO,
    ];

    /// The extensions the table lists for EncryptedExtensions.
    pub(crate) const IN_ENCRYPTED_EXTENSIONS: &[u16] = &[
        SERVER_NAME,
        SUPPORTED_GROUPS,
        USE_SRTP,
        HEARTBEAT,
        ALPN,
        CLIENT_CERTIFICATE_TYPE,
        SERVER_CERTIFICATE_TYPE,
        RECORD_SIZE_LIMIT,
        SUPPORTED_EKT_CIPHERS,
        EARLY_DATA,
        EXTERNAL_ID_HASH,
        EXTERNAL_SESSION_ID,
        QUIC_TRANSPORT_PARAMETERS,
        TICKET_REQUEST,
        ENCRYPTED_CLIENT_HELLO,
    ];

    /// The extensions the table lists for a Certificate entry.
    pub(crate) const IN_CERTIFICATE: &[u16] =
        &[STATUS_REQUEST, DELEGATED_CREDENTIAL, TRANSPARENCY_INFO];

    /// The extensions the table lists for a CertificateRequest.
    pub(crate) const IN_CERTIFICATE_REQUEST: &[u16] = &[
        SERVER_NAME,
        STATUS_REQUEST,
        SIGNATURE_ALGORITHMS,
        COMPRESS_CERTIFICATE,
        DELEGATED_CREDENTIAL,
        CERTIFICATE_AUTHORITIES,
        OID_FILTERS,
        SIGNATURE_ALGORITHMS_CERT,
        TRANSPARENCY_INFO,
    ];
}

/// `Random` of a HelloRetryRequest: SHA-256 of "HelloRetryRequest" (RFC 9846, section 4.2.3).
pub(crate) const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// The last eight octets of a ServerHello random when the server negotiates TLS 1.2 (RFC 9846, section 4.2.3).
pub(crate) const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];
/// The last eight octets when the server negotiates TLS 1.1 or below.
pub(crate) const DOWNGRADE_TLS11: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00];

/// The largest handshake message the reassembler accepts (header excluded). RFC 9846 allows 2^24 - 1; a bound is
/// needed so that a peer cannot make the engine buffer 16 MiB before anything is checked.
pub(crate) const MAX_MESSAGE_LEN: usize = 1 << 18;

/// One extension: its type and its opaque `extension_data`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Extension<'a> {
    pub(crate) typ: u16,
    pub(crate) data: &'a [u8],
}

/// Reads an `Extension extensions<..>` block, refusing a second extension of the same type (RFC 9846, section 4.3).
pub(crate) fn parse_extensions<'a>(r: &mut Reader<'a>) -> Result<Vec<Extension<'a>>> {
    let mut block = r.vec16()?;
    let mut out: Vec<Extension<'a>> = Vec::new();
    while !block.is_empty() {
        let typ = block.u16()?;
        let data = block.vec16()?.rest();
        if out.iter().any(|e| e.typ == typ) {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        out.push(Extension { typ, data });
    }
    Ok(out)
}

/// Finds an extension by type.
pub(crate) fn find<'a>(exts: &[Extension<'a>], typ: u16) -> Option<&'a [u8]> {
    exts.iter().find(|e| e.typ == typ).map(|e| e.data)
}

/// Frames a handshake message: type, `uint24` length, body.
pub(crate) fn frame(msg_type: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.u8(msg_type);
    w.u24(u32::try_from(body.len()).map_err(|_| Error::TooLong("handshake message"))?)?;
    w.bytes(body);
    Ok(w.into_vec())
}

/// Splits one complete handshake message into its type and body.
pub(crate) fn split(msg: &[u8]) -> Result<(u8, &[u8])> {
    let mut r = Reader::new(msg);
    let t = r.u8()?;
    let body = r.vec24()?.rest();
    r.finish()?;
    Ok((t, body))
}

/// A ServerHello or HelloRetryRequest body (RFC 9846, section 4.2.3).
#[derive(Debug)]
pub(crate) struct ServerHello<'a> {
    pub(crate) legacy_version: u16,
    pub(crate) random: [u8; 32],
    pub(crate) session_id_echo: &'a [u8],
    pub(crate) cipher_suite: u16,
    pub(crate) compression: u8,
    pub(crate) extensions: Vec<Extension<'a>>,
}

pub(crate) fn parse_server_hello(body: &[u8]) -> Result<ServerHello<'_>> {
    let mut r = Reader::new(body);
    let legacy_version = r.u16()?;
    let mut random = [0u8; 32];
    random.copy_from_slice(r.take(32)?);
    let sid = r.vec8()?.rest();
    if sid.len() > 32 {
        return Err(Error::Invalid("legacy_session_id_echo longer than 32"));
    }
    let cipher_suite = r.u16()?;
    let compression = r.u8()?;
    let extensions = parse_extensions(&mut r)?;
    r.finish()?;
    Ok(ServerHello {
        legacy_version,
        random,
        session_id_echo: sid,
        cipher_suite,
        compression,
        extensions,
    })
}

/// A Certificate body (RFC 9846, section 4.5.1) with X.509 entries: the chain is opaque.
#[derive(Debug)]
pub(crate) struct CertificateMsg<'a> {
    pub(crate) context: &'a [u8],
    pub(crate) entries: Vec<(&'a [u8], Vec<Extension<'a>>)>,
}

pub(crate) fn parse_certificate(body: &[u8]) -> Result<CertificateMsg<'_>> {
    let mut r = Reader::new(body);
    let context = r.vec8()?.rest();
    let mut list = r.vec24()?;
    r.finish()?;
    let mut entries = Vec::new();
    while !list.is_empty() {
        let cert = list.vec24()?.rest();
        if cert.is_empty() {
            return Err(Error::Invalid("empty cert_data"));
        }
        let exts = parse_extensions(&mut list)?;
        entries.push((cert, exts));
    }
    Ok(CertificateMsg { context, entries })
}

/// A CertificateVerify body: the scheme and the signature.
pub(crate) fn parse_certificate_verify(body: &[u8]) -> Result<(u16, &[u8])> {
    let mut r = Reader::new(body);
    let scheme = r.u16()?;
    let sig = r.vec16()?.rest();
    r.finish()?;
    Ok((scheme, sig))
}

/// A CertificateRequest body: the context and the extensions.
pub(crate) fn parse_certificate_request(body: &[u8]) -> Result<(&[u8], Vec<Extension<'_>>)> {
    let mut r = Reader::new(body);
    let ctx = r.vec8()?.rest();
    let exts = parse_extensions(&mut r)?;
    r.finish()?;
    Ok((ctx, exts))
}

/// A NewSessionTicket body (RFC 9846, section 4.7.1), checked and discarded.
pub(crate) fn check_new_session_ticket(body: &[u8]) -> Result<()> {
    let mut r = Reader::new(body);
    let _lifetime = r.u32()?;
    let _age_add = r.u32()?;
    let _nonce = r.vec8()?;
    let ticket = r.vec16()?;
    if ticket.is_empty() {
        return Err(Error::Invalid("empty ticket"));
    }
    let _exts = parse_extensions(&mut r)?;
    r.finish()
}

/// Reassembles handshake messages from the plaintext of handshake records (RFC 9846, section 5.1): messages may be
/// split across records and several may share one.
#[derive(Default)]
pub struct MessageBuffer {
    buf: Vec<u8>,
}

impl core::fmt::Debug for MessageBuffer {
    /// The buffer holds decrypted handshake records, which may include a `NewSessionTicket`: only the length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MessageBuffer")
            .field("buffered", &self.buf.len())
            .finish_non_exhaustive()
    }
}

impl MessageBuffer {
    /// An empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Appends the plaintext of one handshake record.
    pub fn push(&mut self, fragment: &[u8]) {
        self.buf.extend_from_slice(fragment);
    }

    /// Takes the next complete message (header included), or `None` when more octets are needed.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the announced length exceeds the bound this crate sets (256 KiB).
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(head) = self.buf.get(..4) else {
            return Ok(None);
        };
        let len = (usize::from(head[1]) << 16) | (usize::from(head[2]) << 8) | usize::from(head[3]);
        if len > MAX_MESSAGE_LEN {
            return Err(Error::TooLong("handshake message"));
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let rest = self.buf.split_off(4 + len);
        Ok(Some(core::mem::replace(&mut self.buf, rest)))
    }

    /// True when no partial message is buffered. A key change requires this (RFC 9846, section 5.1).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}
