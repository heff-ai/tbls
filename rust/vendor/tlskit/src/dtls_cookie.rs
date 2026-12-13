//! The DTLS 1.2 stateless cookie exchange: HelloVerifyRequest and the server-side cookie (RFC 6347 section 4.2.1).
//!
//! RFC 6347 is obsolete by status (RFC 9147 is DTLS 1.3 only, so no current text restates DTLS 1.2); this module
//! follows RFC 6347 sections 4.2.1 and 4.2.6 and RFC 5246 section 7.4.1.2 for the extensions tail of the
//! ClientHello. See `docs/notes/dtls-cookie.md`.
//!
//! The module works on handshake message *bodies* (after the 12-octet DTLS handshake header), holds no clock and no
//! randomness source, and does no I/O.
//!
//! - [`HelloVerifyRequest`]: the message codec.
//! - [`CookieExchange`]: the client's echo of the cookie and the bound on repeated HelloVerifyRequests.
//! - [`Transcript`]: the handshake bytes that feed Finished and CertificateVerify, which exclude the first
//!   ClientHello and the HelloVerifyRequest.
//! - [`ClientHelloFields`]: bounds-checked view of a ClientHello body.
//! - [`CookieGenerator`]: the stateless server cookie, an HMAC over the client address and the parameters the
//!   client must repeat, with a rotatable secret and a caller-supplied time bucket.

#![allow(clippy::doc_markdown)] // protocol message names (HelloVerifyRequest, ClientHello) are prose, not code

use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use crate::ct;
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::hmac::Hmac;
use crate::wire::{Reader, Writer};

/// The handshake type of HelloVerifyRequest, `hello_verify_request(3)` (RFC 6347 section 4.2.1).
pub const HELLO_VERIFY_REQUEST: u8 = 3;

/// The largest cookie DTLS 1.2 allows, `opaque cookie<0..2^8-1>`. (The limit was 32 octets in earlier DTLS versions;
/// this module implements 1.2 only.)
pub const MAX_COOKIE_LEN: usize = 255;

/// The default bound on HelloVerifyRequests a client accepts in one handshake. This is a local policy: the RFC says
/// a client should answer a new cookie with a new ClientHello and gives no limit.
pub const DEFAULT_MAX_HELLO_VERIFY_REQUESTS: u8 = 3;

/// A HelloVerifyRequest body: `ProtocolVersion server_version; opaque cookie<0..2^8-1>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloVerifyRequest<'a> {
    /// The `server_version` as the two wire octets in one integer. Clients use it only to know the packet format,
    /// never for version negotiation.
    pub server_version: u16,
    /// The cookie, at most [`MAX_COOKIE_LEN`] octets.
    pub cookie: &'a [u8],
}

impl<'a> HelloVerifyRequest<'a> {
    /// Decode a HelloVerifyRequest body.
    ///
    /// # Errors
    ///
    /// `Error::Truncated` when the body is cut short; `Error::Invalid` when octets follow the cookie.
    pub fn parse(body: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let server_version = r.u16()?;
        let cookie = r.vec8()?.rest();
        r.finish()?;
        Ok(Self {
            server_version,
            cookie,
        })
    }

    /// Encode the body.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the cookie exceeds [`MAX_COOKIE_LEN`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u16(self.server_version);
        w.vec8(|w| {
            w.bytes(self.cookie);
            Ok(())
        })?;
        Ok(w.into_vec())
    }
}

/// The client's side of the cookie exchange: the cookie to echo in the next ClientHello and the bound on how many
/// HelloVerifyRequests one handshake may contain.
///
/// A new HelloVerifyRequest replaces the stored cookie (the server may have rotated its secret, RFC 6347 section
/// 4.2.1). Once the server has answered with anything else, call [`CookieExchange::server_replied`]; a later
/// HelloVerifyRequest is then an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CookieExchange {
    cookie: Vec<u8>,
    received: u8,
    max: u8,
    replied: bool,
}

impl Default for CookieExchange {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_HELLO_VERIFY_REQUESTS)
    }
}

impl CookieExchange {
    /// A fresh exchange that accepts at most `max_hello_verify_requests` HelloVerifyRequests.
    #[must_use]
    pub const fn new(max_hello_verify_requests: u8) -> Self {
        Self {
            cookie: Vec::new(),
            received: 0,
            max: max_hello_verify_requests,
            replied: false,
        }
    }

    /// The cookie for the next ClientHello: empty until a HelloVerifyRequest arrives.
    #[must_use]
    pub fn cookie(&self) -> &[u8] {
        &self.cookie
    }

    /// How many HelloVerifyRequests have been accepted.
    #[must_use]
    pub const fn received(&self) -> u8 {
        self.received
    }

    /// Process a HelloVerifyRequest body and return the cookie to put in the retransmitted ClientHello. The caller
    /// must repeat version, random, session_id, cipher_suites and compression_methods unchanged.
    ///
    /// # Errors
    ///
    /// The decoding errors of [`HelloVerifyRequest::parse`]; `Error::Invalid` when the server already replied with
    /// another message; `Error::Unsupported` when more than the bound of HelloVerifyRequests have arrived.
    pub fn on_hello_verify_request(&mut self, body: &[u8]) -> Result<&[u8]> {
        let hvr = HelloVerifyRequest::parse(body)?;
        if self.replied {
            return Err(Error::Invalid(
                "HelloVerifyRequest after the server replied",
            ));
        }
        if self.received >= self.max {
            return Err(Error::Unsupported("too many HelloVerifyRequests"));
        }
        self.received += 1;
        self.cookie.clear();
        self.cookie.extend_from_slice(hvr.cookie);
        Ok(&self.cookie)
    }

    /// Record that the server sent something other than a HelloVerifyRequest.
    pub const fn server_replied(&mut self) {
        self.replied = true;
    }
}

/// The handshake messages that Finished and CertificateVerify cover.
///
/// RFC 6347 section 4.2.6: when the cookie exchange is used, the initial ClientHello and the HelloVerifyRequest are
/// not included. The caller hands over each message as the DTLS-header-plus-body octets that the Finished
/// computation needs (fragmentation undone); this type only decides which messages are kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Transcript {
    bytes: Vec<u8>,
    messages: usize,
}

impl Transcript {
    /// An empty transcript.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            messages: 0,
        }
    }

    /// Add a ClientHello. It must be the first message of the transcript.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when the transcript is not empty.
    pub fn push_client_hello(&mut self, message: &[u8]) -> Result<()> {
        if self.messages != 0 {
            return Err(Error::Invalid("ClientHello is not the first message"));
        }
        self.bytes.extend_from_slice(message);
        self.messages = 1;
        Ok(())
    }

    /// A HelloVerifyRequest arrived: it is not recorded and the ClientHello it answers is dropped.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no ClientHello is held or when any later message was already recorded.
    pub fn on_hello_verify_request(&mut self) -> Result<()> {
        if self.messages != 1 {
            return Err(Error::Invalid(
                "HelloVerifyRequest outside the first flight",
            ));
        }
        self.bytes.clear();
        self.messages = 0;
        Ok(())
    }

    /// Add any message after the ClientHello.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no ClientHello is held.
    pub fn push_message(&mut self, message: &[u8]) -> Result<()> {
        if self.messages == 0 {
            return Err(Error::Invalid("message before the ClientHello"));
        }
        self.bytes.extend_from_slice(message);
        self.messages += 1;
        Ok(())
    }

    /// The octets to hash.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The longest session_id (RFC 5246 section 7.4.1.2: `opaque SessionID<0..32>`).
const MAX_SESSION_ID_LEN: usize = 32;

/// A DTLS ClientHello body, borrowed from the datagram: the fields the cookie covers and the cookie itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientHelloFields<'a> {
    /// `client_version` as one integer.
    pub version: u16,
    /// The 32 octets of `Random`.
    pub random: &'a [u8],
    /// `session_id`, 0 to 32 octets.
    pub session_id: &'a [u8],
    /// The cookie the client sent, possibly empty.
    pub cookie: &'a [u8],
    /// `cipher_suites`, an even number of octets, at least 2.
    pub cipher_suites: &'a [u8],
    /// `compression_methods`, at least 1 octet.
    pub compression_methods: &'a [u8],
    /// The extensions block contents (without its length prefix); empty when absent. Not covered by the cookie.
    pub extensions: &'a [u8],
}

impl<'a> ClientHelloFields<'a> {
    /// Extract and validate the fields of a ClientHello body: `client_version, random, session_id, cookie,
    /// cipher_suites, compression_methods` and an optional extensions block (RFC 6347 section 4.2.1 and RFC 5246
    /// section 7.4.1.2). The body must be consumed exactly.
    ///
    /// # Errors
    ///
    /// `Error::Truncated` when any field is cut short; `Error::Invalid` for a session_id over 32 octets, an odd or
    /// empty cipher_suites vector, an empty compression_methods vector, or octets that do not form an extensions
    /// block.
    pub fn parse(body: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let version = r.u16()?;
        let random = r.take(32)?;
        let session_id = r.vec8()?.rest();
        if session_id.len() > MAX_SESSION_ID_LEN {
            return Err(Error::Invalid("session_id too long"));
        }
        let cookie = r.vec8()?.rest();
        let cipher_suites = r.vec16()?.rest();
        if cipher_suites.len() < 2 || cipher_suites.len() % 2 != 0 {
            return Err(Error::Invalid("cipher_suites length"));
        }
        let compression_methods = r.vec8()?.rest();
        if compression_methods.is_empty() {
            return Err(Error::Invalid("compression_methods empty"));
        }
        let extensions = if r.is_empty() {
            &[][..]
        } else {
            r.vec16()?.rest()
        };
        r.finish()?;
        Ok(Self {
            version,
            random,
            session_id,
            cookie,
            cipher_suites,
            compression_methods,
            extensions,
        })
    }
}

/// What a server does with a ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The cookie is valid: the client can receive at the address it claims, go on with the handshake.
    Proceed,
    /// No cookie or a bad one (treated alike, RFC 6347 section 4.2.1): answer with this HelloVerifyRequest body.
    HelloVerifyRequest(Vec<u8>),
}

/// A stateless cookie generator and verifier.
///
/// `Cookie = HMAC(secret, bucket || client_address || client_version || random || session_id || cipher_suites ||
/// compression_methods)`, with every variable-length part length-prefixed so two different inputs cannot encode to
/// the same octets. This is the technique of RFC 6347 section 4.2.1, whose formula leaves the encoding open; the
/// framing is this crate's own. The cookie is as long as the hash output and is compared with [`ct::eq`].
///
/// The time bucket is chosen by the caller (for instance the current time divided by the rotation period); the
/// crate has no clock. A cookie made in bucket `b` verifies in `b` and `b + 1`. After [`CookieGenerator::rotate`]
/// the previous secret still verifies, so clients mid-handshake survive the change. Extensions are not covered:
/// RFC 6347 lists version, random, session_id, cipher_suites and compression_method as the values a client must
/// repeat.
pub struct CookieGenerator<H: Hash> {
    current: [u8; 32],
    previous: Option<[u8; 32]>,
    hash: PhantomData<H>,
}

impl<H: Hash> fmt::Debug for CookieGenerator<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieGenerator")
            .field("secrets", &if self.previous.is_some() { 2 } else { 1 })
            .finish_non_exhaustive()
    }
}

impl<H: Hash> Drop for CookieGenerator<H> {
    fn drop(&mut self) {
        ct::zeroize(&mut self.current);
        if let Some(p) = self.previous.as_mut() {
            ct::zeroize(p);
        }
    }
}

impl<H: Hash> CookieGenerator<H> {
    /// A generator keyed with `secret` (random octets from the caller).
    #[must_use]
    pub const fn new(secret: [u8; 32]) -> Self {
        Self {
            current: secret,
            previous: None,
            hash: PhantomData,
        }
    }

    /// Install a new secret; the one it replaces stays acceptable for verification, the one before it does not.
    pub fn rotate(&mut self, secret: [u8; 32]) {
        if let Some(old) = self.previous.as_mut() {
            ct::zeroize(old);
        }
        self.previous = Some(core::mem::replace(&mut self.current, secret));
    }

    fn mac(
        secret: &[u8; 32],
        bucket: u64,
        client_address: &[u8],
        hello: &ClientHelloFields<'_>,
    ) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.bytes(&bucket.to_be_bytes());
        w.vec16(|w| {
            w.bytes(client_address);
            Ok(())
        })?;
        w.u16(hello.version);
        w.bytes(hello.random);
        w.vec8(|w| {
            w.bytes(hello.session_id);
            Ok(())
        })?;
        w.vec16(|w| {
            w.bytes(hello.cipher_suites);
            Ok(())
        })?;
        w.vec8(|w| {
            w.bytes(hello.compression_methods);
            Ok(())
        })?;
        Ok(Hmac::<H>::mac(secret, w.as_slice()).as_bytes().to_vec())
    }

    /// The cookie for `hello` from `client_address` (the octets of the peer's transport address, as the caller sees
    /// them) in `bucket`, made with the current secret.
    ///
    /// # Errors
    ///
    /// `Error::TooLong` when the address exceeds 65535 octets.
    pub fn generate(
        &self,
        client_address: &[u8],
        hello: &ClientHelloFields<'_>,
        bucket: u64,
    ) -> Result<Vec<u8>> {
        Self::mac(&self.current, bucket, client_address, hello)
    }

    /// Does `hello.cookie` match a cookie this generator makes for the same address and parameters in `bucket` or
    /// the bucket before it, under the current or the previous secret? All candidates are computed and compared in
    /// constant time; an address over 65535 octets verifies false.
    #[must_use]
    pub fn verify(
        &self,
        client_address: &[u8],
        hello: &ClientHelloFields<'_>,
        bucket: u64,
    ) -> bool {
        let buckets = [bucket, bucket.saturating_sub(1)];
        let mut ok = false;
        for secret in core::iter::once(&self.current).chain(self.previous.as_ref()) {
            for b in buckets {
                if let Ok(mut expected) = Self::mac(secret, b, client_address, hello) {
                    ok |= ct::eq(&expected, hello.cookie);
                    ct::zeroize(&mut expected);
                }
            }
        }
        ok
    }

    /// The server's decision for a ClientHello body: proceed when the cookie verifies, otherwise the
    /// HelloVerifyRequest body (carrying `server_version`) to send back.
    ///
    /// # Errors
    ///
    /// The errors of [`ClientHelloFields::parse`] and `Error::TooLong` for an oversize address.
    pub fn respond(
        &self,
        client_address: &[u8],
        client_hello_body: &[u8],
        server_version: u16,
        bucket: u64,
    ) -> Result<Verdict> {
        let hello = ClientHelloFields::parse(client_hello_body)?;
        if self.verify(client_address, &hello, bucket) {
            return Ok(Verdict::Proceed);
        }
        let cookie = self.generate(client_address, &hello, bucket)?;
        let body = HelloVerifyRequest {
            server_version,
            cookie: &cookie,
        }
        .encode()?;
        Ok(Verdict::HelloVerifyRequest(body))
    }
}
