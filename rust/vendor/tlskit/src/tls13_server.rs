//! The TLS 1.3 server role (RFC 9846), a **test peer, not hardened for internet exposure**.
//!
//! Decision D3 (`ROADMAP.md`): the server roles exist to give the loopback tests of the crate's own clients a real
//! peer. The types are `pub` so that the tests (and the owner, who decides later whether this becomes supported API)
//! can use them, but nothing here has been reviewed for hostile networks: there is no anti-replay state beyond the
//! optional single-use ledger of the tickets and the stores the caller gives for 0-RTT, no rate limiting, and the
//! caller supplies every random octet. Do not put it on the internet.
//!
//! Two layers, as for the client:
//!
//! * [`ServerHandshake`] works on handshake *messages*: [`ServerHandshake::handle_message`] takes one complete
//!   message, [`ServerHandshake::poll`] yields the same [`Action`]s the client engine yields (messages to send with
//!   their level, key installs, the dummy ChangeCipherSpec, alerts, completion).
//! * [`Server`] adds the record layer: octets in with [`Server::handle_input`], octets out with
//!   [`Server::take_output`], [`Event`]s from [`Server::poll_event`].
//!
//! # What it does (RFC 9846, read through `rfc_read`; see `docs/notes/tls13-server.md`)
//!
//! * ClientHello decode and validation (4.2.2, 4.3, 9.2): `legacy_version`, `supported_versions` (a client that does
//!   not offer 0x0304 gets `protocol_version`: this server never negotiates a lower version, so the downgrade
//!   sentinels of 4.2.3 are never set and a caller-supplied random that ends in one is refused), compression, the
//!   mandatory extensions (`missing_extension`), duplicate extensions, odd lengths.
//! * Selection: the cipher suite (the server's order), the group (a group for which the client sent a share, the
//!   server's order; otherwise a HelloRetryRequest for the server's most preferred group the client supports; no
//!   overlap is `handshake_failure`), the signature scheme (the [`Signer`]'s, which must be in the client's
//!   `signature_algorithms`), ALPN (RFC 7301) and the server name (RFC 6066), both surfaced to the caller.
//! * HelloRetryRequest (4.2.4) with an optional caller-supplied `cookie`; the second ClientHello is checked against the
//!   first (4.2.2): everything but the key share, cookie, `early_data`, `padding` and `pre_shared_key` is unchanged.
//! * ServerHello, EncryptedExtensions, Certificate (opaque chain octets from the caller), CertificateVerify (the
//!   content of 4.5.2 signed by the [`Signer`]), Finished in both directions (constant-time comparison), the key
//!   schedule of 7.1 shared with the client, KeyUpdate (4.7.3), alerts and `close_notify` (6).
//! * Compatibility mode (Appendix E.4): when the client's `legacy_session_id` is non-empty the dummy
//!   ChangeCipherSpec follows the first handshake message (ServerHello or HelloRetryRequest), once.
//!
//! # What it refuses or does not do
//!
//! Resumption is off unless the caller passes a [`Resumption13`] ([`ServerHandshake::with_resumption`]); then a valid
//! ticket in a `pre_shared_key` offer is accepted with `psk_dhe_ke` (and `psk_ke` when
//! [`Resumption13::allow_psk_ke`] says so) and `NewSessionTicket`s are sent (see [`crate::tls13_server_resume`]);
//! without it a `pre_shared_key` offer is ignored and a full handshake is done. Externally provisioned PSKs are
//! accepted only through [`ServerHandshake::with_external_psks`]; with one selected there is no Certificate and no
//! CertificateRequest, whatever [`ServerConfig::client_auth`] says (4.4.2, appendix F.1).
//!
//! 0-RTT is **off** (decision D23): unless the caller sets an [`EarlyDataPolicy`]
//! ([`ServerHandshake::with_early_data`]), early data is not accepted and [`Server`] discards the early data records the
//! client may already have sent, by trial decryption with the handshake key (4.3.10, first bullet), up to
//! [`ServerConfig::max_skipped_early_data`] octets. With a policy it is accepted only when every condition of 4.3.10 and
//! section 8 holds (first PSK, suite, ALPN, freshness, a replay defence that says yes, no HelloRetryRequest); otherwise it
//! is rejected and skipped the same way, and the handshake continues. A client certificate is requested only when
//! [`ServerConfig::client_auth`] says so (see below); a ClientHello after the handshake is `unexpected_message` (4.2.2).
//!
//! # Client authentication
//!
//! With [`ServerConfig::client_auth`] set and an Authenticator given by
//! [`ServerHandshake::with_client_authenticator`], the server sends a CertificateRequest after EncryptedExtensions
//! (4.4.2; an empty context, `signature_algorithms`, and `certificate_authorities` when listed) unless it
//! authenticates with a resumption PSK (4.4.2: it MUST NOT), and reads Certificate and CertificateVerify before the
//! client's Finished. An empty Certificate is `certificate_required` under [`ClientAuthMode::Required`] and a
//! client that is simply not authenticated under `Optional` (4.5.1.3). The chain, the scheme and the signed content
//! go to [`crate::auth::Authenticator::authenticate_client`], whose rejection alert is sent. A CertificateVerify
//! scheme the request did not list, or one a CertificateVerify may not carry, is `illegal_parameter`; a
//! CertificateVerify without a Certificate, or a Finished where one was due, is `unexpected_message`.
//! [`ServerHandshake::request_client_authentication`] asks later (4.7.2), with a caller-chosen unpredictable
//! context, of a client that sent `post_handshake_auth`; the answer may be interleaved with other traffic but its
//! three messages must be consecutive.
//! The server sends no application data before the handshake is complete.
#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{
    Authenticator, ClientAuth, ClientAuthConfig, ClientAuthMode, ProtocolVersion, SignatureScheme,
    Verdict,
};
use crate::ct;
use crate::error::{Alert, Error, Result};
use crate::record::{
    ContentType, Endpoint, HandshakeBuffer, MAX_PLAINTEXT_LEN, RecordVersionPolicy, TLS_HEADER_LEN,
    TLS13_MAX_CIPHERTEXT_LEN, Tls13Receiver, Tls13Sender, Tls13Suite, parse_tls_header,
};
use crate::resume::{KdfHash, PskKind, decode_offered_psks, verify_psk_binder_for};
use crate::sha2::{Sha256, Sha384};
use crate::tls13::{
    Action, CipherSuite, Ephemeral, Event, ExtraSecrets, Level, NamedGroup, TrafficKeys,
};
use crate::tls13_keys::{
    HashAlg, Secret, Transcript, certificate_verify_content, finished_verify_data,
    traffic_key_and_iv,
};
use crate::tls13_msg::{
    DOWNGRADE_TLS11, DOWNGRADE_TLS12, HELLO_RETRY_REQUEST_RANDOM, ext, find, frame, ht,
    parse_extensions, split,
};
use crate::tls13_server_resume::{
    Accepted, EarlyDataPolicy, EarlyOffer, ExternalPskConfig, ReplayDefence, ReplayQuery,
    Resumption13, parse_modes,
};
use crate::wire::{Reader, Writer};
use crate::{p256, p384, x25519};

/// The server's signing key, as the engine sees it: the crate has no private-key parsing, so the caller signs.
///
/// The key must belong to the first certificate of [`ServerConfig::certificate_chain`]; the crate parses no
/// certificate and cannot check that.
pub trait Signer {
    /// The signature scheme the key signs with. It must be valid in a CertificateVerify (RFC 9846, 4.3.3: not
    /// PKCS#1 v1.5 and not SHA-1; [`ServerHandshake::new`] refuses those) and the client must have listed it in
    /// `signature_algorithms` (otherwise the handshake fails with `handshake_failure`).
    fn scheme(&self) -> SignatureScheme;

    /// Signs `content`, the octets of RFC 9846 section 4.5.2 (64 spaces, the context string, a zero octet and the
    /// transcript hash), and returns the `signature` field as it goes on the wire: a DER `ECDSA-Sig-Value` for the
    /// ECDSA schemes, the RSASSA-PSS signature (salt as long as the digest) for the PSS schemes.
    ///
    /// # Errors
    ///
    /// Any error ends the handshake with `internal_error`.
    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>>;
}

/// Lets a TLS 1.3 [`Signer`] (one scheme, `sign(content)`) serve as a client's [`crate::auth::ClientSigner`]: the one
/// scheme is the only scheme, and asking for another is an error.
#[derive(Debug)]
pub struct SingleSchemeSigner<S: Signer> {
    schemes: [SignatureScheme; 1],
    inner: S,
}

impl<S: Signer> SingleSchemeSigner<S> {
    /// Wraps `inner`.
    pub fn new(inner: S) -> Self {
        Self {
            schemes: [inner.scheme()],
            inner,
        }
    }
}

impl<S: Signer> crate::auth::ClientSigner for SingleSchemeSigner<S> {
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }

    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>> {
        if scheme != self.schemes[0] {
            return Err(Error::Unsupported("signature scheme for this signer"));
        }
        self.inner.sign(content)
    }
}

/// One entry of the EncryptedExtensions list, in the order the caller wants them on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerExtension {
    /// The empty `server_name` acknowledgement (RFC 6066, section 3); sent only when the client sent a name.
    ServerName,
    /// `application_layer_protocol_negotiation` with the selected protocol; sent only when one was selected from
    /// [`ServerConfig::alpn`].
    Alpn,
    /// Any other extension valid in EncryptedExtensions, with its body, sent as given. RFC 9846 4.3 forbids a
    /// response to a request that was never made, so it is sent only when the client offered the same type (the
    /// exception is `supported_groups`, which a server may send unsolicited, 4.3.7). `early_data` is refused.
    Raw {
        /// The extension type.
        typ: u16,
        /// The `extension_data`.
        data: Vec<u8>,
    },
}

/// What the caller chooses for a server connection.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// The cipher suites the server accepts, most preferred first (the server's preference decides).
    pub cipher_suites: Vec<CipherSuite>,
    /// The key exchange groups the server accepts, most preferred first. Each needs its secret in
    /// [`ServerInputs`].
    pub groups: Vec<NamedGroup>,
    /// The certificate chain, leaf first, as opaque DER octets (the crate parses no X.509).
    pub certificate_chain: Vec<Vec<u8>>,
    /// The server names the certificate is for (case-insensitive). Empty: any name, or none, is accepted. A name
    /// the client sends that is not listed is `unrecognized_name`.
    pub server_names: Vec<String>,
    /// Refuse a ClientHello without a `server_name` extension with `missing_extension` (RFC 9846, 9.2).
    pub require_server_name: bool,
    /// The ALPN protocols the server speaks, most preferred first. Empty: ALPN is not used. When the client
    /// offers ALPN and none matches, the handshake fails with `no_application_protocol` (RFC 7301, 3.2).
    pub alpn: Vec<Vec<u8>>,
    /// The EncryptedExtensions, in wire order.
    pub extensions: Vec<ServerExtension>,
    /// A `cookie` to put in a HelloRetryRequest. When set, every handshake is retried once (a cookie round trip) and
    /// the second ClientHello must echo it exactly. The cookie is opaque to the engine; a stateless deployment would
    /// make it a MAC over the first ClientHello, which is the caller's job.
    pub retry_cookie: Option<Vec<u8>>,
    /// How many octets of records the client sent as early data are discarded by [`Server`] before the first record
    /// that decrypts (RFC 9846, 4.3.10). Beyond it the connection ends with `bad_record_mac`.
    pub max_skipped_early_data: usize,
    /// Request a client certificate (RFC 9846, 4.4.2). `None` (the default): never. Needs an Authenticator, see
    /// [`ServerHandshake::with_client_authenticator`]; without one the handshake fails with `internal_error` when
    /// the request is due.
    pub client_auth: Option<ClientAuthConfig>,
}

impl Default for ServerConfig {
    /// The three TLS 1.3 suites, the groups X25519, secp256r1 and secp384r1, the `server_name` and ALPN answers, no
    /// cookie. The certificate chain is empty and must be filled in.
    fn default() -> Self {
        Self {
            cipher_suites: alloc::vec![
                CipherSuite::AES_128_GCM_SHA256,
                CipherSuite::AES_256_GCM_SHA384,
                CipherSuite::CHACHA20_POLY1305_SHA256,
            ],
            groups: alloc::vec![
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1
            ],
            certificate_chain: Vec::new(),
            server_names: Vec::new(),
            require_server_name: false,
            alpn: Vec::new(),
            extensions: alloc::vec![ServerExtension::ServerName, ServerExtension::Alpn],
            retry_cookie: None,
            max_skipped_early_data: 1 << 14,
            client_auth: None,
        }
    }
}

/// The random inputs of one connection: this crate has no randomness source.
///
/// Every field must come from a cryptographically secure source and be used for one connection only (RFC 9846,
/// 4.3.8 forbids reusing a key share).
pub struct ServerInputs {
    /// `ServerHello.random`: independent of `ClientHello.random`, never a HelloRetryRequest value or a downgrade
    /// sentinel (which [`ServerHandshake::new`] refuses).
    pub random: [u8; 32],
    /// The X25519 secret, needed when the group is in [`ServerConfig::groups`].
    pub x25519_secret: Option<[u8; 32]>,
    /// The secp256r1 private scalar, needed when the group is in [`ServerConfig::groups`].
    pub p256_secret: Option<[u8; 32]>,
    /// The secp384r1 private scalar, needed when the group is in [`ServerConfig::groups`].
    pub p384_secret: Option<[u8; 48]>,
}

impl ServerInputs {
    /// Draws every value from a [`crate::tls::Random`]: `ServerHello.random` and a secret for each group in `groups`
    /// (pass [`ServerConfig::groups`]; X25519 and the two NIST curves, a private scalar the curve refuses is drawn
    /// again).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the source fails (nothing is kept) or a group is not implemented.
    pub fn from_random(rng: &mut dyn crate::tls::Random, groups: &[NamedGroup]) -> Result<Self> {
        use crate::tls::{GroupSecret, draw, draw_group_secret};
        let mut inputs = Self {
            random: draw(rng)?,
            x25519_secret: None,
            p256_secret: None,
            p384_secret: None,
        };
        for g in groups {
            match draw_group_secret(rng, g.0)? {
                GroupSecret::X25519(k) => inputs.x25519_secret = Some(k),
                GroupSecret::P256(k) => inputs.p256_secret = Some(k),
                GroupSecret::P384(k) => inputs.p384_secret = Some(k),
                GroupSecret::P521(_) | GroupSecret::Ffdhe(..) => {
                    return Err(Error::Invalid(
                        "secp521r1 and the finite-field groups take ExtraSecrets::from_random",
                    ));
                }
            }
        }
        Ok(inputs)
    }
}

impl fmt::Debug for ServerInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerInputs { <redacted> }")
    }
}

impl Drop for ServerInputs {
    fn drop(&mut self) {
        if let Some(s) = &mut self.x25519_secret {
            ct::zeroize(s);
        }
        if let Some(s) = &mut self.p256_secret {
            ct::zeroize(s);
        }
        if let Some(s) = &mut self.p384_secret {
            ct::zeroize(s);
        }
    }
}

/// The secrets of the connection, for key logging and for checking against published traces.
///
/// A value here is a key: whoever holds it can read or forge traffic. Fields not yet derived are `None`.
#[derive(Clone, Debug, Default)]
pub struct ServerSecrets {
    early: Option<Secret>,
    client_early_traffic: Option<Secret>,
    early_exporter: Option<Secret>,
    handshake: Option<Secret>,
    master: Option<Secret>,
    client_handshake_traffic: Option<Secret>,
    server_handshake_traffic: Option<Secret>,
    client_application_traffic: Option<Secret>,
    server_application_traffic: Option<Secret>,
    exporter: Option<Secret>,
    resumption: Option<Secret>,
}

macro_rules! accessor {
    ($(#[$doc:meta])* $name:ident, $field:ident) => {
        $(#[$doc])*
        #[must_use]
        pub fn $name(&self) -> Option<&[u8]> {
            self.$field.as_ref().map(Secret::as_bytes)
        }
    };
}

impl ServerSecrets {
    accessor!(
        /// The Early Secret (`HKDF-Extract(0, PSK)`, with a zero PSK in a full handshake).
        early_secret,
        early
    );
    accessor!(
        /// `client_early_traffic_secret`, when early data was accepted (RFC 9846 section 7.1).
        client_early_traffic_secret,
        client_early_traffic
    );
    accessor!(
        /// `early_exporter_secret`, when early data was accepted; use
        /// [`ServerHandshake::export_early_keying_material`], not this.
        early_exporter_secret,
        early_exporter
    );
    accessor!(
        /// The Handshake Secret.
        handshake_secret,
        handshake
    );
    accessor!(
        /// The Main (master) Secret.
        master_secret,
        master
    );
    accessor!(
        /// `client_handshake_traffic_secret`.
        client_handshake_traffic_secret,
        client_handshake_traffic
    );
    accessor!(
        /// `server_handshake_traffic_secret`.
        server_handshake_traffic_secret,
        server_handshake_traffic
    );
    accessor!(
        /// The current `client_application_traffic_secret_N`.
        client_application_traffic_secret,
        client_application_traffic
    );
    accessor!(
        /// The current `server_application_traffic_secret_N`.
        server_application_traffic_secret,
        server_application_traffic
    );
    accessor!(
        /// `exporter_secret`.
        exporter_secret,
        exporter
    );
    accessor!(
        /// `resumption_secret` (the source of the PSKs of the tickets a resuming server issues).
        resumption_secret,
        resumption
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    WaitClientHello,
    WaitClientHelloAfterRetry,
    /// Early data was accepted: the client's records are read under the early keys until its `EndOfEarlyData`.
    WaitEndOfEarlyData,
    WaitClientCertificate,
    WaitClientCertificateVerify,
    WaitClientFinished,
    Connected,
    Closed,
    Failed,
}

/// Where a post-handshake authentication response stands (RFC 9846, 4.7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PhaStep {
    /// The Certificate had a chain: its CertificateVerify is next.
    Verify,
    /// The Finished is next.
    Finished,
}

/// An outstanding post-handshake CertificateRequest: the Handshake Context so far (the transcript through the client's
/// Finished, the request, and what the answer added).
struct PhaRequest {
    context: Vec<u8>,
    th: Transcript,
}

/// A ClientHello after decoding and the checks that do not depend on the server's configuration.
struct Hello {
    random: [u8; 32],
    session_id: Vec<u8>,
    suites: Vec<u16>,
    suites_raw: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
    groups: Vec<u16>,
    /// `None` only for a hello with `pre_shared_key` (RFC 9846, 9.2).
    sigalgs: Option<Vec<u16>>,
    shares: Vec<(u16, Vec<u8>)>,
    server_name: Option<String>,
    alpn: Vec<Vec<u8>>,
    early_data: bool,
    cookie: Option<Vec<u8>>,
}

impl Hello {
    fn ext(&self, typ: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, d)| d.as_slice())
    }
}

/// A PSK an identity of the ClientHello resolved to, before its binder is checked.
struct Candidate {
    psk: crate::resume::Secret,
    kind: PskKind,
    early: Option<EarlyOffer>,
    /// A ticket's age by the server's clock and the client's deviation from it.
    age: Option<(u64, u64)>,
    /// This server accepts `psk_ke` with it.
    ke: bool,
    /// This server accepts `psk_dhe_ke` with it.
    dhe: bool,
}

/// What the first ClientHello fixed, kept for the check of the second.
struct Retry {
    hello: Hello,
    suite: CipherSuite,
    group: Option<u16>,
    cookie: Option<Vec<u8>>,
}

/// Which directions have been closed with `close_notify`.
#[derive(Clone, Copy, Default)]
struct Closure {
    peer: bool,
    write: bool,
}

const fn alert(a: Alert) -> Error {
    Error::Alert(a)
}

/// Turns any error into the alert that ends the connection.
fn alert_of(e: Error) -> Alert {
    match e {
        Error::Alert(a) => a,
        Error::Truncated | Error::Invalid(_) | Error::TooLong(_) => Alert::DecodeError,
        Error::Unsupported(_) => Alert::HandshakeFailure,
    }
}

/// Signature schemes that may appear in a CertificateVerify (RFC 9846, 4.3.3: the PKCS#1 v1.5 and SHA-1 values
/// are for certificates only).
const fn valid_in_certificate_verify(scheme: u16) -> bool {
    matches!(scheme, 0x0403 | 0x0503 | 0x0603 | 0x0804..=0x080b)
}

fn u16_list(data: &[u8]) -> Result<Vec<u16>> {
    let mut r = Reader::new(data);
    let mut list = r.vec16()?;
    r.finish()?;
    if list.is_empty() {
        return Err(Error::Invalid("empty list"));
    }
    let mut out = Vec::new();
    while !list.is_empty() {
        out.push(list.u16()?);
    }
    Ok(out)
}

/// Decodes a ClientHello body and applies the rules that need no configuration (RFC 9846, 4.2.2, 4.3, 9.2).
#[allow(clippy::too_many_lines)]
fn parse_hello(body: &[u8]) -> Result<Hello> {
    let mut r = Reader::new(body);
    let legacy_version = r.u16()?;
    let mut random = [0u8; 32];
    random.copy_from_slice(r.take(32)?);
    let session_id = r.vec8()?.rest().to_vec();
    if session_id.len() > 32 {
        return Err(Error::Invalid("legacy_session_id longer than 32"));
    }
    let suites_raw = r.vec16()?.rest().to_vec();
    if suites_raw.is_empty() || suites_raw.len() % 2 != 0 {
        return Err(Error::Invalid("cipher_suites"));
    }
    let compression = r.vec8()?.rest();
    if compression.is_empty() {
        return Err(Error::Invalid("legacy_compression_methods"));
    }
    // A ClientHello without extensions is a TLS 1.2 or older hello (4.2.2): this server does not negotiate those.
    if r.is_empty() {
        return Err(alert(Alert::ProtocolVersion));
    }
    let exts = parse_extensions(&mut r)?;
    r.finish()?;
    if legacy_version != 0x0303 {
        return Err(alert(Alert::ProtocolVersion));
    }
    // Version negotiation uses supported_versions only (4.3.1).
    let Some(versions) = find(&exts, ext::SUPPORTED_VERSIONS) else {
        return Err(alert(Alert::ProtocolVersion));
    };
    let mut vr = Reader::new(versions);
    let mut vlist = vr.vec8()?;
    vr.finish()?;
    if vlist.is_empty() || vlist.remaining() % 2 != 0 {
        return Err(Error::Invalid("supported_versions"));
    }
    let mut offers_13 = false;
    while !vlist.is_empty() {
        offers_13 |= vlist.u16()? == 0x0304;
    }
    if !offers_13 {
        return Err(alert(Alert::ProtocolVersion));
    }
    if compression != [0] {
        return Err(alert(Alert::IllegalParameter));
    }
    // 9.2: without a pre_shared_key the hello MUST contain signature_algorithms and supported_groups; with or
    // without one, supported_groups and key_share go together. A hello with a pre_shared_key may lack
    // signature_algorithms (a PSK-only handshake has no certificate authentication, 4.3.3 and 9.2): whether
    // that is acceptable depends on whether the PSK is accepted, which `require_signature_algorithms` decides.
    let has_psk = find(&exts, ext::PRE_SHARED_KEY).is_some();
    let sig = find(&exts, ext::SIGNATURE_ALGORITHMS);
    let grp = find(&exts, ext::SUPPORTED_GROUPS);
    let ks = find(&exts, ext::KEY_SHARE);
    if grp.is_some() != ks.is_some() || (!has_psk && (sig.is_none() || grp.is_none())) {
        return Err(alert(Alert::MissingExtension));
    }
    let sigalgs = sig.map(u16_list).transpose()?;
    let groups = grp.map(u16_list).transpose()?.unwrap_or_default();
    let mut shares: Vec<(u16, Vec<u8>)> = Vec::new();
    if let Some(ks) = ks {
        let mut kr = Reader::new(ks);
        let mut list = kr.vec16()?;
        kr.finish()?;
        while !list.is_empty() {
            let g = list.u16()?;
            let kx = list.vec16()?.rest();
            if kx.is_empty() {
                return Err(Error::Invalid("empty key_exchange"));
            }
            // 4.3.8: a share for a group not listed, or two for one group, are violations a server may refuse.
            if !groups.contains(&g) || shares.iter().any(|(s, _)| *s == g) {
                return Err(alert(Alert::IllegalParameter));
            }
            shares.push((g, kx.to_vec()));
        }
    }
    // RFC 9846 4.3.11: pre_shared_key MUST be the last extension, otherwise illegal_parameter; 4.3.9: a
    // pre_shared_key without psk_key_exchange_modes aborts the handshake (9.2 names missing_extension). Checked
    // whether or not this server resumes, and on both ClientHellos of a retry.
    if find(&exts, ext::PRE_SHARED_KEY).is_some() {
        if exts.last().map(|e| e.typ) != Some(ext::PRE_SHARED_KEY) {
            return Err(alert(Alert::IllegalParameter));
        }
        if find(&exts, ext::PSK_KEY_EXCHANGE_MODES).is_none() {
            return Err(alert(Alert::MissingExtension));
        }
    }
    let server_name = match find(&exts, ext::SERVER_NAME) {
        None => None,
        Some(d) => parse_server_name(d)?,
    };
    let alpn = match find(&exts, ext::ALPN) {
        None => Vec::new(),
        Some(d) => {
            let mut ar = Reader::new(d);
            let mut list = ar.vec16()?;
            ar.finish()?;
            if list.is_empty() {
                return Err(Error::Invalid("empty ProtocolNameList"));
            }
            let mut out = Vec::new();
            while !list.is_empty() {
                let p = list.vec8()?.rest();
                if p.is_empty() {
                    return Err(Error::Invalid("empty ProtocolName"));
                }
                out.push(p.to_vec());
            }
            out
        }
    };
    // 4.3.6: the extension_data of post_handshake_auth is zero length.
    if find(&exts, ext::POST_HANDSHAKE_AUTH).is_some_and(|d| !d.is_empty()) {
        return Err(Error::Invalid("post_handshake_auth"));
    }
    let early_data = match find(&exts, ext::EARLY_DATA) {
        None => false,
        Some([]) => true,
        Some(_) => return Err(Error::Invalid("early_data")),
    };
    let cookie = match find(&exts, ext::COOKIE) {
        None => None,
        Some(d) => {
            let mut cr = Reader::new(d);
            let c = cr.vec16()?.rest();
            cr.finish()?;
            if c.is_empty() {
                return Err(Error::Invalid("empty cookie"));
            }
            Some(c.to_vec())
        }
    };
    let suites = suites_raw
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    Ok(Hello {
        random,
        session_id,
        suites,
        suites_raw,
        extensions: exts.iter().map(|e| (e.typ, e.data.to_vec())).collect(),
        groups,
        sigalgs,
        shares,
        server_name,
        alpn,
        early_data,
        cookie,
    })
}

/// RFC 6066, section 3: a list of `(name_type, name)`; one `host_name` at most.
fn parse_server_name(data: &[u8]) -> Result<Option<String>> {
    let mut r = Reader::new(data);
    let mut list = r.vec16()?;
    r.finish()?;
    if list.is_empty() {
        return Err(Error::Invalid("empty ServerNameList"));
    }
    let mut host: Option<String> = None;
    while !list.is_empty() {
        let typ = list.u8()?;
        let name = list.vec16()?.rest();
        if typ != 0 {
            continue;
        }
        if host.is_some() {
            return Err(alert(Alert::IllegalParameter));
        }
        if name.is_empty() || !name.is_ascii() {
            return Err(Error::Invalid("host_name"));
        }
        host = Some(String::from_utf8_lossy(name).into_owned());
    }
    Ok(host)
}

/// The server side of the TLS 1.3 handshake over handshake messages. See the module documentation.
#[allow(clippy::struct_excessive_bools)] // independent protocol facts, each read separately
pub struct ServerHandshake<S: Signer> {
    cfg: ServerConfig,
    signer: S,
    state: State,
    out: VecDeque<Action>,
    random: [u8; 32],
    ephemerals: Vec<(u16, Ephemeral)>,
    retry: Option<Retry>,
    ccs_sent: bool,
    hello_sent: bool,
    suite: Option<CipherSuite>,
    alg: Option<HashAlg>,
    group: Option<NamedGroup>,
    transcript: Option<Transcript>,
    secrets: ServerSecrets,
    client_finished_hash: Vec<u8>,
    client: Option<Hello>,
    server_name: Option<String>,
    selected_alpn: Option<Vec<u8>>,
    update_requested_outstanding: bool,
    write_generation: u64,
    closure: Closure,
    resume: Option<Box<Resumption13>>,
    resumed: bool,
    retry_prefix: Vec<u8>,
    authenticator: Option<Box<dyn Authenticator + Send>>,
    /// The context of the main handshake's CertificateRequest, when one was sent.
    request_sent: bool,
    client_chain: Vec<Vec<u8>>,
    client_scheme: Option<u16>,
    client_authenticated: bool,
    /// The scheme of a CertificateVerify the Authenticator accepted, until the Finished that closes the answer
    /// verifies: only then is the client authenticated (RFC 9846 4.5.3: the Finished is what binds the answer to
    /// the keys).
    scheme_pending: Option<u16>,
    /// The transcript through the client's Finished (kept when client authentication is configured).
    post_handshake: Option<Transcript>,
    pha_requests: Vec<PhaRequest>,
    pha_used: Vec<Vec<u8>>,
    pha_active: Option<(usize, PhaStep)>,
    external: Option<ExternalPskConfig>,
    early_policy: Option<EarlyDataPolicy>,
    now_ms: u64,
    /// The kind of PSK selected, when one was.
    psk_kind: Option<PskKind>,
    /// Early data was accepted (and the early keys installed for reading).
    early_accepted: bool,
    /// The most early data octets this connection may carry.
    early_limit: u32,
    /// The client's handshake traffic keys, installed for reading once `EndOfEarlyData` arrived.
    pending_read: Option<TrafficKeys>,
}

/// How many post-handshake CertificateRequests may be unanswered at once.
const MAX_OUTSTANDING_REQUESTS: usize = 8;

impl<S: Signer> fmt::Debug for ServerHandshake<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerHandshake")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl<S: Signer> ServerHandshake<S> {
    /// Starts a connection that waits for the ClientHello.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` or `Error::Unsupported` for a configuration this engine cannot honour: no or unsupported
    /// cipher suites, no or unsupported or duplicate groups, a group without its secret, an empty certificate chain,
    /// a signer whose scheme is not valid in a CertificateVerify, an invalid `extensions` list (duplicates, `early_data`,
    /// a type the table of RFC 9846 4.3 does not allow in EncryptedExtensions), an empty cookie or ALPN protocol, a
    /// server random that is a HelloRetryRequest value or ends in a downgrade sentinel, an invalid ephemeral secret.
    pub fn new(cfg: ServerConfig, inputs: ServerInputs, signer: S) -> Result<Self> {
        Self::new_with_groups(cfg, inputs, ExtraSecrets::default(), signer)
    }

    /// As [`ServerHandshake::new`] with secrets for secp521r1 or the RFC 7919 finite-field groups (`extra`), which may
    /// then be in [`ServerConfig::groups`]. FFDHE is never a default (decision D9): it is offered only when the caller
    /// lists the group.
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::new`].
    pub fn new_with_groups(
        cfg: ServerConfig,
        mut inputs: ServerInputs,
        extra: ExtraSecrets,
        signer: S,
    ) -> Result<Self> {
        Self::validate(&cfg, &inputs, &extra, &signer)?;
        let mut ephemerals = Vec::new();
        if let Some(s) = inputs.x25519_secret.take() {
            ephemerals.push((
                NamedGroup::X25519.0,
                Ephemeral::X25519(x25519::SecretKey::from_random_octets(s)),
            ));
        }
        if let Some(mut s) = inputs.p256_secret.take() {
            let k = p256::SecretKey::from_random_octets(&s);
            ct::zeroize(&mut s);
            ephemerals.push((NamedGroup::SECP256R1.0, Ephemeral::P256(k?)));
        }
        if let Some(mut s) = inputs.p384_secret.take() {
            let k = p384::SecretKey::from_random_octets(&s);
            ct::zeroize(&mut s);
            ephemerals.push((NamedGroup::SECP384R1.0, Ephemeral::P384(k?)));
        }
        ephemerals.extend(extra.into_ephemerals()?);
        Ok(Self {
            random: inputs.random,
            cfg,
            signer,
            state: State::WaitClientHello,
            out: VecDeque::new(),
            ephemerals,
            retry: None,
            ccs_sent: false,
            hello_sent: false,
            suite: None,
            alg: None,
            group: None,
            transcript: None,
            secrets: ServerSecrets::default(),
            client_finished_hash: Vec::new(),
            client: None,
            server_name: None,
            selected_alpn: None,
            update_requested_outstanding: false,
            write_generation: 0,
            closure: Closure::default(),
            resume: None,
            resumed: false,
            retry_prefix: Vec::new(),
            authenticator: None,
            request_sent: false,
            client_chain: Vec::new(),
            client_scheme: None,
            client_authenticated: false,
            scheme_pending: None,
            post_handshake: None,
            pha_requests: Vec::new(),
            pha_used: Vec::new(),
            pha_active: None,
            external: None,
            early_policy: None,
            now_ms: 0,
            psk_kind: None,
            early_accepted: false,
            early_limit: 0,
            pending_read: None,
        })
    }

    /// Gives the engine the Authenticator that judges a client's chain and `CertificateVerify`
    /// ([`Authenticator::authenticate_client`]); needed when [`ServerConfig::client_auth`] is set.
    #[must_use]
    pub fn with_client_authenticator(mut self, auth: Box<dyn Authenticator + Send>) -> Self {
        self.authenticator = Some(auth);
        self
    }

    /// The client's chain exactly as the Authenticator saw it (opaque DER, leaf first); empty while the client has
    /// presented none (or declined: see [`ServerHandshake::client_authenticated`]).
    #[must_use]
    pub fn client_certificates(&self) -> &[Vec<u8>] {
        &self.client_chain
    }

    /// True once a client's Certificate and CertificateVerify were accepted by the Authenticator and the Finished
    /// that closes the answer verified, in the main handshake or after it. False for a client that declined under
    /// [`ClientAuthMode::Optional`].
    #[must_use]
    pub const fn client_authenticated(&self) -> bool {
        self.client_authenticated
    }

    /// The scheme of the client's most recent accepted `CertificateVerify`.
    #[must_use]
    pub fn client_signature_scheme(&self) -> Option<SignatureScheme> {
        self.client_scheme.map(SignatureScheme)
    }

    /// True when the client sent `post_handshake_auth` (RFC 9846, 4.3.6).
    #[must_use]
    pub fn post_handshake_auth_offered(&self) -> bool {
        self.client
            .as_ref()
            .is_some_and(|c| c.ext(ext::POST_HANDSHAKE_AUTH).is_some())
    }

    /// Requests client authentication after the handshake (RFC 9846, 4.7.2), with the given
    /// `certificate_request_context`. The context must be unpredictable to the client (4.4.2: the crate has no
    /// randomness, so the caller draws it), between 1 and 255 octets, and not one used before on this connection.
    /// The CertificateRequest is queued as a handshake message at the application level; the answer is judged like
    /// the main handshake's under [`ClientAuthConfig::mode`]. Up to eight requests may be outstanding.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake completes or after the connection ended, without
    /// [`ServerConfig::client_auth`] or an Authenticator, when the client did not send `post_handshake_auth`, for a
    /// context of the wrong length or one used before, or with too many requests outstanding.
    pub fn request_client_authentication(&mut self, context: &[u8]) -> Result<()> {
        if self.state != State::Connected || self.closure.write {
            return Err(Error::Invalid("connection not open"));
        }
        if self.cfg.client_auth.is_none() || self.authenticator.is_none() {
            return Err(Error::Invalid("client authentication is not configured"));
        }
        // 4.4.2: a server authenticating with an external PSK MUST NOT request post-handshake authentication either.
        if self.psk_kind == Some(PskKind::External) {
            return Err(Error::Invalid(
                "an external PSK is not combined with certificate authentication",
            ));
        }
        if !self.post_handshake_auth_offered() {
            return Err(Error::Invalid(
                "the client did not offer post_handshake_auth",
            ));
        }
        if context.is_empty() || context.len() > 255 {
            return Err(Error::Invalid("certificate_request_context length"));
        }
        if self.pha_used.iter().any(|c| c == context) {
            return Err(Error::Invalid(
                "certificate_request_context was used before",
            ));
        }
        if self.pha_requests.len() >= MAX_OUTSTANDING_REQUESTS {
            return Err(Error::Invalid("too many outstanding requests"));
        }
        let mut th = self
            .post_handshake
            .clone()
            .ok_or(Error::Invalid("no transcript"))?;
        let message = self.certificate_request(context)?;
        th.update(&message);
        self.pha_used.push(context.to_vec());
        self.pha_requests.push(PhaRequest {
            context: context.to_vec(),
            th,
        });
        self.out.push_back(Action::SendHandshake {
            level: Level::Application,
            message,
        });
        Ok(())
    }

    /// A CertificateRequest (RFC 9846, 4.4.2): the context, `signature_algorithms` (the configured schemes a
    /// CertificateVerify may carry), `signature_algorithms_cert` when other schemes were configured (the
    /// certificates' own), and `certificate_authorities` when listed.
    fn certificate_request(&self, context: &[u8]) -> Result<Vec<u8>> {
        let ca = self
            .cfg
            .client_auth
            .as_ref()
            .ok_or(Error::Invalid("client authentication is not configured"))?;
        let cv: Vec<u16> = ca
            .signature_algorithms
            .iter()
            .map(|s| s.0)
            .filter(|s| valid_in_certificate_verify(*s))
            .collect();
        let mut exts = Writer::new();
        exts.u16(ext::SIGNATURE_ALGORITHMS);
        exts.vec16(|e| {
            e.vec16(|l| {
                for s in &cv {
                    l.u16(*s);
                }
                Ok(())
            })
        })?;
        if cv.len() != ca.signature_algorithms.len() {
            exts.u16(ext::SIGNATURE_ALGORITHMS_CERT);
            exts.vec16(|e| {
                e.vec16(|l| {
                    for s in &ca.signature_algorithms {
                        l.u16(s.0);
                    }
                    Ok(())
                })
            })?;
        }
        if !ca.certificate_authorities.is_empty() {
            exts.u16(ext::CERTIFICATE_AUTHORITIES);
            exts.vec16(|e| {
                e.vec16(|l| {
                    for name in &ca.certificate_authorities {
                        l.vec16(|n| {
                            n.bytes(name);
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })?;
        }
        let mut w = Writer::new();
        w.vec8(|c| {
            c.bytes(context);
            Ok(())
        })?;
        w.vec16(|e| {
            e.bytes(exts.as_slice());
            Ok(())
        })?;
        frame(ht::CERTIFICATE_REQUEST, w.as_slice())
    }

    /// Reads a client's Certificate (RFC 9846, 4.5.1) for the request with `context`: the chain, or `None` for an
    /// empty one (which `Required` turns into `certificate_required`).
    fn read_client_certificate<'a>(
        &self,
        context: &[u8],
        body: &'a [u8],
    ) -> Result<Option<Vec<&'a [u8]>>> {
        let c = crate::tls13_msg::parse_certificate(body)?;
        if c.context != context {
            return Err(alert(Alert::IllegalParameter));
        }
        // 4.5.1: extensions in the client's Certificate must correspond to ones of the CertificateRequest, which
        // carries no `status_request`: any entry extension is unsolicited.
        if c.entries.iter().any(|(_, exts)| !exts.is_empty()) {
            return Err(alert(Alert::UnsupportedExtension));
        }
        if c.entries.is_empty() {
            let required = self
                .cfg
                .client_auth
                .as_ref()
                .is_some_and(|a| a.mode == ClientAuthMode::Required);
            if required {
                return Err(alert(Alert::CertificateRequired));
            }
            return Ok(None);
        }
        Ok(Some(c.entries.iter().map(|(d, _)| *d).collect()))
    }

    /// Hands a client CertificateVerify to the Authenticator (RFC 9846, 4.5.2): `th` is the Handshake Context
    /// through the client's Certificate.
    fn judge_client(&mut self, th: &Transcript, chain: &[Vec<u8>], body: &[u8]) -> Result<()> {
        let (scheme, signature) = crate::tls13_msg::parse_certificate_verify(body)?;
        let listed = self
            .cfg
            .client_auth
            .as_ref()
            .is_some_and(|a| a.signature_algorithms.iter().any(|s| s.0 == scheme));
        if !valid_in_certificate_verify(scheme) || !listed {
            return Err(alert(Alert::IllegalParameter));
        }
        let content = certificate_verify_content(false, &th.current());
        let Some(auth) = self.authenticator.as_mut() else {
            return Err(alert(Alert::InternalError));
        };
        let certificates: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        let verdict = auth.authenticate_client(&ClientAuth {
            version: ProtocolVersion::Tls13,
            server_name: self.server_name.as_deref(),
            certificates,
            scheme: SignatureScheme(scheme),
            signed_content: &content,
            signature,
        });
        match verdict {
            Verdict::Accept => {}
            Verdict::Reject(a) => return Err(alert(a)),
            Verdict::Defer => return Err(alert(Alert::InternalError)),
        }
        self.scheme_pending = Some(scheme);
        Ok(())
    }

    fn on_client_certificate(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let chain = self
            .read_client_certificate(&[], body)?
            .map(|c| c.iter().map(|d| d.to_vec()).collect::<Vec<_>>());
        let th = self
            .transcript
            .as_mut()
            .ok_or(Error::Invalid("no transcript"))?;
        th.update(raw);
        if let Some(chain) = chain {
            self.client_chain = chain;
            self.state = State::WaitClientCertificateVerify;
        } else {
            self.client_finished_hash = th.current();
            self.state = State::WaitClientFinished;
        }
        Ok(())
    }

    fn on_client_certificate_verify(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let th = self
            .transcript
            .clone()
            .ok_or(Error::Invalid("no transcript"))?;
        let chain = self.client_chain.clone();
        self.judge_client(&th, &chain, body)?;
        let th = self
            .transcript
            .as_mut()
            .ok_or(Error::Invalid("no transcript"))?;
        th.update(raw);
        self.client_finished_hash = th.current();
        self.state = State::WaitClientFinished;
        Ok(())
    }

    /// The client's Finished verified: what its CertificateVerify proved now counts.
    fn accept_client(&mut self) {
        if let Some(scheme) = self.scheme_pending.take() {
            self.client_scheme = Some(scheme);
            self.client_authenticated = true;
        }
    }

    /// A message of a post-handshake authentication response (RFC 9846, 4.7.2). The three messages of a response
    /// must follow one another: while one is under way, only its next message is acceptable.
    fn on_post_handshake_auth(&mut self, t: u8, raw: &[u8], body: &[u8]) -> Result<()> {
        match (self.pha_active, t) {
            (None, ht::CERTIFICATE) => {
                let c = crate::tls13_msg::parse_certificate(body)?;
                let Some(i) = self
                    .pha_requests
                    .iter()
                    .position(|r| r.context == c.context)
                else {
                    return Err(alert(Alert::UnexpectedMessage));
                };
                let context = self.pha_requests[i].context.clone();
                let chain = self
                    .read_client_certificate(&context, body)?
                    .map(|c| c.iter().map(|d| d.to_vec()).collect::<Vec<_>>());
                self.pha_requests[i].th.update(raw);
                match chain {
                    Some(chain) => {
                        self.client_chain = chain;
                        self.pha_active = Some((i, PhaStep::Verify));
                    }
                    None => self.pha_active = Some((i, PhaStep::Finished)),
                }
                Ok(())
            }
            (Some((i, PhaStep::Verify)), ht::CERTIFICATE_VERIFY) => {
                let th = self.pha_requests[i].th.clone();
                let chain = self.client_chain.clone();
                self.judge_client(&th, &chain, body)?;
                self.pha_requests[i].th.update(raw);
                self.pha_active = Some((i, PhaStep::Finished));
                Ok(())
            }
            (Some((i, PhaStep::Finished)), ht::FINISHED) => {
                let alg = self.alg.ok_or(Error::Invalid("no hash"))?;
                let base = self
                    .secrets
                    .client_application_traffic
                    .clone()
                    .ok_or(Error::Invalid("no secret"))?;
                if body.len() != alg.len() {
                    return Err(Error::Invalid("Finished length"));
                }
                let expected =
                    finished_verify_data(alg, base.as_bytes(), &self.pha_requests[i].th.current())?;
                if !ct::eq(&expected, body) {
                    return Err(alert(Alert::DecryptError));
                }
                self.pha_requests.remove(i);
                self.pha_active = None;
                self.accept_client();
                Ok(())
            }
            _ => Err(alert(Alert::UnexpectedMessage)),
        }
    }

    /// Switches on session resumption (see [`crate::tls13_server_resume`]): a valid ticket in a `pre_shared_key`
    /// offer is accepted with `psk_dhe_ke` (and `psk_ke` when [`Resumption13::allow_psk_ke`] is set) and
    /// `NewSessionTicket` messages follow the client's Finished.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` for a ticket lifetime outside 1 to 604800 seconds.
    pub fn with_resumption(mut self, resumption: Resumption13) -> Result<Self> {
        resumption.validate()?;
        self.resume = Some(Box::new(resumption));
        Ok(self)
    }

    /// Accepts externally provisioned PSKs, found by identity through the [`ExternalPskConfig`]'s store (RFC 9846
    /// sections 2.2, 4.3.9 and 4.3.11). With one selected the handshake has no Certificate and no CertificateRequest,
    /// whatever [`ServerConfig::client_auth`] says (section 4.4.2, appendix F.1), and no post-handshake request is
    /// possible. Without this call an external identity is just an unknown identity.
    #[must_use]
    pub fn with_external_psks(mut self, external: ExternalPskConfig) -> Self {
        self.external = Some(external);
        self
    }

    /// Switches on 0-RTT under `policy`; **without this call early data is never accepted** (decision D23). The
    /// policy's replay defence is consulted last, for a ClientHello that passed every other test of RFC 9846
    /// section 4.3.10: first PSK selected, version, cipher suite and ALPN protocol those of the PSK, no HelloRetryRequest,
    /// a ticket age within [`EarlyDataPolicy::freshness_window_ms`]. The tickets this server issues then carry
    /// `early_data` with [`EarlyDataPolicy::max_early_data_size`].
    ///
    /// [`ReplayDefence::SingleUseTickets`] works only with a [`Resumption13`] that has a ledger ([`Resumption13::ledger`]);
    /// without one the defence is not there and early data is rejected (fail closed), and no ticket advertises it.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when `max_early_data_size` is zero or the freshness window is zero.
    pub fn with_early_data(mut self, policy: EarlyDataPolicy) -> Result<Self> {
        if policy.max_early_data_size == 0 || policy.freshness_window_ms == 0 {
            return Err(Error::Invalid(
                "early data policy needs a size and a window",
            ));
        }
        self.early_policy = Some(policy);
        Ok(self)
    }

    /// Sets the caller's clock (milliseconds on the scale of [`Resumption13::now_ms`]): it ages tickets and orders the
    /// anti-replay records. No effect without resumption, an external PSK or an early data policy.
    pub fn set_time(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
        if let Some(r) = self.resume.as_mut() {
            r.now_ms = now_ms;
        }
    }

    /// True when the handshake resumed a ticket (a PSK was accepted: no Certificate was sent).
    #[must_use]
    pub const fn is_resumed(&self) -> bool {
        self.resumed
    }

    /// The kind of PSK the handshake used ([`PskKind::Resumption`] for a ticket, [`PskKind::External`]), or `None` for a
    /// handshake with a certificate.
    #[must_use]
    pub const fn accepted_psk(&self) -> Option<PskKind> {
        self.psk_kind
    }

    /// True when the server accepted early data: the client's 0-RTT records are read under the early keys until its
    /// `EndOfEarlyData`.
    #[must_use]
    pub const fn early_data_accepted(&self) -> bool {
        self.early_accepted
    }

    /// True while early data may still arrive: accepted, and the client's `EndOfEarlyData` not yet received.
    #[must_use]
    pub fn early_data_open(&self) -> bool {
        self.state == State::WaitEndOfEarlyData
    }

    /// The most early data octets this connection may carry (zero when none was accepted).
    #[must_use]
    pub const fn early_data_limit(&self) -> u32 {
        self.early_limit
    }

    /// The early exporter (RFC 9846 section 7.5): a separate interface from the regular exporter, as the RFC recommends.
    /// It is bound to the ClientHello and the PSK, not to the server's random: it has the replay caveats of 0-RTT
    /// (section 2.3).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when early data was not accepted, and the exporter's own limits.
    pub fn export_early_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>> {
        let alg = self.alg.ok_or(Error::Invalid("no early exporter"))?;
        if !self.early_accepted {
            return Err(Error::Invalid("no early exporter"));
        }
        crate::tls13_resume::export(
            alg,
            self.secrets.early_exporter_secret(),
            label,
            context,
            length,
        )
    }

    /// A PSK that can be selected: the secret, its kind, what it allows for 0-RTT, and the key exchange modes this
    /// server accepts with it.
    fn candidate(&mut self, identity: &[u8], obfuscated: u32, hash: KdfHash) -> Option<Candidate> {
        if let Some(r) = &self.resume {
            if let Some(o) = r.open(identity, obfuscated, hash) {
                return Some(Candidate {
                    psk: o.psk,
                    kind: PskKind::Resumption,
                    early: o.early,
                    age: Some((o.age_ms, o.skew_ms)),
                    ke: r.allow_psk_ke,
                    dhe: true,
                });
            }
        }
        let x = self.external.as_mut()?;
        let p = x.store.lookup(identity)?;
        // A PSK is bound to one hash and the cipher suite is chosen already (4.3.11): another hash is not selectable.
        if p.hash() != hash {
            return None;
        }
        Some(Candidate {
            psk: crate::resume::Secret::new(p.secret().to_vec()),
            kind: PskKind::External,
            early: p.early_data().map(|e| EarlyOffer {
                suite: e.suite,
                alpn: e.alpn.clone(),
                max: e.max_early_data_size,
            }),
            age: None,
            ke: x.psk_ke,
            dhe: x.psk_dhe_ke,
        })
    }

    /// Looks at the `pre_shared_key` of the ClientHello being answered and returns the PSK to use, or `None` for a
    /// handshake with a certificate.
    ///
    /// The identities are tried in order; the first that is known (a ticket that opens, or an external PSK the store
    /// returns), has the hash of the negotiated suite and whose key exchange mode the client listed and this server
    /// accepts is selected, and only its binder is validated (RFC 9846 section 4.3.11); a binder that does not match
    /// aborts with `decrypt_error`. `dhe_ok` says whether a `psk_dhe_ke` exchange is possible with this ClientHello
    /// (a usable `key_share`); `psk_dhe_ke` is preferred when it is, `psk_ke` is used when it is not and the client
    /// and the server both allow it.
    fn accept_psk(
        &mut self,
        raw: &[u8],
        h: &Hello,
        alg: HashAlg,
        after_retry: bool,
        dhe_ok: bool,
    ) -> Result<Option<Accepted>> {
        // Without resumption or external PSK settings the offer is ignored, unparsed (a full handshake follows).
        if self.resume.is_none() && self.external.is_none() {
            return Ok(None);
        }
        let Some(offer) = h.ext(ext::PRE_SHARED_KEY) else {
            return Ok(None);
        };
        // RFC 9846 4.3.11: it must be the last extension, and psk_key_exchange_modes must accompany it (4.3.9).
        if h.extensions.last().map(|(t, _)| *t) != Some(ext::PRE_SHARED_KEY) {
            return Err(alert(Alert::IllegalParameter));
        }
        let Some(modes) = h.ext(ext::PSK_KEY_EXCHANGE_MODES) else {
            return Err(alert(Alert::MissingExtension));
        };
        let (client_ke, client_dhe) = parse_modes(modes)?;
        if !client_ke && !client_dhe {
            return Ok(None);
        }
        let hash = match alg {
            HashAlg::Sha256 => KdfHash::Sha256,
            HashAlg::Sha384 => KdfHash::Sha384,
        };
        let prefix: Vec<u8> = if after_retry {
            self.retry_prefix.clone()
        } else {
            Vec::new()
        };
        let offered = decode_offered_psks(offer).map_err(|_| Error::Alert(Alert::DecodeError))?;
        // The extension is the last in the message, so its binders list ends the message (4.3.11).
        let cut = raw
            .len()
            .checked_sub(offer.len() - offered.binders_offset)
            .ok_or(Error::Alert(Alert::DecodeError))?;
        for (i, (identity, obfuscated)) in offered.identities.iter().enumerate() {
            let Some(c) = self.candidate(identity, *obfuscated, hash) else {
                continue;
            };
            let dhe = dhe_ok && client_dhe && c.dhe;
            let ke = !dhe && client_ke && c.ke;
            if !dhe && !ke {
                continue;
            }
            let binder = &offered.binders[i];
            match hash {
                KdfHash::Sha256 => verify_psk_binder_for::<Sha256>(
                    c.kind,
                    c.psk.as_bytes(),
                    &prefix,
                    &raw[..cut],
                    binder,
                )?,
                KdfHash::Sha384 => verify_psk_binder_for::<Sha384>(
                    c.kind,
                    c.psk.as_bytes(),
                    &prefix,
                    &raw[..cut],
                    binder,
                )?,
            }
            // The check in `open` and this spend are two steps; the spend is the one that decides, so a ticket
            // presented on two connections at once resumes on only one of them (8.1).
            if c.kind == PskKind::Resumption
                && !self.resume.as_ref().is_some_and(|r| r.spend(identity))
            {
                continue;
            }
            let index = u16::try_from(i).map_err(|_| Error::Alert(Alert::IllegalParameter))?;
            return Ok(Some(Accepted {
                index,
                psk: c.psk,
                kind: c.kind,
                ke,
                binder: binder.clone(),
                identity: identity.clone(),
                early: c.early,
                age: c.age,
            }));
        }
        Ok(None)
    }

    /// Whether early data is accepted with the selected PSK (RFC 9846 sections 4.3.10 and 8): every test must pass, and
    /// the replay defence is asked last, because asking records the ClientHello. Anything that fails rejects the early
    /// data only; the handshake goes on as 1-RTT.
    fn early_data_decision(&mut self, h: &Hello, suite: CipherSuite, acc: &Accepted) -> bool {
        // The client offered it, in a first ClientHello with no retry before (4.2.2: early data is not permitted after
        // a HelloRetryRequest; `on_second_client_hello` refuses a second hello that has it).
        if !h.early_data || self.retry.is_some() {
            return false;
        }
        let (now, selected_alpn) = (self.now_ms, self.selected_alpn.clone());
        let single_use = self.resume.as_ref().is_some_and(|r| r.single_use());
        let Some(policy) = self.early_policy.as_mut() else {
            return false;
        };
        // 4.3.10: the first PSK of the list, with the version, suite and ALPN protocol associated with it.
        if acc.index != 0 {
            return false;
        }
        let Some(e) = &acc.early else {
            return false;
        };
        if e.suite != suite.0 || e.alpn != selected_alpn {
            return false;
        }
        if e.max.min(policy.max_early_data_size) == 0 {
            return false;
        }
        // 8.3: the age the client reports must be near the age the server computes (tickets only).
        if let Some((_, skew)) = acc.age {
            if skew > policy.freshness_window_ms {
                return false;
            }
        }
        let fresh = match &mut policy.replay {
            // 8.1: the ledger spent the ticket in `accept_psk`, so this ClientHello is the only one it resumes.
            ReplayDefence::SingleUseTickets => acc.kind == PskKind::Resumption && single_use,
            // 8.2: the validated binder is the storage key.
            ReplayDefence::ClientHelloRecording(store) => store.record(&ReplayQuery {
                binder: &acc.binder,
                identity: &acc.identity,
                now_ms: now,
                ticket_age_ms: acc.age.map(|(a, _)| a),
                freshness_window_ms: policy.freshness_window_ms,
            }),
        };
        if fresh {
            self.early_limit = e.max.min(policy.max_early_data_size);
        }
        fresh
    }

    fn validate(
        cfg: &ServerConfig,
        inputs: &ServerInputs,
        extra: &ExtraSecrets,
        signer: &S,
    ) -> Result<()> {
        if cfg.cipher_suites.is_empty() || cfg.cipher_suites.iter().any(|s| s.hash().is_none()) {
            return Err(Error::Unsupported("cipher suite"));
        }
        if cfg.groups.is_empty() {
            return Err(Error::Invalid("no group"));
        }
        for (i, g) in cfg.groups.iter().enumerate() {
            let have = match *g {
                NamedGroup::X25519 => inputs.x25519_secret.is_some(),
                NamedGroup::SECP256R1 => inputs.p256_secret.is_some(),
                NamedGroup::SECP384R1 => inputs.p384_secret.is_some(),
                NamedGroup(0x0019 | 0x0100..=0x0104) => extra.has(g.0),
                _ => return Err(Error::Unsupported("group")),
            };
            if !have {
                return Err(Error::Invalid("group without a secret"));
            }
            if cfg.groups[..i].contains(g) {
                return Err(Error::Invalid("duplicate group"));
            }
        }
        if cfg.certificate_chain.is_empty()
            || cfg
                .certificate_chain
                .iter()
                .any(|c| c.is_empty() || c.len() >= 1 << 24)
        {
            return Err(Error::Invalid("certificate chain"));
        }
        if !valid_in_certificate_verify(signer.scheme().0) {
            return Err(Error::Unsupported("signature scheme in CertificateVerify"));
        }
        if inputs.random == HELLO_RETRY_REQUEST_RANDOM
            || inputs.random[24..] == DOWNGRADE_TLS12
            || inputs.random[24..] == DOWNGRADE_TLS11
        {
            return Err(Error::Invalid("server random is a reserved value"));
        }
        if cfg
            .retry_cookie
            .as_ref()
            .is_some_and(|c| c.is_empty() || c.len() > 0xffff)
        {
            return Err(Error::Invalid("cookie length"));
        }
        if cfg.alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
            return Err(Error::Invalid("ALPN protocol length"));
        }
        if let Some(ca) = &cfg.client_auth {
            // At least one scheme a CertificateVerify may carry, and names that fit `certificate_authorities`
            // (4.3.4: each `<1..2^16-1>`, the list `<3..2^16-1>`).
            if !ca
                .signature_algorithms
                .iter()
                .any(|s| valid_in_certificate_verify(s.0))
            {
                return Err(Error::Invalid("client_auth: no usable signature algorithm"));
            }
            let total: usize = ca.certificate_authorities.iter().map(|n| n.len() + 2).sum();
            if ca.certificate_authorities.iter().any(Vec::is_empty) || total > 0xffff - 2 {
                return Err(Error::Invalid("client_auth: certificate_authorities"));
            }
            if ca.signature_algorithms.len() > 0x7ff0 {
                return Err(Error::Invalid("client_auth: signature_algorithms"));
            }
        }
        if cfg.server_names.iter().any(String::is_empty) {
            return Err(Error::Invalid("empty server name"));
        }
        let mut seen: Vec<u16> = Vec::new();
        for e in &cfg.extensions {
            let typ = match e {
                ServerExtension::ServerName => ext::SERVER_NAME,
                ServerExtension::Alpn => ext::ALPN,
                ServerExtension::Raw { typ, data } => {
                    if data.len() > 0xffff {
                        return Err(Error::Invalid("extension length"));
                    }
                    // `early_data` is refused (D5); the two with their own entries must use them; the rest must be
                    // valid in EncryptedExtensions or unknown to the table.
                    if matches!(*typ, ext::EARLY_DATA | ext::SERVER_NAME | ext::ALPN)
                        || (ext::KNOWN.contains(typ) && !ext::IN_ENCRYPTED_EXTENSIONS.contains(typ))
                    {
                        return Err(Error::Invalid(
                            "extension not allowed in EncryptedExtensions",
                        ));
                    }
                    *typ
                }
            };
            if seen.contains(&typ) {
                return Err(Error::Invalid("duplicate extension"));
            }
            seen.push(typ);
        }
        Ok(())
    }

    /// Takes the next requested action, or `None` when there is none.
    pub fn poll(&mut self) -> Option<Action> {
        self.out.pop_front()
    }

    /// True when the handshake is complete and the connection is open for application data.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.state == State::Connected && !self.closure.write
    }

    /// True when the connection has ended with an error (sent or received).
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.state == State::Failed
    }

    /// True when the peer sent `close_notify`.
    #[must_use]
    pub fn peer_closed(&self) -> bool {
        self.closure.peer
    }

    /// The caller's signer, for reading back what it recorded.
    #[must_use]
    pub fn signer(&self) -> &S {
        &self.signer
    }

    /// The negotiated cipher suite, once chosen.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.suite
    }

    /// The group of the key exchange, once the ServerHello is built.
    #[must_use]
    pub fn named_group(&self) -> Option<NamedGroup> {
        self.group
    }

    /// The secrets derived so far; see [`ServerSecrets`].
    #[must_use]
    pub fn secrets(&self) -> &ServerSecrets {
        &self.secrets
    }

    /// The host name the client sent in `server_name`, if any (ASCII, as sent).
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// The protocol names the client offered in ALPN, in its order (empty when it offered none).
    #[must_use]
    pub fn client_alpn(&self) -> &[Vec<u8>] {
        self.client.as_ref().map_or(&[], |c| c.alpn.as_slice())
    }

    /// The ALPN protocol the server selected, if any.
    #[must_use]
    pub fn alpn(&self) -> Option<&[u8]> {
        self.selected_alpn.as_deref()
    }

    /// The extensions of the (last) ClientHello, in order, as `(type, extension_data)`; the engine interprets only
    /// the ones listed in the module documentation, the rest (for example `record_size_limit`) are the caller's.
    #[must_use]
    pub fn client_extensions(&self) -> &[(u16, Vec<u8>)] {
        self.client
            .as_ref()
            .map_or(&[], |c| c.extensions.as_slice())
    }

    /// True when the ClientHello offered `early_data` and the server did **not** accept it: the record layer must skip
    /// the records the client may have sent under the early traffic key (RFC 9846 section 4.3.10, first two bullets).
    #[must_use]
    pub fn early_data_offered(&self) -> bool {
        !self.early_accepted
            && (self.client.as_ref().is_some_and(|c| c.early_data)
                || self.retry.as_ref().is_some_and(|r| r.hello.early_data))
    }

    /// True once a HelloRetryRequest was sent.
    #[must_use]
    pub fn retry_sent(&self) -> bool {
        self.retry.is_some()
    }

    /// True once the ServerHello was built (the handshake keys are installed from then on).
    #[must_use]
    pub fn server_hello_sent(&self) -> bool {
        self.hello_sent
    }

    fn fail(&mut self, a: Alert) {
        if self.state != State::Failed {
            self.state = State::Failed;
            self.out.push_back(Action::Alert(a));
        }
        self.secrets = ServerSecrets::default();
        self.ephemerals.clear();
        self.client_finished_hash.clear();
    }

    /// Processes one complete handshake message (header included).
    ///
    /// On `Err(Error::Alert(a))` the connection is over: the engine has queued `Action::Alert(a)` (send it, then
    /// close) and holds no secrets any more.
    ///
    /// # Errors
    ///
    /// `Error::Alert` as above; the alert is `unexpected_message` for a message out of order or after the failure.
    pub fn handle_message(&mut self, msg: &[u8]) -> Result<()> {
        if matches!(self.state, State::Failed | State::Closed) {
            return Err(alert(Alert::UnexpectedMessage));
        }
        match self.dispatch(msg) {
            Ok(()) => Ok(()),
            Err(e) => {
                let a = alert_of(e);
                self.fail(a);
                Err(alert(a))
            }
        }
    }

    fn dispatch(&mut self, msg: &[u8]) -> Result<()> {
        let (t, body) = split(msg)?;
        match (self.state, t) {
            (State::WaitClientHello, ht::CLIENT_HELLO) => self.on_client_hello(msg, body),
            (State::WaitClientHelloAfterRetry, ht::CLIENT_HELLO) => {
                self.on_second_client_hello(msg, body)
            }
            (State::WaitEndOfEarlyData, ht::END_OF_EARLY_DATA) => {
                self.on_end_of_early_data(msg, body)
            }
            (State::WaitClientCertificate, ht::CERTIFICATE) => {
                self.on_client_certificate(msg, body)
            }
            (State::WaitClientCertificateVerify, ht::CERTIFICATE_VERIFY) => {
                self.on_client_certificate_verify(msg, body)
            }
            (State::WaitClientFinished, ht::FINISHED) => self.on_finished(msg, body),
            (State::Connected, ht::CERTIFICATE | ht::CERTIFICATE_VERIFY | ht::FINISHED)
                if !self.pha_requests.is_empty() =>
            {
                self.on_post_handshake_auth(t, msg, body)
            }
            (State::Connected, ht::KEY_UPDATE) if self.pha_active.is_none() => {
                self.on_key_update(body)
            }
            _ => Err(alert(Alert::UnexpectedMessage)),
        }
    }

    // ----- ClientHello -----

    /// The checks and selections that depend on the configuration: returns the suite, and the offered group's
    /// share (`None` when no share is acceptable) together with the group to ask for in that case.
    fn select(&self, h: &Hello) -> Result<(CipherSuite, Selection)> {
        let suite = *self
            .cfg
            .cipher_suites
            .iter()
            .find(|s| h.suites.contains(&s.0))
            .ok_or(alert(Alert::HandshakeFailure))?;
        // A hello with a pre_shared_key may be answered without a certificate: the signature scheme is then
        // checked once the PSK is known not to be accepted (`require_signature_algorithms`).
        if h.ext(ext::PRE_SHARED_KEY).is_none() {
            self.require_signature_algorithms(h)?;
        }
        // No supported_groups and key_share (a psk_ke-only offer): only a PSK without a key exchange can follow; the
        // caller of `select` refuses the hello when no PSK is acceptable (`parse_hello` already required a
        // pre_shared_key here, 9.2).
        if h.groups.is_empty() {
            return Ok((suite, Selection::NoExchange));
        }
        let chosen = self
            .cfg
            .groups
            .iter()
            .find(|g| h.shares.iter().any(|(s, _)| *s == g.0));
        let selection = if let Some(g) = chosen {
            Selection::Share(*g)
        } else {
            let g = self
                .cfg
                .groups
                .iter()
                .find(|g| h.groups.contains(&g.0))
                .ok_or(alert(Alert::HandshakeFailure))?;
            Selection::Retry(*g)
        };
        Ok((suite, selection))
    }

    /// Certificate authentication needs `signature_algorithms` (RFC 9846, 4.3.3: a server that authenticates
    /// through a certificate and gets none MUST abort with `missing_extension`), and the scheme of the signer
    /// among them (4.5.2).
    fn require_signature_algorithms(&self, h: &Hello) -> Result<()> {
        let Some(sigalgs) = &h.sigalgs else {
            return Err(alert(Alert::MissingExtension));
        };
        if !sigalgs.contains(&self.signer.scheme().0) {
            return Err(alert(Alert::HandshakeFailure));
        }
        Ok(())
    }

    fn check_names_and_alpn(&mut self, h: &Hello) -> Result<()> {
        if self.cfg.require_server_name && h.server_name.is_none() {
            return Err(alert(Alert::MissingExtension));
        }
        if let Some(name) = &h.server_name {
            if !self.cfg.server_names.is_empty()
                && !self
                    .cfg
                    .server_names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(name))
            {
                return Err(alert(Alert::UnrecognizedName));
            }
        }
        self.selected_alpn = None;
        if !self.cfg.alpn.is_empty() && !h.alpn.is_empty() {
            let p = self
                .cfg
                .alpn
                .iter()
                .find(|p| h.alpn.contains(p))
                .ok_or(alert(Alert::NoApplicationProtocol))?;
            self.selected_alpn = Some(p.clone());
        }
        self.server_name.clone_from(&h.server_name);
        Ok(())
    }

    fn on_client_hello(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let h = parse_hello(body)?;
        // A cookie in a first ClientHello is one this server never issued (4.3.2).
        if h.cookie.is_some() {
            return Err(alert(Alert::IllegalParameter));
        }
        let (suite, selection) = self.select(&h)?;
        self.check_names_and_alpn(&h)?;
        let alg = suite.hash().ok_or(alert(Alert::HandshakeFailure))?;
        // A configured cookie round trip is always made, before anything else: a stateless defence (4.3.2) that a
        // PSK shortcut would defeat, and 0-RTT is never accepted across it (4.2.2).
        if self.cfg.retry_cookie.is_some() {
            let retry_group = match selection {
                Selection::Retry(g) => Some(g),
                Selection::Share(_) | Selection::NoExchange => None,
            };
            return self.send_hello_retry_request(raw, h, suite, alg, retry_group);
        }
        let mut th = Transcript::new(alg);
        th.update(raw);
        // Is a psk_dhe_ke exchange possible with this ClientHello? When it is not (no usable share) a psk_ke PSK can still
        // finish the handshake without a HelloRetryRequest; otherwise the server asks for the group it wants (4.2.4).
        let psk = self.accept_psk(
            raw,
            &h,
            alg,
            false,
            matches!(selection, Selection::Share(_)),
        )?;
        let group = match (&psk, selection) {
            (Some(p), _) if p.ke => None,
            (_, Selection::Share(g)) => Some(g),
            (None, Selection::Retry(g)) => {
                return self.send_hello_retry_request(raw, h, suite, alg, Some(g));
            }
            (Some(_), _) => return Err(alert(Alert::InternalError)),
            (None, Selection::NoExchange) => return Err(self.no_psk_alert()),
        };
        if psk.is_none() {
            self.require_psk_free_handshake()?;
            self.require_signature_algorithms(&h)?;
        }
        self.send_server_hello(th, &h, suite, alg, group, psk)?;
        self.client = Some(h);
        Ok(())
    }

    /// The alert for a ClientHello that offered no PSK this server accepts and gave no other way to go on.
    fn no_psk_alert(&self) -> Error {
        alert(if self.external.as_ref().is_some_and(|x| x.psk_only) {
            Alert::UnknownPskIdentity
        } else {
            Alert::HandshakeFailure
        })
    }

    /// A server configured to use PSKs only refuses a handshake with a certificate (4.3.11, 6.2: `unknown_psk_identity`).
    fn require_psk_free_handshake(&self) -> Result<()> {
        if self.external.as_ref().is_some_and(|x| x.psk_only) {
            return Err(alert(Alert::UnknownPskIdentity));
        }
        Ok(())
    }

    fn send_hello_retry_request(
        &mut self,
        raw: &[u8],
        h: Hello,
        suite: CipherSuite,
        alg: HashAlg,
        group: Option<NamedGroup>,
    ) -> Result<()> {
        let cookie = self.cfg.retry_cookie.clone();
        let mut exts = Writer::new();
        if let Some(g) = group {
            exts.u16(ext::KEY_SHARE);
            exts.vec16(|w| {
                w.u16(g.0);
                Ok(())
            })?;
        }
        if let Some(c) = &cookie {
            exts.u16(ext::COOKIE);
            exts.vec16(|w| {
                w.vec16(|x| {
                    x.bytes(c);
                    Ok(())
                })
            })?;
        }
        exts.u16(ext::SUPPORTED_VERSIONS);
        exts.vec16(|w| {
            w.u16(0x0304);
            Ok(())
        })?;
        let hrr = Self::hello_message(&HELLO_RETRY_REQUEST_RANDOM, &h.session_id, suite, &exts)?;
        // Transcript-Hash(ClientHello1, HelloRetryRequest, ...) with ClientHello1 replaced (4.1).
        let mut th = Transcript::new(alg);
        let h1 = alg.digest(raw);
        let h1_len = u8::try_from(h1.len()).map_err(|_| Error::TooLong("hash"))?;
        th.update(&[ht::MESSAGE_HASH, 0, 0, h1_len]);
        th.update(&h1);
        th.update(&hrr);
        // The binder of a resuming ClientHello2 covers the same prefix (RFC 9846 4.3.11.2).
        self.retry_prefix.clear();
        self.retry_prefix
            .extend_from_slice(&[ht::MESSAGE_HASH, 0, 0, h1_len]);
        self.retry_prefix.extend_from_slice(&h1);
        self.retry_prefix.extend_from_slice(&hrr);
        self.out.push_back(Action::SendHandshake {
            level: Level::Initial,
            message: hrr,
        });
        if !h.session_id.is_empty() {
            self.ccs_sent = true;
            self.out.push_back(Action::SendChangeCipherSpec);
        }
        self.suite = Some(suite);
        self.alg = Some(alg);
        self.transcript = Some(th);
        self.retry = Some(Retry {
            hello: h,
            suite,
            group: group.map(|g| g.0),
            cookie,
        });
        self.state = State::WaitClientHelloAfterRetry;
        Ok(())
    }

    fn hello_message(
        random: &[u8; 32],
        session_id: &[u8],
        suite: CipherSuite,
        exts: &Writer,
    ) -> Result<Vec<u8>> {
        let mut body = Writer::new();
        body.u16(0x0303);
        body.bytes(random);
        body.vec8(|w| {
            w.bytes(session_id);
            Ok(())
        })?;
        body.u16(suite.0);
        body.u8(0);
        body.vec16(|w| {
            w.bytes(exts.as_slice());
            Ok(())
        })?;
        frame(ht::SERVER_HELLO, body.as_slice())
    }

    fn on_second_client_hello(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let h = parse_hello(body)?;
        let r = self.retry.take().ok_or(alert(Alert::InternalError))?;
        let bad = alert(Alert::IllegalParameter);
        // The same ClientHello except the key share, cookie, early_data, padding and pre_shared_key (4.2.2).
        if h.random != r.hello.random
            || h.session_id != r.hello.session_id
            || h.suites_raw != r.hello.suites_raw
            || h.early_data
        {
            return Err(bad);
        }
        let free = [
            ext::KEY_SHARE,
            ext::EARLY_DATA,
            ext::COOKIE,
            ext::PADDING,
            ext::PRE_SHARED_KEY,
        ];
        for (t, d) in &r.hello.extensions {
            if !free.contains(t) && h.ext(*t) != Some(d.as_slice()) {
                return Err(bad);
            }
        }
        if h.extensions
            .iter()
            .any(|(t, _)| !free.contains(t) && r.hello.ext(*t).is_none())
        {
            return Err(bad);
        }
        match r.group {
            Some(g) => {
                if h.shares.len() != 1 || h.shares[0].0 != g {
                    return Err(bad);
                }
            }
            None => {
                if h.ext(ext::KEY_SHARE) != r.hello.ext(ext::KEY_SHARE) {
                    return Err(bad);
                }
            }
        }
        match (&r.cookie, &h.cookie) {
            (Some(sent), Some(echo)) if ct::eq(sent, echo) => {}
            (None, None) => {}
            _ => return Err(bad),
        }
        // The suite must be the one of the HelloRetryRequest (4.2.4).
        let (suite, selection) = self.select(&h)?;
        if suite != r.suite {
            return Err(bad);
        }
        self.check_names_and_alpn(&h)?;
        let group = match selection {
            Selection::Share(g) => Some(g),
            // A ClientHello with no groups at all: only a psk_ke PSK can follow.
            Selection::NoExchange => None,
            // Still no share the server accepts: a second HelloRetryRequest is not allowed (4.2.4).
            Selection::Retry(_) => return Err(bad),
        };
        let alg = self.alg.ok_or(alert(Alert::InternalError))?;
        let mut th = self.transcript.take().ok_or(alert(Alert::InternalError))?;
        th.update(raw);
        self.retry = Some(r);
        let psk = self.accept_psk(raw, &h, alg, true, group.is_some())?;
        let group = match &psk {
            Some(p) if p.ke => None,
            _ => group,
        };
        if psk.is_none() {
            if group.is_none() {
                return Err(self.no_psk_alert());
            }
            self.require_psk_free_handshake()?;
            self.require_signature_algorithms(&h)?;
        }
        self.send_server_hello(th, &h, suite, alg, group, psk)?;
        self.client = Some(h);
        Ok(())
    }

    // ----- the server's flight -----

    fn keys(alg: HashAlg, suite: CipherSuite, secret: &Secret) -> Result<TrafficKeys> {
        let key_len = suite.key_len().ok_or(Error::Unsupported("cipher suite"))?;
        let (key, iv) = traffic_key_and_iv(alg, secret.as_bytes(), key_len)?;
        Ok(TrafficKeys {
            suite,
            secret: secret.clone(),
            key,
            iv,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn send_server_hello(
        &mut self,
        mut th: Transcript,
        h: &Hello,
        suite: CipherSuite,
        alg: HashAlg,
        group: Option<NamedGroup>,
        psk: Option<Accepted>,
    ) -> Result<()> {
        // 0-RTT first: it needs the selected PSK, the suite and the ALPN protocol, all fixed by now.
        let early_on = match &psk {
            Some(p) => self.early_data_decision(h, suite, p),
            None => false,
        };
        let mut exts = Writer::new();
        // The (EC)DHE secret, or none for psk_ke (a PSK and no key_share, RFC 9846 section 4.3.9).
        let shared = if let Some(group) = group {
            let (_, eph) = self
                .ephemerals
                .iter()
                .find(|(id, _)| *id == group.0)
                .ok_or(alert(Alert::InternalError))?;
            let (_, client_share) = h
                .shares
                .iter()
                .find(|(g, _)| *g == group.0)
                .ok_or(alert(Alert::InternalError))?;
            let shared = eph.agree(client_share)?;
            exts.u16(ext::KEY_SHARE);
            exts.vec16(|w| {
                w.u16(group.0);
                w.vec16(|x| {
                    x.bytes(&eph.public());
                    Ok(())
                })
            })?;
            Some(shared)
        } else if psk.is_some() {
            None
        } else {
            return Err(alert(Alert::InternalError));
        };
        if let Some(p) = &psk {
            // The accepted identity (RFC 9846, 4.3.11); with the key_share above it is psk_dhe_ke, without it psk_ke.
            exts.u16(ext::PRE_SHARED_KEY);
            exts.vec16(|w| {
                w.u16(p.index);
                Ok(())
            })?;
        }
        exts.u16(ext::SUPPORTED_VERSIONS);
        exts.vec16(|w| {
            w.u16(0x0304);
            Ok(())
        })?;
        let sh = Self::hello_message(&self.random, &h.session_id, suite, &exts)?;
        // Transcript-Hash(ClientHello): what the early secrets are derived over (section 7.1). Early data is never
        // accepted after a HelloRetryRequest, so the transcript holds the ClientHello alone.
        let client_hello_hash = th.current();
        th.update(&sh);
        // Key schedule (RFC 9846, 7.1): the Early Secret is HKDF-Extract(0, PSK), the PSK being zeros without one.
        let zeros = Secret::zeros(alg.len());
        let early = alg.extract(
            &[],
            psk.as_ref().map_or(zeros.as_bytes(), |p| p.psk.as_bytes()),
        );
        self.resumed = psk.is_some();
        self.psk_kind = psk.as_ref().map(|p| p.kind);
        drop(psk);
        let early_keys = if early_on {
            let c_e = alg.derive(early.as_bytes(), b"c e traffic", &client_hello_hash)?;
            let e_exp = alg.derive(early.as_bytes(), b"e exp master", &client_hello_hash)?;
            let keys = Self::keys(alg, suite, &c_e)?;
            self.secrets.client_early_traffic = Some(c_e);
            self.secrets.early_exporter = Some(e_exp);
            Some(keys)
        } else {
            None
        };
        self.early_accepted = early_on;
        let empty_hash = alg.digest(b"");
        let derived = alg.derive(early.as_bytes(), b"derived", &empty_hash)?;
        // Without an (EC)DHE secret (psk_ke) the 0-value of Hash.length zeros is the input (section 7.1).
        let handshake = alg.extract(
            derived.as_bytes(),
            shared.as_ref().map_or(zeros.as_bytes(), Secret::as_bytes),
        );
        let hash = th.current();
        let c_hs = alg.derive(handshake.as_bytes(), b"c hs traffic", &hash)?;
        let s_hs = alg.derive(handshake.as_bytes(), b"s hs traffic", &hash)?;
        let derived2 = alg.derive(handshake.as_bytes(), b"derived", &empty_hash)?;
        let master = alg.extract(derived2.as_bytes(), zeros.as_bytes());
        let write = Self::keys(alg, suite, &s_hs)?;
        let read = Self::keys(alg, suite, &c_hs)?;
        self.secrets.early = Some(early);
        self.secrets.handshake = Some(handshake);
        self.secrets.master = Some(master.clone());
        self.secrets.client_handshake_traffic = Some(c_hs.clone());
        self.secrets.server_handshake_traffic = Some(s_hs.clone());
        self.ephemerals.clear();
        self.suite = Some(suite);
        self.alg = Some(alg);
        self.group = group;
        self.hello_sent = true;
        self.out.push_back(Action::SendHandshake {
            level: Level::Initial,
            message: sh,
        });
        // The dummy ChangeCipherSpec right after the first handshake message (Appendix E.4).
        if !h.session_id.is_empty() && !self.ccs_sent {
            self.ccs_sent = true;
            self.out.push_back(Action::SendChangeCipherSpec);
        }
        self.out.push_back(Action::SetWriteKeys {
            level: Level::Handshake,
            keys: write,
        });
        if let Some(keys) = early_keys {
            // Accepted early data: the client's records are read under the early keys until its EndOfEarlyData; the
            // handshake read keys wait for it (RFC 9846 sections 4.6 and 7.3).
            self.out.push_back(Action::SetReadKeys {
                level: Level::Early,
                keys,
            });
            self.pending_read = Some(read);
        } else {
            self.out.push_back(Action::SetReadKeys {
                level: Level::Handshake,
                keys: read,
            });
        }

        // EncryptedExtensions (4.4.1).
        let ee = self.encrypted_extensions(h)?;
        th.update(&ee);
        self.queue_handshake(ee);
        // A resumed handshake has no Certificate and no CertificateVerify (RFC 9846, 2.2), and a server
        // authenticating with a resumption PSK sends no CertificateRequest in the main handshake (4.4.2).
        if !self.resumed {
            if self.cfg.client_auth.is_some() && self.authenticator.is_none() {
                return Err(alert(Alert::InternalError));
            }
            if self
                .cfg
                .client_auth
                .as_ref()
                .is_some_and(|a| !a.post_handshake_only)
            {
                let cr = self.certificate_request(&[])?;
                th.update(&cr);
                self.queue_handshake(cr);
                self.request_sent = true;
            }
            th = self.certificate_flight(th)?;
        }
        // Finished (4.5.3).
        let verify = finished_verify_data(alg, s_hs.as_bytes(), &th.current())?;
        let fin = frame(ht::FINISHED, &verify)?;
        th.update(&fin);
        self.queue_handshake(fin);
        self.finish_flight(th, alg, suite, &master)
    }

    /// Certificate (4.5.1) and CertificateVerify (4.5.2), queued and added to the transcript.
    fn certificate_flight(&mut self, mut th: Transcript) -> Result<Transcript> {
        // Certificate (4.5.1): an empty context and a chain of entries with no extensions.
        let mut cert = Writer::new();
        cert.vec8(|_| Ok(()))?;
        cert.vec24(|list| {
            for c in &self.cfg.certificate_chain {
                list.vec24(|w| {
                    w.bytes(c);
                    Ok(())
                })?;
                list.vec16(|_| Ok(()))?;
            }
            Ok(())
        })?;
        let cert = frame(ht::CERTIFICATE, cert.as_slice())?;
        th.update(&cert);
        self.queue_handshake(cert);
        // CertificateVerify (4.5.2).
        let content = certificate_verify_content(true, &th.current());
        let signature = self
            .signer
            .sign(&content)
            .map_err(|_| alert(Alert::InternalError))?;
        let mut cv = Writer::new();
        cv.u16(self.signer.scheme().0);
        cv.vec16(|w| {
            w.bytes(&signature);
            Ok(())
        })
        .map_err(|_| alert(Alert::InternalError))?;
        let cv = frame(ht::CERTIFICATE_VERIFY, cv.as_slice())?;
        th.update(&cv);
        self.queue_handshake(cv);
        Ok(th)
    }

    /// The application secrets and keys after the server's Finished.
    fn finish_flight(
        &mut self,
        th: Transcript,
        alg: HashAlg,
        suite: CipherSuite,
        master: &Secret,
    ) -> Result<()> {
        // Application secrets over ClientHello...server Finished (7.1).
        let hash = th.current();
        let c_ap = alg.derive(master.as_bytes(), b"c ap traffic", &hash)?;
        let s_ap = alg.derive(master.as_bytes(), b"s ap traffic", &hash)?;
        let exporter = alg.derive(master.as_bytes(), b"exp master", &hash)?;
        let write_app = Self::keys(alg, suite, &s_ap)?;
        self.out.push_back(Action::SetWriteKeys {
            level: Level::Application,
            keys: write_app,
        });
        self.secrets.client_application_traffic = Some(c_ap);
        self.secrets.server_application_traffic = Some(s_ap);
        self.secrets.exporter = Some(exporter);
        self.client_finished_hash = hash;
        self.transcript = Some(th);
        self.state = if self.early_accepted {
            // The client's records come under the early keys until its EndOfEarlyData (4.6); no certificate was
            // requested (a PSK is selected), so nothing else can come first.
            State::WaitEndOfEarlyData
        } else if self.request_sent {
            State::WaitClientCertificate
        } else {
            State::WaitClientFinished
        };
        Ok(())
    }

    /// The client's `EndOfEarlyData` (RFC 9846 section 4.6): the 0-RTT records are over, what follows is protected
    /// by the handshake keys, and the client's Finished covers this message too (RFC 8448 section 4).
    fn on_end_of_early_data(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        // `struct {} EndOfEarlyData`: a body of any length is a decode error.
        if !body.is_empty() {
            return Err(alert(Alert::DecodeError));
        }
        let keys = self
            .pending_read
            .take()
            .ok_or(alert(Alert::InternalError))?;
        let th = self
            .transcript
            .as_mut()
            .ok_or(Error::Invalid("no transcript"))?;
        th.update(raw);
        self.client_finished_hash = th.current();
        self.out.push_back(Action::SetReadKeys {
            level: Level::Handshake,
            keys,
        });
        self.state = State::WaitClientFinished;
        Ok(())
    }

    fn queue_handshake(&mut self, message: Vec<u8>) {
        self.out.push_back(Action::SendHandshake {
            level: Level::Handshake,
            message,
        });
    }

    fn encrypted_extensions(&self, h: &Hello) -> Result<Vec<u8>> {
        let mut list = Writer::new();
        for e in &self.cfg.extensions {
            match e {
                ServerExtension::ServerName => {
                    if self.server_name.is_some() {
                        list.u16(ext::SERVER_NAME);
                        list.vec16(|_| Ok(()))?;
                    }
                }
                ServerExtension::Alpn => {
                    if let Some(p) = &self.selected_alpn {
                        list.u16(ext::ALPN);
                        list.vec16(|w| {
                            w.vec16(|l| {
                                l.vec8(|n| {
                                    n.bytes(p);
                                    Ok(())
                                })
                            })
                        })?;
                    }
                }
                ServerExtension::Raw { typ, data } => {
                    if *typ == ext::SUPPORTED_GROUPS || h.ext(*typ).is_some() {
                        list.u16(*typ);
                        list.vec16(|w| {
                            w.bytes(data);
                            Ok(())
                        })?;
                    }
                }
            }
        }
        if self.early_accepted {
            // 4.3.10: an empty early_data extension says the server will process the early data.
            list.u16(ext::EARLY_DATA);
            list.vec16(|_| Ok(()))?;
        }
        let mut body = Writer::new();
        body.vec16(|w| {
            w.bytes(list.as_slice());
            Ok(())
        })?;
        frame(ht::ENCRYPTED_EXTENSIONS, body.as_slice())
    }

    fn on_finished(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let alg = self.alg.ok_or(Error::Invalid("no hash"))?;
        let suite = self.suite.ok_or(Error::Invalid("no suite"))?;
        if body.len() != alg.len() {
            return Err(Error::Invalid("Finished length"));
        }
        let c_hs = self
            .secrets
            .client_handshake_traffic
            .clone()
            .ok_or(Error::Invalid("no secret"))?;
        let master = self
            .secrets
            .master
            .clone()
            .ok_or(Error::Invalid("no secret"))?;
        let c_ap = self
            .secrets
            .client_application_traffic
            .clone()
            .ok_or(Error::Invalid("no secret"))?;
        // The client's Finished covers the transcript through the server's Finished (4.5.3).
        let expected = finished_verify_data(alg, c_hs.as_bytes(), &self.client_finished_hash)?;
        if !ct::eq(&expected, body) {
            return Err(alert(Alert::DecryptError));
        }
        let th = self
            .transcript
            .as_mut()
            .ok_or(Error::Invalid("no transcript"))?;
        th.update(raw);
        if self.cfg.client_auth.is_some() {
            self.post_handshake = Some(th.clone());
        }
        let resumption = alg.derive(master.as_bytes(), b"res master", &th.current())?;
        self.accept_client();
        let read_app = Self::keys(alg, suite, &c_ap)?;
        self.out.push_back(Action::SetReadKeys {
            level: Level::Application,
            keys: read_app,
        });
        self.client_finished_hash.clear();
        self.out.push_back(Action::Complete);
        // NewSessionTicket messages, only to a client whose modes allow psk_dhe_ke (RFC 9846, 4.7.1, 4.3.9).
        let modes = self
            .client
            .as_ref()
            .and_then(|c| c.ext(ext::PSK_KEY_EXCHANGE_MODES))
            .and_then(|m| parse_modes(m).ok());
        // 4.3.9: no ticket that the client's modes make unusable.
        let wants = match (modes, self.resume.as_ref()) {
            (Some((ke, dhe)), Some(r)) => dhe || (ke && r.allow_psk_ke),
            _ => false,
        };
        // 0-RTT is announced only by a server that can defend it (8): a policy, and a defence that works with tickets.
        let early_max = self.early_policy.as_ref().and_then(|p| {
            let works = match &p.replay {
                ReplayDefence::SingleUseTickets => {
                    self.resume.as_ref().is_some_and(|r| r.single_use())
                }
                ReplayDefence::ClientHelloRecording(_) => true,
            };
            works.then_some(p.max_early_data_size)
        });
        if wants {
            let alpn = self.selected_alpn.clone();
            if let Some(r) = self.resume.as_mut() {
                for message in r.issue(
                    resumption.as_bytes(),
                    alg,
                    suite,
                    alpn.as_deref(),
                    early_max,
                )? {
                    self.out.push_back(Action::SendHandshake {
                        level: Level::Application,
                        message,
                    });
                }
            }
        }
        self.secrets.resumption = Some(resumption);
        self.state = State::Connected;
        Ok(())
    }

    // ----- after the handshake -----

    fn next_secret(&self, current: &Secret) -> Result<Secret> {
        let alg = self.alg.ok_or(Error::Invalid("no hash"))?;
        alg.expand_label(current.as_bytes(), b"traffic upd", b"", alg.len())
    }

    fn on_key_update(&mut self, body: &[u8]) -> Result<()> {
        let mut r = Reader::new(body);
        let request = r.u8()?;
        r.finish()?;
        if request > 1 {
            return Err(alert(Alert::IllegalParameter));
        }
        let alg = self.alg.ok_or(Error::Invalid("no hash"))?;
        let suite = self.suite.ok_or(Error::Invalid("no suite"))?;
        let cur = self
            .secrets
            .client_application_traffic
            .clone()
            .ok_or(Error::Invalid("no secret"))?;
        let next = self.next_secret(&cur)?;
        let keys = Self::keys(alg, suite, &next)?;
        self.secrets.client_application_traffic = Some(next);
        self.out.push_back(Action::SetReadKeys {
            level: Level::Application,
            keys,
        });
        self.update_requested_outstanding = false;
        // Past the sending limit of RFC 9846, 4.7.3 the request flag is ignored.
        if request == 1 && self.write_generation < (1 << 48) - 1 {
            self.send_key_update(false)?;
        }
        Ok(())
    }

    fn send_key_update(&mut self, request: bool) -> Result<()> {
        let alg = self.alg.ok_or(Error::Invalid("no hash"))?;
        let suite = self.suite.ok_or(Error::Invalid("no suite"))?;
        let cur = self
            .secrets
            .server_application_traffic
            .clone()
            .ok_or(Error::Invalid("no secret"))?;
        let next = self.next_secret(&cur)?;
        let keys = Self::keys(alg, suite, &next)?;
        // The KeyUpdate itself goes under the old keys (RFC 9846, 4.7.3).
        self.out.push_back(Action::SendHandshake {
            level: Level::Application,
            message: frame(ht::KEY_UPDATE, &[u8::from(request)])?,
        });
        self.secrets.server_application_traffic = Some(next);
        self.write_generation += 1;
        self.out.push_back(Action::SetWriteKeys {
            level: Level::Application,
            keys,
        });
        Ok(())
    }

    /// Updates the sending keys (RFC 9846, 4.7.3), asking the peer to do the same when `request_peer` is true.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete, after the connection ended, when a request is already
    /// outstanding and another is asked for, or when the number of updates reached 2^48 - 1.
    pub fn key_update(&mut self, request_peer: bool) -> Result<()> {
        if self.state != State::Connected || self.closure.write {
            return Err(Error::Invalid("connection not open"));
        }
        if request_peer && self.update_requested_outstanding {
            return Err(Error::Invalid("a KeyUpdate request is outstanding"));
        }
        if self.write_generation >= (1 << 48) - 1 {
            return Err(Error::Invalid("key update limit"));
        }
        self.send_key_update(request_peer)?;
        if request_peer {
            self.update_requested_outstanding = true;
        }
        Ok(())
    }

    /// Ends the connection for a reason outside the engine (the record layer found an error): queues `a` as the
    /// alert to send and forgets the secrets.
    pub fn abort(&mut self, a: Alert) {
        self.fail(a);
    }

    /// Records an alert received from the peer (RFC 9846, 6).
    ///
    /// `close_notify` after the handshake ends the peer's side; `user_canceled` is ignored (6.1 says to keep reading
    /// until `close_notify`); every other alert, known or not, is fatal, as is `close_notify` before the handshake
    /// completes.
    ///
    /// # Errors
    ///
    /// `Error::Alert` carrying the received alert when it ends the connection; nothing is sent in answer.
    pub fn receive_alert(&mut self, a: Alert) -> Result<()> {
        match a {
            Alert::CloseNotify if self.state == State::Connected => {
                self.closure.peer = true;
                Ok(())
            }
            Alert::UserCanceled => Ok(()),
            other => {
                self.state = State::Failed;
                self.secrets = ServerSecrets::default();
                self.ephemerals.clear();
                self.client_finished_hash.clear();
                Err(alert(other))
            }
        }
    }

    /// Closes the write side with `close_notify` (RFC 9846, 6.1). Nothing else is sent afterwards.
    pub fn close(&mut self) {
        if !self.closure.write && self.state != State::Failed {
            self.closure.write = true;
            self.out.push_back(Action::Alert(Alert::CloseNotify));
            if self.state == State::Connected && self.closure.peer {
                self.state = State::Closed;
            }
        }
    }
}

/// What the key share rules ask for.
#[derive(Clone, Copy)]
enum Selection {
    /// The client sent a share for this group: go ahead.
    Share(NamedGroup),
    /// No share is acceptable: ask for this group.
    Retry(NamedGroup),
    /// The ClientHello has no `supported_groups` and no `key_share` (RFC 9846 section 9.2 allows that with a
    /// `pre_shared_key`): only a `psk_ke` handshake can follow.
    NoExchange,
}

/// How far the sending side has got (monotonic).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Start,
    ApplicationKeys,
}

/// What to do with the next record while early data is being skipped.
enum Skip {
    /// More octets are needed to decide.
    Need,
    /// The record was discarded.
    Skipped,
    /// Process it normally.
    Proceed,
}

/// A TLS 1.3 server connection, sans-I/O: a [`ServerHandshake`] over the record layer. A test peer, see the module
/// documentation.
pub struct Server<S: Signer> {
    hs: ServerHandshake<S>,
    tx: Tls13Sender,
    rx: Tls13Receiver,
    hb: HandshakeBuffer,
    input: Vec<u8>,
    output: Vec<u8>,
    events: VecDeque<Event>,
    stage: Stage,
    complete: bool,
    dead: bool,
    early_checked: bool,
    skip: Option<usize>,
    probe: Option<(Tls13Suite, Vec<u8>)>,
    /// Accepted 0-RTT data, in the order it arrived (each item the plaintext of one record).
    early_data: VecDeque<Vec<u8>>,
    /// Octets of early data received.
    early_received: u64,
}

impl<S: Signer> fmt::Debug for Server<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("hs", &self.hs)
            .finish_non_exhaustive()
    }
}

impl<S: Signer> Server<S> {
    /// Starts a connection that waits for the ClientHello.
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::new`].
    pub fn new(cfg: ServerConfig, inputs: ServerInputs, signer: S) -> Result<Self> {
        Self::new_with_groups(cfg, inputs, ExtraSecrets::default(), signer)
    }

    /// As [`Server::new`] with secrets for secp521r1 or the finite-field groups; see
    /// [`ServerHandshake::new_with_groups`].
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::new_with_groups`].
    pub fn new_with_groups(
        cfg: ServerConfig,
        inputs: ServerInputs,
        extra: ExtraSecrets,
        signer: S,
    ) -> Result<Self> {
        let mut rx = Tls13Receiver::new();
        rx.set_endpoint(Endpoint::Server);
        Ok(Self {
            hs: ServerHandshake::new_with_groups(cfg, inputs, extra, signer)?,
            tx: Tls13Sender::new(),
            rx,
            hb: HandshakeBuffer::new(),
            input: Vec::new(),
            output: Vec::new(),
            events: VecDeque::new(),
            stage: Stage::Start,
            complete: false,
            dead: false,
            early_checked: false,
            skip: None,
            probe: None,
            early_data: VecDeque::new(),
            early_received: 0,
        })
    }

    /// Chooses how the record version field of what the client sends is checked (default
    /// [`RecordVersionPolicy::Strict`]: `0x0301` or `0x0303` on the initial `ClientHello`, `0x0303` on every other
    /// record, RFC 9846 sections 5.1 and 5.2; see `docs/notes/record-version.md`). Call it before feeding input.
    pub fn set_record_version_policy(&mut self, policy: RecordVersionPolicy) {
        self.rx.set_version_policy(policy);
    }

    /// The engine, for its secrets, the negotiated parameters, the signer and what the client offered.
    #[must_use]
    pub fn handshake(&self) -> &ServerHandshake<S> {
        &self.hs
    }

    /// Switches on session resumption; see [`ServerHandshake::with_resumption`].
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::with_resumption`].
    pub fn with_resumption(mut self, resumption: Resumption13) -> Result<Self> {
        self.hs = self.hs.with_resumption(resumption)?;
        Ok(self)
    }

    /// Gives the engine the Authenticator for client certificates; see
    /// [`ServerHandshake::with_client_authenticator`].
    #[must_use]
    pub fn with_client_authenticator(mut self, auth: Box<dyn Authenticator + Send>) -> Self {
        self.hs = self.hs.with_client_authenticator(auth);
        self
    }

    /// Requests client authentication after the handshake; see [`ServerHandshake::request_client_authentication`].
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::request_client_authentication`].
    pub fn request_client_authentication(&mut self, context: &[u8]) -> Result<()> {
        self.hs.request_client_authentication(context)?;
        self.pump()
    }

    /// Sets the caller's clock for tickets; see [`ServerHandshake::set_time`].
    pub fn set_time(&mut self, now_ms: u64) {
        self.hs.set_time(now_ms);
    }

    /// Accepts externally provisioned PSKs; see [`ServerHandshake::with_external_psks`].
    #[must_use]
    pub fn with_external_psks(mut self, external: ExternalPskConfig) -> Self {
        self.hs = self.hs.with_external_psks(external);
        self
    }

    /// Switches on 0-RTT under `policy` (off by default); see [`ServerHandshake::with_early_data`]. The early data
    /// the server accepts is read with [`Server::poll_early_data`]: it comes before the handshake is complete and is
    /// **replayable** (RFC 9846 section 8), so process it only if replaying it is harmless.
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::with_early_data`].
    pub fn with_early_data(mut self, policy: EarlyDataPolicy) -> Result<Self> {
        self.hs = self.hs.with_early_data(policy)?;
        Ok(self)
    }

    /// The next piece of accepted early data (the plaintext of one 0-RTT record), or `None`. Early data is
    /// delivered here, never as [`Event::ApplicationData`], so that an application cannot treat it like data of a
    /// completed handshake by accident.
    pub fn poll_early_data(&mut self) -> Option<Vec<u8>> {
        self.early_data.pop_front()
    }

    /// True when the server accepted the client's early data; see [`ServerHandshake::early_data_accepted`].
    #[must_use]
    pub fn early_data_accepted(&self) -> bool {
        self.hs.early_data_accepted()
    }

    /// The early exporter (RFC 9846 section 7.5); see [`ServerHandshake::export_early_keying_material`].
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::export_early_keying_material`].
    pub fn export_early_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>> {
        self.hs.export_early_keying_material(label, context, length)
    }

    /// Moves the sending and the receiving sequence numbers forward, as if that many records had gone each way, so
    /// that a test can reach the key usage limit without 2^24.5 records (see
    /// [`Tls13Sender::fast_forward_sequence`]). Both ends of a connection must be moved to the same value. Hidden
    /// from the documentation: it is not part of the API.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the traffic keys are installed or when a value is below the current one.
    #[doc(hidden)]
    pub fn fast_forward_sequences(&mut self, send: u64, receive: u64) -> Result<()> {
        self.tx.fast_forward_sequence(send)?;
        self.rx.fast_forward_sequence(receive)
    }

    /// True when the handshake is complete and this side has not closed.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.complete && !self.dead && self.hs.is_connected()
    }

    /// True after a fatal error or a received fatal alert.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// The octets to send to the peer since the last call.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// The next event, or `None`.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Consumes octets from the network (any amount, any split).
    ///
    /// # Errors
    ///
    /// `Error::Alert(a)`: the connection is over. For a locally detected error the alert record is already in
    /// [`Server::take_output`]; for an alert received from the peer ([`Event::AlertReceived`]) nothing is sent.
    pub fn handle_input(&mut self, data: &[u8]) -> Result<()> {
        if self.dead {
            return Err(Error::Alert(Alert::UnexpectedMessage));
        }
        self.input.extend_from_slice(data);
        match self.process() {
            Ok(()) | Err(Error::Truncated) => Ok(()),
            Err(Error::Alert(a)) => {
                self.input.clear();
                Err(Error::Alert(a))
            }
            Err(e) => {
                self.abort(Alert::InternalError)?;
                Err(e)
            }
        }
    }

    fn process(&mut self) -> Result<()> {
        loop {
            if self.dead || self.hs.peer_closed() {
                // Data after a closure alert is ignored (RFC 9846, 6.1).
                self.input.clear();
                return Ok(());
            }
            if self.skip.is_some() {
                match self.skip_early_data()? {
                    Skip::Need => return Ok(()),
                    Skip::Skipped => continue,
                    Skip::Proceed => {}
                }
            }
            let (rec, used) = match self.rx.read(&self.input) {
                Ok(x) => x,
                Err(Error::Truncated) => return Ok(()),
                Err(Error::Alert(a)) => {
                    self.abort(a)?;
                    return Err(Error::Alert(a));
                }
                Err(e) => {
                    self.abort(Alert::InternalError)?;
                    return Err(e);
                }
            };
            self.input.drain(..used);
            let Some(rec) = rec else {
                continue;
            };
            match rec.content_type {
                ContentType::Handshake => self.on_handshake(&rec.data)?,
                other => {
                    if let Err(Error::Alert(a)) = self.hb.reject_interleaving(other) {
                        self.abort(a)?;
                        return Err(Error::Alert(a));
                    }
                    match other {
                        ContentType::Alert => self.on_alert(&rec.data)?,
                        ContentType::ApplicationData if self.hs.early_data_open() => {
                            // Accepted 0-RTT data (RFC 9846 section 4.3.10). Only the payload counts against
                            // `max_early_data_size`; more than that ends the connection (section 4.7.1: SHOULD).
                            let n = u64::try_from(rec.data.len()).unwrap_or(u64::MAX);
                            self.early_received = self.early_received.saturating_add(n);
                            if self.early_received > u64::from(self.hs.early_data_limit()) {
                                self.abort(Alert::UnexpectedMessage)?;
                                return Err(Error::Alert(Alert::UnexpectedMessage));
                            }
                            if !rec.data.is_empty() {
                                self.early_data.push_back(rec.data);
                            }
                        }
                        ContentType::ApplicationData => {
                            if !self.complete {
                                self.abort(Alert::UnexpectedMessage)?;
                                return Err(Error::Alert(Alert::UnexpectedMessage));
                            }
                            if !rec.data.is_empty() {
                                self.events.push_back(Event::ApplicationData(rec.data));
                            }
                        }
                        _ => {
                            self.abort(Alert::UnexpectedMessage)?;
                            return Err(Error::Alert(Alert::UnexpectedMessage));
                        }
                    }
                }
            }
        }
    }

    /// Discards the records a client sent as early data that this server did not accept (RFC 9846, 4.3.10, first
    /// bullet): while the keys are still the plaintext ones (after a HelloRetryRequest) every protected record is
    /// dropped; under the handshake key a record that does not decrypt is dropped, up to the configured budget, and
    /// the first that decrypts ends the skipping.
    fn skip_early_data(&mut self) -> Result<Skip> {
        let h = match parse_tls_header(&self.input) {
            Ok(h) => h,
            Err(Error::Truncated) => return Ok(Skip::Need),
            // Let the receiver report it.
            Err(_) => return Ok(Skip::Proceed),
        };
        if h.content_type != ContentType::ApplicationData {
            return Ok(Skip::Proceed);
        }
        // A record over the length limit is a record_overflow whatever it carries (RFC 9846, 5.2): not early data,
        // and not worth waiting for its body. The receiver reports it.
        let limit = if self.rx.is_protected() {
            TLS13_MAX_CIPHERTEXT_LEN
        } else {
            MAX_PLAINTEXT_LEN
        };
        if usize::from(h.length) > limit {
            return Ok(Skip::Proceed);
        }
        let total = TLS_HEADER_LEN + usize::from(h.length);
        if self.input.len() < total {
            return Ok(Skip::Need);
        }
        let drop_it = if self.rx.is_protected() {
            let Some((suite, secret)) = &self.probe else {
                return Ok(Skip::Proceed);
            };
            let mut probe = Tls13Receiver::new();
            probe.set_version_policy(self.rx.version_policy());
            probe.install(*suite, secret)?;
            match probe.read(&self.input[..total]) {
                Err(Error::Alert(Alert::BadRecordMac)) => true,
                // It decrypts (or fails for another reason the real receiver reports): the end of the early data.
                _ => false,
            }
        } else {
            true
        };
        if !drop_it {
            self.stop_skipping();
            return Ok(Skip::Proceed);
        }
        let left = self.skip.unwrap_or(0);
        if left < total {
            self.abort(Alert::BadRecordMac)?;
            return Err(Error::Alert(Alert::BadRecordMac));
        }
        self.skip = Some(left - total);
        self.input.drain(..total);
        Ok(Skip::Skipped)
    }

    fn stop_skipping(&mut self) {
        self.skip = None;
        if let Some((_, s)) = &mut self.probe {
            ct::zeroize(s);
        }
        self.probe = None;
    }

    fn on_handshake(&mut self, fragment: &[u8]) -> Result<()> {
        if let Err(e) = self.hb.push(fragment) {
            let a = match e {
                Error::Alert(a) => a,
                _ => Alert::DecodeError,
            };
            self.abort(a)?;
            return Err(Error::Alert(a));
        }
        loop {
            let m = match self.hb.next_message() {
                Ok(Some(m)) => m,
                Ok(None) => return Ok(()),
                Err(_) => {
                    self.abort(Alert::DecodeError)?;
                    return Err(Error::Alert(Alert::DecodeError));
                }
            };
            let r = self.hs.handle_message(&m.encoded);
            if m.msg_type == ht::CLIENT_HELLO {
                // The initial ClientHello record may say 0x0301; everything after it, a second ClientHello
                // included, must say 0x0303 (RFC 9846 section 5.1).
                self.rx.set_version_negotiated();
            }
            if !self.early_checked && r.is_ok() && self.hs.early_data_offered() {
                self.early_checked = true;
                self.skip = Some(self.hs.cfg.max_skipped_early_data);
            }
            self.pump()?;
            if let Err(e) = r {
                self.dead = true;
                return Err(e);
            }
            if self.dead {
                return Err(Error::Alert(Alert::UnexpectedMessage));
            }
        }
    }

    fn on_alert(&mut self, data: &[u8]) -> Result<()> {
        // level, description: exactly one alert per record (RFC 9846, 5.1).
        let &[_level, desc] = data else {
            self.abort(Alert::DecodeError)?;
            return Err(Error::Alert(Alert::DecodeError));
        };
        let a = Alert::from_u8(desc);
        match self.hs.receive_alert(a) {
            Ok(()) => {
                if a == Alert::CloseNotify {
                    self.events.push_back(Event::PeerClosed);
                }
                Ok(())
            }
            Err(e) => {
                self.dead = true;
                self.events.push_back(Event::AlertReceived(a));
                Err(e)
            }
        }
    }

    /// Ends the connection for a reason found here: queues the alert through the engine and writes it.
    fn abort(&mut self, a: Alert) -> Result<()> {
        self.hs.abort(a);
        self.pump()?;
        self.dead = true;
        Ok(())
    }

    /// Carries out the engine's actions in order.
    fn pump(&mut self) -> Result<()> {
        while let Some(action) = self.hs.poll() {
            match action {
                Action::SendHandshake { level, message } => {
                    self.tx
                        .write(ContentType::Handshake, &message, &mut self.output)?;
                    if level == Level::Initial {
                        // The client's dummy ChangeCipherSpec may come between the hellos (RFC 9846, 5 and E.4).
                        self.rx.set_compat_ccs_allowed(true);
                    }
                }
                Action::SendChangeCipherSpec => {
                    self.tx.write_compat_change_cipher_spec(&mut self.output);
                }
                Action::SetWriteKeys { level, keys } => {
                    let suite =
                        Tls13Suite::from_code(keys.suite.0).ok_or(Error::Unsupported("suite"))?;
                    if level == Level::Application && self.stage == Stage::ApplicationKeys {
                        self.tx.key_update()?;
                    } else {
                        self.tx.install(suite, keys.secret.as_bytes())?;
                    }
                    if level == Level::Application {
                        self.stage = Stage::ApplicationKeys;
                    }
                }
                Action::SetReadKeys { level, keys } => {
                    // Handshake messages may not span a key change (RFC 9846, 5.1).
                    if self.hb.require_aligned().is_err() {
                        self.hs.abort(Alert::UnexpectedMessage);
                        self.dead = true;
                        continue;
                    }
                    let suite =
                        Tls13Suite::from_code(keys.suite.0).ok_or(Error::Unsupported("suite"))?;
                    if level == Level::Application && self.complete {
                        self.rx.key_update()?;
                    } else {
                        self.rx.install(suite, keys.secret.as_bytes())?;
                    }
                    if level == Level::Handshake {
                        if self.skip.is_some() {
                            self.probe = Some((suite, keys.secret.as_bytes().to_vec()));
                        }
                    } else if level != Level::Early && !self.complete {
                        self.rx.set_compat_ccs_allowed(false);
                        self.stop_skipping();
                    }
                }
                // Only a client has early keys to drop.
                Action::DiscardEarlyKeys => {}
                Action::Complete => {
                    self.complete = true;
                    self.events.push_back(Event::HandshakeComplete);
                }
                Action::Alert(a) => {
                    let level = u8::from(!a.is_closure()) + 1;
                    self.tx
                        .write(ContentType::Alert, &[level, a.to_u8()], &mut self.output)?;
                    if !a.is_closure() {
                        self.dead = true;
                    }
                }
            }
        }
        Ok(())
    }

    /// Sends application data (fragmented into records as needed). A key update is sent first when the record
    /// layer asks for one.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete or after the connection ended or was closed.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        if !self.is_connected() {
            return Err(Error::Invalid("connection not open"));
        }
        if self.tx.needs_key_update() {
            self.hs.key_update(false)?;
            self.pump()?;
        }
        self.tx
            .write(ContentType::ApplicationData, data, &mut self.output)
    }

    /// Updates the sending keys and asks the client to do the same when `request_peer` is true (RFC 9846, 4.7.3).
    ///
    /// # Errors
    ///
    /// As [`ServerHandshake::key_update`].
    pub fn key_update(&mut self, request_peer: bool) -> Result<()> {
        self.hs.key_update(request_peer)?;
        self.pump()
    }

    /// Closes the write side with `close_notify`.
    pub fn close(&mut self) {
        self.hs.close();
        let _ = self.pump();
    }
}
