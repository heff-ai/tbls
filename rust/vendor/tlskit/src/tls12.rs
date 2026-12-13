//! The TLS 1.2 client handshake engine (RFC 5246 with RFC 5288, RFC 5289, RFC 7905, RFC 7627, RFC 5746 and the
//! ECC messages of RFC 8422), sans I/O and working on handshake *messages*.
//!
//! # Shape
//!
//! [`Handshake`] consumes whole handshake messages ([`Handshake::handle_handshake`]), the `ChangeCipherSpec`
//! signal ([`Handshake::handle_change_cipher_spec`]) and received alerts ([`Handshake::handle_alert`]), and answers
//! with an ordered list of [`Output`]s: messages to send, the `ChangeCipherSpec` to send, the traffic keys to
//! install for each direction, alerts to send, and the completion event. It knows nothing about records; the
//! record adapter (`record` module, a later row) frames [`Output::Handshake`] octets into handshake records,
//! protects records with the [`TrafficKeys`], reassembles handshake messages (`record::HandshakeBuffer`) and feeds
//! the engine. Keeping the protection layer out of here means the handshake logic is tested without it.
//!
//! The order of outputs is the order of effects: a [`Output::ChangeCipherSpec`] is sent under the old write state,
//! the [`Output::WriteKeys`] that follows switches the write state, and the [`Output::Handshake`] (Finished) after
//! it is sent under the new one.
//!
//! # Trust
//!
//! The crate parses no X.509. The server's certificate chain, the signature scheme, the signed content and the
//! signature of the `ServerKeyExchange` go to the caller's [`Authenticator`]; a [`Verdict::Reject`] ends the
//! handshake with that alert. For RSA key transport (off by default) the Authenticator additionally hands back the
//! server's RSA public key through [`Authenticator::authenticate_rsa_key_transport`].
//!
//! # Randomness
//!
//! There is no randomness source in the crate. The caller supplies a [`Random`]; the engine draws the 32-octet
//! `ClientHello.random`, the ephemeral ECDH secret, and for RSA key transport the 46 premaster octets and the
//! padding string.
//!
//! # Failure
//!
//! Any error from a `handle_*` method is fatal: the engine forgets its secrets and the alert to send is returned
//! by [`Handshake::take_alert`]. After a failure every further call is an error and
//! [`Handshake::accepts_application_data`] stays `false`.
//!
//! # Not built here
//!
//! Renegotiation. The CBC-HMAC suites are built (opt-in through [`Config::with_cbc_suites`], see `tls12_cbc`). Resumption is opt in, see
//! [`Resume12`] and [`Client::new_resuming`]; without it a non-empty `session_id` that the server echoes is refused,
//! and a `NewSessionTicket` is refused as `unexpected_message` because the engine never offers the `session_ticket`
//! extension.
//!
//! # Client certificates
//!
//! A `CertificateRequest` (RFC 5246 section 7.4.4) is answered from the credentials of
//! [`Handshake::set_client_credentials`]: the first one whose signer has a scheme the request's
//! `supported_signature_algorithms` lists and whose key kind (`rsa_sign` for the RSA schemes, `ecdsa_sign` for the
//! ECDSA ones, RFC 8422 section 5.5) the request's `certificate_types` lists, and whose issuers fit its
//! `certificate_authorities` (matched as octets), is sent as the Certificate (7.4.6) and followed by a
//! `CertificateVerify` over every handshake message so far (7.4.8). With none, [`Config::certificate_request`]
//! decides: an empty Certificate (the default) or an alert.
//!
//! # Example
//!
//! The record-level [`Client`] with a [`Random`] that is a counter (**not** a random source). A whole handshake
//! against the crate's TLS 1.2 test peer is in `docs/usage.md`.
//!
//! ```
//! use tlskit::Alert;
//! use tlskit::auth::{Authenticator, ServerAuth, Verdict};
//! use tlskit::tls12::{Client, Config, Event, Random};
//!
//! struct Counter(u8);
//! impl Random for Counter {
//!     fn fill(&mut self, out: &mut [u8]) {
//!         for b in out {
//!             self.0 = self.0.wrapping_add(1);
//!             *b = self.0;
//!         }
//!     }
//! }
//!
//! struct Refuse;
//! impl Authenticator for Refuse {
//!     fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
//!         Verdict::Reject(Alert::BadCertificate)
//!     }
//! }
//!
//! let mut client = Client::new(Config::default(), Box::new(Counter(0)), Refuse).unwrap();
//! let hello = client.take_output();
//! assert_eq!(hello[0], 22, "the ClientHello is queued by `new`");
//! assert!(!client.is_established());
//! assert!(client.send_application_data(b"early").is_err());
//! assert!(client.take_output().is_empty(), "and nothing was queued");
//!
//! // The transport ended with no close_notify: a distinct event, never a clean close.
//! client.transport_closed();
//! assert_eq!(client.poll_event(), Some(Event::TruncatedClose));
//! assert!(client.is_closed());
//! ```
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::auth::{
    Authenticator, CertificateRequestPolicy, ClientCredential, ProtocolVersion, ServerAuth,
    SignatureScheme, Verdict, select_credential,
};
use crate::dtls_frag;
use crate::error::{Alert, Error, Result};
use crate::hash::{Digest, Hash};
use crate::record::{
    ContentType, DTLS12_VERSION, HandshakeBuffer as RecordHandshakeBuffer, MacAlg, Received,
    RecordVersionPolicy, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys,
};
use crate::rsa::RsaPublicKey;
use crate::sha2::{Sha256, Sha384};
pub use crate::tls12_events::HelloRequestPolicy;
use crate::tls12_msg::{
    self as msg, Bulk, CipherSuite, ClientHelloParams, KeyExchange, NamedGroup, PrfHash,
    SuiteParams, extension_type, handshake_type,
};
use crate::wire::Writer;
use crate::{ct, p256, p384, p521, prf, x25519};

// Session resumption and the exporter (RFC 5246 section 7.3, RFC 5077, RFC 7627 section 5.3, RFC 5705): a child
// module, so that it sees the engine's private state while the logic lives in its own file.
#[path = "tls12_resume.rs"]
mod resume12;
pub use resume12::Resume12;
pub(crate) use resume12::{ResumePlan, plan as resume_plan};

/// The last eight octets of `ServerHello.random` when a TLS 1.3 capable server negotiates TLS 1.2
/// (RFC 9846 section 4.2.3).
pub const DOWNGRADE_TLS12: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];
/// The same for a server that negotiates TLS 1.1 or below (RFC 9846 section 4.2.3).
pub const DOWNGRADE_TLS11: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00];

/// `verify_data_length`: 12 for every suite this engine implements (RFC 5246 section 7.4.9).
const VERIFY_DATA_LEN: usize = 12;

/// A source of cryptographically secure random octets, supplied by the caller.
pub trait Random {
    /// Fills `out` with random octets.
    fn fill(&mut self, out: &mut [u8]);
}

/// What a `ClientHello` built outside this engine offered beyond the suites, groups and schemes of its [`Config`]
/// (the combined client of the `tls` module builds it): see [`Handshake::continue_after_client_hello`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Offered {
    /// Whether `extended_master_secret` was in the `ClientHello`; the server may answer it only then.
    pub extended_master_secret: bool,
    /// Further extension types the `ClientHello` carried (ALPN, say). A server's answer to one of them is kept for
    /// [`Handshake::server_extensions`] and not interpreted.
    pub extensions: Vec<u16>,
}

/// What the client offers and requires.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // independent switches of the caller, each read in one place
pub struct Config {
    /// The host name for `server_name` and for [`ServerAuth::server_name`]; `None` sends no extension.
    pub server_name: Option<String>,
    /// Cipher suites in preference order. Defaults to the ECDHE AEAD suites, ECDSA before RSA, AES-128-GCM first.
    pub cipher_suites: Vec<CipherSuite>,
    /// Groups for ECDHE, in preference order. Defaults to X25519, P-256, P-384.
    pub groups: Vec<NamedGroup>,
    /// Signature schemes accepted in the `ServerKeyExchange`, in preference order.
    pub signature_schemes: Vec<SignatureScheme>,
    /// A session id to send; usually empty. Not a resumption: without a [`Resume12`] a server that echoes it is refused.
    pub session_id: Vec<u8>,
    /// Permit RSA key transport suites in [`Config::cipher_suites`] (decision D9: off by default; RFC 10015 section
    /// 4 says clients MUST NOT offer them). Without this flag such a suite makes [`Handshake::new`] fail.
    pub allow_rsa_key_transport: bool,
    /// Refuse a server that does not agree to the extended master secret (RFC 7627 section 5.2 lets a client
    /// abort; section 4 says clients SHOULD NOT accept). Default `true`.
    pub require_extended_master_secret: bool,
    /// The client is also TLS 1.3 capable: send `supported_versions` and enforce the downgrade sentinel
    /// (RFC 9846 section 4.2.3). Default `false`.
    pub tls13_capable: bool,
    /// Add `TLS_FALLBACK_SCSV` after the other suites (RFC 7507 section 4: SHOULD, for a hello that retries at a
    /// lower version after a failed attempt at a higher one). The library keeps no record of earlier attempts, so
    /// the caller that retries sets it. Refused together with a resumption, which the RFC forbids. Default `false`.
    pub fallback_scsv: bool,
    /// What to do with a `CertificateRequest` when no credential of [`Handshake::set_client_credentials`] fits it:
    /// answer with an empty Certificate (the default) or end the handshake with an alert.
    pub certificate_request: CertificateRequestPolicy,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_name: None,
            cipher_suites: vec![
                CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256,
                CipherSuite::ECDHE_RSA_AES_128_GCM_SHA256,
                CipherSuite::ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
                CipherSuite::ECDHE_RSA_CHACHA20_POLY1305_SHA256,
                CipherSuite::ECDHE_ECDSA_AES_256_GCM_SHA384,
                CipherSuite::ECDHE_RSA_AES_256_GCM_SHA384,
            ],
            groups: vec![
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1,
            ],
            signature_schemes: vec![
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::ECDSA_SECP384R1_SHA384,
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                SignatureScheme::RSA_PSS_RSAE_SHA384,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
            ],
            session_id: Vec::new(),
            allow_rsa_key_transport: false,
            require_extended_master_secret: true,
            tls13_capable: false,
            fallback_scsv: false,
            certificate_request: CertificateRequestPolicy::SendEmptyCertificate,
        }
    }
}

impl Config {
    /// Sets [`Config::allow_rsa_key_transport`] and appends the two RSA key transport suites last.
    #[must_use]
    pub fn with_rsa_key_transport(mut self) -> Self {
        self.allow_rsa_key_transport = true;
        self.cipher_suites.push(CipherSuite::RSA_AES_128_GCM_SHA256);
        self.cipher_suites.push(CipherSuite::RSA_AES_256_GCM_SHA384);
        self
    }
}

/// The keys of one direction, from the key block (RFC 5246 section 6.3). Redacted from `Debug` and overwritten
/// when dropped.
pub struct TrafficKeys {
    suite: CipherSuite,
    mac_key: Vec<u8>,
    key: Vec<u8>,
    fixed_iv: Vec<u8>,
}

impl TrafficKeys {
    /// The negotiated cipher suite.
    #[must_use]
    pub const fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// `client_write_MAC_key` or `server_write_MAC_key`: empty for an AEAD suite.
    #[must_use]
    pub fn mac_key(&self) -> &[u8] {
        &self.mac_key
    }

    /// `client_write_key` or `server_write_key`.
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// `client_write_IV` or `server_write_IV`: the 4-octet GCM salt or the 12-octet `ChaCha20` IV.
    #[must_use]
    pub fn fixed_iv(&self) -> &[u8] {
        &self.fixed_iv
    }
}

impl core::fmt::Debug for TrafficKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TrafficKeys({:#06x}, redacted)", self.suite.0)
    }
}

impl Drop for TrafficKeys {
    fn drop(&mut self) {
        ct::zeroize(&mut self.mac_key);
        ct::zeroize(&mut self.key);
        ct::zeroize(&mut self.fixed_iv);
    }
}

/// An effect the record adapter must carry out, in order.
#[derive(Debug)]
pub enum Output {
    /// A complete handshake message (header included) to send in a handshake record.
    Handshake(Vec<u8>),
    /// Send a `ChangeCipherSpec` record (the single octet 1) under the current write state.
    ChangeCipherSpec,
    /// Install these keys for sending; every record after this one is protected.
    WriteKeys(TrafficKeys),
    /// Install these keys for receiving, immediately.
    ReadKeys(TrafficKeys),
    /// Send an alert record (`fatal` selects level 2, otherwise level 1).
    Alert {
        /// Whether the level is fatal.
        fatal: bool,
        /// The description.
        alert: Alert,
    },
    /// The handshake is complete: application data may flow in both directions.
    Established,
    /// The peer's `close_notify` has been received (or ours acknowledged): the connection is over.
    Closed,
}

/// The two octets of an alert record body.
#[must_use]
pub const fn alert_body(fatal: bool, alert: Alert) -> [u8; 2] {
    [if fatal { 2 } else { 1 }, alert.to_u8()]
}

/// A failure: the alert to send and the reason to report.
struct Fail {
    alert: Alert,
    error: Error,
}

type Step<T> = core::result::Result<T, Fail>;

fn fail<T>(alert: Alert, why: &'static str) -> Step<T> {
    Err(Fail {
        alert,
        error: Error::Invalid(why),
    })
}

fn dec<T>(r: Result<T>) -> Step<T> {
    r.map_err(|error| Fail {
        alert: Alert::DecodeError,
        error,
    })
}

/// A byte string wiped on drop.
struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        ct::zeroize(&mut self.0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    WaitServerHello,
    WaitCertificate,
    WaitServerKeyExchange,
    WaitCertificateRequestOrDone,
    WaitServerHelloDone,
    WaitChangeCipherSpec,
    WaitFinished,
    Established,
    /// We sent `close_notify` and wait for the peer's.
    Closing,
    Closed,
    Failed,
}

/// The server's ephemeral share, validated.
enum ServerShare {
    X25519([u8; 32]),
    P256(p256::PublicKey),
    P384(p384::PublicKey),
    P521(p521::PublicKey),
}

/// What the configuration fixed for the whole handshake.
#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct Policy {
    require_ems: bool,
    offered_ems: bool,
    tls13: bool,
    any_ecdhe: bool,
}

/// The TLS 1.2 client handshake. See the module documentation.
pub struct Handshake {
    state: State,
    suites: Vec<CipherSuite>,
    groups: Vec<NamedGroup>,
    schemes: Vec<SignatureScheme>,
    server_name: Option<String>,
    session_id: Vec<u8>,
    policy: Policy,
    extra_offered: Vec<u16>,
    server_extensions: Vec<(u16, Vec<u8>)>,
    rng: Box<dyn Random + Send>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    transcript: Vec<u8>,
    suite: Option<(CipherSuite, SuiteParams)>,
    ems: bool,
    certificates: Vec<Vec<u8>>,
    rsa_key: Option<RsaPublicKey>,
    share: Option<ServerShare>,
    /// The group of the `ServerKeyExchange` and the scheme it was signed with; `None` for a resumed session.
    kex_group: Option<NamedGroup>,
    server_scheme: Option<SignatureScheme>,
    request: Option<msg::CertificateRequest>,
    credentials: Vec<ClientCredential>,
    request_policy: CertificateRequestPolicy,
    client_scheme: Option<SignatureScheme>,
    master: Secret,
    read_keys: Option<TrafficKeys>,
    expected_server_finished: Vec<u8>,
    pending_alert: Option<Alert>,
    hello_request: HelloRequestPolicy,
    auth_pending: bool,
    /// Resumption state; `None` unless the caller asked for resumption (off by default).
    resume: Option<Box<resume12::ResumeState>>,
    dtls: Option<DtlsMode>,
}

/// What the engine needs to speak DTLS 1.2 instead of TLS 1.2 (see [`Handshake::new_dtls`]).
struct DtlsMode {
    /// The `ClientHello` body as the TLS encoder wrote it; `dtls_client_hello` rewrites version and cookie.
    hello_body: Vec<u8>,
    /// `message_seq` of the next message this engine sends (RFC 6347 section 4.2.2).
    send_seq: u16,
}

impl core::fmt::Debug for Handshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "tls12::Handshake({:?}, secrets redacted)", self.state)
    }
}

fn digest_of(prf_hash: PrfHash, data: &[u8]) -> Digest {
    match prf_hash {
        PrfHash::Sha256 => Sha256::digest(data),
        PrfHash::Sha384 => Sha384::digest(data),
    }
}

fn prf_fill(prf_hash: PrfHash, secret: &[u8], label: &[u8], seeds: &[&[u8]], out: &mut [u8]) {
    match prf_hash {
        PrfHash::Sha256 => prf::prf_parts::<Sha256>(secret, label, seeds, out),
        PrfHash::Sha384 => prf::prf_parts::<Sha384>(secret, label, seeds, out),
    }
}

/// `master_secret = PRF(pre_master_secret, "master secret", ClientHello.random + ServerHello.random)[0..47]`
/// (RFC 5246 section 8.1), or with the extended master secret `PRF(pre_master_secret, "extended master secret",
/// session_hash)[0..47]` (RFC 7627 section 4). Exposed for the exporter and for tests.
#[must_use]
pub fn derive_master_secret(
    prf_hash: PrfHash,
    pre_master_secret: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    session_hash: Option<&[u8]>,
) -> [u8; 48] {
    let mut out = [0u8; 48];
    match session_hash {
        Some(h) => prf_fill(
            prf_hash,
            pre_master_secret,
            b"extended master secret",
            &[h],
            &mut out,
        ),
        None => prf_fill(
            prf_hash,
            pre_master_secret,
            b"master secret",
            &[client_random, server_random],
            &mut out,
        ),
    }
    out
}

/// `key_block = PRF(master_secret, "key expansion", server_random + client_random)` split into the client and
/// server write keys and IVs (RFC 5246 section 6.3; AEAD suites have no MAC keys). Returns
/// `(client_write, server_write)`.
#[must_use]
pub fn derive_key_block(
    suite: CipherSuite,
    bulk: Bulk,
    prf_hash: PrfHash,
    master_secret: &[u8; 48],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> (TrafficKeys, TrafficKeys) {
    let (m, k, v) = (bulk.mac_key_len(), bulk.key_len(), bulk.fixed_iv_len());
    let mut block = Secret(vec![0u8; 2 * (m + k + v)]);
    prf_fill(
        prf_hash,
        master_secret,
        b"key expansion",
        &[server_random, client_random],
        &mut block.0,
    );
    // client MAC, server MAC, client key, server key, client IV, server IV (RFC 5246 section 6.3).
    let b = &block.0;
    let (c_mac, s_mac, c_key, s_key) = (0, m, 2 * m, 2 * m + k);
    let (c_iv, s_iv) = (2 * (m + k), 2 * (m + k) + v);
    let client = TrafficKeys {
        suite,
        mac_key: b[c_mac..c_mac + m].to_vec(),
        key: b[c_key..c_key + k].to_vec(),
        fixed_iv: b[c_iv..c_iv + v].to_vec(),
    };
    let server = TrafficKeys {
        suite,
        mac_key: b[s_mac..s_mac + m].to_vec(),
        key: b[s_key..s_key + k].to_vec(),
        fixed_iv: b[s_iv..s_iv + v].to_vec(),
    };
    (client, server)
}

/// `verify_data = PRF(master_secret, finished_label, Hash(handshake_messages))[0..11]` (RFC 5246 section 7.4.9).
#[must_use]
pub fn finished_verify_data(
    prf_hash: PrfHash,
    master_secret: &[u8; 48],
    from_client: bool,
    handshake_messages: &[u8],
) -> [u8; VERIFY_DATA_LEN] {
    let label: &[u8] = if from_client {
        b"client finished"
    } else {
        b"server finished"
    };
    let h = digest_of(prf_hash, handshake_messages);
    let mut out = [0u8; VERIFY_DATA_LEN];
    prf_fill(prf_hash, master_secret, label, &[h.as_bytes()], &mut out);
    out
}

fn scheme_is_rsa(s: SignatureScheme) -> bool {
    matches!(s.0, 0x0401 | 0x0501 | 0x0601 | 0x0804..=0x0806)
}

fn scheme_is_ecdsa_family(s: SignatureScheme) -> bool {
    matches!(s.0, 0x0403 | 0x0503 | 0x0603 | 0x0807 | 0x0808)
}

impl Handshake {
    /// Starts a handshake: validates `config`, draws `ClientHello.random` from `rng` and returns the engine with
    /// the `ClientHello` handshake message to send.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an empty or unknown suite list, an RSA key transport suite without
    /// [`Config::allow_rsa_key_transport`], an unsupported group, an empty scheme list, a session id over 32
    /// octets or an unusable host name.
    pub fn new(config: Config, rng: Box<dyn Random + Send>) -> Result<(Self, Vec<u8>)> {
        Self::new_with(config, rng, None)
    }

    fn new_with(
        config: Config,
        mut rng: Box<dyn Random + Send>,
        resume: Option<Resume12>,
    ) -> Result<(Self, Vec<u8>)> {
        let any_ecdhe = Self::validate(&config)?;
        // Every pair listed in signature_algorithms is one the client "is willing to verify" (RFC 5246 section
        // 7.4.1.4.1): do not offer one that `on_server_key_exchange` would refuse.
        if config
            .signature_schemes
            .iter()
            .any(|s| !scheme_is_rsa(*s) && !scheme_is_ecdsa_family(*s))
        {
            return Err(Error::Invalid("signature scheme this client would refuse"));
        }
        // RFC 7507 section 4: a client that resumes a session at the version it negotiated MUST NOT send the SCSV.
        if config.fallback_scsv && resume.as_ref().is_some_and(Resume12::holds_session) {
            return Err(Error::Invalid("TLS_FALLBACK_SCSV with a resumption"));
        }
        let mut client_random = [0u8; 32];
        rng.fill(&mut client_random);
        let hello = msg::encode_client_hello(&ClientHelloParams {
            random: &client_random,
            session_id: &config.session_id,
            suites: &config.cipher_suites,
            server_name: config.server_name.as_deref(),
            groups: &config.groups,
            signature_schemes: &config.signature_schemes,
            offer_tls13: config.tls13_capable,
            fallback_scsv: config.fallback_scsv,
        })?;
        let (hello, session_id, resume) = resume12::start(
            resume,
            &mut *rng,
            hello,
            &config.session_id,
            config.server_name.as_deref(),
            &config.cipher_suites,
        )?;
        let offered = Offered {
            extended_master_secret: resume.as_ref().is_none_or(|r| r.sent_ems()),
            extensions: Vec::new(),
        };
        let mut engine = Self::start(
            config,
            offered,
            rng,
            client_random,
            hello.clone(),
            any_ecdhe,
        );
        engine.session_id = session_id;
        engine.resume = resume;
        Ok((engine, hello))
    }

    /// Continues a handshake whose `ClientHello` was built and sent outside this engine (the combined TLS 1.3 and
    /// TLS 1.2 client of the `tls` module offers both versions in one message, then hands the connection to the
    /// engine the `ServerHello` selects). `client_hello` is the handshake message exactly as sent, header included; it
    /// seeds the transcript, and its `random` and `session_id` are read back from it. `config` must describe what
    /// the message offered (suites, groups, schemes, server name) and `offered` what else it carried. Nothing is
    /// drawn from `rng` here.
    ///
    /// # Errors
    ///
    /// As [`Handshake::new`] for `config`, and [`Error::Invalid`] when `client_hello` is not a well formed
    /// `ClientHello` message.
    pub fn continue_after_client_hello(
        config: Config,
        offered: Offered,
        rng: Box<dyn Random + Send>,
        client_hello: &[u8],
    ) -> Result<Self> {
        let any_ecdhe = Self::validate(&config)?;
        let (t, body) = msg::split_handshake(client_hello)?;
        if t != handshake_type::CLIENT_HELLO {
            return Err(Error::Invalid("not a ClientHello"));
        }
        let mut r = crate::wire::Reader::new(body);
        r.u16()?;
        let random: [u8; 32] = r
            .take(32)?
            .try_into()
            .map_err(|_| Error::Invalid("ClientHello.random"))?;
        let sid = r.vec8()?;
        let session_id = sid.peek_rest();
        if session_id != config.session_id.as_slice() {
            return Err(Error::Invalid("session id differs from the ClientHello"));
        }
        Ok(Self::start(
            config,
            offered,
            rng,
            random,
            client_hello.to_vec(),
            any_ecdhe,
        ))
    }

    /// As [`Handshake::continue_after_client_hello`] for a `ClientHello` that carries a resumption offer decided by
    /// `plan` (the combined client of the `tls` module); `config.session_id` must be `plan.session_id`.
    pub(crate) fn continue_resuming(
        config: Config,
        offered: Offered,
        rng: Box<dyn Random + Send>,
        client_hello: &[u8],
        plan: ResumePlan,
    ) -> Result<Self> {
        let mut hs = Self::continue_after_client_hello(config, offered, rng, client_hello)?;
        hs.resume = Some(plan.state);
        Ok(hs)
    }

    /// Checks `config`; returns whether an ECDHE suite is offered.
    fn validate(config: &Config) -> Result<bool> {
        let mut any_ecdhe = false;
        for s in &config.cipher_suites {
            let p = s.params().ok_or(Error::Invalid("unknown cipher suite"))?;
            if p.kx == KeyExchange::Rsa {
                if !config.allow_rsa_key_transport {
                    return Err(Error::Invalid(
                        "RSA key transport suite without the allow flag",
                    ));
                }
            } else {
                any_ecdhe = true;
            }
        }
        for g in &config.groups {
            if ![
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1,
                NamedGroup::SECP521R1,
            ]
            .contains(g)
            {
                // Also the finite-field groups of RFC 7919: never used with TLS 1.2 (RFC 10015, decision D9).
                return Err(Error::Invalid("unsupported group"));
            }
        }
        Ok(any_ecdhe)
    }

    fn start(
        config: Config,
        offered: Offered,
        rng: Box<dyn Random + Send>,
        client_random: [u8; 32],
        hello: Vec<u8>,
        any_ecdhe: bool,
    ) -> Self {
        Self {
            state: State::WaitServerHello,
            suites: config.cipher_suites,
            groups: config.groups,
            schemes: config.signature_schemes,
            server_name: config.server_name,
            session_id: config.session_id,
            policy: Policy {
                require_ems: config.require_extended_master_secret,
                offered_ems: offered.extended_master_secret,
                tls13: config.tls13_capable,
                any_ecdhe,
            },
            extra_offered: offered.extensions,
            server_extensions: Vec::new(),
            rng,
            client_random,
            server_random: [0; 32],
            transcript: hello,
            suite: None,
            ems: false,
            certificates: Vec::new(),
            rsa_key: None,
            share: None,
            kex_group: None,
            server_scheme: None,
            request: None,
            credentials: Vec::new(),
            request_policy: config.certificate_request,
            client_scheme: None,
            master: Secret(Vec::new()),
            read_keys: None,
            expected_server_finished: Vec::new(),
            pending_alert: None,
            hello_request: HelloRequestPolicy::default(),
            auth_pending: false,
            resume: None,
            dtls: None,
        }
    }

    /// Gives the engine the credentials it may answer a `CertificateRequest` with, in order of preference (see the
    /// module documentation). Call it before the server's `ServerHelloDone` arrives; a later call replaces the list.
    pub fn set_client_credentials(&mut self, credentials: Vec<ClientCredential>) {
        self.credentials = credentials;
    }

    /// The scheme of the client's `CertificateVerify`, `None` when the client sent no certificate.
    #[must_use]
    pub const fn client_signature_scheme(&self) -> Option<SignatureScheme> {
        self.client_scheme
    }

    /// The extensions of the `ServerHello` that answered [`Offered::extensions`], as `(type, extension_data)`.
    #[must_use]
    pub fn server_extensions(&self) -> &[(u16, Vec<u8>)] {
        &self.server_extensions
    }

    /// Starts a DTLS 1.2 handshake (RFC 6347): validates `config` and draws `ClientHello.random` like
    /// [`Handshake::new`], but sends nothing yet. [`Handshake::dtls_client_hello`] produces the `ClientHello`
    /// (once, or again with a cookie after a `HelloVerifyRequest`).
    ///
    /// In this mode every handshake message, in both directions, is in its DTLS form: the 12-octet header with
    /// `message_seq`, fragment offset 0 and fragment length equal to the length (RFC 6347 section 4.2.6 hashes
    /// exactly that, whatever the fragmentation). [`Handshake::handle_handshake`] takes such a message and
    /// [`Output::Handshake`] carries one. The `ServerHello` must carry `{254, 253}`.
    ///
    /// # Errors
    ///
    /// As [`Handshake::new`], and [`Error::Invalid`] when [`Config::tls13_capable`] is set (DTLS 1.3 is a different
    /// protocol) or a CBC-HMAC suite is configured (the DTLS record layer is AEAD only).
    pub fn new_dtls(config: Config, rng: Box<dyn Random + Send>) -> Result<Self> {
        if config.tls13_capable {
            return Err(Error::Invalid("a DTLS 1.2 client cannot offer TLS 1.3"));
        }
        for suite in &config.cipher_suites {
            // The DTLS record layer protects with AEAD only; a CBC suite (opt in for TLS) is not built for it.
            if suite.params().is_some_and(|p| {
                !matches!(
                    p.bulk,
                    Bulk::Aes128Gcm | Bulk::Aes256Gcm | Bulk::ChaCha20Poly1305
                )
            }) {
                return Err(Error::Invalid("a DTLS 1.2 client offers AEAD suites only"));
            }
        }
        let (mut engine, hello) = Self::new(config, rng)?;
        let (_, body) = msg::split_handshake(&hello)?;
        engine.dtls = Some(DtlsMode {
            hello_body: body.to_vec(),
            send_seq: 0,
        });
        engine.transcript.clear();
        Ok(engine)
    }

    /// DTLS: the `ClientHello` in DTLS form with `message_seq` and `cookie` (empty for the first). The random,
    /// session id, suites and extensions are the same every time, as RFC 6347 section 4.2.1 requires of the
    /// retransmission with a cookie. The transcript restarts with this message, which is the rule that the first
    /// `ClientHello` and the `HelloVerifyRequest` are not hashed (RFC 6347 section 4.2.1, section 4.2.6); the next
    /// message the engine sends is numbered `message_seq + 1`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] outside DTLS mode or after the `ServerHello`; [`Error::TooLong`] for a cookie over 255
    /// octets.
    pub fn dtls_client_hello(&mut self, cookie: &[u8], message_seq: u16) -> Result<Vec<u8>> {
        if self.state != State::WaitServerHello {
            return Err(Error::Invalid("ClientHello after the ServerHello"));
        }
        let Some(mode) = self.dtls.as_mut() else {
            return Err(Error::Invalid("not a DTLS handshake"));
        };
        let mut r = crate::wire::Reader::new(&mode.hello_body);
        r.u16()?; // client_version: replaced
        let random = r.take(32)?;
        let session_id = r.vec8()?;
        let rest = r.rest();
        let mut w = crate::wire::Writer::new();
        w.u16(DTLS12_VERSION);
        w.bytes(random);
        w.vec8(|w| {
            w.bytes(session_id.peek_rest());
            Ok(())
        })?;
        w.vec8(|w| {
            w.bytes(cookie);
            Ok(())
        })?;
        w.bytes(rest);
        let message = dtls_frag::transcript_form(
            msg::handshake_type::CLIENT_HELLO,
            message_seq,
            w.as_slice(),
        )?;
        mode.send_seq = message_seq.wrapping_add(1);
        self.transcript.clear();
        self.transcript.extend_from_slice(&message);
        Ok(message)
    }

    /// Splits one complete message into type and body: TLS form, or in DTLS mode the unfragmented DTLS form.
    fn split_message<'a>(&self, message: &'a [u8]) -> Result<(u8, &'a [u8])> {
        if self.dtls.is_none() {
            return msg::split_handshake(message);
        }
        let f = dtls_frag::Fragment::parse(message)?;
        if f.fragment_offset != 0 || f.body.len() != f.length as usize {
            return Err(Error::Invalid("handshake message is fragmented"));
        }
        Ok((f.msg_type, f.body))
    }

    /// Frames a message this engine sends: TLS header, or in DTLS mode the next `message_seq`.
    fn frame_message(&mut self, msg_type: u8, body: &[u8]) -> Result<Vec<u8>> {
        match self.dtls.as_mut() {
            None => msg::encode_handshake(msg_type, body),
            Some(mode) => {
                let m = dtls_frag::transcript_form(msg_type, mode.send_seq, body)?;
                mode.send_seq = mode.send_seq.wrapping_add(1);
                Ok(m)
            }
        }
    }

    /// The version the `ServerHello` must carry.
    fn wire_version(&self) -> u16 {
        if self.dtls.is_some() {
            DTLS12_VERSION
        } else {
            msg::TLS12_VERSION
        }
    }

    /// True once the handshake is complete and until the connection closes or fails. Application data is accepted
    /// and sent only while this holds.
    #[must_use]
    pub fn accepts_application_data(&self) -> bool {
        self.state == State::Established
    }

    /// True once the connection is over, by closure or by failure.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed | State::Failed)
    }

    /// The negotiated cipher suite, once the `ServerHello` has been accepted.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.suite.map(|(s, _)| s)
    }

    /// Whether the extended master secret was negotiated (meaningful after the `ServerHello`).
    #[must_use]
    pub const fn extended_master_secret(&self) -> bool {
        self.ems
    }

    /// The application protocol the server selected in ALPN (RFC 7301 section 3.1), when the caller offered the
    /// extension (see [`Offered::extensions`]) and the server answered a single name. `None` otherwise.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        crate::tls::alpn_answer(&self.server_extensions)
    }

    /// The group of the ECDHE exchange the `ServerKeyExchange` named, once it was accepted. `None` for a resumed
    /// session (there is no key exchange) and before the `ServerKeyExchange`.
    #[must_use]
    pub const fn named_group(&self) -> Option<NamedGroup> {
        self.kex_group
    }

    /// The signature scheme of the `ServerKeyExchange`, once it was accepted (the Authenticator checked the signature).
    /// `None` for a resumed session and before the `ServerKeyExchange`.
    #[must_use]
    pub const fn server_signature_scheme(&self) -> Option<SignatureScheme> {
        self.server_scheme
    }

    /// The 48-octet main (master) secret, once the key exchange has derived it and until the connection is
    /// forgotten; `None` before and after. It is a key: for a key-log file the caller asked for and nothing else.
    #[must_use]
    pub fn main_secret(&self) -> Option<&[u8]> {
        (!self.master.0.is_empty()).then_some(self.master.0.as_slice())
    }

    /// Fails the connection from outside the engine (a record-layer error): the keys are forgotten, nothing
    /// further is accepted, and the caller sends `alert` itself.
    pub fn fail_with(&mut self, alert: Alert) {
        if !self.is_closed() {
            self.abort(alert);
            self.pending_alert = None;
        }
    }

    /// The fatal alert to send after a failure, once.
    pub fn take_alert(&mut self) -> Option<Alert> {
        self.pending_alert.take()
    }

    /// The server's certificate chain as the Authenticator saw it (opaque DER, leaf first); empty until the
    /// `Certificate` message was accepted. The crate parses none of it.
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    /// True while an [`Authenticator`] verdict of [`Verdict::Defer`] is unanswered.
    #[must_use]
    pub const fn awaiting_authentication(&self) -> bool {
        self.auth_pending
    }

    /// Sets how a server `HelloRequest` is answered (default [`HelloRequestPolicy::RefuseWithNoRenegotiation`]).
    pub fn set_hello_request_policy(&mut self, policy: HelloRequestPolicy) {
        self.hello_request = policy;
    }

    /// Supplies the verdict an Authenticator deferred. Until it is supplied the engine takes no handshake message.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no verdict is pending or `verdict` is [`Verdict::Defer`] again; `Error::Alert` when
    /// the verdict is a rejection (the engine is failed and the alert is available from [`Handshake::take_alert`]).
    pub fn resolve_authentication(&mut self, verdict: Verdict) -> Result<()> {
        if !self.auth_pending {
            return Err(Error::Invalid("no authentication verdict is pending"));
        }
        match verdict {
            Verdict::Accept => {
                self.auth_pending = false;
                Ok(())
            }
            Verdict::Reject(alert) => {
                self.auth_pending = false;
                self.abort(alert);
                Err(Error::Alert(alert))
            }
            Verdict::Defer => Err(Error::Invalid("the verdict is still deferred")),
        }
    }

    fn abort(&mut self, alert: Alert) {
        self.auth_pending = false;
        self.state = State::Failed;
        self.pending_alert = Some(alert);
        self.forget();
    }

    /// Forgets keys and secrets (RFC 5246 section 7.2.2).
    fn forget(&mut self) {
        self.master = Secret(Vec::new());
        self.read_keys = None;
        ct::zeroize(&mut self.expected_server_finished);
        self.expected_server_finished.clear();
        self.share = None;
        self.rsa_key = None;
        self.forget_resume();
    }

    fn guarded<T>(&mut self, f: impl FnOnce(&mut Self) -> Step<T>) -> Result<T> {
        if matches!(self.state, State::Closed | State::Failed) {
            return Err(Error::Invalid("connection is closed"));
        }
        match f(self) {
            Ok(v) => Ok(v),
            Err(Fail { alert, error }) => {
                self.abort(alert);
                Err(error)
            }
        }
    }

    /// Feeds one complete handshake message (header included).
    ///
    /// # Errors
    ///
    /// Any protocol violation, a refused parameter or an [`Authenticator`] rejection (then
    /// `Error::Alert(alert)` with the alert it chose). The engine is then failed; see [`Handshake::take_alert`].
    pub fn handle_handshake(
        &mut self,
        message: &[u8],
        auth: &mut dyn Authenticator,
    ) -> Result<Vec<Output>> {
        self.guarded(|e| e.on_handshake(message, auth))
    }

    /// Feeds a `ChangeCipherSpec` record body. The adapter must also have checked that no partial handshake message
    /// was buffered (`record::HandshakeBuffer::require_aligned`); this method takes the key switch for reading.
    ///
    /// # Errors
    ///
    /// `unexpected_message` outside the point of the handshake where the server's `ChangeCipherSpec` belongs.
    pub fn handle_change_cipher_spec(&mut self, body: &[u8]) -> Result<Vec<Output>> {
        self.guarded(|e| {
            if e.state != State::WaitChangeCipherSpec {
                return fail(Alert::UnexpectedMessage, "unexpected ChangeCipherSpec");
            }
            if body != [1] {
                return fail(Alert::IllegalParameter, "ChangeCipherSpec body is not 1");
            }
            e.check_ticket_arrived()?;
            let Some(keys) = e.read_keys.take() else {
                return fail(Alert::InternalError, "no read keys");
            };
            e.state = State::WaitFinished;
            Ok(vec![Output::ReadKeys(keys)])
        })
    }

    /// Feeds a received alert record body.
    ///
    /// A fatal alert fails the engine without answering (no alert is queued) and returns
    /// `Error::Alert(description)`. A `close_notify` is answered with our own and ends the connection. The
    /// warning alerts `user_canceled`, `no_renegotiation` and `unrecognized_name` are ignored; any other warning
    /// is treated as an error (this crate has no use for one).
    ///
    /// # Errors
    ///
    /// A fatal or unacceptable alert, or a malformed alert body.
    pub fn handle_alert(&mut self, body: &[u8]) -> Result<Vec<Output>> {
        if self.state == State::Failed || self.state == State::Closed {
            return Err(Error::Invalid("connection is closed"));
        }
        let [level, description] = *body else {
            self.abort(Alert::DecodeError);
            return Err(Error::Invalid("alert body is not two octets"));
        };
        let alert = Alert::from_u8(description);
        match level {
            1 => match alert {
                Alert::CloseNotify => {
                    let reply = self.state != State::Closing;
                    self.state = State::Closed;
                    self.forget();
                    let mut out = Vec::new();
                    if reply {
                        out.push(Output::Alert {
                            fatal: false,
                            alert: Alert::CloseNotify,
                        });
                    }
                    out.push(Output::Closed);
                    Ok(out)
                }
                // user_canceled, unrecognized_name and no_renegotiation (RFC 5246 section 7.2.2) are ignored.
                Alert::UserCanceled | Alert::UnrecognizedName | Alert::NoRenegotiation => {
                    Ok(Vec::new())
                }
                other => {
                    self.state = State::Failed;
                    self.forget();
                    Err(Error::Alert(other))
                }
            },
            2 => {
                self.state = State::Failed;
                self.forget();
                Err(Error::Alert(alert))
            }
            _ => {
                self.abort(Alert::IllegalParameter);
                Err(Error::Invalid("alert level"))
            }
        }
    }

    /// Closes the connection: queues a warning-level `close_notify`, forgets the keys and waits for the peer's
    /// `close_notify` ([`Handshake::handle_alert`] then yields [`Output::Closed`]).
    ///
    /// # Errors
    ///
    /// When the connection is already closed or failed.
    pub fn close(&mut self) -> Result<Vec<Output>> {
        if matches!(self.state, State::Closed | State::Failed | State::Closing) {
            return Err(Error::Invalid("connection is closed"));
        }
        self.state = State::Closing;
        self.forget();
        Ok(vec![Output::Alert {
            fatal: false,
            alert: Alert::CloseNotify,
        }])
    }

    fn on_handshake(&mut self, message: &[u8], auth: &mut dyn Authenticator) -> Step<Vec<Output>> {
        let (t, body) = dec(self.split_message(message))?;
        if t == handshake_type::HELLO_REQUEST {
            // Never hashed, never renegotiated; answered by policy in every state (RFC 5246 section 7.4.1.1).
            if !body.is_empty() {
                return fail(Alert::DecodeError, "HelloRequest has a body");
            }
            let live = !matches!(self.state, State::Closing | State::Closed | State::Failed);
            if live && self.hello_request == HelloRequestPolicy::RefuseWithNoRenegotiation {
                return Ok(vec![Output::Alert {
                    fatal: false,
                    alert: Alert::NoRenegotiation,
                }]);
            }
            return Ok(Vec::new());
        }
        if self.auth_pending {
            return fail(
                Alert::UnexpectedMessage,
                "handshake message while the authentication verdict is pending",
            );
        }
        match (self.state, t) {
            (State::WaitServerHello, handshake_type::SERVER_HELLO) => {
                self.transcript.extend_from_slice(message);
                self.on_server_hello(body)?;
                Ok(Vec::new())
            }
            (State::WaitCertificate, handshake_type::CERTIFICATE) => {
                self.transcript.extend_from_slice(message);
                self.on_certificate(body, auth)?;
                Ok(Vec::new())
            }
            (State::WaitServerKeyExchange, handshake_type::SERVER_KEY_EXCHANGE) => {
                self.transcript.extend_from_slice(message);
                self.on_server_key_exchange(body, auth)?;
                Ok(Vec::new())
            }
            (State::WaitCertificateRequestOrDone, handshake_type::CERTIFICATE_REQUEST) => {
                self.transcript.extend_from_slice(message);
                self.request = Some(dec(msg::decode_certificate_request(body))?);
                self.state = State::WaitServerHelloDone;
                Ok(Vec::new())
            }
            (
                State::WaitCertificateRequestOrDone | State::WaitServerHelloDone,
                handshake_type::SERVER_HELLO_DONE,
            ) => {
                if !body.is_empty() {
                    return fail(Alert::DecodeError, "ServerHelloDone has a body");
                }
                self.transcript.extend_from_slice(message);
                self.on_server_hello_done()
            }
            (State::WaitChangeCipherSpec, resume12::NEW_SESSION_TICKET) => {
                self.transcript.extend_from_slice(message);
                self.on_new_session_ticket(body)?;
                Ok(Vec::new())
            }
            (State::WaitFinished, handshake_type::FINISHED) => {
                if body.len() != VERIFY_DATA_LEN {
                    return fail(Alert::DecodeError, "Finished length");
                }
                if !ct::eq(body, &self.expected_server_finished) {
                    return fail(Alert::DecryptError, "server Finished does not verify");
                }
                self.transcript.extend_from_slice(message);
                self.complete_handshake()
            }
            _ => fail(Alert::UnexpectedMessage, "handshake message out of order"),
        }
    }

    fn on_server_hello(&mut self, body: &[u8]) -> Step<()> {
        let sh = dec(msg::decode_server_hello(body))?;
        // A server that supports TLS 1.3 and negotiates 1.2 says so in the last octets of its random; a
        // 1.3-capable client must refuse a match (RFC 9846 section 4.2.3).
        if self.policy.tls13 {
            let tail = &sh.random[24..];
            if tail == DOWNGRADE_TLS12 || tail == DOWNGRADE_TLS11 {
                return fail(
                    Alert::IllegalParameter,
                    "TLS 1.3 downgrade sentinel in ServerHello.random",
                );
            }
        }
        if sh.version != self.wire_version() {
            return fail(Alert::ProtocolVersion, "server version is not TLS 1.2");
        }
        let mut sh = sh;
        if self.on_server_hello_resume(&mut sh)? {
            return Ok(());
        }
        if !self.session_id.is_empty() && sh.session_id == self.session_id {
            return fail(
                Alert::HandshakeFailure,
                "session resumption is not supported",
            );
        }
        let Some(params) = sh
            .cipher_suite
            .params()
            .filter(|_| self.suites.contains(&sh.cipher_suite))
        else {
            return fail(Alert::IllegalParameter, "cipher suite was not offered");
        };
        if sh.compression_method != 0 {
            return fail(Alert::IllegalParameter, "compression method is not null");
        }
        let ems = self.check_server_extensions(&sh.extensions)?;
        if !ems && self.policy.require_ems {
            return fail(
                Alert::HandshakeFailure,
                "server did not agree to extended_master_secret",
            );
        }
        self.server_random = *sh.random;
        self.suite = Some((sh.cipher_suite, params));
        self.ems = ems;
        self.state = State::WaitCertificate;
        Ok(())
    }

    /// Checks the `ServerHello` extensions against what was offered; returns whether the extended master secret
    /// was agreed.
    fn check_server_extensions(&mut self, extensions: &[(u16, &[u8])]) -> Step<bool> {
        let mut seen: Vec<u16> = Vec::new();
        let mut ems = false;
        for (t, data) in extensions {
            if seen.contains(t) {
                return fail(Alert::IllegalParameter, "duplicate extension");
            }
            seen.push(*t);
            match *t {
                extension_type::SERVER_NAME => {
                    if self.server_name.is_none() {
                        return fail(Alert::UnsupportedExtension, "unsolicited server_name");
                    }
                    if !data.is_empty() {
                        return fail(Alert::IllegalParameter, "server_name data is not empty");
                    }
                }
                extension_type::EXTENDED_MASTER_SECRET => {
                    if !self.policy.offered_ems {
                        return fail(
                            Alert::UnsupportedExtension,
                            "unsolicited extended_master_secret",
                        );
                    }
                    if !data.is_empty() {
                        return fail(
                            Alert::IllegalParameter,
                            "extended_master_secret data is not empty",
                        );
                    }
                    ems = true;
                }
                extension_type::RENEGOTIATION_INFO => {
                    if *data != [0] {
                        return fail(
                            Alert::HandshakeFailure,
                            "renegotiation_info is not the empty value",
                        );
                    }
                }
                extension_type::EC_POINT_FORMATS => {
                    if !self.policy.any_ecdhe {
                        return fail(Alert::UnsupportedExtension, "unsolicited ec_point_formats");
                    }
                    let mut r = crate::wire::Reader::new(data);
                    let list = dec(r.vec8())?;
                    dec(r.finish())?;
                    if !list.peek_rest().contains(&0) {
                        return fail(
                            Alert::IllegalParameter,
                            "ec_point_formats lacks uncompressed",
                        );
                    }
                }
                extension_type::SUPPORTED_VERSIONS if self.policy.tls13 => {
                    return Err(Fail {
                        alert: Alert::ProtocolVersion,
                        error: Error::Unsupported(
                            "the server selected TLS 1.3; use the TLS 1.3 engine",
                        ),
                    });
                }
                other if self.extra_offered.contains(&other) => {
                    self.server_extensions.push((other, data.to_vec()));
                }
                _ => {
                    return fail(
                        Alert::UnsupportedExtension,
                        "extension not offered or not allowed",
                    );
                }
            }
        }
        Ok(ems)
    }

    fn on_certificate(&mut self, body: &[u8], auth: &mut dyn Authenticator) -> Step<()> {
        let certs = dec(msg::decode_certificate(body))?;
        if certs.is_empty() {
            return fail(Alert::HandshakeFailure, "server sent no certificate");
        }
        let Some((_, params)) = self.suite else {
            return fail(Alert::InternalError, "no suite");
        };
        self.certificates = certs.iter().map(|c| c.to_vec()).collect();
        if params.kx == KeyExchange::Rsa {
            match auth.authenticate_rsa_key_transport(self.server_name.as_deref(), &certs) {
                Ok(key) => self.rsa_key = Some(key),
                Err(alert) => {
                    return Err(Fail {
                        alert,
                        error: Error::Alert(alert),
                    });
                }
            }
            self.state = State::WaitCertificateRequestOrDone;
        } else {
            self.state = State::WaitServerKeyExchange;
        }
        Ok(())
    }

    fn on_server_key_exchange(&mut self, body: &[u8], auth: &mut dyn Authenticator) -> Step<()> {
        let ske = match msg::decode_ecdhe_server_key_exchange(body) {
            Ok(s) => s,
            Err(Error::Unsupported(why)) => {
                return Err(Fail {
                    alert: Alert::IllegalParameter,
                    error: Error::Unsupported(why),
                });
            }
            Err(e) => return dec(Err(e)),
        };
        let Some((_, params)) = self.suite else {
            return fail(Alert::InternalError, "no suite");
        };
        if !self.groups.contains(&ske.group) {
            return fail(
                Alert::IllegalParameter,
                "server chose a group that was not offered",
            );
        }
        let share = match ske.group {
            NamedGroup::X25519 => {
                let Ok(u) = <[u8; 32]>::try_from(ske.point) else {
                    return fail(Alert::IllegalParameter, "X25519 share length");
                };
                ServerShare::X25519(u)
            }
            NamedGroup::SECP256R1 => match p256::PublicKey::from_sec1_uncompressed(ske.point) {
                Ok(k) => ServerShare::P256(k),
                Err(_) => return fail(Alert::IllegalParameter, "invalid P-256 point"),
            },
            NamedGroup::SECP384R1 => match p384::PublicKey::from_sec1_uncompressed(ske.point) {
                Ok(k) => ServerShare::P384(k),
                Err(_) => return fail(Alert::IllegalParameter, "invalid P-384 point"),
            },
            NamedGroup::SECP521R1 => match p521::PublicKey::from_sec1_uncompressed(ske.point) {
                Ok(k) => ServerShare::P521(k),
                Err(_) => return fail(Alert::IllegalParameter, "invalid P-521 point"),
            },
            _ => return fail(Alert::IllegalParameter, "unsupported group"),
        };
        // The signature scheme must be one we offered (RFC 5246 section 7.4.3) and suit the key exchange.
        if !self.schemes.contains(&ske.scheme) {
            return fail(Alert::IllegalParameter, "signature scheme was not offered");
        }
        let family_ok = match params.kx {
            KeyExchange::EcdheEcdsa => scheme_is_ecdsa_family(ske.scheme),
            KeyExchange::EcdheRsa => scheme_is_rsa(ske.scheme),
            KeyExchange::Rsa => false,
        };
        if !family_ok {
            return fail(
                Alert::IllegalParameter,
                "signature scheme does not fit the key exchange",
            );
        }
        let mut signed = Vec::with_capacity(64 + ske.params.len());
        signed.extend_from_slice(&self.client_random);
        signed.extend_from_slice(&self.server_random);
        signed.extend_from_slice(ske.params);
        let verdict = auth.authenticate_server(&ServerAuth {
            version: ProtocolVersion::Tls12,
            server_name: self.server_name.as_deref(),
            certificates: self.certificates.iter().map(Vec::as_slice).collect(),
            scheme: ske.scheme,
            signed_content: &signed,
            signature: ske.signature,
        });
        match verdict {
            Verdict::Accept => {}
            Verdict::Reject(alert) => {
                return Err(Fail {
                    alert,
                    error: Error::Alert(alert),
                });
            }
            // Decided later: the Client stops feeding messages until `resolve_authentication`.
            Verdict::Defer => self.auth_pending = true,
        }
        self.share = Some(share);
        self.kex_group = Some(ske.group);
        self.server_scheme = Some(ske.scheme);
        self.state = State::WaitCertificateRequestOrDone;
        Ok(())
    }

    fn draw_p256(&mut self) -> Step<p256::SecretKey> {
        for _ in 0..8 {
            let mut buf = [0u8; p256::SCALAR_LEN];
            self.rng.fill(&mut buf);
            let k = p256::SecretKey::from_random_octets(&buf);
            ct::zeroize(&mut buf);
            if let Ok(k) = k {
                return Ok(k);
            }
        }
        fail(
            Alert::InternalError,
            "random source gave no valid P-256 scalar",
        )
    }

    fn draw_p384(&mut self) -> Step<p384::SecretKey> {
        for _ in 0..8 {
            let mut buf = [0u8; p384::SCALAR_LEN];
            self.rng.fill(&mut buf);
            let k = p384::SecretKey::from_random_octets(&buf);
            ct::zeroize(&mut buf);
            if let Ok(k) = k {
                return Ok(k);
            }
        }
        fail(
            Alert::InternalError,
            "random source gave no valid P-384 scalar",
        )
    }

    fn draw_p521(&mut self) -> Step<p521::SecretKey> {
        for _ in 0..8 {
            let mut buf = [0u8; p521::SCALAR_LEN];
            self.rng.fill(&mut buf);
            let k = p521::SecretKey::from_random_octets(&buf);
            ct::zeroize(&mut buf);
            if let Ok(k) = k {
                return Ok(k);
            }
        }
        fail(
            Alert::InternalError,
            "random source gave no valid P-521 scalar",
        )
    }

    /// Builds the `ClientKeyExchange` body and the premaster secret for the negotiated key exchange.
    fn client_key_exchange(&mut self, kx: KeyExchange) -> Step<(Vec<u8>, Secret)> {
        let mut w = crate::wire::Writer::new();
        let pms = if kx == KeyExchange::Rsa {
            let Some(key) = self.rsa_key.take() else {
                return fail(Alert::InternalError, "no RSA key");
            };
            // PreMasterSecret: the offered client_version then 46 random octets (RFC 5246 section 7.4.7.1).
            let mut pms = Secret(vec![0u8; 48]);
            pms.0[..2].copy_from_slice(&self.wire_version().to_be_bytes());
            self.rng.fill(&mut pms.0[2..]);
            let k = key.modulus_bits().div_ceil(8);
            let Some(ps_len) = k.checked_sub(48 + 3) else {
                return fail(Alert::HandshakeFailure, "RSA modulus too short");
            };
            let mut ps = vec![0u8; ps_len];
            self.rng.fill(&mut ps);
            for b in &mut ps {
                while *b == 0 {
                    self.rng.fill(core::slice::from_mut(b));
                }
            }
            let Ok(ct_bytes) = key.encrypt_pkcs1_v15(&pms.0, &ps) else {
                return fail(Alert::HandshakeFailure, "RSA encryption failed");
            };
            ct::zeroize(&mut ps);
            // public-key-encrypted is an opaque<0..2^16-1> (RFC 5246 section 7.4.7.1, implementation note).
            if w.vec16(|w| {
                w.bytes(&ct_bytes);
                Ok(())
            })
            .is_err()
            {
                return fail(Alert::InternalError, "ciphertext too long");
            }
            pms
        } else {
            let Some(share) = self.share.take() else {
                return fail(Alert::InternalError, "no server share");
            };
            let (public, z): (Vec<u8>, Secret) = match share {
                ServerShare::X25519(peer) => {
                    let mut buf = [0u8; 32];
                    self.rng.fill(&mut buf);
                    let sk = x25519::SecretKey::from_random_octets(buf);
                    ct::zeroize(&mut buf);
                    let Ok(shared) = x25519::diffie_hellman(&sk, &peer) else {
                        return fail(Alert::IllegalParameter, "all-zero X25519 shared secret");
                    };
                    (sk.public_key().to_vec(), Secret(shared.as_bytes().to_vec()))
                }
                ServerShare::P256(peer) => {
                    let sk = self.draw_p256()?;
                    let Ok(shared) = p256::ecdh(&sk, &peer) else {
                        return fail(
                            Alert::IllegalParameter,
                            "P-256 shared point is the identity",
                        );
                    };
                    (
                        sk.public_key().to_sec1_uncompressed().to_vec(),
                        Secret(shared.as_bytes().to_vec()),
                    )
                }
                ServerShare::P384(peer) => {
                    let sk = self.draw_p384()?;
                    let Ok(shared) = p384::ecdh(&sk, &peer) else {
                        return fail(
                            Alert::IllegalParameter,
                            "P-384 shared point is the identity",
                        );
                    };
                    (
                        sk.public_key().to_sec1_uncompressed().to_vec(),
                        Secret(shared.as_bytes().to_vec()),
                    )
                }
                ServerShare::P521(peer) => {
                    let sk = self.draw_p521()?;
                    let Ok(shared) = p521::ecdh(&sk, &peer) else {
                        return fail(
                            Alert::IllegalParameter,
                            "P-521 shared point is the identity",
                        );
                    };
                    (
                        sk.public_key().to_sec1_uncompressed().to_vec(),
                        Secret(shared.as_bytes().to_vec()),
                    )
                }
            };
            // ClientECDiffieHellmanPublic: ECPoint public<1..2^8-1> (RFC 8422 section 5.7).
            if w.vec8(|w| {
                w.bytes(&public);
                Ok(())
            })
            .is_err()
            {
                return fail(Alert::InternalError, "point too long");
            }
            z
        };
        Ok((w.into_vec(), pms))
    }

    fn on_server_hello_done(&mut self) -> Step<Vec<Output>> {
        let Some((suite, params)) = self.suite else {
            return fail(Alert::InternalError, "no suite");
        };
        let mut out = Vec::new();
        let mut chosen = None;
        if let Some(req) = self.request.take() {
            // RFC 5246 section 7.4.6: a certificate the request fits, else a Certificate with no certificates.
            let cas: Vec<&[u8]> = req
                .certificate_authorities
                .iter()
                .map(Vec::as_slice)
                .collect();
            let types = &req.certificate_types;
            chosen = select_credential(&self.credentials, &req.signature_algorithms, &cas, |s| {
                (scheme_is_rsa(s) && types.contains(&msg::CERT_TYPE_RSA_SIGN))
                    || (scheme_is_ecdsa_family(s) && types.contains(&msg::CERT_TYPE_ECDSA_SIGN))
            });
            if chosen.is_none() {
                if let CertificateRequestPolicy::Abort(a) = self.request_policy {
                    return fail(a, "no client certificate fits the CertificateRequest");
                }
            }
            let mut w = Writer::new();
            dec(w.vec24(|list| {
                for c in chosen.map_or(&[][..], |(i, _)| self.credentials[i].chain.as_slice()) {
                    list.vec24(|e| {
                        e.bytes(c);
                        Ok(())
                    })?;
                }
                Ok(())
            }))?;
            let m = dec(self.frame_message(handshake_type::CERTIFICATE, w.as_slice()))?;
            self.transcript.extend_from_slice(&m);
            out.push(Output::Handshake(m));
        }
        let (cke_body, pms) = self.client_key_exchange(params.kx)?;
        let cke = dec(self.frame_message(handshake_type::CLIENT_KEY_EXCHANGE, &cke_body))?;
        self.transcript.extend_from_slice(&cke);
        out.push(Output::Handshake(cke));

        // session_hash covers the messages up to and including ClientKeyExchange (RFC 7627 section 3).
        let session_hash = digest_of(params.prf, &self.transcript);
        let mut master = derive_master_secret(
            params.prf,
            &pms.0,
            &self.client_random,
            &self.server_random,
            self.ems.then(|| session_hash.as_bytes()),
        );
        drop(pms);
        self.master = Secret(master.to_vec());
        let (client_keys, server_keys) = derive_key_block(
            suite,
            params.bulk,
            params.prf,
            &master,
            &self.client_random,
            &self.server_random,
        );
        self.read_keys = Some(server_keys);

        // CertificateVerify (RFC 5246 section 7.4.8) right after ClientKeyExchange: the signature covers every
        // handshake message so far, and the client's Finished covers it in turn.
        if let Some((i, scheme)) = chosen {
            let content = self.transcript.clone();
            let signature = self.credentials[i]
                .signer
                .sign(scheme, &content)
                .map_err(|error| Fail {
                    alert: Alert::InternalError,
                    error,
                })?;
            let mut w = Writer::new();
            w.u16(scheme.0);
            dec(w.vec16(|s| {
                s.bytes(&signature);
                Ok(())
            }))?;
            let cv = dec(self.frame_message(handshake_type::CERTIFICATE_VERIFY, w.as_slice()))?;
            self.transcript.extend_from_slice(&cv);
            out.push(Output::Handshake(cv));
            self.client_scheme = Some(scheme);
        }

        let verify = finished_verify_data(params.prf, &master, true, &self.transcript);
        let finished = dec(self.frame_message(handshake_type::FINISHED, &verify))?;
        self.transcript.extend_from_slice(&finished);
        let fresh = finished_verify_data(params.prf, &master, false, &self.transcript).to_vec();
        ct::zeroize(&mut self.expected_server_finished);
        self.expected_server_finished = fresh;
        ct::zeroize(&mut master);

        out.push(Output::ChangeCipherSpec);
        out.push(Output::WriteKeys(client_keys));
        out.push(Output::Handshake(finished));
        self.state = State::WaitChangeCipherSpec;
        Ok(out)
    }
}

// ---- the client over the record layer -------------------------------------------------------------------------------

/// What a [`Client`] reports to the caller.
#[derive(PartialEq, Eq)]
pub enum Event {
    /// The handshake is complete; application data may flow both ways.
    HandshakeComplete,
    /// Application data from the server.
    ApplicationData(Vec<u8>),
    /// The server's `close_notify` arrived (answered if we had not closed first): the connection is over.
    Closed,
    /// The Authenticator answered [`Verdict::Defer`]: the engine waits, sending nothing, until the caller calls
    /// [`Client::resolve_authentication`] or [`Client::abort_with_alert`].
    AuthenticationNeeded,
    /// The transport ended (see [`Client::transport_closed`]) without a `close_notify` from the server: the stream
    /// may have been cut short, so this is never a clean close.
    TruncatedClose,
    /// The server sent a fatal (or otherwise connection-ending) alert; nothing is sent in answer.
    AlertReceived(Alert),
    /// A fatal alert, or the `no_renegotiation` refusal of a `HelloRequest`, was queued for the server.
    AlertSent(Alert),
}

impl core::fmt::Debug for Event {
    /// Application data is plaintext: only its length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::HandshakeComplete => f.write_str("HandshakeComplete"),
            Self::ApplicationData(d) => write!(f, "ApplicationData({} octets)", d.len()),
            Self::Closed => f.write_str("Closed"),
            Self::AuthenticationNeeded => f.write_str("AuthenticationNeeded"),
            Self::TruncatedClose => f.write_str("TruncatedClose"),
            Self::AlertReceived(a) => f.debug_tuple("AlertReceived").field(a).finish(),
            Self::AlertSent(a) => f.debug_tuple("AlertSent").field(a).finish(),
        }
    }
}

pub(crate) const fn protection_of(bulk: Bulk) -> Tls12Protection {
    match bulk {
        Bulk::Aes128Gcm => Tls12Protection::AesGcm128,
        Bulk::Aes256Gcm => Tls12Protection::AesGcm256,
        Bulk::ChaCha20Poly1305 => Tls12Protection::ChaCha20Poly1305,
        Bulk::Aes128CbcSha1 => Tls12Protection::AesCbcHmac {
            aes_key_len: 16,
            mac: MacAlg::Sha1,
        },
        Bulk::Aes256CbcSha1 => Tls12Protection::AesCbcHmac {
            aes_key_len: 32,
            mac: MacAlg::Sha1,
        },
        Bulk::Aes128CbcSha256 => Tls12Protection::AesCbcHmac {
            aes_key_len: 16,
            mac: MacAlg::Sha256,
        },
        Bulk::Aes256CbcSha384 => Tls12Protection::AesCbcHmac {
            aes_key_len: 32,
            mac: MacAlg::Sha384,
        },
    }
}

pub(crate) fn write_keys_of(keys: &TrafficKeys) -> Result<Tls12WriteKeys> {
    let params = keys
        .suite()
        .params()
        .ok_or(Error::Invalid("unknown suite"))?;
    Tls12WriteKeys::new(
        protection_of(params.bulk),
        keys.mac_key(),
        keys.key(),
        keys.fixed_iv(),
    )
}

/// The sans-I/O TLS 1.2 client: the [`Handshake`] engine joined to the record layer.
///
/// Feed octets from the transport to [`Client::handle_input`], send whatever [`Client::take_output`] returns, and
/// read [`Client::poll_event`]. A construction already queues the `ClientHello`. Any error is fatal: the fatal alert
/// (ours, or the one the record layer or the engine chose) is queued in the output, the keys are forgotten and every
/// further call is an error.
pub struct Client<A: Authenticator> {
    hs: Handshake,
    auth: A,
    tx: Tls12Sender,
    rx: Tls12Receiver,
    reassembly: RecordHandshakeBuffer,
    input: Vec<u8>,
    output: Vec<u8>,
    /// Lengths of the flights already delimited at the front of `output` (see [`Client::take_flight`]).
    flights: VecDeque<usize>,
    events: VecDeque<Event>,
    dead: bool,
    peer_closed: bool,
    transport_ended: bool,
}

impl<A: Authenticator> core::fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "tls12::Client({:?})", self.hs)
    }
}

impl<A: Authenticator> Client<A> {
    /// Starts a connection and queues the `ClientHello`.
    ///
    /// # Errors
    ///
    /// As [`Handshake::new`].
    pub fn new(config: Config, rng: Box<dyn Random + Send>, auth: A) -> Result<Self> {
        Self::new_with(config, rng, auth, None)
    }

    fn new_with(
        config: Config,
        rng: Box<dyn Random + Send>,
        auth: A,
        resume: Option<Resume12>,
    ) -> Result<Self> {
        // One source for the engine and for the CBC explicit IVs (RFC 5246 section 6.2.3.2): the sender borrows the
        // engine's own source for each write (`Client::write_record`).
        let (hs, hello) = Handshake::new_with(config, rng, resume)?;
        let mut c = Self {
            hs,
            auth,
            tx: Tls12Sender::new(),
            rx: Tls12Receiver::new(),
            reassembly: RecordHandshakeBuffer::new(),
            input: Vec::new(),
            output: Vec::new(),
            flights: VecDeque::new(),
            events: VecDeque::new(),
            dead: false,
            peer_closed: false,
            transport_ended: false,
        };
        c.write_record(ContentType::Handshake, &hello)?;
        c.end_flight();
        Ok(c)
    }

    /// Starts a connection whose `ClientHello` was built and sent elsewhere; nothing is queued. See
    /// [`Handshake::continue_after_client_hello`]. The record sender starts fresh, which is right because the
    /// `ClientHello` went out unprotected and a TLS 1.2 sequence number counts from the first protected record.
    ///
    /// # Errors
    ///
    /// As [`Handshake::continue_after_client_hello`].
    pub fn continue_after_client_hello(
        config: Config,
        offered: Offered,
        rng: Box<dyn Random + Send>,
        auth: A,
        client_hello: &[u8],
    ) -> Result<Self> {
        // One source for the engine and for the CBC explicit IVs, as in `Client::new`.
        let hs = Handshake::continue_after_client_hello(config, offered, rng, client_hello)?;
        Ok(Self {
            hs,
            auth,
            tx: Tls12Sender::new(),
            rx: Tls12Receiver::new(),
            reassembly: RecordHandshakeBuffer::new(),
            input: Vec::new(),
            output: Vec::new(),
            flights: VecDeque::new(),
            events: VecDeque::new(),
            dead: false,
            peer_closed: false,
            transport_ended: false,
        })
    }

    /// As [`Client::continue_after_client_hello`] with a resumption offer decided by `plan`.
    pub(crate) fn continue_resuming(
        config: Config,
        offered: Offered,
        rng: Box<dyn Random + Send>,
        auth: A,
        client_hello: &[u8],
        plan: ResumePlan,
    ) -> Result<Self> {
        let hs = Handshake::continue_resuming(config, offered, rng, client_hello, plan)?;
        Ok(Self {
            hs,
            auth,
            tx: Tls12Sender::new(),
            rx: Tls12Receiver::new(),
            reassembly: RecordHandshakeBuffer::new(),
            input: Vec::new(),
            output: Vec::new(),
            flights: VecDeque::new(),
            events: VecDeque::new(),
            dead: false,
            peer_closed: false,
            transport_ended: false,
        })
    }

    /// Seals `data` into `output`, lending the engine's random source to the record sender for the CBC explicit IVs.
    fn write_record(&mut self, ct: ContentType, data: &[u8]) -> Result<()> {
        self.tx.write_with_entropy(
            ct,
            data,
            &mut self.output,
            &mut crate::tls12_cbc::Lent(&mut *self.hs.rng),
        )
    }

    /// Chooses how the record version field of what the server sends is checked (default
    /// [`RecordVersionPolicy::Strict`]; see `docs/notes/record-version.md`). Call it before feeding input.
    pub fn set_record_version_policy(&mut self, policy: RecordVersionPolicy) {
        self.rx.set_version_policy(policy);
    }

    /// The Authenticator the caller supplied.
    #[must_use]
    pub const fn authenticator(&self) -> &A {
        &self.auth
    }

    /// The negotiated cipher suite, once the `ServerHello` has been accepted.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.hs.cipher_suite()
    }

    /// The group of the ECDHE exchange; see [`Handshake::named_group`].
    #[must_use]
    pub const fn named_group(&self) -> Option<NamedGroup> {
        self.hs.named_group()
    }

    /// The signature scheme of the `ServerKeyExchange`; see [`Handshake::server_signature_scheme`].
    #[must_use]
    pub const fn server_signature_scheme(&self) -> Option<SignatureScheme> {
        self.hs.server_signature_scheme()
    }

    /// The application protocol the server selected in ALPN; see [`Handshake::alpn_protocol`].
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        self.hs.alpn_protocol()
    }

    /// Whether the extended master secret is in effect; see [`Handshake::extended_master_secret`].
    #[must_use]
    pub const fn extended_master_secret(&self) -> bool {
        self.hs.extended_master_secret()
    }

    /// The engine, for inspection (negotiated suite, extended master secret).
    #[must_use]
    pub const fn handshake(&self) -> &Handshake {
        &self.hs
    }

    /// True once the handshake is complete and until the connection ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.hs.accepts_application_data()
    }

    /// True once the connection is over, by closure or failure.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.dead || self.hs.is_closed()
    }

    /// The octets to send to the server, emptied by the call: every flight queued so far, concatenated.
    pub fn take_output(&mut self) -> Vec<u8> {
        self.flights.clear();
        core::mem::take(&mut self.output)
    }

    /// The oldest queued flight as one contiguous buffer, or `None` when nothing is queued.
    ///
    /// A flight is what one call ([`Client::new`], [`Client::handle_input`], [`Client::send_application_data`] or
    /// [`Client::close`]) queued. The client's last handshake flight (`ClientKeyExchange`, `ChangeCipherSpec` and
    /// `Finished`, three records) is therefore one buffer that can go out in a single transport write, which
    /// Windows RDP servers expect. [`Client::take_output`] still returns everything queued, flights concatenated.
    pub fn take_flight(&mut self) -> Option<Vec<u8>> {
        let n = self.flights.pop_front()?;
        Some(self.output.drain(..n).collect())
    }

    /// Delimits the octets queued since the last flight as one flight.
    fn end_flight(&mut self) {
        let sealed: usize = self.flights.iter().sum();
        if self.output.len() > sealed {
            self.flights.push_back(self.output.len() - sealed);
        }
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Consumes octets received from the server: any number, split anywhere.
    ///
    /// # Errors
    ///
    /// Any protocol or record error. It is fatal; the alert to send is already in [`Client::take_output`].
    pub fn handle_input(&mut self, data: &[u8]) -> Result<()> {
        let r = self.handle_input_inner(data);
        self.end_flight();
        r
    }

    fn handle_input_inner(&mut self, data: &[u8]) -> Result<()> {
        if self.dead {
            return Err(Error::Invalid("connection is closed"));
        }
        self.input.extend_from_slice(data);
        loop {
            if self.hs.is_closed() {
                // Anything after a closure alert is ignored (RFC 5246 section 7.2.1).
                self.input.clear();
                return Ok(());
            }
            if self.hs.awaiting_authentication() {
                // Octets wait in `input` until the verdict arrives; nothing more is parsed or sent.
                return Ok(());
            }
            match self.rx.read(&self.input) {
                Err(Error::Truncated) => return Ok(()),
                Err(e) => return Err(self.fail(e, None)),
                Ok((rec, used)) => {
                    self.input.drain(..used);
                    if let Err(e) = self.on_record(rec) {
                        return Err(self.fail(e, None));
                    }
                }
            }
        }
    }

    /// Sends application data. A write of at most [`crate::record::MAX_PLAINTEXT_LEN`] (2^14) octets is exactly
    /// one record: no 1/n-1 split, no padding, no coalescing with an earlier write. A longer write is cut into
    /// records of that size, the last one shorter. An empty write queues nothing (RFC 5246 section 6.2.1 only
    /// permits zero-length application data records). Each call is one flight for [`Client::take_flight`].
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the connection is over.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        if self.dead || !self.hs.accepts_application_data() {
            return Err(Error::Invalid(
                "application data before the handshake is complete",
            ));
        }
        if data.is_empty() {
            return Ok(());
        }
        let r = self.write_record(ContentType::ApplicationData, data);
        self.end_flight();
        r
    }

    /// Closes: queues a `close_notify` and forgets the keys; the server's `close_notify` then yields
    /// [`Event::Closed`].
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    pub fn close(&mut self) -> Result<()> {
        if self.dead {
            return Err(Error::Invalid("connection is closed"));
        }
        let outs = self.hs.close()?;
        let r = self.apply(outs);
        self.end_flight();
        r
    }

    /// The server's certificate chain exactly as the Authenticator saw it (opaque DER, leaf first), for the
    /// caller to pin, or to take the leaf's `SubjectPublicKey` from. Empty before the `Certificate` message.
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        self.hs.peer_certificates()
    }

    /// Gives the engine the credentials a `CertificateRequest` may be answered with; see
    /// [`Handshake::set_client_credentials`].
    pub fn set_client_credentials(&mut self, credentials: Vec<ClientCredential>) {
        self.hs.set_client_credentials(credentials);
    }

    /// The scheme of the client's `CertificateVerify`, `None` when the client sent no certificate.
    #[must_use]
    pub const fn client_signature_scheme(&self) -> Option<SignatureScheme> {
        self.hs.client_signature_scheme()
    }

    /// Sets how a server `HelloRequest` is answered (default: refuse with `no_renegotiation`).
    pub fn set_hello_request_policy(&mut self, policy: HelloRequestPolicy) {
        self.hs.set_hello_request_policy(policy);
    }

    /// Answers [`Event::AuthenticationNeeded`]: `Accept` resumes the handshake with the octets that were held back,
    /// `Reject(alert)` queues that fatal alert and ends the connection.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no verdict is pending or `verdict` is `Defer`; for a rejection `Error::Alert(alert)`
    /// (the alert is in [`Client::take_output`]); otherwise whatever the held-back octets cause.
    pub fn resolve_authentication(&mut self, verdict: Verdict) -> Result<()> {
        if self.dead {
            return Err(Error::Invalid("connection is closed"));
        }
        match self.hs.resolve_authentication(verdict) {
            Ok(()) => {}
            Err(e @ Error::Alert(a)) => return Err(self.fail(e, Some(a))),
            Err(e) => return Err(e),
        }
        if let Err(e) = self.drain_messages() {
            return Err(self.fail(e, None));
        }
        self.handle_input(&[])
    }

    /// Ends the connection with a fatal `alert` of the caller's choosing (`CredSSP` reports `access_denied`,
    /// `bad_certificate`, `certificate_expired` and `unknown_ca` this way): the alert is queued in
    /// [`Client::take_output`], [`Event::AlertSent`] is raised, the keys are forgotten and every further call fails.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when the connection is already over or `alert` is a closure alert (use [`Client::close`]).
    pub fn abort_with_alert(&mut self, alert: Alert) -> Result<()> {
        if self.is_closed() {
            return Err(Error::Invalid("connection is closed"));
        }
        if alert.is_closure() {
            return Err(Error::Invalid("a closure alert is not a fatal alert"));
        }
        self.fail(Error::Alert(alert), Some(alert));
        Ok(())
    }

    /// Tells the engine the transport ended (end of stream, reset, timeout). Unless the server's `close_notify`
    /// was already received this raises [`Event::TruncatedClose`], once: an end without `close_notify` can be a
    /// truncation attack and is never reported as a clean close. The connection is over afterwards.
    pub fn transport_closed(&mut self) {
        if self.transport_ended || self.peer_closed {
            return;
        }
        self.transport_ended = true;
        self.hs.fail_with(Alert::InternalError);
        self.dead = true;
        self.input.clear();
        self.events.push_back(Event::TruncatedClose);
    }

    fn fail(&mut self, e: Error, engine_alert: Option<Alert>) -> Error {
        if !self.dead {
            let alert = engine_alert
                .or_else(|| self.hs.take_alert())
                .unwrap_or(match e {
                    Error::Alert(a) => a,
                    Error::TooLong(_) => Alert::RecordOverflow,
                    _ => Alert::DecodeError,
                });
            self.hs.fail_with(alert);
            let _ = self.write_record(ContentType::Alert, &alert_body(true, alert));
            self.events.push_back(Event::AlertSent(alert));
        }
        self.dead = true;
        self.input.clear();
        e
    }

    fn on_record(&mut self, rec: Received) -> Result<()> {
        self.reassembly.reject_interleaving(rec.content_type)?;
        match rec.content_type {
            ContentType::Handshake => {
                self.reassembly.push(&rec.data)?;
                self.drain_messages()
            }
            ContentType::ChangeCipherSpec => {
                let outs = self.engine(|hs, _| hs.handle_change_cipher_spec(&rec.data))?;
                self.apply(outs)
            }
            ContentType::Alert => {
                let outs = self.engine(|hs, _| hs.handle_alert(&rec.data))?;
                self.apply(outs)
            }
            ContentType::ApplicationData => {
                if !self.hs.accepts_application_data() {
                    return Err(Error::Alert(Alert::UnexpectedMessage));
                }
                self.events.push_back(Event::ApplicationData(rec.data));
                Ok(())
            }
        }
    }

    /// Feeds the buffered handshake messages to the engine, stopping when a verdict is pending.
    fn drain_messages(&mut self) -> Result<()> {
        while !self.hs.awaiting_authentication() {
            let Some(m) = self.reassembly.next_message()? else {
                break;
            };
            let outs = self.engine(|hs, auth| hs.handle_handshake(&m.encoded, auth))?;
            if m.msg_type == handshake_type::SERVER_HELLO {
                // The version is known: Strict now wants exactly 0x0303 on every record (RFC 5246 section 6.2.1).
                self.rx.set_version_negotiated();
            }
            self.apply(outs)?;
            if self.hs.awaiting_authentication() {
                self.events.push_back(Event::AuthenticationNeeded);
            }
        }
        Ok(())
    }

    /// Runs an engine call; on failure the engine's alert is queued here and the error is passed up as is.
    fn engine(
        &mut self,
        f: impl FnOnce(&mut Handshake, &mut A) -> Result<Vec<Output>>,
    ) -> Result<Vec<Output>> {
        match f(&mut self.hs, &mut self.auth) {
            Ok(o) => Ok(o),
            Err(e) => {
                let alert = self.hs.take_alert();
                if alert.is_none() {
                    // A fatal alert from the peer: nothing to send back.
                    self.dead = true;
                    self.input.clear();
                    if let Error::Alert(a) = e {
                        self.events.push_back(Event::AlertReceived(a));
                    }
                    return Err(e);
                }
                Err(self.fail(e, alert))
            }
        }
    }

    fn apply(&mut self, outs: Vec<Output>) -> Result<()> {
        for o in outs {
            match o {
                Output::Handshake(m) => {
                    self.write_record(ContentType::Handshake, &m)?;
                }
                Output::ChangeCipherSpec => {
                    self.write_record(ContentType::ChangeCipherSpec, &[1])?;
                }
                Output::WriteKeys(k) => self.tx.install(&write_keys_of(&k)?)?,
                Output::ReadKeys(k) => {
                    self.reassembly.require_aligned()?;
                    self.rx.install(&write_keys_of(&k)?)?;
                }
                Output::Alert { fatal, alert } => {
                    self.write_record(ContentType::Alert, &alert_body(fatal, alert))?;
                    if alert != Alert::CloseNotify {
                        self.events.push_back(Event::AlertSent(alert));
                    }
                }
                Output::Established => self.events.push_back(Event::HandshakeComplete),
                Output::Closed => {
                    self.peer_closed = true;
                    self.events.push_back(Event::Closed);
                }
            }
        }
        Ok(())
    }
}
