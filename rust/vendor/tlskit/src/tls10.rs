//! **Deprecated protocols, opt-in only.** The TLS 1.0 (RFC 2246) and TLS 1.1 (RFC 4346) client, sans I/O.
//!
//! RFC 8996 (BCP 195, current) says TLS 1.0 and TLS 1.1 MUST NOT be used and that negotiating either from any
//! version of TLS MUST NOT be permitted; RFC 2246 and RFC 4346 are Historic and obsolete by status, but they are
//! still the only text of these protocols, so they are what this module is built from. It exists for one reason:
//! a real peer class still speaks nothing newer (the Enhanced RDP Security of unpatched Windows 7 and Windows
//! Server 2008 R2 guests, [MS-RDPBCGR] `PROTOCOL_SSL`, owner decision D12 of 2026-12-05). Nothing reaches it by
//! accident:
//!
//! * the module is a separate family (`tls10`, `tls10_msg`, `record_tls10`, `md5`) that no default path calls;
//! * [`Client::new`] takes a [`Config`] that has to be built by name ([`Config::deprecated_opt_in`]);
//! * the combined client `tls::Client` never offers a version below TLS 1.2 unless `tls::Config::legacy_tls` is set to
//!   [`crate::tls::LegacyTls::Allowed`], and then reports a downgrade as [`Event::LegacyProtocol`] (and as
//!   `tls::Event::LegacyProtocol`) before any application data;
//! * the offered suites are `TLS_RSA_WITH_AES_{128,256}_CBC_SHA` (RFC 3268, obsolete by RFC 5246) only when
//!   [`Config::allow_rsa_key_transport`] is also set (decision D9), and `TLS_ECDHE_{RSA,ECDSA}_WITH_AES_{128,256}_CBC_SHA`
//!   (RFC 4492, obsolete by RFC 8422); nothing else: no RC4, no 3DES, no DES, no export suite, no finite-field DH.
//!
//! # What differs from TLS 1.2
//!
//! The pseudorandom function is `P_MD5(S1, ..) XOR P_SHA-1(S2, ..)` over the two halves of the secret (RFC 2246
//! section 5, [`prf`]); the Finished `verify_data` is that PRF over `MD5(handshake) || SHA-1(handshake)` (RFC 2246
//! section 7.4.9); the `ServerKeyExchange` signature is PKCS #1 block type 1 over the 36 octets `MD5 || SHA-1`
//! for RSA and ECDSA over SHA-1 for ECDSA (RFC 2246 section 7.4.3, RFC 4492 section 5.4), with no algorithm field; there
//! is no `signature_algorithms` extension; the key block holds the IVs of TLS 1.0 and none for TLS 1.1; the record
//! layer chains the CBC IV of TLS 1.0 and sends an explicit one in TLS 1.1 (`record_tls10`). The extended master
//! secret (RFC 7627, session hash `MD5 || SHA-1`) is offered and used when the server agrees; it is required only
//! if [`Config::require_extended_master_secret`] is set, because the unpatched peers this exists for do not send it.
//! Secure renegotiation (RFC 5746) is signalled with the SCSV; a server that answers the extension must answer the
//! empty value.
//!
//! # Not built
//!
//! Resumption, client certificates (a `CertificateRequest` is answered with an empty `Certificate`), renegotiation (a
//! `HelloRequest` is refused with `no_renegotiation` by policy), 3DES (optional, not built: DES-EDE3 is not a
//! first-party primitive here), compression, the SSL 2.0 compatible hello, and every automatic fallback: this client
//! never retries with a lower version by itself, so RFC 7507's SCSV (obsoleted by RFC 8996) is sent only when the
//! caller that retries sets [`Config::fallback_scsv`].
//!
//! # Side channels
//!
//! The record decryption path is the same data-independent amount of work as TLS 1.2's (`record_tls12`). The
//! HMAC-MD5 and HMAC-SHA-1 of the PRF key on the pre-master and master secret and are as constant-time as the hash
//! code is (see `md5`); no claim beyond that was measured.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::auth::{Authenticator, ClientCredential, ProtocolVersion, ServerAuth, SignatureScheme, Verdict};
use crate::error::{Alert, Error, Result};
use crate::hash::Hash;
use crate::md5::Md5;
use crate::prf::prf_parts;
use crate::record::{ContentType, HandshakeBuffer, Received};
use crate::record_tls10::{IvMode, LegacyKeys, LegacyReceiver, LegacySender};
use crate::rsa::RsaPublicKey;
use crate::sha1::Sha1;
use crate::sigverify::{ECDSA_SHA1, LEGACY_RSA_MD5_SHA1};
use crate::tls10_msg::{self as m10, HelloParams};
pub use crate::tls12::Random;
use crate::tls12::{DOWNGRADE_TLS11, DOWNGRADE_TLS12, alert_body};
pub use crate::tls12_events::HelloRequestPolicy;
use crate::tls12_msg::{self as msg, CipherSuite, NamedGroup, extension_type, handshake_type};
use crate::wire::Writer;
// Vendored patch (tbls): `p521` for the secp521r1 ECDHE exchange.
use crate::{ct, p256, p384, p521, x25519};

/// The `ProtocolVersion` of TLS 1.0 on the wire, `{3,1}` (RFC 2246 section 6.2.1 and appendix A.1).
pub const TLS10_VERSION: u16 = 0x0301;
/// The `ProtocolVersion` of TLS 1.1 on the wire, `{3,2}` (RFC 4346 appendix A.1).
pub const TLS11_VERSION: u16 = 0x0302;

/// `TLS_RSA_WITH_AES_128_CBC_SHA` (RFC 3268 section 2, `{0x00,0x2F}`). RSA key transport: refused unless
/// [`Config::allow_rsa_key_transport`] is set.
pub const RSA_AES_128_CBC_SHA: CipherSuite = CipherSuite(0x002f);
/// `TLS_RSA_WITH_AES_256_CBC_SHA` (RFC 3268 section 2, `{0x00,0x35}`).
pub const RSA_AES_256_CBC_SHA: CipherSuite = CipherSuite(0x0035);

/// `verify_data_length`: 12 (RFC 2246 section 7.4.9).
const VERIFY_DATA_LEN: usize = 12;

/// The two legacy protocol versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LegacyVersion {
    /// TLS 1.0 (RFC 2246): implicit CBC IVs.
    Tls10,
    /// TLS 1.1 (RFC 4346): explicit CBC IVs.
    Tls11,
}

impl LegacyVersion {
    /// The `ProtocolVersion` octets of this version.
    #[must_use]
    pub const fn wire(self) -> u16 {
        match self {
            Self::Tls10 => TLS10_VERSION,
            Self::Tls11 => TLS11_VERSION,
        }
    }

    /// The version as the [`ProtocolVersion`] an `Authenticator` is told.
    #[must_use]
    pub const fn protocol(self) -> ProtocolVersion {
        match self {
            Self::Tls10 => ProtocolVersion::Tls10,
            Self::Tls11 => ProtocolVersion::Tls11,
        }
    }

    /// The version a wire value names, if it is one of the two.
    #[must_use]
    pub const fn from_wire(v: u16) -> Option<Self> {
        match v {
            TLS10_VERSION => Some(Self::Tls10),
            TLS11_VERSION => Some(Self::Tls11),
            _ => None,
        }
    }

    /// The wire value of a [`ProtocolVersion`] that is one of the two legacy versions (`0` for the others).
    pub(crate) const fn wire_of(v: ProtocolVersion) -> u16 {
        match v {
            ProtocolVersion::Tls10 => TLS10_VERSION,
            ProtocolVersion::Tls11 => TLS11_VERSION,
            _ => 0,
        }
    }

    const fn iv_mode(self) -> IvMode {
        match self {
            Self::Tls10 => IvMode::Implicit,
            Self::Tls11 => IvMode::Explicit,
        }
    }
}

pub(crate) const fn iv_mode_of(v: LegacyVersion) -> IvMode {
    v.iv_mode()
}

/// How the key exchange of a legacy suite works.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LegacyKx {
    EcdheEcdsa,
    EcdheRsa,
    Rsa,
}

/// `(key exchange, AES key length)` of a suite this module implements; every one of them is AES-CBC with HMAC-SHA-1.
pub(crate) fn suite_params(s: CipherSuite) -> Option<(LegacyKx, usize)> {
    Some(match s.0 {
        0xc009 => (LegacyKx::EcdheEcdsa, 16),
        0xc00a => (LegacyKx::EcdheEcdsa, 32),
        0xc013 => (LegacyKx::EcdheRsa, 16),
        0xc014 => (LegacyKx::EcdheRsa, 32),
        0x002f => (LegacyKx::Rsa, 16),
        0x0035 => (LegacyKx::Rsa, 32),
        _ => return None,
    })
}

/// What the legacy client offers and requires.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // independent switches of the caller, each read in one place
pub struct Config {
    /// The host name for `server_name` and for [`ServerAuth::server_name`]; `None` sends no extension.
    pub server_name: Option<String>,
    /// The lowest version accepted from the server.
    pub min_version: LegacyVersion,
    /// The highest version offered and accepted. The `ClientHello` says this one.
    pub max_version: LegacyVersion,
    /// Cipher suites in preference order. Defaults to the four ECDHE `AES_*_CBC_SHA` suites.
    pub cipher_suites: Vec<CipherSuite>,
    /// Groups for ECDHE, in preference order. Defaults to P-256 and P-384 (what a TLS 1.0 peer has).
    pub groups: Vec<NamedGroup>,
    /// Permit the RSA key transport suites in [`Config::cipher_suites`] (decision D9). Without it such a suite makes
    /// [`Client::new`] fail.
    pub allow_rsa_key_transport: bool,
    /// Refuse a server that does not agree to the extended master secret. Default `false`: the peers this module
    /// exists for do not know the extension. Setting it is the safe choice for any peer that does.
    pub require_extended_master_secret: bool,
    /// Whether the `ClientHello` offered TLS 1.2 or later in this connection (set by the combined client): a server
    /// that then negotiates TLS 1.1 or lower and carries a downgrade sentinel in its random is refused
    /// (RFC 9846 section 4.2.3). Default `false`.
    pub offered_tls12_or_later: bool,
    /// Add `TLS_FALLBACK_SCSV` after the suites (RFC 7507 section 4: SHOULD, when this hello retries at a lower
    /// version after a failed attempt at a higher one). The caller that retries sets it; this client keeps no record
    /// of earlier attempts. Default `false`.
    pub fallback_scsv: bool,
}

impl Config {
    /// The configuration of a client that deliberately speaks TLS 1.0 and TLS 1.1 (RFC 8996: MUST NOT be used). The
    /// name is the opt-in: there is no `Default`.
    #[must_use]
    pub fn deprecated_opt_in() -> Self {
        Self {
            server_name: None,
            min_version: LegacyVersion::Tls10,
            max_version: LegacyVersion::Tls11,
            cipher_suites: vec![
                CipherSuite::ECDHE_ECDSA_AES_128_CBC_SHA,
                CipherSuite::ECDHE_RSA_AES_128_CBC_SHA,
                CipherSuite::ECDHE_ECDSA_AES_256_CBC_SHA,
                CipherSuite::ECDHE_RSA_AES_256_CBC_SHA,
            ],
            groups: vec![NamedGroup::SECP256R1, NamedGroup::SECP384R1],
            allow_rsa_key_transport: false,
            require_extended_master_secret: false,
            offered_tls12_or_later: false,
            fallback_scsv: false,
        }
    }

    /// Sets [`Config::allow_rsa_key_transport`] and appends the two RSA key transport suites last.
    #[must_use]
    pub fn with_rsa_key_transport(mut self) -> Self {
        self.allow_rsa_key_transport = true;
        for s in [RSA_AES_128_CBC_SHA, RSA_AES_256_CBC_SHA] {
            if !self.cipher_suites.contains(&s) {
                self.cipher_suites.push(s);
            }
        }
        self
    }

    /// Checks the configuration; returns whether an ECDHE suite is offered.
    pub(crate) fn validate(&self) -> Result<bool> {
        if self.min_version > self.max_version {
            return Err(Error::Invalid("minimum version above the maximum"));
        }
        let mut any_ecdhe = false;
        for s in &self.cipher_suites {
            let (kx, _) = suite_params(*s).ok_or(Error::Invalid("unknown cipher suite"))?;
            if kx == LegacyKx::Rsa {
                if !self.allow_rsa_key_transport {
                    return Err(Error::Invalid(
                        "RSA key transport suite without the allow flag",
                    ));
                }
            } else {
                any_ecdhe = true;
            }
        }
        for g in &self.groups {
            if ![
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1,
                // Vendored patch (tbls): secp521r1 too (Go 1.27.3 offers it with TLS 1.0/1.1).
                NamedGroup::SECP521R1,
            ]
            .contains(g)
            {
                return Err(Error::Invalid("unsupported group"));
            }
        }
        Ok(any_ecdhe)
    }
}

// ---- key derivation ---------------------------------------------------------------------------------------------

/// `PRF(secret, label, seed) = P_MD5(S1, label + seed) XOR P_SHA-1(S2, label + seed)` (RFC 2246 section 5): `S1` and
/// `S2` are the first and last `ceil(len/2)` octets of `secret` (they share the middle octet when the length is odd),
/// the label is used as given with no length octet, and `seeds` are concatenated. Fills `out`.
pub fn prf(secret: &[u8], label: &[u8], seeds: &[&[u8]], out: &mut [u8]) {
    let half = secret.len().div_ceil(2);
    let (s1, s2) = (&secret[..half], &secret[secret.len() - half..]);
    prf_parts::<Md5>(s1, label, seeds, out);
    let mut sha = vec![0u8; out.len()];
    prf_parts::<Sha1>(s2, label, seeds, &mut sha);
    for (o, s) in out.iter_mut().zip(&sha) {
        *o ^= s;
    }
    ct::zeroize(&mut sha);
}

/// `MD5(m) || SHA-1(m)`: the Finished and extended-master-secret hash and the `CertificateVerify` input (RFC 2246
/// sections 7.4.8 and 7.4.9; RFC 7627 section 3 for "all previous versions of TLS").
#[must_use]
pub fn handshake_hash(handshake_messages: &[u8]) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[..16].copy_from_slice(Md5::digest(handshake_messages).as_bytes());
    out[16..].copy_from_slice(Sha1::digest(handshake_messages).as_bytes());
    out
}

/// `master_secret = PRF(pre_master_secret, "master secret", ClientHello.random + ServerHello.random)[0..47]`
/// (RFC 2246 section 8.1), or with the extended master secret `PRF(pre_master_secret, "extended master secret",
/// session_hash)[0..47]` (RFC 7627 section 4, session hash `MD5 || SHA-1` for these versions).
#[must_use]
pub fn derive_master_secret(
    pre_master_secret: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    session_hash: Option<&[u8; 36]>,
) -> [u8; 48] {
    let mut out = [0u8; 48];
    match session_hash {
        Some(h) => prf(pre_master_secret, b"extended master secret", &[h], &mut out),
        None => prf(
            pre_master_secret,
            b"master secret",
            &[client_random, server_random],
            &mut out,
        ),
    }
    out
}

/// `verify_data = PRF(master_secret, finished_label, MD5(handshake_messages) + SHA-1(handshake_messages))[0..11]`
/// (RFC 2246 section 7.4.9).
#[must_use]
pub fn finished_verify_data(
    master_secret: &[u8; 48],
    from_client: bool,
    handshake_messages: &[u8],
) -> [u8; VERIFY_DATA_LEN] {
    let label: &[u8] = if from_client {
        b"client finished"
    } else {
        b"server finished"
    };
    let h = handshake_hash(handshake_messages);
    let mut out = [0u8; VERIFY_DATA_LEN];
    prf(master_secret, label, &[&h], &mut out);
    out
}

/// The key block of a suite and version, split in the order of RFC 2246 section 6.3: client MAC secret, server MAC
/// secret, client key, server key, then (TLS 1.0 only) client IV and server IV. TLS 1.1 has no IVs in the key block
/// (RFC 4346 section 6.3). Returns `(client_write, server_write)`.
pub(crate) fn key_block(
    version: LegacyVersion,
    aes_key_len: usize,
    master_secret: &[u8; 48],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> (LegacyKeys, LegacyKeys) {
    let (m, k) = (20, aes_key_len);
    let v = if version == LegacyVersion::Tls10 {
        16
    } else {
        0
    };
    let mut block = Secret(vec![0u8; 2 * (m + k + v)]);
    prf(
        master_secret,
        b"key expansion",
        &[server_random, client_random],
        &mut block.0,
    );
    let b = &block.0;
    let (c_iv, s_iv) = (2 * (m + k), 2 * (m + k) + v);
    let client = LegacyKeys {
        mac_key: b[..m].to_vec(),
        enc_key: b[2 * m..2 * m + k].to_vec(),
        iv: b[c_iv..c_iv + v].to_vec(),
    };
    let server = LegacyKeys {
        mac_key: b[m..2 * m].to_vec(),
        enc_key: b[2 * m + k..2 * (m + k)].to_vec(),
        iv: b[s_iv..s_iv + v].to_vec(),
    };
    (client, server)
}

/// A byte string wiped on drop.
struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        ct::zeroize(&mut self.0);
    }
}

// ---- events ---------------------------------------------------------------------------------------------------------

/// What a [`Client`] reports to the caller.
#[derive(PartialEq, Eq)]
pub enum Event {
    /// **Warning.** The server accepted a deprecated protocol version (RFC 8996: MUST NOT be used); raised once, as
    /// soon as the `ServerHello` is accepted and before any application data.
    LegacyProtocol(LegacyVersion),
    /// The handshake is complete; application data may flow both ways.
    HandshakeComplete,
    /// Application data from the server.
    ApplicationData(Vec<u8>),
    /// The server's `close_notify` arrived: the connection is over.
    Closed,
    /// The Authenticator answered [`Verdict::Defer`]: the engine waits until [`Client::resolve_authentication`] or
    /// [`Client::abort_with_alert`].
    AuthenticationNeeded,
    /// The transport ended without a `close_notify`: never a clean close.
    TruncatedClose,
    /// The server sent a fatal (or otherwise connection-ending) alert.
    AlertReceived(Alert),
    /// A fatal alert, or the `no_renegotiation` refusal of a `HelloRequest`, was queued for the server.
    AlertSent(Alert),
}

impl core::fmt::Debug for Event {
    /// Application data is plaintext: only its length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LegacyProtocol(v) => f.debug_tuple("LegacyProtocol").field(v).finish(),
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

// ---- the engine -----------------------------------------------------------------------------------------------------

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
    Closing,
    Closed,
    Failed,
}

/// The server's ephemeral share, validated.
enum ServerShare {
    X25519([u8; 32]),
    P256(p256::PublicKey),
    P384(p384::PublicKey),
    /// Vendored patch (tbls): secp521r1.
    P521(p521::PublicKey),
}

/// What an externally built `ClientHello` offered beyond the suites and groups of the [`Config`] (the combined client
/// builds it).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Offered {
    /// Whether `extended_master_secret` was in the `ClientHello`.
    pub extended_master_secret: bool,
    /// Further extension types the `ClientHello` carried; a server's answer to one is kept and not interpreted.
    pub extensions: Vec<u16>,
}

/// The sans-I/O TLS 1.0 and TLS 1.1 client. See the module documentation: this is a deprecated protocol, and the
/// caller asked for it by name.
///
/// Feed octets from the transport to [`Client::handle_input`], send whatever [`Client::take_output`] returns, and
/// read [`Client::poll_event`]. A construction already queues the `ClientHello`. Any error is fatal: the alert is
/// queued, the keys are forgotten and every further call is an error.
#[allow(
    clippy::struct_excessive_bools,
    clippy::struct_field_names,
    reason = "the engine state of the TLS 1.2 client, in the names of the RFC"
)]
pub struct Client<A: Authenticator> {
    auth: A,
    state: State,
    cfg: Config,
    any_ecdhe: bool,
    offered: Offered,
    server_extensions: Vec<(u16, Vec<u8>)>,
    rng: Box<dyn Random + Send>,
    client_version: u16,
    hello_session_id: Vec<u8>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    transcript: Vec<u8>,
    version: Option<LegacyVersion>,
    suite: Option<(CipherSuite, LegacyKx, usize)>,
    ems: bool,
    secure_renegotiation: bool,
    certificates: Vec<Vec<u8>>,
    rsa_key: Option<RsaPublicKey>,
    share: Option<ServerShare>,
    kex_group: Option<NamedGroup>,
    server_scheme: Option<SignatureScheme>,
    cert_requested: bool,
    /// Vendored patch (tbls): the credentials a `CertificateRequest` may be answered with, and the request's
    /// certificate types and authorities.
    credentials: Vec<ClientCredential>,
    cert_request: (Vec<u8>, Vec<Vec<u8>>),
    master: Secret,
    read_keys: Option<LegacyKeys>,
    expected_server_finished: Vec<u8>,
    pending_alert: Option<Alert>,
    hello_request: HelloRequestPolicy,
    auth_pending: bool,
    tx: LegacySender,
    rx: LegacyReceiver,
    reassembly: HandshakeBuffer,
    input: Vec<u8>,
    output: Vec<u8>,
    flights: VecDeque<usize>,
    events: VecDeque<Event>,
    dead: bool,
    peer_closed: bool,
    transport_ended: bool,
}

impl<A: Authenticator> core::fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "tls10::Client({:?}, secrets redacted)", self.state)
    }
}

impl<A: Authenticator> Client<A> {
    /// Starts a connection and queues the `ClientHello`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an unknown suite, an RSA key transport suite without
    /// [`Config::allow_rsa_key_transport`], an unsupported group, an empty suite list, a minimum above the
    /// maximum or an unusable host name.
    pub fn new(config: Config, mut rng: Box<dyn Random + Send>, auth: A) -> Result<Self> {
        let any_ecdhe = config.validate()?;
        let mut random = [0u8; 32];
        rng.fill(&mut random);
        let version = config.max_version.wire();
        let hello = m10::encode_client_hello(&HelloParams {
            version,
            random: &random,
            session_id: &[],
            suites: &config.cipher_suites,
            server_name: config.server_name.as_deref(),
            groups: &config.groups,
            any_ecdhe,
            fallback_scsv: config.fallback_scsv,
        })?;
        let offered = Offered {
            extended_master_secret: true,
            extensions: Vec::new(),
        };
        let mut c = Self::start(config, offered, rng, auth, random, hello.clone(), any_ecdhe);
        c.write_record(ContentType::Handshake, &hello)?;
        c.end_flight();
        Ok(c)
    }

    /// Starts a connection whose `ClientHello` was built and sent elsewhere (the combined client offers TLS 1.3, 1.2
    /// and, when allowed, the legacy versions in one message); nothing is queued. `client_hello` is the handshake
    /// message exactly as sent; it seeds the transcript. `config` must describe what it offered.
    ///
    /// # Errors
    ///
    /// As [`Client::new`] for `config`, and [`Error::Invalid`] when `client_hello` is not a well formed `ClientHello`.
    pub fn continue_after_client_hello(
        config: Config,
        offered: Offered,
        rng: Box<dyn Random + Send>,
        auth: A,
        client_hello: &[u8],
    ) -> Result<Self> {
        let any_ecdhe = config.validate()?;
        let (t, body) = msg::split_handshake(client_hello)?;
        if t != handshake_type::CLIENT_HELLO {
            return Err(Error::Invalid("not a ClientHello"));
        }
        let mut r = crate::wire::Reader::new(body);
        let client_version = r.u16()?;
        let random: [u8; 32] = r
            .take(32)?
            .try_into()
            .map_err(|_| Error::Invalid("ClientHello.random"))?;
        let mut c = Self::start(
            config,
            offered,
            rng,
            auth,
            random,
            client_hello.to_vec(),
            any_ecdhe,
        );
        c.client_version = client_version;
        c.hello_session_id = r.vec8()?.peek_rest().to_vec();
        Ok(c)
    }

    fn start(
        config: Config,
        offered: Offered,
        rng: Box<dyn Random + Send>,
        auth: A,
        client_random: [u8; 32],
        hello: Vec<u8>,
        any_ecdhe: bool,
    ) -> Self {
        let top = config.max_version;
        Self {
            auth,
            state: State::WaitServerHello,
            client_version: top.wire(),
            hello_session_id: Vec::new(),
            any_ecdhe,
            offered,
            server_extensions: Vec::new(),
            rng,
            client_random,
            server_random: [0; 32],
            transcript: hello,
            version: None,
            suite: None,
            ems: false,
            secure_renegotiation: false,
            certificates: Vec::new(),
            rsa_key: None,
            share: None,
            kex_group: None,
            server_scheme: None,
            cert_requested: false,
            credentials: Vec::new(),
            cert_request: (Vec::new(), Vec::new()),
            master: Secret(Vec::new()),
            read_keys: None,
            expected_server_finished: Vec::new(),
            pending_alert: None,
            hello_request: HelloRequestPolicy::default(),
            auth_pending: false,
            tx: LegacySender::new(top.iv_mode(), top.wire()),
            rx: LegacyReceiver::new(top.iv_mode()),
            reassembly: HandshakeBuffer::new(),
            input: Vec::new(),
            output: Vec::new(),
            flights: VecDeque::new(),
            events: VecDeque::new(),
            dead: false,
            peer_closed: false,
            transport_ended: false,
            cfg: config,
        }
    }

    // ---- accessors ----

    /// The Authenticator the caller supplied.
    #[must_use]
    pub const fn authenticator(&self) -> &A {
        &self.auth
    }

    /// The negotiated version, once the `ServerHello` has been accepted.
    #[must_use]
    pub const fn version(&self) -> Option<LegacyVersion> {
        self.version
    }

    /// The negotiated cipher suite, once the `ServerHello` has been accepted.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.suite.map(|(s, _, _)| s)
    }

    /// The group of the ECDHE exchange, once the `ServerKeyExchange` was accepted.
    #[must_use]
    pub const fn named_group(&self) -> Option<NamedGroup> {
        self.kex_group
    }

    /// The signature scheme of the `ServerKeyExchange` as the Authenticator was told it (`sigverify::ECDSA_SHA1` or
    /// `sigverify::LEGACY_RSA_MD5_SHA1`: these versions send no algorithm field), once accepted.
    #[must_use]
    pub const fn server_signature_scheme(&self) -> Option<SignatureScheme> {
        self.server_scheme
    }

    /// Whether the extended master secret is in effect.
    #[must_use]
    pub const fn extended_master_secret(&self) -> bool {
        self.ems
    }

    /// Whether the server signalled secure renegotiation (RFC 5746 section 3.4): it sent `renegotiation_info`.
    #[must_use]
    pub const fn secure_renegotiation_indicated(&self) -> bool {
        self.secure_renegotiation
    }

    /// The extensions of the `ServerHello` that answered [`Offered::extensions`].
    #[must_use]
    pub fn server_extensions(&self) -> &[(u16, Vec<u8>)] {
        &self.server_extensions
    }

    /// Vendored patch (tbls): the client credentials a TLS 1.0/1.1 `CertificateRequest` may be answered with, in
    /// order of preference. The first one whose signer fits the request's certificate types
    /// ([`crate::auth::ClientSigner::legacy_fits`]) and whose issuers (when it states any) include one of the
    /// request's authorities (when it lists any) is sent, with a `CertificateVerify` made by
    /// [`crate::auth::ClientSigner::sign_legacy`]; with none, an empty `Certificate`.
    pub fn set_client_credentials(&mut self, credentials: Vec<ClientCredential>) {
        self.credentials = credentials;
    }

    /// The 48-octet master secret, once derived and until the connection is forgotten. It is a key: for a key-log
    /// file the caller asked for and nothing else.
    #[must_use]
    pub fn main_secret(&self) -> Option<&[u8]> {
        (!self.master.0.is_empty()).then_some(self.master.0.as_slice())
    }

    /// The server's certificate chain exactly as the Authenticator saw it (opaque DER, leaf first).
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    /// True once the handshake is complete and until the connection ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.state == State::Established && !self.dead
    }

    /// True once the connection is over, by closure or failure.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.dead || matches!(self.state, State::Closed | State::Failed)
    }

    /// True while an [`Authenticator`] verdict of [`Verdict::Defer`] is unanswered.
    #[must_use]
    pub const fn awaiting_authentication(&self) -> bool {
        self.auth_pending
    }

    /// Sets how a server `HelloRequest` is answered (default: refuse with `no_renegotiation`).
    pub fn set_hello_request_policy(&mut self, policy: HelloRequestPolicy) {
        self.hello_request = policy;
    }

    /// Turns the 1/n-1 split of TLS 1.0 application data on or off (default on; see `record_tls10`).
    pub fn set_split_application_data(&mut self, on: bool) {
        self.tx.set_split_application_data(on);
    }

    /// The octets to send to the server, emptied by the call.
    pub fn take_output(&mut self) -> Vec<u8> {
        self.flights.clear();
        core::mem::take(&mut self.output)
    }

    /// The oldest queued flight as one contiguous buffer, or `None`; see `tls12::Client::take_flight`.
    pub fn take_flight(&mut self) -> Option<Vec<u8>> {
        let n = self.flights.pop_front()?;
        Some(self.output.drain(..n).collect())
    }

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

    // ---- driving ----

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
            if matches!(self.state, State::Closed | State::Failed) {
                self.input.clear();
                return Ok(());
            }
            if self.auth_pending {
                return Ok(());
            }
            match self.rx.read(&self.input) {
                Err(Error::Truncated) => return Ok(()),
                Err(e) => return Err(self.fail_connection(e, None)),
                Ok((rec, used)) => {
                    self.input.drain(..used);
                    if let Err(e) = self.on_record(rec) {
                        return Err(self.fail_connection(e, None));
                    }
                }
            }
        }
    }

    /// Sends application data (cut into records of at most 2^14 octets; with TLS 1.0 the first octet of each call goes
    /// in a record of its own, see `record_tls10`).
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the connection is over.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        if self.dead || self.state != State::Established {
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

    /// Closes: queues a `close_notify` and forgets the keys; the server's `close_notify` then yields [`Event::Closed`].
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    pub fn close(&mut self) -> Result<()> {
        if self.dead || matches!(self.state, State::Closed | State::Failed | State::Closing) {
            return Err(Error::Invalid("connection is closed"));
        }
        self.state = State::Closing;
        self.forget();
        let r = self.write_record(ContentType::Alert, &alert_body(false, Alert::CloseNotify));
        self.end_flight();
        r
    }

    /// Answers [`Event::AuthenticationNeeded`].
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no verdict is pending or `verdict` is `Defer`; `Error::Alert(alert)` for a rejection.
    pub fn resolve_authentication(&mut self, verdict: Verdict) -> Result<()> {
        if self.dead {
            return Err(Error::Invalid("connection is closed"));
        }
        if !self.auth_pending {
            return Err(Error::Invalid("no authentication verdict is pending"));
        }
        match verdict {
            Verdict::Accept => self.auth_pending = false,
            Verdict::Reject(alert) => {
                self.auth_pending = false;
                return Err(self.fail_connection(Error::Alert(alert), Some(alert)));
            }
            Verdict::Defer => return Err(Error::Invalid("the verdict is still deferred")),
        }
        if let Err(e) = self.drain_messages() {
            return Err(self.fail_connection(e, None));
        }
        self.handle_input(&[])
    }

    /// Ends the connection with a fatal `alert` of the caller's choosing.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when the connection is already over or `alert` is a closure alert.
    pub fn abort_with_alert(&mut self, alert: Alert) -> Result<()> {
        if self.is_closed() {
            return Err(Error::Invalid("connection is closed"));
        }
        if alert.is_closure() {
            return Err(Error::Invalid("a closure alert is not a fatal alert"));
        }
        self.fail_connection(Error::Alert(alert), Some(alert));
        Ok(())
    }

    /// Tells the engine the transport ended; without the server's `close_notify` this raises
    /// [`Event::TruncatedClose`], once.
    pub fn transport_closed(&mut self) {
        if self.transport_ended || self.peer_closed {
            return;
        }
        self.transport_ended = true;
        self.state = State::Failed;
        self.forget();
        self.dead = true;
        self.input.clear();
        self.events.push_back(Event::TruncatedClose);
    }

    // ---- internals ----

    fn write_record(&mut self, ct: ContentType, data: &[u8]) -> Result<()> {
        self.tx.write(
            ct,
            data,
            &mut self.output,
            &mut crate::tls12_cbc::Lent(&mut *self.rng),
        )
    }

    fn forget(&mut self) {
        self.master = Secret(Vec::new());
        self.read_keys = None;
        ct::zeroize(&mut self.expected_server_finished);
        self.expected_server_finished.clear();
        self.share = None;
        self.rsa_key = None;
    }

    fn fail_connection(&mut self, e: Error, engine_alert: Option<Alert>) -> Error {
        if !self.dead {
            let alert = engine_alert
                .or(self.pending_alert.take())
                .unwrap_or(match e {
                    Error::Alert(a) => a,
                    Error::TooLong(_) => Alert::RecordOverflow,
                    _ => Alert::DecodeError,
                });
            self.state = State::Failed;
            self.forget();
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
            ContentType::ChangeCipherSpec => self.guarded(|c| c.on_change_cipher_spec(&rec.data)),
            ContentType::Alert => self.on_alert(&rec.data),
            ContentType::ApplicationData => {
                if self.state != State::Established {
                    return Err(Error::Alert(Alert::UnexpectedMessage));
                }
                self.events.push_back(Event::ApplicationData(rec.data));
                Ok(())
            }
        }
    }

    fn drain_messages(&mut self) -> Result<()> {
        while !self.auth_pending {
            let Some(m) = self.reassembly.next_message()? else {
                break;
            };
            self.guarded(|c| c.on_handshake(&m.encoded))?;
            if self.auth_pending {
                self.events.push_back(Event::AuthenticationNeeded);
            }
        }
        Ok(())
    }

    /// Runs a step; a failure becomes the error with its alert remembered for [`Client::fail_connection`].
    fn guarded<T>(&mut self, f: impl FnOnce(&mut Self) -> Step<T>) -> Result<T> {
        if matches!(self.state, State::Closed | State::Failed) {
            return Err(Error::Invalid("connection is closed"));
        }
        match f(self) {
            Ok(v) => Ok(v),
            Err(Fail { alert, error }) => {
                self.pending_alert = Some(alert);
                Err(error)
            }
        }
    }

    fn on_alert(&mut self, body: &[u8]) -> Result<()> {
        let [level, description] = *body else {
            self.pending_alert = Some(Alert::DecodeError);
            return Err(Error::Invalid("alert body is not two octets"));
        };
        let alert = Alert::from_u8(description);
        match level {
            1 => match alert {
                Alert::CloseNotify => {
                    let reply = self.state != State::Closing;
                    self.state = State::Closed;
                    self.forget();
                    if reply {
                        self.write_record(
                            ContentType::Alert,
                            &alert_body(false, Alert::CloseNotify),
                        )?;
                    }
                    self.peer_closed = true;
                    self.events.push_back(Event::Closed);
                    Ok(())
                }
                Alert::UserCanceled | Alert::UnrecognizedName | Alert::NoRenegotiation => Ok(()),
                other => Err(self.peer_fatal(other)),
            },
            2 => Err(self.peer_fatal(alert)),
            _ => {
                self.pending_alert = Some(Alert::IllegalParameter);
                Err(Error::Invalid("alert level"))
            }
        }
    }

    /// The peer ended the connection with a fatal (or unacceptable) alert: nothing is sent back.
    fn peer_fatal(&mut self, alert: Alert) -> Error {
        self.state = State::Failed;
        self.forget();
        self.dead = true;
        self.input.clear();
        self.events.push_back(Event::AlertReceived(alert));
        Error::Alert(alert)
    }

    fn on_change_cipher_spec(&mut self, body: &[u8]) -> Step<()> {
        if self.state != State::WaitChangeCipherSpec {
            return fail(Alert::UnexpectedMessage, "unexpected ChangeCipherSpec");
        }
        if body != [1] {
            return fail(Alert::IllegalParameter, "ChangeCipherSpec body is not 1");
        }
        if self.reassembly.require_aligned().is_err() {
            return fail(
                Alert::UnexpectedMessage,
                "ChangeCipherSpec inside a message",
            );
        }
        let Some(keys) = self.read_keys.take() else {
            return fail(Alert::InternalError, "no read keys");
        };
        if self.rx.install(&keys).is_err() {
            return fail(Alert::InternalError, "read keys");
        }
        self.state = State::WaitFinished;
        Ok(())
    }

    fn on_handshake(&mut self, message: &[u8]) -> Step<()> {
        let (t, body) = dec(msg::split_handshake(message))?;
        if t == handshake_type::HELLO_REQUEST {
            // Never hashed, never renegotiated (RFC 2246 section 7.4.1.1).
            if !body.is_empty() {
                return fail(Alert::DecodeError, "HelloRequest has a body");
            }
            let live = !matches!(self.state, State::Closing | State::Closed | State::Failed);
            if live && self.hello_request == HelloRequestPolicy::RefuseWithNoRenegotiation {
                let _ = self.write_record(
                    ContentType::Alert,
                    &alert_body(false, Alert::NoRenegotiation),
                );
                self.events
                    .push_back(Event::AlertSent(Alert::NoRenegotiation));
            }
            return Ok(());
        }
        match (self.state, t) {
            (State::WaitServerHello, handshake_type::SERVER_HELLO) => {
                self.transcript.extend_from_slice(message);
                self.on_server_hello(body)
            }
            (State::WaitCertificate, handshake_type::CERTIFICATE) => {
                self.transcript.extend_from_slice(message);
                self.on_certificate(body)
            }
            (State::WaitServerKeyExchange, handshake_type::SERVER_KEY_EXCHANGE) => {
                self.transcript.extend_from_slice(message);
                self.on_server_key_exchange(body)
            }
            (State::WaitCertificateRequestOrDone, handshake_type::CERTIFICATE_REQUEST) => {
                self.transcript.extend_from_slice(message);
                self.cert_request = dec(m10::decode_certificate_request(body))?;
                self.cert_requested = true;
                self.state = State::WaitServerHelloDone;
                Ok(())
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
            (State::WaitFinished, handshake_type::FINISHED) => {
                if body.len() != VERIFY_DATA_LEN {
                    return fail(Alert::DecodeError, "Finished length");
                }
                if !ct::eq(body, &self.expected_server_finished) {
                    return fail(Alert::DecryptError, "server Finished does not verify");
                }
                self.transcript.extend_from_slice(message);
                self.state = State::Established;
                self.forget_expected();
                self.events.push_back(Event::HandshakeComplete);
                Ok(())
            }
            _ => fail(Alert::UnexpectedMessage, "handshake message out of order"),
        }
    }

    fn forget_expected(&mut self) {
        ct::zeroize(&mut self.expected_server_finished);
        self.expected_server_finished.clear();
    }

    fn on_server_hello(&mut self, body: &[u8]) -> Step<()> {
        let sh = dec(msg::decode_server_hello(body))?;
        if self.cfg.offered_tls12_or_later {
            let tail = &sh.random[24..];
            if tail == DOWNGRADE_TLS12 || tail == DOWNGRADE_TLS11 {
                return fail(
                    Alert::IllegalParameter,
                    "downgrade sentinel in ServerHello.random",
                );
            }
        }
        let Some(version) = LegacyVersion::from_wire(sh.version) else {
            return Err(Fail {
                alert: Alert::ProtocolVersion,
                error: Error::Unsupported(
                    "the server selected a version this engine does not speak",
                ),
            });
        };
        if version < self.cfg.min_version || version > self.cfg.max_version {
            return fail(
                Alert::ProtocolVersion,
                "server version outside the offered range",
            );
        }
        if !self.hello_session_id.is_empty() && sh.session_id == self.hello_session_id {
            // The server resumes the session the hello offered: this engine has no resumption (see "Not built").
            return fail(
                Alert::HandshakeFailure,
                "session resumption is not supported",
            );
        }
        let Some((kx, key_len)) = suite_params(sh.cipher_suite)
            .filter(|_| self.cfg.cipher_suites.contains(&sh.cipher_suite))
        else {
            return fail(Alert::IllegalParameter, "cipher suite was not offered");
        };
        if sh.compression_method != 0 {
            return fail(Alert::IllegalParameter, "compression method is not null");
        }
        let (ems, secure_reneg) = self.check_server_extensions(&sh.extensions)?;
        if !ems && self.cfg.require_extended_master_secret {
            return fail(
                Alert::HandshakeFailure,
                "server did not agree to extended_master_secret",
            );
        }
        self.server_random = *sh.random;
        self.suite = Some((sh.cipher_suite, kx, key_len));
        self.ems = ems;
        self.secure_renegotiation = secure_reneg;
        self.version = Some(version);
        self.tx.negotiate(version.wire(), version.iv_mode());
        self.rx.set_negotiated(version.wire(), version.iv_mode());
        self.events.push_back(Event::LegacyProtocol(version));
        self.state = State::WaitCertificate;
        Ok(())
    }

    /// Checks the `ServerHello` extensions; returns `(extended master secret agreed, renegotiation_info seen)`.
    fn check_server_extensions(&mut self, extensions: &[(u16, &[u8])]) -> Step<(bool, bool)> {
        let mut seen: Vec<u16> = Vec::new();
        let (mut ems, mut reneg) = (false, false);
        for (t, data) in extensions {
            if seen.contains(t) {
                return fail(Alert::IllegalParameter, "duplicate extension");
            }
            seen.push(*t);
            match *t {
                extension_type::SERVER_NAME => {
                    if self.cfg.server_name.is_none() {
                        return fail(Alert::UnsupportedExtension, "unsolicited server_name");
                    }
                    if !data.is_empty() {
                        return fail(Alert::IllegalParameter, "server_name data is not empty");
                    }
                }
                extension_type::EXTENDED_MASTER_SECRET => {
                    if !self.offered.extended_master_secret {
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
                    // RFC 5746 section 3.4: present means secure renegotiation, and the value must be empty. The
                    // SCSV (or the extension) was offered, so an answer is solicited.
                    if *data != [0] {
                        return fail(
                            Alert::HandshakeFailure,
                            "renegotiation_info is not the empty value",
                        );
                    }
                    reneg = true;
                }
                extension_type::EC_POINT_FORMATS => {
                    if !self.any_ecdhe {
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
                other if self.offered.extensions.contains(&other) => {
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
        Ok((ems, reneg))
    }

    fn on_certificate(&mut self, body: &[u8]) -> Step<()> {
        let certs = dec(msg::decode_certificate(body))?;
        if certs.is_empty() {
            return fail(Alert::HandshakeFailure, "server sent no certificate");
        }
        let Some((_, kx, _)) = self.suite else {
            return fail(Alert::InternalError, "no suite");
        };
        self.certificates = certs.iter().map(|c| c.to_vec()).collect();
        if kx == LegacyKx::Rsa {
            match self
                .auth
                .authenticate_rsa_key_transport(self.cfg.server_name.as_deref(), &certs)
            {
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

    fn on_server_key_exchange(&mut self, body: &[u8]) -> Step<()> {
        let ske = match m10::decode_ske(body) {
            Ok(s) => s,
            Err(Error::Unsupported(why)) => {
                return Err(Fail {
                    alert: Alert::IllegalParameter,
                    error: Error::Unsupported(why),
                });
            }
            Err(e) => return dec(Err(e)),
        };
        let (Some((_, kx, _)), Some(version)) = (self.suite, self.version) else {
            return fail(Alert::InternalError, "no suite");
        };
        if !self.cfg.groups.contains(&ske.group) {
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
            // Vendored patch (tbls): secp521r1, as in the TLS 1.2 engine.
            NamedGroup::SECP521R1 => match p521::PublicKey::from_sec1_uncompressed(ske.point) {
                Ok(k) => ServerShare::P521(k),
                Err(_) => return fail(Alert::IllegalParameter, "invalid P-521 point"),
            },
            _ => return fail(Alert::IllegalParameter, "unsupported group"),
        };
        // The signature has no algorithm field: the key exchange fixes it (RFC 2246 section 7.4.3, RFC 4492 5.4).
        let scheme: SignatureScheme = match kx {
            LegacyKx::EcdheEcdsa => ECDSA_SHA1,
            LegacyKx::EcdheRsa => LEGACY_RSA_MD5_SHA1,
            LegacyKx::Rsa => return fail(Alert::UnexpectedMessage, "ServerKeyExchange for RSA"),
        };
        let mut signed = Vec::with_capacity(64 + ske.params.len());
        signed.extend_from_slice(&self.client_random);
        signed.extend_from_slice(&self.server_random);
        signed.extend_from_slice(ske.params);
        let verdict = self.auth.authenticate_server(&ServerAuth {
            version: version.protocol(),
            server_name: self.cfg.server_name.as_deref(),
            certificates: self.certificates.iter().map(Vec::as_slice).collect(),
            scheme,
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
            Verdict::Defer => self.auth_pending = true,
        }
        self.share = Some(share);
        self.kex_group = Some(ske.group);
        self.server_scheme = Some(scheme);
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

    /// Vendored patch (tbls): an ephemeral secp521r1 key, as the TLS 1.2 engine draws it.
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

    /// Builds the `ClientKeyExchange` body and the premaster secret.
    fn client_key_exchange(&mut self, kx: LegacyKx) -> Step<(Vec<u8>, Secret)> {
        let mut w = crate::wire::Writer::new();
        let pms = if kx == LegacyKx::Rsa {
            let Some(key) = self.rsa_key.take() else {
                return fail(Alert::InternalError, "no RSA key");
            };
            // PreMasterSecret: the newest version the client offered, then 46 random octets (RFC 2246 7.4.7.1).
            let mut pms = Secret(vec![0u8; 48]);
            pms.0[..2].copy_from_slice(&self.client_version.to_be_bytes());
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
            // public-key-encrypted is an opaque<0..2^16-1> (RFC 2246 section 4.7).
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
                // Vendored patch (tbls): secp521r1.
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
            // ClientECDiffieHellmanPublic: ECPoint public<1..2^8-1> (RFC 4492 section 5.7). The premaster secret is
            // the x coordinate at full field length, leading zeros kept (RFC 4492 section 5.10).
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

    fn on_server_hello_done(&mut self) -> Step<()> {
        let (Some((_, kx, key_len)), Some(version)) = (self.suite, self.version) else {
            return fail(Alert::InternalError, "no suite");
        };
        // Vendored patch (tbls): the credential that answers the CertificateRequest, if one fits.
        let chosen = if self.cert_requested { self.choose_credential() } else { None };
        if self.cert_requested {
            // The chosen chain, or no client certificate: an empty Certificate (RFC 2246 section 7.4.6).
            let mut w = Writer::new();
            let chain: &[Vec<u8>] = chosen.map_or(&[], |i| self.credentials[i].chain.as_slice());
            if w.vec24(|w| {
                for c in chain {
                    w.vec24(|w| {
                        w.bytes(c);
                        Ok(())
                    })?;
                }
                Ok(())
            })
            .is_err()
            {
                return fail(Alert::InternalError, "client certificate chain too long");
            }
            let m = dec(msg::encode_handshake(handshake_type::CERTIFICATE, &w.into_vec()))?;
            self.transcript.extend_from_slice(&m);
            self.queue(ContentType::Handshake, &m)?;
        }
        let (cke_body, pms) = self.client_key_exchange(kx)?;
        let cke = dec(msg::encode_handshake(
            handshake_type::CLIENT_KEY_EXCHANGE,
            &cke_body,
        ))?;
        self.transcript.extend_from_slice(&cke);
        self.queue(ContentType::Handshake, &cke)?;

        // The session hash covers the messages up to and including ClientKeyExchange (RFC 7627 section 3).
        let session_hash = handshake_hash(&self.transcript);
        if let Some(i) = chosen {
            // Vendored patch (tbls). CertificateVerify (RFC 2246 section 7.4.8), after the session hash (RFC 7627
            // section 3 ends it at ClientKeyExchange): `digitally-signed struct { MD5 || SHA-1 of the handshake
            // messages so far }`, no algorithm field; ECDSA signs the SHA-1 half (RFC 4492 section 5.8).
            let signature = self.credentials[i]
                .signer
                .sign_legacy(&session_hash)
                .map_err(|error| Fail { alert: Alert::InternalError, error })?;
            let mut w = Writer::new();
            if w.vec16(|w| {
                w.bytes(&signature);
                Ok(())
            })
            .is_err()
            {
                return fail(Alert::InternalError, "client signature too long");
            }
            let cv = dec(msg::encode_handshake(handshake_type::CERTIFICATE_VERIFY, &w.into_vec()))?;
            self.transcript.extend_from_slice(&cv);
            self.queue(ContentType::Handshake, &cv)?;
        }
        let mut master = derive_master_secret(
            &pms.0,
            &self.client_random,
            &self.server_random,
            self.ems.then_some(&session_hash),
        );
        drop(pms);
        self.master = Secret(master.to_vec());
        let (client_keys, server_keys) = key_block(
            version,
            key_len,
            &master,
            &self.client_random,
            &self.server_random,
        );
        self.read_keys = Some(server_keys);

        let verify = finished_verify_data(&master, true, &self.transcript);
        let finished = dec(msg::encode_handshake(handshake_type::FINISHED, &verify))?;
        self.transcript.extend_from_slice(&finished);
        self.expected_server_finished =
            finished_verify_data(&master, false, &self.transcript).to_vec();
        ct::zeroize(&mut master);

        self.queue(ContentType::ChangeCipherSpec, &[1])?;
        if self.tx.install(&client_keys).is_err() {
            return fail(Alert::InternalError, "write keys");
        }
        self.queue(ContentType::Handshake, &finished)?;
        self.state = State::WaitChangeCipherSpec;
        Ok(())
    }

    /// Vendored patch (tbls): the first credential that fits the `CertificateRequest`.
    fn choose_credential(&self) -> Option<usize> {
        let (types, authorities) = &self.cert_request;
        self.credentials.iter().position(|c| {
            c.signer.legacy_fits(types)
                && (authorities.is_empty() || c.issuers.is_empty() || c.issuers.iter().any(|i| authorities.contains(i)))
        })
    }

    fn queue(&mut self, ct: ContentType, data: &[u8]) -> Step<()> {
        self.write_record(ct, data).map_err(|error| Fail {
            alert: Alert::InternalError,
            error,
        })
    }
}
