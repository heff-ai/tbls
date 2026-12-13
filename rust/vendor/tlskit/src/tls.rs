//! One TLS client for both versions: [`Client`] offers TLS 1.3 and TLS 1.2 in a single `ClientHello` and continues as
//! whichever the `ServerHello` selects, over a validated, caller-supplied [`Config`] and one fallible randomness seam
//! ([`Random`]).
//!
//! # Shape
//!
//! The engines stay what they were: [`crate::tls13::Client`] and [`crate::tls12::Client`] each own a handshake and the
//! record layer. This module adds the front end an application (RDP, in `docs/integration.md`) wants: one type with
//! `handle_input`, `take_output`, `poll_event`, `send_application_data` and `close`, whatever version results.
//!
//! * Ceiling TLS 1.3 and floor TLS 1.2 (the default): the TLS 1.3 engine builds the `ClientHello` with the TLS 1.2
//!   suites appended and `supported_versions` listing both versions (RFC 9846 Appendix E.1), and the TLS 1.2
//!   extensions (`extended_master_secret`, `renegotiation_info`, `ec_point_formats`) added as raw entries so a
//!   HelloRetryRequest's second `ClientHello` repeats them. The first server flight is then looked at (never
//!   interpreted) just far enough to see whether the `ServerHello` carries `supported_versions`: a TLS 1.3 server
//!   (or a HelloRetryRequest) goes to the TLS 1.3 engine, which already holds the transcript; anything else goes to
//!   [`crate::tls12::Handshake::continue_after_client_hello`], handed the `ClientHello` octets exactly as sent. All
//!   input received so far is then replayed into the chosen engine, so every check, alert and downgrade sentinel is
//!   that engine's.
//! * Floor TLS 1.3: only the TLS 1.3 engine, which answers a TLS 1.2 `ServerHello` with `protocol_version`.
//! * Ceiling TLS 1.2: only the TLS 1.2 engine, with a `ClientHello` built here (no `supported_versions`).
//!
//! # Downgrade protection
//!
//! A client whose ceiling is TLS 1.3 runs the TLS 1.2 engine with its `tls13_capable` policy, which refuses a
//! `ServerHello.random` ending in the sentinels `DOWNGRD\x01` or `DOWNGRD\x00` with `illegal_parameter` (RFC 9846
//! section 4.2.3, read; the TLS 1.3 engine does the same when no `supported_versions` is present). A client whose
//! ceiling is TLS 1.2 does not check: a TLS 1.3 server legitimately sets the sentinel when it negotiates TLS 1.2 with
//! such a client.
//!
//! # Randomness
//!
//! [`Random::fill`] can fail. Every use is checked. The `ClientHello` inputs (random, the optional compatibility
//! session id, the ephemeral secrets of every configured group, which makes a HelloRetryRequest answerable) are drawn
//! in [`Client::new`], which fails with an [`Error`] and sends nothing when the source fails. The TLS 1.2 engine
//! draws its ECDH secret later, through an adapter that remembers a failure: [`Client::handle_input`] then throws the
//! engine's output away, queues one fatal `internal_error` alert (unprotected: no key had been installed) and
//! returns an error; the engine is dropped. A failed draw never reaches the wire as a zero or repeated value.
//!
//! # Example
//!
//! Construction, the first flight and event polling; a whole handshake in memory is in `docs/usage.md`. The
//! [`Random`] below is a counter and **not** a random source.
//!
//! ```
//! use tlskit::Alert;
//! use tlskit::auth::{Authenticator, ServerAuth, Verdict};
//! use tlskit::tls::{Client, Config, ConfigError, ProtocolVersion, Random, RandomError};
//!
//! struct Counter(u8);
//! impl Random for Counter {
//!     fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
//!         for b in out {
//!             self.0 = self.0.wrapping_add(1);
//!             *b = self.0;
//!         }
//!         Ok(())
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
//! // One validated value: an invalid combination is refused before any connection exists.
//! let mut bad = Config::builder();
//! bad.floor = ProtocolVersion::Tls13;
//! bad.ceiling = ProtocolVersion::Tls12;
//! assert_eq!(bad.build().unwrap_err(), ConfigError::FloorAboveCeiling);
//!
//! let mut builder = Config::builder();
//! builder.server_name = Some("example.test".to_owned());
//! let config = builder.build().unwrap();
//! assert_eq!(config.ceiling(), ProtocolVersion::Tls13);
//!
//! let mut client = Client::new(config.clone(), Box::new(Counter(0)), Refuse).unwrap();
//! let hello = client.take_output();
//! assert_eq!(hello[0], 22, "a handshake record: the ClientHello is queued by `new`");
//! assert!(client.poll_event().is_none(), "nothing to report until the server answers");
//! assert_eq!(client.version(), None, "the ServerHello has not chosen a version yet");
//!
//! // A random source that fails ends `new` with an error and no output: never a zero or repeated value.
//! struct Broken;
//! impl Random for Broken {
//!     fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
//!         Err(RandomError)
//!     }
//! }
//! assert!(Client::new(config, Box::new(Broken), Refuse).is_err());
//! ```
//!
//! # Resumption
//!
//! Off unless the caller asks, per connection: [`ConfigBuilder::resumption`] (default `false`) together with a
//! [`SessionStoreHandle`] ([`ConfigBuilder::session_store`]) and a server name, and the connection is started with
//! [`Client::new_at`], which supplies the clock. The one `ClientHello` then offers the stored TLS 1.3 ticket for the
//! name (single use, `psk_dhe_ke`) and the stored TLS 1.2 session (by id or ticket), and asks for new tickets; the
//! `ServerHello` decides which version resumes, or that a full handshake follows. What a handshake produces is
//! kept in the store by [`Client::handle_input`]. `docs/notes/tls-facade2.md` has the design and the tests.
//!
//! # Not built here
//!
//! The `server_name` extension is not sent for an IP literal (RFC 6066 section 3: literal addresses are not permitted
//! in `HostName`), but the name is still given to the [`Authenticator`], which is where an address is matched against
//! a certificate. `tls-unique` has no entry here: it needs the first `Finished`, which the TLS 1.2 engine does not
//! expose (see [`crate::exporter::tls_unique`] for the function over a value you hold).
//!
//! The doc-comment protocol names are code points and message names, not code.
#![allow(clippy::doc_markdown)]

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

pub use crate::auth::CertificateRequestPolicy;
use crate::auth::{Authenticator, ClientCredential, SignatureScheme};
use crate::error::{Alert, Error, Result};
use crate::exporter::{self, CertSignatureHash};
use crate::hash::Digest;
use crate::record::RecordVersionPolicy;
use crate::resume::{Policy12, SessionStore};
use crate::tls10;
use crate::tls12::{self, Offered, Resume12, ResumePlan, resume_plan};
use crate::tls12_msg::{self as msg, KeyExchange, extension_type, handshake_type};
use crate::tls13::{self, ClientExtension, ClientInputs, LegacyOffer};
use crate::wire::{Reader, Writer};
use crate::{ct, ffdhe, p256, p384, p521};

/// `application_layer_protocol_negotiation` (RFC 7301 section 3.1, read).
const ALPN: u16 = 16;
/// `supported_versions` as an extension type.
const SUPPORTED_VERSIONS: u16 = extension_type::SUPPORTED_VERSIONS;
/// `session_ticket` (RFC 5077 section 3.2, as read for `resume12.md`).
const SESSION_TICKET: u16 = 35;

const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;
const SECP521R1: u16 = 0x0019;

// ---- randomness -------------------------------------------------------------------------------------------------

/// The random source failed. Carries no detail: the caller knows its own source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the random source failed")
    }
}

/// The one place randomness enters the crate's clients: cryptographically secure octets, supplied by the caller.
pub trait Random {
    /// Fills `out` completely with random octets, or reports that it could not. A source that fails must not fill
    /// `out` with a value it would also give later.
    ///
    /// # Errors
    ///
    /// [`RandomError`] when the source cannot deliver.
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError>;
}

pub(crate) fn draw<const N: usize>(rng: &mut dyn Random) -> Result<[u8; N]> {
    let mut b = [0u8; N];
    rng.fill(&mut b)
        .map_err(|RandomError| Error::Invalid("random source failed"))?;
    Ok(b)
}

/// Rejection sampling of a private scalar: a draw the curve refuses is wiped and drawn again.
pub(crate) fn draw_scalar<const N: usize>(
    rng: &mut dyn Random,
    valid: impl Fn(&[u8; N]) -> bool,
) -> Result<[u8; N]> {
    for _ in 0..8 {
        let mut b: [u8; N] = draw(rng)?;
        if valid(&b) {
            return Ok(b);
        }
        ct::zeroize(&mut b);
    }
    Err(Error::Invalid("random source gave no valid scalar"))
}

/// One drawn group secret.
pub(crate) enum GroupSecret {
    X25519([u8; 32]),
    P256([u8; 32]),
    P384([u8; 48]),
    P521([u8; 66]),
    Ffdhe(ffdhe::Group, Vec<u8>),
}

/// The private scalar or secret of the group with this code point, drawn from `rng`.
pub(crate) fn draw_group_secret(rng: &mut dyn Random, group: u16) -> Result<GroupSecret> {
    match group {
        X25519 => Ok(GroupSecret::X25519(draw(rng)?)),
        SECP256R1 => Ok(GroupSecret::P256(draw_scalar::<32>(rng, |b| {
            p256::SecretKey::from_random_octets(b).is_ok()
        })?)),
        SECP384R1 => Ok(GroupSecret::P384(draw_scalar::<48>(rng, |b| {
            p384::SecretKey::from_random_octets(b).is_ok()
        })?)),
        SECP521R1 => Ok(GroupSecret::P521(draw_scalar::<66>(rng, |b| {
            p521::SecretKey::from_random_octets(b).is_ok()
        })?)),
        g => {
            // RFC 7919 groups: a short exponent of `exponent_len` octets, every value usable (the top bit is forced).
            let group =
                ffdhe::Group::from_code_point(g).ok_or(Error::Invalid("unsupported group"))?;
            let mut v = alloc::vec![0u8; group.exponent_len()];
            rng.fill(&mut v)
                .map_err(|RandomError| Error::Invalid("random source failed"))?;
            Ok(GroupSecret::Ffdhe(group, v))
        }
    }
}

/// A [`Random`] that the TLS 1.2 and DTLS 1.2 engines, whose own trait cannot fail, can be driven with.
///
/// Those engines (`tls12::Client`, `tls12_server::Server`, `dtls::Client`, `dtls_server::Server`) take a
/// `Box<dyn tls12::Random>` whose `fill` returns nothing. This adapter wraps a fallible [`Random`] for them and
/// fails closed: when the source fails, the octets it was asked to fill are zeroed, the failure is remembered for
/// good, and every later fill is zeroed too, so the source is never asked again and a half-good value is never used.
/// The engine cannot see the failure, so **the caller must check [`RandomFailure::has_failed`] after every call into
/// the engine (construction and each input, send or timer call) and, once it is true, discard the engine and
/// everything it queued**: what it computed from the zeroed octets (a client random, an ECDHE secret) must never
/// reach the peer. [`Client`] does exactly this for you; the TLS 1.3 engines take their random values as
/// [`crate::tls13::ClientInputs::from_random`] and [`crate::tls13_server::ServerInputs::from_random`], which return
/// the error directly.
///
/// ```
/// use tlskit::tls::{FailClosedRandom, Random, RandomError};
///
/// struct Counter(u8);
/// impl Random for Counter {
///     fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
///         if self.0 == 0 {
///             return Err(RandomError);
///         }
///         self.0 -= 1;
///         out.fill(0x5a);
///         Ok(())
///     }
/// }
///
/// let (adapter, failure) = FailClosedRandom::new(Box::new(Counter(1)));
/// let mut engine_side: Box<dyn tlskit::tls12::Random + Send> = Box::new(adapter);
/// let mut buf = [0u8; 4];
/// engine_side.fill(&mut buf);
/// assert_eq!((buf, failure.has_failed()), ([0x5a; 4], false));
/// engine_side.fill(&mut buf); // the source fails here
/// assert_eq!((buf, failure.has_failed()), ([0; 4], true));
/// ```
pub struct FailClosedRandom {
    rng: Box<dyn Random + Send>,
    failed: Arc<AtomicBool>,
}

impl fmt::Debug for FailClosedRandom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FailClosedRandom(source redacted)")
    }
}

/// Tells whether the source behind a [`FailClosedRandom`] has failed. Clones share the verdict.
#[derive(Clone, Debug)]
pub struct RandomFailure(Arc<AtomicBool>);

impl RandomFailure {
    /// True once the source failed to fill a request, for good.
    #[must_use]
    pub fn has_failed(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

impl FailClosedRandom {
    /// Wraps `rng` and returns the handle that reports its failure.
    #[must_use]
    pub fn new(rng: Box<dyn Random + Send>) -> (Self, RandomFailure) {
        let failed = Arc::new(AtomicBool::new(false));
        (Self::with_flag(rng, failed.clone()), RandomFailure(failed))
    }

    fn with_flag(rng: Box<dyn Random + Send>, failed: Arc<AtomicBool>) -> Self {
        Self { rng, failed }
    }
}

impl tls12::Random for FailClosedRandom {
    fn fill(&mut self, out: &mut [u8]) {
        if self.failed.load(Ordering::Relaxed) || self.rng.fill(out).is_err() {
            // Nobody who checks `RandomFailure` uses these octets; the front end discards them.
            ct::zeroize(out);
            self.failed.store(true, Ordering::Relaxed);
        }
    }
}

// ---- configuration ----------------------------------------------------------------------------------------------

/// A protocol version the client can speak (the same type as [`crate::auth::ProtocolVersion`]).
pub use crate::auth::ProtocolVersion;

/// The extended main secret policy (RFC 7627, renamed by RFC 9846 Appendix D); it concerns TLS 1.2 only, TLS 1.3's key
/// schedule always covers the transcript.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum ExtendedMainSecret {
    /// Offer it and abort a TLS 1.2 handshake whose server does not agree (the default).
    #[default]
    Required,
    /// Offer it and accept a server that does not agree: the classic derivation is then used, and
    /// [`Client::extended_main_secret`] reports `Some(false)`.
    OfferedAndTolerated,
    /// Do not offer it. A server that answers it anyway is refused (`unsupported_extension`).
    Off,
}

/// Whether the client may negotiate TLS 1.0 or TLS 1.1.
///
/// RFC 8996 (BCP 195) says both MUST NOT be used and that negotiating either from any version of TLS MUST NOT be
/// permitted, so the default is [`LegacyTls::Refused`] and it is the only value a default [`ConfigBuilder`] holds. A
/// floor below TLS 1.2 is a [`ConfigError::LegacyTlsNotAllowed`] unless this is [`LegacyTls::Allowed`]; a connection
/// that does negotiate one reports [`Event::LegacyProtocol`] before anything else and answers
/// [`Client::version`] with `Tls10` or `Tls11`. See `tls10` for what is and is not built (decision D12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum LegacyTls {
    /// TLS 1.0 and 1.1 are never offered, accepted or negotiated (the default).
    #[default]
    Refused,
    /// A floor of [`ProtocolVersion::Tls10`] or [`ProtocolVersion::Tls11`] is permitted.
    Allowed,
}

/// Why a [`ConfigBuilder`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The lowest acceptable version is above the highest.
    FloorAboveCeiling,
    /// No cipher suite listed at all.
    NoCipherSuite,
    /// A cipher suite code point this crate does not implement.
    UnknownCipherSuite(u16),
    /// The same cipher suite twice.
    DuplicateCipherSuite(u16),
    /// A TLS 1.3 suite is listed but the ceiling is TLS 1.2, which cannot use it.
    Tls13SuiteBelowCeiling(u16),
    /// A TLS 1.2 suite is listed but the floor is TLS 1.3, which cannot use it.
    Tls12SuiteAboveFloor(u16),
    /// A version inside the range has no cipher suite in the list.
    NoSuiteForVersion(ProtocolVersion),
    /// An RSA key transport suite is listed without [`ConfigBuilder::allow_rsa_key_transport`] (decision D9).
    RsaKeyTransportWithoutFlag(u16),
    /// The floor is TLS 1.0 or TLS 1.1 (RFC 8996: MUST NOT be used) but [`ConfigBuilder::legacy_tls`] is not
    /// [`LegacyTls::Allowed`].
    LegacyTlsNotAllowed,
    /// No group listed.
    NoGroup,
    /// A group this crate has no key exchange for.
    UnsupportedGroup(u16),
    /// The same group twice.
    DuplicateGroup(u16),
    /// No signature scheme listed.
    NoSignatureScheme,
    /// A server name that is empty, longer than 255 octets, not ASCII, has a trailing dot or a control character.
    InvalidServerName,
    /// An ALPN protocol name that is empty or longer than 255 octets, or a list too long for the extension.
    InvalidAlpnProtocol,
    /// [`ConfigBuilder::resumption`] is set but no [`ConfigBuilder::session_store`] was supplied: there is nowhere to
    /// keep or find a session.
    ResumptionWithoutStore,
    /// [`ConfigBuilder::resumption`] is set but there is no [`ConfigBuilder::server_name`]: a session is kept per name.
    ResumptionWithoutServerName,
    /// [`ConfigBuilder::fallback_scsv`] is set with a TLS 1.3 ceiling: a hello that offers the client's highest
    /// version MUST NOT carry `TLS_FALLBACK_SCSV` (RFC 7507 section 4). A retry lowers the ceiling first.
    FallbackScsvAtHighestVersion,
}

impl ConfigError {
    /// A fixed description.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FloorAboveCeiling => "the lowest version is above the highest",
            Self::NoCipherSuite => "no cipher suite listed",
            Self::UnknownCipherSuite(_) => "unknown cipher suite",
            Self::DuplicateCipherSuite(_) => "duplicate cipher suite",
            Self::Tls13SuiteBelowCeiling(_) => {
                "TLS 1.3 cipher suite listed but the ceiling is TLS 1.2"
            }
            Self::Tls12SuiteAboveFloor(_) => "TLS 1.2 cipher suite listed but the floor is TLS 1.3",
            Self::NoSuiteForVersion(ProtocolVersion::Tls12) => {
                "the range includes TLS 1.2 but no TLS 1.2 cipher suite is listed"
            }
            Self::NoSuiteForVersion(ProtocolVersion::Tls13) => {
                "the range includes TLS 1.3 but no TLS 1.3 cipher suite is listed"
            }
            Self::NoSuiteForVersion(_) => {
                "the range includes TLS 1.0 or 1.1 but no AES-CBC-SHA suite of those versions is listed"
            }
            Self::LegacyTlsNotAllowed => {
                "the floor is TLS 1.0 or 1.1 (RFC 8996: MUST NOT be used) and legacy_tls is not Allowed"
            }
            Self::RsaKeyTransportWithoutFlag(_) => {
                "RSA key transport suite without the explicit flag"
            }
            Self::NoGroup => "no group listed",
            Self::UnsupportedGroup(_) => "unsupported group",
            Self::DuplicateGroup(_) => "duplicate group",
            Self::NoSignatureScheme => "no signature scheme listed",
            Self::InvalidServerName => "invalid server name",
            Self::InvalidAlpnProtocol => "invalid ALPN protocol name",
            Self::ResumptionWithoutStore => "resumption is on but no session store was supplied",
            Self::ResumptionWithoutServerName => "resumption is on but no server name was set",
            Self::FallbackScsvAtHighestVersion => {
                "TLS_FALLBACK_SCSV with a TLS 1.3 ceiling (RFC 7507 section 4: not in a first attempt)"
            }
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCipherSuite(c)
            | Self::DuplicateCipherSuite(c)
            | Self::Tls13SuiteBelowCeiling(c)
            | Self::Tls12SuiteAboveFloor(c)
            | Self::RsaKeyTransportWithoutFlag(c)
            | Self::UnsupportedGroup(c)
            | Self::DuplicateGroup(c) => write!(f, "{} ({c:#06x})", self.as_str()),
            _ => f.write_str(self.as_str()),
        }
    }
}

impl From<ConfigError> for Error {
    fn from(e: ConfigError) -> Self {
        Self::Invalid(e.as_str())
    }
}

/// The TLS 1.3 suites this crate implements.
const SUITES_13: [u16; 3] = [0x1301, 0x1302, 0x1303];

fn suite_is_13(code: u16) -> bool {
    tls13::CipherSuite(code).hash().is_some()
}

/// A [`SessionStore`] that several connections, and the code that persists it, may reach from different threads.
///
/// The crate is `no_std` and holds no lock, so the lock is the caller's: implement this over a `Mutex` (the
/// `tlskit-io` crate has `LockedStore`) or over a store that is thread safe in its own right. The facade only ever
/// holds the store inside one call of [`SharedSessionStore::with`], never across a call into the engine's `Authenticator`
/// or `Random`.
///
/// ```
/// use std::sync::Mutex;
/// use tlskit::resume::{MemorySessionStore, SessionStore};
/// use tlskit::tls::SharedSessionStore;
///
/// struct Locked(Mutex<MemorySessionStore>);
///
/// impl SharedSessionStore for Locked {
///     fn with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool {
///         match self.0.try_lock() {
///             Ok(mut store) => {
///                 f(&mut *store);
///                 true
///             }
///             Err(_) => false,
///         }
///     }
/// }
/// ```
pub trait SharedSessionStore: Send + Sync {
    /// Runs `f` once with exclusive access to the store and returns `true`, or returns `false` without running it
    /// when the store is busy (a `try_lock` that failed). The facade does not wait: a busy store fails
    /// [`Client::new_at`] and is skipped by [`Client::handle_input`], which keeps the ticket for a later call.
    fn with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool;
}

/// The caller's [`SessionStore`], shared by every connection built from a [`Config`] that carries it. The handle is a
/// reference-counted [`SharedSessionStore`], so a [`Config`] and a [`Client`] built from it are `Send` (and a
/// `Config` is `Sync`): the connection reaches the store only inside [`Client::new_at`] (to find a ticket or session)
/// and inside [`Client::handle_input`] (to keep what the handshake produced); a store that is busy at those moments
/// makes `new_at` fail and is skipped by `handle_input` (the ticket stays in the engine and is stored by a later call).
#[derive(Clone)]
pub struct SessionStoreHandle(Arc<dyn SharedSessionStore>);

impl SessionStoreHandle {
    /// Wraps `store`, which the handle then owns. Use [`SessionStoreHandle::shared`] to keep access to it.
    #[must_use]
    pub fn new(store: impl SharedSessionStore + 'static) -> Self {
        Self(Arc::new(store))
    }

    /// Wraps a store the caller also holds (a clone of the same `Arc`), say to inspect or persist it.
    #[must_use]
    pub fn shared(store: Arc<dyn SharedSessionStore>) -> Self {
        Self(store)
    }

    /// Runs `f` on the store, or fails when the store is busy.
    fn with<R>(&self, f: impl FnOnce(&mut dyn SessionStore) -> R) -> Result<R> {
        let mut f = Some(f);
        let mut out = None;
        self.0.with(&mut |store| {
            if let Some(f) = f.take() {
                out = Some(f(store));
            }
        });
        out.ok_or(Error::Invalid("the session store is in use"))
    }
}

impl fmt::Debug for SessionStoreHandle {
    /// A store holds keys: nothing of it is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionStoreHandle(..)")
    }
}

/// Everything a connection offers and requires, as one value. Build it with [`Config::builder`]; the only way to
/// get a `Config` is [`ConfigBuilder::build`], which refuses invalid combinations.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // independent switches, each read separately
pub struct Config {
    floor: ProtocolVersion,
    ceiling: ProtocolVersion,
    cipher_suites: Vec<u16>,
    groups: Vec<u16>,
    signature_schemes: Vec<u16>,
    server_name: Option<String>,
    alpn: Vec<Vec<u8>>,
    ems: ExtendedMainSecret,
    allow_rsa_key_transport: bool,
    resumption: bool,
    session_store: Option<SessionStoreHandle>,
    session_policy: Policy12,
    middlebox_compatibility: bool,
    record_version_policy: RecordVersionPolicy,
    legacy_tls: LegacyTls,
    post_handshake_auth: bool,
    certificate_request: CertificateRequestPolicy,
    fallback_scsv: bool,
    legacy_ems: ExtendedMainSecret,
}

/// The settings of a [`Config`] before validation. [`ConfigBuilder::default`] is the safe default: TLS 1.2 to TLS 1.3,
/// the AEAD suites, X25519, P-256 and P-384, extended main secret required, no RSA key transport, no resumption, no
/// server name, no ALPN. The fields are public so a caller can widen the offer for a legacy peer without a library
/// change; [`ConfigBuilder::build`] checks the result.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // independent switches, each read separately
pub struct ConfigBuilder {
    /// The lowest version accepted.
    pub floor: ProtocolVersion,
    /// The highest version offered.
    pub ceiling: ProtocolVersion,
    /// Cipher suite code points in preference order, TLS 1.3 and TLS 1.2 ones together.
    pub cipher_suites: Vec<u16>,
    /// `supported_groups` code points in preference order; the first gets the key share of the first `ClientHello`.
    pub groups: Vec<u16>,
    /// `signature_algorithms` in preference order; one list for both versions.
    pub signature_schemes: Vec<SignatureScheme>,
    /// The name of the server. Handed to the Authenticator; sent in `server_name` unless it is an IP literal.
    pub server_name: Option<String>,
    /// ALPN protocol names in preference order; the extension is sent only when this is not empty.
    pub alpn: Vec<Vec<u8>>,
    /// The extended main secret policy.
    pub extended_main_secret: ExtendedMainSecret,
    /// Permit TLS 1.2 RSA key transport suites in `cipher_suites` (decision D9).
    pub allow_rsa_key_transport: bool,
    /// Resumption by TLS 1.3 ticket, TLS 1.2 session id or TLS 1.2 ticket for this connection: the per-connection
    /// switch, **off by default** (a CredSSP connection must not resume, `docs/notes/rdp-needs.md` N8). Setting it
    /// requires [`ConfigBuilder::session_store`] and a [`ConfigBuilder::server_name`]; the connection must then be
    /// started with [`Client::new_at`], which supplies the clock. A `Config` with a store and this flag off never
    /// offers anything and never keeps anything, so one template can serve connections that do and do not resume.
    pub resumption: bool,
    /// Where tickets and sessions are found and kept; see [`SessionStoreHandle`]. `None` (the default) means there is
    /// nothing to resume from.
    pub session_store: Option<SessionStoreHandle>,
    /// How long a TLS 1.2 session or ticket is kept and whether a session without the extended main secret may be
    /// offered ([`Policy12`], default: no legacy resumption, 24 hours).
    pub session_policy: Policy12,
    /// Middlebox compatibility mode (RFC 9846 Appendix E.4): a random 32-octet legacy session id and the dummy
    /// `ChangeCipherSpec`. Off by default.
    pub middlebox_compatibility: bool,
    /// How strictly the version field of every record the server sends is checked (default
    /// [`RecordVersionPolicy::Strict`]; `docs/notes/record-version.md` has the accepted values per state and the
    /// interoperability risk of `Strict`; `Lenient` ignores the minor octet).
    pub record_version_policy: RecordVersionPolicy,
    /// Whether a floor of TLS 1.0 or TLS 1.1 is permitted (RFC 8996: MUST NOT be used). Default
    /// [`LegacyTls::Refused`]; see [`ConfigBuilder::with_legacy_tls`] for the usual way to set it.
    pub legacy_tls: LegacyTls,
    /// Offer `post_handshake_auth` (RFC 9846 section 4.3.6) in the TLS 1.3 `ClientHello`, so that a server may
    /// request a client certificate after the handshake (section 4.7.2). Off by default; it has an effect only with
    /// credentials ([`Client::set_client_credentials`]) and a TLS 1.3 ceiling.
    pub post_handshake_auth: bool,
    /// What to do with a server's CertificateRequest when no credential of [`Client::set_client_credentials`] fits
    /// it: an empty Certificate (the default) or an alert. Both versions.
    pub certificate_request: CertificateRequestPolicy,
    /// Add `TLS_FALLBACK_SCSV` after the cipher suites (RFC 7507 section 4: a client that sends a version below its
    /// highest SHOULD). The library keeps no record of earlier attempts: the caller that retries after a failed
    /// attempt at a higher version lowers [`ConfigBuilder::ceiling`] and sets this. Default `false`. A TLS 1.3
    /// ceiling is refused ([`ConfigError::FallbackScsvAtHighestVersion`]: a hello at the client's highest version
    /// MUST NOT carry it), and a client that would offer a cached session for resumption fails to start (the RFC
    /// forbids the value in a resumption). A server that answers `inappropriate_fallback` reaches the caller as
    /// [`Error::Alert`].
    pub fallback_scsv: bool,
    /// The extended main secret policy for a TLS 1.0 or TLS 1.1 handshake of the connection (default
    /// [`ExtendedMainSecret::Required`]; [`ConfigBuilder::with_legacy_tls`] relaxes it to `OfferedAndTolerated`
    /// because the peers that need those versions do not know the extension). It does not touch
    /// [`ConfigBuilder::extended_main_secret`], so a TLS 1.2 handshake of the same connection keeps its own policy.
    pub legacy_extended_main_secret: ExtendedMainSecret,
}

impl Default for ConfigBuilder {
    fn default() -> Self {
        let t13 = tls13::Config::default();
        let mut suites: Vec<u16> = t13.cipher_suites.iter().map(|s| s.0).collect();
        suites.extend(tls12::Config::default().cipher_suites.iter().map(|s| s.0));
        Self {
            floor: ProtocolVersion::Tls12,
            ceiling: ProtocolVersion::Tls13,
            cipher_suites: suites,
            groups: vec![X25519, SECP256R1, SECP384R1],
            signature_schemes: t13
                .signature_algorithms
                .iter()
                .map(|s| SignatureScheme(*s))
                .collect(),
            server_name: None,
            alpn: Vec::new(),
            extended_main_secret: ExtendedMainSecret::Required,
            allow_rsa_key_transport: false,
            resumption: false,
            session_store: None,
            session_policy: Policy12::default(),
            middlebox_compatibility: false,
            record_version_policy: RecordVersionPolicy::Strict,
            legacy_tls: LegacyTls::Refused,
            post_handshake_auth: false,
            certificate_request: CertificateRequestPolicy::SendEmptyCertificate,
            fallback_scsv: false,
            legacy_extended_main_secret: ExtendedMainSecret::Required,
        }
    }
}

/// Whether `name` is an IPv4 dotted quad or contains a colon (an IPv6 literal, bracketed or not).
fn is_ip_literal(name: &str) -> bool {
    if name.contains(':') {
        return true;
    }
    let mut parts = 0;
    for p in name.split('.') {
        parts += 1;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if p.parse::<u16>().map_or(true, |v| v > 255) {
            return false;
        }
    }
    parts == 4
}

impl ConfigBuilder {
    /// Opts in to the deprecated TLS 1.0 and TLS 1.1 (RFC 8996: MUST NOT be used; decision D12): sets
    /// [`ConfigBuilder::legacy_tls`] to [`LegacyTls::Allowed`], the floor to `floor` (which must be
    /// [`ProtocolVersion::Tls10`] or [`ProtocolVersion::Tls11`]), appends the `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_{128,256}_CBC_SHA`
    /// suites after the current list (they are the suites those versions can use here; the `TLS_RSA_WITH_AES_*_CBC_SHA`
    /// ones stay off unless the caller adds them with [`ConfigBuilder::allow_rsa_key_transport`]) and relaxes the
    /// legacy extended main secret policy ([`ConfigBuilder::legacy_extended_main_secret`]) to
    /// [`ExtendedMainSecret::OfferedAndTolerated`], because the peers that need this do not know the extension. The
    /// relaxation applies to TLS 1.0 and 1.1 handshakes only: a TLS 1.2 handshake of the same connection keeps
    /// [`ConfigBuilder::extended_main_secret`] (default `Required`). Nothing else changes: TLS 1.3 and the AEAD suites stay first, so a peer that can do better does.
    #[must_use]
    pub fn with_legacy_tls(mut self, floor: ProtocolVersion) -> Self {
        self.floor = floor;
        self.legacy_tls = LegacyTls::Allowed;
        for s in msg::CipherSuite::CBC_SUITES {
            if tls10::suite_params(s).is_some() && !self.cipher_suites.contains(&s.0) {
                self.cipher_suites.push(s.0);
            }
        }
        if self.legacy_extended_main_secret == ExtendedMainSecret::Required {
            self.legacy_extended_main_secret = ExtendedMainSecret::OfferedAndTolerated;
        }
        self
    }

    /// The server name, the ALPN list and the resumption switch (the last part of [`ConfigBuilder::build`]).
    fn check_names_and_resumption(&self) -> core::result::Result<(), ConfigError> {
        if let Some(n) = &self.server_name {
            let bad = n.is_empty()
                || n.len() > 255
                || !n.is_ascii()
                || n.ends_with('.')
                || n.bytes().any(|b| b <= b' ' || b == 0x7f);
            if bad {
                return Err(ConfigError::InvalidServerName);
            }
        }
        let mut total = 0usize;
        for p in &self.alpn {
            if p.is_empty() || p.len() > 255 {
                return Err(ConfigError::InvalidAlpnProtocol);
            }
            total += 1 + p.len();
        }
        if total > 0xffff {
            return Err(ConfigError::InvalidAlpnProtocol);
        }
        if self.resumption {
            if self.session_store.is_none() {
                return Err(ConfigError::ResumptionWithoutStore);
            }
            if self.server_name.is_none() {
                return Err(ConfigError::ResumptionWithoutServerName);
            }
        }
        Ok(())
    }

    /// Whether every listed group is an RFC 7919 finite-field group, which TLS 1.2 cannot use.
    fn only_finite_field_groups(&self) -> bool {
        let ff = |g: &u16| ffdhe::Group::from_code_point(*g).is_some();
        self.groups.iter().all(ff)
    }

    /// Validates and freezes the settings.
    ///
    /// # Errors
    ///
    /// The first [`ConfigError`] found: version range, then suites, groups, schemes, name, ALPN.
    pub fn build(self) -> core::result::Result<Config, ConfigError> {
        if self.floor > self.ceiling {
            return Err(ConfigError::FloorAboveCeiling);
        }
        if self.floor < ProtocolVersion::Tls12 && self.legacy_tls != LegacyTls::Allowed {
            return Err(ConfigError::LegacyTlsNotAllowed);
        }
        if self.fallback_scsv && self.ceiling >= ProtocolVersion::Tls13 {
            return Err(ConfigError::FallbackScsvAtHighestVersion);
        }
        if self.cipher_suites.is_empty() {
            return Err(ConfigError::NoCipherSuite);
        }
        let (mut any13, mut any12, mut any_legacy) = (false, false, false);
        for (i, &s) in self.cipher_suites.iter().enumerate() {
            if self.cipher_suites[..i].contains(&s) {
                return Err(ConfigError::DuplicateCipherSuite(s));
            }
            if suite_is_13(s) {
                if self.ceiling < ProtocolVersion::Tls13 {
                    return Err(ConfigError::Tls13SuiteBelowCeiling(s));
                }
                any13 = true;
            } else if let Some(p) = msg::CipherSuite(s).params() {
                if self.floor > ProtocolVersion::Tls12 {
                    return Err(ConfigError::Tls12SuiteAboveFloor(s));
                }
                if p.kx == KeyExchange::Rsa && !self.allow_rsa_key_transport {
                    return Err(ConfigError::RsaKeyTransportWithoutFlag(s));
                }
                any12 = true;
                any_legacy |= tls10::suite_params(msg::CipherSuite(s)).is_some();
            } else if tls10::suite_params(msg::CipherSuite(s)).is_some()
                && self.legacy_tls == LegacyTls::Allowed
            {
                // The RSA key transport suites of TLS 1.0 and 1.1 (`TLS_RSA_WITH_AES_{128,256}_CBC_SHA`), which the TLS 1.2
                // engine does not implement: listable only behind both opt-ins (D9 and `legacy_tls`).
                if !self.allow_rsa_key_transport {
                    return Err(ConfigError::RsaKeyTransportWithoutFlag(s));
                }
                any_legacy = true;
            } else {
                return Err(ConfigError::UnknownCipherSuite(s));
            }
        }
        if self.ceiling >= ProtocolVersion::Tls13 && !any13 {
            return Err(ConfigError::NoSuiteForVersion(ProtocolVersion::Tls13));
        }
        if self.floor <= ProtocolVersion::Tls12 && self.ceiling >= ProtocolVersion::Tls12 && !any12
        {
            return Err(ConfigError::NoSuiteForVersion(ProtocolVersion::Tls12));
        }
        if self.floor < ProtocolVersion::Tls12 && !any_legacy {
            return Err(ConfigError::NoSuiteForVersion(self.floor));
        }
        if self.groups.is_empty() {
            return Err(ConfigError::NoGroup);
        }
        // A client that stops at TLS 1.2 cannot use a list of finite-field groups alone (RFC 10015, decision D9).
        if self.ceiling < ProtocolVersion::Tls13 && self.only_finite_field_groups() {
            return Err(ConfigError::NoGroup);
        }
        for (i, &g) in self.groups.iter().enumerate() {
            if ![X25519, SECP256R1, SECP384R1, SECP521R1].contains(&g)
                && ffdhe::Group::from_code_point(g).is_none()
            {
                return Err(ConfigError::UnsupportedGroup(g));
            }
            if self.groups[..i].contains(&g) {
                return Err(ConfigError::DuplicateGroup(g));
            }
        }
        if self.signature_schemes.is_empty() {
            return Err(ConfigError::NoSignatureScheme);
        }
        self.check_names_and_resumption()?;
        Ok(Config {
            floor: self.floor,
            ceiling: self.ceiling,
            cipher_suites: self.cipher_suites,
            groups: self.groups,
            signature_schemes: self.signature_schemes.iter().map(|s| s.0).collect(),
            server_name: self.server_name,
            alpn: self.alpn,
            ems: self.extended_main_secret,
            allow_rsa_key_transport: self.allow_rsa_key_transport,
            resumption: self.resumption,
            session_store: self.session_store,
            session_policy: self.session_policy,
            middlebox_compatibility: self.middlebox_compatibility,
            record_version_policy: self.record_version_policy,
            legacy_tls: self.legacy_tls,
            post_handshake_auth: self.post_handshake_auth,
            certificate_request: self.certificate_request,
            fallback_scsv: self.fallback_scsv,
            legacy_ems: self.legacy_extended_main_secret,
        })
    }
}

impl Config {
    /// The default settings, to be changed and then built.
    #[must_use]
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::default()
    }

    /// The lowest version accepted.
    #[must_use]
    pub const fn floor(&self) -> ProtocolVersion {
        self.floor
    }

    /// The highest version offered.
    #[must_use]
    pub const fn ceiling(&self) -> ProtocolVersion {
        self.ceiling
    }

    /// Whether TLS 1.0 and TLS 1.1 may be negotiated (default [`LegacyTls::Refused`]).
    #[must_use]
    pub const fn legacy_tls(&self) -> LegacyTls {
        self.legacy_tls
    }

    /// The offered cipher suites, in order.
    #[must_use]
    pub fn cipher_suites(&self) -> &[u16] {
        &self.cipher_suites
    }

    /// The extended main secret policy.
    #[must_use]
    pub const fn extended_main_secret(&self) -> ExtendedMainSecret {
        self.ems
    }

    /// The extended main secret policy of TLS 1.0 and TLS 1.1 handshakes.
    #[must_use]
    pub const fn legacy_extended_main_secret(&self) -> ExtendedMainSecret {
        self.legacy_ems
    }

    /// Whether the hello carries `TLS_FALLBACK_SCSV` (RFC 7507 section 4).
    #[must_use]
    pub const fn fallback_scsv(&self) -> bool {
        self.fallback_scsv
    }

    /// Whether the per-connection resumption switch is set.
    #[must_use]
    pub const fn resumption(&self) -> bool {
        self.resumption
    }

    /// True when connections built from this configuration offer and keep sessions: the switch is set (a store and a
    /// server name are then guaranteed by [`ConfigBuilder::build`]).
    #[must_use]
    pub fn resumption_active(&self) -> bool {
        self.resumption && self.session_store.is_some()
    }

    /// The caller's session store, if any.
    #[must_use]
    pub const fn session_store(&self) -> Option<&SessionStoreHandle> {
        self.session_store.as_ref()
    }

    /// The name the `server_name` extension carries: `None` without a name or for an IP literal.
    #[must_use]
    pub fn sni_name(&self) -> Option<&str> {
        self.server_name.as_deref().filter(|n| !is_ip_literal(n))
    }

    /// The record version policy.
    #[must_use]
    pub const fn record_version_policy(&self) -> RecordVersionPolicy {
        self.record_version_policy
    }

    fn suites_13(&self) -> Vec<tls13::CipherSuite> {
        self.cipher_suites
            .iter()
            .filter(|s| SUITES_13.contains(s))
            .map(|s| tls13::CipherSuite(*s))
            .collect()
    }

    /// The TLS 1.2 suites of the offer: the ones the TLS 1.2 engine implements.
    fn suites_12(&self) -> Vec<msg::CipherSuite> {
        self.cipher_suites
            .iter()
            .filter(|s| !SUITES_13.contains(s))
            .map(|s| msg::CipherSuite(*s))
            .filter(|s| s.params().is_some())
            .collect()
    }

    /// Every suite below TLS 1.3 that the hello lists: the TLS 1.2 ones and, when the caller allowed them, the two RSA
    /// key transport suites of TLS 1.0 and 1.1 that only the legacy engine can serve.
    fn suites_pre13(&self) -> Vec<u16> {
        self.cipher_suites
            .iter()
            .copied()
            .filter(|s| !SUITES_13.contains(s))
            .collect()
    }

    fn any_ecdhe_12(&self) -> bool {
        self.suites_12()
            .iter()
            .filter_map(|s| s.params())
            .any(|p| p.kx != KeyExchange::Rsa)
    }

    fn alpn_data(&self) -> Option<Vec<u8>> {
        if self.alpn.is_empty() {
            return None;
        }
        let mut w = Writer::new();
        w.vec16(|w| {
            for p in &self.alpn {
                w.vec8(|w| {
                    w.bytes(p);
                    Ok(())
                })?;
            }
            Ok(())
        })
        .ok()?;
        Some(w.into_vec())
    }

    /// The groups TLS 1.2 may use: the list without the finite-field groups (RFC 10015, decision D9).
    fn groups_12(&self) -> impl Iterator<Item = u16> + '_ {
        self.groups
            .iter()
            .copied()
            .filter(|g| ffdhe::Group::from_code_point(*g).is_none())
    }

    fn tls12_config(&self, session_id: &[u8]) -> tls12::Config {
        tls12::Config {
            server_name: self.server_name.clone(),
            cipher_suites: self.suites_12(),
            groups: self.groups_12().map(msg::NamedGroup).collect(),
            signature_schemes: self
                .signature_schemes
                .iter()
                .map(|s| SignatureScheme(*s))
                .collect(),
            session_id: session_id.to_vec(),
            allow_rsa_key_transport: self.allow_rsa_key_transport,
            require_extended_master_secret: self.ems == ExtendedMainSecret::Required,
            tls13_capable: self.ceiling >= ProtocolVersion::Tls13,
            // The facade builds its own ClientHello (`encode_tls12_hello`); this records what it offered.
            fallback_scsv: self.fallback_scsv,
            certificate_request: self.certificate_request,
        }
    }

    /// The legacy engine's configuration for this offer: only the suites TLS 1.0 and 1.1 can use, the floor and the
    /// ceiling clamped to those versions. `combined` says the `ClientHello` also offered TLS 1.2 or later (the downgrade
    /// sentinel is then enforced).
    fn legacy_config(&self, combined: bool) -> tls10::Config {
        let mut c = tls10::Config::deprecated_opt_in();
        c.server_name.clone_from(&self.server_name);
        c.min_version = if self.floor == ProtocolVersion::Tls10 {
            tls10::LegacyVersion::Tls10
        } else {
            tls10::LegacyVersion::Tls11
        };
        c.max_version = if self.ceiling == ProtocolVersion::Tls10 {
            tls10::LegacyVersion::Tls10
        } else {
            tls10::LegacyVersion::Tls11
        };
        c.cipher_suites = self
            .cipher_suites
            .iter()
            .map(|s| msg::CipherSuite(*s))
            .filter(|s| tls10::suite_params(*s).is_some())
            .collect();
        c.groups = self.groups.iter().map(|g| msg::NamedGroup(*g)).collect();
        c.allow_rsa_key_transport = self.allow_rsa_key_transport;
        c.require_extended_master_secret = self.legacy_ems == ExtendedMainSecret::Required;
        c.fallback_scsv = self.fallback_scsv;
        c.offered_tls12_or_later = combined;
        c
    }

    fn tls12_offered(&self, send_ems: bool) -> Offered {
        Offered {
            extended_master_secret: self.ems != ExtendedMainSecret::Off && send_ems,
            extensions: if self.alpn.is_empty() {
                Vec::new()
            } else {
                vec![ALPN]
            },
        }
    }
}

// ---- events -----------------------------------------------------------------------------------------------------

/// What a [`Client`] reports, whatever version was negotiated.
#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake is complete; application data may flow both ways.
    HandshakeComplete,
    /// Decrypted application data from the server.
    ApplicationData(Vec<u8>),
    /// The server's `close_notify`: no more data will arrive.
    PeerClosed,
    /// The server sent a fatal alert (reported by the TLS 1.3 engine; the TLS 1.2 engine reports it only as the error
    /// of [`Client::handle_input`]).
    AlertReceived(Alert),
    /// The Authenticator answered `Verdict::Defer`: the engine waits, sending nothing, until
    /// [`Client::resolve_authentication`] or [`Client::abort_with_alert`].
    AuthenticationNeeded,
    /// The transport ended ([`Client::transport_closed`]) without the server's `close_notify`: never a clean close.
    TruncatedClose,
    /// A fatal alert, or the refusal of a HelloRequest, was queued for the server.
    AlertSent(Alert),
    /// **Warning.** The server negotiated TLS 1.0 or TLS 1.1, which RFC 8996 says MUST NOT be used, because the
    /// caller allowed it ([`LegacyTls::Allowed`]). It is the first event of such a connection, before any application
    /// data; the version is the one [`Client::version`] reports. A caller that does not expect a downgrade should
    /// close the connection when it sees this.
    LegacyProtocol(ProtocolVersion),
}

impl fmt::Debug for Event {
    /// Application data is plaintext: only its length is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HandshakeComplete => f.write_str("HandshakeComplete"),
            Self::ApplicationData(d) => write!(f, "ApplicationData({} octets)", d.len()),
            Self::PeerClosed => f.write_str("PeerClosed"),
            Self::AlertReceived(a) => f.debug_tuple("AlertReceived").field(a).finish(),
            Self::AuthenticationNeeded => f.write_str("AuthenticationNeeded"),
            Self::TruncatedClose => f.write_str("TruncatedClose"),
            Self::AlertSent(a) => f.debug_tuple("AlertSent").field(a).finish(),
            Self::LegacyProtocol(v) => f.debug_tuple("LegacyProtocol").field(v).finish(),
        }
    }
}

// ---- the client -------------------------------------------------------------------------------------------------

enum Inner<A: Authenticator> {
    Tls13(Box<tls13::Client<A>>),
    Tls12(Box<tls12::Client<A>>),
    /// TLS 1.0 or 1.1, chosen by the `ServerHello` of a caller that allowed them ([`LegacyTls::Allowed`]).
    Legacy(Box<tls10::Client<A>>),
    /// A TLS 1.2 ceiling with legacy versions allowed: the engine is chosen by the `ServerHello`, so for now the
    /// Authenticator waits here.
    Pending(Option<A>),
    Failed,
}

/// What is kept until the first server message shows which engine continues.
struct Undecided {
    /// The `ClientHello` handshake message as sent.
    hello: Vec<u8>,
    /// Every octet received so far.
    buf: Vec<u8>,
    rng: Box<dyn Random + Send>,
    config: Config,
    session_id: Vec<u8>,
    /// The TLS 1.2 resumption decision made when the `ClientHello` was built (the hello carries its session id and
    /// ticket); `None` when resumption is off or the floor is TLS 1.3.
    plan: Option<ResumePlan>,
}

enum Choice {
    NeedMore,
    Tls13,
    Tls12,
    /// The `ServerHello` has `server_version` TLS 1.0 or 1.1 and no `supported_versions`.
    Legacy(u16),
}

/// A TLS client for TLS 1.3 and TLS 1.2 behind one interface. See the module documentation.
pub struct Client<A: Authenticator> {
    inner: Inner<A>,
    undecided: Option<Box<Undecided>>,
    out: Vec<u8>,
    rng_failed: Arc<AtomicBool>,
    /// The caller's clock (milliseconds on any monotonic scale; the one the stored sessions use).
    now_ms: u64,
    /// Where this connection keeps what its handshake produced; `Some` only when resumption is active.
    store: Option<SessionStoreHandle>,
    /// Credentials given before the first server message showed which engine continues.
    credentials: Vec<ClientCredential>,
}

impl<A: Authenticator> fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match (&self.inner, &self.undecided) {
            (Inner::Failed | Inner::Pending(_), _) => "failed",
            (_, Some(_)) => "awaiting ServerHello",
            (Inner::Tls13(_), None) => "TLS 1.3",
            (Inner::Tls12(_), None) => "TLS 1.2",
            (Inner::Legacy(_), None) => "legacy TLS (RFC 8996: MUST NOT be used)",
        };
        write!(f, "tls::Client({state}, secrets redacted)")
    }
}

/// The protocol the server selected, from the extensions it answered (RFC 7301 section 3.1, read: a `ProtocolNameList`
/// holding exactly one name). `None` when ALPN was not answered or the answer is malformed.
pub(crate) fn alpn_answer(extensions: &[(u16, Vec<u8>)]) -> Option<Vec<u8>> {
    let (_, data) = extensions.iter().find(|(t, _)| *t == ALPN)?;
    let mut r = Reader::new(data);
    let mut names = r.vec16().ok()?;
    r.finish().ok()?;
    let name = names.vec8().ok()?;
    (names.remaining() == 0).then(|| name.peek_rest().to_vec())
}

/// The name of a `NamedGroup` code point (RFC 9846 Appendix B.3.1.4, read). The crate implements `x25519`,
/// `secp256r1`, `secp384r1`, `secp521r1` and the five RFC 7919 groups; `x448` is named so a report can say what a
/// server chose.
#[must_use]
pub const fn group_name(code: u16) -> Option<&'static str> {
    match code {
        X25519 => Some("x25519"),
        SECP256R1 => Some("secp256r1"),
        SECP384R1 => Some("secp384r1"),
        SECP521R1 => Some("secp521r1"),
        0x001e => Some("x448"),
        0x0100 => Some("ffdhe2048"),
        0x0101 => Some("ffdhe3072"),
        0x0102 => Some("ffdhe4096"),
        0x0103 => Some("ffdhe6144"),
        0x0104 => Some("ffdhe8192"),
        _ => None,
    }
}

/// The name of a `SignatureScheme` code point (RFC 9846 Appendix B.3.1.3, read).
#[must_use]
pub const fn signature_scheme_name(code: u16) -> Option<&'static str> {
    match code {
        0x0401 => Some("rsa_pkcs1_sha256"),
        0x0501 => Some("rsa_pkcs1_sha384"),
        0x0601 => Some("rsa_pkcs1_sha512"),
        0x0403 => Some("ecdsa_secp256r1_sha256"),
        0x0503 => Some("ecdsa_secp384r1_sha384"),
        0x0603 => Some("ecdsa_secp521r1_sha512"),
        0x0804 => Some("rsa_pss_rsae_sha256"),
        0x0805 => Some("rsa_pss_rsae_sha384"),
        0x0806 => Some("rsa_pss_rsae_sha512"),
        0x0807 => Some("ed25519"),
        0x0808 => Some("ed448"),
        0x0809 => Some("rsa_pss_pss_sha256"),
        0x080a => Some("rsa_pss_pss_sha384"),
        0x080b => Some("rsa_pss_pss_sha512"),
        0x0201 => Some("rsa_pkcs1_sha1"),
        0x0203 => Some("ecdsa_sha1"),
        _ => None,
    }
}

/// A ClientHello message from the one record the TLS 1.3 client queued.
fn hello_from_record(record: &[u8]) -> Result<Vec<u8>> {
    let mut r = Reader::new(record);
    if r.u8()? != 22 {
        return Err(Error::Invalid("first record is not a handshake record"));
    }
    r.u16()?;
    let body = r.vec16()?;
    r.finish()?;
    Ok(body.peek_rest().to_vec())
}

/// The [`ProtocolVersion`] of a legacy wire value.
fn version_of(wire: u16) -> Option<ProtocolVersion> {
    tls10::LegacyVersion::from_wire(wire).map(tls10::LegacyVersion::protocol)
}

fn plaintext_alert(alert: Alert) -> [u8; 7] {
    [21, 3, 3, 0, 2, 2, alert.to_u8()]
}

impl<A: Authenticator> Client<A> {
    /// Starts a connection and queues the `ClientHello`. For a configuration with resumption active use
    /// [`Client::new_at`], which supplies the clock resumption needs.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the random source fails (nothing is queued), when resumption is active (it needs a
    /// clock), or the engine's refusal of a combination it cannot honour.
    pub fn new(config: Config, rng: Box<dyn Random + Send>, auth: A) -> Result<Self> {
        if config.resumption_active() {
            return Err(Error::Invalid(
                "resumption needs a clock: use Client::new_at",
            ));
        }
        Self::new_at(config, rng, auth, 0)
    }

    /// As [`Client::new`], telling the connection the time (`now_ms`, milliseconds on any monotonic scale of the
    /// caller's choosing, the one its [`SessionStore`] uses). With resumption active ([`ConfigBuilder::resumption`])
    /// the stored TLS 1.3 ticket for the server name (single use: it leaves the store now, whatever the server
    /// answers) and the stored TLS 1.2 session (it stays) are offered in the one `ClientHello`: the ticket as a
    /// `pre_shared_key` with `psk_dhe_ke`, the session by its id and ticket (RFC 5246 section 7.3, RFC 5077), the
    /// `legacy_session_id` of the combined hello being the session's. A server that does not resume gets, and gives,
    /// a full handshake on the same connection. Without a stored entry the hello only asks for tickets
    /// (`psk_key_exchange_modes`, an empty `session_ticket`), so the handshake leaves something to resume.
    ///
    /// # Errors
    ///
    /// As [`Client::new`], except that a clock is given; also when the session store is borrowed elsewhere.
    pub fn new_at(
        config: Config,
        mut rng: Box<dyn Random + Send>,
        auth: A,
        now_ms: u64,
    ) -> Result<Self> {
        let rng_failed = Arc::new(AtomicBool::new(false));
        let store = config
            .resumption_active()
            .then(|| config.session_store.clone())
            .flatten();
        if config.ceiling < ProtocolVersion::Tls12 {
            return Self::new_legacy_only(&config, rng, auth, rng_failed, now_ms);
        }
        if config.ceiling < ProtocolVersion::Tls13 {
            return Self::new_tls12_only(&config, rng, auth, rng_failed, store, now_ms);
        }
        let random: [u8; 32] = draw(&mut *rng)?;
        let session_id = if config.middlebox_compatibility {
            draw::<32>(&mut *rng)?.to_vec()
        } else {
            Vec::new()
        };
        let plan = Self::plan_tls12(&config, &mut *rng, &session_id, store.as_ref(), now_ms)?;
        let hello_id = plan.as_ref().map_or(&session_id, |p| &p.session_id);
        let (inputs, extra) = Self::draw_inputs(&config, random, hello_id, &mut *rng)?;
        let legacy = if config.floor <= ProtocolVersion::Tls12 {
            LegacyOffer {
                cipher_suites: config.suites_pre13(),
                older_versions: [ProtocolVersion::Tls11, ProtocolVersion::Tls10]
                    .into_iter()
                    .filter(|v| *v >= config.floor)
                    .map(tls10::LegacyVersion::wire_of)
                    .collect(),
            }
        } else {
            LegacyOffer::default()
        };
        let extensions = Self::combined_extensions(&config, plan.as_ref(), store.is_some());
        let cfg13 = tls13::Config {
            server_name: config.server_name.clone(),
            cipher_suites: config.suites_13(),
            supported_groups: config.groups.clone(),
            key_share_groups: vec![tls13::NamedGroup(config.groups[0])],
            signature_algorithms: config.signature_schemes.clone(),
            extensions,
            // A non-empty session id (a cached TLS 1.2 session's) makes the TLS 1.3 handshake look like a TLS 1.2
            // resumption, so the dummy `ChangeCipherSpec` goes with it (RFC 9846 Appendix E.4, read).
            compatibility_mode: config.middlebox_compatibility || !hello_id.is_empty(),
            certificate_request: config.certificate_request,
        };
        let resume = match (&store, config.server_name.as_deref()) {
            (Some(handle), Some(name)) => tls13::ResumeConfig {
                ticket: handle.with(|store| store.take(name, now_ms))?,
                now_ms,
                store_tickets: true,
            },
            _ => tls13::ResumeConfig::off(),
        };
        let mut c13 = tls13::Client::new_combined_resuming_with_groups(
            cfg13, inputs, extra, auth, legacy, resume,
        )?;
        c13.set_record_version_policy(config.record_version_policy);
        let out = c13.take_output();
        let undecided = if config.floor <= ProtocolVersion::Tls12 {
            Some(Box::new(Undecided {
                hello: hello_from_record(&out)?,
                buf: Vec::new(),
                rng,
                config,
                session_id: plan.as_ref().map_or(session_id, |p| p.session_id.clone()),
                plan,
            }))
        } else {
            None
        };
        Ok(Self {
            inner: Inner::Tls13(Box::new(c13)),
            undecided,
            out,
            rng_failed,
            now_ms,
            store,
            credentials: Vec::new(),
        })
    }

    /// The extensions of the combined `ClientHello` for the TLS 1.3 engine: its own, the TLS 1.2 ones as raw entries
    /// (so a HelloRetryRequest repeats them), ALPN. `tickets` asks for TLS 1.3 tickets (`psk_key_exchange_modes`).
    fn combined_extensions(
        config: &Config,
        plan: Option<&ResumePlan>,
        tickets: bool,
    ) -> Vec<ClientExtension> {
        let mut extensions = Vec::new();
        if config.sni_name().is_some() {
            extensions.push(ClientExtension::ServerName);
        }
        if config.post_handshake_auth {
            extensions.push(ClientExtension::PostHandshakeAuth);
        }
        extensions.extend([
            ClientExtension::SupportedGroups,
            ClientExtension::KeyShare,
            ClientExtension::SupportedVersions,
            ClientExtension::SignatureAlgorithms,
            ClientExtension::Cookie,
        ]);
        // Always listed, with or without a session store: a server issues tickets only to a client that lists a PSK
        // mode (RFC 9846 section 4.3.9), and Windows Server 2025 (Schannel) answers a hello without it by completing
        // the handshake and then sending `internal_error` (probe evidence in `docs/notes/interop.md`). Only
        // `psk_dhe_ke` is ever offered; a ticket the server sends without a store is read and dropped.
        let _ = tickets;
        extensions.push(ClientExtension::PskKeyExchangeModes(vec![1]));
        if config.floor <= ProtocolVersion::Tls12 {
            let send_ems = plan.is_none_or(|p| p.send_ems);
            if config.ems != ExtendedMainSecret::Off && send_ems {
                extensions.push(ClientExtension::Raw {
                    typ: extension_type::EXTENDED_MASTER_SECRET,
                    data: Vec::new(),
                });
            }
            extensions.push(ClientExtension::Raw {
                typ: extension_type::RENEGOTIATION_INFO,
                data: vec![0],
            });
            if config.any_ecdhe_12() {
                extensions.push(ClientExtension::Raw {
                    typ: extension_type::EC_POINT_FORMATS,
                    data: vec![1, 0],
                });
            }
            if let Some(ticket) = plan.and_then(|p| p.ticket_extension.clone()) {
                extensions.push(ClientExtension::Raw {
                    typ: SESSION_TICKET,
                    data: ticket,
                });
            }
        }
        if let Some(data) = config.alpn_data() {
            extensions.push(ClientExtension::Raw { typ: ALPN, data });
        }
        extensions
    }

    /// What a TLS 1.2 resumption puts in the `ClientHello`: the stored session for the server name (if any, it
    /// stays in the store), the ticket request, and the engine state that answers the `ServerHello`. `None` unless
    /// resumption is active and TLS 1.2 is in range. A session that has the extended main secret is not offered when
    /// the policy is `Off` (the hello then would not carry the extension, which RFC 7627 section 5.3 requires of it).
    fn plan_tls12(
        config: &Config,
        rng: &mut dyn Random,
        compat_id: &[u8],
        store: Option<&SessionStoreHandle>,
        now_ms: u64,
    ) -> Result<Option<ResumePlan>> {
        let (Some(handle), Some(name)) = (store, config.server_name.as_deref()) else {
            return Ok(None);
        };
        if config.floor > ProtocolVersion::Tls12 {
            return Ok(None);
        }
        let session = handle
            .with(|store| store.get12(name, now_ms))?
            .filter(|s| !(s.extended_main_secret && config.ems == ExtendedMainSecret::Off));
        let mut resume = Resume12::new(config.session_policy, now_ms);
        if let Some(s) = session {
            resume = resume.with_session(s);
        }
        let plan = resume_plan(
            resume,
            || Ok(draw::<32>(rng)?.to_vec()),
            compat_id,
            Some(name),
            &config.suites_12(),
        )?;
        Ok(Some(plan))
    }

    fn draw_inputs(
        config: &Config,
        random: [u8; 32],
        session_id: &[u8],
        rng: &mut dyn Random,
    ) -> Result<(ClientInputs, tls13::ExtraSecrets)> {
        let mut extra = tls13::ExtraSecrets::default();
        let mut inputs = ClientInputs {
            random,
            legacy_session_id: session_id.to_vec(),
            x25519_secret: None,
            p256_secret: None,
            p384_secret: None,
        };
        for &g in &config.groups {
            match draw_group_secret(rng, g)? {
                GroupSecret::X25519(k) => inputs.x25519_secret = Some(k),
                GroupSecret::P256(k) => inputs.p256_secret = Some(k),
                GroupSecret::P384(k) => inputs.p384_secret = Some(k),
                GroupSecret::P521(k) => extra.p521_secret = Some(k),
                GroupSecret::Ffdhe(g, k) => extra.ffdhe_secrets.push((g, k)),
            }
        }
        Ok((inputs, extra))
    }

    /// A client whose ceiling is TLS 1.1 or below: the legacy engine builds and sends its own `ClientHello`.
    fn new_legacy_only(
        config: &Config,
        rng: Box<dyn Random + Send>,
        auth: A,
        rng_failed: Arc<AtomicBool>,
        now_ms: u64,
    ) -> Result<Self> {
        let engine_rng = Box::new(FailClosedRandom::with_flag(rng, rng_failed.clone()));
        let mut c10 = tls10::Client::new(config.legacy_config(false), engine_rng, auth)?;
        let out = c10.take_output();
        Ok(Self {
            inner: Inner::Legacy(Box::new(c10)),
            undecided: None,
            credentials: Vec::new(),
            out,
            rng_failed,
            now_ms,
            store: None,
        })
    }

    fn new_tls12_only(
        config: &Config,
        mut rng: Box<dyn Random + Send>,
        auth: A,
        rng_failed: Arc<AtomicBool>,
        store: Option<SessionStoreHandle>,
        now_ms: u64,
    ) -> Result<Self> {
        let random: [u8; 32] = draw(&mut *rng)?;
        let plan = Self::plan_tls12(config, &mut *rng, &[], store.as_ref(), now_ms)?;
        if config.fallback_scsv && plan.as_ref().is_some_and(ResumePlan::offers_session) {
            // RFC 7507 section 4: a resumption at the negotiated version MUST NOT carry the value.
            return Err(Error::Invalid("TLS_FALLBACK_SCSV with a resumption"));
        }
        let hello = Self::encode_tls12_hello(config, &random, plan.as_ref())?;
        if config.floor < ProtocolVersion::Tls12 {
            // TLS 1.0 and 1.1 are allowed: the `ServerHello` decides which engine takes over, so the Authenticator
            // and the random source wait (`Client::handle_input`).
            let mut out = Vec::new();
            crate::record::Tls12Sender::new().write(
                crate::record::ContentType::Handshake,
                &hello,
                &mut out,
            )?;
            let session_id = plan.as_ref().map_or(Vec::new(), |p| p.session_id.clone());
            return Ok(Self {
                inner: Inner::Pending(Some(auth)),
                credentials: Vec::new(),
                undecided: Some(Box::new(Undecided {
                    hello,
                    buf: Vec::new(),
                    rng,
                    config: config.clone(),
                    session_id,
                    plan,
                })),
                out,
                rng_failed,
                now_ms,
                store,
            });
        }
        let engine_rng = Box::new(FailClosedRandom::with_flag(rng, rng_failed.clone()));
        let sid = plan.as_ref().map_or(&[][..], |p| p.session_id.as_slice());
        let tls12_config = config.tls12_config(sid);
        let offered = config.tls12_offered(plan.as_ref().is_none_or(|p| p.send_ems));
        let mut c12 = match plan {
            Some(plan) => tls12::Client::continue_resuming(
                tls12_config,
                offered,
                engine_rng,
                auth,
                &hello,
                plan,
            )?,
            None => tls12::Client::continue_after_client_hello(
                tls12_config,
                offered,
                engine_rng,
                auth,
                &hello,
            )?,
        };
        c12.set_record_version_policy(config.record_version_policy);
        let mut out = Vec::new();
        crate::record::Tls12Sender::new().write(
            crate::record::ContentType::Handshake,
            &hello,
            &mut out,
        )?;
        Ok(Self {
            inner: Inner::Tls12(Box::new(c12)),
            undecided: None,
            out,
            rng_failed,
            now_ms,
            store,
            credentials: Vec::new(),
        })
    }

    /// The ClientHello of a client whose ceiling is TLS 1.2 (RFC 5246 section 7.4.1.2 and the extensions of RFC 6066
    /// section 3, RFC 7301 section 3.1, RFC 7627 section 5.1, RFC 5746 section 3.2, RFC 8422 section 5.1).
    fn encode_tls12_hello(
        config: &Config,
        random: &[u8; 32],
        plan: Option<&ResumePlan>,
    ) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u16(msg::TLS12_VERSION);
        w.bytes(random);
        w.vec8(|w| {
            if let Some(p) = plan {
                w.bytes(&p.session_id);
            }
            Ok(())
        })?;
        w.vec16(|w| {
            for s in &config.cipher_suites {
                w.u16(*s);
            }
            if config.fallback_scsv {
                // Last, after every suite the client means to negotiate (RFC 7507 section 4).
                w.u16(msg::TLS_FALLBACK_SCSV);
            }
            Ok(())
        })?;
        w.vec8(|w| {
            w.u8(0);
            Ok(())
        })?;
        w.vec16(|w| {
            if let Some(name) = config.sni_name() {
                w.u16(extension_type::SERVER_NAME);
                w.vec16(|w| {
                    w.vec16(|w| {
                        w.u8(0);
                        w.vec16(|w| {
                            w.bytes(name.as_bytes());
                            Ok(())
                        })
                    })
                })?;
            }
            if config.ems != ExtendedMainSecret::Off && plan.is_none_or(|p| p.send_ems) {
                w.u16(extension_type::EXTENDED_MASTER_SECRET);
                w.u16(0);
            }
            w.u16(extension_type::RENEGOTIATION_INFO);
            w.vec16(|w| w.vec8(|_| Ok(())))?;
            if config.any_ecdhe_12() {
                w.u16(extension_type::SUPPORTED_GROUPS);
                w.vec16(|w| {
                    w.vec16(|w| {
                        // RFC 10015: finite-field groups are never offered for TLS 1.2 (decision D9).
                        for g in config.groups_12() {
                            w.u16(g);
                        }
                        Ok(())
                    })
                })?;
                w.u16(extension_type::EC_POINT_FORMATS);
                w.vec16(|w| {
                    w.vec8(|w| {
                        w.u8(0);
                        Ok(())
                    })
                })?;
            }
            w.u16(extension_type::SIGNATURE_ALGORITHMS);
            w.vec16(|w| {
                w.vec16(|w| {
                    for s in &config.signature_schemes {
                        w.u16(*s);
                    }
                    Ok(())
                })
            })?;
            if let Some(data) = config.alpn_data() {
                w.u16(ALPN);
                w.vec16(|w| {
                    w.bytes(&data);
                    Ok(())
                })?;
            }
            if let Some(ticket) = plan.and_then(|p| p.ticket_extension.as_deref()) {
                w.u16(SESSION_TICKET);
                w.vec16(|w| {
                    w.bytes(ticket);
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        msg::encode_handshake(handshake_type::CLIENT_HELLO, w.as_slice())
    }

    // ---- looking at the first server message ----

    /// Reads just enough of `buf` to see what the first handshake message is, without interpreting it: a
    /// `ServerHello` without `supported_versions` is a TLS 1.2 (or older) answer; everything else, including a record
    /// that is not a handshake record or does not parse, goes to the TLS 1.3 engine, which owns the alerts.
    fn classify(buf: &[u8]) -> Choice {
        let mut pos = 0;
        let mut hs: Vec<u8> = Vec::new();
        loop {
            let rest = &buf[pos..];
            let Some(h) = rest.get(..5) else {
                return Choice::NeedMore;
            };
            let typ = h[0];
            let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
            if typ != 22 || len > 16384 + 256 {
                return Choice::Tls13;
            }
            if rest.len() < 5 + len {
                return Choice::NeedMore;
            }
            hs.extend_from_slice(&rest[5..5 + len]);
            pos += 5 + len;
            if hs.len() >= 4 {
                let need = 4
                    + ((usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]));
                if need > 1 << 16 {
                    return Choice::Tls13;
                }
                if hs.len() >= need {
                    return Self::classify_message(&hs[..need]);
                }
            }
        }
    }

    fn classify_message(m: &[u8]) -> Choice {
        if m[0] != handshake_type::SERVER_HELLO {
            return Choice::Tls13;
        }
        let parsed = (|| -> Result<(u16, bool)> {
            let mut r = Reader::new(&m[4..]);
            let version = r.u16()?;
            r.take(32)?;
            r.vec8()?;
            r.u16()?;
            r.u8()?;
            if r.remaining() == 0 {
                return Ok((version, false));
            }
            let mut exts = r.vec16()?;
            r.finish()?;
            while exts.remaining() > 0 {
                let t = exts.u16()?;
                exts.vec16()?;
                if t == SUPPORTED_VERSIONS {
                    return Ok((version, true));
                }
            }
            Ok((version, false))
        })();
        match parsed {
            Ok((v, false)) if tls10::LegacyVersion::from_wire(v).is_some() => Choice::Legacy(v),
            Ok((_, false)) => Choice::Tls12,
            Ok((_, true)) | Err(_) => Choice::Tls13,
        }
    }

    // ---- the common interface ----

    /// The octets to send, emptied by the call.
    pub fn take_output(&mut self) -> Vec<u8> {
        let mut o = core::mem::take(&mut self.out);
        match &mut self.inner {
            Inner::Tls13(c) => o.extend_from_slice(&c.take_output()),
            Inner::Tls12(c) => o.extend_from_slice(&c.take_output()),
            Inner::Legacy(c) => o.extend_from_slice(&c.take_output()),
            Inner::Failed | Inner::Pending(_) => {}
        }
        o
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        match &mut self.inner {
            Inner::Tls13(c) => c.poll_event().map(|e| match e {
                tls13::Event::HandshakeComplete => Event::HandshakeComplete,
                tls13::Event::ApplicationData(d) => Event::ApplicationData(d),
                tls13::Event::PeerClosed => Event::PeerClosed,
                tls13::Event::AlertReceived(a) => Event::AlertReceived(a),
                tls13::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
                tls13::Event::TruncatedClose => Event::TruncatedClose,
                tls13::Event::AlertSent(a) => Event::AlertSent(a),
            }),
            Inner::Tls12(c) => c.poll_event().map(|e| match e {
                tls12::Event::HandshakeComplete => Event::HandshakeComplete,
                tls12::Event::ApplicationData(d) => Event::ApplicationData(d),
                tls12::Event::Closed => Event::PeerClosed,
                tls12::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
                tls12::Event::TruncatedClose => Event::TruncatedClose,
                tls12::Event::AlertReceived(a) => Event::AlertReceived(a),
                tls12::Event::AlertSent(a) => Event::AlertSent(a),
            }),
            Inner::Legacy(c) => c.poll_event().map(|e| match e {
                tls10::Event::LegacyProtocol(v) => Event::LegacyProtocol(v.protocol()),
                tls10::Event::HandshakeComplete => Event::HandshakeComplete,
                tls10::Event::ApplicationData(d) => Event::ApplicationData(d),
                tls10::Event::Closed => Event::PeerClosed,
                tls10::Event::AuthenticationNeeded => Event::AuthenticationNeeded,
                tls10::Event::TruncatedClose => Event::TruncatedClose,
                tls10::Event::AlertReceived(a) => Event::AlertReceived(a),
                tls10::Event::AlertSent(a) => Event::AlertSent(a),
            }),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// Consumes octets from the server: any amount, split anywhere.
    ///
    /// # Errors
    ///
    /// Any protocol, record or Authenticator failure, as the engine reports it; the fatal alert, if one is to be
    /// sent, is already in [`Client::take_output`]. Also [`Error::Invalid`] when the random source failed while the
    /// TLS 1.2 engine needed it (see the module documentation).
    pub fn handle_input(&mut self, data: &[u8]) -> Result<()> {
        if matches!(self.inner, Inner::Failed) {
            return Err(Error::Invalid("connection is closed"));
        }
        let Some(mut u) = self.undecided.take() else {
            return self.forward(data);
        };
        u.buf.extend_from_slice(data);
        match Self::classify(&u.buf) {
            Choice::NeedMore => {
                self.undecided = Some(u);
                Ok(())
            }
            Choice::Tls13 => self.forward(&u.buf),
            Choice::Legacy(v)
                if u.config.legacy_tls == LegacyTls::Allowed
                    && version_of(v).is_some_and(|v| v >= u.config.floor) =>
            {
                self.switch_to_legacy(*u)
            }
            Choice::Tls12 | Choice::Legacy(_) => {
                let Undecided {
                    hello,
                    buf,
                    rng,
                    config,
                    session_id,
                    plan,
                } = *u;
                let auth = match core::mem::replace(&mut self.inner, Inner::Failed) {
                    Inner::Tls13(c13) => (*c13).into_authenticator(),
                    Inner::Pending(Some(a)) => a,
                    _ => return Err(Error::Invalid("connection is closed")),
                };
                let engine_rng =
                    Box::new(FailClosedRandom::with_flag(rng, self.rng_failed.clone()));
                let offered = config.tls12_offered(plan.as_ref().is_none_or(|p| p.send_ems));
                let mut c12 = match plan {
                    Some(plan) => tls12::Client::continue_resuming(
                        config.tls12_config(&session_id),
                        offered,
                        engine_rng,
                        auth,
                        &hello,
                        plan,
                    )?,
                    None => tls12::Client::continue_after_client_hello(
                        config.tls12_config(&session_id),
                        offered,
                        engine_rng,
                        auth,
                        &hello,
                    )?,
                };
                c12.set_record_version_policy(config.record_version_policy);
                self.inner = Inner::Tls12(Box::new(c12));
                self.forward(&buf)
            }
        }
    }

    /// The `ServerHello` chose TLS 1.0 or 1.1 and the caller allowed it: the legacy engine takes over the connection
    /// with the `ClientHello` that was sent and the octets received so far.
    fn switch_to_legacy(&mut self, u: Undecided) -> Result<()> {
        let Undecided {
            hello,
            buf,
            rng,
            config,
            ..
        } = u;
        let auth = match core::mem::replace(&mut self.inner, Inner::Failed) {
            Inner::Tls13(c13) => (*c13).into_authenticator(),
            Inner::Pending(Some(a)) => a,
            _ => return Err(Error::Invalid("connection is closed")),
        };
        let engine_rng = Box::new(FailClosedRandom::with_flag(rng, self.rng_failed.clone()));
        let offered = tls10::Offered {
            extended_master_secret: config.ems != ExtendedMainSecret::Off,
            extensions: if config.alpn.is_empty() {
                Vec::new()
            } else {
                vec![ALPN]
            },
        };
        let c10 = tls10::Client::continue_after_client_hello(
            config.legacy_config(true),
            offered,
            engine_rng,
            auth,
            &hello,
        )?;
        self.inner = Inner::Legacy(Box::new(c10));
        self.forward(&buf)
    }

    /// Gives the connection the credentials it may answer a CertificateRequest with, in order of preference (both
    /// versions; see [`tls13::Handshake::set_client_credentials`] and [`tls12::Handshake::set_client_credentials`]
    /// for how one is chosen). Call it right after the constructor and before the first server octets; a later call
    /// replaces the list. For post-handshake authentication (TLS 1.3, [`ConfigBuilder::post_handshake_auth`]) the
    /// credentials stay for the life of the connection.
    pub fn set_client_credentials(&mut self, credentials: Vec<ClientCredential>) {
        self.credentials = credentials;
        if self.undecided.is_none() {
            self.pass_credentials();
        }
    }

    fn pass_credentials(&mut self) {
        // Moved only into an engine that can use them: a connection whose version is not yet decided keeps them
        // (`Pending`). Vendored patch (tbls): the TLS 1.0/1.1 engine takes them too (`tls10::Client`
        // `set_client_credentials`).
        match &mut self.inner {
            Inner::Tls13(c) => c.set_client_credentials(core::mem::take(&mut self.credentials)),
            Inner::Tls12(c) => c.set_client_credentials(core::mem::take(&mut self.credentials)),
            Inner::Legacy(c) => c.set_client_credentials(core::mem::take(&mut self.credentials)),
            Inner::Failed | Inner::Pending(_) => {}
        }
    }

    /// The signature scheme of the client's most recent `CertificateVerify`, `None` while the client has sent none.
    #[must_use]
    pub fn client_signature_scheme(&self) -> Option<SignatureScheme> {
        match &self.inner {
            Inner::Tls13(c) => c.handshake().client_signature_scheme(),
            Inner::Tls12(c) => c.client_signature_scheme(),
            Inner::Failed | Inner::Legacy(_) | Inner::Pending(_) => None,
        }
    }

    fn forward(&mut self, data: &[u8]) -> Result<()> {
        if !self.credentials.is_empty() {
            self.pass_credentials();
        }
        let now = self.now_ms;
        let r = match &mut self.inner {
            Inner::Tls13(c) => c.handle_input_at(data, now),
            Inner::Tls12(c) => {
                c.set_time(now);
                c.handle_input(data)
            }
            Inner::Legacy(c) => c.handle_input(data),
            Inner::Failed | Inner::Pending(_) => {
                return Err(Error::Invalid("connection is closed"));
            }
        };
        self.sync_store();
        if self.rng_failed.load(Ordering::Relaxed) {
            // Whatever the engine did with the failed draw never leaves: drop it and its output, say so.
            self.inner = Inner::Failed;
            self.out
                .extend_from_slice(&plaintext_alert(Alert::InternalError));
            return Err(Error::Invalid("random source failed"));
        }
        r
    }

    /// Keeps in the session store what the handshake produced since the last call: TLS 1.3 tickets as they arrive, a
    /// TLS 1.2 session once the handshake completed, and the removal of a TLS 1.2 session that a failed connection
    /// had used (RFC 5246 section 7.2.2). Skipped while the caller holds the store: nothing is lost, the engine keeps
    /// it until the next call.
    fn sync_store(&mut self) {
        let Some(handle) = &self.store else {
            return;
        };
        let now = self.now_ms;
        let inner = &mut self.inner;
        // A busy store is skipped: nothing is lost, the engine keeps what it has until the next call.
        let _ = handle.with(|store| match inner {
            Inner::Tls13(c) => {
                if c.is_connected() {
                    c.store_tickets(store, now);
                }
            }
            Inner::Tls12(c) => c.update_store(store, now),
            Inner::Legacy(_) | Inner::Failed | Inner::Pending(_) => {}
        });
    }

    /// Tells the client the time (see [`Client::new_at`]): a ticket or session received from now on is stamped with
    /// it, and so is the age of what is kept. Values must not go backwards.
    pub fn set_time(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    /// Supplies the verdict of a deferred authentication ([`Event::AuthenticationNeeded`]).
    ///
    /// # Errors
    ///
    /// As the engine's `resolve_authentication`: no verdict pending, or the connection is over.
    pub fn resolve_authentication(&mut self, verdict: crate::auth::Verdict) -> Result<()> {
        match &mut self.inner {
            Inner::Tls13(c) => c.resolve_authentication(verdict),
            Inner::Tls12(c) => c.resolve_authentication(verdict),
            Inner::Legacy(c) => c.resolve_authentication(verdict),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        }
    }

    /// Ends the connection with a fatal alert of the caller's choosing.
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    pub fn abort_with_alert(&mut self, alert: Alert) -> Result<()> {
        match &mut self.inner {
            Inner::Tls13(c) => c.abort_with_alert(alert),
            Inner::Tls12(c) => c.abort_with_alert(alert),
            Inner::Legacy(c) => c.abort_with_alert(alert),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        }
    }

    /// Tells the client the transport ended; without a `close_notify` that is [`Event::TruncatedClose`].
    pub fn transport_closed(&mut self) {
        match &mut self.inner {
            Inner::Tls13(c) => c.transport_closed(),
            Inner::Tls12(c) => c.transport_closed(),
            Inner::Legacy(c) => c.transport_closed(),
            Inner::Failed | Inner::Pending(_) => {}
        }
    }

    /// Sends application data, fragmented as the record layer needs; a write that fits one record is one record.
    ///
    /// # Errors
    ///
    /// When the handshake is not complete or the connection is over.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        if self.undecided.is_some() {
            return Err(Error::Invalid(
                "application data before the handshake is complete",
            ));
        }
        match &mut self.inner {
            Inner::Tls13(c) => c.send_application_data(data),
            Inner::Tls12(c) => c.send_application_data(data),
            Inner::Legacy(c) => c.send_application_data(data),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        }
    }

    /// Closes: queues `close_notify`.
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    pub fn close(&mut self) -> Result<()> {
        self.undecided = None;
        match &mut self.inner {
            Inner::Tls13(c) => {
                c.close();
                Ok(())
            }
            Inner::Tls12(c) => c.close(),
            Inner::Legacy(c) => c.close(),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        }
    }

    /// The negotiated version, once the `ServerHello` has chosen one.
    #[must_use]
    pub fn version(&self) -> Option<ProtocolVersion> {
        if self.undecided.is_some() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(_) => Some(ProtocolVersion::Tls13),
            Inner::Tls12(_) => Some(ProtocolVersion::Tls12),
            Inner::Legacy(c) => c.version().map(tls10::LegacyVersion::protocol),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// The negotiated cipher suite code point, once the `ServerHello` has been accepted.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<u16> {
        match &self.inner {
            Inner::Tls13(c) => c.handshake().cipher_suite().map(|s| s.0),
            Inner::Tls12(c) => c.handshake().cipher_suite().map(|s| s.0),
            Inner::Legacy(c) => c.cipher_suite().map(|s| s.0),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// Whether the extended main secret is in effect, once the handshake is complete: `Some(true)` for TLS 1.3 (its
    /// key schedule always covers the transcript) and for a TLS 1.2 handshake that agreed to it, `Some(false)` for a
    /// TLS 1.2 handshake with the classic derivation (policy [`ExtendedMainSecret::OfferedAndTolerated`] or `Off`),
    /// `None` before that.
    #[must_use]
    pub fn extended_main_secret(&self) -> Option<bool> {
        if !self.is_established() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(_) => Some(true),
            Inner::Tls12(c) => Some(c.handshake().extended_master_secret()),
            Inner::Legacy(c) => Some(c.extended_master_secret()),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// The protocol the server selected in ALPN, when the caller listed protocols and the server answered one.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        let list: &[(u16, Vec<u8>)] = match &self.inner {
            Inner::Tls13(c) => c.handshake().server_extensions(),
            Inner::Tls12(c) => c.handshake().server_extensions(),
            Inner::Legacy(c) => c.server_extensions(),
            Inner::Failed | Inner::Pending(_) => return None,
        };
        alpn_answer(list)
    }

    /// True when the server resumed: a TLS 1.3 handshake whose `ServerHello` accepted the offered ticket (no
    /// `Certificate` followed), or a TLS 1.2 handshake whose `ServerHello` echoed the offered session. `false` for a
    /// full handshake, including one that followed a refused offer (the fallback).
    #[must_use]
    pub fn resumed(&self) -> bool {
        match &self.inner {
            Inner::Tls13(c) => c.is_resumed(),
            Inner::Tls12(c) => c.resumed(),
            Inner::Legacy(_) | Inner::Failed | Inner::Pending(_) => false,
        }
    }

    /// The group of the key exchange, as a code point (`0x001d` is X25519): TLS 1.3 the `key_share` of the
    /// `ServerHello` (after a HelloRetryRequest the group it asked for), TLS 1.2 the curve of the `ServerKeyExchange`.
    /// `None` before the key exchange was accepted and for a resumed TLS 1.2 session (no key exchange happens).
    #[must_use]
    pub fn named_group(&self) -> Option<u16> {
        if self.undecided.is_some() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(c) => c.named_group().map(|g| g.0),
            Inner::Tls12(c) => c.named_group().map(|g| g.0),
            Inner::Legacy(c) => c.named_group().map(|g| g.0),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// The name of [`Client::named_group`] (see [`group_name`]): `None` before the exchange, `Some("unknown")` for a
    /// code point without a name.
    #[must_use]
    pub fn named_group_name(&self) -> Option<&'static str> {
        self.named_group()
            .map(|g| group_name(g).unwrap_or("unknown"))
    }

    /// The signature scheme the server used to prove its key: the `CertificateVerify` of TLS 1.3 or the
    /// `ServerKeyExchange` of TLS 1.2 (the Authenticator checked the signature). `None` before that message and for a
    /// resumed handshake, which has none.
    #[must_use]
    pub fn signature_scheme(&self) -> Option<SignatureScheme> {
        if self.undecided.is_some() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(c) => c.server_signature_scheme(),
            Inner::Tls12(c) => c.server_signature_scheme(),
            Inner::Legacy(c) => c.server_signature_scheme(),
            Inner::Failed | Inner::Pending(_) => None,
        }
    }

    /// The name of [`Client::signature_scheme`] (see [`signature_scheme_name`]).
    #[must_use]
    pub fn signature_scheme_name(&self) -> Option<&'static str> {
        self.signature_scheme()
            .map(|s| signature_scheme_name(s.0).unwrap_or("unknown"))
    }

    /// Keying material bound to this connection (RFC 5705, RFC 9846 section 7.5): `length` octets for `label` and
    /// `context`, once the handshake is complete. TLS 1.3 treats an absent context as an empty one; TLS 1.2
    /// distinguishes them. A TLS 1.2 session without the extended main secret is refused (RFC 7627 section 5.4); use
    /// [`Client::export_keying_material_without_ems`] to take the risk knowingly.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete; [`Error::Unsupported`] for the missing extended main
    /// secret; the exporter's own checks (reserved or malformed label, oversize context or length).
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        self.exporter(false, label, context, length)
    }

    /// As [`Client::export_keying_material`] without the extended main secret gate (TLS 1.2 only; identical for
    /// TLS 1.3).
    ///
    /// # Errors
    ///
    /// As [`Client::export_keying_material`] except for the gate.
    pub fn export_keying_material_without_ems(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        self.exporter(true, label, context, length)
    }

    fn exporter(
        &self,
        legacy: bool,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        if self.undecided.is_some() || !self.is_established() {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        match &self.inner {
            Inner::Tls13(c) => c.export_keying_material(label, context.unwrap_or(&[]), length),
            Inner::Tls12(c) if legacy => {
                c.export_keying_material_without_ems(label, context, length)
            }
            Inner::Tls12(c) => c.export_keying_material(label, context, length),
            Inner::Legacy(_) => Err(Error::Unsupported(
                "keying material exporters are not built for TLS 1.0 and 1.1",
            )),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        }
    }

    /// The `tls-exporter` channel binding (RFC 9266): 32 octets from the exporter with the label
    /// `EXPORTER-Channel-Binding` and an empty context. TLS 1.2 gives it only with the extended main secret.
    ///
    /// # Errors
    ///
    /// As [`Client::export_keying_material`].
    pub fn tls_exporter_channel_binding(&self) -> Result<[u8; exporter::CHANNEL_BINDING_LEN]> {
        let v = self.export_keying_material(
            exporter::CHANNEL_BINDING_LABEL,
            Some(&[]),
            exporter::CHANNEL_BINDING_LEN,
        )?;
        <[u8; exporter::CHANNEL_BINDING_LEN]>::try_from(v.as_slice())
            .map_err(|_| Error::Invalid("exporter length"))
    }

    /// The `tls-server-end-point` channel binding (RFC 5929 section 4.1): the digest of the server's leaf certificate
    /// as received. The crate parses no certificate, so the caller says which hash the certificate's signature
    /// algorithm uses ([`CertSignatureHash`]). `None` when there is no certificate (before the `Certificate`
    /// message, or in a resumed handshake).
    #[must_use]
    pub fn tls_server_end_point(&self, signature_hash: CertSignatureHash) -> Option<Digest> {
        let leaf = self.peer_certificates().first()?;
        Some(exporter::tls_server_end_point(leaf, signature_hash))
    }

    /// Updates this side's sending keys (RFC 9846 section 4.7.3) and, when `request_peer` is true, asks the server to
    /// update its own. TLS 1.3 only: TLS 1.2 has no such message and renegotiation is refused.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete or when the connection is over; [`Error::Unsupported`] on
    /// TLS 1.2; the engine's refusal of a second outstanding request.
    pub fn key_update(&mut self, request_peer: bool) -> Result<()> {
        if self.undecided.is_some() {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        match &mut self.inner {
            Inner::Tls13(c) => c.key_update(request_peer),
            Inner::Tls12(_) => Err(Error::Unsupported("TLS 1.2 has no KeyUpdate")),
            Inner::Legacy(_) => Err(Error::Unsupported("TLS 1.0 and 1.1 have no KeyUpdate")),
            Inner::Failed | Inner::Pending(_) => Err(Error::Invalid("connection is closed")),
        }
    }

    /// The server's certificate chain exactly as the Authenticator saw it (opaque DER, leaf first; the crate parses
    /// none of it), the same value the engine under this client reports. Empty until the server's `Certificate`
    /// message has been accepted, so it is also available while a deferred verdict is pending
    /// ([`Event::AuthenticationNeeded`], answered by [`Client::resolve_authentication`]). A resumed TLS 1.3
    /// handshake has no `Certificate`, so the chain stays empty. What the engines keep after a failed handshake
    /// differs (TLS 1.3 clears it), so an Authenticator that wants the chain of a handshake that failed records it
    /// itself.
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        match &self.inner {
            Inner::Tls13(c) => c.peer_certificates(),
            Inner::Tls12(c) => c.peer_certificates(),
            Inner::Legacy(c) => c.peer_certificates(),
            Inner::Failed | Inner::Pending(_) => &[],
        }
    }

    /// The TLS 1.3 secrets derived so far (a view whose `Debug` redacts), `None` for a TLS 1.2 connection or before
    /// the `ServerHello` chose a version. They are keys: for a key-log file the caller asked for and nothing else.
    #[must_use]
    pub fn tls13_secrets(&self) -> Option<&tls13::Secrets> {
        if self.undecided.is_some() {
            return None;
        }
        match &self.inner {
            Inner::Tls13(c) => Some(c.handshake().secrets()),
            _ => None,
        }
    }

    /// The TLS 1.2 main secret, once derived (see [`tls12::Handshake::main_secret`]); `None` for TLS 1.3.
    #[must_use]
    pub fn tls12_main_secret(&self) -> Option<&[u8]> {
        match &self.inner {
            Inner::Tls12(c) if self.undecided.is_none() => c.handshake().main_secret(),
            _ => None,
        }
    }

    /// The master secret of a TLS 1.0 or 1.1 connection, once derived (see `tls10::Client::main_secret`); `None`
    /// for every other version. It is a key: for a key-log file the caller asked for and nothing else.
    #[must_use]
    pub fn legacy_main_secret(&self) -> Option<&[u8]> {
        match &self.inner {
            Inner::Legacy(c) if self.undecided.is_none() => c.main_secret(),
            _ => None,
        }
    }

    /// The caller's Authenticator.
    #[must_use]
    pub fn authenticator(&self) -> Option<&A> {
        match &self.inner {
            Inner::Tls13(c) => Some(c.handshake().authenticator()),
            Inner::Tls12(c) => Some(c.authenticator()),
            Inner::Legacy(c) => Some(c.authenticator()),
            Inner::Pending(a) => a.as_ref(),
            Inner::Failed => None,
        }
    }

    /// True once the handshake is complete and until the connection ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        match &self.inner {
            Inner::Tls13(c) => c.is_connected(),
            Inner::Tls12(c) => c.is_established(),
            Inner::Legacy(c) => c.is_established(),
            Inner::Failed | Inner::Pending(_) => false,
        }
    }

    /// True once the connection is over, by closure or failure.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        match &self.inner {
            Inner::Tls13(c) => c.is_dead() || c.handshake().peer_closed(),
            Inner::Tls12(c) => c.is_closed(),
            Inner::Legacy(c) => c.is_closed(),
            Inner::Pending(_) => false,
            Inner::Failed => true,
        }
    }
}
