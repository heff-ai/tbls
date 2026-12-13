//! The TLS 1.3 client handshake engine (RFC 9846), working on handshake *messages*.
//!
//! [`Handshake`] is the whole client side of the handshake with no record layer and no I/O: the caller (the record
//! adapter that goes with `record`, or a test) gives it one complete handshake message at a time with
//! [`Handshake::handle_message`] and takes [`Action`]s from [`Handshake::poll`]: handshake messages to send and the
//! level (initial, handshake, application) to protect them at, key installs for each direction with the derived
//! traffic key and IV, the dummy ChangeCipherSpec of compatibility mode, alerts to send, and completion.
//!
//! # What it implements, by section of RFC 9846 (read through `rfc_read`, see `docs/notes/tls13.md`)
//!
//! * ClientHello (4.2.2) with the extensions of 4.3.1 (`supported_versions`), 4.3.3 (`signature_algorithms`), 4.3.7
//!   (`supported_groups`), 4.3.8 (`key_share`, X25519, secp256r1, secp384r1), 4.3.9 (`psk_key_exchange_modes`, only
//!   when the caller lists it), `server_name` (RFC 6066, section 3) and the cookie echo (4.3.2); compatibility mode
//!   (Appendix E.4).
//! * ServerHello and HelloRetryRequest (4.2.3, 4.2.4): every legacy field, the suite, the key share, the downgrade
//!   sentinels, the transcript replacement by `message_hash` (4.1), one retry only.
//! * The key schedule (7.1), traffic keys (7.3), KeyUpdate (4.7.3, 7.2), the exporter and resumption secrets
//!   (derived and kept; the exporter and resumption APIs belong to milestone M6).
//! * EncryptedExtensions (4.4.1), CertificateRequest (4.4.2), Certificate (4.5.1) and CertificateVerify (4.5.2),
//!   handed to the caller's [`Authenticator`]; the crate parses no certificate and verifies no signature itself.
//! * Finished (4.5.3) with a constant-time comparison; NewSessionTicket (4.7.1) is checked and ignored.
//! * Alerts (6): every error alert is fatal, `close_notify` closes.
//!
//! # What it refuses
//!
//! A pre-shared key is offered only when the caller opts in with [`ResumeConfig`] (a resumption ticket) or
//! [`PskConfig`] (external PSKs); `psk_ke` is offered only when the caller lists it in `psk_key_exchange_modes`. 0-RTT
//! is offered only when [`PskConfig::early_data`] is set and the first PSK allows it (RFC 9846 sections 2.3 and 4.3.10;
//! decision D23 lifted D5): an `early_data` extension from the server that was not offered is an error, a
//! HelloRetryRequest ends the attempt, and rejected data is never sent again by the engine.
//!
//! # PSKs, early data and certificates
//!
//! A PSK handshake has no Certificate and no CertificateVerify (RFC 9846 section 2.2). With an external PSK a
//! CertificateRequest, in the handshake or after it, is `unexpected_message` (section 4.4.2 and appendix F.1: external
//! PSKs are never combined with certificate authentication).
//!
//! # Client authentication
//!
//! A CertificateRequest (4.4.2) is answered from the credentials the caller gave with
//! [`Handshake::set_client_credentials`]: the first one whose signer has a scheme the request's
//! `signature_algorithms` lists (and a `CertificateVerify` may carry) and whose issuers fit the request's
//! `certificate_authorities` (matched as octets; the crate parses no certificate, decision D8) is sent as Certificate
//! and CertificateVerify (4.5.1, 4.5.2, context string `TLS 1.3, client CertificateVerify`). With none, the
//! [`CertificateRequestPolicy`] decides: an empty Certificate (the default) or an alert. `post_handshake_auth` is
//! offered only when the caller lists [`ClientExtension::PostHandshakeAuth`]; a post-handshake CertificateRequest
//! (4.7.2) is then answered the same way, with the Handshake Context and Base Key of Table 2 of section 4.5, and
//! is `unexpected_message` otherwise.
//!
//! The engine has no randomness source: [`ClientInputs`] carries the client random, the legacy session id and the
//! ephemeral secrets, and every ephemeral secret is used at most once.
#![allow(clippy::doc_markdown)] // protocol message names such as ClientHello are not code

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{
    Authenticator, ClientCredential, ProtocolVersion, ServerAuth, SignatureScheme, Verdict,
    select_credential,
};
use crate::ct;
use crate::error::{Alert, Error, Result};
pub use crate::tls13_keys::Secret;
use crate::tls13_keys::{
    HashAlg, Transcript, certificate_verify_content, finished_verify_data, traffic_key_and_iv,
};
use crate::tls13_msg::{
    DOWNGRADE_TLS11, DOWNGRADE_TLS12, Extension, HELLO_RETRY_REQUEST_RANDOM, ServerHello, ext,
    find, frame, ht, parse_certificate, parse_certificate_request, parse_certificate_verify,
    parse_extensions, parse_server_hello, split,
};
use crate::wire::{Reader, Writer};
use crate::{ffdhe, p256, p384, p521, x25519};

pub use crate::tls13_client::{Client, Event};
pub use crate::tls13_msg::MessageBuffer;
use crate::tls13_resume::ResumeState;
pub use crate::tls13_resume::{PskConfig, ResumeConfig};
pub use crate::tls13_server::{
    Server, ServerConfig, ServerExtension, ServerHandshake, ServerInputs, ServerSecrets, Signer,
};

/// A TLS 1.3 cipher suite code point (RFC 9846, appendix B.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherSuite(pub u16);

impl CipherSuite {
    /// `TLS_AES_128_GCM_SHA256`.
    pub const AES_128_GCM_SHA256: Self = Self(0x1301);
    /// `TLS_AES_256_GCM_SHA384`.
    pub const AES_256_GCM_SHA384: Self = Self(0x1302);
    /// `TLS_CHACHA20_POLY1305_SHA256`.
    pub const CHACHA20_POLY1305_SHA256: Self = Self(0x1303);

    pub(crate) const fn hash(self) -> Option<HashAlg> {
        match self.0 {
            0x1301 | 0x1303 => Some(HashAlg::Sha256),
            0x1302 => Some(HashAlg::Sha384),
            _ => None,
        }
    }

    /// The AEAD key length in octets, or `None` for a suite this crate does not implement.
    #[must_use]
    pub const fn key_len(self) -> Option<usize> {
        match self.0 {
            0x1301 => Some(16),
            0x1302 | 0x1303 => Some(32),
            _ => None,
        }
    }

    /// The length of `Hash.length` for the suite, in octets.
    #[must_use]
    pub const fn hash_len(self) -> Option<usize> {
        match self.hash() {
            Some(h) => Some(h.len()),
            None => None,
        }
    }
}

/// A `NamedGroup` code point (RFC 9846, section 4.3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NamedGroup(pub u16);

impl NamedGroup {
    /// `secp256r1`.
    pub const SECP256R1: Self = Self(0x0017);
    /// `secp384r1`.
    pub const SECP384R1: Self = Self(0x0018);
    /// `secp521r1`.
    pub const SECP521R1: Self = Self(0x0019);
    /// `x25519`.
    pub const X25519: Self = Self(0x001D);
    /// `ffdhe2048` (RFC 7919).
    pub const FFDHE2048: Self = Self(0x0100);
    /// `ffdhe3072`.
    pub const FFDHE3072: Self = Self(0x0101);
    /// `ffdhe4096`.
    pub const FFDHE4096: Self = Self(0x0102);
    /// `ffdhe6144`.
    pub const FFDHE6144: Self = Self(0x0103);
    /// `ffdhe8192`.
    pub const FFDHE8192: Self = Self(0x0104);
}

/// The protection a handshake message is sent under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// No record protection (ClientHello).
    Initial,
    /// Keys derived from the handshake traffic secrets.
    Handshake,
    /// Keys derived from the application traffic secrets (post-handshake messages).
    Application,
    /// Keys derived from the `client_early_traffic_secret`: the client's 0-RTT application data and its
    /// `EndOfEarlyData` (RFC 9846 section 7.3, table 3). Only a client that offered early data, and a server that
    /// accepted it (reading), sees this level.
    Early,
}

/// One entry of the ClientHello extension list, in the order the caller wants them on the wire.
///
/// RFC 9846, section 4.3 lets extensions come in any order (except `pre_shared_key`, which is last and not offered
/// here), so the order is a policy of the caller; [`Config::default`] has a sensible one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientExtension {
    /// `server_name` (RFC 6066, section 3) from [`Config::server_name`]; omitted when there is none.
    ServerName,
    /// `supported_groups` from [`Config::supported_groups`].
    SupportedGroups,
    /// `key_share`: the shares of [`Config::key_share_groups`], or after a HelloRetryRequest only the selected group.
    KeyShare,
    /// `supported_versions` offering only TLS 1.3.
    SupportedVersions,
    /// `signature_algorithms` from [`Config::signature_algorithms`].
    SignatureAlgorithms,
    /// `cookie`: present only in the second ClientHello after a HelloRetryRequest that carried one.
    Cookie,
    /// `post_handshake_auth` (RFC 9846, section 4.3.6, empty `extension_data`): the client is willing to answer a
    /// post-handshake CertificateRequest (section 4.7.2). Without this entry a late CertificateRequest is
    /// `unexpected_message`.
    PostHandshakeAuth,
    /// `psk_key_exchange_modes` with these modes (`psk_ke` is 0, `psk_dhe_ke` is 1, RFC 9846 section 4.3.9). Offered
    /// only when the caller lists it, or when a PSK is offered (then `psk_dhe_ke` alone is added if the caller listed
    /// none). `psk_ke` is offered only when listed here; a server that selects it answers with no `key_share`, and
    /// the connection then has no forward secrecy (appendix F.1).
    PskKeyExchangeModes(Vec<u8>),
    /// `early_data` (RFC 9846 section 4.3.10, empty `extension_data`): where in the list the extension goes. It is
    /// sent only in the first ClientHello of a connection that offers early data ([`PskConfig::early_data`] with a
    /// first PSK that allows it); it is added before a trailing `padding` entry when the list has none.
    EarlyData,
    /// `padding` (RFC 7685) that pads the second ClientHello to this many octets; absent from the first. It must be
    /// the last entry.
    PaddingAfterRetry(usize),
    /// Any other extension, with its body, sent as given (for example `renegotiation_info`, `session_ticket`,
    /// `record_size_limit`, ALPN). The engine does not interpret the server's answer; read it with
    /// [`Handshake::server_extensions`].
    Raw {
        /// The extension type.
        typ: u16,
        /// The `extension_data`.
        data: Vec<u8>,
    },
}

pub use crate::auth::CertificateRequestPolicy;

/// What the caller chooses for a connection.
#[derive(Clone, Debug)]
pub struct Config {
    /// The server name for `server_name` and for [`ServerAuth::server_name`].
    pub server_name: Option<String>,
    /// The offered cipher suites, most preferred first. Only the three TLS 1.3 suites this crate implements.
    pub cipher_suites: Vec<CipherSuite>,
    /// The `supported_groups` code points, most preferred first. Groups this crate cannot generate a share for
    /// (x448, a code point it does not know) may be listed; a HelloRetryRequest that selects one is refused.
    /// secp521r1 and the five finite-field groups need their secret in [`ExtraSecrets`] when they get a share, or when
    /// a HelloRetryRequest may select them (see [`Handshake::new_with_groups`]).
    pub supported_groups: Vec<u16>,
    /// The groups for which the first ClientHello carries a share, in the order of `supported_groups`. Each needs its
    /// secret in [`ClientInputs`].
    pub key_share_groups: Vec<NamedGroup>,
    /// The `signature_algorithms` code points, most preferred first (legacy SHA-1 values last).
    pub signature_algorithms: Vec<u16>,
    /// The ClientHello extensions in wire order.
    pub extensions: Vec<ClientExtension>,
    /// Compatibility mode (Appendix E.4): the legacy session id must then be 32 octets, and a dummy
    /// ChangeCipherSpec is requested before the client's second flight.
    pub compatibility_mode: bool,
    /// What to do with a CertificateRequest when no credential of [`Handshake::set_client_credentials`] fits it.
    pub certificate_request: CertificateRequestPolicy,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_name: None,
            cipher_suites: alloc::vec![
                CipherSuite::AES_128_GCM_SHA256,
                CipherSuite::AES_256_GCM_SHA384,
                CipherSuite::CHACHA20_POLY1305_SHA256,
            ],
            supported_groups: alloc::vec![
                NamedGroup::X25519.0,
                NamedGroup::SECP256R1.0,
                NamedGroup::SECP384R1.0,
            ],
            key_share_groups: alloc::vec![NamedGroup::X25519],
            signature_algorithms: alloc::vec![
                SignatureScheme::ECDSA_SECP256R1_SHA256.0,
                SignatureScheme::ECDSA_SECP384R1_SHA384.0,
                SignatureScheme::RSA_PSS_RSAE_SHA256.0,
                SignatureScheme::RSA_PSS_RSAE_SHA384.0,
                SignatureScheme::RSA_PSS_RSAE_SHA512.0,
                SignatureScheme::RSA_PKCS1_SHA256.0,
                SignatureScheme::RSA_PKCS1_SHA384.0,
                SignatureScheme::RSA_PKCS1_SHA512.0,
            ],
            extensions: alloc::vec![
                ClientExtension::ServerName,
                ClientExtension::SupportedGroups,
                ClientExtension::KeyShare,
                ClientExtension::SupportedVersions,
                ClientExtension::SignatureAlgorithms,
                ClientExtension::Cookie,
            ],
            compatibility_mode: false,
            certificate_request: CertificateRequestPolicy::SendEmptyCertificate,
        }
    }
}

/// What a client that also offers TLS 1.2 adds to the ClientHello this engine builds (the combined client of the
/// `tls` module). The TLS 1.2 cipher suites follow the TLS 1.3 ones in `cipher_suites`, and `supported_versions` then
/// lists TLS 1.3 followed by TLS 1.2 (RFC 9846, Appendix E.1). The engine itself never negotiates TLS 1.2: a
/// ServerHello that selects it is `protocol_version`, and the caller hands that connection to the TLS 1.2 engine. The
/// TLS 1.2 extensions (`extended_master_secret`, `renegotiation_info`, `ec_point_formats`) are
/// [`ClientExtension::Raw`] entries of [`Config::extensions`], so a HelloRetryRequest's second ClientHello repeats
/// them. The default is empty: a TLS 1.3 only ClientHello.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyOffer {
    /// TLS 1.2 (or older) cipher suite code points, offered after the TLS 1.3 suites.
    pub cipher_suites: Vec<u16>,
    /// Versions older than TLS 1.2 to list in `supported_versions` after `0x0303` (`0x0302`, `0x0301`), empty unless the
    /// caller allowed the deprecated TLS 1.0 and 1.1 (`tls::LegacyTls::Allowed`). A server that follows RFC 9846
    /// section 4.2.1 selects only a version listed there, so without them it could never choose one of those.
    pub older_versions: Vec<u16>,
}

/// The random inputs of one connection: this crate has no randomness source.
///
/// Every field must come from a cryptographically secure source and be used for one connection only (RFC 9846,
/// section 4.3.8 forbids reusing a key share).
pub struct ClientInputs {
    /// `ClientHello.random`.
    pub random: [u8; 32],
    /// `legacy_session_id`: empty, or 32 octets in compatibility mode.
    pub legacy_session_id: Vec<u8>,
    /// The X25519 secret, when the group is offered.
    pub x25519_secret: Option<[u8; 32]>,
    /// The secp256r1 private scalar, when the group is offered.
    pub p256_secret: Option<[u8; 32]>,
    /// The secp384r1 private scalar, when the group is offered.
    pub p384_secret: Option<[u8; 48]>,
}

impl ClientInputs {
    /// Draws every value from a [`crate::tls::Random`]: `ClientHello.random`, a 32-octet `legacy_session_id` when
    /// `compatibility_mode` is set (else empty), and a secret for each group in `groups` (X25519 and the two NIST
    /// curves; a private scalar the curve refuses is drawn again). This is the constructor for a caller that has a
    /// `Random` and no wish to build the raw struct; pass `groups` as the groups the client sends key shares for.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the source fails (nothing is kept) or a group is not implemented.
    pub fn from_random(
        rng: &mut dyn crate::tls::Random,
        groups: &[NamedGroup],
        compatibility_mode: bool,
    ) -> Result<Self> {
        use crate::tls::{GroupSecret, draw, draw_group_secret};
        let mut inputs = Self {
            random: draw(rng)?,
            legacy_session_id: if compatibility_mode {
                draw::<32>(rng)?.to_vec()
            } else {
                Vec::new()
            },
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

/// Secrets for the groups beyond the three fields of [`ClientInputs`]: secp521r1 and the RFC 7919 finite-field
/// groups. A separate type, handed to [`Handshake::new_with_groups`] (and the matching constructors of
/// [`crate::tls13_client::Client`], the server types and the facade), so that the public structs [`ClientInputs`] and
/// [`crate::tls13_server::ServerInputs`] keep their fields and every caller that builds them by name keeps compiling.
///
/// The octets must come from a cryptographically secure source and serve one connection only. Redacted by `Debug`,
/// overwritten when dropped.
#[derive(Default)]
pub struct ExtraSecrets {
    /// The secp521r1 private scalar: [`p521::SCALAR_LEN`] octets (the seven high bits are discarded, see
    /// [`p521::SecretKey::from_random_octets`]).
    pub p521_secret: Option<[u8; 66]>,
    /// One private exponent per finite-field group: [`ffdhe::Group::exponent_len`] octets (the top bit is forced, see
    /// [`ffdhe::SecretKey::from_random_octets`]).
    pub ffdhe_secrets: Vec<(ffdhe::Group, Vec<u8>)>,
}

impl ExtraSecrets {
    /// Draws a secret for each of `groups` that needs one here (secp521r1 and the finite-field groups; the three
    /// groups of [`ClientInputs`] are ignored) from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the source fails or a P-521 draw is refused eight times.
    pub fn from_random(rng: &mut dyn crate::tls::Random, groups: &[u16]) -> Result<Self> {
        use crate::tls::{GroupSecret, draw_group_secret};
        let mut out = Self::default();
        for &g in groups {
            if !matches!(g, 0x0019 | 0x0100..=0x0104) {
                continue;
            }
            match draw_group_secret(rng, g)? {
                GroupSecret::P521(k) => out.p521_secret = Some(k),
                GroupSecret::Ffdhe(group, k) => out.ffdhe_secrets.push((group, k)),
                _ => {}
            }
        }
        Ok(out)
    }

    pub(crate) fn has(&self, group: u16) -> bool {
        if group == NamedGroup::SECP521R1.0 {
            return self.p521_secret.is_some();
        }
        ffdhe::Group::from_code_point(group)
            .is_some_and(|g| self.ffdhe_secrets.iter().any(|(h, _)| *h == g))
    }

    /// Moves the secrets into ephemeral keys (the octets are wiped).
    pub(crate) fn into_ephemerals(mut self) -> Result<Vec<(u16, Ephemeral)>> {
        let mut out = Vec::new();
        if let Some(mut s) = self.p521_secret.take() {
            let k = p521::SecretKey::from_random_octets(&s);
            ct::zeroize(&mut s);
            out.push((NamedGroup::SECP521R1.0, Ephemeral::P521(k?)));
        }
        for (g, mut s) in core::mem::take(&mut self.ffdhe_secrets) {
            let k = ffdhe::SecretKey::from_random_octets(g, &s);
            ct::zeroize(&mut s);
            out.push((g.code_point(), Ephemeral::Ffdhe(k?)));
        }
        Ok(out)
    }
}

impl fmt::Debug for ExtraSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtraSecrets { <redacted> }")
    }
}

impl Drop for ExtraSecrets {
    fn drop(&mut self) {
        if let Some(s) = &mut self.p521_secret {
            ct::zeroize(s);
        }
        for (_, s) in &mut self.ffdhe_secrets {
            ct::zeroize(s);
        }
    }
}

impl fmt::Debug for ClientInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientInputs { <redacted> }")
    }
}

impl Drop for ClientInputs {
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

/// The traffic keys for one direction at one level (RFC 9846, section 7.3).
#[derive(Clone)]
pub struct TrafficKeys {
    /// The cipher suite the keys are for.
    pub suite: CipherSuite,
    /// The traffic secret the key and IV come from (the input of the next KeyUpdate).
    pub secret: Secret,
    /// The AEAD write or read key.
    pub key: Secret,
    /// The static IV; the per-record nonce is this XOR the sequence number (RFC 9846, section 5.3).
    pub iv: [u8; 12],
}

impl fmt::Debug for TrafficKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrafficKeys")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// What the engine asks its caller to do, in order.
#[derive(Debug)]
pub enum Action {
    /// Send this complete handshake message (header included) in handshake records at this level.
    SendHandshake {
        /// The protection to send it under.
        level: Level,
        /// The message.
        message: Vec<u8>,
    },
    /// Send the dummy ChangeCipherSpec record (one octet, `0x01`), unprotected whatever keys are installed
    /// (RFC 9846, section 5 and appendix E.4).
    SendChangeCipherSpec,
    /// Protect everything sent from now on with these keys.
    SetWriteKeys {
        /// The level the keys belong to.
        level: Level,
        /// The keys.
        keys: TrafficKeys,
    },
    /// Deprotect everything received from now on with these keys. The handshake message buffer must be empty at this
    /// point or the connection is to be closed with `unexpected_message` (RFC 9846, section 5.1).
    SetReadKeys {
        /// The level the keys belong to.
        level: Level,
        /// The keys.
        keys: TrafficKeys,
    },
    /// Stop protecting with the early traffic keys of [`Level::Early`]: the early data was rejected (a
    /// HelloRetryRequest, or an EncryptedExtensions without `early_data`). Only a client that offered early data sees
    /// this action; the next record is plaintext (the second ClientHello) or protected by the handshake keys of the
    /// `SetWriteKeys` that follows.
    DiscardEarlyKeys,
    /// The handshake is complete: the server is authenticated and application data may flow both ways.
    Complete,
    /// Send this alert (the connection is finished after a fatal one, and after `close_notify` for writing).
    Alert(Alert),
}

/// The secrets of the connection, for key logging and for checking against published traces.
///
/// A value here is a key: whoever holds it can read or forge traffic. Fields not yet derived are `None`.
#[derive(Clone, Debug, Default)]
pub struct Secrets {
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

impl Secrets {
    accessor!(
        /// The Early Secret (`HKDF-Extract(0, 0)` while no PSK is offered).
        early_secret,
        early
    );
    accessor!(
        /// `client_early_traffic_secret`, while early data is offered or accepted (RFC 9846 section 7.1).
        client_early_traffic_secret,
        client_early_traffic
    );
    accessor!(
        /// `early_exporter_secret`, while early data is offered or accepted; use
        /// [`Handshake::export_early_keying_material`], not this.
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
        /// `exporter_secret` (the exporter interface is milestone M6).
        exporter_secret,
        exporter
    );
    accessor!(
        /// `resumption_secret` (resumption is milestone M6).
        resumption_secret,
        resumption
    );
}

pub(crate) enum Ephemeral {
    X25519(x25519::SecretKey),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    P521(p521::SecretKey),
    Ffdhe(ffdhe::SecretKey),
}

impl Ephemeral {
    pub(crate) fn public(&self) -> Vec<u8> {
        match self {
            Self::X25519(k) => k.public_key().to_vec(),
            Self::P256(k) => k.public_key().to_sec1_uncompressed().to_vec(),
            Self::P384(k) => k.public_key().to_sec1_uncompressed().to_vec(),
            Self::P521(k) => k.public_key().to_sec1_uncompressed().to_vec(),
            Self::Ffdhe(k) => k.public_key().as_bytes().to_vec(),
        }
    }

    /// The shared secret with the server's `key_exchange`; every failure is `illegal_parameter`.
    pub(crate) fn agree(&self, share: &[u8]) -> Result<Secret> {
        let bad = Error::Alert(Alert::IllegalParameter);
        match self {
            Self::X25519(k) => {
                let peer: [u8; 32] = share.try_into().map_err(|_| bad)?;
                let z = x25519::diffie_hellman(k, &peer).map_err(|_| bad)?;
                Ok(Secret::from_slice(z.as_bytes()))
            }
            Self::P256(k) => {
                let peer = p256::PublicKey::from_sec1_uncompressed(share).map_err(|_| bad)?;
                let z = p256::ecdh(k, &peer).map_err(|_| bad)?;
                Ok(Secret::from_slice(z.as_bytes()))
            }
            Self::P384(k) => {
                let peer = p384::PublicKey::from_sec1_uncompressed(share).map_err(|_| bad)?;
                let z = p384::ecdh(k, &peer).map_err(|_| bad)?;
                Ok(Secret::from_slice(z.as_bytes()))
            }
            Self::P521(k) => {
                let peer = p521::PublicKey::from_sec1_uncompressed(share).map_err(|_| bad)?;
                let z = p521::ecdh(k, &peer).map_err(|_| bad)?;
                Ok(Secret::from_slice(z.as_bytes()))
            }
            Self::Ffdhe(k) => {
                // RFC 9846 4.3.8.1: padded to the length of p, and 1 < Y < p - 1.
                let peer = ffdhe::PublicKey::from_bytes(k.group(), share).map_err(|_| bad)?;
                let z = ffdhe::agree(k, &peer).map_err(|_| bad)?;
                Ok(Secret::from_slice(z.as_bytes()))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificateOrRequest,
    WaitCertificate,
    WaitCertificateVerify,
    /// The Authenticator answered `Verdict::Defer`; the CertificateVerify is held in `pending_cv`.
    WaitAuthentication,
    WaitFinished,
    Connected,
    Closed,
    Failed,
}

struct Retry {
    suite: u16,
    group: Option<u16>,
    cookie: Option<Vec<u8>>,
}

/// Where a client's attempt to send early data stands (RFC 9846 section 4.3.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EarlyDataStatus {
    /// `early_data` was not offered (not asked for, no PSK that allows it, or after a HelloRetryRequest the attempt
    /// was never made).
    NotOffered,
    /// The first ClientHello carried `early_data` and the server has not said yet: early data may be sent.
    Offered,
    /// The server's EncryptedExtensions carried `early_data`: the data is processed and `EndOfEarlyData` follows the
    /// server's Finished.
    Accepted,
    /// The server declined (a HelloRetryRequest, or an EncryptedExtensions without `early_data`). What the
    /// application sent as early data was discarded: the engine never sends it again (section 4.3.10: a TLS
    /// implementation SHOULD NOT resend automatically).
    Rejected,
}

/// The state of the client's early data.
struct Early {
    status: EarlyDataStatus,
    /// What 0-RTT with the first PSK uses (suite, ALPN, size limit).
    params: Option<crate::resume::EarlyDataParams>,
    /// Application data octets sent so far (counted against `max_early_data_size`).
    sent: u64,
    /// `EndOfEarlyData` was sent: no more early data.
    ended: bool,
    /// The hash of the first PSK, which the early secrets and the early keys are derived with.
    hash: Option<HashAlg>,
}

impl Early {
    const fn none() -> Self {
        Self {
            status: EarlyDataStatus::NotOffered,
            params: None,
            sent: 0,
            ended: false,
            hash: None,
        }
    }
}

/// The client side of the TLS 1.3 handshake over handshake messages. See the module documentation.
#[allow(clippy::struct_excessive_bools)] // independent protocol facts, each read separately
pub struct Handshake<A: Authenticator> {
    cfg: Config,
    legacy: LegacyOffer,
    auth: A,
    state: State,
    out: VecDeque<Action>,
    random: [u8; 32],
    session_id: Vec<u8>,
    ephemerals: Vec<(u16, Ephemeral)>,
    shares_sent: Vec<u16>,
    offered: Vec<u16>,
    ch1: Vec<u8>,
    retry: Option<Retry>,
    ccs_sent: bool,
    suite: Option<CipherSuite>,
    alg: Option<HashAlg>,
    transcript: Option<Transcript>,
    secrets: Secrets,
    group: Option<u16>,
    server_scheme: Option<u16>,
    chain: Vec<Vec<u8>>,
    /// The CertificateRequest of the main handshake, kept until the client's flight is built.
    request: Option<Request>,
    credentials: Vec<ClientCredential>,
    /// `post_handshake_auth` was offered.
    pha: bool,
    /// The transcript through the client Finished: the start of the Handshake Context of every post-handshake
    /// authentication (Table 2 of RFC 9846 section 4.5). Kept only when `pha` is set.
    pha_transcript: Option<Transcript>,
    client_scheme: Option<u16>,
    server_extensions: Vec<(u16, Vec<u8>)>,
    update_requested_outstanding: bool,
    write_generation: u64,
    closure: Closure,
    resume: ResumeState,
    pending_cv: Vec<u8>,
    early: Early,
    /// The client's handshake write keys, held back while early data may still be sent under the early keys.
    pending_write: Option<TrafficKeys>,
    /// The first ClientHello carried `early_data`; read by the extension encoder.
    early_in_this_hello: bool,
    /// The identity index the server selected (early data needs 0).
    psk_index: Option<usize>,
    /// The cipher suite the server selected, kept for the early data checks.
    server_suite: Option<u16>,
}

/// A CertificateRequest as the client reads it (RFC 9846 section 4.4.2).
struct Request {
    context: Vec<u8>,
    /// An (empty) `status_request` extension asked for an OCSP response (section 4.5.1.1).
    wants_ocsp: bool,
    /// The credential and scheme that answer it, `None` for an empty Certificate.
    chosen: Option<(usize, SignatureScheme)>,
}

/// Which directions have been closed with `close_notify`.
#[derive(Clone, Copy, Default)]
struct Closure {
    peer: bool,
    write: bool,
}

/// Turns any error into the alert that ends the connection.
fn alert_of(e: Error) -> Alert {
    match e {
        Error::Alert(a) => a,
        Error::Truncated | Error::Invalid(_) | Error::TooLong(_) => Alert::DecodeError,
        Error::Unsupported(_) => Alert::HandshakeFailure,
    }
}

const fn alert(a: Alert) -> Error {
    Error::Alert(a)
}

/// Signature schemes that may appear in a CertificateVerify (RFC 9846, section 4.3.3: the PKCS#1 v1.5 and SHA-1
/// values are for certificates only).
const fn valid_in_certificate_verify(scheme: u16) -> bool {
    matches!(scheme, 0x0403 | 0x0503 | 0x0603 | 0x0804..=0x080b)
}

/// `NamedGroup` code points in the `obsolete_RESERVED` ranges, which a TLS 1.3 implementation must not offer (RFC 9846,
/// Appendix B.3.1.4).
const fn obsolete_group(group: u16) -> bool {
    matches!(group, 0x0000..=0x0016 | 0x001a..=0x001c | 0xff01..=0xff02)
}

/// `SignatureScheme` code points that are reserved or obsolete (the MD5, SHA-224 and DSA pairs of TLS 1.2 among them),
/// which must not be offered (RFC 9846, section 4.3.3 and Appendix B.3.1.3).
const fn obsolete_scheme(scheme: u16) -> bool {
    matches!(
        scheme,
        0x0000..=0x0200
            | 0x0202
            | 0x0204..=0x0400
            | 0x0402
            | 0x0404..=0x0500
            | 0x0502
            | 0x0504..=0x0600
            | 0x0602
            | 0x0604..=0x06ff
    )
}

impl<A: Authenticator> fmt::Debug for Handshake<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshake")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl<A: Authenticator> Handshake<A> {
    /// Starts a handshake: validates the configuration and the inputs and queues the ClientHello.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` or `Error::Unsupported` for a configuration this engine cannot honour: an unsupported cipher
    /// suite, no groups or signature algorithms, a key-share group without its secret or not in `supported_groups`,
    /// a session id that does not match [`Config::compatibility_mode`], duplicate or misplaced extension entries,
    /// an invalid ephemeral secret (the caller draws fresh octets); and a list RFC 9846 forbids offering: a duplicate
    /// or obsolete `supported_groups` entry, key-share groups out of the order of `supported_groups`, an obsolete
    /// (MD5, SHA-224, DSA, reserved) signature scheme, or a SHA-1 scheme listed before another scheme.
    pub fn new(cfg: Config, inputs: ClientInputs, auth: A) -> Result<Self> {
        Self::new_with_resumption(cfg, inputs, auth, ResumeConfig::off())
    }

    /// As [`Handshake::new`], with resumption switched on as `resume` says (it is off in [`Handshake::new`]): a ticket
    /// from a [`SessionStore`](crate::resume::SessionStore) is offered as a PSK (`psk_dhe_ke` only, never `early_data`)
    /// and received tickets are kept for [`Handshake::take_tickets`]. If the server does not select the PSK the
    /// handshake is a full one; if it does, the server's Certificate and CertificateVerify do not occur and the
    /// [`Authenticator`] is not consulted (the identity was authenticated by the connection that issued the ticket).
    ///
    /// # Errors
    ///
    /// As [`Handshake::new`], and `Error::Invalid` when the ticket is for another server name than
    /// [`Config::server_name`] or the configuration lists `psk_ke`.
    pub fn new_with_resumption(
        cfg: Config,
        inputs: ClientInputs,
        auth: A,
        resume: ResumeConfig,
    ) -> Result<Self> {
        Self::new_full(
            cfg,
            inputs,
            ExtraSecrets::default(),
            auth,
            resume,
            LegacyOffer::default(),
        )
    }

    /// As [`Handshake::new`] for a client that also has secrets for secp521r1 or the RFC 7919 finite-field groups
    /// (`extra`): those groups may then be in [`Config::key_share_groups`], and a HelloRetryRequest may select them.
    /// FFDHE is never a default: nothing here offers it unless the caller lists the group in
    /// [`Config::supported_groups`] (decision D9; it costs a modular exponentiation of 2048 to 8192 bits per handshake).
    ///
    /// # Errors
    ///
    /// As [`Handshake::new`].
    pub fn new_with_groups(
        cfg: Config,
        inputs: ClientInputs,
        extra: ExtraSecrets,
        auth: A,
    ) -> Result<Self> {
        Self::new_full(
            cfg,
            inputs,
            extra,
            auth,
            ResumeConfig::off(),
            LegacyOffer::default(),
        )
    }

    /// As [`Handshake::new`] for a client that also offers TLS 1.2: the ClientHello carries `legacy`'s suites and
    /// lists TLS 1.2 in `supported_versions` (see [`LegacyOffer`]).
    ///
    /// # Errors
    ///
    /// As [`Handshake::new`]; a legacy suite code point that is one of the TLS 1.3 suites is `Error::Invalid`.
    pub fn new_combined(
        cfg: Config,
        inputs: ClientInputs,
        auth: A,
        legacy: LegacyOffer,
    ) -> Result<Self> {
        Self::new_full(
            cfg,
            inputs,
            ExtraSecrets::default(),
            auth,
            ResumeConfig::off(),
            legacy,
        )
    }

    /// As [`Handshake::new_with_resumption`], with external PSKs and early data as `psk` says (nothing is offered by
    /// default): the ticket of `resume` (if any) and then the PSKs of [`PskConfig::external`] go in one
    /// `pre_shared_key` extension, each with its own binder.
    ///
    /// With [`PskConfig::early_data`] and a first PSK that allows it, the first ClientHello carries `early_data`: the
    /// actions then end with `SetWriteKeys` at [`Level::Early`], the application may send data under those keys (the
    /// record adapter [`Client::send_early_data`] does), and the handshake keys are installed only when the server's
    /// answer is known. See [`Handshake::early_data_status`].
    ///
    /// # Errors
    ///
    /// As [`Handshake::new_with_resumption`], and `Error::Invalid` or `Error::Unsupported` for a PSK or early data
    /// configuration the engine cannot honour: an external PSK whose hash no offered suite has, an early-data suite that
    /// is not offered or has another hash than its PSK, `psk_dhe_ke` listed without a `key_share` entry, `psk_only`
    /// with nothing to offer.
    pub fn new_with_psks(
        cfg: Config,
        inputs: ClientInputs,
        auth: A,
        resume: ResumeConfig,
        psk: PskConfig,
    ) -> Result<Self> {
        Self::new_psk_full(
            cfg,
            inputs,
            ExtraSecrets::default(),
            auth,
            resume,
            psk,
            LegacyOffer::default(),
        )
    }

    pub(crate) fn new_full(
        cfg: Config,
        inputs: ClientInputs,
        extra: ExtraSecrets,
        auth: A,
        resume: ResumeConfig,
        legacy: LegacyOffer,
    ) -> Result<Self> {
        Self::new_psk_full(
            cfg,
            inputs,
            extra,
            auth,
            resume,
            PskConfig::default(),
            legacy,
        )
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub(crate) fn new_psk_full(
        mut cfg: Config,
        mut inputs: ClientInputs,
        extra: ExtraSecrets,
        auth: A,
        resume: ResumeConfig,
        psk: PskConfig,
        legacy: LegacyOffer,
    ) -> Result<Self> {
        if psk.early_data && !legacy.cipher_suites.is_empty() {
            // RFC 9846 appendix E.3: a client that sent 0-RTT MUST fail on a TLS 1.2 ServerHello, which a client that
            // falls back to TLS 1.2 cannot do.
            return Err(Error::Unsupported(
                "early data from a client that also offers TLS 1.2",
            ));
        }
        Self::validate(&cfg, &inputs, &extra, &legacy, psk.psk_only)?;
        if legacy
            .cipher_suites
            .iter()
            .any(|s| CipherSuite(*s).hash().is_some())
        {
            return Err(Error::Invalid("legacy cipher suite is a TLS 1.3 suite"));
        }
        let resume = ResumeState::new(resume, psk, &cfg)?;
        let before_padding = |cfg: &Config| {
            cfg.extensions.len()
                - usize::from(matches!(
                    cfg.extensions.last(),
                    Some(ClientExtension::PaddingAfterRetry(_))
                ))
        };
        if resume.wants_modes(&cfg) {
            // psk_key_exchange_modes must accompany pre_shared_key; psk_dhe_ke alone is offered (psk_ke only when the
            // caller lists it), or psk_ke when the list has no key_share. It goes before a trailing padding extension,
            // which `validate` requires to be last.
            let at = before_padding(&cfg);
            let dhe = cfg
                .extensions
                .iter()
                .any(|e| matches!(e, ClientExtension::KeyShare));
            cfg.extensions.insert(
                at,
                ClientExtension::PskKeyExchangeModes(alloc::vec![u8::from(dhe)]),
            );
        }
        if resume.early_wanted()
            && !cfg
                .extensions
                .iter()
                .any(|e| matches!(e, ClientExtension::EarlyData))
        {
            let at = before_padding(&cfg);
            cfg.extensions.insert(at, ClientExtension::EarlyData);
        }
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
        let mut h = Self {
            random: inputs.random,
            session_id: core::mem::take(&mut inputs.legacy_session_id),
            cfg,
            legacy,
            auth,
            state: State::WaitServerHello,
            out: VecDeque::new(),
            ephemerals,
            shares_sent: Vec::new(),
            offered: Vec::new(),
            ch1: Vec::new(),
            retry: None,
            ccs_sent: false,
            suite: None,
            alg: None,
            transcript: None,
            secrets: Secrets::default(),
            group: None,
            server_scheme: None,
            chain: Vec::new(),
            request: None,
            credentials: Vec::new(),
            pha: false,
            pha_transcript: None,
            client_scheme: None,
            server_extensions: Vec::new(),
            update_requested_outstanding: false,
            write_generation: 0,
            closure: Closure::default(),
            resume,
            pending_cv: Vec::new(),
            early: Early::none(),
            pending_write: None,
            early_in_this_hello: false,
            psk_index: None,
            server_suite: None,
        };
        h.pha = h
            .cfg
            .extensions
            .iter()
            .any(|e| matches!(e, ClientExtension::PostHandshakeAuth));
        let hello = h.build_client_hello()?;
        h.ch1.clone_from(&hello);
        h.out.push_back(Action::SendHandshake {
            level: Level::Initial,
            message: hello,
        });
        if h.early.status == EarlyDataStatus::Offered {
            // Appendix E.4: when offering early data the dummy ChangeCipherSpec goes right after the first
            // ClientHello, before the first early record.
            if h.cfg.compatibility_mode {
                h.ccs_sent = true;
                h.out.push_back(Action::SendChangeCipherSpec);
            }
            h.install_early_write_keys()?;
        }
        Ok(h)
    }

    /// Queues the install of the early write keys (the early traffic secret under the suite of the PSK's parameters).
    fn install_early_write_keys(&mut self) -> Result<()> {
        let params = self
            .early
            .params
            .as_ref()
            .ok_or(Error::Invalid("no early data parameters"))?;
        let hash = self.early.hash.ok_or(Error::Invalid("no PSK"))?;
        let secret = self
            .secrets
            .client_early_traffic
            .clone()
            .ok_or(Error::Invalid("no early traffic secret"))?;
        let keys = Self::keys(hash, CipherSuite(params.suite), &secret)?;
        self.out.push_back(Action::SetWriteKeys {
            level: Level::Early,
            keys,
        });
        Ok(())
    }

    /// Where the early data attempt stands (RFC 9846 section 4.3.10): [`EarlyDataStatus::Offered`] from the first
    /// ClientHello until the server's EncryptedExtensions (or a HelloRetryRequest) decides.
    #[must_use]
    pub const fn early_data_status(&self) -> EarlyDataStatus {
        self.early.status
    }

    /// The ALPN protocol and the size limit early data was offered under, while it is offered or accepted.
    #[must_use]
    pub fn early_data_limit(&self) -> Option<u32> {
        match self.early.status {
            EarlyDataStatus::Offered | EarlyDataStatus::Accepted => {
                self.early.params.as_ref().map(|p| p.max_early_data_size)
            }
            _ => None,
        }
    }

    /// Accounts for `n` octets of early application data about to be sent: the record adapter calls it before it
    /// writes them.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when early data is not on offer (not offered, rejected, `EndOfEarlyData` already sent, the
    /// connection over), or when `n` more octets would pass the `max_early_data_size` of the PSK (section 4.7.1: the
    /// server ends a connection that sends more); nothing is counted then.
    pub fn reserve_early_data(&mut self, n: usize) -> Result<()> {
        if matches!(self.state, State::Connected | State::Closed | State::Failed)
            || self.early.ended
            || !matches!(
                self.early.status,
                EarlyDataStatus::Offered | EarlyDataStatus::Accepted
            )
        {
            return Err(Error::Invalid("early data is not on offer"));
        }
        let max = u64::from(
            self.early
                .params
                .as_ref()
                .map_or(0, |p| p.max_early_data_size),
        );
        let total = self
            .early
            .sent
            .checked_add(n as u64)
            .filter(|t| *t <= max)
            .ok_or(Error::Invalid("more than max_early_data_size"))?;
        self.early.sent = total;
        Ok(())
    }

    /// The early exporter (RFC 9846 section 7.5, `early_exporter_secret`): a separate interface from
    /// [`Handshake::export_keying_material`], as the RFC recommends, so that neither is used by accident. It is
    /// available while early data is offered or accepted, and bound to the ClientHello and the first PSK only: it
    /// carries the replay caveats of 0-RTT (section 2.3).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when early data was not offered or was rejected, and the exporter's limits otherwise.
    pub fn export_early_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>> {
        if !matches!(
            self.early.status,
            EarlyDataStatus::Offered | EarlyDataStatus::Accepted
        ) {
            return Err(Error::Invalid("no early exporter"));
        }
        let hash = self.early.hash.ok_or(Error::Invalid("no PSK"))?;
        crate::tls13_resume::export(
            hash,
            self.secrets.early_exporter_secret(),
            label,
            context,
            length,
        )
    }

    /// The kind of PSK the server accepted ([`crate::resume::PskKind::Resumption`] for a ticket,
    /// [`crate::resume::PskKind::External`] for an external PSK), or `None` for a handshake with a certificate.
    #[must_use]
    pub const fn accepted_psk(&self) -> Option<crate::resume::PskKind> {
        self.resume.accepted()
    }

    /// The rules of RFC 9846 about what a ClientHello may offer: no duplicate or obsolete `supported_groups` entry
    /// (4.3.7, B.3.1.4), no obsolete signature scheme and the legacy SHA-1 schemes last (4.3.3, B.3.1.3), the key shares in
    /// the order of `supported_groups` (4.3.8).
    fn check_offered_lists(cfg: &Config) -> Result<()> {
        // 4.3.7: no duplicate group; B.3.1.4: no obsolete group.
        for (i, g) in cfg.supported_groups.iter().enumerate() {
            if cfg.supported_groups[..i].contains(g) {
                return Err(Error::Invalid("duplicate supported group"));
            }
            if obsolete_group(*g) {
                return Err(Error::Invalid("obsolete supported group"));
            }
        }
        // 4.3.3: no MD5, SHA-224 or DSA pair, and the legacy SHA-1 values (rsa_pkcs1_sha1, ecdsa_sha1) lowest priority.
        // A caller that must send such a list byte for byte (a trace replay) uses a `ClientExtension::Raw` entry.
        let mut legacy_seen = false;
        for s in &cfg.signature_algorithms {
            if obsolete_scheme(*s) {
                return Err(Error::Invalid("obsolete signature scheme"));
            }
            if matches!(*s, 0x0201 | 0x0203) {
                legacy_seen = true;
            } else if legacy_seen {
                return Err(Error::Invalid("SHA-1 signature schemes must come last"));
            }
        }
        // 4.3.8: the shares appear in the order of `supported_groups` (a non-contiguous subset is allowed).
        let mut from = 0;
        for g in &cfg.key_share_groups {
            match cfg.supported_groups[from..].iter().position(|x| *x == g.0) {
                Some(p) => from += p + 1,
                None => {
                    return Err(Error::Invalid(
                        "key share groups are not in supported_groups order",
                    ));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn validate(
        cfg: &Config,
        inputs: &ClientInputs,
        extra: &ExtraSecrets,
        legacy: &LegacyOffer,
        psk_only: bool,
    ) -> Result<()> {
        if cfg.cipher_suites.is_empty() || cfg.cipher_suites.iter().any(|s| s.hash().is_none()) {
            return Err(Error::Unsupported("cipher suite"));
        }
        // A PSK-only ClientHello may leave out the three extensions only a certificate handshake or a DHE needs
        // (RFC 9846 section 9.2); the lists are then not looked at when their entry is absent.
        let listed = |f: fn(&ClientExtension) -> bool| cfg.extensions.iter().any(f);
        let need = |present: bool| !psk_only || present;
        if need(listed(|e| matches!(e, ClientExtension::SupportedGroups)))
            && cfg.supported_groups.is_empty()
        {
            return Err(Error::Invalid("no supported group"));
        }
        if need(listed(|e| {
            matches!(e, ClientExtension::SignatureAlgorithms)
        })) && cfg.signature_algorithms.is_empty()
        {
            return Err(Error::Invalid("no signature algorithm"));
        }
        if need(listed(|e| matches!(e, ClientExtension::KeyShare)))
            && cfg.key_share_groups.is_empty()
        {
            return Err(Error::Invalid("no key share group"));
        }
        for (i, g) in cfg.key_share_groups.iter().enumerate() {
            let have = match *g {
                NamedGroup::X25519 => inputs.x25519_secret.is_some(),
                NamedGroup::SECP256R1 => inputs.p256_secret.is_some(),
                NamedGroup::SECP384R1 => inputs.p384_secret.is_some(),
                NamedGroup(0x0019 | 0x0100..=0x0104) => extra.has(g.0),
                _ => return Err(Error::Unsupported("key share group")),
            };
            if !have {
                return Err(Error::Invalid("key share group without a secret"));
            }
            if !cfg.supported_groups.contains(&g.0) {
                return Err(Error::Invalid("key share group not in supported_groups"));
            }
            if cfg.key_share_groups[..i].contains(g) {
                return Err(Error::Invalid("duplicate key share group"));
            }
        }
        Self::check_offered_lists(cfg)?;
        let sid = inputs.legacy_session_id.len();
        // A combined ClientHello may carry the id of a cached TLS 1.2 session (any length up to 32) so that a TLS 1.2
        // server can resume it; a TLS 1.3 server just echoes it.
        let id_ok = if legacy.cipher_suites.is_empty() {
            sid == if cfg.compatibility_mode { 32 } else { 0 }
        } else {
            sid <= 32
        };
        if !id_ok {
            return Err(Error::Invalid(
                "legacy_session_id does not match compatibility mode",
            ));
        }
        let mut seen: Vec<u16> = Vec::new();
        for (i, e) in cfg.extensions.iter().enumerate() {
            let typ = match e {
                ClientExtension::ServerName => ext::SERVER_NAME,
                ClientExtension::SupportedGroups => ext::SUPPORTED_GROUPS,
                ClientExtension::KeyShare => ext::KEY_SHARE,
                ClientExtension::SupportedVersions => ext::SUPPORTED_VERSIONS,
                ClientExtension::SignatureAlgorithms => ext::SIGNATURE_ALGORITHMS,
                ClientExtension::Cookie => ext::COOKIE,
                ClientExtension::PostHandshakeAuth => ext::POST_HANDSHAKE_AUTH,
                ClientExtension::PskKeyExchangeModes(m) => {
                    if m.is_empty() || m.len() > 255 {
                        return Err(Error::Invalid("psk_key_exchange_modes length"));
                    }
                    ext::PSK_KEY_EXCHANGE_MODES
                }
                ClientExtension::EarlyData => ext::EARLY_DATA,
                ClientExtension::PaddingAfterRetry(_) => {
                    if i + 1 != cfg.extensions.len() {
                        return Err(Error::Invalid("padding must be the last extension"));
                    }
                    ext::PADDING
                }
                ClientExtension::Raw { typ, .. } => *typ,
            };
            if matches!(e, ClientExtension::Raw { .. })
                && matches!(
                    typ,
                    ext::PRE_SHARED_KEY | ext::EARLY_DATA | ext::POST_HANDSHAKE_AUTH
                )
            {
                return Err(Error::Unsupported(
                    "PSK and early data are offered with ResumeConfig, PskConfig and ClientExtension::EarlyData, and post-handshake auth with ClientExtension::PostHandshakeAuth, never as a raw extension",
                ));
            }
            if seen.contains(&typ) {
                return Err(Error::Invalid("duplicate extension"));
            }
            seen.push(typ);
        }
        // supported_groups and key_share go together (section 9.2); a certificate handshake needs them and
        // signature_algorithms, a PSK-only ClientHello needs only supported_versions.
        if seen.contains(&ext::SUPPORTED_GROUPS) != seen.contains(&ext::KEY_SHARE) {
            return Err(Error::Invalid("supported_groups and key_share go together"));
        }
        let must: &[u16] = if psk_only {
            &[ext::SUPPORTED_VERSIONS]
        } else {
            &[
                ext::SUPPORTED_VERSIONS,
                ext::SUPPORTED_GROUPS,
                ext::KEY_SHARE,
                ext::SIGNATURE_ALGORITHMS,
            ]
        };
        for m in must {
            if !seen.contains(m) {
                return Err(Error::Invalid(
                    "a mandatory extension is missing from the list",
                ));
            }
        }
        if cfg
            .server_name
            .as_ref()
            .is_some_and(|n| n.is_empty() || n.len() > 0xffff)
        {
            return Err(Error::Invalid("server name length"));
        }
        Ok(())
    }

    /// Encodes one entry of the extension list: its type and its `extension_data`, or `None` when the entry is
    /// absent from this ClientHello. `so_far` is the number of octets the ClientHello has before this extension.
    #[allow(clippy::too_many_lines)]
    fn encode_extension(
        &self,
        e: &ClientExtension,
        so_far: usize,
        shares: &mut Vec<u16>,
    ) -> Result<Option<(u16, Writer)>> {
        let cfg = &self.cfg;
        let retry = self.retry.as_ref();
        let typ: u16;
        let mut data = Writer::new();
        match e {
            ClientExtension::ServerName => {
                let Some(name) = &cfg.server_name else {
                    return Ok(None);
                };
                typ = ext::SERVER_NAME;
                data.vec16(|l| {
                    l.u8(0);
                    l.vec16(|n| {
                        n.bytes(name.as_bytes());
                        Ok(())
                    })
                })?;
            }
            ClientExtension::SupportedGroups => {
                typ = ext::SUPPORTED_GROUPS;
                data.vec16(|l| {
                    for g in &cfg.supported_groups {
                        l.u16(*g);
                    }
                    Ok(())
                })?;
            }
            ClientExtension::KeyShare => {
                typ = ext::KEY_SHARE;
                let groups: Vec<u16> = match retry.and_then(|r| r.group) {
                    Some(g) => alloc::vec![g],
                    None => cfg.key_share_groups.iter().map(|g| g.0).collect(),
                };
                data.vec16(|l| {
                    for g in &groups {
                        let (_, k) = self
                            .ephemerals
                            .iter()
                            .find(|(id, _)| id == g)
                            .ok_or(Error::Invalid("no secret for the key share group"))?;
                        l.u16(*g);
                        l.vec16(|x| {
                            x.bytes(&k.public());
                            Ok(())
                        })?;
                        shares.push(*g);
                    }
                    Ok(())
                })?;
            }
            ClientExtension::SupportedVersions => {
                typ = ext::SUPPORTED_VERSIONS;
                data.vec8(|l| {
                    l.u16(0x0304);
                    if !self.legacy.cipher_suites.is_empty() {
                        l.u16(0x0303);
                        for v in &self.legacy.older_versions {
                            l.u16(*v);
                        }
                    }
                    Ok(())
                })?;
            }
            ClientExtension::SignatureAlgorithms => {
                typ = ext::SIGNATURE_ALGORITHMS;
                data.vec16(|l| {
                    for s in &cfg.signature_algorithms {
                        l.u16(*s);
                    }
                    Ok(())
                })?;
            }
            ClientExtension::Cookie => {
                let Some(cookie) = retry.and_then(|r| r.cookie.as_ref()) else {
                    return Ok(None);
                };
                typ = ext::COOKIE;
                data.vec16(|l| {
                    l.bytes(cookie);
                    Ok(())
                })?;
            }
            ClientExtension::PostHandshakeAuth => {
                typ = ext::POST_HANDSHAKE_AUTH;
            }
            ClientExtension::EarlyData => {
                // Only the first ClientHello, and only when the first PSK is offered with early data (section 4.2.2:
                // a second ClientHello omits it).
                if !self.early_in_this_hello {
                    return Ok(None);
                }
                typ = ext::EARLY_DATA;
            }
            ClientExtension::PskKeyExchangeModes(modes) => {
                typ = ext::PSK_KEY_EXCHANGE_MODES;
                data.vec8(|l| {
                    l.bytes(modes);
                    Ok(())
                })?;
            }
            ClientExtension::PaddingAfterRetry(target) => {
                if retry.is_none() {
                    return Ok(None);
                }
                let have = so_far + 4;
                if *target <= have {
                    return Ok(None);
                }
                typ = ext::PADDING;
                data.bytes(&alloc::vec![0u8; *target - have]);
            }
            ClientExtension::Raw { typ: t, data: d } => {
                typ = *t;
                data.bytes(d);
            }
        }
        Ok(Some((typ, data)))
    }

    /// Builds the ClientHello for the current state: the first one, or the second after a HelloRetryRequest.
    fn build_client_hello(&mut self) -> Result<Vec<u8>> {
        // The PSKs to offer, fixed first: whether `early_data` goes in depends on whether the first PSK is among them.
        let psk = self.resume.offered_psks(self.alg)?;
        self.early_in_this_hello = self.retry.is_none()
            && psk.is_some()
            && self.resume.early_candidate().is_some()
            && self.resume.first_is_offered();
        let cfg = &self.cfg;
        let mut body = Writer::new();
        body.u16(0x0303);
        body.bytes(&self.random);
        body.vec8(|w| {
            w.bytes(&self.session_id);
            Ok(())
        })?;
        body.vec16(|w| {
            for s in &cfg.cipher_suites {
                w.u16(s.0);
            }
            for s in &self.legacy.cipher_suites {
                w.u16(*s);
            }
            Ok(())
        })?;
        body.vec8(|w| {
            w.u8(0);
            Ok(())
        })?;
        let mut offered = Vec::new();
        let mut shares = Vec::new();
        let header_len = 4 + body.len() + 2;
        let mut exts = Writer::new();
        for e in &cfg.extensions {
            let Some((typ, data)) =
                self.encode_extension(e, header_len + exts.len(), &mut shares)?
            else {
                continue;
            };
            exts.u16(typ);
            exts.vec16(|w| {
                w.bytes(data.as_slice());
                Ok(())
            })?;
            offered.push(typ);
        }
        // pre_shared_key is the last extension (RFC 9846, section 4.3.11); its binder is filled in below.
        if let Some(p) = &psk {
            exts.u16(ext::PRE_SHARED_KEY);
            exts.vec16(|w| {
                w.bytes(p.as_bytes());
                Ok(())
            })?;
            offered.push(ext::PRE_SHARED_KEY);
        }
        body.vec16(|w| {
            w.bytes(exts.as_slice());
            Ok(())
        })?;
        if self.retry.is_none() {
            self.offered = offered;
        }
        self.shares_sent = shares;
        let mut msg = frame(ht::CLIENT_HELLO, body.as_slice())?;
        if let Some(p) = psk {
            self.resume.finish_binder(&mut msg, p)?;
        }
        if self.early_in_this_hello {
            // The early secrets cover the whole first ClientHello, binders included (RFC 9846 section 7.1, RFC 8448 section 4).
            let s = self.resume.early_secrets(&msg)?;
            self.secrets.client_early_traffic =
                Some(Secret::from_slice(s.client_early_traffic_secret.as_bytes()));
            self.secrets.early_exporter =
                Some(Secret::from_slice(s.early_exporter_secret.as_bytes()));
            self.early.status = EarlyDataStatus::Offered;
            self.early.params = self.resume.early_candidate().cloned();
            self.early.hash = self.resume.first_hash().map(crate::tls13_resume::alg_of);
        }
        Ok(msg)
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

    /// The caller's authenticator, for reading back what it recorded.
    #[must_use]
    pub fn authenticator(&self) -> &A {
        &self.auth
    }

    /// Gives the authenticator back, dropping the engine (the combined client hands the connection to the TLS 1.2
    /// engine and the authenticator goes with it).
    #[must_use]
    pub fn into_authenticator(self) -> A {
        self.auth
    }

    /// The negotiated cipher suite, once the ServerHello is processed.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.suite
    }

    /// The group of the key exchange the `ServerHello` selected (its `key_share`), once it was accepted. A
    /// HelloRetryRequest does not change this: it reports the group the handshake ended with.
    #[must_use]
    pub fn named_group(&self) -> Option<NamedGroup> {
        self.group.map(NamedGroup)
    }

    /// The signature scheme of the server's `CertificateVerify`, once that message was accepted by the engine's
    /// own checks (the Authenticator then checks the signature). `None` before it, and for a resumed handshake, which
    /// has no `CertificateVerify`.
    #[must_use]
    pub fn server_signature_scheme(&self) -> Option<SignatureScheme> {
        self.server_scheme.map(SignatureScheme)
    }

    /// The secrets derived so far; see [`Secrets`].
    #[must_use]
    pub fn secrets(&self) -> &Secrets {
        &self.secrets
    }

    /// The extensions of the server's EncryptedExtensions, in order, as `(type, extension_data)`. The engine
    /// validates their type against the ClientHello but interprets none (ALPN and `record_size_limit` are the
    /// caller's).
    #[must_use]
    pub fn server_extensions(&self) -> &[(u16, Vec<u8>)] {
        &self.server_extensions
    }

    /// The application protocol the server selected in ALPN (RFC 7301 section 3.1: a `ProtocolNameList` of exactly one
    /// name in `EncryptedExtensions`), when the caller offered the extension and the server answered. `None` when the
    /// answer is missing or malformed.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        crate::tls::alpn_answer(&self.server_extensions)
    }

    /// Sets the caller's clock (milliseconds) used to stamp received tickets and to age the offered one.
    pub fn set_time_ms(&mut self, now_ms: u64) {
        self.resume.set_time_ms(now_ms);
    }

    /// True when the server accepted the offered ticket: this is a resumed handshake (and not a handshake with an
    /// external PSK, see [`Handshake::accepted_psk`]).
    #[must_use]
    pub fn is_resumed(&self) -> bool {
        self.resume.accepted() == Some(crate::resume::PskKind::Resumption)
    }

    /// The tickets received so far (only when resumption was switched on with [`ResumeConfig::store_tickets`]),
    /// oldest first; each is moved out. Put them in a [`SessionStore`](crate::resume::SessionStore).
    pub fn take_tickets(&mut self) -> Vec<crate::resume::Ticket13> {
        self.resume.take_tickets()
    }

    /// The TLS 1.3 exporter (RFC 9846, section 7.5, RFC 5705): `length` octets bound to this connection under `label`
    /// and `context`, available once the handshake is complete.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete or after a failure (the secret is gone), and the errors of
    /// [`Tls13Exporter::export`](crate::exporter::Tls13Exporter::export) for a reserved or oversize label, context or length.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>> {
        let alg = self
            .alg
            .ok_or(Error::Invalid("the handshake is not complete"))?;
        crate::tls13_resume::export(alg, self.secrets.exporter_secret(), label, context, length)
    }

    fn fail(&mut self, a: Alert) {
        if self.state != State::Failed {
            self.state = State::Failed;
            self.out.push_back(Action::Alert(a));
        }
        self.secrets = Secrets::default();
        self.ephemerals.clear();
        self.chain.clear();
        self.request = None;
        self.pha_transcript = None;
        self.pending_write = None;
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
            (State::WaitServerHello, ht::SERVER_HELLO) => self.on_server_hello(msg, body),
            (State::WaitEncryptedExtensions, ht::ENCRYPTED_EXTENSIONS) => {
                self.on_encrypted_extensions(msg, body)
            }
            (State::WaitCertificateOrRequest, ht::CERTIFICATE_REQUEST) => {
                self.on_certificate_request(msg, body)
            }
            (State::WaitCertificateOrRequest | State::WaitCertificate, ht::CERTIFICATE) => {
                self.on_certificate(msg, body)
            }
            (State::WaitCertificateVerify, ht::CERTIFICATE_VERIFY) => {
                self.on_certificate_verify(msg, body)
            }
            (State::WaitFinished, ht::FINISHED) => self.on_finished(msg, body),
            (State::Connected, ht::NEW_SESSION_TICKET) => {
                crate::tls13_msg::check_new_session_ticket(body)?;
                self.resume.on_new_session_ticket(
                    body,
                    self.secrets.resumption_secret(),
                    self.alg,
                    self.suite,
                    self.cfg.server_name.as_deref(),
                    self.alpn_protocol(),
                )
            }
            (State::Connected, ht::KEY_UPDATE) => self.on_key_update(body),
            (State::Connected, ht::CERTIFICATE_REQUEST) => {
                self.on_post_handshake_request(msg, body)
            }
            _ => Err(alert(Alert::UnexpectedMessage)),
        }
    }

    // ----- extension classification -----

    /// The rules of RFC 9846, sections 4.3 and 6.2 for an extension in a server message: an extension valid in the
    /// message must have been offered; one the table lists for other messages is `illegal_parameter`; one that is
    /// unknown is acceptable only when the caller offered it as a [`ClientExtension::Raw`].
    fn classify(&self, e: &Extension<'_>, valid_here: &[u16], without_offer: &[u16]) -> Result<()> {
        let offered = self.offered.contains(&e.typ);
        if valid_here.contains(&e.typ) {
            if offered || without_offer.contains(&e.typ) {
                Ok(())
            } else {
                Err(alert(Alert::UnsupportedExtension))
            }
        } else if ext::KNOWN.contains(&e.typ) {
            Err(alert(Alert::IllegalParameter))
        } else if offered {
            Ok(())
        } else {
            Err(alert(Alert::UnsupportedExtension))
        }
    }

    // ----- ServerHello and HelloRetryRequest -----

    fn check_hello_fields(&self, sh: &ServerHello<'_>) -> Result<()> {
        if sh.legacy_version != 0x0303 {
            return Err(alert(Alert::ProtocolVersion));
        }
        if sh.session_id_echo != self.session_id.as_slice() {
            return Err(alert(Alert::IllegalParameter));
        }
        if !self
            .cfg
            .cipher_suites
            .contains(&CipherSuite(sh.cipher_suite))
        {
            return Err(alert(Alert::IllegalParameter));
        }
        if sh.compression != 0 {
            return Err(alert(Alert::IllegalParameter));
        }
        Ok(())
    }

    fn on_server_hello(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let sh = parse_server_hello(body)?;
        let is_hrr = sh.random == HELLO_RETRY_REQUEST_RANDOM;
        // The version is determined first (RFC 9846, section 4.3.1).
        match find(&sh.extensions, ext::SUPPORTED_VERSIONS) {
            None if is_hrr => return Err(alert(Alert::MissingExtension)),
            None => {
                let tail = &sh.random[24..];
                if tail == DOWNGRADE_TLS12 || tail == DOWNGRADE_TLS11 {
                    return Err(alert(Alert::IllegalParameter));
                }
                // A server that selects TLS 1.2 or below was never offered it by this engine.
                return Err(alert(Alert::ProtocolVersion));
            }
            Some(v) => {
                if v.len() != 2 {
                    return Err(Error::Invalid("selected_version"));
                }
                if v != [0x03, 0x04] {
                    return Err(alert(Alert::IllegalParameter));
                }
            }
        }
        self.check_hello_fields(&sh)?;
        if is_hrr {
            self.on_hello_retry_request(raw, &sh)
        } else {
            self.on_real_server_hello(raw, &sh)
        }
    }

    fn on_hello_retry_request(&mut self, raw: &[u8], sh: &ServerHello<'_>) -> Result<()> {
        if self.retry.is_some() {
            return Err(alert(Alert::UnexpectedMessage));
        }
        let suite = CipherSuite(sh.cipher_suite);
        let alg = suite.hash().ok_or(alert(Alert::IllegalParameter))?;
        let mut cookie = None;
        let mut group = None;
        for e in &sh.extensions {
            self.classify(
                e,
                &[ext::SUPPORTED_VERSIONS, ext::KEY_SHARE, ext::COOKIE],
                &[ext::COOKIE],
            )?;
            match e.typ {
                ext::COOKIE => {
                    let mut r = Reader::new(e.data);
                    let c = r.vec16()?.rest();
                    r.finish()?;
                    if c.is_empty() {
                        return Err(Error::Invalid("empty cookie"));
                    }
                    cookie = Some(c.to_vec());
                }
                ext::KEY_SHARE => {
                    let mut r = Reader::new(e.data);
                    let g = r.u16()?;
                    r.finish()?;
                    if !self.cfg.supported_groups.contains(&g) || self.shares_sent.contains(&g) {
                        return Err(alert(Alert::IllegalParameter));
                    }
                    if !self.ephemerals.iter().any(|(id, _)| *id == g) {
                        return Err(alert(Alert::HandshakeFailure));
                    }
                    group = Some(g);
                }
                _ => {}
            }
        }
        if cookie.is_none() && group.is_none() {
            return Err(alert(Alert::IllegalParameter));
        }
        // RFC 9846 4.3.2: the client MUST copy the cookie into the new ClientHello, whatever the caller's extension list
        // says: a list without a `Cookie` entry gets one, before a trailing `padding` entry (which must stay last).
        if cookie.is_some()
            && !self
                .cfg
                .extensions
                .iter()
                .any(|e| matches!(e, ClientExtension::Cookie))
        {
            let at = self.cfg.extensions.len()
                - usize::from(matches!(
                    self.cfg.extensions.last(),
                    Some(ClientExtension::PaddingAfterRetry(_))
                ));
            self.cfg.extensions.insert(at, ClientExtension::Cookie);
        }
        // Transcript-Hash(ClientHello1, HelloRetryRequest, ...) with ClientHello1 replaced (section 4.1).
        let mut th = Transcript::new(alg);
        let h1 = alg.digest(&self.ch1);
        let h1_len = u8::try_from(h1.len()).map_err(|_| Error::TooLong("hash"))?;
        self.resume.set_retry_prefix(&h1, raw)?;
        self.alg = Some(alg);
        th.update(&[ht::MESSAGE_HASH, 0, 0, h1_len]);
        th.update(&h1);
        th.update(raw);
        self.ch1.clear();
        self.retry = Some(Retry {
            suite: sh.cipher_suite,
            group,
            cookie,
        });
        // Early data is not permitted after a HelloRetryRequest (section 4.2.2): the server skips what was sent. The
        // second ClientHello omits `early_data`, and the early keys go.
        if self.early.status == EarlyDataStatus::Offered {
            self.reject_early_data();
        }
        if self.cfg.compatibility_mode && !self.ccs_sent {
            self.ccs_sent = true;
            self.out.push_back(Action::SendChangeCipherSpec);
        }
        let ch2 = self.build_client_hello()?;
        th.update(&ch2);
        self.suite = Some(suite);
        self.alg = Some(alg);
        self.transcript = Some(th);
        self.out.push_back(Action::SendHandshake {
            level: Level::Initial,
            message: ch2,
        });
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn on_real_server_hello(&mut self, raw: &[u8], sh: &ServerHello<'_>) -> Result<()> {
        let suite = CipherSuite(sh.cipher_suite);
        if self
            .retry
            .as_ref()
            .is_some_and(|r| r.suite != sh.cipher_suite)
        {
            return Err(alert(Alert::IllegalParameter));
        }
        let alg = suite.hash().ok_or(alert(Alert::IllegalParameter))?;
        let mut share = None;
        let mut selected = None;
        for e in &sh.extensions {
            self.classify(
                e,
                &[ext::SUPPORTED_VERSIONS, ext::KEY_SHARE, ext::PRE_SHARED_KEY],
                &[],
            )?;
            if e.typ == ext::PRE_SHARED_KEY {
                let mut r = Reader::new(e.data);
                selected = Some(r.u16()?);
                r.finish()?;
            }
            if e.typ == ext::KEY_SHARE {
                let mut r = Reader::new(e.data);
                let g = r.u16()?;
                let kx = r.vec16()?.rest();
                r.finish()?;
                share = Some((g, kx));
            }
        }
        let modes: Vec<u8> = self
            .cfg
            .extensions
            .iter()
            .find_map(|e| match e {
                ClientExtension::PskKeyExchangeModes(m) => Some(m.clone()),
                _ => None,
            })
            .unwrap_or_default();
        let psk = self
            .resume
            .on_server_hello(selected, alg, share.is_some(), &modes)?;
        // The (EC)DHE secret, or none for psk_ke (a PSK was selected and the server sent no key_share, section 4.3.9).
        let shared = match (share, psk.is_some()) {
            (Some((group, kx)), _) => {
                if !self.shares_sent.contains(&group) {
                    return Err(alert(Alert::IllegalParameter));
                }
                if self
                    .retry
                    .as_ref()
                    .and_then(|r| r.group)
                    .is_some_and(|g| g != group)
                {
                    return Err(alert(Alert::IllegalParameter));
                }
                let (_, eph) = self
                    .ephemerals
                    .iter()
                    .find(|(id, _)| *id == group)
                    .ok_or(alert(Alert::IllegalParameter))?;
                self.group = Some(group);
                Some(eph.agree(kx)?)
            }
            (None, true) => None,
            (None, false) => return Err(alert(Alert::MissingExtension)),
        };
        self.psk_index = psk.as_ref().map(|u| u.index);
        self.server_suite = Some(suite.0);
        // The transcript: ClientHello (and the message_hash form after a retry) is already or still held.
        let th = if let Some(mut th) = self.transcript.take() {
            th.update(raw);
            th
        } else {
            let mut th = Transcript::new(alg);
            th.update(&self.ch1);
            th.update(raw);
            th
        };
        self.ch1.clear();
        self.suite = Some(suite);
        self.alg = Some(alg);
        // Key schedule (RFC 9846, section 7.1).
        let zeros = Secret::zeros(alg.len());
        // The Early Secret is HKDF-Extract(0, PSK) when the server accepted a PSK (section 7.1).
        let early = alg.extract(
            &[],
            psk.as_ref().map_or(zeros.as_bytes(), |t| t.psk.as_bytes()),
        );
        drop(psk);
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
        let read = Self::keys(alg, suite, &s_hs)?;
        let write = Self::keys(alg, suite, &c_hs)?;
        self.secrets.early = Some(early);
        self.secrets.handshake = Some(handshake);
        self.secrets.master = Some(master);
        self.secrets.client_handshake_traffic = Some(c_hs);
        self.secrets.server_handshake_traffic = Some(s_hs);
        self.transcript = Some(th);
        self.ephemerals.clear();
        self.out.push_back(Action::SetReadKeys {
            level: Level::Handshake,
            keys: read,
        });
        if self.early.status == EarlyDataStatus::Offered {
            // The early write keys stay until the server's answer is known (EncryptedExtensions): the application may
            // still be sending early data, and an accepted attempt ends with EndOfEarlyData under them (section 4.6).
            self.pending_write = Some(write);
        } else {
            self.out.push_back(Action::SetWriteKeys {
                level: Level::Handshake,
                keys: write,
            });
        }
        self.state = State::WaitEncryptedExtensions;
        Ok(())
    }

    /// The early data attempt failed (a HelloRetryRequest, or no `early_data` in EncryptedExtensions): forget the
    /// early secrets and tell the record adapter to stop using the early keys (RFC 9846 section 4.3.10: the server
    /// "will generally not have the 0-RTT record protection keys"; the data is not resent by the engine).
    fn reject_early_data(&mut self) {
        self.early.status = EarlyDataStatus::Rejected;
        self.secrets.client_early_traffic = None;
        self.secrets.early_exporter = None;
        self.out.push_back(Action::DiscardEarlyKeys);
    }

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

    // ----- the server's flight -----

    fn transcript_mut(&mut self) -> Result<&mut Transcript> {
        self.transcript
            .as_mut()
            .ok_or(Error::Invalid("no transcript"))
    }

    fn on_encrypted_extensions(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let mut r = Reader::new(body);
        let exts = parse_extensions(&mut r)?;
        r.finish()?;
        let mut kept = Vec::new();
        let mut early_ext: Option<&[u8]> = None;
        for e in &exts {
            // `early_data` is valid in this message, but only when this client offered it (section 4.3.10); the
            // classification refuses it otherwise as an extension that was not first offered.
            self.classify(e, ext::IN_ENCRYPTED_EXTENSIONS, &[])?;
            if e.typ == ext::EARLY_DATA {
                early_ext = Some(e.data);
            }
            kept.push((e.typ, e.data.to_vec()));
        }
        self.server_extensions = kept;
        if let Some(data) = early_ext {
            // EarlyDataIndication is `Empty` in EncryptedExtensions (section 4.3.10).
            if !data.is_empty() {
                return Err(Error::Invalid(
                    "early_data in EncryptedExtensions is not empty",
                ));
            }
            self.accept_early_data()?;
        } else if self.early.status == EarlyDataStatus::Offered {
            self.reject_early_data();
            if let Some(keys) = self.pending_write.take() {
                self.out.push_back(Action::SetWriteKeys {
                    level: Level::Handshake,
                    keys,
                });
            }
        }
        self.transcript_mut()?.update(raw);
        // A resumed handshake has no Certificate or CertificateVerify (section 2.2).
        self.state = if self.resume.resumed() {
            State::WaitFinished
        } else {
            State::WaitCertificateOrRequest
        };
        Ok(())
    }

    /// The server answered `early_data` in EncryptedExtensions. The client checks what it can of the rules the server
    /// had to follow (RFC 9846 sections 4.3.10 and 4.3.11): the first PSK was selected, the cipher suite and the ALPN
    /// protocol are those of the PSK. Any other outcome is `illegal_parameter`: the data was already sent under keys
    /// the server cannot have a right to use.
    fn accept_early_data(&mut self) -> Result<()> {
        let bad = alert(Alert::IllegalParameter);
        let params = self.early.params.as_ref().ok_or(bad)?;
        if self.early.status != EarlyDataStatus::Offered
            || self.psk_index != Some(0)
            || self.server_suite != Some(params.suite)
            || self.alpn_protocol() != params.alpn
        {
            return Err(bad);
        }
        self.early.status = EarlyDataStatus::Accepted;
        Ok(())
    }

    /// Decodes a CertificateRequest (RFC 9846 section 4.4.2) and picks the credential that answers it.
    ///
    /// The `signature_algorithms` extension must be there (`missing_extension`), an extension the table lists for
    /// other messages only is `illegal_parameter`, and an extension this client does not interpret is ignored
    /// (`oid_filters`, `signature_algorithms_cert`, `compress_certificate` and the rest; the credential's chain is the
    /// caller's choice, so the filters are the caller's to apply when it builds its credentials).
    fn read_request(&self, body: &[u8]) -> Result<Request> {
        let (ctx, exts) = parse_certificate_request(body)?;
        for e in &exts {
            if !ext::IN_CERTIFICATE_REQUEST.contains(&e.typ) && ext::KNOWN.contains(&e.typ) {
                return Err(alert(Alert::IllegalParameter));
            }
        }
        let Some(sigalgs) = find(&exts, ext::SIGNATURE_ALGORITHMS) else {
            return Err(alert(Alert::MissingExtension));
        };
        let mut r = Reader::new(sigalgs);
        let mut list = r.vec16()?;
        r.finish()?;
        if list.is_empty() || list.remaining() % 2 != 0 {
            return Err(Error::Invalid("signature_algorithms in CertificateRequest"));
        }
        let mut signature_algorithms = Vec::new();
        while !list.is_empty() {
            signature_algorithms.push(list.u16()?);
        }
        // 4.3.4: `DistinguishedName authorities<3..2^16-1>`, each name `<1..2^16-1>`.
        let mut authorities = Vec::new();
        if let Some(cas) = find(&exts, ext::CERTIFICATE_AUTHORITIES) {
            let mut r = Reader::new(cas);
            let mut list = r.vec16()?;
            r.finish()?;
            if list.remaining() < 3 {
                return Err(Error::Invalid("certificate_authorities"));
            }
            while !list.is_empty() {
                let name = list.vec16()?.rest();
                if name.is_empty() {
                    return Err(Error::Invalid("empty DistinguishedName"));
                }
                authorities.push(name.to_vec());
            }
        }
        let cas: Vec<&[u8]> = authorities.iter().map(Vec::as_slice).collect();
        // Vendored patch (tbls): a client key may also sign with ML-DSA-44/65/87 (0x0904-0x0906, Go 1.27
        // crypto/tls; the signer makes the signature, so the engine only passes the scheme through).
        let chosen = select_credential(&self.credentials, &signature_algorithms, &cas, |s| {
            valid_in_certificate_verify(s.0) || matches!(s.0, 0x0904..=0x0906)
        });
        if chosen.is_none() {
            if let CertificateRequestPolicy::Abort(a) = self.cfg.certificate_request {
                return Err(alert(a));
            }
        }
        Ok(Request {
            context: ctx.to_vec(),
            wants_ocsp: find(&exts, ext::STATUS_REQUEST).is_some(),
            chosen,
        })
    }

    fn on_certificate_request(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let request = self.read_request(body)?;
        self.request = Some(request);
        self.transcript_mut()?.update(raw);
        self.state = State::WaitCertificate;
        Ok(())
    }

    /// The Certificate and, for a credential, CertificateVerify that answer `request`, added to `th` (RFC 9846
    /// sections 4.5.1 and 4.5.2). `th` holds the Handshake Context of Table 2 of section 4.5 on entry.
    fn client_auth_messages(
        &mut self,
        request: &Request,
        th: &mut Transcript,
    ) -> Result<Vec<Vec<u8>>> {
        let internal = alert(Alert::InternalError);
        let mut cert = Writer::new();
        cert.vec8(|c| {
            c.bytes(&request.context);
            Ok(())
        })?;
        let ocsp = request
            .chosen
            .filter(|_| request.wants_ocsp)
            .and_then(|(i, _)| self.credentials[i].ocsp_response.as_deref());
        let chain: &[Vec<u8>] = request
            .chosen
            .map_or(&[][..], |(i, _)| self.credentials[i].chain.as_slice());
        cert.vec24(|list| {
            for (n, c) in chain.iter().enumerate() {
                list.vec24(|w| {
                    w.bytes(c);
                    Ok(())
                })?;
                list.vec16(|w| {
                    // 4.5.1.1: the body of the client's `status_request` is a CertificateStatus (RFC 6066
                    // section 8: status_type ocsp(1) and an `OCSPResponse<1..2^24-1>`).
                    if let (0, Some(resp)) = (n, ocsp) {
                        w.u16(ext::STATUS_REQUEST);
                        w.vec16(|s| {
                            s.u8(1);
                            s.vec24(|o| {
                                o.bytes(resp);
                                Ok(())
                            })
                        })?;
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        let cert = frame(ht::CERTIFICATE, cert.as_slice())?;
        th.update(&cert);
        let mut out = alloc::vec![cert];
        let Some((i, scheme)) = request.chosen else {
            return Ok(out);
        };
        // 4.5.2: the signature covers Transcript-Hash(Handshake Context, Certificate).
        let content = certificate_verify_content(false, &th.current());
        let signature = self.credentials[i]
            .signer
            .sign(scheme, &content)
            .map_err(|_| internal)?;
        let mut cv = Writer::new();
        cv.u16(scheme.0);
        cv.vec16(|w| {
            w.bytes(&signature);
            Ok(())
        })?;
        let cv = frame(ht::CERTIFICATE_VERIFY, cv.as_slice())?;
        th.update(&cv);
        out.push(cv);
        self.client_scheme = Some(scheme.0);
        Ok(out)
    }

    /// A CertificateRequest after the handshake (RFC 9846 section 4.7.2): `unexpected_message` unless the client
    /// offered `post_handshake_auth`; otherwise Certificate, CertificateVerify (when a credential fits) and Finished
    /// are queued together, so they go out consecutively. The Handshake Context is the transcript through the
    /// client's Finished plus this request, and the Finished key comes from the current
    /// `client_application_traffic_secret_N` (Table 2).
    fn on_post_handshake_request(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        // An external PSK is never combined with certificate-based authentication, neither in the handshake nor after
        // it (RFC 9846 section 4.4.2 and appendix F.1).
        if !self.pha || self.resume.accepted() == Some(crate::resume::PskKind::External) {
            return Err(alert(Alert::UnexpectedMessage));
        }
        let alg = self.alg.ok_or(Error::Invalid("no hash"))?;
        let request = self.read_request(body)?;
        let mut th = self
            .pha_transcript
            .clone()
            .ok_or(Error::Invalid("no transcript"))?;
        th.update(raw);
        let messages = self.client_auth_messages(&request, &mut th)?;
        let base = self
            .secrets
            .client_application_traffic
            .clone()
            .ok_or(Error::Invalid("no secret"))?;
        let verify = finished_verify_data(alg, base.as_bytes(), &th.current())?;
        let fin = frame(ht::FINISHED, &verify)?;
        for message in messages.into_iter().chain(core::iter::once(fin)) {
            self.out.push_back(Action::SendHandshake {
                level: Level::Application,
                message,
            });
        }
        Ok(())
    }

    /// Gives the engine the credentials it may answer a CertificateRequest with, in order of preference. Call it
    /// before the server's CertificateRequest arrives (right after the constructor) and, for post-handshake
    /// authentication, keep them for the life of the connection; a later call replaces the list. With none (the
    /// default) every request is answered by [`Config::certificate_request`].
    pub fn set_client_credentials(&mut self, credentials: Vec<ClientCredential>) {
        self.credentials = credentials;
    }

    /// The signature scheme of the client's most recent `CertificateVerify`, `None` while the client has sent none
    /// (an empty Certificate answers a request without one).
    #[must_use]
    pub fn client_signature_scheme(&self) -> Option<SignatureScheme> {
        self.client_scheme.map(SignatureScheme)
    }

    fn on_certificate(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let c = parse_certificate(body)?;
        if !c.context.is_empty() {
            return Err(alert(Alert::IllegalParameter));
        }
        if c.entries.is_empty() {
            return Err(alert(Alert::DecodeError));
        }
        for (_, exts) in &c.entries {
            for e in exts {
                self.classify(e, ext::IN_CERTIFICATE, &[])?;
            }
        }
        self.chain = c.entries.iter().map(|(d, _)| d.to_vec()).collect();
        self.transcript_mut()?.update(raw);
        self.state = State::WaitCertificateVerify;
        Ok(())
    }

    fn on_certificate_verify(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let (scheme, signature) = parse_certificate_verify(body)?;
        if !valid_in_certificate_verify(scheme) || !self.cfg.signature_algorithms.contains(&scheme)
        {
            return Err(alert(Alert::IllegalParameter));
        }
        self.server_scheme = Some(scheme);
        let hash = self.transcript_mut()?.current();
        let content = certificate_verify_content(true, &hash);
        let verdict = {
            let chain: Vec<&[u8]> = self.chain.iter().map(Vec::as_slice).collect();
            let a = ServerAuth {
                version: ProtocolVersion::Tls13,
                server_name: self.cfg.server_name.as_deref(),
                certificates: chain,
                scheme: SignatureScheme(scheme),
                signed_content: &content,
                signature,
            };
            self.auth.authenticate_server(&a)
        };
        match verdict {
            Verdict::Accept => {}
            Verdict::Reject(a) => return Err(alert(a)),
            Verdict::Defer => {
                // Stop here: the message joins the transcript only when the verdict is Accept.
                self.pending_cv = raw.to_vec();
                self.state = State::WaitAuthentication;
                return Ok(());
            }
        }
        self.transcript_mut()?.update(raw);
        self.state = State::WaitFinished;
        Ok(())
    }

    /// The server's certificate chain exactly as the Authenticator saw it (opaque DER, leaf first); empty before
    /// the Certificate message (a failure clears it). The crate parses none of it.
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// True while an Authenticator verdict of `Verdict::Defer` is unanswered; the engine takes no message then.
    #[must_use]
    pub fn awaiting_authentication(&self) -> bool {
        self.state == State::WaitAuthentication
    }

    /// Supplies the verdict the Authenticator deferred: `Accept` continues with the Finished, `Reject(a)` fails
    /// the connection with alert `a` (queued for sending, as for any local failure).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no verdict is pending or `verdict` is `Defer` again; `Error::Alert(a)` for a rejection.
    pub fn resolve_authentication(&mut self, verdict: Verdict) -> Result<()> {
        if self.state != State::WaitAuthentication {
            return Err(Error::Invalid("no authentication verdict is pending"));
        }
        match verdict {
            Verdict::Accept => {
                let raw = core::mem::take(&mut self.pending_cv);
                match self.transcript_mut() {
                    Ok(t) => t.update(&raw),
                    Err(e) => {
                        self.fail(Alert::InternalError);
                        return Err(e);
                    }
                }
                self.state = State::WaitFinished;
                Ok(())
            }
            Verdict::Reject(a) => {
                self.fail(a);
                Err(alert(a))
            }
            Verdict::Defer => Err(Error::Invalid("the verdict is still deferred")),
        }
    }

    /// Records that the transport ended without a `close_notify`: the connection is over, the secrets are
    /// forgotten and nothing is queued for sending (there is no peer to tell).
    pub fn transport_lost(&mut self) {
        if !self.closure.peer {
            self.state = State::Failed;
            self.secrets = Secrets::default();
            self.ephemerals.clear();
        }
    }

    fn on_finished(&mut self, raw: &[u8], body: &[u8]) -> Result<()> {
        let alg = self.alg.ok_or(Error::Invalid("no hash"))?;
        let suite = self.suite.ok_or(Error::Invalid("no suite"))?;
        if body.len() != alg.len() {
            return Err(Error::Invalid("Finished length"));
        }
        let s_hs = self
            .secrets
            .server_handshake_traffic
            .clone()
            .ok_or(Error::Invalid("no secret"))?;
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
        let expected =
            finished_verify_data(alg, s_hs.as_bytes(), &self.transcript_mut()?.current())?;
        if !ct::eq(&expected, body) {
            return Err(alert(Alert::DecryptError));
        }
        self.transcript_mut()?.update(raw);
        // Application secrets over ClientHello...server Finished.
        let hash = self.transcript_mut()?.current();
        let c_ap = alg.derive(master.as_bytes(), b"c ap traffic", &hash)?;
        let s_ap = alg.derive(master.as_bytes(), b"s ap traffic", &hash)?;
        let exporter = alg.derive(master.as_bytes(), b"exp master", &hash)?;
        let read_app = Self::keys(alg, suite, &s_ap)?;
        let write_app = Self::keys(alg, suite, &c_ap)?;
        self.out.push_back(Action::SetReadKeys {
            level: Level::Application,
            keys: read_app,
        });
        // The client's flight (RFC 9846, section 4.5.1 and appendix E.4).
        if self.cfg.compatibility_mode && !self.ccs_sent {
            self.ccs_sent = true;
            self.out.push_back(Action::SendChangeCipherSpec);
        }
        if self.early.status == EarlyDataStatus::Accepted && !self.early.ended {
            // Section 4.6: the server accepted early data, so after its Finished comes EndOfEarlyData, under the early
            // keys, and then the rest of the client's flight under the handshake keys. It is part of the transcript the
            // client Finished covers (RFC 8448 section 4).
            let eoed = frame(ht::END_OF_EARLY_DATA, &[])?;
            self.transcript_mut()?.update(&eoed);
            self.out.push_back(Action::SendHandshake {
                level: Level::Early,
                message: eoed,
            });
            self.early.ended = true;
        }
        if let Some(keys) = self.pending_write.take() {
            self.out.push_back(Action::SetWriteKeys {
                level: Level::Handshake,
                keys,
            });
        }
        if let Some(request) = self.request.take() {
            let mut th = self
                .transcript
                .take()
                .ok_or(Error::Invalid("no transcript"))?;
            let messages = self.client_auth_messages(&request, &mut th);
            self.transcript = Some(th);
            for message in messages? {
                self.out.push_back(Action::SendHandshake {
                    level: Level::Handshake,
                    message,
                });
            }
        }
        let verify = finished_verify_data(alg, c_hs.as_bytes(), &self.transcript_mut()?.current())?;
        let fin = frame(ht::FINISHED, &verify)?;
        self.transcript_mut()?.update(&fin);
        self.out.push_back(Action::SendHandshake {
            level: Level::Handshake,
            message: fin,
        });
        if self.pha {
            self.pha_transcript = self.transcript.clone();
        }
        let hash = self.transcript_mut()?.current();
        let resumption = alg.derive(master.as_bytes(), b"res master", &hash)?;
        self.out.push_back(Action::SetWriteKeys {
            level: Level::Application,
            keys: write_app,
        });
        self.secrets.client_application_traffic = Some(c_ap);
        self.secrets.server_application_traffic = Some(s_ap);
        self.secrets.exporter = Some(exporter);
        self.secrets.resumption = Some(resumption);
        // The chain is public data and stays: the caller reads it with `peer_certificates` after completion.
        self.out.push_back(Action::Complete);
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
            .server_application_traffic
            .clone()
            .ok_or(Error::Invalid("no secret"))?;
        let next = self.next_secret(&cur)?;
        let keys = Self::keys(alg, suite, &next)?;
        self.secrets.server_application_traffic = Some(next);
        self.out.push_back(Action::SetReadKeys {
            level: Level::Application,
            keys,
        });
        self.update_requested_outstanding = false;
        // Past the sending limit of RFC 9846, section 4.7.3 the request flag is ignored.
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
            .client_application_traffic
            .clone()
            .ok_or(Error::Invalid("no secret"))?;
        let next = self.next_secret(&cur)?;
        let keys = Self::keys(alg, suite, &next)?;
        // The KeyUpdate itself goes under the old keys (RFC 9846, section 4.7.3).
        self.out.push_back(Action::SendHandshake {
            level: Level::Application,
            message: frame(ht::KEY_UPDATE, &[u8::from(request)])?,
        });
        self.secrets.client_application_traffic = Some(next);
        self.write_generation += 1;
        self.out.push_back(Action::SetWriteKeys {
            level: Level::Application,
            keys,
        });
        Ok(())
    }

    /// Updates the sending keys (RFC 9846, section 4.7.3), asking the peer to do the same when `request_peer` is true.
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

    /// Records an alert received from the peer (RFC 9846, section 6).
    ///
    /// `close_notify` after the handshake ends the peer's side; `user_canceled` is ignored (section 6.1 says to keep
    /// reading until `close_notify`); every other alert, known or not, is fatal, as is `close_notify` before the
    /// handshake completes.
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
                self.secrets = Secrets::default();
                self.ephemerals.clear();
                self.chain.clear();
                Err(alert(other))
            }
        }
    }

    /// Closes the write side with `close_notify` (RFC 9846, section 6.1). Nothing else is sent afterwards.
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
