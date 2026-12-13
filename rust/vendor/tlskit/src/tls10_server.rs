//! **Deprecated protocols, opt-in only, test peer.** A TLS 1.0 and TLS 1.1 server (RFC 2246, RFC 4346), sans I/O,
//! built through the same code as the legacy client ([`crate::tls10`]) so that the client's loopback tests have a peer
//! to talk to. RFC 8996 says both versions MUST NOT be used; this server is **not hardened for internet exposure**
//! (decision D3) and exists for tests and for the one-time interop check of `docs/notes/interop.md`.
//!
//! It serves the suites of the client: `TLS_ECDHE_{RSA,ECDSA}_WITH_AES_{128,256}_CBC_SHA` and, only when
//! [`ServerConfig::allow_rsa_key_transport`] is set, `TLS_RSA_WITH_AES_{128,256}_CBC_SHA`. It speaks the lower of the
//! client's version and its own ceiling, never below its floor (a lower client gets `protocol_version`), signs the
//! `ServerKeyExchange` as RFC 2246 section 7.4.3 and RFC 4492 section 5.4 say, agrees to the extended master secret
//! (RFC 7627) and secure renegotiation signalling (RFC 5746) when the client asks, and has no resumption, no client
//! authentication, no renegotiation (a `ClientHello` after the handshake is refused with `no_renegotiation`) and no
//! compression. The random source is the caller's.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{Alert, Error, Result};
use crate::hash::Hash;
use crate::md5::Md5;
use crate::record::{ContentType, HandshakeBuffer, Received};
use crate::record_tls10::{LegacyKeys, LegacyReceiver, LegacySender};
use crate::rsa::RsaPrivateKey;
use crate::sha1::Sha1;
use crate::tls10::{
    Event, LegacyKx, LegacyVersion, RSA_AES_128_CBC_SHA, RSA_AES_256_CBC_SHA, Random,
    derive_master_secret, finished_verify_data, handshake_hash, key_block, suite_params,
};
use crate::tls10_msg::SCSV_EMPTY_RENEGOTIATION_INFO;
use crate::tls12::alert_body;
use crate::tls12_msg::{
    self as msg, CipherSuite, NamedGroup, encode_handshake, extension_type, handshake_type,
};
use crate::wire::{Reader, Writer};
use crate::{ct, ecdsa, p256, p384};

const VERIFY_DATA_LEN: usize = 12;

/// The key of a server credential.
pub enum ServerKey {
    /// An RSA key: signs the `ServerKeyExchange` of the `ECDHE_RSA` suites and decrypts the premaster secret of the
    /// RSA key transport suites.
    Rsa(RsaPrivateKey),
    /// A P-256 key: signs the `ServerKeyExchange` of the `ECDHE_ECDSA` suites (ECDSA over SHA-1, RFC 4492 section 5.4).
    EcdsaP256(p256::SecretKey),
}

impl core::fmt::Debug for ServerKey {
    /// A private key: only its kind is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Rsa(_) => "ServerKey::Rsa(..)",
            Self::EcdsaP256(_) => "ServerKey::EcdsaP256(..)",
        })
    }
}

/// A certificate chain with its key.
pub struct Credential {
    /// The chain as sent, leaf first, opaque DER. Never parsed here.
    pub chain: Vec<Vec<u8>>,
    /// The key that goes with the leaf.
    pub key: ServerKey,
}

impl core::fmt::Debug for Credential {
    /// The chain is public but the key is not: the key is never shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Credential({} certificates, {:?})",
            self.chain.len(),
            self.key
        )
    }
}

/// What the server offers.
pub struct ServerConfig {
    /// The credential.
    pub credential: Credential,
    /// The lowest version served.
    pub min_version: LegacyVersion,
    /// The highest version served.
    pub max_version: LegacyVersion,
    /// Serve the RSA key transport suites too (decision D9). Needs an RSA credential.
    pub allow_rsa_key_transport: bool,
    /// Agree to the extended master secret when the client offers it (default `true`).
    pub extended_master_secret: bool,
}

impl core::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("credential", &self.credential)
            .field("min_version", &self.min_version)
            .field("max_version", &self.max_version)
            .field("allow_rsa_key_transport", &self.allow_rsa_key_transport)
            .field("extended_master_secret", &self.extended_master_secret)
            .finish()
    }
}

impl ServerConfig {
    /// A server for `credential` serving TLS 1.0 and 1.1.
    #[must_use]
    pub fn new(credential: Credential) -> Self {
        Self {
            credential,
            min_version: LegacyVersion::Tls10,
            max_version: LegacyVersion::Tls11,
            allow_rsa_key_transport: false,
            extended_master_secret: true,
        }
    }
}

struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        ct::zeroize(&mut self.0);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    WaitClientHello,
    WaitClientKeyExchange,
    WaitChangeCipherSpec,
    WaitFinished,
    Established,
    Closed,
    Failed,
}

enum Ephemeral {
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

struct Fail(Alert, &'static str);

type Step<T> = core::result::Result<T, Fail>;

fn fail<T>(a: Alert, why: &'static str) -> Step<T> {
    Err(Fail(a, why))
}

fn dec<T>(r: Result<T>) -> Step<T> {
    r.map_err(|_| Fail(Alert::DecodeError, "malformed message"))
}

/// The sans-I/O legacy server. See the module documentation.
#[allow(
    clippy::struct_field_names,
    reason = "the field names of the RFC (server_random, server keys)"
)]
pub struct Server {
    cfg: ServerConfig,
    rng: Box<dyn Random + Send>,
    state: State,
    version: Option<LegacyVersion>,
    client_version: u16,
    client_random: [u8; 32],
    server_random: [u8; 32],
    suite: Option<(CipherSuite, LegacyKx, usize)>,
    ems: bool,
    transcript: Vec<u8>,
    ephemeral: Option<Ephemeral>,
    master: Secret,
    read_keys: Option<LegacyKeys>,
    expected_client_finished: Vec<u8>,
    server_keys: Option<LegacyKeys>,
    tx: LegacySender,
    rx: LegacyReceiver,
    reassembly: HandshakeBuffer,
    input: Vec<u8>,
    output: Vec<u8>,
    events: VecDeque<Event>,
    pending_alert: Option<Alert>,
    dead: bool,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "tls10_server::Server({:?}, secrets redacted)",
            self.state
        )
    }
}

/// A decoded `ClientHello`.
struct Hello {
    version: u16,
    random: [u8; 32],
    suites: Vec<u16>,
    groups: Vec<u16>,
    ems: bool,
    renegotiation: bool,
}

fn decode_client_hello(body: &[u8]) -> Result<Hello> {
    let mut r = Reader::new(body);
    let version = r.u16()?;
    let random: [u8; 32] = r
        .take(32)?
        .try_into()
        .map_err(|_| Error::Invalid("client random"))?;
    let sid = r.vec8()?;
    if sid.remaining() > 32 {
        return Err(Error::Invalid("session id over 32 octets"));
    }
    let mut suites_r = r.vec16()?;
    let mut suites = Vec::new();
    while !suites_r.is_empty() {
        suites.push(suites_r.u16()?);
    }
    let comp = r.vec8()?;
    if !comp.peek_rest().contains(&0) {
        return Err(Error::Invalid("no null compression offered"));
    }
    let (mut groups, mut ems, mut renegotiation) = (Vec::new(), false, false);
    if !r.is_empty() {
        let mut ext = r.vec16()?;
        r.finish()?;
        while !ext.is_empty() {
            let t = ext.u16()?;
            let d = ext.vec16()?;
            match t {
                extension_type::SUPPORTED_GROUPS => {
                    let mut dr = Reader::new(d.peek_rest());
                    let mut l = dr.vec16()?;
                    dr.finish()?;
                    while !l.is_empty() {
                        groups.push(l.u16()?);
                    }
                }
                extension_type::EXTENDED_MASTER_SECRET => ems = true,
                extension_type::RENEGOTIATION_INFO => renegotiation = true,
                _ => {}
            }
        }
    }
    Ok(Hello {
        version,
        random,
        suites,
        groups,
        ems,
        renegotiation,
    })
}

impl Server {
    /// Starts a connection; the server speaks after the `ClientHello` arrives.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the floor is above the ceiling, or RSA key transport is allowed without an RSA key.
    pub fn new(cfg: ServerConfig, rng: Box<dyn Random + Send>) -> Result<Self> {
        if cfg.min_version > cfg.max_version {
            return Err(Error::Invalid("minimum version above the maximum"));
        }
        if cfg.allow_rsa_key_transport && !matches!(cfg.credential.key, ServerKey::Rsa(_)) {
            return Err(Error::Invalid("RSA key transport needs an RSA key"));
        }
        let top = cfg.max_version;
        let rx = LegacyReceiver::new(crate::tls10::iv_mode_of(top));
        Ok(Self {
            tx: LegacySender::new(crate::tls10::iv_mode_of(top), top.wire()),
            rx,
            cfg,
            rng,
            state: State::WaitClientHello,
            version: None,
            client_version: 0,
            client_random: [0; 32],
            server_random: [0; 32],
            suite: None,
            ems: false,
            transcript: Vec::new(),
            ephemeral: None,
            master: Secret(Vec::new()),
            read_keys: None,
            expected_client_finished: Vec::new(),
            server_keys: None,
            reassembly: HandshakeBuffer::new(),
            input: Vec::new(),
            output: Vec::new(),
            events: VecDeque::new(),
            pending_alert: None,
            dead: false,
        })
    }

    /// The negotiated version.
    #[must_use]
    pub const fn version(&self) -> Option<LegacyVersion> {
        self.version
    }

    /// The negotiated suite.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.suite.map(|(s, _, _)| s)
    }

    /// Whether the extended master secret is in effect.
    #[must_use]
    pub const fn extended_master_secret(&self) -> bool {
        self.ems
    }

    /// True once the handshake is complete and until the connection ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.state == State::Established && !self.dead
    }

    /// True once the connection is over.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.dead || matches!(self.state, State::Closed | State::Failed)
    }

    /// The octets to send to the client, emptied by the call.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Consumes octets received from the client.
    ///
    /// # Errors
    ///
    /// Any protocol or record error; fatal, the alert is queued in [`Server::take_output`].
    pub fn handle_input(&mut self, data: &[u8]) -> Result<()> {
        if self.dead {
            return Err(Error::Invalid("connection is closed"));
        }
        self.input.extend_from_slice(data);
        loop {
            if matches!(self.state, State::Closed | State::Failed) {
                self.input.clear();
                return Ok(());
            }
            match self.rx.read(&self.input) {
                Err(Error::Truncated) => return Ok(()),
                Err(e) => return Err(self.fail_connection(e)),
                Ok((rec, used)) => {
                    self.input.drain(..used);
                    if let Err(e) = self.on_record(rec) {
                        return Err(self.fail_connection(e));
                    }
                }
            }
        }
    }

    /// Sends application data.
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
        self.write_record(ContentType::ApplicationData, data)
    }

    /// Queues a `close_notify` and forgets the keys.
    ///
    /// # Errors
    ///
    /// When the connection is already over.
    pub fn close(&mut self) -> Result<()> {
        if self.dead || matches!(self.state, State::Closed | State::Failed) {
            return Err(Error::Invalid("connection is closed"));
        }
        self.state = State::Closed;
        self.master = Secret(Vec::new());
        self.write_record(ContentType::Alert, &alert_body(false, Alert::CloseNotify))
    }

    fn write_record(&mut self, ct: ContentType, data: &[u8]) -> Result<()> {
        self.tx.write(
            ct,
            data,
            &mut self.output,
            &mut crate::tls12_cbc::Lent(&mut *self.rng),
        )
    }

    fn fail_connection(&mut self, e: Error) -> Error {
        if !self.dead {
            let alert = self.pending_alert.take().unwrap_or(match e {
                Error::Alert(a) => a,
                Error::TooLong(_) => Alert::RecordOverflow,
                _ => Alert::DecodeError,
            });
            self.state = State::Failed;
            self.master = Secret(Vec::new());
            let _ = self.write_record(ContentType::Alert, &alert_body(true, alert));
        }
        self.dead = true;
        self.input.clear();
        e
    }

    fn step<T>(&mut self, f: impl FnOnce(&mut Self) -> Step<T>) -> Result<T> {
        match f(self) {
            Ok(v) => Ok(v),
            Err(Fail(alert, why)) => {
                self.pending_alert = Some(alert);
                Err(Error::Invalid(why))
            }
        }
    }

    fn on_record(&mut self, rec: Received) -> Result<()> {
        self.reassembly.reject_interleaving(rec.content_type)?;
        match rec.content_type {
            ContentType::Handshake => {
                self.reassembly.push(&rec.data)?;
                while let Some(m) = self.reassembly.next_message()? {
                    self.step(|s| s.on_handshake(&m.encoded))?;
                }
                Ok(())
            }
            ContentType::ChangeCipherSpec => self.step(|s| s.on_change_cipher_spec(&rec.data)),
            ContentType::Alert => {
                let [level, d] = *rec.data else {
                    return Err(Error::Alert(Alert::DecodeError));
                };
                let alert = Alert::from_u8(d);
                if level == 1 && alert == Alert::CloseNotify {
                    let reply = self.state != State::Closed;
                    self.state = State::Closed;
                    self.master = Secret(Vec::new());
                    if reply {
                        self.write_record(
                            ContentType::Alert,
                            &alert_body(false, Alert::CloseNotify),
                        )?;
                    }
                    self.events.push_back(Event::Closed);
                    return Ok(());
                }
                if level == 1 && matches!(alert, Alert::UserCanceled | Alert::NoRenegotiation) {
                    return Ok(());
                }
                self.state = State::Failed;
                self.dead = true;
                self.events.push_back(Event::AlertReceived(alert));
                Err(Error::Alert(alert))
            }
            ContentType::ApplicationData => {
                if self.state != State::Established {
                    return Err(Error::Alert(Alert::UnexpectedMessage));
                }
                self.events.push_back(Event::ApplicationData(rec.data));
                Ok(())
            }
        }
    }

    fn on_change_cipher_spec(&mut self, body: &[u8]) -> Step<()> {
        if self.state != State::WaitChangeCipherSpec || body != [1] {
            return fail(Alert::UnexpectedMessage, "unexpected ChangeCipherSpec");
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
        match (self.state, t) {
            (State::WaitClientHello, handshake_type::CLIENT_HELLO) => {
                self.transcript.extend_from_slice(message);
                self.on_client_hello(body)
            }
            (State::WaitClientKeyExchange, handshake_type::CLIENT_KEY_EXCHANGE) => {
                self.transcript.extend_from_slice(message);
                self.on_client_key_exchange(body)
            }
            (State::WaitFinished, handshake_type::FINISHED) => {
                if body.len() != VERIFY_DATA_LEN {
                    return fail(Alert::DecodeError, "Finished length");
                }
                if !ct::eq(body, &self.expected_client_finished) {
                    return fail(Alert::DecryptError, "client Finished does not verify");
                }
                self.transcript.extend_from_slice(message);
                self.finish()
            }
            (State::Established, handshake_type::CLIENT_HELLO) => {
                let _ = self.write_record(
                    ContentType::Alert,
                    &alert_body(false, Alert::NoRenegotiation),
                );
                Ok(())
            }
            _ => fail(Alert::UnexpectedMessage, "handshake message out of order"),
        }
    }

    fn pick_suite(&self, h: &Hello) -> Option<(CipherSuite, LegacyKx, usize)> {
        let rsa = matches!(self.cfg.credential.key, ServerKey::Rsa(_));
        let mut order = vec![
            CipherSuite::ECDHE_ECDSA_AES_128_CBC_SHA,
            CipherSuite::ECDHE_RSA_AES_128_CBC_SHA,
            CipherSuite::ECDHE_ECDSA_AES_256_CBC_SHA,
            CipherSuite::ECDHE_RSA_AES_256_CBC_SHA,
        ];
        if self.cfg.allow_rsa_key_transport {
            order.push(RSA_AES_128_CBC_SHA);
            order.push(RSA_AES_256_CBC_SHA);
        }
        order.into_iter().find_map(|s| {
            let (kx, k) = suite_params(s)?;
            let fits = match kx {
                LegacyKx::EcdheEcdsa => !rsa,
                LegacyKx::EcdheRsa | LegacyKx::Rsa => rsa,
            };
            let groups_ok = kx == LegacyKx::Rsa
                || h.groups.is_empty()
                || h.groups.contains(&NamedGroup::SECP256R1.0)
                || h.groups.contains(&NamedGroup::SECP384R1.0);
            (fits && groups_ok && h.suites.contains(&s.0)).then_some((s, kx, k))
        })
    }

    fn on_client_hello(&mut self, body: &[u8]) -> Step<()> {
        let h = dec(decode_client_hello(body))?;
        // The lower of the client's version and ours (RFC 2246 section 7.4.1.3); a client below our floor is refused.
        let top = self.cfg.max_version.wire();
        let chosen = h.version.min(top);
        let Some(version) = LegacyVersion::from_wire(chosen).filter(|v| *v >= self.cfg.min_version)
        else {
            return fail(Alert::ProtocolVersion, "client version below the floor");
        };
        let Some((suite, kx, key_len)) = self.pick_suite(&h) else {
            return fail(Alert::HandshakeFailure, "no common cipher suite");
        };
        self.client_version = h.version;
        self.client_random = h.random;
        self.rng.fill(&mut self.server_random);
        self.version = Some(version);
        self.suite = Some((suite, kx, key_len));
        self.ems = h.ems && self.cfg.extended_master_secret;
        self.tx
            .negotiate(version.wire(), crate::tls10::iv_mode_of(version));
        self.rx
            .set_negotiated(version.wire(), crate::tls10::iv_mode_of(version));

        let secure_reneg = h.renegotiation || h.suites.contains(&SCSV_EMPTY_RENEGOTIATION_INFO);
        let mut w = Writer::new();
        w.u16(version.wire());
        w.bytes(&self.server_random);
        dec(w.vec8(|w| {
            let mut sid = [0u8; 32];
            self.rng.fill(&mut sid);
            w.bytes(&sid);
            Ok(())
        }))?;
        w.u16(suite.0);
        w.u8(0);
        let ecdhe = kx != LegacyKx::Rsa;
        dec(w.vec16(|w| {
            if secure_reneg {
                w.u16(extension_type::RENEGOTIATION_INFO);
                w.vec16(|w| w.vec8(|_| Ok(())))?;
            }
            if self.ems {
                w.u16(extension_type::EXTENDED_MASTER_SECRET);
                w.u16(0);
            }
            if ecdhe {
                w.u16(extension_type::EC_POINT_FORMATS);
                w.vec16(|w| {
                    w.vec8(|w| {
                        w.u8(0);
                        Ok(())
                    })
                })?;
            }
            Ok(())
        }))?;
        let sh = dec(encode_handshake(handshake_type::SERVER_HELLO, w.as_slice()))?;
        self.transcript.extend_from_slice(&sh);
        self.queue(ContentType::Handshake, &sh)?;

        let mut cw = Writer::new();
        dec(cw.vec24(|w| {
            for c in &self.cfg.credential.chain {
                w.vec24(|w| {
                    w.bytes(c);
                    Ok(())
                })?;
            }
            Ok(())
        }))?;
        let cert = dec(encode_handshake(handshake_type::CERTIFICATE, cw.as_slice()))?;
        self.transcript.extend_from_slice(&cert);
        self.queue(ContentType::Handshake, &cert)?;

        if ecdhe {
            let ske = self.server_key_exchange(&h)?;
            self.transcript.extend_from_slice(&ske);
            self.queue(ContentType::Handshake, &ske)?;
        }
        let done = dec(encode_handshake(handshake_type::SERVER_HELLO_DONE, &[]))?;
        self.transcript.extend_from_slice(&done);
        self.queue(ContentType::Handshake, &done)?;
        self.state = State::WaitClientKeyExchange;
        Ok(())
    }

    fn queue(&mut self, ct: ContentType, data: &[u8]) -> Step<()> {
        self.write_record(ct, data)
            .map_err(|_| Fail(Alert::InternalError, "record"))
    }

    fn server_key_exchange(&mut self, h: &Hello) -> Step<Vec<u8>> {
        let want_384 = h.groups.first() == Some(&NamedGroup::SECP384R1.0);
        let (group, public) =
            if want_384 || (!h.groups.is_empty() && !h.groups.contains(&NamedGroup::SECP256R1.0)) {
                let mut sk = None;
                for _ in 0..8 {
                    let mut b = [0u8; p384::SCALAR_LEN];
                    self.rng.fill(&mut b);
                    if let Ok(k) = p384::SecretKey::from_random_octets(&b) {
                        sk = Some(k);
                        break;
                    }
                }
                let Some(sk) = sk else {
                    return fail(Alert::InternalError, "random source");
                };
                let p = sk.public_key().to_sec1_uncompressed().to_vec();
                self.ephemeral = Some(Ephemeral::P384(sk));
                (NamedGroup::SECP384R1, p)
            } else {
                let mut sk = None;
                for _ in 0..8 {
                    let mut b = [0u8; p256::SCALAR_LEN];
                    self.rng.fill(&mut b);
                    if let Ok(k) = p256::SecretKey::from_random_octets(&b) {
                        sk = Some(k);
                        break;
                    }
                }
                let Some(sk) = sk else {
                    return fail(Alert::InternalError, "random source");
                };
                let p = sk.public_key().to_sec1_uncompressed().to_vec();
                self.ephemeral = Some(Ephemeral::P256(sk));
                (NamedGroup::SECP256R1, p)
            };
        let mut params = Writer::new();
        params.u8(3);
        params.u16(group.0);
        dec(params.vec8(|w| {
            w.bytes(&public);
            Ok(())
        }))?;
        let mut signed = Vec::new();
        signed.extend_from_slice(&self.client_random);
        signed.extend_from_slice(&self.server_random);
        signed.extend_from_slice(params.as_slice());
        let signature = self.sign(&signed)?;
        let mut w = Writer::new();
        w.bytes(params.as_slice());
        dec(w.vec16(|w| {
            w.bytes(&signature);
            Ok(())
        }))?;
        dec(encode_handshake(
            handshake_type::SERVER_KEY_EXCHANGE,
            w.as_slice(),
        ))
    }

    /// RSA: PKCS #1 block type 1 over `MD5 || SHA-1` (RFC 2246 section 7.4.3); ECDSA: SHA-1 (RFC 4492 section 5.4).
    fn sign(&mut self, content: &[u8]) -> Step<Vec<u8>> {
        match &self.cfg.credential.key {
            ServerKey::Rsa(k) => {
                let mut block = [0u8; 36];
                block[..16].copy_from_slice(Md5::digest(content).as_bytes());
                block[16..].copy_from_slice(Sha1::digest(content).as_bytes());
                k.sign_pkcs1_v15_raw(&block)
                    .map_err(|_| Fail(Alert::InternalError, "signing"))
            }
            ServerKey::EcdsaP256(k) => {
                let digest = Sha1::digest(content);
                for _ in 0..8 {
                    let mut nonce = [0u8; p256::SCALAR_LEN];
                    self.rng.fill(&mut nonce);
                    if let Ok(raw) = ecdsa::p256::sign_with_nonce(k, digest.as_bytes(), &nonce) {
                        return ecdsa::p256::encode_der(&raw)
                            .map_err(|_| Fail(Alert::InternalError, "signing"));
                    }
                }
                fail(Alert::InternalError, "random source")
            }
        }
    }

    fn on_client_key_exchange(&mut self, body: &[u8]) -> Step<()> {
        let (Some((suite, kx, key_len)), Some(version)) = (self.suite, self.version) else {
            return fail(Alert::InternalError, "no suite");
        };
        let mut r = Reader::new(body);
        let pms: Secret = if kx == LegacyKx::Rsa {
            let ct_bytes = dec(r.vec16())?;
            dec(r.finish())?;
            let ServerKey::Rsa(key) = &self.cfg.credential.key else {
                return fail(Alert::InternalError, "no RSA key");
            };
            // RFC 2246 section 7.4.7.1: an incorrectly formatted block is treated like a correct one, with a random
            // premaster secret; so is one whose version octets are not the client's.
            let mut fallback = Secret(vec![0u8; 48]);
            self.rng.fill(&mut fallback.0);
            let mut p = Secret(key.decrypt_pkcs1_v15_fixed(ct_bytes.peek_rest(), &fallback.0));
            if p.0.len() != 48 || p.0[..2] != self.client_version.to_be_bytes() {
                p = fallback;
            }
            p
        } else {
            let point = dec(r.vec8())?;
            dec(r.finish())?;
            let Some(eph) = self.ephemeral.take() else {
                return fail(Alert::InternalError, "no ephemeral key");
            };
            match eph {
                Ephemeral::P256(sk) => {
                    let Ok(peer) = p256::PublicKey::from_sec1_uncompressed(point.peek_rest())
                    else {
                        return fail(Alert::IllegalParameter, "invalid P-256 point");
                    };
                    let Ok(z) = p256::ecdh(&sk, &peer) else {
                        return fail(Alert::IllegalParameter, "shared point is the identity");
                    };
                    Secret(z.as_bytes().to_vec())
                }
                Ephemeral::P384(sk) => {
                    let Ok(peer) = p384::PublicKey::from_sec1_uncompressed(point.peek_rest())
                    else {
                        return fail(Alert::IllegalParameter, "invalid P-384 point");
                    };
                    let Ok(z) = p384::ecdh(&sk, &peer) else {
                        return fail(Alert::IllegalParameter, "shared point is the identity");
                    };
                    Secret(z.as_bytes().to_vec())
                }
            }
        };
        let session_hash = handshake_hash(&self.transcript);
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
        self.read_keys = Some(client_keys);
        self.server_keys = Some(server_keys);
        self.expected_client_finished =
            finished_verify_data(&master, true, &self.transcript).to_vec();
        ct::zeroize(&mut master);
        let _ = suite;
        self.state = State::WaitChangeCipherSpec;
        Ok(())
    }

    fn finish(&mut self) -> Step<()> {
        let mut master = [0u8; 48];
        if self.master.0.len() != 48 {
            return fail(Alert::InternalError, "no master secret");
        }
        master.copy_from_slice(&self.master.0);
        let verify = finished_verify_data(&master, false, &self.transcript);
        ct::zeroize(&mut master);
        let finished = dec(encode_handshake(handshake_type::FINISHED, &verify))?;
        self.queue(ContentType::ChangeCipherSpec, &[1])?;
        let Some(keys) = self.server_keys.take() else {
            return fail(Alert::InternalError, "no write keys");
        };
        if self.tx.install(&keys).is_err() {
            return fail(Alert::InternalError, "write keys");
        }
        self.queue(ContentType::Handshake, &finished)?;
        self.state = State::Established;
        self.events.push_back(Event::HandshakeComplete);
        Ok(())
    }
}
