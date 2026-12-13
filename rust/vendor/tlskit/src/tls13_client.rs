//! The TLS 1.3 client over the record layer: [`Client`] wraps [`Handshake`] with `record`'s sender, receiver and
//! handshake reassembly, so that octets from the network go in with [`Client::handle_input`] and octets for the network
//! come out of [`Client::take_output`].
//!
//! The adapter is deliberately thin: it frames and deframes records (RFC 9846 section 5), reassembles handshake messages
//! and checks that none spans a key change (5.1), drops the compatibility `change_cipher_spec` (5 and appendix E.4),
//! installs the keys the engine derives, ratchets them for a KeyUpdate (4.7.3), and turns alert records into engine calls.
//! Every handshake decision is the engine's.
//!
//! # Example
//!
//! The caller supplies the randomness in [`ClientInputs`]. The values below are fixed for the example and are **not**
//! secret or random; draw every one from a secure source, once per connection.
//!
//! ```
//! use tlskit::Alert;
//! use tlskit::auth::{Authenticator, ServerAuth, Verdict};
//! use tlskit::tls13::{Client, ClientInputs, Config, Event};
//!
//! struct Refuse;
//! impl Authenticator for Refuse {
//!     fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
//!         Verdict::Reject(Alert::BadCertificate)
//!     }
//! }
//!
//! let config = Config {
//!     server_name: Some("example.test".to_owned()),
//!     ..Config::default()
//! };
//! let inputs = ClientInputs {
//!     random: [0x11; 32],
//!     legacy_session_id: Vec::new(),
//!     x25519_secret: Some([0x22; 32]),
//!     p256_secret: None,
//!     p384_secret: None,
//! };
//! let mut client = Client::new(config, inputs, Refuse).unwrap();
//!
//! // The ClientHello record is queued by `new`, as one flight.
//! let flight = client.take_flight().expect("the first flight");
//! assert_eq!(flight[0], 22);
//! assert!(client.take_output().is_empty());
//! assert!(client.poll_event().is_none());
//!
//! // Not connected yet: no application data and no exporter.
//! assert!(!client.is_connected());
//! assert!(client.send_application_data(b"early").is_err());
//! assert!(client.take_output().is_empty(), "and nothing was queued");
//! assert!(client.export_keying_material(b"EXPERIMENTAL demo", b"", 16).is_err());
//!
//! // A server alert that ends the connection is an event and an error; nothing is sent back.
//! let fatal = [21, 3, 3, 0, 2, 2, 40]; // alert record, fatal, handshake_failure
//! assert!(client.handle_input(&fatal).is_err());
//! assert!(client.is_dead());
//! assert_eq!(client.poll_event(), Some(Event::AlertReceived(Alert::HandshakeFailure)));
//! ```
#![allow(clippy::doc_markdown)]

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::auth::{Authenticator, Verdict};
use crate::error::{Alert, Error, Result};
use crate::record::{
    ContentType, HandshakeBuffer, RecordVersionPolicy, Tls13Receiver, Tls13Sender, Tls13Suite,
};
use crate::resume::SessionStore;
use crate::tls13::{
    Action, ClientInputs, Config, EarlyDataStatus, ExtraSecrets, Handshake, LegacyOffer, Level,
    PskConfig, ResumeConfig,
};

/// What the caller learns from the connection.
#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake is complete; application data may be sent.
    HandshakeComplete,
    /// Decrypted application data (never empty).
    ApplicationData(Vec<u8>),
    /// The peer sent `close_notify`: no more data will arrive (data after it is ignored).
    PeerClosed,
    /// The peer sent a fatal alert; the connection is over and nothing was sent in answer.
    AlertReceived(Alert),
    /// The Authenticator answered `Verdict::Defer`: the engine waits, sending nothing, until the caller calls
    /// `Client::resolve_authentication` or `Client::abort_with_alert`.
    AuthenticationNeeded,
    /// The transport ended (see `Client::transport_closed`) without the peer's `close_notify`: never a clean
    /// close, because the stream may have been cut short.
    TruncatedClose,
    /// A fatal alert was queued for the peer, by a local failure or by `Client::abort_with_alert`.
    AlertSent(Alert),
}

impl core::fmt::Debug for Event {
    /// Application data is plaintext: only its length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::HandshakeComplete => f.write_str("HandshakeComplete"),
            Self::ApplicationData(d) => write!(f, "ApplicationData({} octets)", d.len()),
            Self::PeerClosed => f.write_str("PeerClosed"),
            Self::AlertReceived(a) => f.debug_tuple("AlertReceived").field(a).finish(),
            Self::AuthenticationNeeded => f.write_str("AuthenticationNeeded"),
            Self::TruncatedClose => f.write_str("TruncatedClose"),
            Self::AlertSent(a) => f.debug_tuple("AlertSent").field(a).finish(),
        }
    }
}

/// How far the sending side has got (monotonic).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Start,
    HelloSent,
    ApplicationKeys,
}

/// A TLS 1.3 client connection, sans-I/O.
pub struct Client<A: Authenticator> {
    hs: Handshake<A>,
    tx: Tls13Sender,
    rx: Tls13Receiver,
    hb: HandshakeBuffer,
    input: Vec<u8>,
    output: Vec<u8>,
    /// Lengths of the flights already delimited at the front of `output` (see [`Client::take_flight`]).
    flights: VecDeque<usize>,
    events: VecDeque<Event>,
    stage: Stage,
    complete: bool,
    dead: bool,
    transport_ended: bool,
}

impl<A: Authenticator> core::fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client")
            .field("hs", &self.hs)
            .finish_non_exhaustive()
    }
}

impl<A: Authenticator> Client<A> {
    /// Starts a connection; the ClientHello record is ready in [`Client::take_output`].
    ///
    /// # Errors
    ///
    /// As [`Handshake::new`].
    pub fn new(cfg: Config, inputs: ClientInputs, auth: A) -> Result<Self> {
        Self::new_with_resumption(cfg, inputs, auth, ResumeConfig::off())
    }

    /// As [`Client::new`], with resumption on as `resume` says (off in [`Client::new`]); see
    /// [`Handshake::new_with_resumption`] and [`ResumeConfig::from_store`].
    ///
    /// # Errors
    ///
    /// As [`Handshake::new_with_resumption`].
    pub fn new_with_resumption(
        cfg: Config,
        inputs: ClientInputs,
        auth: A,
        resume: ResumeConfig,
    ) -> Result<Self> {
        Self::build_psk(
            cfg,
            inputs,
            ExtraSecrets::default(),
            auth,
            resume,
            PskConfig::default(),
            LegacyOffer::default(),
        )
    }

    /// As [`Client::new_with_resumption`], with external PSKs and early data as `psk` says; see
    /// [`Handshake::new_with_psks`]. With [`PskConfig::early_data`] and a first PSK that allows it the first flight
    /// carries `early_data` and [`Client::send_early_data`] may be called at once.
    ///
    /// # Errors
    ///
    /// As [`Handshake::new_with_psks`].
    pub fn new_with_psks(
        cfg: Config,
        inputs: ClientInputs,
        auth: A,
        resume: ResumeConfig,
        psk: PskConfig,
    ) -> Result<Self> {
        Self::build_psk(
            cfg,
            inputs,
            ExtraSecrets::default(),
            auth,
            resume,
            psk,
            LegacyOffer::default(),
        )
    }

    /// As [`Client::new`] with secrets for secp521r1 or the finite-field groups; see [`Handshake::new_with_groups`].
    ///
    /// # Errors
    ///
    /// As [`Handshake::new_with_groups`].
    pub fn new_with_groups(
        cfg: Config,
        inputs: ClientInputs,
        extra: ExtraSecrets,
        auth: A,
    ) -> Result<Self> {
        Self::build(
            cfg,
            inputs,
            extra,
            auth,
            ResumeConfig::off(),
            LegacyOffer::default(),
        )
    }

    /// As [`Client::new`] for a client that also offers TLS 1.2; see [`LegacyOffer`].
    ///
    /// # Errors
    ///
    /// As [`Handshake::new_combined`].
    pub fn new_combined(
        cfg: Config,
        inputs: ClientInputs,
        auth: A,
        legacy: LegacyOffer,
    ) -> Result<Self> {
        Self::build(
            cfg,
            inputs,
            ExtraSecrets::default(),
            auth,
            ResumeConfig::off(),
            legacy,
        )
    }

    /// As [`Client::new_combined`], with resumption on as `resume` says; see [`Client::new_with_resumption`].
    ///
    /// # Errors
    ///
    /// As [`Handshake::new_combined`] and [`Handshake::new_with_resumption`].
    pub fn new_combined_resuming(
        cfg: Config,
        inputs: ClientInputs,
        auth: A,
        legacy: LegacyOffer,
        resume: ResumeConfig,
    ) -> Result<Self> {
        Self::build(cfg, inputs, ExtraSecrets::default(), auth, resume, legacy)
    }

    /// As [`Client::new_combined_resuming`] with secrets for secp521r1 or the finite-field groups.
    ///
    /// # Errors
    ///
    /// As [`Client::new_combined_resuming`].
    pub fn new_combined_resuming_with_groups(
        cfg: Config,
        inputs: ClientInputs,
        extra: ExtraSecrets,
        auth: A,
        legacy: LegacyOffer,
        resume: ResumeConfig,
    ) -> Result<Self> {
        Self::build(cfg, inputs, extra, auth, resume, legacy)
    }

    fn build(
        cfg: Config,
        inputs: ClientInputs,
        extra: ExtraSecrets,
        auth: A,
        resume: ResumeConfig,
        legacy: LegacyOffer,
    ) -> Result<Self> {
        Self::build_psk(
            cfg,
            inputs,
            extra,
            auth,
            resume,
            PskConfig::default(),
            legacy,
        )
    }

    fn build_psk(
        cfg: Config,
        inputs: ClientInputs,
        extra: ExtraSecrets,
        auth: A,
        resume: ResumeConfig,
        psk: PskConfig,
        legacy: LegacyOffer,
    ) -> Result<Self> {
        let legacy_peer = !legacy.cipher_suites.is_empty();
        let hs = Handshake::new_psk_full(cfg, inputs, extra, auth, resume, psk, legacy)?;
        let mut tx = Tls13Sender::new();
        tx.set_plaintext_version(0x0301);
        let mut rx = Tls13Receiver::new();
        rx.set_legacy_peer_possible(legacy_peer);
        let mut c = Self {
            hs,
            tx,
            rx,
            hb: HandshakeBuffer::new(),
            input: Vec::new(),
            output: Vec::new(),
            flights: VecDeque::new(),
            events: VecDeque::new(),
            stage: Stage::Start,
            complete: false,
            dead: false,
            transport_ended: false,
        };
        c.pump()?;
        c.end_flight();
        Ok(c)
    }

    /// Gives the engine the credentials a CertificateRequest may be answered with; see
    /// [`Handshake::set_client_credentials`].
    pub fn set_client_credentials(&mut self, credentials: Vec<crate::auth::ClientCredential>) {
        self.hs.set_client_credentials(credentials);
    }

    /// Chooses how the record version field of what the server sends is checked (default
    /// [`RecordVersionPolicy::Strict`]: exactly `0x0303` on every record, RFC 9846 sections 5.1 and 5.2; see
    /// `docs/notes/record-version.md`). Call it before feeding input.
    pub fn set_record_version_policy(&mut self, policy: RecordVersionPolicy) {
        self.rx.set_version_policy(policy);
    }

    /// The engine, for its secrets, the negotiated suite, the authenticator and the server's extensions.
    #[must_use]
    pub fn handshake(&self) -> &Handshake<A> {
        &self.hs
    }

    /// True when the server accepted the offered ticket (a resumed handshake).
    #[must_use]
    pub fn is_resumed(&self) -> bool {
        self.hs.is_resumed()
    }

    /// The negotiated cipher suite, once the `ServerHello` has been accepted.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<crate::tls13::CipherSuite> {
        self.hs.cipher_suite()
    }

    /// The group of the key exchange the server selected; see [`Handshake::named_group`].
    #[must_use]
    pub fn named_group(&self) -> Option<crate::tls13::NamedGroup> {
        self.hs.named_group()
    }

    /// The signature scheme of the server's `CertificateVerify`; see [`Handshake::server_signature_scheme`].
    #[must_use]
    pub fn server_signature_scheme(&self) -> Option<crate::auth::SignatureScheme> {
        self.hs.server_signature_scheme()
    }

    /// The application protocol the server selected in ALPN, when the caller offered the extension (as a
    /// [`crate::tls13::ClientExtension::Raw`] entry) and the server answered a single name; see [`Handshake::alpn_protocol`].
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        self.hs.alpn_protocol()
    }

    /// Updates the sending keys (RFC 9846 section 4.7.3) and, when `request_peer` is true, asks the server to update
    /// its own. The `KeyUpdate` goes out under the old keys, everything after it under the new. The server's answer to
    /// a request arrives through [`Client::handle_input`]; the receiving keys then change by themselves.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete, after the connection ended or closed its sending side, when
    /// a request is already outstanding and another is asked for, or past 2^48 updates.
    pub fn key_update(&mut self, request_peer: bool) -> Result<()> {
        if !self.is_connected() {
            return Err(Error::Invalid("connection not open"));
        }
        self.hs.key_update(request_peer)?;
        self.pump()?;
        self.end_flight();
        Ok(())
    }

    /// Moves the tickets received so far into `store`, stamped with the clock the caller last supplied
    /// ([`Client::handle_input_at`]); returns how many were stored. The engine keeps them only when resumption was
    /// switched on ([`ResumeConfig::store_tickets`]).
    pub fn store_tickets(&mut self, store: &mut dyn SessionStore, now_ms: u64) -> usize {
        let tickets = self.hs.take_tickets();
        let n = tickets.len();
        for t in tickets {
            store.insert(t, now_ms);
        }
        n
    }

    /// The TLS 1.3 exporter (RFC 9846 section 7.5) after the handshake is complete; see
    /// [`Handshake::export_keying_material`].
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before completion or after a failure; the exporter's own limits otherwise.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>> {
        self.hs.export_keying_material(label, context, length)
    }

    /// As [`Client::handle_input`], telling the engine the time first: a `NewSessionTicket` in `data` is stamped with
    /// `now_ms`, which is when its age starts.
    ///
    /// # Errors
    ///
    /// As [`Client::handle_input`].
    pub fn handle_input_at(&mut self, data: &[u8], now_ms: u64) -> Result<()> {
        self.hs.set_time_ms(now_ms);
        self.handle_input(data)
    }

    /// Gives the authenticator back, dropping the connection (see [`Handshake::into_authenticator`]).
    #[must_use]
    pub fn into_authenticator(self) -> A {
        self.hs.into_authenticator()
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

    /// The octets to send to the peer since the last call: every flight queued so far, concatenated.
    pub fn take_output(&mut self) -> Vec<u8> {
        self.flights.clear();
        core::mem::take(&mut self.output)
    }

    /// The oldest queued flight as one contiguous buffer, or `None` when nothing is queued.
    ///
    /// A flight is what one call ([`Client::new`], [`Client::handle_input`], [`Client::send_application_data`] or
    /// [`Client::close`]) queued. The client's last handshake flight (the compatibility `ChangeCipherSpec` when
    /// enabled, then `Finished`) is one buffer. [`Client::take_output`] still returns everything queued.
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

    /// The next event, or `None`.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Consumes octets from the network (any amount, any split).
    ///
    /// # Errors
    ///
    /// `Error::Alert(a)`: the connection is over. For a locally detected error the alert record is already in
    /// [`Client::take_output`]; for an alert received from the peer ([`Event::AlertReceived`]) nothing is sent.
    pub fn handle_input(&mut self, data: &[u8]) -> Result<()> {
        let r = self.handle_input_inner(data);
        self.end_flight();
        r
    }

    fn handle_input_inner(&mut self, data: &[u8]) -> Result<()> {
        if self.dead {
            return Err(Error::Alert(Alert::UnexpectedMessage));
        }
        self.input.extend_from_slice(data);
        let r = self.process();
        match r {
            Ok(()) | Err(Error::Truncated) => Ok(()),
            Err(Error::Alert(a)) => {
                self.input.clear();
                Err(Error::Alert(a))
            }
            Err(e) => {
                // Anything else the record layer or a codec reports is a protocol failure of ours to signal.
                self.abort(Alert::InternalError)?;
                Err(e)
            }
        }
    }

    fn process(&mut self) -> Result<()> {
        loop {
            if self.dead || self.hs.peer_closed() {
                // Data after a closure alert is ignored (RFC 9846, section 6.1).
                self.input.clear();
                return Ok(());
            }
            if self.hs.awaiting_authentication() {
                // Records wait in `input` until the verdict arrives; nothing more is parsed or sent.
                return Ok(());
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

    fn on_handshake(&mut self, fragment: &[u8]) -> Result<()> {
        if let Err(e) = self.hb.push(fragment) {
            let a = match e {
                Error::Alert(a) => a,
                _ => Alert::DecodeError,
            };
            self.abort(a)?;
            return Err(Error::Alert(a));
        }
        self.drain_messages()
    }

    /// Feeds the buffered handshake messages to the engine, stopping when a verdict is pending.
    fn drain_messages(&mut self) -> Result<()> {
        loop {
            if self.hs.awaiting_authentication() {
                return Ok(());
            }
            let m = match self.hb.next_message() {
                Ok(Some(m)) => m,
                Ok(None) => return Ok(()),
                Err(_) => {
                    self.abort(Alert::DecodeError)?;
                    return Err(Error::Alert(Alert::DecodeError));
                }
            };
            let r = self.hs.handle_message(&m.encoded);
            self.pump()?;
            if r.is_ok() && self.hs.awaiting_authentication() {
                self.events.push_back(Event::AuthenticationNeeded);
            }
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
        // level, description: exactly one alert per record (RFC 9846, section 5.1).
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
                Action::SendHandshake { message, .. } => {
                    self.tx
                        .write(ContentType::Handshake, &message, &mut self.output)?;
                    if self.stage == Stage::Start {
                        self.stage = Stage::HelloSent;
                        // Only the very first record may carry 0x0301; the second ClientHello says 0x0303.
                        self.tx.set_plaintext_version(0x0303);
                        self.rx.set_compat_ccs_allowed(true);
                    }
                }
                Action::SendChangeCipherSpec => {
                    self.tx.write_compat_change_cipher_spec(&mut self.output);
                }
                Action::DiscardEarlyKeys => {
                    // The early data was rejected: what follows is the second ClientHello in plaintext, or records
                    // under the handshake keys that the next action installs (RFC 9846 section 4.3.10).
                    self.tx = Tls13Sender::new();
                    self.tx.set_plaintext_version(0x0303);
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
                    // Handshake messages may not span a key change (RFC 9846, section 5.1).
                    if self.hb.require_aligned().is_err() {
                        self.hs.abort(Alert::UnexpectedMessage);
                        self.dead = true;
                        continue;
                    }
                    let suite =
                        Tls13Suite::from_code(keys.suite.0).ok_or(Error::Unsupported("suite"))?;
                    if level == Level::Application && self.complete_read_app() {
                        self.rx.key_update()?;
                    } else {
                        self.rx.install(suite, keys.secret.as_bytes())?;
                    }
                    if level == Level::Application {
                        self.rx.set_compat_ccs_allowed(false);
                    }
                }
                Action::Complete => {
                    // A failure earlier in this call (for example a partial message at the final key change) wins.
                    if !self.dead {
                        self.complete = true;
                        self.events.push_back(Event::HandshakeComplete);
                    }
                }
                Action::Alert(a) => {
                    let level = u8::from(!a.is_closure()) + 1;
                    self.tx
                        .write(ContentType::Alert, &[level, a.to_u8()], &mut self.output)?;
                    if !a.is_closure() {
                        self.dead = true;
                        self.events.push_back(Event::AlertSent(a));
                    }
                }
            }
        }
        Ok(())
    }

    fn complete_read_app(&mut self) -> bool {
        // The first Application read install happens before Complete; later ones are KeyUpdates.
        self.complete
    }

    /// Sends application data. A write of at most [`crate::record::MAX_PLAINTEXT_LEN`] (2^14) octets is exactly
    /// one record: no padding, no splitting, no coalescing with an earlier write. A longer write is cut into
    /// records of that size, the last one shorter. An empty write queues nothing (RFC 9846 section 5.1 only
    /// permits zero-length application data records). The one exception to "one record" is the `KeyUpdate`
    /// record sent first when the record layer asks for one (near the key usage limit). Each call is one flight
    /// for [`Client::take_flight`].
    ///
    /// # Errors
    ///
    /// `Error::Invalid` before the handshake is complete or after the connection ended or was closed.
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        if !self.is_connected() {
            return Err(Error::Invalid("connection not open"));
        }
        if data.is_empty() {
            return Ok(());
        }
        if self.tx.needs_key_update() {
            self.hs.key_update(false)?;
            self.pump()?;
        }
        let r = self
            .tx
            .write(ContentType::ApplicationData, data, &mut self.output);
        self.end_flight();
        r
    }

    /// Sends application data as 0-RTT early data (RFC 9846 sections 2.3 and 4.3.10), protected under the
    /// `client_early_traffic_secret` keys, in the first flight and until the server's Finished arrives. The octets
    /// count against the `max_early_data_size` of the PSK; one call is one record for at most 2^14 octets (longer
    /// data is cut into records), like [`Client::send_application_data`].
    ///
    /// **Replay.** Early data has no replay protection of its own: a server may process it more than once, and an
    /// attacker can replay it (section 8, appendix F.5). Send only what is safe to replay. The engine never resends
    /// what the server rejected ([`Client::early_data_status`] says so): that is the application's choice.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when early data was not offered (see [`PskConfig::early_data`]), when it was rejected or
    /// `EndOfEarlyData` was sent already, when the connection is over, or when `data` would pass `max_early_data_size`
    /// (nothing is sent then).
    pub fn send_early_data(&mut self, data: &[u8]) -> Result<()> {
        if self.dead {
            return Err(Error::Invalid("connection not open"));
        }
        if data.is_empty() {
            return Ok(());
        }
        // RFC 9846 section 5.5: no KeyUpdate exists before the handshake keys, so the early keys cannot be renewed; the
        // sender stops at the key usage limit instead of passing it.
        if self.tx.needs_key_update() {
            return Err(Error::Invalid("early data key usage limit reached"));
        }
        self.hs.reserve_early_data(data.len())?;
        let r = self
            .tx
            .write(ContentType::ApplicationData, data, &mut self.output);
        self.end_flight();
        r
    }

    /// Where the early data attempt stands (RFC 9846 section 4.3.10): offered, accepted or rejected by the server.
    #[must_use]
    pub fn early_data_status(&self) -> EarlyDataStatus {
        self.hs.early_data_status()
    }

    /// The early exporter (RFC 9846 section 7.5), a separate interface from [`Client::export_keying_material`]; see
    /// [`Handshake::export_early_keying_material`].
    ///
    /// # Errors
    ///
    /// As [`Handshake::export_early_keying_material`].
    pub fn export_early_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Vec<u8>> {
        self.hs.export_early_keying_material(label, context, length)
    }

    /// The server's certificate chain exactly as the Authenticator saw it (opaque DER, leaf first), for the
    /// caller to pin, or to take the leaf's `SubjectPublicKey` from. Empty before the Certificate message.
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        self.hs.peer_certificates()
    }

    /// Answers [`Event::AuthenticationNeeded`]: `Accept` resumes the handshake with the records held back,
    /// `Reject(alert)` sends that fatal alert and ends the connection.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when no verdict is pending or `verdict` is `Defer`; `Error::Alert(alert)` for a rejection
    /// (the alert record is in [`Client::take_output`]); otherwise whatever the held-back records cause.
    pub fn resolve_authentication(&mut self, verdict: Verdict) -> Result<()> {
        if self.dead {
            return Err(Error::Invalid("connection is closed"));
        }
        match self.hs.resolve_authentication(verdict) {
            Ok(()) => {}
            Err(Error::Alert(a)) => {
                self.pump()?;
                self.dead = true;
                return Err(Error::Alert(a));
            }
            Err(e) => return Err(e),
        }
        self.drain_messages()?;
        self.handle_input(&[])
    }

    /// Ends the connection with a fatal `alert` of the caller's choosing (CredSSP reports `access_denied` and the
    /// certificate alerts this way): the alert record is queued in [`Client::take_output`], [`Event::AlertSent`] is
    /// raised, the secrets are forgotten and every further call fails.
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when the connection is already over or `alert` is a closure alert (use [`Client::close`]).
    pub fn abort_with_alert(&mut self, alert: Alert) -> Result<()> {
        if self.dead {
            return Err(Error::Invalid("connection is closed"));
        }
        if alert.is_closure() {
            return Err(Error::Invalid("a closure alert is not a fatal alert"));
        }
        self.abort(alert)
    }

    /// Tells the engine the transport ended (end of stream, reset, timeout). Unless the peer's `close_notify` was
    /// already received this raises [`Event::TruncatedClose`], once; it is never reported as a clean close. The
    /// connection is over afterwards and nothing is sent.
    pub fn transport_closed(&mut self) {
        if self.transport_ended || self.hs.peer_closed() {
            return;
        }
        self.transport_ended = true;
        self.hs.transport_lost();
        self.dead = true;
        self.input.clear();
        self.events.push_back(Event::TruncatedClose);
    }

    /// Closes the write side with `close_notify`.
    pub fn close(&mut self) {
        self.hs.close();
        let _ = self.pump();
        self.end_flight();
    }
}
