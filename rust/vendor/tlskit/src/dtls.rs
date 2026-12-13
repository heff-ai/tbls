//! The DTLS 1.2 client handshake engine (RFC 6347), sans I/O, joining the TLS 1.2 message engine
//! ([`crate::tls12::Handshake`]) to the DTLS record layer ([`crate::record`]), the handshake fragmenter and
//! reassembler ([`crate::dtls_frag`]), the retransmission timer ([`crate::dtls_timer`]) and the cookie exchange
//! ([`crate::dtls_cookie`]).
//!
//! RFC 6347 is obsolete by status (RFC 9147 describes DTLS 1.3 only), and no current text restates DTLS 1.2, so this
//! module follows RFC 6347 as read. See `docs/notes/dtls.md`.
//!
//! # Shape
//!
//! The caller owns the socket and the clock. It passes the time (a monotonic count of milliseconds) with every call:
//!
//! - [`Client::new`] queues flight 1 (the `ClientHello`).
//! - [`Client::handle_datagram`] takes exactly one received datagram. A datagram holding invalid records (bad
//!   header, bad authentication, a replay, an epoch that is gone) is not an error: those records are discarded
//!   silently (RFC 6347 section 4.1.2.7). An `Err` means the handshake or the association failed, and the fatal
//!   alert, if one is due, is already queued.
//! - [`Client::poll_transmit`] returns one datagram at a time, each at most [`Config::pmtu`] octets, until `None`;
//!   [`Client::take_datagrams`] returns all of them as a list. Each item is whole: it holds whole records and is
//!   one transport payload. Input is the same shape: one call, one datagram, whose records are processed in order.
//! - [`Client::next_deadline`] says when [`Client::handle_timeout`] must be called; it retransmits the last flight
//!   with the back-off of [`dtls_timer`] and fails the handshake when the budget is spent.
//! - [`Client::poll_event`] yields [`Event`]s; [`Client::send_application_data`] sends one record per call.
//!
//! The `ClientHello` offers the AEAD ECDHE suites of [`crate::tls12`] only (never a stream cipher, never a CBC
//! suite, never compression), the extended master secret, `renegotiation_info`, `supported_groups`,
//! `ec_point_formats` and `signature_algorithms`, and no `supported_versions`: DTLS 1.0 and DTLS 1.3 are not offered.
//! The `ServerHello` must carry `{254, 253}`; a `HelloVerifyRequest`'s own version is ignored.
//!
//! # Message numbering and the hash
//!
//! `message_seq` runs from 0 for the first `ClientHello`; the one retransmitted with a cookie is 1 (RFC 6347 section
//! 4.2.2). Every handshake message handed to the engine is in its DTLS form with fragment offset 0 and fragment
//! length equal to the length, whatever the fragmentation on the wire, because that is what the Finished hash covers
//! (section 4.2.6); the first `ClientHello` and the `HelloVerifyRequest` are not part of it (section 4.2.1).
//!
//! # Flights and epochs
//!
//! Flight 5 is `[Certificate]`, `ClientKeyExchange`, `ChangeCipherSpec` (epoch 0), `Finished` (epoch 1). It is kept
//! as the list of record payloads with their epochs and sealed afresh at every retransmission, so a retransmission
//! has new record sequence numbers and the same `message_seq` (sections 4.1 and 4.2.2). Records of epoch 1 that
//! arrive before the server's `ChangeCipherSpec` are held (a few datagrams) and replayed once it has; application
//! data of epoch 1 that arrives before the server's `Finished` is held and delivered after it (section 4.2.4).
//!
//! # Not built here
//!
//! Resumption, renegotiation (a `HelloRequest` is answered with the `no_renegotiation` warning), the CBC suites,
//! connection ids, and the server role. Client certificates are built: [`Client::set_client_credentials`] and
//! [`Config::tls`]'s `certificate_request` policy (`docs/notes/clientauth.md`).
//!
//! # Record size back-off
//!
//! The datagram size is [`Config::pmtu`]. When retransmissions of one flight keep getting no answer, the path MTU
//! may be smaller than assumed, and RFC 6347 section 4.1.1.1 says subsequent retransmissions SHOULD back off to a
//! smaller record size, fragmenting the messages again. After [`BACKOFF_AFTER`] (2) unanswered retransmissions and
//! after every further 2, the client halves the size it packs to, never below [`Config::min_pmtu`]; the flight is
//! kept as whole messages and cut afresh each time it is sealed. A flight answered by the peer, and a retransmission
//! caused by a repeated peer flight rather than the timer, change nothing. The size stays down for the rest of the
//! handshake (the handshake is short, and the RFC gives no way up).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::auth::Authenticator;
use crate::dtls_cookie::{
    CookieExchange, DEFAULT_MAX_HELLO_VERIFY_REQUESTS, HELLO_VERIFY_REQUEST, HelloVerifyRequest,
};
use crate::dtls_frag::{self, Accepted, Fragment, Limits, Reassembler};
use crate::dtls_timer::{self, Action, Retransmitter, Role};
use crate::error::{Alert, Error, Result};
use crate::record::{
    ContentType, DTLS_HEADER_LEN, DiscardReason, DtlsReceived, DtlsReceiver, DtlsSender,
};
use crate::tls12::{self, Handshake, Output, Random, alert_body};
use crate::tls12_msg::handshake_type;

/// The smallest datagram that can hold a handshake fragment of one octet in the largest record expansion of the
/// suites offered (13 octets of record header, 8 of explicit nonce and 16 of tag, then a 12-octet handshake header).
pub const MIN_PMTU: usize = DTLS_HEADER_LEN + 24 + dtls_frag::HEADER_LEN + 1;

/// The default of [`Config::min_pmtu`].
pub const DEFAULT_MIN_PMTU: usize = 512;

/// After this many unanswered retransmissions of one flight the next ones use a smaller datagram size. RFC 6347
/// section 4.1.1.1 gives no exact number and calls "2-3" appropriate; 2 is chosen, so that of the ten retransmissions
/// the default budget allows, the first two are at full size and the later ones step down (retransmissions 3, 5, 7
/// and 9 each halve the size, to the floor).
pub const BACKOFF_AFTER: u32 = 2;

/// How many datagrams of an epoch that has not started yet are held, and how many early application data records.
const HOLD_LIMIT: usize = 16;

/// What the client offers and how it behaves on the datagram path.
#[derive(Clone, Debug)]
pub struct Config {
    /// Suites, groups, signature schemes, server name and policy, as for TLS 1.2. `tls13_capable` must be false.
    pub tls: tls12::Config,
    /// The largest datagram payload the caller can send: the path MTU less the IP and UDP headers (RFC 6347
    /// section 4.1.1.1). Handshake messages are fragmented and records packed to fit it. At least [`MIN_PMTU`].
    pub pmtu: usize,
    /// The smallest datagram size the record size may back off to (RFC 6347 section 4.1.1.1: when repeated
    /// retransmissions of a flight get no response, subsequent ones SHOULD use a smaller record size, fragmenting the
    /// messages again). After every [`BACKOFF_AFTER`] unanswered retransmissions of one flight the client halves the
    /// size it packs datagrams to, but never below this value; a `min_pmtu` of at least [`Config::pmtu`] turns the
    /// back-off off (a caller on a path whose size it knows, such as the 1132 to 1232 octet payload of RDP-UDP,
    /// passes its fixed size here). At least [`MIN_PMTU`]; the default of 512 is this crate's choice, not the RFC's.
    pub min_pmtu: usize,
    /// Retransmission timer values and budget (RFC 6347 section 4.2.4.1; the budget is this crate's policy): the
    /// initial timeout (`initial_ms`), the back-off ceiling (`max_ms`) and the number of retransmissions after which
    /// the handshake fails (`max_retransmits`) are the caller's to choose, to sit beside the timers of the transport
    /// that carries the datagrams. [`Client::new`] refuses a zero `initial_ms`, a `max_ms` below `initial_ms` and a
    /// zero `max_retransmits`.
    pub timer: dtls_timer::Config,
    /// How many `HelloVerifyRequest`s with different cookies one handshake accepts.
    pub max_hello_verify_requests: u8,
    /// Bounds on the memory the reassembly of the server's handshake messages may use.
    pub reassembly: Limits,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tls: tls12::Config::default(),
            pmtu: 1200,
            min_pmtu: DEFAULT_MIN_PMTU,
            timer: dtls_timer::Config::default(),
            max_hello_verify_requests: DEFAULT_MAX_HELLO_VERIFY_REQUESTS,
            reassembly: Limits::default(),
        }
    }
}

/// The timer settings the caller may choose: all three must make a schedule that can run.
fn validate_timer(t: &dtls_timer::Config) -> Result<()> {
    if t.initial_ms == 0 {
        return Err(Error::Invalid("retransmission timeout of zero"));
    }
    if t.max_ms < t.initial_ms {
        return Err(Error::Invalid(
            "retransmission ceiling below the initial timeout",
        ));
    }
    if t.max_retransmits == 0 {
        return Err(Error::Invalid("retransmission count of zero"));
    }
    Ok(())
}

/// What a [`Client`] reports to the caller.
#[derive(PartialEq, Eq)]
pub enum Event {
    /// The handshake is complete; application data may flow both ways.
    HandshakeComplete,
    /// One application data record from the server (one datagram's worth).
    ApplicationData(Vec<u8>),
    /// The server sent a fatal alert (or a warning this crate treats as one): the association is over. Nothing is
    /// sent back.
    Alert(Alert),
    /// The server's `close_notify` arrived (answered if we had not closed first): the association is over.
    Closed,
}

impl core::fmt::Debug for Event {
    /// Application data is plaintext: only its length is shown.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::HandshakeComplete => f.write_str("HandshakeComplete"),
            Self::ApplicationData(d) => write!(f, "ApplicationData({} octets)", d.len()),
            Self::Alert(a) => f.debug_tuple("Alert").field(a).finish(),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Flight 1 or 3 is out, or flight 4 is being received.
    Hello,
    /// Flight 5 is out; the server's `ChangeCipherSpec` is awaited.
    AwaitChangeCipherSpec,
    /// The server's `ChangeCipherSpec` has been processed; its `Finished` is awaited.
    AwaitFinished,
    Established,
    /// We sent `close_notify` and wait for the peer's.
    Closing,
    /// The peer closed (or we answered its closure).
    Closed,
    /// A fatal error, ours or the peer's, or the handshake timed out.
    Dead,
}

/// One record payload of a flight, with the epoch it is sent in.
///
/// A handshake item holds a whole message in DTLS form (header with offset 0, fragment length = length): it is cut
/// into fragments when the flight is sealed, so that a retransmission can use a smaller datagram size.
struct Item {
    epoch: u16,
    content_type: ContentType,
    data: Vec<u8>,
}

/// The sans-I/O DTLS 1.2 client. See the module documentation.
pub struct Client<A: Authenticator> {
    engine: Handshake,
    auth: A,
    tx: DtlsSender,
    rx: DtlsReceiver,
    reassembly: Reassembler,
    timer: Retransmitter,
    cookie: CookieExchange,
    /// The datagram size records are packed to now: [`Config::pmtu`], smaller after back-off.
    pmtu: usize,
    /// The floor of the back-off ([`Config::min_pmtu`], at most the starting size).
    min_pmtu: usize,
    phase: Phase,
    /// `message_seq` of the `ClientHello` last sent.
    hello_seq: u16,
    /// The server has sent something other than a `HelloVerifyRequest`.
    server_replied: bool,
    flight: Vec<Item>,
    out: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    /// Datagrams with records of an epoch that has not started.
    future: VecDeque<Vec<u8>>,
    /// Application data of epoch 1 received before the server's `Finished`.
    early: VecDeque<Vec<u8>>,
    /// Set while a datagram is processed: a record repeated the peer's previous flight.
    peer_duplicate: bool,
    /// A fatal alert the peer sent, to be returned by the `handle_datagram` that read it.
    peer_alert: Option<Alert>,
    /// Set when the receive side moved to a new epoch.
    epoch_advanced: bool,
}

impl<A: Authenticator> core::fmt::Debug for Client<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "dtls::Client({:?}, {:?})", self.phase, self.engine)
    }
}

impl<A: Authenticator> Client<A> {
    /// Starts an association at time `now_ms` and queues the first `ClientHello` (read it with
    /// [`Client::poll_transmit`]); the retransmission timer starts now.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a configuration the TLS engine refuses (see [`tls12::Handshake::new_dtls`]), a
    /// `pmtu` below [`MIN_PMTU`], timer settings that are zero or inverted (see [`Config::timer`]), or unusable
    /// reassembly limits.
    pub fn new(config: Config, rng: Box<dyn Random + Send>, auth: A, now_ms: u64) -> Result<Self> {
        if config.pmtu < MIN_PMTU {
            return Err(Error::Invalid("path MTU below the DTLS minimum"));
        }
        if config.min_pmtu < MIN_PMTU {
            return Err(Error::Invalid("minimum path MTU below the DTLS minimum"));
        }
        validate_timer(&config.timer)?;
        let engine = Handshake::new_dtls(config.tls, rng)?;
        let mut tx = DtlsSender::new();
        tx.set_pmtu(Some(config.pmtu));
        let mut client = Self {
            engine,
            auth,
            tx,
            rx: DtlsReceiver::new(),
            reassembly: Reassembler::new(config.reassembly)?,
            timer: Retransmitter::new(Role::Client, config.timer),
            cookie: CookieExchange::new(config.max_hello_verify_requests),
            pmtu: config.pmtu,
            min_pmtu: config.min_pmtu.min(config.pmtu),
            phase: Phase::Hello,
            hello_seq: 0,
            server_replied: false,
            flight: Vec::new(),
            out: VecDeque::new(),
            events: VecDeque::new(),
            future: VecDeque::new(),
            early: VecDeque::new(),
            peer_duplicate: false,
            peer_alert: None,
            epoch_advanced: false,
        };
        client.send_hello(now_ms)?;
        Ok(client)
    }

    /// True once the handshake is complete and until the association ends.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.phase == Phase::Established
    }

    /// True once the association is over: closed by either side, failed, or timed out.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        matches!(self.phase, Phase::Closed | Phase::Dead)
    }

    /// Gives the engine the credentials it may answer the server's `CertificateRequest` with, in order of
    /// preference (see [`tls12::Handshake::set_client_credentials`]); call it before the server's `ServerHelloDone`
    /// arrives, that is, right after [`Client::new`]. A fitting credential makes flight 5 `Certificate`,
    /// `ClientKeyExchange`, `CertificateVerify`, `ChangeCipherSpec`, `Finished`: the chain is fragmented to the
    /// datagram size and the whole flight is retransmitted like any other (RFC 6347 section 4.2.4, 4.2.3). With no
    /// credential, or none that fits, [`Config::tls`]'s `certificate_request` policy decides: an empty `Certificate`
    /// (the default) or an alert.
    pub fn set_client_credentials(&mut self, credentials: Vec<crate::auth::ClientCredential>) {
        self.engine.set_client_credentials(credentials);
    }

    /// The scheme of the client's `CertificateVerify`, `None` when the client sent no certificate.
    #[must_use]
    pub const fn client_signature_scheme(&self) -> Option<crate::auth::SignatureScheme> {
        self.engine.client_signature_scheme()
    }

    /// The Authenticator the caller supplied.
    #[must_use]
    pub const fn authenticator(&self) -> &A {
        &self.auth
    }

    /// The negotiated cipher suite, once the `ServerHello` has been accepted.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<crate::tls12_msg::CipherSuite> {
        self.engine.cipher_suite()
    }

    /// Whether the extended master secret was negotiated (meaningful after the `ServerHello`).
    #[must_use]
    pub const fn extended_master_secret(&self) -> bool {
        self.engine.extended_master_secret()
    }

    /// How many `HelloVerifyRequest`s have been accepted.
    #[must_use]
    pub const fn hello_verify_requests(&self) -> u8 {
        self.cookie.received()
    }

    /// The datagram size the client packs to now: [`Config::pmtu`] until retransmissions get no answer, then smaller
    /// (see [`Config::min_pmtu`]).
    #[must_use]
    pub const fn current_pmtu(&self) -> usize {
        self.pmtu
    }

    /// The next datagram to send, if any. Each is at most [`Config::pmtu`] octets.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.out.pop_front()
    }

    /// Every datagram queued so far, oldest first, as a list of whole datagrams: each item is one UDP payload (or
    /// one RDP-UDP source payload), holds whole records only (a record never spans two items, RFC 6347 section
    /// 4.1.1) and is at most [`Config::pmtu`] octets. Equivalent to calling [`Client::poll_transmit`] until it
    /// returns `None`.
    pub fn take_datagrams(&mut self) -> Vec<Vec<u8>> {
        self.out.drain(..).collect()
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// The time at which [`Client::handle_timeout`] must be called, if the retransmission timer runs.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        if self.is_closed() {
            None
        } else {
            self.timer.next_deadline()
        }
    }

    /// The caller's clock reached [`Client::next_deadline`] (calling earlier does nothing): the last flight is
    /// sealed afresh and queued again, and the timer backs off.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the retransmission budget is spent: the handshake has failed (no alert is sent, the
    /// peer is not answering).
    pub fn handle_timeout(&mut self, now_ms: u64) -> Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        let action = self.timer.handle_timeout(now_ms);
        if action == Action::Retransmit {
            self.back_off(self.timer.retransmits());
        }
        match self.run_action(now_ms, action) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.fail(e)),
        }
    }

    /// Consumes one received datagram at time `now_ms`. Once the association is over, datagrams are ignored.
    ///
    /// # Errors
    ///
    /// A protocol violation by the peer or a refused parameter: an out-of-order or malformed handshake message, a
    /// Finished that does not verify, an [`Authenticator`] rejection, too many `HelloVerifyRequest`s. It is fatal;
    /// the alert to send is already in [`Client::poll_transmit`]. Invalid records are not errors. A fatal alert from
    /// the server is `Error::Alert(alert)` carrying its description, with [`Event::Alert`] queued and nothing sent back
    /// (a `close_notify` is not an error: it is [`Event::Closed`]).
    pub fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        let mut work = VecDeque::new();
        work.push_back(datagram.to_vec());
        self.peer_duplicate = false;
        while let Some(d) = work.pop_front() {
            if let Err(e) = self.process(now_ms, &d) {
                return Err(self.fail(e));
            }
            if self.is_closed() {
                // A fatal alert from the peer is an error as well as an event (as in the TLS engines).
                return self
                    .peer_alert
                    .take()
                    .map_or(Ok(()), |a| Err(Error::Alert(a)));
            }
            if core::mem::take(&mut self.epoch_advanced) {
                // Records that were ahead of the key change can be read now.
                work.extend(self.future.drain(..));
            }
        }
        if core::mem::take(&mut self.peer_duplicate) {
            let action = self
                .timer
                .handle_event(now_ms, dtls_timer::Event::PeerDuplicate);
            if let Err(e) = self.run_action(now_ms, action) {
                return Err(self.fail(e));
            }
        }
        Ok(())
    }

    /// Sends application data as one record in one datagram.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete or after the association ends; [`Error::TooLong`] when
    /// the data does not fit one datagram (see [`Config::pmtu`]).
    pub fn send_application_data(&mut self, data: &[u8]) -> Result<()> {
        if self.phase != Phase::Established {
            return Err(Error::Invalid(
                "application data before the handshake is complete",
            ));
        }
        let epoch = self.tx.current_epoch();
        let mut datagram = Vec::new();
        self.tx
            .write(epoch, ContentType::ApplicationData, data, &mut datagram)?;
        self.out.push_back(datagram);
        Ok(())
    }

    /// Closes: queues a `close_notify` (not retransmitted, RFC 6347 section 4.2.7). The server's `close_notify` then
    /// yields [`Event::Closed`].
    ///
    /// # Errors
    ///
    /// When the association is already over or closing.
    pub fn close(&mut self) -> Result<()> {
        if matches!(self.phase, Phase::Closing | Phase::Closed | Phase::Dead) {
            return Err(Error::Invalid("connection is closed"));
        }
        let outs = self.engine.close()?;
        self.phase = Phase::Closing;
        self.apply(0, outs)
    }

    // ---- sending ----------------------------------------------------------------------------------------------

    /// Builds the `ClientHello` for the current cookie as a new flight and sends it.
    fn send_hello(&mut self, now_ms: u64) -> Result<()> {
        let message = self
            .engine
            .dtls_client_hello(self.cookie.cookie(), self.hello_seq)?;
        let mut flight = Vec::new();
        Self::push_message(&mut flight, 0, &message)?;
        self.send_flight(now_ms, flight)
    }

    /// Adds one DTLS-form message to a flight; it is fragmented when the flight is sealed.
    fn push_message(flight: &mut Vec<Item>, epoch: u16, message: &[u8]) -> Result<()> {
        Fragment::parse(message)?;
        flight.push(Item {
            epoch,
            content_type: ContentType::Handshake,
            data: message.to_vec(),
        });
        Ok(())
    }

    /// Makes `flight` the flight to retransmit, sends it and starts the timer.
    fn send_flight(&mut self, now_ms: u64, flight: Vec<Item>) -> Result<()> {
        self.flight = flight;
        self.emit_flight()?;
        let action = self
            .timer
            .handle_event(now_ms, dtls_timer::Event::FlightSent { last: false });
        self.run_action(now_ms, action)
    }

    /// Seals the held flight and queues it as datagrams: handshake messages are cut to fit the current datagram size
    /// and records are packed until the next would pass it.
    fn emit_flight(&mut self) -> Result<()> {
        let flight = core::mem::take(&mut self.flight);
        let result = self.seal_flight(&flight);
        self.flight = flight;
        result
    }

    fn seal_flight(&mut self, flight: &[Item]) -> Result<()> {
        let mut datagram = Vec::new();
        let mut result = Ok(());
        'items: for item in flight {
            let payloads = if item.content_type == ContentType::Handshake {
                let max = match self.tx.max_plaintext_len(item.epoch) {
                    Ok(max) => max,
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                };
                match Fragment::parse(&item.data).and_then(|f| {
                    dtls_frag::fragment_message(f.msg_type, f.message_seq, f.body, max)
                }) {
                    Ok(p) => p,
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                }
            } else {
                alloc::vec![item.data.clone()]
            };
            for data in &payloads {
                let len = match self.tx.record_len(item.epoch, data.len()) {
                    Ok(len) => len,
                    Err(e) => {
                        result = Err(e);
                        break 'items;
                    }
                };
                if !datagram.is_empty() && datagram.len() + len > self.pmtu {
                    self.out.push_back(core::mem::take(&mut datagram));
                }
                if let Err(e) = self
                    .tx
                    .write(item.epoch, item.content_type, data, &mut datagram)
                {
                    result = Err(e);
                    break 'items;
                }
            }
        }
        if !datagram.is_empty() {
            self.out.push_back(datagram);
        }
        result
    }

    /// RFC 6347 section 4.1.1.1: when repeated retransmissions of a flight get no response the path MTU may be
    /// the cause, so the next ones use a smaller datagram size. Called with the number of the timer-driven
    /// retransmission about to be sent (1 for the first): after [`BACKOFF_AFTER`] of them have gone unanswered,
    /// and after every further [`BACKOFF_AFTER`], the size is halved, never below [`Config::min_pmtu`].
    fn back_off(&mut self, retransmission: u32) {
        if retransmission > BACKOFF_AFTER && (retransmission - 1) % BACKOFF_AFTER == 0 {
            let smaller = (self.pmtu / 2).max(self.min_pmtu);
            self.pmtu = smaller;
            self.tx.set_pmtu(Some(smaller));
        }
    }

    fn run_action(&mut self, now_ms: u64, action: Action) -> Result<()> {
        match action {
            Action::Retransmit => {
                self.emit_flight()?;
                let again = self
                    .timer
                    .handle_event(now_ms, dtls_timer::Event::FlightSent { last: false });
                debug_assert_eq!(again, Action::None);
                Ok(())
            }
            Action::Fail => Err(Error::Invalid("handshake retransmission budget spent")),
            Action::None | Action::Done | Action::Release => Ok(()),
        }
    }

    // ---- receiving --------------------------------------------------------------------------------------------

    fn process(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        let opened = self.rx.open_datagram(datagram);
        if opened.discarded.contains(&DiscardReason::FutureEpoch)
            && self.future.len() < HOLD_LIMIT
            && self.phase == Phase::AwaitChangeCipherSpec
        {
            self.future.push_back(datagram.to_vec());
        }
        for record in opened.records {
            self.on_record(now_ms, record)?;
            if self.is_closed() {
                break;
            }
        }
        Ok(())
    }

    fn on_record(&mut self, now_ms: u64, record: DtlsReceived) -> Result<()> {
        match record.content_type {
            ContentType::Handshake => self.on_handshake_record(now_ms, &record),
            ContentType::ChangeCipherSpec => self.on_change_cipher_spec(now_ms, &record),
            ContentType::Alert => self.on_alert(now_ms, &record),
            ContentType::ApplicationData => {
                self.on_application_data(record);
                Ok(())
            }
        }
    }

    fn on_handshake_record(&mut self, now_ms: u64, record: &DtlsReceived) -> Result<()> {
        // Epoch 0 is not authenticated: whatever is wrong with such a record, it is dropped without an alert.
        let authenticated = record.epoch > 0;
        let fragments = match Fragment::parse_all(&record.data) {
            Ok(f) => f,
            Err(e) if authenticated => return Err(e),
            Err(_) => return Ok(()),
        };
        if matches!(self.phase, Phase::Established | Phase::Closing) {
            // Only a HelloRequest means anything now; a repeated Finished is ignored.
            for f in fragments {
                if f.msg_type == handshake_type::HELLO_REQUEST && authenticated {
                    let message = dtls_frag::transcript_form(f.msg_type, f.message_seq, f.body)?;
                    let outs = self.engine.handle_handshake(&message, &mut self.auth)?;
                    self.apply(now_ms, outs)?;
                }
            }
            return Ok(());
        }
        for f in fragments {
            if f.msg_type == handshake_type::HELLO_REQUEST {
                continue; // not hashed, and no rehandshake during a handshake (RFC 5246 section 7.4.1.1)
            }
            let finished = f.msg_type == handshake_type::FINISHED;
            if finished != authenticated {
                if authenticated {
                    return Err(Error::Alert(Alert::UnexpectedMessage));
                }
                continue; // a plaintext Finished is never the Finished
            }
            match self.reassembly.accept(&f) {
                Ok(Accepted::Stale) => {
                    let complete = f.fragment_offset == 0 && f.body.len() == f.length as usize;
                    if record.repeat {
                        // A repeated record number is a network duplicate, not the server's retransmission.
                    } else if f.msg_type == HELLO_VERIFY_REQUEST
                        && complete
                        && self.phase == Phase::Hello
                        && !self.server_replied
                    {
                        // A later HelloVerifyRequest, numbered 0 again by a stateless server.
                        self.on_hello_verify_request(now_ms, f.body)?;
                    } else {
                        self.peer_duplicate = true;
                    }
                }
                Err(e) if authenticated => return Err(e),
                Ok(Accepted::Buffered | Accepted::Dropped) | Err(_) => {}
            }
        }
        while let Some(message) = self.reassembly.pop() {
            self.on_message(now_ms, &message)?;
            if self.is_closed() {
                break;
            }
        }
        Ok(())
    }

    fn on_message(&mut self, now_ms: u64, message: &dtls_frag::Message) -> Result<()> {
        if message.msg_type == HELLO_VERIFY_REQUEST {
            if self.phase != Phase::Hello || self.server_replied {
                return Err(Error::Alert(Alert::UnexpectedMessage));
            }
            return self.on_hello_verify_request(now_ms, &message.body);
        }
        if !self.server_replied {
            self.server_replied = true;
            self.cookie.server_replied();
        }
        let form =
            dtls_frag::transcript_form(message.msg_type, message.message_seq, &message.body)?;
        let outs = self.engine.handle_handshake(&form, &mut self.auth)?;
        match message.msg_type {
            handshake_type::SERVER_HELLO_DONE => {
                // Flight 4 is complete: the timer of flight 3 stops and flight 5 is prepared.
                let action = self.timer.handle_event(
                    now_ms,
                    dtls_timer::Event::PeerFlightReceived {
                        complete: true,
                        new: true,
                        last: false,
                    },
                );
                self.run_action(now_ms, action)?;
            }
            handshake_type::FINISHED => {
                let action = self.timer.handle_event(
                    now_ms,
                    dtls_timer::Event::PeerFlightReceived {
                        complete: true,
                        new: true,
                        last: true,
                    },
                );
                self.run_action(now_ms, action)?;
            }
            _ => {}
        }
        self.apply(now_ms, outs)
    }

    fn on_hello_verify_request(&mut self, now_ms: u64, body: &[u8]) -> Result<()> {
        if self.cookie.received() > 0
            && HelloVerifyRequest::parse(body).is_ok_and(|h| h.cookie == self.cookie.cookie())
        {
            // The same cookie again: our ClientHello or its answer was repeated, not a new request.
            self.peer_duplicate = true;
            return Ok(());
        }
        if let Err(e) = self.cookie.on_hello_verify_request(body) {
            return Err(match e {
                Error::Unsupported(_) => Error::Alert(Alert::HandshakeFailure),
                other => other,
            });
        }
        let action = self.timer.handle_event(
            now_ms,
            dtls_timer::Event::PeerFlightReceived {
                complete: true,
                new: true,
                last: false,
            },
        );
        self.run_action(now_ms, action)?;
        self.hello_seq = self.hello_seq.wrapping_add(1);
        self.send_hello(now_ms)
    }

    fn on_change_cipher_spec(&mut self, now_ms: u64, record: &DtlsReceived) -> Result<()> {
        // Valid once, after our flight 5, while the server's Finished is awaited. Anything else is a repeat or
        // junk in the unauthenticated epoch, and is dropped.
        if self.phase != Phase::AwaitChangeCipherSpec || record.data != [1] {
            return Ok(());
        }
        let outs = self.engine.handle_change_cipher_spec(&record.data)?;
        self.phase = Phase::AwaitFinished;
        self.apply(now_ms, outs)
    }

    fn on_alert(&mut self, now_ms: u64, record: &DtlsReceived) -> Result<()> {
        let [level, _] = *record.data.as_slice() else {
            return Ok(()); // malformed: discarded
        };
        if level != 1 && level != 2 {
            return Ok(());
        }
        match self.engine.handle_alert(&record.data) {
            Ok(outs) => self.apply(now_ms, outs),
            Err(Error::Alert(alert)) => {
                // The peer ended it: nothing is sent back.
                self.events.push_back(Event::Alert(alert));
                self.peer_alert = Some(alert);
                self.end(Phase::Dead);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn on_application_data(&mut self, record: DtlsReceived) {
        match self.phase {
            Phase::Established | Phase::Closing => {
                self.events.push_back(Event::ApplicationData(record.data));
            }
            Phase::AwaitFinished if record.epoch > 0 => {
                // Held until the server's Finished (RFC 6347 section 4.2.4); it also suggests our flight was lost
                // in part, which the timer may answer by retransmitting.
                if self.early.len() < HOLD_LIMIT {
                    self.early.push_back(record.data);
                }
                self.peer_duplicate = true;
            }
            _ => {}
        }
    }

    // ---- effects of the TLS engine ------------------------------------------------------------------------------

    /// Carries out the engine's outputs in order. A flight, if they make one, replaces the held flight, is sent and
    /// starts the timer.
    fn apply(&mut self, now_ms: u64, outs: Vec<Output>) -> Result<()> {
        let mut flight: Option<Vec<Item>> = None;
        for output in outs {
            match output {
                Output::Handshake(message) => {
                    let epoch = self.tx.current_epoch();
                    let mut items = flight.take().unwrap_or_default();
                    Self::push_message(&mut items, epoch, &message)?;
                    flight = Some(items);
                }
                Output::ChangeCipherSpec => {
                    let mut items = flight.take().unwrap_or_default();
                    items.push(Item {
                        epoch: self.tx.current_epoch(),
                        content_type: ContentType::ChangeCipherSpec,
                        data: alloc::vec![1],
                    });
                    flight = Some(items);
                }
                Output::WriteKeys(keys) => {
                    self.tx.advance_epoch(&tls12::write_keys_of(&keys)?)?;
                }
                Output::ReadKeys(keys) => {
                    self.rx.advance_epoch(&tls12::write_keys_of(&keys)?)?;
                    self.epoch_advanced = true;
                }
                Output::Alert { fatal, alert } => {
                    self.write_alert(fatal, alert);
                }
                Output::Established => {
                    self.phase = Phase::Established;
                    self.events.push_back(Event::HandshakeComplete);
                    // The old epoch is no longer needed in either direction.
                    self.rx.retire_epochs_before(1);
                    self.tx.retire_epochs_before(1);
                    self.future.clear();
                    self.flight.clear();
                    while let Some(data) = self.early.pop_front() {
                        self.events.push_back(Event::ApplicationData(data));
                    }
                }
                Output::Closed => {
                    self.events.push_back(Event::Closed);
                    self.end(Phase::Closed);
                }
            }
        }
        if let Some(items) = flight {
            self.phase = Phase::AwaitChangeCipherSpec;
            self.send_flight(now_ms, items)?;
        }
        Ok(())
    }

    fn write_alert(&mut self, fatal: bool, alert: Alert) {
        let epoch = self.tx.current_epoch();
        let mut datagram = Vec::new();
        if self
            .tx
            .write(
                epoch,
                ContentType::Alert,
                &alert_body(fatal, alert),
                &mut datagram,
            )
            .is_ok()
        {
            self.out.push_back(datagram);
        }
    }

    fn end(&mut self, phase: Phase) {
        self.phase = phase;
        self.flight.clear();
        self.future.clear();
        self.early.clear();
    }

    /// A local failure: queue one fatal alert (not retransmitted) and end the association. The alert is the engine's
    /// if it has one, else the one the error implies. A timeout sends nothing: the peer is not there.
    fn fail(&mut self, e: Error) -> Error {
        if self.phase == Phase::Dead {
            return e;
        }
        let timed_out = self.timer.failed();
        let alert = self.engine.take_alert().unwrap_or(match e {
            Error::Alert(a) => a,
            Error::TooLong(_) => Alert::RecordOverflow,
            Error::Unsupported(_) => Alert::HandshakeFailure,
            _ => Alert::DecodeError,
        });
        self.engine.fail_with(alert);
        if !timed_out {
            self.write_alert(true, alert);
        }
        self.end(Phase::Dead);
        e
    }
}
