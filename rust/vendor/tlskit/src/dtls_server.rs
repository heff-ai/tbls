//! The DTLS 1.2 server handshake engine (RFC 6347), sans I/O, as a **test peer**.
//!
//! This is a test peer, not hardened for internet exposure (decision D3): it serves one association, exists so the
//! crate's own [`crate::dtls::Client`] can be driven against a real implementation of the other role, and has no
//! session cache, no resumption, no renegotiation (a protected `ClientHello` after the handshake is answered with the
//! `no_renegotiation` warning), no client authentication, no connection ids and no CBC suites (the DTLS record layer
//! here is AEAD only).
//!
//! RFC 6347 is obsolete by status (RFC 9147 describes DTLS 1.3 only), and no current text restates DTLS 1.2, so this
//! module follows RFC 6347 as read. See `docs/notes/dtls-server.md`.
//!
//! # Shape
//!
//! It mirrors [`crate::dtls::Client`]: the caller owns the socket and the clock and passes the time with every call.
//!
//! - [`Server::handle_datagram`] takes exactly one received datagram. Invalid records are discarded silently (RFC 6347
//!   section 4.1.2.7); an `Err` is fatal and the alert, if one is due, is already queued.
//! - [`Server::poll_transmit`] returns one datagram at a time, each at most [`Config::pmtu`] octets.
//! - [`Server::next_deadline`] says when [`Server::handle_timeout`] must be called; it retransmits the server's last
//!   flight with the back-off of [`crate::dtls_timer`].
//! - [`Server::poll_event`] yields the [`crate::dtls::Event`]s; [`Server::send_application_data`] sends one record.
//!
//! The handshake messages themselves are made by [`crate::tls12_server::ServerHandshake`] in DTLS mode.
//!
//! # The cookie exchange keeps no state
//!
//! While no `ClientHello` with a valid cookie has completed, the server holds no handshake state at all (RFC 6347
//! section 4.2.1): it reads epoch-0 `ClientHello` fragments without touching the replay window, and answers a
//! `ClientHello` whose cookie is missing or wrong (the two are treated alike) with a `HelloVerifyRequest` made from
//! the `ClientHello` alone ([`crate::dtls_cookie::CookieGenerator`]: an HMAC over the client address, a time bucket
//! and the parameters the client must repeat), and nothing else. The one thing kept is a scratch buffer, bounded to
//! 16 KiB, for a `ClientHello` that arrives in several fragments; it holds no key, no transcript and no timer. The
//! `HelloVerifyRequest` is built to be smaller than the smallest possible `ClientHello` datagram, so the server is
//! no amplifier. The record sequence number of the `HelloVerifyRequest` and of the initial `ServerHello` is that of
//! the record that carried the `ClientHello`, and their `message_seq` is that of the `ClientHello` (RFC 6347 section
//! 4.2.1, with the unverified erratum 5186 read in the same direction; RFC 6347 says "record sequence number" in
//! both places), so the client's replay window does not drop the `ServerHello`.
//!
//! The first `ClientHello` and the `HelloVerifyRequest` are not part of the transcript: the engine sees only the
//! `ClientHello` that carried the cookie. With [`Config::require_cookie`] off the exchange is skipped (section 4.2.1
//! allows it where amplification is no problem).
//!
//! # Flights, retransmission and epochs
//!
//! Flight 2 is `ServerHello`, `Certificate`, `ServerKeyExchange`, `ServerHelloDone` (epoch 0). Flight 4 is
//! `ChangeCipherSpec` (epoch 0) and `Finished` (epoch 1). Each is kept as a list of record payloads with their
//! epochs and sealed afresh at every retransmission (new record sequence numbers, the same `message_seq`, sections
//! 4.1 and 4.2.2). A flight is repeated when the timer expires and when a repeat of the client's previous flight
//! arrives (section 4.2.4), the latter at most once per [`dtls_timer::Config::dup_min_interval_ms`]. Flight 4 is the
//! last flight: after the handshake is complete it is held for [`dtls_timer::Config::hold_ms`], and a repeat of the
//! client's flight 3 (its `Finished` did not reach us, or ours did not reach it) still answers it. The old epoch is
//! kept for that period on both sides and then retired. Records of epoch 1 that arrive before the client's
//! `ChangeCipherSpec` are held (a few datagrams) and read once it has been processed, and a `ChangeCipherSpec` that
//! arrives before the `ClientKeyExchange` is remembered until that message has been processed.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::dtls::Event;
use crate::dtls_cookie::{CookieGenerator, Verdict};
use crate::dtls_frag::{self, Accepted, Fragment, Limits, Reassembler};
use crate::dtls_timer::{self, Action, Retransmitter, Role};
use crate::error::{Alert, Error, Result};
use crate::record::{
    ContentType, DTLS_HEADER_LEN, DTLS12_VERSION, DiscardReason, DtlsReceived, DtlsReceiver,
    DtlsSender, RecordVersionPolicy, dtls_version_accepted, split_datagram,
};
use crate::sha2::Sha256;
use crate::tls12::{self, Output, Random, alert_body};
use crate::tls12_msg::{CipherSuite, handshake_type};
use crate::tls12_server::{ServerConfig, ServerHandshake};

/// `server_version` of the `HelloVerifyRequest`: DTLS 1.0, whatever will be negotiated (RFC 6347 section 4.2.1, which
/// says SHOULD; the same section's other sentence and erratum 4103 disagree, and clients must ignore the value).
const HELLO_VERIFY_VERSION: u16 = 0xfeff;

/// How many datagrams of an epoch that has not started yet are held.
const HOLD_LIMIT: usize = 16;

/// The largest `ClientHello` the stateless scratch buffer takes.
const HELLO_BUFFER: usize = 1 << 14;

/// The largest 48-bit record sequence number.
const MAX_SEQUENCE: u64 = (1 << 48) - 1;

/// The smallest datagram that can hold what the server sends: a `HelloVerifyRequest` in a record (13 octets of record
/// header, 12 of handshake header, `server_version`, the length of a 32-octet cookie and the cookie) and, at this size,
/// a handshake fragment of one octet in the largest record expansion of the suites offered.
pub const MIN_PMTU: usize = DTLS_HEADER_LEN + dtls_frag::HEADER_LEN + 2 + 1 + 32;

/// What the server is and how it behaves on the datagram path.
pub struct Config {
    /// What the `tls12_server` engine offers: credentials, suites, groups, extended master secret policy. Every suite
    /// must be AEAD and `tls13_capable` must be false.
    pub tls: ServerConfig,
    /// The largest datagram payload the caller can send (the path MTU less the IP and UDP headers, RFC 6347 section
    /// 4.1.1.1). Handshake messages are fragmented and records packed to fit it. At least [`MIN_PMTU`].
    pub pmtu: usize,
    /// Retransmission timer values and budget (RFC 6347 section 4.2.4.1; the budget and the hold are this crate's
    /// policy).
    pub timer: dtls_timer::Config,
    /// Bounds on the memory the reassembly of the client's handshake messages may use.
    pub reassembly: Limits,
    /// Demand a valid cookie before any state is kept (default `true`, as RFC 6347 section 4.2.1 says the default
    /// should be).
    pub require_cookie: bool,
    /// The secret of the cookie HMAC: random octets from the caller.
    pub cookie_secret: [u8; 32],
    /// The length of a cookie time bucket in milliseconds (the bucket is `now_ms / cookie_period_ms`); a cookie is
    /// valid in its own bucket and the next. Must not be zero.
    pub cookie_period_ms: u64,
    /// The octets of the peer's transport address as the caller sees them, which the cookie covers (RFC 6347 section
    /// 4.2.1: the cookie proves the client can receive at that address).
    pub client_address: Vec<u8>,
}

impl Config {
    /// The default configuration for a client at `client_address`, with the cookie HMAC keyed by `cookie_secret`.
    #[must_use]
    pub fn new(tls: ServerConfig, client_address: Vec<u8>, cookie_secret: [u8; 32]) -> Self {
        Self {
            tls,
            pmtu: 1200,
            timer: dtls_timer::Config::default(),
            reassembly: Limits::default(),
            require_cookie: true,
            cookie_secret,
            cookie_period_ms: 60_000,
            client_address,
        }
    }
}

impl core::fmt::Debug for Config {
    /// The cookie secret and the credentials are redacted.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("dtls_server::Config")
            .field("tls", &self.tls)
            .field("pmtu", &self.pmtu)
            .field("require_cookie", &self.require_cookie)
            .field("cookie_period_ms", &self.cookie_period_ms)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// No `ClientHello` with a valid cookie yet: no state.
    Listen,
    /// Flight 2 is out; the `ClientKeyExchange` (and the client's `CertificateVerify`, when it presented a
    /// certificate) is awaited.
    AwaitKeyExchange,
    /// The `ClientKeyExchange` is in; the client's `ChangeCipherSpec` is awaited.
    AwaitChangeCipherSpec,
    /// The client's `ChangeCipherSpec` has been processed; its `Finished` is awaited.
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
struct Item {
    epoch: u16,
    content_type: ContentType,
    data: Vec<u8>,
}

/// The sans-I/O DTLS 1.2 server (a test peer). See the module documentation.
// Three independent per-datagram flags and the mode switch; an enum for each would only rename them.
#[allow(clippy::struct_excessive_bools)]
pub struct Server {
    engine: ServerHandshake,
    /// Epochs 1 and up; epoch 0 is written by [`Server::seal`] because its first sequence number is set by the
    /// `ClientHello`'s record.
    tx: DtlsSender,
    rx: DtlsReceiver,
    /// The next record sequence number of epoch 0.
    seq0: u64,
    cookies: CookieGenerator<Sha256>,
    require_cookie: bool,
    cookie_period_ms: u64,
    address: Vec<u8>,
    pmtu: usize,
    timer: Retransmitter,
    phase: Phase,
    /// The scratch buffer for a fragmented `ClientHello` before the cookie is valid, with its `message_seq`.
    hello_buffer: Option<(u16, Reassembler)>,
    /// The client's messages after its `ClientHello`, numbered from 0 here (see `base`).
    reassembly: Reassembler,
    /// `message_seq` of the `ClientHello` that started the handshake.
    hello_seq: u16,
    /// `hello_seq + 1`: the wire `message_seq` that the reassembler counts as 0.
    base: u16,
    flight: Vec<Item>,
    out: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    /// Datagrams with records of an epoch that has not started.
    future: VecDeque<Vec<u8>>,
    /// The client's `ChangeCipherSpec` arrived before its `ClientKeyExchange` was processed.
    ccs_pending: bool,
    /// Set while a datagram is processed: a record repeated the peer's previous flight.
    peer_duplicate: bool,
    /// A fatal alert the peer sent, to be returned by the `handle_datagram` that read it.
    peer_alert: Option<Alert>,
    /// Set when the receive side moved to a new epoch.
    epoch_advanced: bool,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "dtls_server::Server({:?}, {:?})",
            self.phase, self.engine
        )
    }
}

impl Server {
    /// Creates the server; it speaks only after a `ClientHello` arrives.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a configuration the engine refuses (see [`ServerHandshake::new_dtls`]), a `pmtu`
    /// below [`MIN_PMTU`], a zero `cookie_period_ms`, or unusable reassembly limits.
    pub fn new(config: Config, rng: Box<dyn Random + Send>) -> Result<Self> {
        if config.pmtu < MIN_PMTU {
            return Err(Error::Invalid("path MTU below the DTLS minimum"));
        }
        if config.cookie_period_ms == 0 {
            return Err(Error::Invalid("cookie period is zero"));
        }
        let mut config = config;
        let engine = ServerHandshake::new_dtls(config.tls, rng)?;
        let mut tx = DtlsSender::new();
        tx.set_pmtu(Some(config.pmtu));
        Ok(Self {
            engine,
            tx,
            rx: DtlsReceiver::new(),
            seq0: 0,
            cookies: CookieGenerator::new(core::mem::take(&mut config.cookie_secret)),
            require_cookie: config.require_cookie,
            cookie_period_ms: config.cookie_period_ms,
            address: config.client_address,
            pmtu: config.pmtu,
            timer: Retransmitter::new(Role::Server, config.timer),
            phase: Phase::Listen,
            hello_buffer: None,
            reassembly: Reassembler::new(config.reassembly)?,
            hello_seq: 0,
            base: 0,
            flight: Vec::new(),
            out: VecDeque::new(),
            events: VecDeque::new(),
            future: VecDeque::new(),
            ccs_pending: false,
            peer_duplicate: false,
            peer_alert: None,
            epoch_advanced: false,
        })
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

    /// True while no `ClientHello` with a valid cookie has completed: the server holds no handshake state.
    #[must_use]
    pub fn is_stateless(&self) -> bool {
        self.phase == Phase::Listen
    }

    /// The negotiated cipher suite, once a `ClientHello` has been accepted.
    #[must_use]
    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.engine.cipher_suite()
    }

    /// Whether the extended master secret was negotiated.
    #[must_use]
    pub fn extended_master_secret(&self) -> bool {
        self.engine.extended_master_secret()
    }

    /// Gives the engine the Authenticator that judges a client's chain and `CertificateVerify`
    /// ([`Authenticator::authenticate_client`](crate::auth::Authenticator::authenticate_client)); needed when
    /// [`ServerConfig::client_auth`] of [`Config::tls`] is set (RFC 6347 section 4.2.4 flight 5 then also carries the
    /// client's `Certificate` and `CertificateVerify`; both are fragmented, held and retransmitted like any message).
    #[must_use]
    pub fn with_client_authenticator(
        mut self,
        auth: Box<dyn crate::auth::Authenticator + Send>,
    ) -> Self {
        self.engine = self.engine.with_client_authenticator(auth);
        self
    }

    /// True once the client's `Certificate` and `CertificateVerify` were accepted by the Authenticator.
    #[must_use]
    pub const fn client_authenticated(&self) -> bool {
        self.engine.client_authenticated()
    }

    /// The client's chain exactly as the Authenticator saw it (opaque DER, leaf first); empty when it sent none.
    #[must_use]
    pub fn client_certificates(&self) -> &[Vec<u8>] {
        self.engine.client_certificates()
    }

    /// The scheme of the client's accepted `CertificateVerify`.
    #[must_use]
    pub const fn client_signature_scheme(&self) -> Option<crate::auth::SignatureScheme> {
        self.engine.client_signature_scheme()
    }

    /// The host name from the client's `server_name`, if it sent one.
    #[must_use]
    pub fn client_server_name(&self) -> Option<&str> {
        self.engine.client_server_name()
    }

    /// The next datagram to send, if any. Each is at most [`Config::pmtu`] octets.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.out.pop_front()
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// The time at which [`Server::handle_timeout`] must be called, if the retransmission timer or the hold after
    /// the last flight runs.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        if self.is_closed() {
            None
        } else {
            self.timer.next_deadline()
        }
    }

    /// The caller's clock reached [`Server::next_deadline`] (calling earlier does nothing): the last flight is sealed
    /// afresh and queued again and the timer backs off, or the hold after the last flight ends and the old epoch is
    /// retired.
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
    /// `Finished` that does not verify, no acceptable suite. It is fatal; the alert to send is already in
    /// [`Server::poll_transmit`]. Invalid records, and a `ClientHello` that does not parse before the cookie is
    /// valid, are not errors. A fatal alert from the client is `Error::Alert(alert)` carrying its description, with
    /// [`Event::Alert`] queued and nothing sent back (a `close_notify` is not an error: it is [`Event::Closed`]).
    pub fn handle_datagram(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        if self.phase == Phase::Listen {
            return self.listen(now_ms, datagram);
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
        self.seal(epoch, ContentType::ApplicationData, data, &mut datagram)?;
        self.out.push_back(datagram);
        Ok(())
    }

    /// Closes: queues a `close_notify` (not retransmitted, RFC 6347 section 4.2.7). The client's `close_notify` then
    /// yields [`Event::Closed`].
    ///
    /// # Errors
    ///
    /// When the association is already over or closing, or the handshake is not complete.
    pub fn close(&mut self) -> Result<()> {
        if self.phase != Phase::Established {
            return Err(Error::Invalid("connection is not established"));
        }
        let outs = self.engine.close()?;
        self.phase = Phase::Closing;
        self.apply(0, outs)
    }

    // ---- sending ----------------------------------------------------------------------------------------------

    /// Writes one record. Epoch 0 is written here, from the sequence number the `ClientHello` fixed; later epochs by
    /// the sender.
    fn seal(
        &mut self,
        epoch: u16,
        content_type: ContentType,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if epoch != 0 {
            return self.tx.write(epoch, content_type, data, out);
        }
        if data.is_empty() {
            return Err(Error::Invalid("zero-length fragment"));
        }
        if DTLS_HEADER_LEN + data.len() > self.pmtu {
            return Err(Error::TooLong("record exceeds the path MTU"));
        }
        if self.seq0 > MAX_SEQUENCE {
            return Err(Error::TooLong("sequence number would wrap"));
        }
        let len = u16::try_from(data.len()).map_err(|_| Error::TooLong("record"))?;
        out.push(content_type.to_u8());
        out.extend_from_slice(&DTLS12_VERSION.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&self.seq0.to_be_bytes()[2..]);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(data);
        self.seq0 += 1;
        Ok(())
    }

    fn record_len(&self, epoch: u16, plaintext_len: usize) -> Result<usize> {
        if epoch == 0 {
            Ok(DTLS_HEADER_LEN + plaintext_len)
        } else {
            self.tx.record_len(epoch, plaintext_len)
        }
    }

    fn max_plaintext_len(&self, epoch: u16) -> Result<usize> {
        if epoch == 0 {
            Ok(self.pmtu - DTLS_HEADER_LEN)
        } else {
            self.tx.max_plaintext_len(epoch)
        }
    }

    /// Fragments one DTLS-form message into record payloads of `epoch`.
    fn push_message(&self, flight: &mut Vec<Item>, epoch: u16, message: &[u8]) -> Result<()> {
        let f = Fragment::parse(message)?;
        let max = self.max_plaintext_len(epoch)?;
        for data in dtls_frag::fragment_message(f.msg_type, f.message_seq, f.body, max)? {
            flight.push(Item {
                epoch,
                content_type: ContentType::Handshake,
                data,
            });
        }
        Ok(())
    }

    /// Makes `flight` the flight to retransmit, sends it and starts the timer (or the hold, for the last flight).
    fn send_flight(&mut self, now_ms: u64, flight: Vec<Item>, last: bool) -> Result<()> {
        self.flight = flight;
        self.emit_flight()?;
        let action = self
            .timer
            .handle_event(now_ms, dtls_timer::Event::FlightSent { last });
        self.run_action(now_ms, action)
    }

    /// Seals the held flight and queues it as datagrams: records are packed until the next would pass the PMTU.
    fn emit_flight(&mut self) -> Result<()> {
        let flight = core::mem::take(&mut self.flight);
        let mut result = Ok(());
        let mut datagram = Vec::new();
        for item in &flight {
            let len = match self.record_len(item.epoch, item.data.len()) {
                Ok(len) => len,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            };
            if !datagram.is_empty() && datagram.len() + len > self.pmtu {
                self.out.push_back(core::mem::take(&mut datagram));
            }
            if let Err(e) = self.seal(item.epoch, item.content_type, &item.data, &mut datagram) {
                result = Err(e);
                break;
            }
        }
        if !datagram.is_empty() {
            self.out.push_back(datagram);
        }
        self.flight = flight;
        result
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
            Action::Release => {
                // The hold after the last flight is over: nobody will ask for it again.
                self.flight.clear();
                self.rx.retire_epochs_before(1);
                self.tx.retire_epochs_before(1);
                Ok(())
            }
            Action::None | Action::Done => Ok(()),
        }
    }

    // ---- before the cookie is valid: no state -----------------------------------------------------------------

    /// Reads the epoch-0 `ClientHello` fragments of a datagram without touching any handshake state, and answers
    /// each completed `ClientHello` with a `HelloVerifyRequest` or starts the handshake.
    fn listen(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        let mut hellos: Vec<(u16, u64, Vec<u8>)> = Vec::new();
        for item in split_datagram(datagram) {
            let Ok((header, payload)) = item else {
                break;
            };
            if header.epoch != 0
                || header.content_type != ContentType::Handshake
                || !dtls_version_accepted(RecordVersionPolicy::Strict, 0, false, header.version)
            {
                continue;
            }
            let Ok(fragments) = Fragment::parse_all(payload) else {
                continue;
            };
            for f in fragments {
                if f.msg_type != handshake_type::CLIENT_HELLO {
                    continue;
                }
                if let Some(body) = self.hello_fragment(&f) {
                    hellos.push((f.message_seq, header.sequence, body));
                }
            }
        }
        for (seq, record_sequence, body) in hellos {
            let verdict = if self.require_cookie {
                let bucket = now_ms / self.cookie_period_ms;
                match self
                    .cookies
                    .respond(&self.address, &body, HELLO_VERIFY_VERSION, bucket)
                {
                    Ok(v) => v,
                    Err(_) => continue, // does not parse: nothing to answer, nothing kept
                }
            } else {
                Verdict::Proceed
            };
            match verdict {
                Verdict::HelloVerifyRequest(hvr) => {
                    if let Ok(d) = hello_verify_datagram(seq, record_sequence, &hvr) {
                        self.out.push_back(d);
                    }
                }
                Verdict::Proceed => {
                    if let Err(e) = self.begin(now_ms, seq, record_sequence, &body, datagram) {
                        return Err(self.fail(e));
                    }
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// One `ClientHello` fragment into the bounded scratch buffer; the body once it is complete.
    fn hello_fragment(&mut self, f: &Fragment<'_>) -> Option<Vec<u8>> {
        if f.length as usize > HELLO_BUFFER {
            return None;
        }
        if !matches!(&self.hello_buffer, Some((seq, _)) if *seq == f.message_seq) {
            let limits = Limits {
                max_message_len: HELLO_BUFFER,
                max_buffered_bytes: HELLO_BUFFER,
                max_future_messages: 1,
            };
            self.hello_buffer = Some((f.message_seq, Reassembler::new(limits).ok()?));
        }
        let (_, buffer) = self.hello_buffer.as_mut()?;
        let as_zero = Fragment {
            msg_type: f.msg_type,
            length: f.length,
            message_seq: 0,
            fragment_offset: f.fragment_offset,
            body: f.body,
        };
        if !matches!(buffer.accept(&as_zero), Ok(Accepted::Buffered)) {
            self.hello_buffer = None;
            return None;
        }
        let message = buffer.pop()?;
        self.hello_buffer = None;
        Some(message.body)
    }

    /// A `ClientHello` with a valid cookie (or none required) is complete: state starts here.
    fn begin(
        &mut self,
        now_ms: u64,
        seq: u16,
        record_sequence: u64,
        body: &[u8],
        datagram: &[u8],
    ) -> Result<()> {
        // The initial ServerHello takes the record sequence number of the ClientHello (RFC 6347 section 4.2.1).
        self.seq0 = record_sequence;
        self.hello_seq = seq;
        self.base = seq.wrapping_add(1);
        self.phase = Phase::AwaitKeyExchange;
        self.hello_buffer = None;
        // Mark the records of this datagram in the replay windows; what they carry is handled here.
        let _ = self.rx.open_datagram(datagram);
        let message = dtls_frag::transcript_form(handshake_type::CLIENT_HELLO, seq, body)?;
        let outs = self.engine.handle_handshake(&message)?;
        // The client's hello is processed: epoch 0 records need {254,253} from here on (docs/notes/record-version.md).
        self.rx.set_version_negotiated();
        let action = self.timer.handle_event(
            now_ms,
            dtls_timer::Event::PeerFlightReceived {
                complete: true,
                new: true,
                last: false,
            },
        );
        self.run_action(now_ms, action)?;
        self.apply(now_ms, outs)
    }

    // ---- receiving --------------------------------------------------------------------------------------------

    fn process(&mut self, now_ms: u64, datagram: &[u8]) -> Result<()> {
        let opened = self.rx.open_datagram(datagram);
        if opened.discarded.contains(&DiscardReason::FutureEpoch)
            && self.future.len() < HOLD_LIMIT
            && matches!(
                self.phase,
                Phase::AwaitKeyExchange | Phase::AwaitChangeCipherSpec
            )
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
                if matches!(self.phase, Phase::Established | Phase::Closing) {
                    self.events.push_back(Event::ApplicationData(record.data));
                }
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
            for f in fragments {
                let complete = f.fragment_offset == 0 && f.body.len() == f.length as usize;
                if authenticated
                    && f.msg_type == handshake_type::CLIENT_HELLO
                    && complete
                    && f.message_seq != self.hello_seq
                {
                    // A protected ClientHello is a renegotiation attempt: the engine answers no_renegotiation.
                    let message = dtls_frag::transcript_form(f.msg_type, f.message_seq, f.body)?;
                    let outs = self.engine.handle_handshake(&message)?;
                    self.apply(now_ms, outs)?;
                } else {
                    // A repeat of the client's last flight (its CKE or Finished, or the ClientHello): the client did
                    // not get ours, or we did not get its end.
                    self.peer_duplicate |= !record.repeat;
                }
            }
            return Ok(());
        }
        for f in fragments {
            if f.msg_type == handshake_type::CLIENT_HELLO {
                if f.message_seq == self.hello_seq {
                    self.peer_duplicate |= !record.repeat;
                }
                continue; // the one that started the handshake, repeated, or a stray one: never part of this flight
            }
            let finished = f.msg_type == handshake_type::FINISHED;
            if finished != authenticated {
                if authenticated {
                    return Err(Error::Alert(Alert::UnexpectedMessage));
                }
                continue; // a plaintext Finished is never the Finished
            }
            let numbered = Fragment {
                msg_type: f.msg_type,
                length: f.length,
                message_seq: f.message_seq.wrapping_sub(self.base),
                fragment_offset: f.fragment_offset,
                body: f.body,
            };
            match self.reassembly.accept(&numbered) {
                Ok(Accepted::Stale) => self.peer_duplicate |= !record.repeat,
                Err(e) if authenticated => return Err(e),
                Ok(Accepted::Buffered | Accepted::Dropped) | Err(_) => {}
            }
        }
        while let Some(message) = self.reassembly.pop() {
            let seq = message.message_seq.wrapping_add(self.base);
            self.on_message(now_ms, message.msg_type, seq, &message.body)?;
            if self.is_closed() {
                break;
            }
        }
        Ok(())
    }

    fn on_message(&mut self, now_ms: u64, msg_type: u8, seq: u16, body: &[u8]) -> Result<()> {
        let form = dtls_frag::transcript_form(msg_type, seq, body)?;
        let outs = self.engine.handle_handshake(&form)?;
        match msg_type {
            handshake_type::CLIENT_KEY_EXCHANGE if self.engine.expects_certificate_verify() => {
                // The client presented a certificate: its `CertificateVerify` still comes before its
                // `ChangeCipherSpec`, so a `ChangeCipherSpec` that arrives now is held (RFC 6347 section 4.2.3 lets
                // records of one flight arrive in any order).
                self.apply(now_ms, outs)
            }
            handshake_type::CLIENT_KEY_EXCHANGE | handshake_type::CERTIFICATE_VERIFY => {
                self.phase = Phase::AwaitChangeCipherSpec;
                self.apply(now_ms, outs)?;
                if core::mem::take(&mut self.ccs_pending) {
                    self.change_cipher_spec(now_ms)?;
                }
                Ok(())
            }
            handshake_type::FINISHED => {
                // The client's flight 3 is complete: the timer of flight 2 stops and flight 4 is prepared.
                let action = self.timer.handle_event(
                    now_ms,
                    dtls_timer::Event::PeerFlightReceived {
                        complete: true,
                        new: true,
                        last: false,
                    },
                );
                self.run_action(now_ms, action)?;
                self.apply(now_ms, outs)
            }
            _ => self.apply(now_ms, outs),
        }
    }

    fn on_change_cipher_spec(&mut self, now_ms: u64, record: &DtlsReceived) -> Result<()> {
        if record.epoch != 0 || record.data != [1] {
            return Ok(()); // junk, or a repeat in the unauthenticated epoch
        }
        match self.phase {
            // It overtook the ClientKeyExchange: remembered until that message has been processed.
            Phase::AwaitKeyExchange => {
                self.ccs_pending = true;
                Ok(())
            }
            Phase::AwaitChangeCipherSpec => self.change_cipher_spec(now_ms),
            _ => Ok(()),
        }
    }

    fn change_cipher_spec(&mut self, now_ms: u64) -> Result<()> {
        let outs = self.engine.handle_change_cipher_spec(&[1])?;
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

    // ---- effects of the TLS engine ------------------------------------------------------------------------------

    /// Carries out the engine's outputs in order. A flight, if they make one, replaces the held flight, is sent and
    /// starts the timer (or the hold, when it is the last flight).
    fn apply(&mut self, now_ms: u64, outs: Vec<Output>) -> Result<()> {
        let mut flight: Option<Vec<Item>> = None;
        for output in outs {
            match output {
                Output::Handshake(message) => {
                    let epoch = self.tx.current_epoch();
                    let mut items = flight.take().unwrap_or_default();
                    self.push_message(&mut items, epoch, &message)?;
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
                    self.future.clear();
                    // Epoch 0 stays in both directions, and the flight stays held, for a repeat of the client's
                    // flight 3 (RFC 6347 section 4.2.4, section 4.1).
                }
                Output::Closed => {
                    self.events.push_back(Event::Closed);
                    self.end(Phase::Closed);
                }
            }
        }
        if let Some(items) = flight {
            let last = self.phase == Phase::Established;
            self.send_flight(now_ms, items, last)?;
        }
        Ok(())
    }

    fn write_alert(&mut self, fatal: bool, alert: Alert) {
        let epoch = self.tx.current_epoch();
        let mut datagram = Vec::new();
        if self
            .seal(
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

/// A datagram holding one `HelloVerifyRequest` in an epoch-0 record whose sequence number is the one of the
/// `ClientHello`'s record (RFC 6347 section 4.2.1) and whose `message_seq` is the `ClientHello`'s. It is built from
/// the arguments alone, so building it changes nothing in the server.
fn hello_verify_datagram(
    message_seq: u16,
    record_sequence: u64,
    hvr_body: &[u8],
) -> Result<Vec<u8>> {
    let message = dtls_frag::transcript_form(
        crate::dtls_cookie::HELLO_VERIFY_REQUEST,
        message_seq,
        hvr_body,
    )?;
    let len = u16::try_from(message.len()).map_err(|_| Error::TooLong("record"))?;
    let mut d = Vec::with_capacity(DTLS_HEADER_LEN + message.len());
    d.push(ContentType::Handshake.to_u8());
    d.extend_from_slice(&DTLS12_VERSION.to_be_bytes());
    d.extend_from_slice(&0u16.to_be_bytes());
    d.extend_from_slice(&record_sequence.to_be_bytes()[2..]);
    d.extend_from_slice(&len.to_be_bytes());
    d.extend_from_slice(&message);
    Ok(d)
}
