//! TLS 1.2 session resumption and the keying material exporter of the client engine.
//!
//! This file is a child module of [`crate::tls12`] (declared there with `#[path]`) so that it can reach the engine's
//! private state; everything here is opt in. A connection built with [`Client::new`] or [`Handshake::new`] never
//! offers resumption, never sends the `session_ticket` extension and is byte for byte what it was before this
//! module existed. A connection built with [`Client::new_resuming`] carries a [`Resume12`].
//!
//! # Flows (RFC 5246 section 7.3, figure 2; RFC 5077 section 3.1)
//!
//! * By session id: the `ClientHello` carries the cached session's id. A `ServerHello` that echoes it (RFC 5246
//!   section 7.3) resumes: no `Certificate`, no key exchange, the server sends `ChangeCipherSpec` and `Finished`
//!   first, then the client answers with its own (the order is reversed relative to the full handshake). The key
//!   block comes from the stored main secret and the *fresh* hello randoms (RFC 5246 section 6.3 is the same
//!   derivation, with the old master secret).
//! * By ticket (RFC 5077): the `ClientHello` carries the ticket in a `session_ticket` extension. A session
//!   that has only a ticket gets a client-generated 32-octet `session_id` so the echo says whether the server resumed
//!   (RFC 5077 section 3.4, second paragraph). RFC 5077 is obsolete (RFC 9846 restates no TLS 1.2 ticket text), its
//!   text remains the only source for the extension and `NewSessionTicket`.
//! * Fallback: a `ServerHello` with another `session_id` is a full handshake; the offered session is dropped from
//!   the connection and the ordinary path runs, including the extended main secret requirement of the [`Config`].
//!   A `NewSessionTicket` may follow in either flow (before the server's `ChangeCipherSpec`); the ticket is held
//!   back until the server's `Finished` has verified (RFC 5077 section 3.3).
//!
//! # Extended main secret (RFC 7627 section 5.3, obsolete, superseded by RFC 9846) and the alerts chosen
//!
//! RFC 7627 says the client "MUST abort" without naming an alert. The choices made here:
//!
//! | condition | alert |
//! |---|---|
//! | the resumed `ServerHello` changes the cipher suite | `illegal_parameter` |
//! | it adds the extension to a session that had none (we did not offer it, so it is unsolicited) | `unsupported_extension` |
//! | it drops the extension of a session that had it, or neither had it and legacy resumption is not allowed | `handshake_failure` |
//! | a `NewSessionTicket` without the `session_ticket` extension in the `ServerHello`, or the server's `ChangeCipherSpec` without the promised ticket | `unexpected_message` |
//! | a malformed `NewSessionTicket` | `decode_error` |
//!
//! A session that did not use the extended main secret is not offered (RFC 7627 section 5.3, SHOULD NOT) unless
//! [`Policy12::allow_legacy_without_ems`]. When it is offered the `ClientHello` omits the extension: RFC 7627 says
//! an abbreviated handshake offer MUST carry it, but a server MUST then refuse to resume such a session, so a
//! compliant legacy resumption cannot be asked for any other way. This is the choice [`Session12::offer`] documents.
//! The fallback full handshake of such a connection cannot negotiate the extension either, so it fails under the
//! default [`Config::require_extended_master_secret`].
//!
//! # Time and the store
//!
//! The crate has no clock. [`Resume12`] carries the caller's `now_ms` and [`Client::set_time`] updates it; the
//! creation time of a stored session and the receipt time of a ticket are the last reading. After a completed
//! handshake [`Client::update_store`] puts the session in a [`SessionStore`]; after a fatal failure of a connection
//! that used a stored session it removes it (RFC 5246 section 7.2.2).
//!
//! # Exporter
//!
//! [`Client::export_keying_material`] is RFC 5705 over this connection's randoms and main secret, through
//! [`Tls12Exporter`], with the extended-main-secret flag of the connection: without the extension it is refused
//! unless the caller uses [`Client::export_keying_material_without_ems`] (RFC 7627 section 5.4).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::{
    Authenticator, CipherSuite, Client, Config, Handshake, Output, Random, State as HsState, Step,
    TrafficKeys, dec, derive_key_block, fail, finished_verify_data, msg,
};
use crate::error::{Alert, Error, Result};
use crate::exporter::Tls12Exporter;
use crate::resume::{Policy12, Session12, SessionStore, Ticket12};
use crate::sha2::{Sha256, Sha384};
use crate::tls12_msg::{PrfHash, ServerHello, extension_type, handshake_type};
use crate::wire::{Reader, Writer};
use crate::{ct, tls12_msg};

/// `HandshakeType` `session_ticket`, the `NewSessionTicket` message (RFC 5077 section 3.3).
pub(super) const NEW_SESSION_TICKET: u8 = 4;
/// The `SessionTicket` extension (RFC 5077 section 3.2).
const SESSION_TICKET: u16 = 35;

/// What the caller supplies to resume: the cached session, the policy and the clock. Pass it to
/// [`Client::new_resuming`]; without it resumption is off.
pub struct Resume12 {
    policy: Policy12,
    now_ms: u64,
    session: Option<Session12>,
    tickets: bool,
}

impl core::fmt::Debug for Resume12 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Resume12")
            .field("policy", &self.policy)
            .field("now_ms", &self.now_ms)
            .field("session", &self.session)
            .field("tickets", &self.tickets)
            .finish()
    }
}

impl Resume12 {
    /// Resumption with no cached session yet: the connection is a full handshake that asks for a ticket and whose
    /// session [`Client::update_store`] can keep. `now_ms` is the caller's clock.
    #[must_use]
    pub const fn new(policy: Policy12, now_ms: u64) -> Self {
        Self {
            policy,
            now_ms,
            session: None,
            tickets: true,
        }
    }

    /// Offers `session` (see [`Session12::offer`] for when it is not offered after all).
    #[must_use]
    pub fn with_session(mut self, session: Session12) -> Self {
        self.session = Some(session);
        self
    }

    /// Whether the `ClientHello` carries a `session_ticket` extension (an empty one asks the server for a ticket).
    /// Default `true`; with `false` only session ids are used, unless the cached session holds a ticket.
    #[must_use]
    pub const fn with_tickets(mut self, tickets: bool) -> Self {
        self.tickets = tickets;
        self
    }

    /// Whether a cached session is held to be offered (the connection may resume), as against a fresh connection
    /// that only asks for a ticket.
    pub(crate) const fn holds_session(&self) -> bool {
        self.session.is_some()
    }

    /// Looks `server_name` up in `store` at `now_ms`.
    #[must_use]
    pub fn from_store(
        store: &mut dyn SessionStore,
        server_name: &str,
        policy: Policy12,
        now_ms: u64,
    ) -> Self {
        let mut r = Self::new(policy, now_ms);
        r.session = store.get12(server_name, now_ms);
        r
    }
}

/// The engine's resumption state.
#[allow(clippy::struct_excessive_bools)] // four independent protocol facts, each read separately
pub(super) struct ResumeState {
    policy: Policy12,
    now_ms: u64,
    /// The session offered and not yet accepted or declined.
    offered: Option<Session12>,
    /// The `ClientHello` carried a `session_ticket` extension.
    ticket_offered: bool,
    /// The `ClientHello` carried `extended_master_secret`.
    sent_ems: bool,
    /// The `ServerHello` echoed the `session_ticket` extension: a `NewSessionTicket` must follow.
    ticket_expected: bool,
    ticket_seen: bool,
    /// The server resumed: the session (the original record) and the key set still to install for writing.
    resumed: Option<Session12>,
    resumed_seen: bool,
    pending_write: Option<TrafficKeys>,
    /// A ticket received and not yet confirmed by the server's `Finished`.
    pending_ticket: Option<Ticket12>,
    /// The `session_id` of a full handshake's `ServerHello`.
    server_session_id: Vec<u8>,
    /// What the caller may keep, set when the handshake completes.
    completed: Option<Session12>,
    /// The key of the stored session this connection used, kept for removal after a fatal failure.
    used_key: Option<(String, Vec<u8>)>,
    /// Set after a fatal failure of a connection that used a stored session.
    remove: Option<(String, Vec<u8>)>,
}

/// The `ClientHello`, the `session_id` it carries and the state.
type Started = (Vec<u8>, Vec<u8>, Option<Box<ResumeState>>);

/// Builds the `ClientHello` for a resuming connection; returns it, the `session_id` it carries and the state.
/// With no [`Resume12`] it returns its inputs unchanged.
pub(super) fn start(
    resume: Option<Resume12>,
    rng: &mut dyn Random,
    hello: Vec<u8>,
    config_session_id: &[u8],
    server_name: Option<&str>,
    suites: &[CipherSuite],
) -> Result<Started> {
    let Some(resume) = resume else {
        return Ok((hello, config_session_id.to_vec(), None));
    };
    let plan = plan(
        resume,
        || {
            // RFC 5077 section 3.4: the client MAY generate an id; the echo tells resumption from fallback.
            let mut sid = vec![0u8; 32];
            rng.fill(&mut sid);
            Ok(sid)
        },
        config_session_id,
        server_name,
        suites,
    )?;
    let hello = amend_client_hello(
        &hello,
        &plan.session_id,
        plan.ticket_extension.as_deref(),
        plan.send_ems,
    )?;
    Ok((hello, plan.session_id, Some(plan.state)))
}

/// What a resuming client decided to put in its `ClientHello`, and the state the engine needs to answer the
/// `ServerHello`. Used by [`start`] (the engine builds the hello) and by the combined client of [`crate::tls`], whose
/// `ClientHello` is built by the TLS 1.3 engine.
pub(crate) struct ResumePlan {
    /// The `session_id` the `ClientHello` carries.
    pub(crate) session_id: Vec<u8>,
    /// The body of the `session_ticket` extension to send (the ticket, or empty to ask for one); `None` sends none.
    pub(crate) ticket_extension: Option<Vec<u8>>,
    /// Whether the `ClientHello` carries `extended_master_secret`.
    pub(crate) send_ems: bool,
    pub(super) state: Box<ResumeState>,
}

impl ResumePlan {
    /// Whether the hello offers a cached session for resumption (a ticket-only request does not).
    pub(crate) fn offers_session(&self) -> bool {
        self.state.offered.is_some()
    }
}

/// Decides what a `ClientHello` offers. `fresh_id` makes the 32-octet session id of a ticket-only offer.
pub(crate) fn plan(
    resume: Resume12,
    fresh_id: impl FnOnce() -> Result<Vec<u8>>,
    config_session_id: &[u8],
    server_name: Option<&str>,
    suites: &[CipherSuite],
) -> Result<ResumePlan> {
    let Resume12 {
        policy,
        now_ms,
        session,
        tickets,
    } = resume;
    // A session is only offered to the name it was made for, with a suite this connection still offers.
    let session = session.filter(|s| {
        server_name.is_some_and(|n| n.eq_ignore_ascii_case(&s.server_name))
            && suites.contains(&CipherSuite(s.suite))
    });
    let offer = session.as_ref().and_then(|s| s.offer(now_ms, &policy));
    let (session_id, ticket, send_ems) = match &offer {
        Some(o) => {
            let sid = if o.session_id.is_empty() {
                fresh_id()?
            } else {
                o.session_id.clone()
            };
            (sid, o.ticket.clone(), o.send_extended_main_secret)
        }
        None => (config_session_id.to_vec(), None, true),
    };
    let send_ticket_ext = tickets || ticket.is_some();
    let ticket_extension = send_ticket_ext.then(|| ticket.unwrap_or_default());
    let state = ResumeState {
        policy,
        now_ms,
        offered: if offer.is_some() { session } else { None },
        ticket_offered: send_ticket_ext,
        sent_ems: send_ems,
        ticket_expected: false,
        ticket_seen: false,
        resumed: None,
        resumed_seen: false,
        pending_write: None,
        pending_ticket: None,
        server_session_id: Vec::new(),
        completed: None,
        used_key: None,
        remove: None,
    };
    Ok(ResumePlan {
        session_id,
        ticket_extension,
        send_ems,
        state: Box::new(state),
    })
}

/// Rewrites an encoded `ClientHello`: the `session_id`, the extended main secret extension (dropped when
/// `send_ems` is false) and a trailing `session_ticket` extension (when `ticket` is `Some`).
fn amend_client_hello(
    hello: &[u8],
    session_id: &[u8],
    ticket: Option<&[u8]>,
    send_ems: bool,
) -> Result<Vec<u8>> {
    let (t, body) = tls12_msg::split_handshake(hello)?;
    if t != handshake_type::CLIENT_HELLO {
        return Err(Error::Invalid("not a ClientHello"));
    }
    let mut r = Reader::new(body);
    let version = r.u16()?;
    let random = r.take(32)?;
    let _old_session_id = r.vec8()?;
    let suites = r.vec16()?;
    let compression = r.vec8()?;
    let mut exts = r.vec16()?;
    r.finish()?;
    let mut w = Writer::new();
    w.u16(version);
    w.bytes(random);
    w.vec8(|w| {
        w.bytes(session_id);
        Ok(())
    })?;
    w.vec16(|w| {
        w.bytes(suites.peek_rest());
        Ok(())
    })?;
    w.vec8(|w| {
        w.bytes(compression.peek_rest());
        Ok(())
    })?;
    w.vec16(|w| {
        while !exts.is_empty() {
            let ty = exts.u16()?;
            let data = exts.vec16()?;
            if ty == extension_type::EXTENDED_MASTER_SECRET && !send_ems {
                continue;
            }
            w.u16(ty);
            w.vec16(|w| {
                w.bytes(data.peek_rest());
                Ok(())
            })?;
        }
        if let Some(ticket) = ticket {
            w.u16(SESSION_TICKET);
            w.vec16(|w| {
                w.bytes(ticket);
                Ok(())
            })?;
        }
        Ok(())
    })?;
    tls12_msg::encode_handshake(handshake_type::CLIENT_HELLO, w.as_slice())
}

fn master_array(master: &[u8]) -> Option<[u8; 48]> {
    <[u8; 48]>::try_from(master).ok()
}

impl Handshake {
    /// The resumption hook of the `ServerHello`: removes and checks the `session_ticket` extension from
    /// `sh.extensions` and, when the server echoed the offered `session_id`, completes the resumption setup.
    /// Returns `Ok(true)` when the server resumed (the caller must not continue as a full handshake).
    pub(super) fn on_server_hello_resume(&mut self, sh: &mut ServerHello<'_>) -> Step<bool> {
        let mut ticket_ext = false;
        if let Some(pos) = sh.extensions.iter().position(|(t, _)| *t == SESSION_TICKET) {
            let (_, data) = sh.extensions.remove(pos);
            if sh.extensions.iter().any(|(t, _)| *t == SESSION_TICKET) {
                return fail(Alert::IllegalParameter, "duplicate extension");
            }
            if !self.resume.as_ref().is_some_and(|r| r.ticket_offered) {
                return fail(Alert::UnsupportedExtension, "unsolicited session_ticket");
            }
            if !data.is_empty() {
                return fail(Alert::IllegalParameter, "session_ticket data is not empty");
            }
            ticket_ext = true;
        }
        let Some(r) = self.resume.as_mut() else {
            return Ok(false);
        };
        r.ticket_expected = ticket_ext;
        let echoed = r.offered.is_some() && sh.session_id == self.session_id.as_slice();
        if !echoed {
            // The server chose a full handshake (RFC 5246 section 7.3): the offered session plays no part.
            r.offered = None;
            r.server_session_id = sh.session_id.to_vec();
            return Ok(false);
        }
        let Some(session) = r.offered.take() else {
            return fail(Alert::InternalError, "no offered session");
        };
        let policy = r.policy;
        // The resumed ServerHello must repeat the session's suite, which this connection offered.
        let suite = sh.cipher_suite;
        let Some(params) = suite
            .params()
            .filter(|_| self.suites.contains(&suite) && suite.0 == session.suite)
        else {
            return fail(
                Alert::IllegalParameter,
                "resumed session changed the cipher suite",
            );
        };
        if sh.compression_method != 0 {
            return fail(Alert::IllegalParameter, "compression method is not null");
        }
        let ems = self.check_server_extensions(&sh.extensions)?;
        if let Err(Error::Invalid(why)) = session.check_resumed(suite.0, ems, &policy) {
            let alert = if !session.extended_main_secret && ems {
                Alert::UnsupportedExtension
            } else {
                Alert::HandshakeFailure
            };
            return fail(alert, why);
        }
        let Some(mut master) = master_array(session.main_secret.as_bytes()) else {
            return fail(Alert::InternalError, "stored main secret is not 48 octets");
        };
        self.server_random = *sh.random;
        let (client_keys, server_keys) = derive_key_block(
            suite,
            params.bulk,
            params.prf,
            &master,
            &self.client_random,
            &self.server_random,
        );
        self.master = super::Secret(master.to_vec());
        ct::zeroize(&mut master);
        self.suite = Some((suite, params));
        self.ems = ems;
        self.read_keys = Some(server_keys);
        let Some(r) = self.resume.as_mut() else {
            return fail(Alert::InternalError, "no resumption state");
        };
        r.pending_write = Some(client_keys);
        r.used_key = Some((session.server_name.clone(), session.session_id.clone()));
        r.resumed = Some(session);
        r.resumed_seen = true;
        self.state = HsState::WaitChangeCipherSpec;
        self.refresh_expected_finished()?;
        Ok(true)
    }

    /// `expected_server_finished` over the transcript so far; called when the transcript grows (a
    /// `NewSessionTicket` is part of the hash the server's `Finished` covers, RFC 5077 section 3.3).
    fn refresh_expected_finished(&mut self) -> Step<()> {
        let Some((_, params)) = self.suite else {
            return fail(Alert::InternalError, "no suite");
        };
        let Some(mut master) = master_array(&self.master.0) else {
            return fail(Alert::InternalError, "no main secret");
        };
        let fresh = finished_verify_data(params.prf, &master, false, &self.transcript).to_vec();
        ct::zeroize(&mut self.expected_server_finished);
        self.expected_server_finished = fresh;
        ct::zeroize(&mut master);
        Ok(())
    }

    /// A `NewSessionTicket` (already added to the transcript), accepted only after a `session_ticket` extension in
    /// the `ServerHello` and once.
    pub(super) fn on_new_session_ticket(&mut self, body: &[u8]) -> Step<()> {
        let Some(r) = self.resume.as_mut() else {
            return fail(Alert::UnexpectedMessage, "unexpected NewSessionTicket");
        };
        if !r.ticket_expected || r.ticket_seen {
            return fail(
                Alert::UnexpectedMessage,
                "NewSessionTicket without the session_ticket extension",
            );
        }
        let ticket = dec(Ticket12::decode(body, r.now_ms))?;
        r.ticket_seen = true;
        r.pending_ticket = ticket;
        self.refresh_expected_finished()
    }

    /// The server's `ChangeCipherSpec` while a promised `NewSessionTicket` has not arrived.
    pub(super) fn check_ticket_arrived(&self) -> Step<()> {
        match &self.resume {
            Some(r) if r.ticket_expected && !r.ticket_seen => fail(
                Alert::UnexpectedMessage,
                "NewSessionTicket promised but not sent",
            ),
            _ => Ok(()),
        }
    }

    /// The server's `Finished` verified (and added to the transcript): for a resumed session send the client's
    /// `ChangeCipherSpec` and `Finished` (RFC 5246 section 7.3, figure 2), then establish and capture the session.
    pub(super) fn complete_handshake(&mut self) -> Step<Vec<Output>> {
        let mut out = Vec::new();
        let resumed = self.resume.as_ref().is_some_and(|r| r.resumed.is_some());
        if resumed {
            let Some((_, params)) = self.suite else {
                return fail(Alert::InternalError, "no suite");
            };
            let Some(keys) = self.resume.as_mut().and_then(|r| r.pending_write.take()) else {
                return fail(Alert::InternalError, "no write keys");
            };
            let Some(mut master) = master_array(&self.master.0) else {
                return fail(Alert::InternalError, "no main secret");
            };
            let verify = finished_verify_data(params.prf, &master, true, &self.transcript);
            ct::zeroize(&mut master);
            let finished = dec(msg::encode_handshake(handshake_type::FINISHED, &verify))?;
            self.transcript.extend_from_slice(&finished);
            out.push(Output::ChangeCipherSpec);
            out.push(Output::WriteKeys(keys));
            out.push(Output::Handshake(finished));
        }
        self.state = HsState::Established;
        self.capture_session();
        out.push(Output::Established);
        Ok(out)
    }

    /// Builds what the caller may cache. A ticket replaces the session id (RFC 5077 section 3.4).
    fn capture_session(&mut self) {
        let Some(r) = self.resume.as_mut() else {
            return;
        };
        let ticket = r.pending_ticket.take();
        if let Some(mut session) = r.resumed.take() {
            if ticket.is_some() {
                session.ticket = ticket;
            }
            r.completed = Some(session);
            return;
        }
        let Some(name) = self.server_name.as_deref() else {
            return;
        };
        let session_id: &[u8] = if ticket.is_some() {
            &[]
        } else {
            &r.server_session_id
        };
        if session_id.is_empty() && ticket.is_none() {
            return;
        }
        if let Ok(mut s) = Session12::new(
            session_id,
            &self.master.0,
            self.suite.map_or(0, |(s, _)| s.0),
            self.ems,
            name,
            r.now_ms,
        ) {
            s.ticket = ticket;
            r.used_key = Some((s.server_name.clone(), s.session_id.clone()));
            r.completed = Some(s);
        }
    }

    /// Wipes what must not outlive the connection; after a fatal failure also what must not be reused.
    pub(super) fn forget_resume(&mut self) {
        let failed = self.state == HsState::Failed;
        if let Some(r) = self.resume.as_mut() {
            r.pending_write = None;
            r.pending_ticket = None;
            r.offered = None;
            r.resumed = None;
            if failed {
                r.completed = None;
                r.remove = r.used_key.take();
            }
        }
    }

    /// True when this connection was an abbreviated handshake: the server resumed the offered session.
    #[must_use]
    pub fn resumed(&self) -> bool {
        self.resume.as_ref().is_some_and(|r| r.resumed_seen)
    }

    /// The exporter value of RFC 5705 for this connection.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] before the handshake is complete or after the connection ended; the errors of
    /// [`Tls12Exporter::export`], including [`Error::Unsupported`] when the session has no extended main secret.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        self.exporter(false, label, context, length)
    }

    /// As [`Handshake::export_keying_material`] for a session without the extended main secret too (RFC 7627
    /// section 5.4 forbids such keys for application-level authentication).
    ///
    /// # Errors
    ///
    /// As [`Handshake::export_keying_material`] except for the extended main secret gate.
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
        if !self.accepts_application_data() {
            return Err(Error::Invalid("the handshake is not complete"));
        }
        let (Some((_, params)), Some(master)) = (self.suite, master_array(&self.master.0)) else {
            return Err(Error::Invalid("no main secret"));
        };
        macro_rules! run {
            ($h:ty) => {{
                let e = Tls12Exporter::<$h>::new(
                    &master,
                    self.client_random,
                    self.server_random,
                    self.ems,
                );
                let e = if legacy {
                    e.allow_without_extended_master_secret()
                } else {
                    e
                };
                e.export(label, context, length)
            }};
        }
        match params.prf {
            PrfHash::Sha256 => run!(Sha256),
            PrfHash::Sha384 => run!(Sha384),
        }
    }
}

impl<A: Authenticator> Client<A> {
    /// Starts a connection that resumes (or asks for a ticket), see the module documentation.
    ///
    /// # Errors
    ///
    /// As [`Client::new`]; also a malformed hello cannot occur from the engine's own encoder.
    pub fn new_resuming(
        config: Config,
        rng: Box<dyn Random + Send>,
        auth: A,
        resume: Resume12,
    ) -> Result<Self> {
        Self::new_with(config, rng, auth, Some(resume))
    }

    /// Sets the caller's clock (milliseconds on any monotonic scale, the one the stored sessions use). The
    /// creation time of a session and the receipt time of a ticket are the last reading. No effect without
    /// resumption.
    pub fn set_time(&mut self, now_ms: u64) {
        self.hs.set_time(now_ms);
    }

    /// True when the server resumed the offered session.
    #[must_use]
    pub fn resumed(&self) -> bool {
        self.hs.resumed()
    }

    /// The session a completed handshake produced, to cache (a copy). `None` before completion, after a fatal
    /// failure, and when nothing is resumable (no server-assigned id, no ticket, no server name).
    #[must_use]
    pub fn session(&self) -> Option<Session12> {
        self.hs.session()
    }

    /// Updates `store`: keeps the session of a completed handshake and removes the stored session of a connection
    /// that used one and then failed fatally (RFC 5246 section 7.2.2). Call after completion or failure; it
    /// acts once.
    pub fn update_store(&mut self, store: &mut dyn SessionStore, now_ms: u64) {
        self.hs.update_store(store, now_ms);
    }

    /// The exporter value of RFC 5705 (see [`Handshake::export_keying_material`]).
    ///
    /// # Errors
    ///
    /// As [`Handshake::export_keying_material`].
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        self.hs.export_keying_material(label, context, length)
    }

    /// As [`Client::export_keying_material`] without the extended main secret gate.
    ///
    /// # Errors
    ///
    /// As [`Handshake::export_keying_material_without_ems`].
    pub fn export_keying_material_without_ems(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        length: usize,
    ) -> Result<Vec<u8>> {
        self.hs
            .export_keying_material_without_ems(label, context, length)
    }
}

impl Handshake {
    /// Starts a handshake that resumes (or asks for a ticket); see the module documentation and
    /// [`Handshake::new`].
    ///
    /// # Errors
    ///
    /// As [`Handshake::new`].
    pub fn new_resuming(
        config: Config,
        rng: Box<dyn Random + Send>,
        resume: Resume12,
    ) -> Result<(Self, Vec<u8>)> {
        Self::new_with(config, rng, Some(resume))
    }

    /// Sets the caller's clock; see [`Client::set_time`].
    pub fn set_time(&mut self, now_ms: u64) {
        if let Some(r) = self.resume.as_mut() {
            r.now_ms = now_ms;
        }
    }

    /// The session a completed handshake produced, to cache; see [`Client::session`].
    #[must_use]
    pub fn session(&self) -> Option<Session12> {
        self.resume.as_ref().and_then(|r| r.completed.clone())
    }

    /// Keeps the session of a completed handshake in `store` and removes the stored session of a failed
    /// connection that used it; see [`Client::update_store`].
    pub fn update_store(&mut self, store: &mut dyn SessionStore, now_ms: u64) {
        let Some(r) = self.resume.as_mut() else {
            return;
        };
        if let Some(s) = r.completed.take() {
            store.insert12(s, now_ms);
        }
        if let Some((name, id)) = r.remove.take() {
            store.remove12(&name, &id);
        }
    }
}

impl ResumeState {
    /// Whether the `ClientHello` carried `extended_master_secret` (a legacy resumption offer omits it).
    pub(super) const fn sent_ems(&self) -> bool {
        self.sent_ems
    }
}
