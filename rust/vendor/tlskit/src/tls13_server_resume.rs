//! Server-side TLS 1.3 session resumption for the test-peer server of [`crate::tls13_server`]: stateless tickets
//! sealed under a caller-supplied key, PSK acceptance with `psk_dhe_ke` (and `psk_ke` when the caller allows it),
//! `NewSessionTicket` issuing, externally provisioned PSKs ([`ExternalPskConfig`]) and the 0-RTT policy with its
//! anti-replay defences ([`EarlyDataPolicy`], [`ReplayDefence`], [`AntiReplay`], [`ReplayState`]).
//!
//! Like the server it serves, this is a **test peer** (decision D3): it exists so the loopback tests can drive the
//! crate's own resuming client against a real implementation of the other role. Nothing here is reviewed for hostile
//! networks beyond what is stated below.
//!
//! # Design (RFC 9846 sections 4.3.11, 4.3.9, 4.7.1 and 7.1, read through `rfc_read`; `docs/notes/loopback.md`)
//!
//! * The ticket is self-encrypted and self-authenticated (4.7.1: "a self-encrypted and self-authenticated value"): a
//!   12-octet random nonce, then ChaCha20-Poly1305 over a small record holding the PSK itself, the suite, the issue
//!   time, the lifetime and the `ticket_age_add`, under a [`TicketKey`] the caller supplies. The nonce doubles as the
//!   ticket's identity for the optional single-use [`TicketLedger`]. The server keeps no per-ticket state.
//! * Only `psk_dhe_ke` is accepted (the client's `psk_key_exchange_modes` must list it, otherwise the offer is
//!   ignored and a full handshake is done; a `pre_shared_key` without `psk_key_exchange_modes` aborts, 4.3.9). The
//!   server selects the first identity that opens, belongs to the negotiated KDF hash, is within its lifetime and
//!   its age window and is not spent, and validates only that identity's binder (4.3.11: "SHOULD NOT attempt to
//!   validate multiple binders"), in constant time ([`crate::resume::verify_psk_binder`]). A bad binder aborts the
//!   handshake with `decrypt_error`; every other reason to refuse a ticket is a quiet fall back to a full handshake
//!   (4.3.11: "If no acceptable PSKs are found, the server SHOULD perform a non-PSK handshake").
//! * Early data (0-RTT) is accepted only when the caller sets an [`EarlyDataPolicy`] (default: never, decision D23), the
//!   client offered it, the first identity was selected, the suite and ALPN protocol are those of the PSK, the ticket
//!   age is within the policy's freshness window (section 8.3) and the replay defence of section 8 agrees: single-use
//!   tickets through the [`TicketLedger`] (8.1) or the recording of validated binders in an [`AntiReplay`] store (8.2).
//!   Any failed condition rejects the early data only: the handshake goes on as 1-RTT (4.3.10).
//! * After the client's Finished the server sends [`Resumption13::tickets`] `NewSessionTicket` messages, each with a
//!   fresh `ticket_age_add`, a distinct one-octet `ticket_nonce` and the PSK derived from the resumption secret and
//!   that nonce (4.7.1), with an `early_data` extension holding `max_early_data_size` when a policy is set.
//! * External PSKs ([`ExternalPskConfig`]) are found by identity through a caller-supplied [`PskStore`]; their binders
//!   use the label `ext binder` and their `obfuscated_ticket_age` is ignored (4.3.11). They are never combined with a
//!   certificate: the engine sends no Certificate and no CertificateRequest when one is selected (4.4.2, F.1).
//!
//! The caller supplies the clock ([`Resumption13::now_ms`], set with `set_time` on the server) and the randomness.
#![allow(clippy::doc_markdown)]

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use crate::aead::Aead;
use crate::chacha::ChaCha20Poly1305;
use crate::ct;
use crate::error::{Alert, Error, Result};
use crate::resume::{
    KdfHash, MAX_TICKET_LIFETIME_SECS, PskStore, Secret, deobfuscate_age, resumption_psk,
};
use crate::sha2::{Sha256, Sha384};
use crate::tls12::Random;
use crate::tls13::CipherSuite;
use crate::tls13_keys::HashAlg;
use crate::tls13_msg::{frame, ht};
use crate::wire::Writer;

/// The context string bound into every TLS 1.3 ticket (the AEAD's additional data), so that a TLS 1.2 ticket of
/// [`crate::tls12_server_resume`] sealed under the same key is not a TLS 1.3 ticket.
const CONTEXT13: &[u8] = b"tlskit tls13 ticket v1";
/// The version octet of the sealed record.
const RECORD_VERSION: u8 = 2;
/// Length of the AEAD nonce, which leads the ticket.
pub(crate) const NONCE_LEN: usize = 12;
/// Length of the AEAD tag.
const TAG_LEN: usize = 16;

/// The key that seals tickets: 32 random octets from the caller, shared by the connections that should accept each
/// other's tickets. Its `Debug` is redacted and it is wiped on drop.
pub struct TicketKey([u8; 32]);

impl TicketKey {
    /// Wraps `key`, which must come from a cryptographically secure source.
    #[must_use]
    pub const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    /// `nonce || ChaCha20-Poly1305(plaintext)` with `context` as the additional data.
    pub(crate) fn seal(
        &self,
        context: &[u8],
        nonce: [u8; NONCE_LEN],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let aead = ChaCha20Poly1305::new(&self.0)?;
        let mut buf = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
        buf.extend_from_slice(&nonce);
        buf.extend_from_slice(plaintext);
        buf.extend_from_slice(&[0u8; TAG_LEN]);
        aead.seal(&nonce, context, &mut buf[NONCE_LEN..])?;
        Ok(buf)
    }

    /// The plaintext of a ticket made by [`TicketKey::seal`] with the same `context`, or `None` for anything else
    /// (wrong key, wrong context, altered or truncated: the causes are not told apart).
    pub(crate) fn open(&self, context: &[u8], ticket: &[u8]) -> Option<Vec<u8>> {
        if ticket.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let aead = ChaCha20Poly1305::new(&self.0).ok()?;
        let mut buf = ticket[NONCE_LEN..].to_vec();
        if let Ok(n) = aead.open(&ticket[..NONCE_LEN], context, &mut buf) {
            buf.truncate(n);
            Some(buf)
        } else {
            ct::zeroize(&mut buf);
            None
        }
    }
}

impl fmt::Debug for TicketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TicketKey(<redacted>)")
    }
}

impl Drop for TicketKey {
    fn drop(&mut self) {
        ct::zeroize(&mut self.0);
    }
}

/// The spent ticket identities of a [`TicketLedger`]: a bounded queue the caller's lock protects. Build one with
/// [`LedgerState::new`], put it behind a lock and implement [`SharedLedger`] over that lock (`tlskit-io` has
/// `LockedLedger`).
pub struct LedgerState {
    spent: VecDeque<[u8; NONCE_LEN]>,
    capacity: usize,
}

impl LedgerState {
    /// An empty state remembering up to `capacity` tickets (at least one), forgetting the oldest first.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            spent: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// How many tickets are remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.spent.len()
    }

    /// True when no ticket was spent yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spent.is_empty()
    }

    fn is_spent(&self, id: &[u8; NONCE_LEN]) -> bool {
        self.spent.contains(id)
    }

    /// Records `id` as spent unless it already is; true when this call spent it. One step under the lock, so of two
    /// connections presenting the same ticket at once exactly one gets `true`.
    fn spend(&mut self, id: [u8; NONCE_LEN]) -> bool {
        if self.is_spent(&id) {
            return false;
        }
        if self.spent.len() >= self.capacity {
            self.spent.pop_front();
        }
        self.spent.push_back(id);
        true
    }
}

/// The lock around a [`LedgerState`], supplied by the caller.
///
/// The crate is `no_std` and holds no lock, so a server that is `Send` reaches the ledger its connections share through
/// this trait: implement it over a `Mutex` (`tlskit-io` has `LockedLedger`) or over any other exclusive access. A call
/// of [`SharedLedger::with`] runs `f` **exactly once** with the state, waiting for the lock if need be. An
/// implementation that cannot run `f` makes the ledger refuse every ticket (nothing is reported unspent that was not
/// seen to be), which is a full handshake: the ledger fails closed.
pub trait SharedLedger: Send + Sync {
    /// Runs `f` once with exclusive access to the state.
    fn with(&self, f: &mut dyn FnMut(&mut LedgerState));
}

/// The tickets already spent, shared between connections (a cheap-to-clone, `Send + Sync` handle over a
/// [`SharedLedger`] the caller supplies): with it a ticket is accepted once, even when the connections run on
/// different threads. Without one, a ticket may be replayed until it expires (the client side of this crate spends a
/// ticket once all the same). It keeps at most the capacity of its [`LedgerState`], forgetting the oldest first.
#[derive(Clone)]
pub struct TicketLedger(Arc<dyn SharedLedger>);

impl TicketLedger {
    /// A ledger over the caller's lock, which the handle then owns. Use [`TicketLedger::shared`] to keep access to
    /// it. The capacity is the one the [`LedgerState`] inside the lock was built with.
    #[must_use]
    pub fn new(lock: impl SharedLedger + 'static) -> Self {
        Self(Arc::new(lock))
    }

    /// A ledger over a lock the caller also holds (a clone of the same `Arc`), say to look inside it.
    #[must_use]
    pub fn shared(lock: Arc<dyn SharedLedger>) -> Self {
        Self(lock)
    }

    /// Runs `f` on the state, or `None` when the lock implementation did not run it.
    fn run<R>(&self, f: impl FnOnce(&mut LedgerState) -> R) -> Option<R> {
        let mut f = Some(f);
        let mut out = None;
        self.0.with(&mut |state| {
            if let Some(f) = f.take() {
                out = Some(f(state));
            }
        });
        out
    }

    /// How many tickets are remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.run(|s| s.len()).unwrap_or(0)
    }

    /// True when no ticket was spent yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.run(|s| s.is_empty()).unwrap_or(true)
    }

    /// True when the ticket was spent, or when the lock did not run (fail closed).
    fn is_spent(&self, id: &[u8; NONCE_LEN]) -> bool {
        self.run(|s| s.is_spent(id)).unwrap_or(true)
    }

    /// Spends the ticket; false when it already was, or when the lock did not run (fail closed).
    fn spend(&self, id: [u8; NONCE_LEN]) -> bool {
        self.run(|s| s.spend(id)).unwrap_or(false)
    }
}

impl fmt::Debug for LedgerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LedgerState({} spent)", self.spent.len())
    }
}

impl fmt::Debug for TicketLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TicketLedger({} spent)", self.len())
    }
}

/// What the caller decides about resumption on the server side; pass it to
/// [`ServerHandshake::with_resumption`](crate::tls13_server::ServerHandshake::with_resumption) or
/// [`Server::with_resumption`](crate::tls13_server::Server::with_resumption). Without it a `pre_shared_key` offer is
/// ignored and no `NewSessionTicket` is sent.
pub struct Resumption13 {
    /// The key tickets are sealed under.
    pub key: TicketKey,
    /// `ticket_lifetime` in seconds (1 to 604800; RFC 9846 section 4.7.1: servers MUST NOT send more than 7 days).
    pub lifetime_secs: u32,
    /// How many `NewSessionTicket` messages follow the client's Finished (0 issues none).
    pub tickets: u8,
    /// How far the age the client reports (`obfuscated_ticket_age` minus `ticket_age_add`) may be from the age the
    /// server computes from its own clock before the ticket is refused, in milliseconds.
    pub age_window_ms: u64,
    /// The caller's clock in milliseconds: the issue time of tickets and the reference for their age.
    pub now_ms: u64,
    /// When set, a ticket resumes at most once across every connection sharing the ledger.
    pub ledger: Option<TicketLedger>,
    /// Also accept `psk_ke` (no key exchange, so no forward secrecy for the connection, RFC 9846 appendix F.1) for a
    /// ticket when the client lists it. Off by default: a ticket resumes with `psk_dhe_ke` only.
    pub allow_psk_ke: bool,
    rng: Box<dyn Random + Send>,
}

/// What a ticket that opened allows (its record, checked).
pub(crate) struct Opened {
    /// The PSK.
    pub(crate) psk: Secret,
    /// The server's own view of the ticket's age in milliseconds.
    pub(crate) age_ms: u64,
    /// How far the age the client reported is from `age_ms`.
    pub(crate) skew_ms: u64,
    /// 0-RTT parameters the ticket was issued with.
    pub(crate) early: Option<EarlyOffer>,
}

/// What a PSK allows for 0-RTT: the parameters "associated with the PSK" (RFC 9846 section 4.3.10).
pub(crate) struct EarlyOffer {
    pub(crate) suite: u16,
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) max: u32,
}

impl Resumption13 {
    /// Resumption with one ticket per connection, a lifetime of one hour, an age window of ten seconds and no
    /// ledger. `rng` supplies the nonces and `ticket_age_add` values.
    #[must_use]
    pub fn new(key: TicketKey, rng: Box<dyn Random + Send>) -> Self {
        Self {
            key,
            lifetime_secs: 3600,
            tickets: 1,
            age_window_ms: 10_000,
            now_ms: 0,
            ledger: None,
            allow_psk_ke: false,
            rng,
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.lifetime_secs == 0 || self.lifetime_secs > MAX_TICKET_LIFETIME_SECS {
            return Err(Error::Invalid(
                "ticket lifetime outside 1 to 604800 seconds",
            ));
        }
        Ok(())
    }

    /// The PSK inside `identity` when it is one of ours and acceptable now (the same KDF hash, within its lifetime and
    /// the age window, not spent), else `None`.
    pub(crate) fn open(&self, identity: &[u8], obfuscated: u32, hash: KdfHash) -> Option<Opened> {
        let mut plain = self.key.open(CONTEXT13, identity)?;
        let rec = Record::decode(&plain);
        ct::zeroize(&mut plain);
        let mut rec = rec?;
        // Any ticket resumes only with a suite of the same KDF hash (4.7.1).
        if CipherSuite(rec.suite).hash().map(kdf_of) != Some(hash) || rec.psk.len() != hash.len() {
            return None;
        }
        let age_ms = self.now_ms.checked_sub(rec.issued_ms)?;
        if age_ms >= u64::from(rec.lifetime_secs) * 1000 {
            return None;
        }
        let reported = u64::from(deobfuscate_age(obfuscated, rec.age_add));
        if reported.abs_diff(age_ms) > self.age_window_ms {
            return None;
        }
        if let (Some(ledger), Some(id)) = (&self.ledger, ticket_id(identity)) {
            if ledger.is_spent(&id) {
                return None;
            }
        }
        let early = (rec.early_max != 0).then(|| EarlyOffer {
            suite: rec.suite,
            alpn: rec.alpn.take(),
            max: rec.early_max,
        });
        Some(Opened {
            psk: Secret::new(core::mem::take(&mut rec.psk)),
            age_ms,
            skew_ms: reported.abs_diff(age_ms),
            early,
        })
    }

    /// Spends the ticket `identity` in the ledger, when there is one: false when it was spent already (by another
    /// connection, in the instant since [`Resumption13::open`]) or the ledger could not say. The step that decides.
    pub(crate) fn spend(&self, identity: &[u8]) -> bool {
        match (&self.ledger, ticket_id(identity)) {
            (Some(ledger), Some(id)) => ledger.spend(id),
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    /// True when tickets are single use across connections (a ledger is set): RFC 9846 section 8.1.
    pub(crate) const fn single_use(&self) -> bool {
        self.ledger.is_some()
    }

    /// The `NewSessionTicket` messages (handshake messages with their header) to send after the client's Finished:
    /// [`Resumption13::tickets`] of them, from `resumption_secret`. With `early_max` each carries the `early_data`
    /// extension with that `max_early_data_size` (RFC 9846 section 4.7.1) and its record keeps the ALPN protocol of
    /// this connection, which a 0-RTT handshake with the ticket must select again (section 4.3.10).
    pub(crate) fn issue(
        &mut self,
        resumption_secret: &[u8],
        alg: HashAlg,
        suite: CipherSuite,
        alpn: Option<&[u8]>,
        early_max: Option<u32>,
    ) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for n in 0..self.tickets {
            let nonce = [n];
            let psk = match alg {
                HashAlg::Sha256 => resumption_psk::<Sha256>(resumption_secret, &nonce)?,
                HashAlg::Sha384 => resumption_psk::<Sha384>(resumption_secret, &nonce)?,
            };
            let mut age_add = [0u8; 4];
            self.rng.fill(&mut age_add);
            let age_add = u32::from_be_bytes(age_add);
            let mut seal_nonce = [0u8; NONCE_LEN];
            self.rng.fill(&mut seal_nonce);
            let rec = Record {
                suite: suite.0,
                issued_ms: self.now_ms,
                lifetime_secs: self.lifetime_secs,
                age_add,
                psk: psk.as_bytes().to_vec(),
                early_max: early_max.unwrap_or(0),
                alpn: alpn.map(<[u8]>::to_vec),
            };
            let mut plain = rec.encode()?;
            let ticket = self.key.seal(CONTEXT13, seal_nonce, &plain);
            ct::zeroize(&mut plain);
            let ticket = ticket?;
            let mut w = Writer::new();
            w.u32(self.lifetime_secs);
            w.u32(age_add);
            w.vec8(|w| {
                w.bytes(&nonce);
                Ok(())
            })?;
            w.vec16(|w| {
                w.bytes(&ticket);
                Ok(())
            })?;
            // The one extension this message defines (4.7.1): early_data with max_early_data_size.
            w.vec16(|w| {
                if let Some(max) = early_max {
                    w.u16(42);
                    w.vec16(|w| {
                        w.u32(max);
                        Ok(())
                    })?;
                }
                Ok(())
            })?;
            out.push(frame(ht::NEW_SESSION_TICKET, w.as_slice())?);
        }
        Ok(out)
    }
}

impl fmt::Debug for Resumption13 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resumption13")
            .field("lifetime_secs", &self.lifetime_secs)
            .field("tickets", &self.tickets)
            .field("age_window_ms", &self.age_window_ms)
            .field("ledger", &self.ledger)
            .finish_non_exhaustive()
    }
}

const fn kdf_of(alg: HashAlg) -> KdfHash {
    match alg {
        HashAlg::Sha256 => KdfHash::Sha256,
        HashAlg::Sha384 => KdfHash::Sha384,
    }
}

/// The identity a ledger remembers: the nonce that leads the ticket.
fn ticket_id(identity: &[u8]) -> Option<[u8; NONCE_LEN]> {
    identity.get(..NONCE_LEN)?.try_into().ok()
}

/// A PSK the server selected.
pub(crate) struct Accepted {
    /// `selected_identity`.
    pub(crate) index: u16,
    /// The PSK that goes into the Early Secret.
    pub(crate) psk: Secret,
    /// A ticket or an external PSK.
    pub(crate) kind: crate::resume::PskKind,
    /// `psk_ke` was selected: no `key_share` and no (EC)DHE secret.
    pub(crate) ke: bool,
    /// The validated binder of this identity (RFC 9846 section 8.2: the storage key of ClientHello recording is
    /// derived only from validated parts).
    pub(crate) binder: Vec<u8>,
    /// The identity the client sent for it.
    pub(crate) identity: Vec<u8>,
    /// What the PSK allows for 0-RTT, before the policy and the ClientHello are checked.
    pub(crate) early: Option<EarlyOffer>,
    /// A ticket's own age in milliseconds by the server's clock, and how far the client's reported age is from it
    /// (an external PSK has none).
    pub(crate) age: Option<(u64, u64)>,
}

/// What a ticket holds (the plaintext that is sealed).
struct Record {
    suite: u16,
    issued_ms: u64,
    lifetime_secs: u32,
    age_add: u32,
    psk: Vec<u8>,
    /// `max_early_data_size` the ticket was issued with (zero: no early data).
    early_max: u32,
    /// The ALPN protocol of the connection that issued the ticket.
    alpn: Option<Vec<u8>>,
}

impl Record {
    fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(RECORD_VERSION);
        w.u16(self.suite);
        w.bytes(&self.issued_ms.to_be_bytes());
        w.u32(self.lifetime_secs);
        w.u32(self.age_add);
        w.vec8(|w| {
            w.bytes(&self.psk);
            Ok(())
        })?;
        w.u32(self.early_max);
        // ALPN protocol names are 1 to 255 octets, so an empty vector is "none".
        w.vec8(|w| {
            if let Some(p) = &self.alpn {
                w.bytes(p);
            }
            Ok(())
        })?;
        Ok(w.into_vec())
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = crate::wire::Reader::new(b);
        if r.u8().ok()? != RECORD_VERSION {
            return None;
        }
        let suite = r.u16().ok()?;
        let hi = r.u32().ok()?;
        let lo = r.u32().ok()?;
        let lifetime_secs = r.u32().ok()?;
        let age_add = r.u32().ok()?;
        let psk = r.vec8().ok()?.rest().to_vec();
        let early_max = r.u32().ok()?;
        let alpn = r.vec8().ok()?.rest().to_vec();
        r.finish().ok()?;
        Some(Self {
            suite,
            issued_ms: (u64::from(hi) << 32) | u64::from(lo),
            lifetime_secs,
            age_add,
            psk,
            early_max,
            alpn: (!alpn.is_empty()).then_some(alpn),
        })
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        ct::zeroize(&mut self.psk);
    }
}

/// The modes a `psk_key_exchange_modes` `extension_data` lists: `(psk_ke, psk_dhe_ke)` (RFC 9846 section 4.3.9). An
/// unknown mode is ignored (the server just cannot select it).
///
/// # Errors
///
/// `decode_error` for a body that is not `ke_modes<1..255>`.
pub(crate) fn parse_modes(data: &[u8]) -> Result<(bool, bool)> {
    let mut r = crate::wire::Reader::new(data);
    let modes = r
        .vec8()
        .map_err(|_| Error::Alert(Alert::DecodeError))?
        .rest();
    r.finish().map_err(|_| Error::Alert(Alert::DecodeError))?;
    if modes.is_empty() {
        return Err(Error::Alert(Alert::DecodeError));
    }
    Ok((
        modes.contains(&crate::resume::PskKeyExchangeMode::PskKe.to_u8()),
        modes.contains(&crate::resume::PskKeyExchangeMode::PskDheKe.to_u8()),
    ))
}

// ---------------------------------------------------------------------------------------------------------------
// External PSKs.

/// The externally provisioned PSKs a server accepts, and with which key exchange modes (RFC 9846 sections 2.2, 4.3.9
/// and 4.3.11). Pass it to
/// [`ServerHandshake::with_external_psks`](crate::tls13_server::ServerHandshake::with_external_psks).
///
/// The client names a PSK by identity; the server finds it through the caller's [`PskStore`], verifies the binder (label
/// `ext binder`, constant time) and ignores the `obfuscated_ticket_age`. An identity the store does not know is
/// ignored like an unknown ticket. A connection with an external PSK has no certificate and no CertificateRequest
/// (section 4.4.2 and appendix F.1), so a server that wants nothing else sets [`ExternalPskConfig::psk_only`].
pub struct ExternalPskConfig {
    pub(crate) store: Box<dyn PskStore + Send>,
    /// Accept `psk_ke` (no key exchange: no forward secrecy, appendix F.1). Default true.
    pub psk_ke: bool,
    /// Accept `psk_dhe_ke`. Default true. When the client lists both and sent a usable `key_share`, this is preferred.
    pub psk_dhe_ke: bool,
    /// A ClientHello that offers no acceptable PSK is refused with `unknown_psk_identity` instead of answered with a
    /// certificate handshake. Default false.
    pub psk_only: bool,
}

impl ExternalPskConfig {
    /// Both key exchange modes accepted, a certificate handshake as the fallback.
    #[must_use]
    pub fn new(store: Box<dyn PskStore + Send>) -> Self {
        Self {
            store,
            psk_ke: true,
            psk_dhe_ke: true,
            psk_only: false,
        }
    }
}

impl fmt::Debug for ExternalPskConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalPskConfig")
            .field("psk_ke", &self.psk_ke)
            .field("psk_dhe_ke", &self.psk_dhe_ke)
            .field("psk_only", &self.psk_only)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0-RTT policy and anti-replay.

/// What an anti-replay store is asked about a ClientHello that asks for 0-RTT (RFC 9846 section 8.2).
#[derive(Debug)]
pub struct ReplayQuery<'a> {
    /// The binder of the selected PSK, already validated: "the server MUST derive the storage key only from validated
    /// sections of the ClientHello" (section 8.2). It is a MAC over the ClientHello up to the binders, so it commits to
    /// the client's random and key shares as well.
    pub binder: &'a [u8],
    /// The identity of the selected PSK (a ticket or an external identity), for stores that want it.
    pub identity: &'a [u8],
    /// The server's clock, in milliseconds on the caller's scale.
    pub now_ms: u64,
    /// The server's own view of the ticket's age in milliseconds, already within the freshness window. `None` for an
    /// external PSK, whose ClientHello carries no age: nothing bounds when such a ClientHello was first sent, so a
    /// store must keep its key as long as it can.
    pub ticket_age_ms: Option<u64>,
    /// The freshness window of the policy ([`EarlyDataPolicy::freshness_window_ms`]): an entry must outlive twice
    /// this, the span in which a replayed ClientHello can still look fresh.
    pub freshness_window_ms: u64,
}

/// The ClientHello recording of RFC 9846 section 8.2: remember the validated binders of the 0-RTT ClientHellos and
/// refuse a repeat.
///
/// `record` decides whether the 0-RTT data of this ClientHello may be accepted: `true` means "not seen before, and now
/// recorded", `false` means "a repeat, or I cannot tell". A `false` rejects the early data only; the handshake goes on
/// (section 8.2: a store with false positives "MUST NOT abort the handshake"). An implementation that cannot answer
/// (full, unavailable) must say `false`: fail closed. The store is the caller's (a cluster-wide one for a deployment
/// with several servers: the guarantee is "at most once per server instance", section 8, and a store shared between
/// instances improves it to once overall).
pub trait AntiReplay: Send {
    /// Records the ClientHello and returns true, or returns false for a repeat.
    fn record(&mut self, query: &ReplayQuery<'_>) -> bool;
}

/// A bounded in-memory [`AntiReplay`] store with the rules of RFC 9846 section 8.2:
///
/// * it **rejects 0-RTT after a fresh start** until the recording window has passed (`started_ms` plus the retention),
///   "as long as any portion of their recording window overlaps the startup time";
/// * it keeps the binder of a ticket's ClientHello for twice the freshness window (or `retain_ms`, if longer), after
///   which the freshness check of the engine (section 8.3) refuses a replay by itself;
/// * it keeps the binder of an external PSK's ClientHello for as long as it lives: such a ClientHello carries no age,
///   so nothing else limits a replay. A restart loses them, which is why 0-RTT with external PSKs wants a store the
///   caller persists, or fresh PSKs per deployment;
/// * when full it rejects (never evicts something it may still be asked about).
///
/// To share one between connections, put it behind a lock the caller owns and implement [`AntiReplay`] for a handle
/// to that.
pub struct ReplayState {
    entries: VecDeque<(Vec<u8>, Option<u64>)>,
    capacity: usize,
    retain_ms: u64,
    started_ms: u64,
}

impl ReplayState {
    /// A store that starts at `started_ms` (on the caller's clock: the moment the server instance started), holds at most
    /// `capacity` entries (at least one) and keeps a ticket's entry for at least `retain_ms`.
    #[must_use]
    pub fn new(retain_ms: u64, capacity: usize, started_ms: u64) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity: capacity.max(1),
            retain_ms,
            started_ms,
        }
    }

    /// How many ClientHellos are remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when none is remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl fmt::Debug for ReplayState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReplayState({}/{})", self.entries.len(), self.capacity)
    }
}

impl AntiReplay for ReplayState {
    fn record(&mut self, q: &ReplayQuery<'_>) -> bool {
        let retain = self.retain_ms.max(q.freshness_window_ms.saturating_mul(2));
        // A fresh start: replays sent before it cannot be told from new ones while the window overlaps it (8.2).
        if q.now_ms < self.started_ms.saturating_add(retain) {
            return false;
        }
        self.entries
            .retain(|(_, expires)| expires.is_none_or(|t| t > q.now_ms));
        if self.entries.iter().any(|(k, _)| k.as_slice() == q.binder) {
            return false;
        }
        if self.entries.len() >= self.capacity {
            return false;
        }
        let expires = q.ticket_age_ms.map(|_| q.now_ms.saturating_add(retain));
        self.entries.push_back((q.binder.to_vec(), expires));
        true
    }
}

/// How a server keeps 0-RTT from being accepted twice (RFC 9846 section 8).
pub enum ReplayDefence {
    /// Single-use tickets (section 8.1): needs a ledger on the [`Resumption13`] ([`Resumption13::ledger`], which the
    /// engine spends from when it accepts the PSK) and covers tickets only. 0-RTT with an external PSK is refused
    /// under this defence: nothing makes its ClientHello unique.
    SingleUseTickets,
    /// ClientHello recording (section 8.2) in the caller's store, for tickets and external PSKs.
    ClientHelloRecording(Box<dyn AntiReplay + Send>),
}

impl fmt::Debug for ReplayDefence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SingleUseTickets => f.write_str("SingleUseTickets"),
            Self::ClientHelloRecording(_) => f.write_str("ClientHelloRecording"),
        }
    }
}

/// The server's 0-RTT settings: **off unless this is given** (decision D23), and then only for a ClientHello that
/// passes every check of RFC 9846 sections 4.3.10 and 8. Pass it to
/// [`ServerHandshake::with_early_data`](crate::tls13_server::ServerHandshake::with_early_data).
#[derive(Debug)]
pub struct EarlyDataPolicy {
    /// `max_early_data_size`: what the server announces in a ticket's `early_data` extension and enforces (a connection that
    /// sends more ends with `unexpected_message`, section 4.7.1). For an external PSK the smaller of this and the
    /// size provisioned with the PSK.
    pub max_early_data_size: u32,
    /// How far the age the client reports (`obfuscated_ticket_age` minus `ticket_age_add`) may be from the age the server
    /// computes, in milliseconds, for 0-RTT (section 8.3; "on the order of ten seconds" for the Internet). Outside it
    /// the PSK is still accepted for 1-RTT and the early data is rejected. It cannot exceed
    /// [`Resumption13::age_window_ms`], which refuses the ticket altogether.
    pub freshness_window_ms: u64,
    /// The defence against replay; without a working one no early data is accepted.
    pub replay: ReplayDefence,
}

impl EarlyDataPolicy {
    /// A policy with a freshness window of ten seconds.
    #[must_use]
    pub const fn new(max_early_data_size: u32, replay: ReplayDefence) -> Self {
        Self {
            max_early_data_size,
            freshness_window_ms: 10_000,
            replay,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;

    /// The caller's lock, as a test supplies it.
    struct Locked(std::sync::Mutex<LedgerState>);

    impl SharedLedger for Locked {
        fn with(&self, f: &mut dyn FnMut(&mut LedgerState)) {
            f(&mut self.0.lock().unwrap());
        }
    }

    fn ledger(capacity: usize) -> TicketLedger {
        TicketLedger::new(Locked(std::sync::Mutex::new(LedgerState::new(capacity))))
    }

    #[test]
    fn a_ticket_opens_only_under_its_key_and_context() {
        let key = TicketKey::new([7; 32]);
        let nonce = [9u8; NONCE_LEN];
        let ticket = key.seal(CONTEXT13, nonce, b"state").unwrap();
        assert_eq!(&ticket[..NONCE_LEN], &nonce, "the nonce leads the ticket");
        assert_eq!(ticket.len(), NONCE_LEN + 5 + TAG_LEN);
        assert_eq!(key.open(CONTEXT13, &ticket).as_deref(), Some(&b"state"[..]));
        // Another key, another context, a flipped bit anywhere and every truncation are the same refusal.
        assert!(TicketKey::new([8; 32]).open(CONTEXT13, &ticket).is_none());
        assert!(key.open(b"tlskit tls12 ticket v1", &ticket).is_none());
        assert!(key.open(b"", &ticket).is_none());
        for i in 0..ticket.len() {
            let mut t = ticket.clone();
            t[i] ^= 1;
            assert!(key.open(CONTEXT13, &t).is_none(), "bit flip at {i}");
        }
        for n in 0..ticket.len() {
            assert!(key.open(CONTEXT13, &ticket[..n]).is_none(), "cut at {n}");
        }
    }

    #[test]
    fn the_ledger_remembers_in_order_and_forgets_the_oldest() {
        let l = ledger(2);
        assert!(l.is_empty());
        assert!(l.spend([1; NONCE_LEN]));
        assert!(l.spend([2; NONCE_LEN]));
        assert!(!l.spend([2; NONCE_LEN]), "a second spend is refused");
        assert!(l.is_spent(&[1; NONCE_LEN]) && l.is_spent(&[2; NONCE_LEN]));
        assert!(l.spend([3; NONCE_LEN]));
        assert_eq!(l.len(), 2);
        assert!(!l.is_spent(&[1; NONCE_LEN]), "the oldest is forgotten");
        assert!(l.is_spent(&[3; NONCE_LEN]));
        // A handle shares the state.
        let h = l.clone();
        assert!(h.spend([4; NONCE_LEN]));
        assert!(l.is_spent(&[4; NONCE_LEN]));
    }

    #[test]
    fn psk_key_exchange_modes_are_decoded_strictly() {
        assert_eq!(parse_modes(&[1, 1]).unwrap(), (false, true));
        assert_eq!(parse_modes(&[2, 0, 1]).unwrap(), (true, true));
        assert_eq!(parse_modes(&[1, 0]).unwrap(), (true, false));
        for bad in [&[0u8][..], &[], &[1], &[2, 1], &[1, 1, 9]] {
            assert_eq!(
                parse_modes(bad).unwrap_err(),
                Error::Alert(Alert::DecodeError),
                "{bad:?}"
            );
        }
    }
}
