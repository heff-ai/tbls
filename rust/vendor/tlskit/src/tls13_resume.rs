//! TLS 1.3 session resumption, external PSKs, early data and the exporter for the client engine: the pieces of
//! [`crate::tls13::Handshake`] that deal with tickets and PSKs (RFC 9846 sections 4.3.9 to 4.3.11, 4.7.1 and 7.1) and with
//! `export_keying_material` (section 7.5).
//!
//! The engine keeps one [`ResumeState`]. It does nothing until the caller opts in with a [`ResumeConfig`] or a
//! [`PskConfig`]: without one, no `pre_shared_key` is offered and a `NewSessionTicket` is checked and dropped. With one:
//!
//! * a ticket the caller took out of a [`SessionStore`] and the external PSKs of [`PskConfig::external`] are offered, in
//!   that order, each with its own binder (the label `res binder` for a ticket, `ext binder` for an external PSK, section
//!   7.1), the obfuscated ticket age (zero for an external PSK, section 4.3.11) and the binder over the truncated
//!   ClientHello. `psk_key_exchange_modes` is `psk_dhe_ke` unless the caller lists others in
//!   [`crate::tls13::ClientExtension::PskKeyExchangeModes`]; with `psk_ke` listed a server may answer with no `key_share`;
//! * `early_data` is offered only when [`PskConfig::early_data`] is set and the first PSK allows it (section 4.3.10);
//! * after a HelloRetryRequest the binders are recomputed over
//!   `ClientHello1 (as message_hash), HelloRetryRequest, Truncate(ClientHello2)` (section 4.3.11.2), the ticket age is
//!   recomputed, `early_data` is dropped and a PSK whose hash differs from the one the server chose is dropped
//!   (section 4.2.2);
//! * a ServerHello without `pre_shared_key` is an ordinary full handshake (a ticket is spent either way), unless
//!   [`PskConfig::psk_only`] says the connection must use a PSK;
//! * received `NewSessionTicket` messages become [`Ticket13`] values the caller moves into its store.
#![allow(clippy::doc_markdown)]

use alloc::vec::Vec;

use crate::error::{Alert, Error, Result};
use crate::exporter::Tls13Exporter;
use crate::resume::{
    EarlyDataParams, EarlyDataSecrets, ExternalPsk, KdfHash, NewSessionTicket, OfferedPsks,
    PskIdentity, PskKind, SessionStore, Ticket13, early_data_secrets, psk_binder_for,
};
use crate::sha2::{Sha256, Sha384};
use crate::tls13::{CipherSuite, ClientExtension, Config};
use crate::tls13_keys::HashAlg;
use crate::tls13_msg::ht;

/// How many received tickets one connection keeps; the server may send many and a hostile one must not grow memory.
const MAX_KEPT_TICKETS: usize = 8;

/// What the caller decides about resumption for one connection (off unless this is given).
#[derive(Debug)]
pub struct ResumeConfig {
    /// The ticket to offer, moved out of a [`SessionStore`] (a TLS 1.3 ticket is single use). Its server name must
    /// equal [`Config::server_name`].
    pub ticket: Option<Ticket13>,
    /// The caller's clock in milliseconds: the ticket age is measured against it, and received tickets are stamped
    /// with it (see `Handshake::set_time_ms`).
    pub now_ms: u64,
    /// Keep the `NewSessionTicket` messages the server sends, for [`Handshake::take_tickets`].
    ///
    /// [`Handshake::take_tickets`]: crate::tls13::Handshake::take_tickets
    pub store_tickets: bool,
}

impl ResumeConfig {
    /// Resumption off: no ticket offered, none kept.
    #[must_use]
    pub const fn off() -> Self {
        Self {
            ticket: None,
            now_ms: 0,
            store_tickets: false,
        }
    }

    /// Offers the ticket `store` holds for `server_name` (if any, unexpired at `now_ms`; it is removed from the
    /// store) and keeps the tickets this connection receives.
    pub fn from_store(store: &mut dyn SessionStore, server_name: &str, now_ms: u64) -> Self {
        Self {
            ticket: store.take(server_name, now_ms),
            now_ms,
            store_tickets: true,
        }
    }
}

/// External PSKs and early data for one client connection (RFC 9846 sections 4.3.10 and 4.3.11). The default offers
/// neither. It goes to [`crate::tls13::Handshake::new_with_psks`] or [`crate::tls13::Client::new_with_psks`], next to a
/// [`ResumeConfig`] (whose ticket, if any, is offered first).
#[derive(Debug, Default)]
pub struct PskConfig {
    /// Externally provisioned PSKs to offer, after the ticket of the [`ResumeConfig`] (if one is given), in this order.
    /// Their KDF hash must be the hash of one of the offered cipher suites. The caller's clock does not matter for
    /// them: the `obfuscated_ticket_age` is zero (section 4.3.11).
    pub external: Vec<ExternalPsk>,
    /// The connection must use a PSK: a ServerHello that does not select one, and a HelloRetryRequest after which no
    /// PSK is left to offer, end the handshake with `handshake_failure`. Off (the default), a server that declines
    /// the PSKs runs a full handshake with a certificate (which the caller's `Authenticator` then judges: a PSK is
    /// never combined with certificate authentication, RFC 9846 appendix F.1). With it, `supported_groups`,
    /// `key_share` and `signature_algorithms` may be left out of [`Config::extensions`] (a PSK-only ClientHello,
    /// section 9.2), and then only `psk_ke` can be used.
    pub psk_only: bool,
    /// Offer `early_data` (0-RTT) when the first PSK offered allows it: a ticket that carried the `early_data`
    /// extension, or an external PSK given [`ExternalPsk::with_early_data`]. The data itself is sent with
    /// [`crate::tls13::Client::send_early_data`] and is only as safe as the application makes it (section 8, appendix
    /// F.5: it can be replayed).
    pub early_data: bool,
}

/// One PSK the client may offer.
enum Offer {
    Ticket(Ticket13),
    External(ExternalPsk),
}

impl Offer {
    const fn kind(&self) -> PskKind {
        match self {
            Self::Ticket(_) => PskKind::Resumption,
            Self::External(_) => PskKind::External,
        }
    }

    fn identity(&self) -> &[u8] {
        match self {
            Self::Ticket(t) => t.identity(),
            Self::External(e) => e.identity(),
        }
    }

    fn psk(&self) -> &[u8] {
        match self {
            Self::Ticket(t) => t.psk(),
            Self::External(e) => e.secret(),
        }
    }

    const fn hash(&self) -> KdfHash {
        match self {
            Self::Ticket(t) => t.hash(),
            Self::External(e) => e.hash(),
        }
    }

    const fn early(&self) -> Option<&EarlyDataParams> {
        match self {
            Self::Ticket(t) => t.early_data(),
            Self::External(e) => e.early_data(),
        }
    }

    /// The `obfuscated_ticket_age`: the age plus `ticket_age_add` for a ticket, zero for an external identity.
    fn obfuscated_age(&self, now_ms: u64) -> Result<u32> {
        match self {
            Self::Ticket(t) => t.obfuscated_age(now_ms),
            Self::External(_) => Ok(0),
        }
    }
}

/// The PSK the server selected.
pub(crate) struct Used {
    /// The PSK octets for the Early Secret (a copy: the offers are dropped and wiped).
    pub(crate) psk: crate::resume::Secret,
    /// Which binder label and which kind of PSK it was.
    pub(crate) kind: PskKind,
    /// The index in the identities of the ClientHello the server answered.
    pub(crate) index: usize,
}

/// The resumption state of one client connection.
#[derive(Default)]
pub(crate) struct ResumeState {
    store_tickets: bool,
    now_ms: u64,
    /// The PSKs still available to offer (spent when the ServerHello arrives).
    offers: Vec<Offer>,
    /// `message_hash(ClientHello1) || HelloRetryRequest`, the binder transcript prefix of ClientHello2.
    prefix: Vec<u8>,
    /// The indices into `offers` of the identities of the latest ClientHello, in wire order.
    sent: Vec<usize>,
    /// The server accepted a PSK, of this kind.
    accepted: Option<PskKind>,
    psk_only: bool,
    early_wanted: bool,
    tickets: Vec<Ticket13>,
}

const fn kdf(alg: HashAlg) -> KdfHash {
    match alg {
        HashAlg::Sha256 => KdfHash::Sha256,
        HashAlg::Sha384 => KdfHash::Sha384,
    }
}

pub(crate) const fn alg_of(h: KdfHash) -> HashAlg {
    match h {
        KdfHash::Sha256 => HashAlg::Sha256,
        KdfHash::Sha384 => HashAlg::Sha384,
    }
}

impl ResumeState {
    /// Validates `rc` and `psk` against the configuration and keeps what the engine needs.
    ///
    /// A ticket whose KDF hash no offered cipher suite has is dropped (nothing could be negotiated with it).
    ///
    /// # Errors
    ///
    /// `Error::Invalid` when the ticket is for another server name, when `psk_key_exchange_modes` is listed without
    /// a mode that works with the offer (`psk_dhe_ke` needs a `key_share` entry in the extension list), when an
    /// external PSK has no offered cipher suite with its hash, when the suite of the early-data parameters is not
    /// offered or has another hash than the PSK, or when `psk_only` is set and nothing could be offered.
    pub(crate) fn new(rc: ResumeConfig, psk: PskConfig, cfg: &Config) -> Result<Self> {
        let mut st = Self {
            store_tickets: rc.store_tickets,
            now_ms: rc.now_ms,
            psk_only: psk.psk_only,
            ..Self::default()
        };
        let hash_offered = |h: KdfHash| {
            cfg.cipher_suites
                .iter()
                .filter_map(|s| s.hash())
                .any(|a| kdf(a) == h)
        };
        if let Some(ticket) = rc.ticket {
            let name = cfg
                .server_name
                .as_deref()
                .ok_or(Error::Invalid("resumption needs a server name"))?;
            if !ticket.server_name().eq_ignore_ascii_case(name) {
                return Err(Error::Invalid("ticket is for another server name"));
            }
            if hash_offered(ticket.hash()) {
                st.offers.push(Offer::Ticket(ticket));
            }
        }
        for e in psk.external {
            if !hash_offered(e.hash()) {
                return Err(Error::Invalid(
                    "no offered cipher suite has the hash of the external PSK",
                ));
            }
            st.offers.push(Offer::External(e));
        }
        if st.offers.is_empty() {
            if st.psk_only {
                return Err(Error::Invalid("psk_only without a PSK to offer"));
            }
            return Ok(st);
        }
        // The modes the caller listed must leave a way to finish: psk_dhe_ke needs a key_share to be possible.
        let has_key_share = cfg
            .extensions
            .iter()
            .any(|e| matches!(e, ClientExtension::KeyShare));
        for e in &cfg.extensions {
            if let ClientExtension::PskKeyExchangeModes(m) = e {
                if m.iter().any(|b| *b > 1) {
                    return Err(Error::Invalid("unknown psk_key_exchange_mode"));
                }
                if !m.contains(&1) && !m.contains(&0) {
                    return Err(Error::Invalid("psk_key_exchange_modes lists no mode"));
                }
                if m.contains(&1) && !has_key_share {
                    return Err(Error::Invalid("psk_dhe_ke needs a key_share extension"));
                }
            }
        }
        if st.offers.iter().any(|o| o.early().is_some()) || psk.early_data {
            // The early-data suite must be offered, and use the hash of its PSK.
            if let Some(first) = st.offers.first() {
                if let Some(p) = first.early() {
                    let ok = cfg.cipher_suites.contains(&CipherSuite(p.suite))
                        && CipherSuite(p.suite)
                            .hash()
                            .is_some_and(|a| kdf(a) == first.hash());
                    if !ok && psk.early_data {
                        return Err(Error::Invalid(
                            "the early data suite is not offered or has another hash than the PSK",
                        ));
                    }
                }
            }
        }
        st.early_wanted = psk.early_data;
        Ok(st)
    }

    /// True when the configuration needs a `psk_key_exchange_modes` entry added (a PSK is offered and the caller
    /// listed none).
    pub(crate) fn wants_modes(&self, cfg: &Config) -> bool {
        !self.offers.is_empty()
            && !cfg
                .extensions
                .iter()
                .any(|e| matches!(e, ClientExtension::PskKeyExchangeModes(_)))
    }

    /// True when `early_data` is to be offered in the first ClientHello: the caller asked and the first PSK allows it.
    pub(crate) fn early_candidate(&self) -> Option<&EarlyDataParams> {
        if !self.early_wanted {
            return None;
        }
        self.offers.first().and_then(Offer::early)
    }

    /// True when the first PSK is among those in the ClientHello being built (it was not expired or filtered out).
    pub(crate) fn first_is_offered(&self) -> bool {
        self.sent.first() == Some(&0)
    }

    /// True when the caller asked for early data (whether or not the first PSK allows it).
    pub(crate) const fn early_wanted(&self) -> bool {
        self.early_wanted
    }

    pub(crate) fn set_time_ms(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    /// True when the server accepted a PSK, of either kind.
    pub(crate) const fn resumed(&self) -> bool {
        self.accepted.is_some()
    }

    /// The kind of the PSK the server accepted.
    pub(crate) const fn accepted(&self) -> Option<PskKind> {
        self.accepted
    }

    pub(crate) fn take_tickets(&mut self) -> Vec<Ticket13> {
        core::mem::take(&mut self.tickets)
    }

    /// The binder transcript prefix after a HelloRetryRequest: the `message_hash` message built from the digest of
    /// ClientHello1 under the hash the server chose, then the HelloRetryRequest (section 4.1, 4.3.11.2).
    pub(crate) fn set_retry_prefix(&mut self, h1: &[u8], hrr: &[u8]) -> Result<()> {
        let len = u8::try_from(h1.len()).map_err(|_| Error::TooLong("hash"))?;
        let mut p = Vec::with_capacity(4 + h1.len() + hrr.len());
        p.extend_from_slice(&[ht::MESSAGE_HASH, 0, 0, len]);
        p.extend_from_slice(h1);
        p.extend_from_slice(hrr);
        self.prefix = p;
        Ok(())
    }

    /// The `pre_shared_key` extension for the ClientHello being built, with zeroed binders, or `None` when no PSK is
    /// offered (none given, spent, expired, or incompatible with the hash a HelloRetryRequest chose).
    ///
    /// # Errors
    ///
    /// `handshake_failure` when [`PskConfig::psk_only`] is set and no PSK is left to offer.
    pub(crate) fn offered_psks(
        &mut self,
        retry_hash: Option<HashAlg>,
    ) -> Result<Option<OfferedPsks>> {
        let mut sent = Vec::new();
        let mut ids = Vec::new();
        let mut lens = Vec::new();
        for (i, o) in self.offers.iter().enumerate() {
            // Section 4.2.2: remove PSKs that are incompatible with the server's cipher suite.
            if retry_hash.is_some_and(|h| kdf(h) != o.hash()) {
                continue;
            }
            // A ticket that expired between the two ClientHellos cannot be offered (section 4.3.11.1).
            let Ok(age) = o.obfuscated_age(self.now_ms) else {
                continue;
            };
            ids.push(PskIdentity {
                identity: o.identity(),
                obfuscated_age: age,
            });
            lens.push(alg_of(o.hash()).len());
            sent.push(i);
        }
        let offer = if ids.is_empty() {
            None
        } else {
            Some(OfferedPsks::encode(&ids, &lens)?)
        };
        self.sent = sent;
        if offer.is_none() && self.psk_only {
            return Err(Error::Alert(Alert::HandshakeFailure));
        }
        Ok(offer)
    }

    /// Computes the binders over the truncated ClientHello and writes them into the tail of `msg` (the whole
    /// ClientHello message, `offer` as its last extension).
    pub(crate) fn finish_binder(&self, msg: &mut [u8], mut offer: OfferedPsks) -> Result<()> {
        let cut = msg
            .len()
            .checked_sub(offer.binders_wire_len())
            .ok_or(Error::Invalid("binders longer than the message"))?;
        let truncated = &msg[..cut];
        let mut binders = Vec::with_capacity(self.sent.len());
        for &i in &self.sent {
            let o = self.offers.get(i).ok_or(Error::Invalid("no PSK"))?;
            let b = match o.hash() {
                KdfHash::Sha256 => {
                    psk_binder_for::<Sha256>(o.kind(), o.psk(), &self.prefix, truncated)?
                        .as_bytes()
                        .to_vec()
                }
                KdfHash::Sha384 => {
                    psk_binder_for::<Sha384>(o.kind(), o.psk(), &self.prefix, truncated)?
                        .as_bytes()
                        .to_vec()
                }
            };
            binders.push(b);
        }
        let refs: Vec<&[u8]> = binders.iter().map(Vec::as_slice).collect();
        offer.set_binders(&refs)?;
        let tail = &offer.as_bytes()[offer.binders_offset()..];
        msg[cut..].copy_from_slice(tail);
        Ok(())
    }

    /// The early-data secrets of the first PSK over the first ClientHello `msg` (binders included).
    pub(crate) fn early_secrets(&self, msg: &[u8]) -> Result<EarlyDataSecrets> {
        let o = self.offers.first().ok_or(Error::Invalid("no PSK"))?;
        match o.hash() {
            KdfHash::Sha256 => early_data_secrets::<Sha256>(o.psk(), msg),
            KdfHash::Sha384 => early_data_secrets::<Sha384>(o.psk(), msg),
        }
    }

    /// The hash of the first PSK (the hash early data is protected with).
    pub(crate) fn first_hash(&self) -> Option<KdfHash> {
        self.offers.first().map(Offer::hash)
    }

    /// Processes the ServerHello `pre_shared_key` (`selected_identity`, or `None` when absent) once the suite hash is
    /// known. Returns the PSK to put in the Early Secret when the server accepted one.
    ///
    /// Every PSK is spent here whatever the outcome. `modes` is the `psk_key_exchange_modes` the client sent.
    ///
    /// # Errors
    ///
    /// `illegal_parameter` for a selection when no PSK was offered in the latest ClientHello, an out-of-range
    /// identity, a suite with another hash, a missing `key_share` when `psk_dhe_ke` alone was offered, or a
    /// `key_share` when `psk_ke` alone was offered (RFC 9846 sections 4.3.9 and 4.3.11); `handshake_failure` when
    /// [`PskConfig::psk_only`] is set and none was selected.
    pub(crate) fn on_server_hello(
        &mut self,
        selected: Option<u16>,
        suite_alg: HashAlg,
        key_share_present: bool,
        modes: &[u8],
    ) -> Result<Option<Used>> {
        let sent = core::mem::take(&mut self.sent);
        let offers = core::mem::take(&mut self.offers);
        let Some(sel) = selected else {
            if self.psk_only {
                return Err(Error::Alert(Alert::HandshakeFailure));
            }
            return Ok(None);
        };
        if sent.is_empty() {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        let hashes: Vec<KdfHash> = sent
            .iter()
            .map(|&i| offers.get(i).map(Offer::hash))
            .collect::<Option<_>>()
            .ok_or(Error::Alert(Alert::IllegalParameter))?;
        // The key_share must be there when psk_dhe_ke is the only mode offered, and may be there only when it is listed
        // (section 4.3.9: the server MUST NOT select a mode the client did not list).
        let idx = crate::resume::check_selected_identity(
            sel,
            &hashes,
            kdf(suite_alg),
            !modes.contains(&0),
            key_share_present,
        )?;
        if key_share_present && !modes.contains(&1) {
            return Err(Error::Alert(Alert::IllegalParameter));
        }
        let chosen = offers
            .into_iter()
            .nth(sent[idx])
            .ok_or(Error::Alert(Alert::IllegalParameter))?;
        let used = Used {
            psk: crate::resume::Secret::new(chosen.psk().to_vec()),
            kind: chosen.kind(),
            index: idx,
        };
        self.accepted = Some(used.kind);
        Ok(Some(used))
    }

    /// Handles a `NewSessionTicket` received on an established connection.
    ///
    /// The message is always decoded (malformed is `decode_error`); the ticket is kept only when the caller asked for
    /// that and the connection knows its server name. A ticket whose message carries `early_data` is kept with its
    /// `max_early_data_size` and the ALPN protocol of this connection (`alpn`), which 0-RTT with it must use again.
    pub(crate) fn on_new_session_ticket(
        &mut self,
        body: &[u8],
        resumption_secret: Option<&[u8]>,
        alg: Option<HashAlg>,
        suite: Option<CipherSuite>,
        server_name: Option<&str>,
        alpn: Option<Vec<u8>>,
    ) -> Result<()> {
        let (nst, max_early) = NewSessionTicket::decode_with_early_data(body)?;
        let (true, Some(secret), Some(alg), Some(suite), Some(name)) = (
            self.store_tickets,
            resumption_secret,
            alg,
            suite,
            server_name,
        ) else {
            return Ok(());
        };
        if let Some(mut t) = Ticket13::new(&nst, secret, kdf(alg), suite.0, name, self.now_ms)? {
            if let Some(max) = max_early {
                t = t.with_early_data(max, alpn);
            }
            if self.tickets.len() >= MAX_KEPT_TICKETS {
                self.tickets.remove(0);
            }
            self.tickets.push(t);
        }
        Ok(())
    }
}

/// `export_keying_material` over the exporter secret of the handshake hash (RFC 9846 section 7.5).
pub(crate) fn export(
    alg: HashAlg,
    exporter_secret: Option<&[u8]>,
    label: &[u8],
    context: &[u8],
    length: usize,
) -> Result<Vec<u8>> {
    let secret = exporter_secret.ok_or(Error::Invalid("the handshake is not complete"))?;
    match alg {
        HashAlg::Sha256 => Tls13Exporter::<Sha256>::new(secret)?.export(label, context, length),
        HashAlg::Sha384 => Tls13Exporter::<Sha384>::new(secret)?.export(label, context, length),
    }
}
