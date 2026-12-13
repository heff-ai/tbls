//! Caller-facing policy types of the TLS 1.2 client that are not part of the handshake state machine.
//!
//! A `HelloRequest` (RFC 5246 section 7.4.1.1) asks the client to begin a new negotiation. This crate never
//! renegotiates, so the only choice is how to answer. TLS 1.3 has no `HelloRequest` at all (RFC 9846 removed
//! renegotiation), so the policy exists only for TLS 1.2 and a TLS 1.3 connection has nothing to configure.

/// How the TLS 1.2 client answers a server `HelloRequest`.
///
/// The message is never part of the handshake hashes and is never answered with a `ClientHello`: the crate does not
/// renegotiate. RFC 5246 section 7.4.1.1 lets a client ignore it or answer with a `no_renegotiation` alert; the
/// policy picks one for every state of the connection, the middle of a handshake included (a peer such as Windows
/// does not ignore a `HelloRequest`, so a client that wants to be seen refusing must refuse then too).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HelloRequestPolicy {
    /// Say nothing and carry on.
    Ignore,
    /// Answer with a warning-level `no_renegotiation` alert and carry on (the default).
    #[default]
    RefuseWithNoRenegotiation,
}
