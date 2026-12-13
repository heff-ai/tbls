//! Trust, left to the caller.
//!
//! The crate parses no X.509 and knows no trust anchor. When a server's authentication arrives, the engine hands the
//! raw octets to an [`Authenticator`] the caller wrote and acts on its [`Verdict`]: the caller parses the
//! certificates, checks the chain, the name and the validity period, takes the public key out of the leaf, and
//! verifies the signature over `signed_content` (the primitives in [`crate::rsa`] and [`crate::ecdsa`] are there to
//! help). Returning [`Verdict::Reject`] ends the handshake with that alert and no application data is accepted.

//!
//! # Example
//!
//! An Authenticator that pins the leaf certificate by its octets and checks the name. It does not verify the
//! signature, which a real one must (see [`crate::sigverify`]); it is called here by hand with a value built the way
//! an engine would build it.
//!
//! ```
//! use tlskit::Alert;
//! use tlskit::auth::{Authenticator, ProtocolVersion, ServerAuth, SignatureScheme, Verdict};
//!
//! struct PinLeaf {
//!     leaf: Vec<u8>,
//! }
//!
//! impl Authenticator for PinLeaf {
//!     fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
//!         if a.server_name != Some("example.test") {
//!             return Verdict::Reject(Alert::BadCertificate);
//!         }
//!         match a.certificates.first() {
//!             Some(leaf) if *leaf == self.leaf.as_slice() => Verdict::Accept,
//!             Some(_) => Verdict::Reject(Alert::UnknownCa),
//!             None => Verdict::Reject(Alert::BadCertificate),
//!         }
//!     }
//! }
//!
//! let mut auth = PinLeaf { leaf: vec![1, 2, 3] };
//! let chain = vec![&[1u8, 2, 3][..], &[9, 9][..]];
//! let mut server_auth = ServerAuth {
//!     version: ProtocolVersion::Tls13,
//!     server_name: Some("example.test"),
//!     certificates: chain,
//!     scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
//!     signed_content: b"the content the signature covers",
//!     signature: b"the signature as sent",
//! };
//! assert_eq!(auth.authenticate_server(&server_auth), Verdict::Accept);
//!
//! server_auth.server_name = Some("elsewhere.test");
//! assert_eq!(auth.authenticate_server(&server_auth), Verdict::Reject(Alert::BadCertificate));
//!
//! // TLS 1.2 RSA key transport is refused unless the Authenticator implements it.
//! assert_eq!(
//!     auth.authenticate_rsa_key_transport(Some("example.test"), &[]).unwrap_err(),
//!     Alert::UnsupportedCertificate
//! );
//! ```

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::error::{Alert, Error};
use crate::rsa::RsaPublicKey;

/// A TLS `SignatureScheme` code point (RFC 9846 section 4.2.3), carried as the wire value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureScheme(pub u16);

impl SignatureScheme {
    /// `rsa_pkcs1_sha256`.
    pub const RSA_PKCS1_SHA256: Self = Self(0x0401);
    /// `rsa_pkcs1_sha384`.
    pub const RSA_PKCS1_SHA384: Self = Self(0x0501);
    /// `rsa_pkcs1_sha512`.
    pub const RSA_PKCS1_SHA512: Self = Self(0x0601);
    /// `ecdsa_secp256r1_sha256`.
    pub const ECDSA_SECP256R1_SHA256: Self = Self(0x0403);
    /// `ecdsa_secp384r1_sha384`.
    pub const ECDSA_SECP384R1_SHA384: Self = Self(0x0503);
    /// `ecdsa_secp521r1_sha512`.
    pub const ECDSA_SECP521R1_SHA512: Self = Self(0x0603);
    /// `rsa_pss_rsae_sha256`.
    pub const RSA_PSS_RSAE_SHA256: Self = Self(0x0804);
    /// `rsa_pss_rsae_sha384`.
    pub const RSA_PSS_RSAE_SHA384: Self = Self(0x0805);
    /// `rsa_pss_rsae_sha512`.
    pub const RSA_PSS_RSAE_SHA512: Self = Self(0x0806);
}

/// The protocol whose rules apply to a handshake. Ordered: `Tls10 < Tls11 < Tls12 < Tls13`. DTLS 1.2 is
/// [`ProtocolVersion::Tls12`] (the signature rules are the same). It is defined here so that [`ServerAuth::version`]
/// and [`crate::sigverify::verify`] share one type; it is re-exported as `sigverify::ProtocolVersion` and
/// `tls::ProtocolVersion`.
///
/// `Tls10` and `Tls11` exist only for the opt-in legacy engines (`tls10`, RFC 8996 says both MUST NOT be used): a
/// default [`crate::tls::Config`] never reaches them, and an Authenticator that never expects them can treat both as
/// "refuse" (`sigverify::verify` does not verify a TLS 1.2 or 1.3 scheme under them).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolVersion {
    /// TLS 1.0 (RFC 2246, Historic): the `ServerKeyExchange` signature is `MD5 || SHA-1` for RSA and SHA-1 for ECDSA.
    Tls10,
    /// TLS 1.1 (RFC 4346, Historic): the same signatures as TLS 1.0.
    Tls11,
    /// TLS 1.2 or DTLS 1.2 (RFC 5246 wire text, with the deltas of RFC 9846 Appendix D).
    Tls12,
    /// TLS 1.3 (RFC 9846).
    Tls13,
}

/// What the server presented, as opaque octets.
#[derive(Clone, Debug)]
pub struct ServerAuth<'a> {
    /// The protocol version the handshake negotiated: the rules [`crate::sigverify::verify`] applies to `scheme`
    /// and `signed_content` (TLS 1.3 `CertificateVerify` versus TLS 1.2 `ServerKeyExchange`, DTLS 1.2 counting as
    /// TLS 1.2). Pass it on unchanged; do not infer it from the content.
    pub version: ProtocolVersion,
    /// The name the caller asked to connect to, when it gave one.
    pub server_name: Option<&'a str>,
    /// The certificate chain exactly as sent, leaf first, one DER octet string per entry. Never parsed here.
    pub certificates: Vec<&'a [u8]>,
    /// The signature scheme the server used.
    pub scheme: SignatureScheme,
    /// The octets the signature covers: for TLS 1.3 the `CertificateVerify` content (64 spaces, the context string, a
    /// zero octet and the transcript hash); for TLS 1.2 and for TLS 1.0 and 1.1
    /// `client_random || server_random || ServerKeyExchange` parameters (the hash is the scheme's, or `MD5 || SHA-1`
    /// for `sigverify::LEGACY_RSA_MD5_SHA1`).
    pub signed_content: &'a [u8],
    /// The signature as sent.
    pub signature: &'a [u8],
}

/// The caller's decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The chain, the name and the signature are acceptable.
    Accept,
    /// Not acceptable; the engine sends this alert (`bad_certificate`, `unknown_ca`, `certificate_expired`,
    /// `decrypt_error` for a bad signature, and the rest) and ends the handshake.
    Reject(Alert),
    /// No decision yet (a prompt for a self-signed certificate cannot block a sans-I/O core). The engine stops at
    /// the certificate decision, sends no further handshake octets, raises its `AuthenticationNeeded` event and
    /// resumes when the caller answers with `resolve_authentication`, passing [`Verdict::Accept`] or
    /// [`Verdict::Reject`]. The Authenticator saw the whole [`ServerAuth`] in this call, so it keeps whatever
    /// copy it needs (the signature check included); the chain is also available from the client's
    /// `peer_certificates`. Not available for TLS 1.2 RSA key transport, whose method returns a key or an alert
    /// at once.
    Defer,
}

/// The caller's trust decision for a server. Implemented by the caller; the crate never supplies a default.
pub trait Authenticator {
    /// Judges the server's certificate chain and its signature. Called once per handshake, after the engine has
    /// decoded the messages and before any application data is accepted.
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict;

    /// Judges the certificate chain and the `CertificateVerify` signature of a client that answered a server's
    /// request for client authentication (RFC 9846 sections 4.4.2 and 4.5.2, RFC 5246 sections 7.4.4 to 7.4.8). Only
    /// the server engines call it, and only for a non-empty client Certificate: an empty one is the server's own
    /// policy ([`ClientAuthMode`]). The caller verifies the signature over `signed_content` as for a server (see
    /// [`crate::sigverify`]) and returns [`Verdict::Reject`] with `decrypt_error` when it does not verify.
    /// [`Verdict::Defer`] is not available here (a server engine treats it as a rejection with `internal_error`).
    ///
    /// The default rejects with `bad_certificate`, so an Authenticator written for clients only can never admit a
    /// client by accident.
    fn authenticate_client(&mut self, auth: &ClientAuth<'_>) -> Verdict {
        let _ = auth;
        Verdict::Reject(Alert::BadCertificate)
    }

    /// TLS 1.2 RSA key transport only (refused by default, RFC 10015 section 4; the caller must opt in). No
    /// signature accompanies the server's certificate in that key exchange, so there is nothing for
    /// [`Authenticator::authenticate_server`] to check: the caller judges the chain and the name here and returns
    /// the leaf's RSA public key, which the engine encrypts the premaster secret to. The server proves possession
    /// of the matching private key by a correct Finished. The default rejects with `unsupported_certificate`, so an
    /// Authenticator that never expects this key exchange needs no code for it.
    ///
    /// # Errors
    ///
    /// The alert to send when the chain is not acceptable or the leaf key is not an RSA key.
    fn authenticate_rsa_key_transport(
        &mut self,
        server_name: Option<&str>,
        certificates: &[&[u8]],
    ) -> Result<RsaPublicKey, Alert> {
        let _ = (server_name, certificates);
        Err(Alert::UnsupportedCertificate)
    }
}

/// What a client presented to a server that asked for client authentication, as opaque octets (the mirror of
/// [`ServerAuth`]).
#[derive(Clone, Debug)]
pub struct ClientAuth<'a> {
    /// The protocol version the handshake negotiated; pass it on to [`crate::sigverify::verify`] unchanged.
    pub version: ProtocolVersion,
    /// The name the client asked for (`server_name`), when it sent one.
    pub server_name: Option<&'a str>,
    /// The certificate chain exactly as sent, leaf first, one DER octet string per entry. Never parsed here.
    pub certificates: Vec<&'a [u8]>,
    /// The signature scheme of the `CertificateVerify`.
    pub scheme: SignatureScheme,
    /// The octets the signature covers: for TLS 1.3 the `CertificateVerify` content (64 spaces, the context string
    /// `TLS 1.3, client CertificateVerify`, a zero octet and the transcript hash); for TLS 1.2 the concatenation of
    /// every handshake message from the `ClientHello` up to, not including, the `CertificateVerify` (RFC 5246
    /// section 7.4.8), which the scheme's hash is applied to by the verifier.
    pub signed_content: &'a [u8],
    /// The signature as sent.
    pub signature: &'a [u8],
}

/// What a server does with a client that sends no certificate (RFC 9846 section 4.5.1.3, RFC 5246 section 7.4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuthMode {
    /// An empty Certificate ends the handshake: `certificate_required` in TLS 1.3, `handshake_failure` in TLS 1.2.
    Required,
    /// An empty Certificate is accepted and the client is simply not authenticated.
    Optional,
}

/// A server's request for client authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientAuthConfig {
    /// What an empty client Certificate means.
    pub mode: ClientAuthMode,
    /// The schemes the server can verify, in descending order of preference: the `signature_algorithms` of the
    /// request (TLS 1.3 drops the ones a `CertificateVerify` may not carry, PKCS#1 v1.5 and SHA-1).
    pub signature_algorithms: Vec<SignatureScheme>,
    /// The distinguished names of the acceptable CAs, each a DER `Name` (RFC 9846 section 4.3.4, RFC 5246 section
    /// 7.4.4). Empty: no `certificate_authorities` guidance.
    pub certificate_authorities: Vec<Vec<u8>>,
    /// TLS 1.3 only: send no `CertificateRequest` in the handshake; the server asks later, at a moment of its
    /// choosing, with `request_client_authentication` (RFC 9846 section 4.7.2). The TLS 1.2 server refuses a
    /// configuration that sets it (TLS 1.2 has no post-handshake authentication).
    pub post_handshake_only: bool,
}

impl ClientAuthConfig {
    /// A request the client must answer with a certificate, over the usual schemes.
    #[must_use]
    pub fn required() -> Self {
        Self::with_mode(ClientAuthMode::Required)
    }

    /// A request the client may decline with an empty Certificate, over the usual schemes.
    #[must_use]
    pub fn optional() -> Self {
        Self::with_mode(ClientAuthMode::Optional)
    }

    fn with_mode(mode: ClientAuthMode) -> Self {
        Self {
            mode,
            signature_algorithms: alloc::vec![
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::ECDSA_SECP384R1_SHA384,
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                SignatureScheme::RSA_PSS_RSAE_SHA384,
                SignatureScheme::RSA_PSS_RSAE_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
            ],
            certificate_authorities: Vec::new(),
            post_handshake_only: false,
        }
    }
}

/// What a client does when the server requests a certificate and the client has none that fits (RFC 9846 section
/// 4.4.2, RFC 5246 section 7.4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateRequestPolicy {
    /// Answer with a Certificate message with no certificates and go on (the default; RFC 9846 section 4.5.1: a
    /// Finished is sent whether or not the Certificate is empty).
    SendEmptyCertificate,
    /// Abort the handshake with this alert (for example `handshake_failure` or `access_denied`).
    Abort(Alert),
}

/// The client's signing key, as an engine sees it: the crate has no private-key parsing, so the caller signs. Every
/// [`crate::tls12_server::Signer`] is a `ClientSigner` (and so are the types of [`crate::signer`]); a TLS 1.3 only
/// [`crate::tls13_server::Signer`] goes through [`crate::tls13_server::SingleSchemeSigner`].
pub trait ClientSigner {
    /// The schemes the key can sign with, most preferred first.
    fn schemes(&self) -> &[SignatureScheme];

    /// Signs `content` with `scheme`, one of [`ClientSigner::schemes`], and returns the signature as it goes on the
    /// wire (DER for ECDSA). The signer hashes as the scheme says: `content` is the TLS 1.3 `CertificateVerify`
    /// content or the TLS 1.2 handshake messages, never a digest.
    ///
    /// # Errors
    ///
    /// Any error ends the handshake with `internal_error`.
    fn sign(
        &mut self,
        scheme: SignatureScheme,
        content: &[u8],
    ) -> core::result::Result<Vec<u8>, Error>;

    /// Vendored patch (tbls, `rust/vendor/PATCHES.md`): whether this key may answer a TLS 1.0/1.1
    /// `CertificateRequest` listing `certificate_types` (RFC 2246 section 7.4.4; `rsa_sign` = 1,
    /// `ecdsa_sign` = 64). The default, `false`, keeps the unpatched behaviour (an empty `Certificate`).
    fn legacy_fits(&self, certificate_types: &[u8]) -> bool {
        let _ = certificate_types;
        false
    }

    /// Vendored patch (tbls): the TLS 1.0/1.1 `CertificateVerify` signature (RFC 2246 section 7.4.8, RFC 4492
    /// section 5.8; no algorithm field) over `md5_sha1`, the 36 octets `MD5(handshake_messages) ||
    /// SHA-1(handshake_messages)`: an RSA key signs all 36 with PKCS #1 v1.5 block type 1 and no `DigestInfo`, an
    /// ECDSA key signs the SHA-1 half (the last 20 octets) and returns the DER signature.
    ///
    /// # Errors
    ///
    /// Any error ends the handshake with `internal_error`; the default refuses.
    fn sign_legacy(&mut self, md5_sha1: &[u8; 36]) -> core::result::Result<Vec<u8>, Error> {
        let _ = md5_sha1;
        Err(Error::Unsupported("TLS 1.0/1.1 client signature"))
    }
}

/// A client certificate chain with the key that signs for it.
///
/// The chain is opaque: the crate parses no certificate (decision D8), so it cannot tell which CA issued a
/// certificate or what a key is for. Choosing a credential that fits a request is therefore done on what the
/// caller states here: the signer's schemes and, optionally, the distinguished names of the issuers.
pub struct ClientCredential {
    /// The chain as sent, leaf first, one opaque DER string per entry. Never parsed here.
    pub chain: Vec<Vec<u8>>,
    /// The signer for the leaf's key.
    pub signer: Box<dyn ClientSigner + Send>,
    /// The DER distinguished names of the CAs this chain was issued by or chains to. Empty: the credential is
    /// offered whatever `certificate_authorities` the request lists. Non-empty: it is offered only when the request
    /// lists none, or lists one of these names (compared as octets).
    pub issuers: Vec<Vec<u8>>,
    /// A complete DER OCSP response for the leaf, sent in the leaf's `status_request` extension when the server's
    /// TLS 1.3 `CertificateRequest` asks for one (RFC 9846 section 4.5.1.1). Never parsed here.
    pub ocsp_response: Option<Vec<u8>>,
}

impl ClientCredential {
    /// A credential with no issuer names and no OCSP response.
    #[must_use]
    pub fn new(chain: Vec<Vec<u8>>, signer: Box<dyn ClientSigner + Send>) -> Self {
        Self {
            chain,
            signer,
            issuers: Vec::new(),
            ocsp_response: None,
        }
    }

    /// Sets [`ClientCredential::issuers`].
    #[must_use]
    pub fn with_issuers(mut self, issuers: Vec<Vec<u8>>) -> Self {
        self.issuers = issuers;
        self
    }

    /// Sets [`ClientCredential::ocsp_response`].
    #[must_use]
    pub fn with_ocsp_response(mut self, response: Vec<u8>) -> Self {
        self.ocsp_response = Some(response);
        self
    }

    /// Whether this credential may answer a request that lists `authorities` (an empty list guides nothing).
    pub(crate) fn fits_authorities(&self, authorities: &[&[u8]]) -> bool {
        authorities.is_empty()
            || self.issuers.is_empty()
            || self
                .issuers
                .iter()
                .any(|i| authorities.contains(&i.as_slice()))
    }
}

impl core::fmt::Debug for ClientCredential {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ClientCredential({} certificates, key redacted)",
            self.chain.len()
        )
    }
}

/// The first credential that fits a request, with the scheme to sign with: the chain must be non-empty with no empty
/// entry, it must fit the `authorities`, and the signer must have a scheme (in the signer's order) that is in
/// `offered` and that `usable` accepts.
pub(crate) fn select_credential(
    credentials: &[ClientCredential],
    offered: &[u16],
    authorities: &[&[u8]],
    usable: impl Fn(SignatureScheme) -> bool,
) -> Option<(usize, SignatureScheme)> {
    credentials.iter().enumerate().find_map(|(i, c)| {
        if c.chain.is_empty()
            || c.chain.iter().any(Vec::is_empty)
            || !c.fits_authorities(authorities)
        {
            return None;
        }
        c.signer
            .schemes()
            .iter()
            .copied()
            .find(|s| offered.contains(&s.0) && usable(*s))
            .map(|s| (i, s))
    })
}
