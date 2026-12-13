//! TLS 1.2 handshake message framing and codecs (RFC 5246 section 7.4 with the ECC messages of RFC 8422).
//!
//! Everything here works on handshake *messages* (`msg_type`, `uint24 length`, body) and is independent of the
//! record layer: the engine in [`crate::tls12`] consumes whole messages and produces whole messages. Codecs read
//! through [`Reader`] and write through [`Writer`], so a short or over-long field is an [`Error`] and never a
//! panic. Policy (which extension is acceptable, which alert to send) lives in the engine; the decoders only
//! check structure.

use alloc::vec::Vec;

use crate::auth::SignatureScheme;
use crate::error::{Error, Result};
use crate::wire::{Reader, Writer};

/// `ProtocolVersion` of TLS 1.2 (3.3).
pub const TLS12_VERSION: u16 = 0x0303;
/// `ProtocolVersion` of TLS 1.3, as it appears in `supported_versions`.
pub const TLS13_VERSION: u16 = 0x0304;

/// `HandshakeType` code points (RFC 5246 section 7.4).
pub mod handshake_type {
    /// `hello_request`.
    pub const HELLO_REQUEST: u8 = 0;
    /// `client_hello`.
    pub const CLIENT_HELLO: u8 = 1;
    /// `server_hello`.
    pub const SERVER_HELLO: u8 = 2;
    /// `certificate`.
    pub const CERTIFICATE: u8 = 11;
    /// `server_key_exchange`.
    pub const SERVER_KEY_EXCHANGE: u8 = 12;
    /// `certificate_request`.
    pub const CERTIFICATE_REQUEST: u8 = 13;
    /// `server_hello_done`.
    pub const SERVER_HELLO_DONE: u8 = 14;
    /// `certificate_verify`.
    pub const CERTIFICATE_VERIFY: u8 = 15;
    /// `client_key_exchange`.
    pub const CLIENT_KEY_EXCHANGE: u8 = 16;
    /// `finished`.
    pub const FINISHED: u8 = 20;
}

/// `ExtensionType` code points this engine reads or writes.
pub mod extension_type {
    /// `server_name` (RFC 6066 section 3, code point from RFC 9846 section 4.3).
    pub const SERVER_NAME: u16 = 0;
    /// `supported_groups`, the `elliptic_curves` of RFC 8422 section 5.1.
    pub const SUPPORTED_GROUPS: u16 = 10;
    /// `ec_point_formats` (RFC 8422 section 5.1).
    pub const EC_POINT_FORMATS: u16 = 11;
    /// `signature_algorithms` (RFC 5246 section 7.4.1.4.1).
    pub const SIGNATURE_ALGORITHMS: u16 = 13;
    /// `supported_versions` (RFC 9846 section 4.3.1).
    pub const SUPPORTED_VERSIONS: u16 = 43;
    /// `extended_master_secret` (RFC 7627 section 5.1), renamed `extended_main_secret` by RFC 9846.
    pub const EXTENDED_MASTER_SECRET: u16 = 0x0017;
    /// `renegotiation_info` (RFC 5746 section 3.2).
    pub const RENEGOTIATION_INFO: u16 = 0xff01;
}

/// The key exchange a cipher suite uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyExchange {
    /// ECDHE with an ECDSA-signed `ServerKeyExchange` (RFC 8422 section 2.1).
    EcdheEcdsa,
    /// ECDHE with an RSA-signed `ServerKeyExchange` (RFC 8422 section 2.2).
    EcdheRsa,
    /// RSA key transport (RFC 5246 section 7.4.7.1); deprecated by RFC 10015 and offered only on request.
    Rsa,
}

/// The record protection a cipher suite uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bulk {
    /// `AEAD_AES_128_GCM` (RFC 5288 section 3).
    Aes128Gcm,
    /// `AEAD_AES_256_GCM`.
    Aes256Gcm,
    /// `AEAD_CHACHA20_POLY1305` (RFC 7905 section 2).
    ChaCha20Poly1305,
    /// AES-128-CBC with HMAC-SHA-1, MAC-then-encrypt (RFC 5246 section 6.2.3.2; see `tls12_cbc`).
    Aes128CbcSha1,
    /// AES-256-CBC with HMAC-SHA-1.
    Aes256CbcSha1,
    /// AES-128-CBC with HMAC-SHA-256.
    Aes128CbcSha256,
    /// AES-256-CBC with HMAC-SHA-384.
    Aes256CbcSha384,
}

impl Bulk {
    /// `enc_key_length` in octets.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128CbcSha1 | Self::Aes128CbcSha256 => 16,
            Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::Aes256CbcSha1
            | Self::Aes256CbcSha384 => 32,
        }
    }

    /// `mac_key_length` in octets: 0 for an AEAD, the HMAC output length for a CBC suite (RFC 5246 section 6.3).
    #[must_use]
    pub const fn mac_key_len(self) -> usize {
        match self {
            Self::Aes128CbcSha1 | Self::Aes256CbcSha1 => 20,
            Self::Aes128CbcSha256 => 32,
            Self::Aes256CbcSha384 => 48,
            _ => 0,
        }
    }

    /// `fixed_iv_length` in octets: the 4-octet GCM salt (RFC 5288 section 3) or the 12-octet `ChaCha20` IV
    /// (RFC 7905 section 2).
    #[must_use]
    pub const fn fixed_iv_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 4,
            Self::ChaCha20Poly1305 => 12,
            // TLS 1.2 CBC carries an explicit IV in every record: no fixed IV (RFC 5246 section 6.3).
            Self::Aes128CbcSha1
            | Self::Aes256CbcSha1
            | Self::Aes128CbcSha256
            | Self::Aes256CbcSha384 => 0,
        }
    }
}

/// The hash underlying the PRF and the Finished computation of a suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrfHash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
}

/// What a cipher suite is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteParams {
    /// The key exchange.
    pub kx: KeyExchange,
    /// The record protection.
    pub bulk: Bulk,
    /// The PRF hash.
    pub prf: PrfHash,
}

/// A TLS 1.2 cipher suite code point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CipherSuite(pub u16);

impl CipherSuite {
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (RFC 5289 section 3.2).
    pub const ECDHE_ECDSA_AES_128_GCM_SHA256: Self = Self(0xc02b);
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`.
    pub const ECDHE_ECDSA_AES_256_GCM_SHA384: Self = Self(0xc02c);
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`.
    pub const ECDHE_RSA_AES_128_GCM_SHA256: Self = Self(0xc02f);
    /// `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`.
    pub const ECDHE_RSA_AES_256_GCM_SHA384: Self = Self(0xc030);
    /// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (RFC 7905 section 2).
    pub const ECDHE_RSA_CHACHA20_POLY1305_SHA256: Self = Self(0xcca8);
    /// `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`.
    pub const ECDHE_ECDSA_CHACHA20_POLY1305_SHA256: Self = Self(0xcca9);
    /// `TLS_RSA_WITH_AES_128_GCM_SHA256` (RFC 5288 section 3). Deprecated by RFC 10015 section 4.
    pub const RSA_AES_128_GCM_SHA256: Self = Self(0x009c);
    /// `TLS_RSA_WITH_AES_256_GCM_SHA384`. Deprecated by RFC 10015 section 4.
    pub const RSA_AES_256_GCM_SHA384: Self = Self(0x009d);

    /// The parts of this suite, or `None` for a code point this engine does not implement.
    #[must_use]
    pub const fn params(self) -> Option<SuiteParams> {
        use Bulk::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
        use KeyExchange::{EcdheEcdsa, EcdheRsa, Rsa};
        use PrfHash::{Sha256, Sha384};
        if let Some(p) = crate::tls12_cbc::cbc_params(self.0) {
            return Some(p);
        }
        let (kx, bulk, prf) = match self.0 {
            0xc02b => (EcdheEcdsa, Aes128Gcm, Sha256),
            0xc02c => (EcdheEcdsa, Aes256Gcm, Sha384),
            0xc02f => (EcdheRsa, Aes128Gcm, Sha256),
            0xc030 => (EcdheRsa, Aes256Gcm, Sha384),
            0xcca8 => (EcdheRsa, ChaCha20Poly1305, Sha256),
            0xcca9 => (EcdheEcdsa, ChaCha20Poly1305, Sha256),
            0x009c => (Rsa, Aes128Gcm, Sha256),
            0x009d => (Rsa, Aes256Gcm, Sha384),
            _ => return None,
        };
        Some(SuiteParams { kx, bulk, prf })
    }
}

/// A `NamedCurve` / `NamedGroup` code point (RFC 8422 section 5.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NamedGroup(pub u16);

impl NamedGroup {
    /// `secp256r1` (23).
    pub const SECP256R1: Self = Self(0x0017);
    /// `secp384r1` (24).
    pub const SECP384R1: Self = Self(0x0018);
    /// `secp521r1` (25).
    pub const SECP521R1: Self = Self(0x0019);
    /// `x25519` (29).
    pub const X25519: Self = Self(0x001d);
}

/// Wraps `body` in a handshake header.
///
/// # Errors
///
/// [`Error::TooLong`] when the body does not fit a `uint24`.
pub fn encode_handshake(msg_type: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.u8(msg_type);
    w.vec24(|w| {
        w.bytes(body);
        Ok(())
    })?;
    Ok(w.into_vec())
}

/// Splits one complete handshake message into its type and body.
///
/// # Errors
///
/// [`Error::Truncated`] when the header or body is short, [`Error::Invalid`] when octets follow the body.
pub fn split_handshake(msg: &[u8]) -> Result<(u8, &[u8])> {
    let mut r = Reader::new(msg);
    let t = r.u8()?;
    let body = r.vec24()?;
    r.finish()?;
    Ok((t, body.peek_rest()))
}

/// What the `ClientHello` offers.
#[derive(Clone, Debug)]
pub struct ClientHelloParams<'a> {
    /// `ClientHello.random`.
    pub random: &'a [u8; 32],
    /// `session_id`, at most 32 octets, usually empty.
    pub session_id: &'a [u8],
    /// Cipher suites in preference order.
    pub suites: &'a [CipherSuite],
    /// Host name for `server_name`, ASCII, without a trailing dot.
    pub server_name: Option<&'a str>,
    /// Groups for `supported_groups`, in preference order.
    pub groups: &'a [NamedGroup],
    /// Schemes for `signature_algorithms`, in preference order.
    pub signature_schemes: &'a [SignatureScheme],
    /// Also send `supported_versions` listing 1.3 then 1.2 (a TLS 1.3 capable client).
    pub offer_tls13: bool,
    /// Append `TLS_FALLBACK_SCSV` after every other suite (RFC 7507 section 4): this hello retries after a failed
    /// attempt at a higher version.
    pub fallback_scsv: bool,
}

/// `TLS_FALLBACK_SCSV`, a signalling value and not a suite (RFC 7507 section 2).
pub const TLS_FALLBACK_SCSV: u16 = 0x5600;

/// Whether `name` is an IPv4 dotted quad or contains a colon (an IPv6 literal, bracketed or not).
fn is_ip_literal(name: &str) -> bool {
    if name.contains(':') {
        return true;
    }
    let mut parts = 0;
    for p in name.split('.') {
        parts += 1;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    parts == 4
}

/// The `HostName` to send for a configured server name: ASCII "without a trailing dot", and `None` for a literal IP
/// address, which "is not permitted in `HostName`" (RFC 6066 section 3). The name stays the one the Authenticator sees.
pub(crate) fn sni_host_name(name: &str) -> Result<Option<&str>> {
    if name.is_empty() || !name.is_ascii() || name.len() > 255 {
        return Err(Error::Invalid("server name"));
    }
    if is_ip_literal(name) {
        return Ok(None);
    }
    let host = name.strip_suffix('.').unwrap_or(name);
    if host.is_empty() {
        return Err(Error::Invalid("server name"));
    }
    Ok(Some(host))
}

/// Encodes a `ClientHello` handshake message (header included).
///
/// The extensions sent are `server_name` (when a name is given), `extended_master_secret` (empty),
/// `renegotiation_info` (empty, in place of the SCSV), `supported_groups` and `ec_point_formats` (when an ECDHE
/// suite is offered), `signature_algorithms`, and `supported_versions` for a 1.3-capable client.
///
/// # Errors
///
/// [`Error::Invalid`] for an empty suite list, a session id over 32 octets, an empty or non-ASCII host name, or
/// an ECDHE suite with no group; [`Error::TooLong`] for an over-long vector.
pub fn encode_client_hello(p: &ClientHelloParams<'_>) -> Result<Vec<u8>> {
    if p.suites.is_empty() {
        return Err(Error::Invalid("no cipher suite offered"));
    }
    if p.session_id.len() > 32 {
        return Err(Error::Invalid("session id over 32 octets"));
    }
    let any_ecdhe = p
        .suites
        .iter()
        .filter_map(|s| s.params())
        .any(|s| s.kx != KeyExchange::Rsa);
    if any_ecdhe && p.groups.is_empty() {
        return Err(Error::Invalid("ECDHE suite offered without a group"));
    }
    if p.signature_schemes.is_empty() {
        return Err(Error::Invalid("no signature scheme offered"));
    }
    let mut w = Writer::new();
    w.u16(TLS12_VERSION);
    w.bytes(p.random);
    w.vec8(|w| {
        w.bytes(p.session_id);
        Ok(())
    })?;
    w.vec16(|w| {
        for s in p.suites {
            w.u16(s.0);
        }
        if p.fallback_scsv {
            // Last, after every suite the client means to negotiate (RFC 7507 section 4).
            w.u16(TLS_FALLBACK_SCSV);
        }
        Ok(())
    })?;
    w.vec8(|w| {
        w.u8(0); // CompressionMethod.null, the only method (RFC 5246 section 7.4.1.2)
        Ok(())
    })?;
    let sni = match p.server_name {
        Some(name) => sni_host_name(name)?,
        None => None,
    };
    w.vec16(|w| {
        if let Some(name) = sni {
            w.u16(extension_type::SERVER_NAME);
            w.vec16(|w| {
                // ServerNameList: one ServerName of name_type host_name(0) (RFC 6066 section 3).
                w.vec16(|w| {
                    w.u8(0);
                    w.vec16(|w| {
                        w.bytes(name.as_bytes());
                        Ok(())
                    })
                })
            })?;
        }
        // extended_master_secret: the whole encoding is 00 17 00 00 (RFC 7627 section 5.1).
        w.u16(extension_type::EXTENDED_MASTER_SECRET);
        w.u16(0);
        // renegotiation_info, initial handshake: ff 01 00 01 00 (RFC 5746 section 3.2).
        w.u16(extension_type::RENEGOTIATION_INFO);
        w.vec16(|w| w.vec8(|_| Ok(())))?;
        if any_ecdhe {
            w.u16(extension_type::SUPPORTED_GROUPS);
            w.vec16(|w| {
                w.vec16(|w| {
                    for g in p.groups {
                        w.u16(g.0);
                    }
                    Ok(())
                })
            })?;
            // Only the uncompressed format, value 0 (RFC 8422 section 5.1.2): 00 0b 00 02 01 00.
            w.u16(extension_type::EC_POINT_FORMATS);
            w.vec16(|w| {
                w.vec8(|w| {
                    w.u8(0);
                    Ok(())
                })
            })?;
        }
        w.u16(extension_type::SIGNATURE_ALGORITHMS);
        w.vec16(|w| {
            w.vec16(|w| {
                for s in p.signature_schemes {
                    w.u16(s.0);
                }
                Ok(())
            })
        })?;
        if p.offer_tls13 {
            w.u16(extension_type::SUPPORTED_VERSIONS);
            w.vec16(|w| {
                w.vec8(|w| {
                    w.u16(TLS13_VERSION);
                    w.u16(TLS12_VERSION);
                    Ok(())
                })
            })?;
        }
        Ok(())
    })?;
    encode_handshake(handshake_type::CLIENT_HELLO, w.as_slice())
}

/// A decoded `ServerHello` body.
#[derive(Clone, Debug)]
pub struct ServerHello<'a> {
    /// `server_version`.
    pub version: u16,
    /// `random`.
    pub random: &'a [u8; 32],
    /// `session_id`.
    pub session_id: &'a [u8],
    /// The selected cipher suite.
    pub cipher_suite: CipherSuite,
    /// The selected compression method.
    pub compression_method: u8,
    /// Extensions in wire order as `(type, data)`. Duplicates are *not* rejected here.
    pub extensions: Vec<(u16, &'a [u8])>,
}

/// Decodes a `ServerHello` body structurally.
///
/// # Errors
///
/// [`Error::Truncated`] or [`Error::Invalid`] for a malformed body: a session id over 32 octets, an extension
/// block that is cut short or followed by other octets.
pub fn decode_server_hello(body: &[u8]) -> Result<ServerHello<'_>> {
    let mut r = Reader::new(body);
    let version = r.u16()?;
    let random: &[u8; 32] = r
        .take(32)?
        .try_into()
        .map_err(|_| Error::Invalid("server random"))?;
    let sid = r.vec8()?;
    if sid.remaining() > 32 {
        return Err(Error::Invalid("session id over 32 octets"));
    }
    let cipher_suite = CipherSuite(r.u16()?);
    let compression_method = r.u8()?;
    let mut extensions = Vec::new();
    // Extensions are present exactly when octets follow compression_method (RFC 5246 section 7.4.1.3).
    if !r.is_empty() {
        let mut ext = r.vec16()?;
        r.finish()?;
        while !ext.is_empty() {
            let t = ext.u16()?;
            let d = ext.vec16()?;
            extensions.push((t, d.peek_rest()));
        }
    }
    Ok(ServerHello {
        version,
        random,
        session_id: sid.peek_rest(),
        cipher_suite,
        compression_method,
        extensions,
    })
}

/// Decodes a Certificate body into its entries, leaf first, each an opaque `ASN.1Cert<1..2^24-1>`.
///
/// # Errors
///
/// [`Error::Truncated`] / [`Error::Invalid`] for a malformed list or an empty entry.
pub fn decode_certificate(body: &[u8]) -> Result<Vec<&[u8]>> {
    let mut r = Reader::new(body);
    let mut list = r.vec24()?;
    r.finish()?;
    let mut certs = Vec::new();
    while !list.is_empty() {
        let c = list.vec24()?;
        if c.is_empty() {
            return Err(Error::Invalid("empty certificate entry"));
        }
        certs.push(c.peek_rest());
    }
    Ok(certs)
}

/// The elliptic-curve part of an ECDHE `ServerKeyExchange` (RFC 8422 section 5.4).
#[derive(Clone, Debug)]
pub struct EcdheServerKeyExchange<'a> {
    /// The `named_curve`.
    pub group: NamedGroup,
    /// The `ECPoint` contents (`public`).
    pub point: &'a [u8],
    /// `ServerECDHParams` exactly as sent: `curve_type`, `namedcurve`, the length octet and the point. This is
    /// the part of the signed content that follows the two randoms.
    pub params: &'a [u8],
    /// The `SignatureAndHashAlgorithm` of the signature.
    pub scheme: SignatureScheme,
    /// The signature as sent.
    pub signature: &'a [u8],
}

/// Decodes an ECDHE `ServerKeyExchange` body.
///
/// # Errors
///
/// [`Error::Unsupported`] for a `curve_type` other than `named_curve(3)` (explicit curves are deprecated by
/// RFC 8422 section 5.1.1), [`Error::Truncated`] / [`Error::Invalid`] for a malformed body.
pub fn decode_ecdhe_server_key_exchange(body: &[u8]) -> Result<EcdheServerKeyExchange<'_>> {
    let mut r = Reader::new(body);
    let curve_type = r.u8()?;
    if curve_type != 3 {
        return Err(Error::Unsupported("explicit or unknown curve type"));
    }
    let group = NamedGroup(r.u16()?);
    let point = r.vec8()?;
    if point.is_empty() {
        return Err(Error::Invalid("empty EC point"));
    }
    let params_len = body.len() - r.remaining();
    let scheme = SignatureScheme(r.u16()?);
    let signature = r.vec16()?;
    r.finish()?;
    Ok(EcdheServerKeyExchange {
        group,
        point: point.peek_rest(),
        params: &body[..params_len],
        scheme,
        signature: signature.peek_rest(),
    })
}

/// `ClientCertificateType` `rsa_sign` (RFC 5246 section 7.4.4).
pub const CERT_TYPE_RSA_SIGN: u8 = 1;
/// `ClientCertificateType` `ecdsa_sign` (RFC 8422 section 5.5, obsolete by RFC 9846 whose text no longer carries it).
pub const CERT_TYPE_ECDSA_SIGN: u8 = 64;

/// A decoded `CertificateRequest` (RFC 5246 section 7.4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateRequest {
    /// The `certificate_types`, as sent.
    pub certificate_types: Vec<u8>,
    /// The `supported_signature_algorithms` as `SignatureScheme` code points, in the server's order.
    pub signature_algorithms: Vec<u16>,
    /// The `certificate_authorities`: DER distinguished names, each non-empty.
    pub certificate_authorities: Vec<Vec<u8>>,
}

/// Decodes a `CertificateRequest` body (RFC 5246 section 7.4.4 with erratum 2865 on the length bounds).
///
/// # Errors
///
/// [`Error::Truncated`] / [`Error::Invalid`] for a malformed body.
pub fn decode_certificate_request(body: &[u8]) -> Result<CertificateRequest> {
    let mut r = Reader::new(body);
    let types = r.vec8()?;
    if types.is_empty() {
        return Err(Error::Invalid("no certificate types"));
    }
    let certificate_types = types.peek_rest().to_vec();
    let mut algs = r.vec16()?;
    if algs.remaining() < 2 || algs.remaining() % 2 != 0 {
        return Err(Error::Invalid("signature algorithm list"));
    }
    let mut signature_algorithms = Vec::new();
    while !algs.is_empty() {
        signature_algorithms.push(algs.u16()?);
    }
    let mut cas = r.vec16()?;
    r.finish()?;
    let mut certificate_authorities = Vec::new();
    while !cas.is_empty() {
        let dn = cas.vec16()?;
        if dn.is_empty() {
            return Err(Error::Invalid("empty distinguished name"));
        }
        certificate_authorities.push(dn.peek_rest().to_vec());
    }
    Ok(CertificateRequest {
        certificate_types,
        signature_algorithms,
        certificate_authorities,
    })
}

/// Encodes a `CertificateRequest` body (RFC 5246 section 7.4.4).
///
/// # Errors
///
/// [`Error::Invalid`] for an empty type or scheme list, [`Error::TooLong`] past a length bound.
pub fn encode_certificate_request(req: &CertificateRequest) -> Result<Vec<u8>> {
    if req.certificate_types.is_empty()
        || req.signature_algorithms.is_empty()
        || req.certificate_authorities.iter().any(Vec::is_empty)
    {
        return Err(Error::Invalid("certificate request"));
    }
    let mut w = Writer::new();
    w.vec8(|w| {
        w.bytes(&req.certificate_types);
        Ok(())
    })?;
    w.vec16(|w| {
        for s in &req.signature_algorithms {
            w.u16(*s);
        }
        Ok(())
    })?;
    w.vec16(|w| {
        for dn in &req.certificate_authorities {
            w.vec16(|w| {
                w.bytes(dn);
                Ok(())
            })?;
        }
        Ok(())
    })?;
    Ok(w.into_vec())
}

/// Checks a `CertificateRequest` body structurally (see [`decode_certificate_request`]).
///
/// # Errors
///
/// [`Error::Truncated`] / [`Error::Invalid`] for a malformed body.
pub fn check_certificate_request(body: &[u8]) -> Result<()> {
    decode_certificate_request(body).map(|_| ())
}
