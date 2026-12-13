//! The handshake messages of the legacy TLS 1.0 and 1.1 client (RFC 2246 section 7.4, RFC 4346 section 7.4, with the
//! ECC messages of RFC 4492 section 5): a `ClientHello` without `signature_algorithms`, an ECDHE `ServerKeyExchange`
//! whose signature carries no algorithm field, and a `CertificateRequest` without a scheme list. Everything else
//! (the handshake header, `ServerHello`, `Certificate`) is the TLS 1.2 codec of `tls12_msg`, because the wire layout
//! of those messages did not change. Sources and what was not read: `docs/notes/legacy-tls.md`.

use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::tls12_msg::{
    CipherSuite, NamedGroup, encode_handshake, extension_type, handshake_type, sni_host_name,
};
use crate::wire::{Reader, Writer};

/// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (RFC 5746 section 3.3): the legacy hello carries it instead of the
/// `renegotiation_info` extension, as the RFC advises for compatibility with TLS 1.0 servers that fail on extensions
/// they do not know.
pub(crate) const SCSV_EMPTY_RENEGOTIATION_INFO: u16 = 0x00ff;

/// What the legacy `ClientHello` offers.
pub(crate) struct HelloParams<'a> {
    /// `client_version`: the newest version offered (RFC 2246 section 7.4.1.2).
    pub version: u16,
    pub random: &'a [u8; 32],
    pub session_id: &'a [u8],
    pub suites: &'a [CipherSuite],
    pub server_name: Option<&'a str>,
    pub groups: &'a [NamedGroup],
    pub any_ecdhe: bool,
    /// Append `TLS_FALLBACK_SCSV` after the suites (RFC 7507 section 4).
    pub fallback_scsv: bool,
}

/// Encodes the `ClientHello`: `server_name` when a name is given, `extended_master_secret` (RFC 7627 section 5.1),
/// `supported_groups` and `ec_point_formats` when an ECDHE suite is offered (RFC 4492 section 5.1), and the
/// renegotiation SCSV appended to the suite list.
pub(crate) fn encode_client_hello(p: &HelloParams<'_>) -> Result<Vec<u8>> {
    if p.suites.is_empty() {
        return Err(Error::Invalid("no cipher suite offered"));
    }
    if p.session_id.len() > 32 {
        return Err(Error::Invalid("session id over 32 octets"));
    }
    if p.any_ecdhe && p.groups.is_empty() {
        return Err(Error::Invalid("ECDHE suite offered without a group"));
    }
    let sni = match p.server_name {
        Some(name) => sni_host_name(name)?,
        None => None,
    };
    let mut w = Writer::new();
    w.u16(p.version);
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
            // After every suite the client means to negotiate (RFC 7507 section 4).
            w.u16(crate::tls12_msg::TLS_FALLBACK_SCSV);
        }
        w.u16(SCSV_EMPTY_RENEGOTIATION_INFO);
        Ok(())
    })?;
    w.vec8(|w| {
        w.u8(0); // CompressionMethod.null (RFC 2246 section 7.4.1.2)
        Ok(())
    })?;
    w.vec16(|w| {
        if let Some(name) = sni {
            w.u16(extension_type::SERVER_NAME);
            w.vec16(|w| {
                w.vec16(|w| {
                    w.u8(0);
                    w.vec16(|w| {
                        w.bytes(name.as_bytes());
                        Ok(())
                    })
                })
            })?;
        }
        w.u16(extension_type::EXTENDED_MASTER_SECRET);
        w.u16(0);
        if p.any_ecdhe {
            w.u16(extension_type::SUPPORTED_GROUPS);
            w.vec16(|w| {
                w.vec16(|w| {
                    for g in p.groups {
                        w.u16(g.0);
                    }
                    Ok(())
                })
            })?;
            w.u16(extension_type::EC_POINT_FORMATS);
            w.vec16(|w| {
                w.vec8(|w| {
                    w.u8(0);
                    Ok(())
                })
            })?;
        }
        Ok(())
    })?;
    encode_handshake(handshake_type::CLIENT_HELLO, w.as_slice())
}

/// A decoded ECDHE `ServerKeyExchange` of TLS 1.0 and 1.1 (RFC 4492 section 5.4).
pub(crate) struct Ske<'a> {
    pub group: NamedGroup,
    pub point: &'a [u8],
    /// `ServerECDHParams` as sent: the part of the signed content after the two randoms.
    pub params: &'a [u8],
    /// The `digitally-signed` element: an opaque vector, the RSA block or the DER `ECDSA-Sig-Value`.
    pub signature: &'a [u8],
}

/// Decodes the body of the ECDHE `ServerKeyExchange`: `ServerECDHParams` then the signature vector, with no
/// `SignatureAndHashAlgorithm` in front of it (that field appears in TLS 1.2 only).
pub(crate) fn decode_ske(body: &[u8]) -> Result<Ske<'_>> {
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
    let signature = r.vec16()?;
    r.finish()?;
    Ok(Ske {
        group,
        point: point.peek_rest(),
        params: &body[..params_len],
        signature: signature.peek_rest(),
    })
}

/// Checks a TLS 1.0 or 1.1 `CertificateRequest`: certificate types, then distinguished names (RFC 2246 section 7.4.4);
/// there is no scheme list. An empty authority list is accepted. Vendored patch (tbls): returns what it checked, the
/// certificate types and the distinguished names (DER, as listed), for choosing a client credential (was
/// `check_certificate_request`, which returned nothing).
pub(crate) fn decode_certificate_request(body: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut r = Reader::new(body);
    let types = r.vec8()?;
    if types.is_empty() {
        return Err(Error::Invalid("no certificate types"));
    }
    let mut cas = r.vec16()?;
    r.finish()?;
    let mut names = Vec::new();
    while !cas.is_empty() {
        let dn = cas.vec16()?;
        if dn.is_empty() {
            return Err(Error::Invalid("empty distinguished name"));
        }
        names.push(dn.peek_rest().to_vec());
    }
    Ok((types.peek_rest().to_vec(), names))
}
