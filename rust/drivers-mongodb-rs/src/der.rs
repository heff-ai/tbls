//! A minimal DER reader for the two certificate extensions the driver's OCSP step
//! (`x/mongo/driver/ocsp.Verify`) depends on: the leaf's OCSP responders (Authority
//! Information Access) and the TLS Feature (Must-Staple) extension.

use schema_rs::{Error, Result};

/// One TLV: (tag, content, rest).
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    let (len, rest) = if l0 < 0x80 {
        (usize::from(l0), rest)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let lb = rest.get(..n)?;
        let mut len = 0usize;
        for &x in lb {
            len = len << 8 | usize::from(x);
        }
        (len, rest.get(n..)?)
    };
    let content = rest.get(..len)?;
    Some((tag, content, rest.get(len..)?))
}

const OID_AIA: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
const OID_TLS_FEATURE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18];
const OID_OCSP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];

/// (has an OCSP responder, has the TLS Feature extension) of a DER certificate.
fn ocsp_facts(der: &[u8]) -> Option<(bool, bool)> {
    let (_, cert, _) = tlv(der)?;
    let (_, tbs, _) = tlv(cert)?;
    let mut rest = tbs;
    let mut extensions: Option<&[u8]> = None;
    while !rest.is_empty() {
        let (tag, content, r) = tlv(rest)?;
        rest = r;
        if tag == 0xa3 {
            extensions = Some(tlv(content)?.1);
        }
    }
    let mut responder = false;
    let mut feature = false;
    let mut exts = extensions.unwrap_or_default();
    while !exts.is_empty() {
        let (_, ext, r) = tlv(exts)?;
        exts = r;
        let (_, oid, mut e) = tlv(ext)?;
        let (mut tag, mut value, r) = tlv(e)?;
        if tag == 0x01 {
            // critical BOOLEAN
            e = r;
            (tag, value, _) = tlv(e)?;
        }
        if tag != 0x04 {
            return None;
        }
        if oid == OID_TLS_FEATURE {
            feature = true;
        } else if oid == OID_AIA {
            let (_, mut ads, _) = tlv(value)?;
            while !ads.is_empty() {
                let (_, ad, r) = tlv(ads)?;
                ads = r;
                let (_, method, _) = tlv(ad)?;
                if method == OID_OCSP {
                    responder = true;
                }
            }
        }
    }
    Some((responder, feature))
}

/// The outcome of `ocsp.Verify` when it can be known without the stapled response (which
/// the TLS layer does not expose): no Must-Staple and no OCSP responder in the leaf means
/// no staple to check (servers staple what the leaf's responder gives) and no responder to
/// contact, so Go accepts. Anything else is declined.
pub fn ocsp_check(peer_certificates: &[Vec<u8>], _disable_endpoint_check: bool) -> Result<()> {
    let Some(leaf) = peer_certificates.first() else {
        return Err(Error::Unsupported(
            "a TLS server without certificates (OCSP verification)".into(),
        ));
    };
    match ocsp_facts(leaf) {
        Some((false, false)) => Ok(()),
        Some((true, _)) => Err(Error::Unsupported(
            "a server certificate naming an OCSP responder (stapled response / responder check not ported)".into(),
        )),
        Some((_, true)) => Err(Error::Unsupported(
            "a server certificate with the TLS Feature (Must-Staple) extension".into(),
        )),
        None => Err(Error::Unsupported(
            "a server certificate this reader cannot walk (OCSP verification)".into(),
        )),
    }
}
