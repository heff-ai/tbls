//! `golang.org/x/crypto/pkcs12.ToPEM` (v0.58.0), which azidentity's `ParseCertificates` uses
//! for certificate data that has no PEM blocks or comes with a password: a v3 PFX with a
//! SHA-1 HMAC (PKCS#12 key derivation), `data` and `encryptedData` safes, certificate bags
//! and PKCS#8 shrouded key bags, decrypted with `pbeWithSHAAnd3-KeyTripleDES-CBC` or
//! `pbeWithSHAAnd40BitRC2-CBC` (the only algorithms the Go package implements; others are
//! its `NotImplementedError`s). Malformed DER is reported with a meaningful `asn1:` text
//! (Go's `encoding/asn1` wording is an internal diagnostic; both fail).

use cipher::{BlockModeDecrypt, InnerIvInit, KeyIvInit};
use hmac::{KeyInit, Mac};
use sha1::{Digest, Sha1};

/// A PEM block as `ToPEM` returns it (`Headers` are not used by azidentity).
#[derive(Debug, Clone)]
pub(crate) struct Block {
    pub(crate) type_: &'static str,
    pub(crate) bytes: Vec<u8>,
    /// The key bag held an EC key (its bytes are SEC 1, which azidentity's PKCS#8 / PKCS#1
    /// parsers reject).
    pub(crate) ec: bool,
}

const ERR_PASSWORD: &str = "pkcs12: decryption password incorrect";
const ERR_DECRYPTION: &str = "pkcs12: decryption error, incorrect padding";

const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_3DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03];
const OID_RC2_40: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06];
const OID_CERT_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03,
];
const OID_SHROUDED_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
];
const OID_X509_CERT: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
const OID_FRIENDLY_NAME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x14];
const OID_LOCAL_KEY_ID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15];
const OID_MS_CSP_NAME: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x11, 0x01];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

const MAX_ITERATIONS: i64 = 1 << 20;

type R<T> = Result<T, String>;

/// One DER TLV: tag byte, contents, the whole encoding, the rest.
struct Tlv<'a> {
    tag: u8,
    body: &'a [u8],
    rest: &'a [u8],
}

fn tlv(b: &[u8]) -> R<Tlv<'_>> {
    let short = || "asn1: syntax error: data truncated".to_string();
    let tag = *b.first().ok_or_else(short)?;
    if tag & 0x1f == 0x1f {
        return Err("asn1: structure error: tag number too large".into());
    }
    let l0 = *b.get(1).ok_or_else(short)?;
    let (len, hdr) = if l0 & 0x80 == 0 {
        (usize::from(l0), 2usize)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 {
            return Err("asn1: syntax error: indefinite length found (not DER)".into());
        }
        if n > 4 {
            return Err("asn1: structure error: length too large".into());
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*b.get(2 + i).ok_or_else(short)?);
        }
        if len < 128 || (n > 1 && b.get(2).copied() == Some(0)) {
            return Err("asn1: structure error: non-minimal length".into());
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len).ok_or_else(short)?;
    let body = b.get(hdr..end).ok_or_else(short)?;
    Ok(Tlv {
        tag,
        body,
        rest: b.get(end..).unwrap_or_default(),
    })
}

fn expect<'a>(b: &'a [u8], tag: u8, what: &str) -> R<Tlv<'a>> {
    let t = tlv(b)?;
    if t.tag != tag {
        return Err(format!(
            "asn1: structure error: tags don't match ({what}: expected tag {tag:#04x}, found {:#04x})",
            t.tag
        ));
    }
    Ok(t)
}

fn int(body: &[u8]) -> R<i64> {
    if body.is_empty() || body.len() > 8 {
        return Err("asn1: structure error: integer too large".into());
    }
    let mut v: i64 = if body.first().is_some_and(|b| b & 0x80 != 0) {
        -1
    } else {
        0
    };
    for &x in body {
        v = (v << 8) | i64::from(x);
    }
    Ok(v)
}

/// `unmarshal`: no trailing data allowed.
fn whole<'a>(b: &'a [u8], tag: u8, what: &str) -> R<Tlv<'a>> {
    let t = expect(b, tag, what)?;
    if !t.rest.is_empty() {
        return Err("pkcs12: trailing data found".into());
    }
    Ok(t)
}

/// `asn1.ObjectIdentifier.String()`.
fn oid_string(b: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut v = 0u64;
    for &x in b {
        v = (v << 7) | u64::from(x & 0x7f);
        if x & 0x80 == 0 {
            if parts.is_empty() {
                let (a, b2) = if v < 40 {
                    (0, v)
                } else if v < 80 {
                    (1, v - 40)
                } else {
                    (2, v - 80)
                };
                parts.push(a);
                parts.push(b2);
            } else {
                parts.push(v);
            }
            v = 0;
        }
    }
    parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// `bmpString`.
fn bmp_string(s: &str) -> R<Vec<u8>> {
    let mut out = Vec::with_capacity(2 * s.len() + 2);
    for c in s.chars() {
        let u = u32::from(c);
        if u > 0xffff {
            return Err(
                "pkcs12: string contains characters that cannot be encoded in UCS-2".into(),
            );
        }
        out.push((u >> 8) as u8);
        out.push((u & 0xff) as u8);
    }
    out.extend_from_slice(&[0, 0]);
    Ok(out)
}

/// The PKCS#12 key derivation (RFC 7292 appendix B) with SHA-1.
fn pbkdf(salt: &[u8], password: &[u8], r: i64, id: u8, size: usize) -> Vec<u8> {
    const U: usize = 20;
    const V: usize = 64;
    let fill = |p: &[u8]| -> Vec<u8> {
        if p.is_empty() {
            return Vec::new();
        }
        let n = V * p.len().div_ceil(V);
        p.iter().copied().cycle().take(n).collect()
    };
    let d = vec![id; V];
    let mut i_buf = fill(salt);
    i_buf.extend(fill(password));
    let c = size.div_ceil(U);
    let mut a = Vec::with_capacity(c * U);
    for i in 0..c {
        let mut h = Sha1::new();
        h.update(&d);
        h.update(&i_buf);
        let mut ai = h.finalize().to_vec();
        for _ in 1..r {
            ai = Sha1::digest(&ai).to_vec();
        }
        a.extend_from_slice(&ai);
        if i + 1 < c {
            let b: Vec<u8> = ai.iter().copied().cycle().take(V).collect();
            for chunk in i_buf.chunks_mut(V) {
                // Ij = (Ij + B + 1) mod 2^(8v)
                let mut carry = 1u16;
                for k in (0..chunk.len()).rev() {
                    let s = u16::from(chunk[k]) + u16::from(b.get(k).copied().unwrap_or(0)) + carry;
                    chunk[k] = (s & 0xff) as u8;
                    carry = s >> 8;
                }
            }
        }
    }
    a.truncate(size);
    a
}

/// `AlgorithmIdentifier`: the OID and the full parameters encoding.
fn alg_id(b: &[u8]) -> R<(&[u8], &[u8])> {
    let oid = expect(b, 0x06, "algorithm")?;
    Ok((oid.body, oid.rest))
}

/// `pbDecrypt`.
fn pb_decrypt(alg: &[u8], data: &[u8], password: &[u8]) -> R<Vec<u8>> {
    let (oid, params) = alg_id(alg)?;
    let tdes = oid == OID_3DES;
    if !tdes && oid != OID_RC2_40 {
        return Err(format!(
            "pkcs12: algorithm {} is not supported",
            oid_string(oid)
        ));
    }
    let p = whole(params, 0x30, "pbeParams")?;
    let salt = expect(p.body, 0x04, "salt")?;
    let it = expect(salt.rest, 0x02, "iterations")?;
    let iterations = int(it.body)?;
    if !(0..=MAX_ITERATIONS).contains(&iterations) {
        return Err("pkcs12: iteration count is invalid or too high".into());
    }
    let key = pbkdf(
        salt.body,
        password,
        iterations,
        1,
        if tdes { 24 } else { 5 },
    );
    let iv = pbkdf(salt.body, password, iterations, 2, 8);
    if data.is_empty() {
        return Err("pkcs12: empty encrypted data".into());
    }
    if !data.len().is_multiple_of(8) {
        return Err("pkcs12: input is not a multiple of the block size".into());
    }
    let mut buf = data.to_vec();
    let bad = |_| "pkcs12: invalid key".to_string();
    if tdes {
        let d = cbc::Decryptor::<des::TdesEde3>::new_from_slices(&key, &iv).map_err(bad)?;
        d.decrypt_padded::<cipher::block_padding::NoPadding>(&mut buf)
            .map_err(|_| ERR_DECRYPTION.to_string())?;
    } else {
        let c = rc2::Rc2::new_with_eff_key_len(&key, 40);
        let d = cbc::Decryptor::<rc2::Rc2>::inner_iv_slice_init(c, &iv).map_err(bad)?;
        d.decrypt_padded::<cipher::block_padding::NoPadding>(&mut buf)
            .map_err(|_| ERR_DECRYPTION.to_string())?;
    }
    let ps = usize::from(*buf.last().unwrap_or(&0));
    if ps == 0 || ps > 8 || buf.len() < ps {
        return Err(ERR_DECRYPTION.into());
    }
    let (body, pad) = buf.split_at(buf.len() - ps);
    if !pad.iter().all(|&x| usize::from(x) == ps) {
        return Err(ERR_DECRYPTION.into());
    }
    Ok(body.to_vec())
}

/// `verifyMac`.
fn verify_mac(mac: &[u8], message: &[u8], password: &[u8]) -> R<()> {
    let digest_info = expect(mac, 0x30, "digestInfo")?;
    let alg = expect(digest_info.body, 0x30, "algorithm")?;
    let digest = expect(alg.rest, 0x04, "digest")?;
    let salt = expect(digest_info.rest, 0x04, "macSalt")?;
    let iterations = if salt.rest.is_empty() {
        1
    } else {
        int(expect(salt.rest, 0x02, "iterations")?.body)?
    };
    let (oid, _) = alg_id(alg.body)?;
    if oid != OID_SHA1 {
        return Err(format!(
            "pkcs12: unknown digest algorithm: {}",
            oid_string(oid)
        ));
    }
    if !(0..=MAX_ITERATIONS).contains(&iterations) {
        return Err("pkcs12: iteration count is invalid or too high".into());
    }
    let key = pbkdf(salt.body, password, iterations, 3, 20);
    let mut m = <hmac::Hmac<Sha1> as KeyInit>::new_from_slice(&key)
        .map_err(|_| "pkcs12: invalid MAC key".to_string())?;
    m.update(message);
    if m.verify_slice(digest.body).is_err() {
        return Err(ERR_PASSWORD.into());
    }
    Ok(())
}

/// `ToPEM(pfxData, password)`.
pub(crate) fn to_pem(pfx: &[u8], password: &str) -> R<Vec<Block>> {
    let Ok(mut pw) = bmp_string(password) else {
        return Err(ERR_PASSWORD.into());
    };
    let p =
        whole(pfx, 0x30, "pfxPdu").map_err(|e| format!("pkcs12: error reading P12 data: {e}"))?;
    let version = expect(p.body, 0x02, "version")
        .map_err(|e| format!("pkcs12: error reading P12 data: {e}"))?;
    let auth_safe = expect(version.rest, 0x30, "authSafe")
        .map_err(|e| format!("pkcs12: error reading P12 data: {e}"))?;
    let mac_data = if auth_safe.rest.is_empty() {
        None
    } else {
        let m = expect(auth_safe.rest, 0x30, "macData")
            .map_err(|e| format!("pkcs12: error reading P12 data: {e}"))?;
        if !m.rest.is_empty() {
            return Err("pkcs12: error reading P12 data: asn1: syntax error: trailing data".into());
        }
        Some(m.body)
    };
    if int(version.body)? != 3 {
        return Err("pkcs12: can only decode v3 PFX PDU's".into());
    }
    let ct = expect(auth_safe.body, 0x06, "contentType")?;
    if ct.body != OID_DATA {
        return Err("pkcs12: only password-protected PFX is implemented".into());
    }
    let explicit = expect(ct.rest, 0xa0, "content")?;
    let content = whole(explicit.body, 0x04, "content")?.body;
    let Some(mac) = mac_data else {
        return Err("pkcs12: no MAC in data".into());
    };
    if let Err(e) = verify_mac(mac, content, &pw) {
        if e == ERR_PASSWORD && pw == [0, 0] {
            pw = Vec::new();
            verify_mac(mac, content, &pw)?;
        } else {
            return Err(e);
        }
    }
    let safe = whole(content, 0x30, "authenticatedSafe")?;
    let mut items = Vec::new();
    let mut rest = safe.body;
    while !rest.is_empty() {
        let ci = expect(rest, 0x30, "contentInfo")?;
        items.push(ci.body);
        rest = ci.rest;
    }
    if items.len() != 2 {
        return Err("pkcs12: expected exactly two items in the authenticated safe".into());
    }
    let mut blocks = Vec::new();
    for ci in items {
        let ct = expect(ci, 0x06, "contentType")?;
        let inner = if ct.rest.is_empty() {
            &[][..]
        } else {
            expect(ct.rest, 0xa0, "content")?.body
        };
        let data = if ct.body == OID_DATA {
            whole(inner, 0x04, "data")?.body.to_vec()
        } else if ct.body == OID_ENCRYPTED_DATA {
            let ed = whole(inner, 0x30, "encryptedData")?;
            let v = expect(ed.body, 0x02, "version")?;
            let eci = expect(v.rest, 0x30, "encryptedContentInfo")?;
            if int(v.body)? != 0 {
                return Err("pkcs12: only version 0 of EncryptedData is supported".into());
            }
            let ct2 = expect(eci.body, 0x06, "contentType")?;
            let alg = expect(ct2.rest, 0x30, "contentEncryptionAlgorithm")?;
            let enc = if alg.rest.is_empty() {
                &[][..]
            } else {
                expect(alg.rest, 0x80, "encryptedContent")?.body
            };
            pb_decrypt(alg.body, enc, &pw)?
        } else {
            return Err(
                "pkcs12: only data and encryptedData content types are supported in authenticated safe"
                    .into(),
            );
        };
        let bags = whole(&data, 0x30, "safeContents")?;
        let mut rest = bags.body;
        while !rest.is_empty() {
            let bag = expect(rest, 0x30, "safeBag")?;
            rest = bag.rest;
            blocks.push(convert_bag(bag.body, &pw)?);
        }
    }
    Ok(blocks)
}

/// `convertBag` (attributes checked as `convertAttribute` does).
fn convert_bag(bag: &[u8], password: &[u8]) -> R<Block> {
    let id = expect(bag, 0x06, "id")?;
    let value = expect(id.rest, 0xa0, "value")?;
    if !value.rest.is_empty() {
        let set = expect(value.rest, 0x31, "attributes")?;
        let mut rest = set.body;
        while !rest.is_empty() {
            let a = expect(rest, 0x30, "attribute")?;
            rest = a.rest;
            let aid = expect(a.body, 0x06, "id")?;
            let vals = expect(aid.rest, 0x31, "values")?;
            if aid.body == OID_FRIENDLY_NAME || aid.body == OID_MS_CSP_NAME {
                let s = tlv(vals.body)?;
                if s.body.len() % 2 != 0 {
                    return Err("pkcs12: odd-length BMP string".into());
                }
            } else if aid.body == OID_LOCAL_KEY_ID {
                expect(vals.body, 0x04, "localKeyId")?;
            }
        }
    }
    if id.body == OID_CERT_BAG {
        let cb = whole(value.body, 0x30, "certBag")
            .map_err(|e| format!("pkcs12: error decoding cert bag: {e}"))?;
        let cid = expect(cb.body, 0x06, "id")
            .map_err(|e| format!("pkcs12: error decoding cert bag: {e}"))?;
        let data = expect(cid.rest, 0xa0, "data")
            .and_then(|d| expect(d.body, 0x04, "data"))
            .map_err(|e| format!("pkcs12: error decoding cert bag: {e}"))?;
        if cid.body != OID_X509_CERT {
            return Err("pkcs12: only X509 certificates are supported".into());
        }
        return Ok(Block {
            type_: "CERTIFICATE",
            bytes: data.body.to_vec(),
            ec: false,
        });
    }
    if id.body == OID_SHROUDED_KEY_BAG {
        let info = whole(value.body, 0x30, "encryptedPrivateKeyInfo")
            .map_err(|e| format!("pkcs12: error decoding PKCS#8 shrouded key bag: {e}"))?;
        let alg = expect(info.body, 0x30, "algorithm")
            .map_err(|e| format!("pkcs12: error decoding PKCS#8 shrouded key bag: {e}"))?;
        let enc = expect(alg.rest, 0x04, "encryptedData")
            .map_err(|e| format!("pkcs12: error decoding PKCS#8 shrouded key bag: {e}"))?;
        let pk = pb_decrypt(alg.body, enc.body, password)
            .map_err(|e| format!("pkcs12: error decrypting PKCS#8 shrouded key bag: {e}"))?;
        let parse = |pk: &[u8]| -> R<(Vec<u8>, bool)> {
            let p8 = whole(pk, 0x30, "privateKeyInfo")?;
            let v = expect(p8.body, 0x02, "version")?;
            let alg = expect(v.rest, 0x30, "algorithm")?;
            let key = expect(alg.rest, 0x04, "privateKey")?;
            let (oid, _) = alg_id(alg.body)?;
            if oid == OID_RSA {
                return Ok((key.body.to_vec(), false));
            }
            if oid == OID_EC {
                return Ok((key.body.to_vec(), true));
            }
            Err("found unknown private key type in PKCS#8 wrapping".into())
        };
        let (bytes, ec) = match parse(&pk) {
            Ok(x) => x,
            Err(e) if e.starts_with("found unknown") => return Err(e),
            Err(e) => {
                return Err(format!(
                    "pkcs12: error parsing PKCS#8 private key: x509: {e}"
                ));
            }
        };
        return Ok(Block {
            type_: "PRIVATE KEY",
            bytes,
            ec,
        });
    }
    Err(format!(
        "don't know how to convert a safe bag of type {}",
        oid_string(id.body)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf_matches_rfc7292_vectors() {
        // A known PKCS#12 KDF output (password "smeg", salt 0A58CF64530D823F, id 1, 24
        // bytes, 1 iteration), from the OpenSSL / BouncyCastle test vectors.
        let pw = bmp_string("smeg").unwrap_or_default();
        let salt = [0x0a, 0x58, 0xcf, 0x64, 0x53, 0x0d, 0x82, 0x3f];
        let k = pbkdf(&salt, &pw, 1, 1, 24);
        let hex: String = k.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(hex, "8AAAE6297B6CB04642AB5B077851284EB7128F1A2A7FBCA3");
    }

    #[test]
    fn oids_print_as_go() {
        assert_eq!(
            oid_string(OID_SHROUDED_KEY_BAG),
            "1.2.840.113549.1.12.10.1.2"
        );
        assert_eq!(oid_string(OID_SHA1), "1.3.14.3.2.26");
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(to_pem(b"not der", "").is_err());
        assert_eq!(
            to_pem(&[0x30, 0x03, 0x02, 0x01, 0x02], "").err().as_deref(),
            Some("pkcs12: error reading P12 data: asn1: syntax error: data truncated")
        );
    }
}
