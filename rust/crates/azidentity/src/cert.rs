//! azidentity `ParseCertificates` (PEM, else PKCS#12 through `golang.org/x/crypto/pkcs12`)
//! and MSAL's certificate credential (`NewCredFromCert`: an RSA key and the certificate it
//! matches; `Credential.JWT`: PS256 with `x5t#S256` for AAD, RS256 with the SHA-1 `x5t` for
//! ADFS and dSTS).

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use sha2::{Digest, Sha256};

use crate::{Error, Result};

/// An X.509 certificate (DER).
#[derive(Debug, Clone)]
pub struct Certificate {
    pub der: Vec<u8>,
}

/// The private key `ParseCertificates` returns.
#[derive(Debug, Clone)]
pub struct PrivateKey(Key);

#[derive(Debug, Clone)]
enum Key {
    Rsa(Box<rsa::PrivateKey>),
    /// An EC / Ed25519 key: MSAL rejects it (`key must be an RSA key`).
    Other,
}

/// `x509.ParsePKCS8PrivateKey`, then `x509.ParsePKCS1PrivateKey` (a `PRIVATE KEY` block).
fn parse_pkcs8_or_1(der: &[u8]) -> Result<Key> {
    if let Ok(k) = rsa::PrivateKey::from_pkcs8_der(der) {
        return Ok(Key::Rsa(Box::new(k)));
    }
    if let Some(oid) = pkcs8_algorithm(der) {
        // EC (1.2.840.10045.2.1), Ed25519 (1.3.101.112), X25519 (1.3.101.110): Go parses them.
        if oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]
            || oid == [0x2b, 0x65, 0x70]
            || oid == [0x2b, 0x65, 0x6e]
        {
            return Ok(Key::Other);
        }
    }
    parse_pkcs1(der)
}

/// The algorithm OID of a PKCS#8 structure.
fn pkcs8_algorithm(der: &[u8]) -> Option<Vec<u8>> {
    let next = |b: &[u8]| -> Option<(u8, Vec<u8>, usize)> {
        let tag = *b.first()?;
        let l0 = *b.get(1)?;
        let (len, hdr) = if l0 & 0x80 == 0 {
            (usize::from(l0), 2)
        } else {
            let n = usize::from(l0 & 0x7f);
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | usize::from(*b.get(2 + i)?);
            }
            (len, 2 + n)
        };
        Some((tag, b.get(hdr..hdr + len)?.to_vec(), hdr + len))
    };
    let (t, seq, _) = next(der)?;
    if t != 0x30 {
        return None;
    }
    let (_, _, n1) = next(&seq)?;
    let (t2, alg, _) = next(seq.get(n1..)?)?;
    if t2 != 0x30 {
        return None;
    }
    let (t3, oid, _) = next(&alg)?;
    (t3 == 0x06).then_some(oid)
}

/// `x509.ParsePKCS1PrivateKey`, with Go's hint when the data is another key format.
fn parse_pkcs1(der: &[u8]) -> Result<Key> {
    if let Ok(k) = rsa::PrivateKey::from_pkcs1_der(der) {
        return Ok(Key::Rsa(Box::new(k)));
    }
    if pkcs8_algorithm(der).is_some() {
        return Err(Error::Go(
            "x509: failed to parse private key (use ParsePKCS8PrivateKey instead for this key format)"
                .into(),
        ));
    }
    if looks_like_sec1(der) {
        return Err(Error::Go(
            "x509: failed to parse private key (use ParseECPrivateKey instead for this key format)"
                .into(),
        ));
    }
    Err(Error::Go(
        "x509: failed to parse private key: asn1: structure error".into(),
    ))
}

/// An `ECPrivateKey` (SEC 1): SEQUENCE { INTEGER 1, OCTET STRING, ... }.
fn looks_like_sec1(der: &[u8]) -> bool {
    der.len() > 7
        && der.first() == Some(&0x30)
        && der.windows(3).take(6).any(|w| w == [0x02, 0x01, 0x01])
        && der.contains(&0x04)
}

/// `azidentity.ParseCertificates(certData, password)`.
pub fn parse_certificates(data: &[u8], password: &[u8]) -> Result<(Vec<Certificate>, PrivateKey)> {
    let mut blocks: Vec<(String, Vec<u8>, bool)> = Vec::new();
    let mut pem_err = None;
    if password.is_empty() {
        let mut rest = data;
        loop {
            let (b, r) = gohttp::pem::decode(rest);
            match b {
                Some(b) => {
                    blocks.push((b.type_, b.bytes, false));
                    rest = r;
                }
                None => break,
            }
        }
        if blocks.is_empty() {
            pem_err = Some("didn't find any PEM blocks");
        }
    }
    if blocks.is_empty() || pem_err.is_some() {
        let pw = String::from_utf8_lossy(password).into_owned();
        let pem = crate::pkcs12::to_pem(data, &pw).map_err(Error::Go)?;
        if pem.is_empty() {
            return Err(Error::Go("didn't find any certificate content".into()));
        }
        blocks = pem
            .into_iter()
            .map(|b| (b.type_.to_string(), b.bytes, b.ec))
            .collect();
    }
    let mut certs = Vec::new();
    let mut key: Option<Key> = None;
    for (type_, bytes, ec) in blocks {
        match type_.as_str() {
            "CERTIFICATE" => {
                let c = gohttp::x509::parse_certificate(&bytes).map_err(Error::from)?;
                certs.push(Certificate { der: c.raw });
            }
            "PRIVATE KEY" | "RSA PRIVATE KEY" => {
                if key.is_some() {
                    return Err(Error::Go("certData contains multiple private keys".into()));
                }
                let k = if ec {
                    Err(Error::Go(
                        "x509: failed to parse private key (use ParseECPrivateKey instead for this key format)"
                            .into(),
                    ))
                } else if type_ == "PRIVATE KEY" {
                    parse_pkcs8_or_1(&bytes)
                } else {
                    parse_pkcs1(&bytes)
                };
                key = Some(k?);
            }
            _ => {}
        }
    }
    if certs.is_empty() {
        return Err(Error::Go("found no certificate".into()));
    }
    let Some(key) = key else {
        return Err(Error::Go("found no private key".into()));
    };
    Ok((certs, PrivateKey(key)))
}

/// MSAL's `confidential.Credential` from a certificate: the key, the certificate it matches
/// and the `x5c` chain (the matching certificate first, the others in order).
#[derive(Debug, Clone)]
pub(crate) struct CertCred {
    key: Box<rsa::PrivateKey>,
    cert: Vec<u8>,
    x5c: Vec<String>,
}

/// `confidential.NewCredFromCert(certs, key)`.
pub(crate) fn new_cred_from_cert(certs: &[Certificate], key: &PrivateKey) -> Result<CertCred> {
    let Key::Rsa(k) = &key.0 else {
        return Err(Error::Go("key must be an RSA key".into()));
    };
    let mut cert: Option<Vec<u8>> = None;
    let mut x5c: Vec<String> = Vec::new();
    for c in certs {
        let matches = gohttp::x509::parse_certificate(&c.der)
            .ok()
            .and_then(|p| rsa_public(&p.raw))
            .is_some_and(|(n, e)| {
                n == k.n().to_be_bytes_trimmed_vartime().to_vec()
                    && e == k.e().to_be_bytes_trimmed_vartime().to_vec()
            });
        if matches {
            cert = Some(c.der.clone());
            x5c.insert(0, b64_std(&c.der));
        } else {
            x5c.push(b64_std(&c.der));
        }
    }
    let Some(cert) = cert else {
        return Err(Error::Go("key doesn't match any certificate".into()));
    };
    Ok(CertCred {
        key: k.clone(),
        cert,
        x5c,
    })
}

/// The RSA public key (modulus, exponent, without leading zeros) of a certificate.
fn rsa_public(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use rsa::pkcs8::DecodePublicKey;
    let spki = spki_of(der)?;
    let pk = rsa::PublicKey::from_public_key_der(&spki).ok()?;
    Some((
        pk.n().to_be_bytes_trimmed_vartime().to_vec(),
        pk.e().to_be_bytes_trimmed_vartime().to_vec(),
    ))
}

/// The SubjectPublicKeyInfo of a certificate (TBSCertificate's seventh element, after the
/// optional version).
fn spki_of(der: &[u8]) -> Option<Vec<u8>> {
    /// Tag, contents, the whole TLV, the rest.
    type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);
    fn next(b: &[u8]) -> Option<Tlv<'_>> {
        let tag = *b.first()?;
        let l0 = *b.get(1)?;
        let (len, hdr) = if l0 & 0x80 == 0 {
            (usize::from(l0), 2)
        } else {
            let n = usize::from(l0 & 0x7f);
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | usize::from(*b.get(2 + i)?);
            }
            (len, 2 + n)
        };
        Some((
            tag,
            b.get(hdr..hdr + len)?,
            b.get(..hdr + len)?,
            b.get(hdr + len..)?,
        ))
    }
    let (_, cert, _, _) = next(der)?;
    let (_, tbs, _, _) = next(cert)?;
    let mut rest = tbs;
    let (t, _, _, r) = next(rest)?;
    if t == 0xa0 {
        rest = r;
    }
    // serial, signature, issuer, validity, subject, then the SPKI.
    for _ in 0..5 {
        rest = next(rest)?.3;
    }
    let (_, _, whole, _) = next(rest)?;
    Some(whole.to_vec())
}

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(data: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(c.get(2).copied().unwrap_or(0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

pub(crate) fn b64_std(data: &[u8]) -> String {
    b64(data, STD, true)
}

pub(crate) fn b64_url(data: &[u8]) -> String {
    b64(data, URL, false)
}

/// Go's JSON string encoding (`encoding/json`, HTML-safe escapes).
pub(crate) fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `Credential.JWT` for a certificate credential: AAD PS256 with `x5t#S256`; ADFS / dSTS
/// RS256 with `x5t` (SHA-1). Header members in Go's map order (sorted).
pub(crate) fn client_assertion(
    c: &CertCred,
    client_id: &str,
    token_endpoint: &str,
    send_x5c: bool,
    jti: &str,
    adfs: bool,
) -> Result<String> {
    let (alg, thumb_key, thumb) = if adfs {
        use sha1::Digest as _;
        ("RS256", "x5t", b64_std(&sha1::Sha1::digest(&c.cert)))
    } else {
        ("PS256", "x5t#S256", b64_std(&Sha256::digest(&c.cert)))
    };
    let mut header = format!("{{\"alg\":{},\"typ\":\"JWT\"", json_str(alg));
    if send_x5c {
        let x5c: Vec<String> = c.x5c.iter().map(|x| json_str(x)).collect();
        header.push_str(&format!(",\"x5c\":[{}]", x5c.join(",")));
    }
    header.push_str(&format!(",{}:{}}}", json_str(thumb_key), json_str(&thumb)));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let claims = format!(
        "{{\"aud\":{},\"exp\":{},\"iss\":{},\"jti\":{},\"nbf\":{},\"sub\":{}}}",
        json_str(token_endpoint),
        now + 600,
        json_str(client_id),
        json_str(jti),
        now,
        json_str(client_id)
    );
    let signing_input = format!(
        "{}.{}",
        b64_url(header.as_bytes()),
        b64_url(claims.as_bytes())
    );
    use rsa::signature::{RandomizedSigner, SignatureEncoding, Signer};
    let sig = if adfs {
        let sk = rsa::pkcs1v15::SigningKey::<Sha256>::new((*c.key).clone());
        sk.try_sign(signing_input.as_bytes())
            .map(|s| s.to_vec())
            .map_err(|e| Error::Go(format!("unable to sign JWT token: {e}")))?
    } else {
        let sk = rsa::pss::SigningKey::<Sha256>::new((*c.key).clone());
        let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
        sk.try_sign_with_rng(&mut rng, signing_input.as_bytes())
            .map(|s| s.to_vec())
            .map_err(|e| Error::Go(format!("unable to sign JWT token: {e}")))?
    };
    Ok(format!("{signing_input}.{}", b64_url(&sig)))
}
