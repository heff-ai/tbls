//! azidentity `ParseCertificates` (PEM only) and MSAL's client assertion (`Credential.JWT`:
//! PS256 with the `x5t#S256` thumbprint).

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha256};

use crate::{Error, Result, unsupported};

/// An X.509 certificate (DER).
#[derive(Debug, Clone)]
pub struct Certificate {
    pub der: Vec<u8>,
}

/// The private key (RSA only: Go's PS256 signing needs one).
#[derive(Debug, Clone)]
pub struct PrivateKey(rsa::PrivateKey);

/// `azidentity.ParseCertificates(certData, password)`.
pub fn parse_certificates(data: &[u8], password: &[u8]) -> Result<(Vec<Certificate>, PrivateKey)> {
    if !password.is_empty() {
        return unsupported("PKCS#12 certificates (password given)");
    }
    let mut blocks = Vec::new();
    let mut rest = data;
    loop {
        let (b, r) = gohttp::pem::decode(rest);
        match b {
            Some(b) => {
                blocks.push(b);
                rest = r;
            }
            None => break,
        }
    }
    if blocks.is_empty() {
        return unsupported("PKCS#12 certificate data (no PEM blocks)");
    }
    let mut certs = Vec::new();
    let mut key: Option<PrivateKey> = None;
    for b in blocks {
        match b.type_.as_str() {
            "CERTIFICATE" => {
                let c = gohttp::x509::parse_certificate(&b.bytes)
                    .map_err(|e| Error::Unsupported(format!("x509.ParseCertificate: {e}")))?;
                if c.unverified.is_some() {
                    return unsupported("a certificate Go's parser checks further");
                }
                certs.push(Certificate { der: c.raw });
            }
            "PRIVATE KEY" | "RSA PRIVATE KEY" => {
                if key.is_some() {
                    return Err(Error::Go("certData contains multiple private keys".into()));
                }
                let k = if b.type_ == "PRIVATE KEY" {
                    rsa::PrivateKey::from_pkcs8_der(&b.bytes)
                        .or_else(|_| rsa::PrivateKey::from_pkcs1_der(&b.bytes))
                } else {
                    rsa::PrivateKey::from_pkcs1_der(&b.bytes)
                };
                match k {
                    Ok(k) => key = Some(PrivateKey(k)),
                    Err(_) => {
                        return unsupported(
                            "a private key this crate cannot parse (not RSA, or Go's parse error text)",
                        );
                    }
                }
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
    Ok((certs, key))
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

/// `Credential.JWT` for a certificate credential (AAD authority: PS256, `x5t#S256`).
pub(crate) fn client_assertion(
    certs: &[Certificate],
    key: &PrivateKey,
    client_id: &str,
    token_endpoint: &str,
    send_x5c: bool,
    jti: &str,
) -> Result<String> {
    let thumb = b64_std(&Sha256::digest(&certs[0].der));
    let mut header = String::from("{\"alg\":\"PS256\",\"typ\":\"JWT\"");
    if send_x5c {
        let x5c: Vec<String> = certs.iter().map(|c| json_str(&b64_std(&c.der))).collect();
        header.push_str(&format!(",\"x5c\":[{}]", x5c.join(",")));
    }
    header.push_str(&format!(",\"x5t#S256\":{}}}", json_str(&thumb)));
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
    let sk = rsa::pss::SigningKey::<Sha256>::new(key.0.clone());
    let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    let sig = sk
        .try_sign_with_rng(&mut rng, signing_input.as_bytes())
        .map_err(|e| Error::Unsupported(format!("PS256 signing: {e}")))?;
    Ok(format!("{signing_input}.{}", b64_url(&sig.to_vec())))
}
