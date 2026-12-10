//! Private keys and JWTs: `encoding/pem.Decode`, the `x509.ParsePKCS8PrivateKey` /
//! `ParsePKCS1PrivateKey` fallbacks of `internal.ParseKey`, RS256 signing and the two JWT
//! encoders (`golang.org/x/oauth2/jws` and `cloud.google.com/go/auth/internal/jwt`).

use base64::Engine;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, RsaPrivateKey};
use sha2::{Digest, Sha256};

use crate::gojson::append_string;

fn get_line(data: &[u8]) -> (&[u8], &[u8]) {
    let (mut i, j) = match data.iter().position(|&c| c == b'\n') {
        None => (data.len(), data.len()),
        Some(i) => (i, i + 1),
    };
    if i > 0 && j > i && data.get(i - 1) == Some(&b'\r') {
        i -= 1;
    }
    let mut line = data.get(..i).unwrap_or_default();
    while let Some((&last, rest)) = line.split_last() {
        if last == b' ' || last == b'\t' {
            line = rest;
        } else {
            break;
        }
    }
    (line, data.get(j..).unwrap_or_default())
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `base64.StdEncoding.Decode` after `removeSpacesAndTabs` (newlines are ignored by Go's
/// decoder); None on any error.
fn go_std_b64(data: &[u8]) -> Option<Vec<u8>> {
    let chars: Vec<u8> = data
        .iter()
        .copied()
        .filter(|&c| c != b'\n' && c != b'\r')
        .collect();
    if !chars.len().is_multiple_of(4) {
        return None;
    }
    // Padding only at the very end; trailing bits may be non-zero (Go is not strict).
    let pad = chars.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 || chars.iter().take(chars.len() - pad).any(|&c| c == b'=') {
        return None;
    }
    let engine = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireCanonical),
    );
    engine.decode(&chars).ok()
}

/// `pem.Decode(data)`: the first valid block's bytes, or None.
pub fn pem_decode(data: &[u8]) -> Option<Vec<u8>> {
    const START: &[u8] = b"\n-----BEGIN ";
    const END: &[u8] = b"\n-----END ";
    const EOL: &[u8] = b"-----";
    let mut rest = data;
    loop {
        if rest.starts_with(START.get(1..).unwrap_or_default()) {
            rest = rest.get(START.len() - 1..).unwrap_or_default();
        } else {
            let i = find(rest, START)?;
            rest = rest.get(i + START.len()..).unwrap_or_default();
        }
        let (type_line, r) = get_line(rest);
        rest = r;
        let Some(type_line) = type_line.strip_suffix(EOL) else {
            continue;
        };
        let mut n_headers = 0usize;
        loop {
            if rest.is_empty() {
                return None;
            }
            let (line, next) = get_line(rest);
            if !line.contains(&b':') {
                break;
            }
            n_headers += 1;
            rest = next;
        }
        let (end_index, end_trailer_index) =
            if n_headers == 0 && rest.starts_with(END.get(1..).unwrap_or_default()) {
                (0usize, END.len() - 1)
            } else {
                match find(rest, END) {
                    Some(i) => (i, i + END.len()),
                    None => continue,
                }
            };
        let end_trailer = rest.get(end_trailer_index..).unwrap_or_default();
        let trailer_len = type_line.len() + EOL.len();
        if end_trailer.len() < trailer_len {
            continue;
        }
        let rest_of_end_line = end_trailer.get(trailer_len..).unwrap_or_default();
        let end_trailer = end_trailer.get(..trailer_len).unwrap_or_default();
        if !end_trailer.starts_with(type_line) || !end_trailer.ends_with(EOL) {
            continue;
        }
        if !get_line(rest_of_end_line).0.is_empty() {
            continue;
        }
        let b64: Vec<u8> = rest
            .get(..end_index)
            .unwrap_or_default()
            .iter()
            .copied()
            .filter(|&c| c != b' ' && c != b'\t')
            .collect();
        match go_std_b64(&b64) {
            Some(b) => return Some(b),
            None => {
                // Go: `continue` with rest already past the headers.
                continue;
            }
        }
    }
}

/// Why a key could not be used.
pub enum KeyError {
    /// The DER was empty: Go's three parsers all fail with this asn1 text.
    EmptyDer,
    /// Anything else (Go's x509/asn1 error texts, EC keys, multi-prime keys).
    Unsupported(String),
}

/// `internal.ParseKey` (both libraries): PEM block if any, then PKCS#8, then PKCS#1. Only
/// two-prime RSA keys of at least 1024 bits that pass validation are reproduced.
pub fn parse_rsa_key(key: &[u8]) -> Result<RsaPrivateKey, KeyError> {
    let der = pem_decode(key).unwrap_or_else(|| key.to_vec());
    if der.is_empty() {
        return Err(KeyError::EmptyDer);
    }
    let unsupported = |why: &str| {
        KeyError::Unsupported(format!(
            "{why}; Go's x509 behavior for it is not reproduced"
        ))
    };
    // The PKCS#1 structure: directly, or inside PKCS#8.
    let pkcs1_der: Vec<u8> = match rsa::pkcs8::PrivateKeyInfo::try_from(der.as_slice()) {
        Ok(info) => {
            if info.algorithm.oid != rsa::pkcs1::ALGORITHM_OID {
                return Err(unsupported("a PKCS#8 key that is not RSA (e.g. EC)"));
            }
            info.private_key.to_vec()
        }
        Err(_) => der.clone(),
    };
    let raw = rsa::pkcs1::RsaPrivateKey::try_from(pkcs1_der.as_slice())
        .map_err(|_| unsupported("a private key that is not RSA PKCS#8/PKCS#1"))?;
    if raw.other_prime_infos.is_some() {
        return Err(unsupported("a multi-prime RSA key"));
    }
    let k = RsaPrivateKey::from_pkcs1_der(&pkcs1_der)
        .map_err(|_| unsupported("an RSA key the parser rejects"))?;
    let eb = k.e().to_bytes_be();
    let e = if eb.len() > 8 {
        0
    } else {
        eb.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b))
    };
    if k.size() * 8 < 1024
        || k.validate().is_err()
        || !(3..=(1 << 31) - 1).contains(&e)
        || e % 2 == 0
    {
        return Err(unsupported(
            "an RSA key under 1024 bits, with an unusual exponent, or failing validation",
        ));
    }
    // Go 1.24+ rejects keys whose stored CRT values are not the derived ones.
    let uint = |b: &[u8]| rsa::BigUint::from_bytes_be(b);
    let one = rsa::BigUint::from_bytes_be(&[1]);
    let p = uint(raw.prime1.as_bytes());
    let q = uint(raw.prime2.as_bytes());
    let d = uint(raw.private_exponent.as_bytes());
    let coef = uint(raw.coefficient.as_bytes());
    if p <= one || q <= one {
        return Err(unsupported("an RSA key with invalid primes"));
    }
    let dp_ok = uint(raw.exponent1.as_bytes()) == &d % (&p - &one);
    let dq_ok = uint(raw.exponent2.as_bytes()) == &d % (&q - &one);
    let qinv_ok = coef < p && (&coef * &q) % &p == one;
    if !(dp_ok && dq_ok && qinv_ok) {
        return Err(unsupported("an RSA key with inconsistent CRT values"));
    }
    Ok(k)
}

/// RSASSA-PKCS1-v1_5 SHA-256 signature (deterministic, as Go's `rsa.SignPKCS1v15`).
pub fn sign_rs256(key: &RsaPrivateKey, data: &[u8]) -> Result<Vec<u8>, String> {
    let hashed = Sha256::digest(data);
    let mut rng = rand_core::OsRng;
    key.sign_with_rng(&mut rng, Pkcs1v15Sign::new::<Sha256>(), &hashed)
        .map_err(|e| format!("rsa sign: {e}"))
}

pub fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// The claims both encoders write.
pub struct Claims<'a> {
    pub iss: &'a str,
    pub scope: &'a str,
    pub aud: &'a str,
    pub exp: i64,
    pub iat: i64,
    pub sub: &'a str,
    /// oauth2/jws only: `prn` (set together with `sub` there).
    pub prn: &'a str,
}

fn kv_str(out: &mut String, k: &str, v: &str) {
    if out.len() > 1 {
        out.push(',');
    }
    append_string(out, k);
    out.push(':');
    append_string(out, v);
}

fn kv_int(out: &mut String, k: &str, v: i64) {
    if out.len() > 1 {
        out.push(',');
    }
    append_string(out, k);
    out.push(':');
    out.push_str(&v.to_string());
}

/// `golang.org/x/oauth2/jws.Encode` (header `{"alg","typ","kid,omitempty"}`, claims
/// `iss, scope?, aud, exp, iat, typ?, sub?, prn?`).
pub fn encode_jws_oauth2(kid: &str, c: &Claims, key: &RsaPrivateKey) -> Result<String, String> {
    let mut h = String::from("{");
    kv_str(&mut h, "alg", "RS256");
    kv_str(&mut h, "typ", "JWT");
    if !kid.is_empty() {
        kv_str(&mut h, "kid", kid);
    }
    h.push('}');
    let mut b = String::from("{");
    kv_str(&mut b, "iss", c.iss);
    if !c.scope.is_empty() {
        kv_str(&mut b, "scope", c.scope);
    }
    kv_str(&mut b, "aud", c.aud);
    kv_int(&mut b, "exp", c.exp);
    kv_int(&mut b, "iat", c.iat);
    if !c.sub.is_empty() {
        kv_str(&mut b, "sub", c.sub);
    }
    if !c.prn.is_empty() {
        kv_str(&mut b, "prn", c.prn);
    }
    b.push('}');
    sign_jws(&h, &b, key)
}

/// `cloud.google.com/go/auth/internal/jwt.EncodeJWS` (header `{"alg","typ","kid"}`,
/// claims `iss, scope?, exp, iat, aud, sub?`).
pub fn encode_jws_auth(kid: &str, c: &Claims, key: &RsaPrivateKey) -> Result<String, String> {
    let mut h = String::from("{");
    kv_str(&mut h, "alg", "RS256");
    kv_str(&mut h, "typ", "JWT");
    kv_str(&mut h, "kid", kid);
    h.push('}');
    let mut b = String::from("{");
    kv_str(&mut b, "iss", c.iss);
    if !c.scope.is_empty() {
        kv_str(&mut b, "scope", c.scope);
    }
    kv_int(&mut b, "exp", c.exp);
    kv_int(&mut b, "iat", c.iat);
    kv_str(&mut b, "aud", c.aud);
    if !c.sub.is_empty() {
        kv_str(&mut b, "sub", c.sub);
    }
    b.push('}');
    sign_jws(&h, &b, key)
}

fn sign_jws(header: &str, claims: &str, key: &RsaPrivateKey) -> Result<String, String> {
    let ss = format!(
        "{}.{}",
        b64url(header.as_bytes()),
        b64url(claims.as_bytes())
    );
    let sig = sign_rs256(key, ss.as_bytes())?;
    Ok(format!("{ss}.{}", b64url(&sig)))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn pem() {
        let p = b"junk\n-----BEGIN X-----\nQUJD\n-----END X-----\n";
        assert_eq!(pem_decode(p), Some(b"ABC".to_vec()));
        assert_eq!(pem_decode(b"no pem"), None);
        let bad = b"-----BEGIN X-----\n@@@@\n-----END X-----\n";
        assert_eq!(pem_decode(bad), None);
    }
}
