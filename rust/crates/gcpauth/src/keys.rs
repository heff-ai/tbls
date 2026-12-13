//! Private keys and JWTs: `encoding/pem.Decode`, the `x509.ParsePKCS8PrivateKey` /
//! `ParsePKCS1PrivateKey` fallbacks of `internal.ParseKey`, RS256 signing and the two JWT
//! encoders (`golang.org/x/oauth2/jws` and `cloud.google.com/go/auth/internal/jwt`).

use base64::Engine;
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

/// Why a key could not be used by x/oauth2 (kept for callers of [`parse_rsa_key`]).
pub enum KeyError {
    /// The DER was empty: Go's parsers all fail with this asn1 text.
    EmptyDer,
    /// Any other failure: the text is Go's error for it (x/oauth2's `ParseKey` wording,
    /// `private key should be a PEM or plain PKCS1 or PKCS8; parse error: ...` or
    /// `private key is invalid`).
    Unsupported(String),
}

/// `golang.org/x/oauth2/internal.ParseKey`: an RSA key (PKCS#8, then PKCS#1).
pub fn parse_rsa_key(key: &[u8]) -> Result<RsaPrivateKey, KeyError> {
    let der = pem_decode(key).unwrap_or_else(|| key.to_vec());
    if der.is_empty() {
        return Err(KeyError::EmptyDer);
    }
    parse_oauth2_key(&der).map_err(KeyError::Unsupported)
}

fn parse_oauth2_key(der: &[u8]) -> Result<RsaPrivateKey, String> {
    let parsed = match parse_pkcs8(der) {
        Ok(k) => k,
        Err(_) => match parse_pkcs1(der) {
            Ok(k) => Parsed::Rsa(Box::new(k)),
            Err(e) => {
                return Err(format!(
                    "private key should be a PEM or plain PKCS1 or PKCS8; parse error: {e}"
                ));
            }
        },
    };
    match parsed {
        Parsed::Rsa(k) => Ok(*k),
        _ => Err("private key is invalid".into()),
    }
}

/// A key `cloud.google.com/go/auth/internal.ParseKey` accepts (a `crypto.Signer`).
#[derive(Clone)]
pub enum Signer {
    Rsa(Box<RsaPrivateKey>),
    P224(Box<p224::ecdsa::SigningKey>),
    P256(Box<p256::ecdsa::SigningKey>),
    P384(Box<p384::ecdsa::SigningKey>),
    P521(Box<p521::ecdsa::SigningKey>),
    Ed25519,
}

/// What Go's x509 parsers return.
enum Parsed {
    Rsa(Box<RsaPrivateKey>),
    Ec(Signer),
    Ed25519,
    /// `*ecdh.PrivateKey` (X25519): not a `crypto.Signer`.
    Ecdh,
}

/// `cloud.google.com/go/auth/internal.ParseKey`: PKCS#8, PKCS#1, then SEC 1; the error is
/// Go's text.
pub fn parse_signer(key: &[u8]) -> Result<Signer, String> {
    let der = pem_decode(key).unwrap_or_else(|| key.to_vec());
    let parsed = match parse_pkcs8(&der) {
        Ok(p) => p,
        Err(e8) => match parse_pkcs1(&der) {
            Ok(k) => Parsed::Rsa(Box::new(k)),
            Err(e1) => match parse_ec(&der, None) {
                Ok(s) => Parsed::Ec(s),
                Err(ec) => {
                    return Err(format!(
                        "failed to parse private key. Tried PKCS8, PKCS1, and EC formats. Errors: [PKCS8: {e8}], [PKCS1: {e1}], [EC: {ec}]"
                    ));
                }
            },
        },
    };
    match parsed {
        Parsed::Rsa(k) => Ok(Signer::Rsa(k)),
        Parsed::Ec(s) => Ok(s),
        Parsed::Ed25519 => Ok(Signer::Ed25519),
        Parsed::Ecdh => Err("private key is not a signer".into()),
    }
}

impl Signer {
    /// `signer.Sign(rand.Reader, sha256(data), crypto.SHA256)`: RSASSA-PKCS1-v1_5, an
    /// ASN.1 DER ECDSA signature, or Ed25519's refusal of a pre-hashed message.
    pub fn sign_sha256(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let digest = Sha256::digest(data);
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        match self {
            Signer::Rsa(k) => sign_rs256(k, data),
            Signer::P224(k) => {
                use p224::ecdsa::signature::hazmat::PrehashSigner as _;
                let s: p224::ecdsa::Signature = k
                    .sign_prehash(&digest)
                    .map_err(|e| format!("ecdsa: {e}"))?;
                Ok(s.to_der().as_bytes().to_vec())
            }
            Signer::P256(k) => {
                let s: p256::ecdsa::Signature = k
                    .sign_prehash(&digest)
                    .map_err(|e| format!("ecdsa: {e}"))?;
                Ok(s.to_der().as_bytes().to_vec())
            }
            Signer::P384(k) => {
                let s: p384::ecdsa::Signature = k
                    .sign_prehash(&digest)
                    .map_err(|e| format!("ecdsa: {e}"))?;
                Ok(s.to_der().as_bytes().to_vec())
            }
            Signer::P521(k) => {
                let s: p521::ecdsa::Signature = k
                    .sign_prehash(&digest)
                    .map_err(|e| format!("ecdsa: {e}"))?;
                Ok(s.to_der().as_bytes().to_vec())
            }
            Signer::Ed25519 => Err(
                "ed25519: expected opts.HashFunc() zero (unhashed message, for standard Ed25519) or SHA-512 (for Ed25519ph)"
                    .into(),
            ),
        }
    }
}

/// `x509.ParseECPrivateKey(der)` (SEC 1); the error is Go's text.
pub fn parse_ec_private_key(der: &[u8]) -> Result<Signer, String> {
    parse_ec(der, None)
}

/// `big.Int.Bytes()`: big-endian, without leading zeros.
fn trim_zeros(b: &[u8]) -> Vec<u8> {
    let i = b.iter().position(|&c| c != 0).unwrap_or(b.len());
    b.get(i..).unwrap_or_default().to_vec()
}

/// What an ECDSA signature fixed to `size`-byte halves gives (`r.FillBytes`, `s.FillBytes`).
pub enum RawSig {
    Ok(Vec<u8>),
    /// A half does not fit: Go's `FillBytes` panics (`math/big: buffer too small to fit
    /// value`).
    TooSmall,
}

impl Signer {
    /// The public point of an EC key as `key.X.Bytes()`, `key.Y.Bytes()`.
    pub fn ec_public_xy(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        // The uncompressed SEC 1 point: 0x04 || X || Y.
        let sec1: Vec<u8> = match self {
            Signer::P224(k) => k
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
            Signer::P256(k) => k.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            Signer::P384(k) => k.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            Signer::P521(k) => k.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            _ => return None,
        };
        let xy = sec1.get(1..)?;
        let (x, y) = xy.split_at(xy.len() / 2);
        Some((trim_zeros(x), trim_zeros(y)))
    }

    /// `ecdsa.Sign(rand, key, sha256(data))` with `r` and `s` written into `size` bytes each
    /// (JWS ES256 form). Signatures are RFC 6979 deterministic (Go's are randomized: both
    /// verify the same way).
    pub fn sign_sha256_raw(&self, data: &[u8], size: usize) -> Result<RawSig, String> {
        let der = match self {
            Signer::P224(_) | Signer::P256(_) | Signer::P384(_) | Signer::P521(_) => {
                self.sign_sha256(data)?
            }
            _ => return Err("not an ECDSA key".into()),
        };
        // SEQUENCE { INTEGER r, INTEGER s }
        let (seq, _) = want(&der, 0x30)?;
        let (r, rest) = want(seq, 0x02)?;
        let (sv, _) = want(rest, 0x02)?;
        let mut out = Vec::with_capacity(size * 2);
        for v in [r, sv] {
            let v = trim_zeros(v);
            if v.len() > size {
                return Ok(RawSig::TooSmall);
            }
            out.extend(std::iter::repeat_n(0u8, size - v.len()));
            out.extend_from_slice(&v);
        }
        Ok(RawSig::Ok(out))
    }
}

/// One DER TLV: tag, contents, rest.
fn tlv(b: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let short = || "asn1: syntax error: data truncated".to_string();
    // parseTagAndLength: a missing length byte is a truncated header, not truncated data.
    let header = || "asn1: syntax error: truncated tag or length".to_string();
    let tag = *b
        .first()
        .ok_or_else(|| "asn1: syntax error: sequence truncated".to_string())?;
    let l0 = *b.get(1).ok_or_else(header)?;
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
            len = (len << 8) | usize::from(*b.get(2 + i).ok_or_else(header)?);
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len).ok_or_else(short)?;
    Ok((
        tag,
        b.get(hdr..end).ok_or_else(short)?,
        b.get(end..).unwrap_or_default(),
    ))
}

fn want(b: &[u8], tag: u8) -> Result<(&[u8], &[u8]), String> {
    let (t, body, rest) = tlv(b)?;
    if t != tag {
        return Err(format!(
            "asn1: structure error: tags don't match ({tag} vs {{class:{} tag:{} length:{} isCompound:{}}})",
            t >> 6,
            t & 0x1f,
            body.len(),
            t & 0x20 != 0
        ));
    }
    Ok((body, rest))
}

/// `encoding/asn1`'s error when the outermost element of `der` is not the SEQUENCE the Go
/// struct `name` (`pkcs8`, `pkcs1PrivateKey`, `ecPrivateKey`) expects: `tags don't match
/// (16 vs {class tag length isCompound}) <fieldParameters> <name> @<offset>`. `None` when the
/// outer element is a SEQUENCE or its header cannot be read (those keep their own texts).
fn go_outer_mismatch(der: &[u8], name: &str) -> Option<String> {
    let (t, body, rest) = tlv(der).ok()?;
    if t == 0x30 || t & 0x1f == 0x1f {
        return None;
    }
    let hdr = der.len() - body.len() - rest.len();
    Some(format!(
        "asn1: structure error: tags don't match (16 vs {{class:{} tag:{} length:{} isCompound:{}}}) \
         {{optional:false explicit:false application:false private:false defaultValue:<nil> \
         tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false}} {name} @{hdr}",
        t >> 6,
        t & 0x1f,
        body.len(),
        t & 0x20 != 0
    ))
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];
const OID_P224: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x21];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

/// Whether `der` has the shape of a PKCS#8 / PKCS#1 / SEC 1 structure (Go's format hints).
fn is_pkcs8(der: &[u8]) -> bool {
    (|| -> Result<bool, String> {
        let (seq, rest) = want(der, 0x30)?;
        let (_, r) = want(seq, 0x02)?;
        let (_, r) = want(r, 0x30)?;
        let (_, _) = want(r, 0x04)?;
        Ok(rest.is_empty())
    })()
    .unwrap_or(false)
}

fn is_pkcs1(der: &[u8]) -> bool {
    (|| -> Result<bool, String> {
        let (seq, _) = want(der, 0x30)?;
        let mut r = seq;
        for _ in 0..9 {
            r = want(r, 0x02)?.1;
        }
        Ok(true)
    })()
    .unwrap_or(false)
}

fn is_sec1(der: &[u8]) -> bool {
    (|| -> Result<bool, String> {
        let (seq, _) = want(der, 0x30)?;
        let (_, r) = want(seq, 0x02)?;
        let _ = want(r, 0x04)?;
        Ok(true)
    })()
    .unwrap_or(false)
}

const HINT_EC: &str =
    "x509: failed to parse private key (use ParseECPrivateKey instead for this key format)";
const HINT_PKCS1: &str =
    "x509: failed to parse private key (use ParsePKCS1PrivateKey instead for this key format)";
const HINT_PKCS8: &str =
    "x509: failed to parse private key (use ParsePKCS8PrivateKey instead for this key format)";

/// `x509.ParsePKCS8PrivateKey`.
fn parse_pkcs8(der: &[u8]) -> Result<Parsed, String> {
    type Fields = (Vec<u8>, Vec<u8>, Vec<u8>);
    let inner = (|| -> Result<Fields, String> {
        let (seq, rest) = want(der, 0x30)?;
        if !rest.is_empty() {
            return Err("asn1: syntax error: trailing data".into());
        }
        let (_, r) = want(seq, 0x02)?;
        let (alg, r) = want(r, 0x30)?;
        let (key, _) = want(r, 0x04)?;
        let (oid, params) = want(alg, 0x06)?;
        Ok((oid.to_vec(), params.to_vec(), key.to_vec()))
    })();
    let (oid, params, key) = match inner {
        Ok(x) => x,
        Err(e) => {
            if let Some(m) = go_outer_mismatch(der, "pkcs8") {
                return Err(m);
            }
            if is_sec1(der) && !is_pkcs1(der) {
                return Err(HINT_EC.into());
            }
            if is_pkcs1(der) {
                return Err(HINT_PKCS1.into());
            }
            return Err(e);
        }
    };
    if oid == OID_RSA {
        return parse_pkcs1(&key)
            .map(|k| Parsed::Rsa(Box::new(k)))
            .map_err(|e| format!("x509: failed to parse RSA private key embedded in PKCS#8: {e}"));
    }
    if oid == OID_EC {
        let curve = want(&params, 0x06).ok().map(|(c, _)| c.to_vec());
        return parse_ec(&key, curve.as_deref())
            .map(Parsed::Ec)
            .map_err(|e| format!("x509: failed to parse EC private key embedded in PKCS#8: {e}"));
    }
    if oid == OID_ED25519 || oid == OID_X25519 {
        if !params.is_empty() {
            return Err(if oid == OID_ED25519 {
                "x509: invalid Ed25519 private key parameters".into()
            } else {
                "x509: invalid X25519 private key parameters".into()
            });
        }
        let (seed, _) = want(&key, 0x04).map_err(|e| {
            if oid == OID_ED25519 {
                format!("x509: invalid Ed25519 private key: {e}")
            } else {
                format!("x509: invalid X25519 private key: {e}")
            }
        })?;
        if seed.len() != 32 {
            return Err(if oid == OID_ED25519 {
                format!("x509: invalid Ed25519 private key length: {}", seed.len())
            } else {
                "x509: invalid X25519 private key: crypto/ecdh: invalid private key size".into()
            });
        }
        return Ok(if oid == OID_ED25519 {
            Parsed::Ed25519
        } else {
            Parsed::Ecdh
        });
    }
    Err(format!(
        "x509: PKCS#8 wrapping contained private key with unknown algorithm: {}",
        oid_string(&oid)
    ))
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

/// `x509.ParsePKCS1PrivateKey` (Go 1.27: CRT values checked, multi-prime keys accepted).
fn parse_pkcs1(der: &[u8]) -> Result<RsaPrivateKey, String> {
    let raw = match rsa::pkcs1::RsaPrivateKey::try_from(der) {
        Ok(r) => r,
        Err(e) => {
            if let Some(m) = go_outer_mismatch(der, "pkcs1PrivateKey") {
                return Err(m);
            }
            // An unreadable outer header: encoding/asn1's own syntax error.
            if let Err(t) = tlv(der) {
                return Err(t);
            }
            if is_sec1(der) && !is_pkcs1(der) {
                return Err(HINT_EC.into());
            }
            if is_pkcs8(der) {
                return Err(HINT_PKCS8.into());
            }
            if der.is_empty() {
                return Err("asn1: syntax error: sequence truncated".into());
            }
            return Err(format!("asn1: structure error: {e}"));
        }
    };
    let uint = |b: &[u8]| rsa::BigUint::from_bytes_be(b);
    let n = uint(raw.modulus.as_bytes());
    let e = uint(raw.public_exponent.as_bytes());
    let d = uint(raw.private_exponent.as_bytes());
    let mut primes = vec![uint(raw.prime1.as_bytes()), uint(raw.prime2.as_bytes())];
    let zero = rsa::BigUint::from_bytes_be(&[0]);
    let one = rsa::BigUint::from_bytes_be(&[1]);
    if n == zero || d == zero || primes.contains(&zero) {
        return Err("x509: private key contains zero or negative value".into());
    }
    if let Some(others) = &raw.other_prime_infos {
        for o in others.iter() {
            let p = uint(o.prime.as_bytes());
            if p == zero {
                return Err("x509: private key contains zero or negative prime".into());
            }
            primes.push(p);
        }
    }
    if primes.len() == 2 {
        // Go 1.24+ uses the stored CRT values and rejects inconsistent ones.
        let p = primes.first().cloned().unwrap_or_default();
        let q = primes.get(1).cloned().unwrap_or_default();
        let coef = uint(raw.coefficient.as_bytes());
        if p <= one || q <= one {
            return Err("crypto/rsa: invalid prime".into());
        }
        let dp_ok = uint(raw.exponent1.as_bytes()) == &d % (&p - &one);
        let dq_ok = uint(raw.exponent2.as_bytes()) == &d % (&q - &one);
        let qinv_ok = coef < p && (&coef * &q) % &p == one;
        if !(dp_ok && dq_ok && qinv_ok) {
            return Err("crypto/rsa: invalid CRT parameters".into());
        }
    } else if primes.iter().any(|p| *p <= one) {
        return Err("crypto/rsa: prime factor is <= 1".into());
    }
    let k =
        RsaPrivateKey::from_components(n, e, d, primes).map_err(|e| format!("crypto/rsa: {e}"))?;
    k.validate().map_err(|e| format!("crypto/rsa: {e}"))?;
    Ok(k)
}

/// `x509.parseECPrivateKey(namedCurveOID, der)`.
fn parse_ec(der: &[u8], curve_from_alg: Option<&[u8]>) -> Result<Signer, String> {
    type Fields = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);
    let (version, key, curve) = (|| -> Result<Fields, String> {
        let (seq, _) = want(der, 0x30)?;
        let (v, r) = want(seq, 0x02)?;
        let (k, mut r) = want(r, 0x04)?;
        let mut curve = None;
        while !r.is_empty() {
            let (t, body, rest) = tlv(r)?;
            r = rest;
            if t == 0xa0 {
                curve = Some(want(body, 0x06)?.0.to_vec());
            }
        }
        Ok((v.to_vec(), k.to_vec(), curve))
    })()
    .map_err(|e| {
        if let Some(m) = go_outer_mismatch(der, "ecPrivateKey") {
            return format!("x509: failed to parse EC private key: {m}");
        }
        if is_pkcs8(der) {
            return HINT_PKCS8.to_string();
        }
        if is_pkcs1(der) {
            return HINT_PKCS1.to_string();
        }
        format!("x509: failed to parse EC private key: {e}")
    })?;
    if version != [1] {
        let v = version.iter().fold(0i64, |a, &b| (a << 8) | i64::from(b));
        return Err(format!("x509: unknown EC private key version {v}"));
    }
    let oid = match curve_from_alg {
        Some(c) => c.to_vec(),
        None => curve.unwrap_or_default(),
    };
    let size = match oid.as_slice() {
        OID_P224 => 28,
        OID_P256 => 32,
        OID_P384 => 48,
        OID_P521 => 66,
        _ => return Err("x509: unknown elliptic curve".into()),
    };
    // Leading zeros beyond the curve size are stripped; a shorter value is left-padded.
    let mut k: &[u8] = &key;
    while k.len() > size {
        match k.split_first() {
            Some((0, rest)) => k = rest,
            _ => return Err("x509: invalid private key length".into()),
        }
    }
    let mut padded = vec![0u8; size - k.len()];
    padded.extend_from_slice(k);
    let invalid = || "x509: invalid elliptic curve private key value".to_string();
    Ok(match oid.as_slice() {
        OID_P224 => Signer::P224(Box::new(
            p224::ecdsa::SigningKey::from_slice(&padded).map_err(|_| invalid())?,
        )),
        OID_P256 => Signer::P256(Box::new(
            p256::ecdsa::SigningKey::from_slice(&padded).map_err(|_| invalid())?,
        )),
        OID_P384 => Signer::P384(Box::new(
            p384::ecdsa::SigningKey::from_slice(&padded).map_err(|_| invalid())?,
        )),
        _ => Signer::P521(Box::new(
            p521::ecdsa::SigningKey::from_slice(&padded).map_err(|_| invalid())?,
        )),
    })
}

/// RSASSA-PKCS1-v1_5 SHA-256 signature (deterministic, as Go's `rsa.SignPKCS1v15`, with its
/// minimum key size).
pub fn sign_rs256(key: &RsaPrivateKey, data: &[u8]) -> Result<Vec<u8>, String> {
    let bits = key.n().bits();
    if bits < 1024 {
        return Err(format!(
            "crypto/rsa: {bits}-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)"
        ));
    }
    let hashed = Sha256::digest(data);
    let mut rng = rand_core::OsRng;
    key.sign_with_rng(&mut rng, Pkcs1v15Sign::new::<Sha256>(), &hashed)
        .map_err(|e| format!("crypto/rsa: {e}"))
}

/// `base64.RawURLEncoding.DecodeString(s)` with Go's `CorruptInputError` text
/// (`illegal base64 data at input byte N`); CR and LF are skipped as Go does.
pub fn go_raw_url_decode(s: &str) -> Result<Vec<u8>, String> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        })
    };
    let src = s.as_bytes();
    let mut out = Vec::with_capacity(src.len() * 3 / 4);
    let mut si = 0usize;
    loop {
        let mut q = [0u32; 4];
        let mut j = 0usize;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return Ok(out);
                }
                if j == 1 {
                    return Err(format!("illegal base64 data at input byte {}", si - j));
                }
                break;
            }
            let c = src.get(si).copied().unwrap_or(0);
            si += 1;
            if c == b'\n' || c == b'\r' {
                continue;
            }
            match val(c) {
                Some(v) => {
                    if let Some(slot) = q.get_mut(j) {
                        *slot = v;
                    }
                    j += 1;
                }
                None => return Err(format!("illegal base64 data at input byte {}", si - 1)),
            }
        }
        let n = (q[0] << 18) | (q[1] << 12) | (q[2] << 6) | q[3];
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(bytes.get(..j - 1).unwrap_or_default());
        if j < 4 {
            return Ok(out);
        }
    }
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
pub fn encode_jws_auth(kid: &str, c: &Claims, key: &Signer) -> Result<String, String> {
    encode_jws_auth_alg("RS256", kid, c, key)
}

/// [`encode_jws_auth`] with the header algorithm (`ES256` turns the DER ECDSA signature into
/// the 64-byte `r || s` form, as `EncodeJWS` does).
pub fn encode_jws_auth_alg(
    alg: &str,
    kid: &str,
    c: &Claims,
    key: &Signer,
) -> Result<String, String> {
    let mut h = String::from("{");
    kv_str(&mut h, "alg", alg);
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
    let ss = format!("{}.{}", b64url(h.as_bytes()), b64url(b.as_bytes()));
    let mut sig = key.sign_sha256(ss.as_bytes())?;
    if alg == "ES256" {
        sig = es256_raw(&sig)?;
    }
    Ok(format!("{ss}.{}", b64url(&sig)))
}

/// `asn1.Unmarshal(sig, &ecSig)` then `R.FillBytes(raw[:32])`, `S.FillBytes(raw[32:])`.
fn es256_raw(der: &[u8]) -> Result<Vec<u8>, String> {
    let (seq, _) = want(der, 0x30)?;
    let (r, rest) = want(seq, 0x02)?;
    let (s, _) = want(rest, 0x02)?;
    let mut out = vec![0u8; 64];
    for (i, v) in [r, s].iter().enumerate() {
        let v: &[u8] = {
            let mut x: &[u8] = v;
            while let Some((0, rest)) = x.split_first() {
                x = rest;
            }
            x
        };
        if v.len() > 32 {
            // FillBytes panics on a value that does not fit: P-256 values always fit.
            return Err("big: buffer too small to fit value".into());
        }
        let start = i * 32 + 32 - v.len();
        if let Some(dst) = out.get_mut(start..start + v.len()) {
            dst.copy_from_slice(v);
        }
    }
    Ok(out)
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

    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() < 256 {
            out.extend([0x81, body.len() as u8]);
        } else {
            out.extend([0x82, (body.len() >> 8) as u8, body.len() as u8]);
        }
        out.extend_from_slice(body);
        out
    }

    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    /// SEC 1 and PKCS#8 encodings of a random P-256 key, built at run time.
    fn ec_keys() -> (Vec<u8>, Vec<u8>, p256::ecdsa::VerifyingKey) {
        let mut seed = [0u8; 32];
        loop {
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
            if p256::ecdsa::SigningKey::from_slice(&seed).is_ok() {
                break;
            }
        }
        let sk = p256::ecdsa::SigningKey::from_slice(&seed).unwrap();
        let vk = *sk.verifying_key();
        let curve = der(0x06, OID_P256);
        let sec1 = der(
            0x30,
            &cat(&[der(0x02, &[1]), der(0x04, &seed), der(0xa0, &curve)]),
        );
        let sec1_inner = der(0x30, &cat(&[der(0x02, &[1]), der(0x04, &seed)]));
        let alg = der(0x30, &cat(&[der(0x06, OID_EC), curve.clone()]));
        let p8 = der(0x30, &cat(&[der(0x02, &[0]), alg, der(0x04, &sec1_inner)]));
        (sec1, p8, vk)
    }

    #[test]
    fn ec_keys_sign_as_go() {
        use p256::ecdsa::signature::Verifier;
        let (sec1, p8, vk) = ec_keys();
        for k in [&sec1, &p8] {
            let s = parse_signer(k).unwrap_or_else(|e| panic!("{e}"));
            let sig = s.sign_sha256(b"payload").unwrap();
            let sig = p256::ecdsa::Signature::from_der(&sig).unwrap();
            assert!(vk.verify(b"payload", &sig).is_ok());
        }
        // x/oauth2 only takes RSA keys.
        assert_eq!(
            parse_rsa_key(&p8).err().map(|e| match e {
                KeyError::Unsupported(t) => t,
                KeyError::EmptyDer => String::new(),
            }),
            Some("private key is invalid".to_string())
        );
        assert_eq!(
            parse_rsa_key(&sec1).err().map(|e| match e {
                KeyError::Unsupported(t) => t,
                KeyError::EmptyDer => String::new(),
            }),
            Some(format!(
                "private key should be a PEM or plain PKCS1 or PKCS8; parse error: {HINT_EC}"
            ))
        );
        // ES256: r || s.
        let s = parse_signer(&p8).unwrap();
        let c = Claims {
            iss: "i",
            scope: "",
            aud: "a",
            exp: 2,
            iat: 1,
            sub: "",
            prn: "",
        };
        let jws = encode_jws_auth_alg("ES256", "k", &c, &s).unwrap();
        let sig = jws.rsplit('.').next().unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig)
            .unwrap();
        assert_eq!(raw.len(), 64);
        let signed = jws.rsplit_once('.').unwrap().0;
        let sig = p256::ecdsa::Signature::from_slice(&raw).unwrap();
        assert!(vk.verify(signed.as_bytes(), &sig).is_ok());
    }

    #[test]
    fn ed25519_and_x25519_as_go() {
        let alg = |oid: &[u8]| der(0x30, &der(0x06, oid));
        let key = der(0x04, &der(0x04, &[7u8; 32]));
        let ed = der(
            0x30,
            &cat(&[der(0x02, &[0]), alg(OID_ED25519), key.clone()]),
        );
        let x = der(0x30, &cat(&[der(0x02, &[0]), alg(OID_X25519), key]));
        let s = parse_signer(&ed).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            s.sign_sha256(b"x").err().as_deref(),
            Some(
                "ed25519: expected opts.HashFunc() zero (unhashed message, for standard Ed25519) or SHA-512 (for Ed25519ph)"
            )
        );
        assert_eq!(
            parse_signer(&x).err().as_deref(),
            Some("private key is not a signer")
        );
    }

    /// `x509.ParsePKCS8PrivateKey` / `ParsePKCS1PrivateKey` / `ParseECPrivateKey` on DER whose
    /// outer element is not a SEQUENCE, as Go 1.27.3 prints them (wave 12 audit).
    #[test]
    fn outer_tag_mismatch_texts_as_go() {
        const P: &str = "{optional:false explicit:false application:false private:false defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false}";
        for (der, found) in [
            (
                &[0u8, 0, 0][..],
                "{class:0 tag:0 length:0 isCompound:false}",
            ),
            (&[2, 1, 0][..], "{class:0 tag:2 length:1 isCompound:false}"),
            (&[4, 0][..], "{class:0 tag:4 length:0 isCompound:false}"),
            (&[0xa1, 0][..], "{class:2 tag:1 length:0 isCompound:true}"),
            (
                &[5, 0, 0xff][..],
                "{class:0 tag:5 length:0 isCompound:false}",
            ),
            (
                &[0x31, 2, 5, 0][..],
                "{class:0 tag:17 length:2 isCompound:true}",
            ),
        ] {
            let m = |n: &str| {
                format!("asn1: structure error: tags don't match (16 vs {found}) {P} {n} @2")
            };
            assert_eq!(parse_pkcs8(der).err(), Some(m("pkcs8")), "{der:?}");
            assert_eq!(
                parse_pkcs1(der).err(),
                Some(m("pkcs1PrivateKey")),
                "{der:?}"
            );
            assert_eq!(
                parse_ec(der, None).err(),
                Some(format!(
                    "x509: failed to parse EC private key: {}",
                    m("ecPrivateKey")
                )),
                "{der:?}"
            );
        }
        let t = "asn1: syntax error: truncated tag or length";
        assert_eq!(parse_pkcs8(&[0x2a]).err().as_deref(), Some(t));
        assert_eq!(parse_pkcs1(&[0x2a]).err().as_deref(), Some(t));
        assert_eq!(
            parse_ec(&[0x2a], None).err(),
            Some(format!("x509: failed to parse EC private key: {t}"))
        );
    }

    #[test]
    fn empty_key_texts() {
        assert_eq!(
            parse_signer(b"").err().as_deref(),
            Some(
                "failed to parse private key. Tried PKCS8, PKCS1, and EC formats. Errors: [PKCS8: asn1: syntax error: sequence truncated], [PKCS1: asn1: syntax error: sequence truncated], [EC: x509: failed to parse EC private key: asn1: syntax error: sequence truncated]"
            )
        );
    }

    #[test]
    fn pem() {
        let p = b"junk\n-----BEGIN X-----\nQUJD\n-----END X-----\n";
        assert_eq!(pem_decode(p), Some(b"ABC".to_vec()));
        assert_eq!(pem_decode(b"no pem"), None);
        let bad = b"-----BEGIN X-----\n@@@@\n-----END X-----\n";
        assert_eq!(pem_decode(bad), None);
    }
}
