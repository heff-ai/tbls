//! The parts of Go's `crypto/x509` that TLS verification uses: certificate parsing (the
//! fields verification reads), `CertPool`, the Linux system roots (`root_unix.go`,
//! `root_linux.go`) and `Certificate.Verify` (in `verify.rs`).

use std::sync::{Arc, OnceLock};

use crate::gotime::days_from_civil;
use crate::{Error, Result, pem, unsupported};

pub use crate::verify::{VerifyOptions, verify};

/// A DER element: tag, content and the whole TLV.
#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    raw: &'a [u8],
}

/// A strict DER reader (definite, minimal lengths; single-byte tags).
struct Der<'a> {
    data: &'a [u8],
}

impl<'a> Der<'a> {
    fn new(data: &'a [u8]) -> Der<'a> {
        Der { data }
    }

    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    fn read(&mut self) -> Option<Tlv<'a>> {
        let tag = *self.data.first()?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let l0 = *self.data.get(1)?;
        let (len, hdr) = if l0 < 0x80 {
            (usize::from(l0), 2)
        } else {
            let n = usize::from(l0 & 0x7f);
            if n == 0 || n > 4 {
                return None;
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | usize::from(*self.data.get(2 + i)?);
            }
            // Minimal encoding.
            if len < 0x80 || (n > 1 && *self.data.get(2)? == 0) {
                return None;
            }
            (len, 2 + n)
        };
        let end = hdr.checked_add(len)?;
        let raw = self.data.get(..end)?;
        let content = self.data.get(hdr..end)?;
        self.data = self.data.get(end..)?;
        Some(Tlv { tag, content, raw })
    }

    fn expect(&mut self, tag: u8) -> Option<Tlv<'a>> {
        let t = self.read()?;
        (t.tag == tag).then_some(t)
    }

    /// Reads an optional element with `tag`.
    fn optional(&mut self, tag: u8) -> Option<Option<Tlv<'a>>> {
        if self.peek_tag() == Some(tag) {
            Some(Some(self.read()?))
        } else {
            Some(None)
        }
    }
}

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

/// `ExtKeyUsage` values (Go's numbering).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtKeyUsage {
    Any,
    ServerAuth,
    ClientAuth,
    CodeSigning,
    EmailProtection,
    IpsecEndSystem,
    IpsecTunnel,
    IpsecUser,
    TimeStamping,
    OcspSigning,
    MicrosoftServerGatedCrypto,
    NetscapeServerGatedCrypto,
    MicrosoftCommercialCodeSigning,
    MicrosoftKernelCodeSigning,
}

const EKU_OIDS: &[(&[u8], ExtKeyUsage)] = &[
    (&[0x55, 0x1d, 0x25, 0x00], ExtKeyUsage::Any),
    (
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
        ExtKeyUsage::ServerAuth,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02],
        ExtKeyUsage::ClientAuth,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03],
        ExtKeyUsage::CodeSigning,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04],
        ExtKeyUsage::EmailProtection,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x05],
        ExtKeyUsage::IpsecEndSystem,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x06],
        ExtKeyUsage::IpsecTunnel,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x07],
        ExtKeyUsage::IpsecUser,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08],
        ExtKeyUsage::TimeStamping,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09],
        ExtKeyUsage::OcspSigning,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x03],
        ExtKeyUsage::MicrosoftServerGatedCrypto,
    ),
    (
        &[0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x04, 0x01],
        ExtKeyUsage::NetscapeServerGatedCrypto,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x16],
        ExtKeyUsage::MicrosoftCommercialCodeSigning,
    ),
    (
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x3d, 0x01, 0x01],
        ExtKeyUsage::MicrosoftKernelCodeSigning,
    ),
];

/// `PublicKeyAlgorithm` as Go classifies the SPKI algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyAlgorithm {
    Unknown,
    Rsa,
    Dsa,
    Ecdsa,
    Ed25519,
    X25519,
}

/// A parsed certificate: the fields `Verify` and the TLS client read.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub raw: Vec<u8>,
    pub raw_tbs: Vec<u8>,
    pub raw_subject: Vec<u8>,
    pub raw_issuer: Vec<u8>,
    pub raw_spki: Vec<u8>,
    /// Content of the SPKI's AlgorithmIdentifier (as `rustls_pki_types::AlgorithmIdentifier`).
    pub spki_alg: Vec<u8>,
    /// The subjectPublicKey BIT STRING contents (after the unused-bits byte).
    pub public_key: Vec<u8>,
    pub public_key_algorithm: PublicKeyAlgorithm,
    /// Content of the outer signatureAlgorithm AlgorithmIdentifier.
    pub signature_alg: Vec<u8>,
    pub signature: Vec<u8>,
    pub version: u8,
    /// Serial number INTEGER contents (two's complement, big-endian).
    pub serial: Vec<u8>,
    pub subject_common_name: String,
    pub subject_organization: Vec<String>,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<gonet::ip::Ip>,
    /// Raw value of the subjectAltName extension, if present.
    pub san_ext: Option<Vec<u8>>,
    pub basic_constraints_valid: bool,
    pub is_ca: bool,
    /// -1 when unset (Go: `MaxPathLen == -1` or 0 with `MaxPathLenZero == false`).
    pub max_path_len: i64,
    pub key_usage: u32,
    pub ext_key_usage: Vec<ExtKeyUsage>,
    pub unknown_ext_key_usage: usize,
    pub subject_key_id: Vec<u8>,
    pub authority_key_id: Vec<u8>,
    pub has_name_constraints: bool,
    /// Policy mappings, policy constraints or inhibitAnyPolicy present.
    pub has_policy_constraints: bool,
    pub unhandled_critical_extensions: bool,
}

/// `crypto/x509.ParseCertificate`'s failure: a short reason (the parse error texts are not
/// reproduced, see [`parse_certificate`]).
fn bad() -> Error {
    unsupported("x509: certificate Go's parser and this one may judge differently")
}

fn oid_is(t: &Tlv<'_>, oid: &[u8]) -> bool {
    t.tag == TAG_OID && t.content == oid
}

fn parse_time(t: &Tlv<'_>) -> Option<i64> {
    let s = std::str::from_utf8(t.content).ok()?;
    let digits = |s: &str| -> Option<u32> {
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let (year, rest) = match t.tag {
        TAG_UTC_TIME => {
            if s.len() != 13 {
                return None;
            }
            let yy = i64::from(digits(s.get(..2)?)?);
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, s.get(2..)?)
        }
        TAG_GENERALIZED_TIME => {
            if s.len() != 15 {
                return None;
            }
            (i64::from(digits(s.get(..4)?)?), s.get(4..)?)
        }
        _ => return None,
    };
    if !rest.ends_with('Z') {
        return None;
    }
    let mo = digits(rest.get(0..2)?)?;
    let d = digits(rest.get(2..4)?)?;
    let h = i64::from(digits(rest.get(4..6)?)?);
    let mi = i64::from(digits(rest.get(6..8)?)?);
    let se = i64::from(digits(rest.get(8..10)?)?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let mdays = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&mo)
        || d < 1
        || d > *mdays.get(mo as usize - 1)?
        || h > 23
        || mi > 59
        || se > 59
    {
        return None;
    }
    Some(days_from_civil(year, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// Decodes a DirectoryString-ish attribute value as Go's `pkix` does for CN/O.
fn attr_string(t: &Tlv<'_>) -> Option<String> {
    match t.tag {
        // UTF8String, PrintableString, IA5String, T61String (Go: as Latin-1 bytes... treated
        // as UTF-8 when valid).
        0x0c | 0x13 | 0x16 | 0x14 => String::from_utf8(t.content.to_vec()).ok(),
        // BMPString
        0x1e => {
            if !t.content.len().is_multiple_of(2) {
                return None;
            }
            let u: Vec<u16> = t
                .content
                .chunks(2)
                .map(|c| {
                    u16::from_be_bytes([
                        c.first().copied().unwrap_or(0),
                        c.get(1).copied().unwrap_or(0),
                    ])
                })
                .collect();
            String::from_utf16(&u).ok()
        }
        _ => None,
    }
}

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];

fn parse_name(raw: &[u8], cn: &mut String, org: &mut Vec<String>) -> Option<()> {
    let mut seq = Der::new(raw);
    while !seq.is_empty() {
        let set = seq.expect(TAG_SET)?;
        let mut atvs = Der::new(set.content);
        while !atvs.is_empty() {
            let atv = atvs.expect(TAG_SEQUENCE)?;
            let mut a = Der::new(atv.content);
            let oid = a.expect(TAG_OID)?;
            let val = a.read()?;
            if oid.content == OID_CN {
                if let Some(s) = attr_string(&val) {
                    *cn = s;
                }
            } else if oid.content == OID_O
                && let Some(s) = attr_string(&val)
            {
                org.push(s);
            }
        }
    }
    Some(())
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];

/// `x509.ParseCertificate` (the fields verification reads). Certificates Go would parse
/// differently are rejected; callers treat rejection as Go's "skip" (`AppendCertsFromPEM`)
/// or decline (TLS).
pub fn parse_certificate(der: &[u8]) -> Result<Certificate> {
    parse(der).ok_or_else(bad)
}

fn parse(der: &[u8]) -> Option<Certificate> {
    let mut top = Der::new(der);
    let cert = top.expect(TAG_SEQUENCE)?;
    if !top.is_empty() {
        return None;
    }
    let mut c = Der::new(cert.content);
    let tbs = c.expect(TAG_SEQUENCE)?;
    let sig_alg = c.expect(TAG_SEQUENCE)?;
    let sig = c.expect(TAG_BIT_STRING)?;
    if !c.is_empty() {
        return None;
    }
    let (&unused, signature) = sig.content.split_first()?;
    if unused != 0 {
        return None;
    }
    let mut t = Der::new(tbs.content);
    let mut version = 1u8;
    if let Some(v) = t.optional(0xa0)? {
        let mut vv = Der::new(v.content);
        let int = vv.expect(TAG_INTEGER)?;
        match int.content {
            [0] => version = 1,
            [1] => version = 2,
            [2] => version = 3,
            _ => return None,
        }
    }
    let serial = t.expect(TAG_INTEGER)?;
    if serial.content.first().is_some_and(|b| b & 0x80 != 0) {
        // Go 1.23+: "x509: negative serial number".
        return None;
    }
    let inner_sig_alg = t.expect(TAG_SEQUENCE)?;
    if inner_sig_alg.raw != sig_alg.raw {
        return None;
    }
    let issuer = t.expect(TAG_SEQUENCE)?;
    let validity = t.expect(TAG_SEQUENCE)?;
    let subject = t.expect(TAG_SEQUENCE)?;
    let spki = t.expect(TAG_SEQUENCE)?;
    let mut out = Certificate {
        raw: der.to_vec(),
        raw_tbs: tbs.raw.to_vec(),
        raw_subject: subject.raw.to_vec(),
        raw_issuer: issuer.raw.to_vec(),
        raw_spki: spki.raw.to_vec(),
        spki_alg: Vec::new(),
        public_key: Vec::new(),
        public_key_algorithm: PublicKeyAlgorithm::Unknown,
        signature_alg: sig_alg.content.to_vec(),
        signature: signature.to_vec(),
        version,
        serial: serial.content.to_vec(),
        subject_common_name: String::new(),
        subject_organization: Vec::new(),
        not_before: 0,
        not_after: 0,
        dns_names: Vec::new(),
        ip_addresses: Vec::new(),
        san_ext: None,
        basic_constraints_valid: false,
        is_ca: false,
        max_path_len: -1,
        key_usage: 0,
        ext_key_usage: Vec::new(),
        unknown_ext_key_usage: 0,
        subject_key_id: Vec::new(),
        authority_key_id: Vec::new(),
        has_name_constraints: false,
        has_policy_constraints: false,
        unhandled_critical_extensions: false,
    };
    let mut v = Der::new(validity.content);
    out.not_before = parse_time(&v.read()?)?;
    out.not_after = parse_time(&v.read()?)?;
    if !v.is_empty() {
        return None;
    }
    parse_name(issuer.content, &mut String::new(), &mut Vec::new())?;
    parse_name(
        subject.content,
        &mut out.subject_common_name,
        &mut out.subject_organization,
    )?;
    let mut s = Der::new(spki.content);
    let alg = s.expect(TAG_SEQUENCE)?;
    let pk = s.expect(TAG_BIT_STRING)?;
    if !s.is_empty() {
        return None;
    }
    let (&pk_unused, pk_bytes) = pk.content.split_first()?;
    if pk_unused != 0 {
        return None;
    }
    out.spki_alg = alg.content.to_vec();
    out.public_key = pk_bytes.to_vec();
    let mut a = Der::new(alg.content);
    let alg_oid = a.expect(TAG_OID)?;
    out.public_key_algorithm = match alg_oid.content {
        o if o == OID_RSA => PublicKeyAlgorithm::Rsa,
        o if o == OID_DSA => PublicKeyAlgorithm::Dsa,
        o if o == OID_EC => PublicKeyAlgorithm::Ecdsa,
        o if o == OID_ED25519 => PublicKeyAlgorithm::Ed25519,
        o if o == OID_X25519 => PublicKeyAlgorithm::X25519,
        // Go parses RSA-PSS keys as unknown (PublicKey nil).
        o if o == OID_RSA_PSS => PublicKeyAlgorithm::Unknown,
        _ => PublicKeyAlgorithm::Unknown,
    };
    // issuerUniqueID [1], subjectUniqueID [2]
    let _ = t.optional(0x81)?;
    let _ = t.optional(0x82)?;
    if let Some(exts) = t.optional(0xa3)? {
        if version != 3 {
            return None;
        }
        let mut e = Der::new(exts.content);
        let list = e.expect(TAG_SEQUENCE)?;
        if !e.is_empty() {
            return None;
        }
        let mut l = Der::new(list.content);
        let mut seen: Vec<&[u8]> = Vec::new();
        while !l.is_empty() {
            let ext = l.expect(TAG_SEQUENCE)?;
            let mut x = Der::new(ext.content);
            let oid = x.expect(TAG_OID)?;
            let mut critical = false;
            if let Some(b) = x.optional(TAG_BOOLEAN)? {
                critical = match b.content {
                    [0xff] => true,
                    [0x00] => false,
                    _ => return None,
                };
            }
            let value = x.expect(TAG_OCTET_STRING)?;
            if !x.is_empty() {
                return None;
            }
            if seen.contains(&oid.content) {
                // "x509: certificate contains duplicate extensions"
                return None;
            }
            seen.push(oid.content);
            let handled = parse_extension(&mut out, oid.content, value.content, critical)?;
            if critical && !handled {
                out.unhandled_critical_extensions = true;
            }
        }
    }
    if !t.is_empty() {
        return None;
    }
    Some(out)
}

const EXT_PREFIX: &[u8] = &[0x55, 0x1d];

/// Parses one extension; returns whether Go treats it as handled.
fn parse_extension(
    out: &mut Certificate,
    oid: &[u8],
    value: &[u8],
    critical: bool,
) -> Option<bool> {
    if let Some(&[id]) = oid.strip_prefix(EXT_PREFIX) {
        match id {
            15 => {
                // keyUsage BIT STRING
                let mut d = Der::new(value);
                let b = d.expect(TAG_BIT_STRING)?;
                let (_, bits) = b.content.split_first()?;
                let mut ku = 0u32;
                for i in 0..9 {
                    let byte = bits.get(i / 8).copied().unwrap_or(0);
                    if byte & (0x80 >> (i % 8)) != 0 {
                        ku |= 1 << i;
                    }
                }
                out.key_usage = ku;
                return Some(true);
            }
            19 => {
                let mut d = Der::new(value);
                let seq = d.expect(TAG_SEQUENCE)?;
                let mut s = Der::new(seq.content);
                out.basic_constraints_valid = true;
                if let Some(b) = s.optional(TAG_BOOLEAN)? {
                    out.is_ca = b.content == [0xff];
                }
                if let Some(n) = s.optional(TAG_INTEGER)? {
                    let mut v: i64 = 0;
                    if n.content.len() > 4 || n.content.first().is_some_and(|b| b & 0x80 != 0) {
                        return None;
                    }
                    for &b in n.content {
                        v = (v << 8) | i64::from(b);
                    }
                    out.max_path_len = v;
                } else {
                    out.max_path_len = -1;
                }
                return Some(true);
            }
            17 => {
                out.san_ext = Some(value.to_vec());
                let mut d = Der::new(value);
                let seq = d.expect(TAG_SEQUENCE)?;
                let mut s = Der::new(seq.content);
                let mut any_handled = false;
                while !s.is_empty() {
                    let n = s.read()?;
                    match n.tag {
                        0x82 => {
                            let name = std::str::from_utf8(n.content).ok()?;
                            if !name.is_ascii() {
                                return None;
                            }
                            out.dns_names.push(name.to_string());
                            any_handled = true;
                        }
                        0x87 => {
                            let ip = match n.content.len() {
                                4 => {
                                    let mut b = [0u8; 16];
                                    b[10] = 0xff;
                                    b[11] = 0xff;
                                    b.get_mut(12..)?.copy_from_slice(n.content);
                                    gonet::ip::Ip::from16(b)
                                }
                                16 => gonet::ip::Ip::from16(n.content.try_into().ok()?),
                                _ => return None,
                            };
                            out.ip_addresses.push(ip);
                            any_handled = true;
                        }
                        // rfc822Name, URI: handled by Go too.
                        0x81 | 0x86 => any_handled = true,
                        _ => {}
                    }
                }
                // Go: "If we didn't parse anything then we do the critical check".
                let _ = critical;
                return Some(any_handled);
            }
            30 => {
                out.has_name_constraints = true;
                return Some(true);
            }
            31 | 32 => return Some(true),
            33 | 36 | 54 => {
                out.has_policy_constraints = true;
                return Some(true);
            }
            35 => {
                let mut d = Der::new(value);
                let seq = d.expect(TAG_SEQUENCE)?;
                let mut s = Der::new(seq.content);
                if let Some(k) = s.optional(0x80)? {
                    out.authority_key_id = k.content.to_vec();
                }
                return Some(true);
            }
            37 => {
                let mut d = Der::new(value);
                let seq = d.expect(TAG_SEQUENCE)?;
                let mut s = Der::new(seq.content);
                while !s.is_empty() {
                    let o = s.expect(TAG_OID)?;
                    match EKU_OIDS.iter().find(|(raw, _)| oid_is(&o, raw)) {
                        Some((_, u)) => out.ext_key_usage.push(*u),
                        None => out.unknown_ext_key_usage += 1,
                    }
                }
                return Some(true);
            }
            14 => {
                let mut d = Der::new(value);
                let k = d.expect(TAG_OCTET_STRING)?;
                out.subject_key_id = k.content.to_vec();
                return Some(true);
            }
            _ => return Some(false),
        }
    }
    // authorityInfoAccess 1.3.6.1.5.5.7.1.1
    if oid == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01] {
        return Some(true);
    }
    Some(false)
}

impl Certificate {
    /// `hasSANExtension`.
    pub fn has_san_extension(&self) -> bool {
        self.san_ext.is_some()
    }

    /// `SerialNumber.String()` (decimal).
    pub fn serial_string(&self) -> String {
        let mut digits: Vec<u8> = vec![0];
        for &byte in &self.serial {
            let mut carry = u32::from(byte);
            for d in digits.iter_mut() {
                let v = u32::from(*d) * 256 + carry;
                *d = (v % 10) as u8;
                carry = v / 10;
            }
            while carry > 0 {
                digits.push((carry % 10) as u8);
                carry /= 10;
            }
        }
        while digits.len() > 1 && digits.last() == Some(&0) {
            digits.pop();
        }
        digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
    }
}

/// A `x509.CertPool`.
#[derive(Debug, Clone, Default)]
pub struct CertPool {
    pub(crate) certs: Vec<Arc<Certificate>>,
}

impl CertPool {
    /// `x509.NewCertPool()`.
    pub fn new() -> CertPool {
        CertPool::default()
    }

    /// Number of certificates.
    pub fn len(&self) -> usize {
        self.certs.len()
    }

    /// Whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    /// `CertPool.AddCert` (deduplicated by raw bytes, as Go by SHA-224).
    pub fn add_cert(&mut self, c: Certificate) {
        if self.certs.iter().any(|x| x.raw == c.raw) {
            return;
        }
        self.certs.push(Arc::new(c));
    }

    /// `CertPool.AppendCertsFromPEM`.
    pub fn append_certs_from_pem(&mut self, mut pem_certs: &[u8]) -> bool {
        let mut ok = false;
        while !pem_certs.is_empty() {
            let (block, rest) = pem::decode(pem_certs);
            pem_certs = rest;
            let Some(block) = block else { break };
            if block.type_ != "CERTIFICATE" || !block.headers.is_empty() {
                continue;
            }
            let Ok(cert) = parse_certificate(&block.bytes) else {
                continue;
            };
            self.add_cert(cert);
            ok = true;
        }
        ok
    }

    /// `CertPool.Subjects()`: raw subjects in pool order.
    pub fn subjects(&self) -> Vec<Vec<u8>> {
        self.certs.iter().map(|c| c.raw_subject.clone()).collect()
    }

    /// `findPotentialParents`.
    pub(crate) fn find_potential_parents(&self, cert: &Certificate) -> Vec<Arc<Certificate>> {
        let (mut matching, mut one, mut mismatch) = (Vec::new(), Vec::new(), Vec::new());
        for c in self
            .certs
            .iter()
            .filter(|c| c.raw_subject == cert.raw_issuer)
        {
            let kid_match = c.subject_key_id == cert.authority_key_id;
            if kid_match {
                matching.push(c.clone());
            } else if (c.subject_key_id.is_empty() && !cert.authority_key_id.is_empty())
                || (!c.subject_key_id.is_empty() && cert.authority_key_id.is_empty())
            {
                one.push(c.clone());
            } else {
                mismatch.push(c.clone());
            }
        }
        matching.extend(one);
        matching.extend(mismatch);
        matching
    }

    /// `contains`.
    pub(crate) fn contains(&self, cert: &Certificate) -> bool {
        self.certs.iter().any(|c| c.raw == cert.raw)
    }

    /// `x509.SystemCertPool()`: a copy of the system roots, loaded once per process as Go
    /// does (`SSL_CERT_FILE`, `SSL_CERT_DIR`, then the Linux file and directory lists).
    pub fn system() -> Result<CertPool> {
        match system_roots() {
            Ok(p) => Ok(p.clone()),
            Err(e) => Err(e.clone()),
        }
    }
}

/// Possible certificate files; stop after finding one (`root_linux.go`).
pub const CERT_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Possible directories with certificate files; all are read (`root_linux.go`).
pub const CERT_DIRECTORIES: &[&str] = &["/etc/ssl/certs", "/etc/pki/tls/certs"];

static SYSTEM_ROOTS: OnceLock<std::result::Result<CertPool, Error>> = OnceLock::new();

/// `systemRootsPool()`: loaded once; `Err` holds the `SystemRootsError` cause text.
pub(crate) fn system_roots() -> &'static std::result::Result<CertPool, Error> {
    SYSTEM_ROOTS.get_or_init(|| {
        let file = std::env::var("SSL_CERT_FILE").unwrap_or_default();
        let dir = std::env::var("SSL_CERT_DIR").unwrap_or_default();
        load_on_disk_roots(&file, &dir)
    })
}

/// Go's `*PathError` text for a failed `os.ReadFile`/`os.ReadDir`.
fn path_error(op: &str, path: &str, e: &std::io::Error) -> Error {
    match e.raw_os_error() {
        Some(n) => Error::Go(format!("{op} {path}: {}", gonet::errno::errno_text(n))),
        None => unsupported(format!("{op} {path}: {e}")),
    }
}

fn is_not_exist(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(2)
}

/// `loadOnDiskRoots(certFilePath, certDirPath)`.
pub fn load_on_disk_roots(cert_file: &str, cert_dir: &str) -> std::result::Result<CertPool, Error> {
    let mut roots = CertPool::new();
    let files: Vec<&str> = if cert_file.is_empty() {
        CERT_FILES.to_vec()
    } else {
        vec![cert_file]
    };
    let mut first_err: Option<Error> = None;
    for file in files {
        match std::fs::read(file) {
            Ok(data) => {
                roots.append_certs_from_pem(&data);
                break;
            }
            Err(e) => {
                if first_err.is_none() && !is_not_exist(&e) {
                    // os.ReadFile on a directory fails at read: "read <path>: is a directory".
                    let op = if e.raw_os_error() == Some(21) {
                        "read"
                    } else {
                        "open"
                    };
                    first_err = Some(path_error(op, file, &e));
                }
            }
        }
    }
    let dirs: Vec<&str> = if cert_dir.is_empty() {
        CERT_DIRECTORIES.to_vec()
    } else {
        // filepath.SplitList
        cert_dir.split(':').collect()
    };
    for directory in dirs {
        let entries = match read_unique_directory_entries(directory) {
            Ok(e) => e,
            Err(e) => {
                if first_err.is_none() && !is_not_exist(&e) {
                    first_err = Some(path_error("open", directory, &e));
                }
                continue;
            }
        };
        for name in entries {
            let path = if directory.is_empty() {
                name.clone()
            } else {
                format!("{}/{}", directory.trim_end_matches('/'), name)
            };
            if let Ok(data) = std::fs::read(&path) {
                roots.append_certs_from_pem(&data);
            }
        }
    }
    if !roots.is_empty() || first_err.is_none() {
        return Ok(roots);
    }
    Err(first_err.unwrap_or_else(|| unsupported("unreachable")))
}

/// `readUniqueDirectoryEntries`: entries sorted by name (`os.ReadDir`), without symlinks
/// that point into the same directory.
fn read_unique_directory_entries(dir: &str) -> std::io::Result<Vec<String>> {
    if dir.is_empty() {
        // os.ReadDir("") fails with ENOENT.
        return Err(std::io::Error::from_raw_os_error(2));
    }
    let path = dir;
    let mut names = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let ft = entry.file_type()?;
        if ft.is_symlink()
            && let Ok(target) = std::fs::read_link(entry.path())
            && !target.to_string_lossy().contains('/')
        {
            continue;
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let t = Tlv {
            tag: TAG_UTC_TIME,
            content: b"250101000000Z",
            raw: b"",
        };
        assert_eq!(parse_time(&t), Some(1_735_689_600));
        let t = Tlv {
            tag: TAG_UTC_TIME,
            content: b"500101000000Z",
            raw: b"",
        };
        assert_eq!(parse_time(&t), Some(-631_152_000));
    }
}
