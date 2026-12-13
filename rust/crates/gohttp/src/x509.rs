//! The parts of Go's `crypto/x509` that TLS verification uses: certificate parsing (the
//! fields verification reads), `CertPool`, the Linux system roots (`root_unix.go`,
//! `root_linux.go`) and `Certificate.Verify` (in `verify.rs`).

use std::sync::{Arc, OnceLock};

use crate::gotime::days_from_civil;
use crate::{Error, Result, pem};

pub use crate::verify::{VerifyOptions, verify, verify_chains, verify_hostname};

/// A DER element: tag, content and the whole TLV.
#[derive(Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
    pub(crate) raw: &'a [u8],
}

/// A strict DER reader (definite, minimal lengths; single-byte tags).
pub(crate) struct Der<'a> {
    data: &'a [u8],
}

impl<'a> Der<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Der<'a> {
        Der { data }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    pub(crate) fn read(&mut self) -> Option<Tlv<'a>> {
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

    pub(crate) fn expect(&mut self, tag: u8) -> Option<Tlv<'a>> {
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
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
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
    /// `*mldsa.PublicKey` (ML-DSA-44/65/87, Go 1.27).
    MlDsa,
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
    /// The NameConstraints extension's subtrees (Go's `Permitted*`/`Excluded*` fields).
    pub name_constraints: Option<crate::constraints::NameConstraints>,
    /// Policy mappings, policy constraints or inhibitAnyPolicy present.
    pub has_policy_constraints: bool,
    /// `Policies` (certificatePolicies OIDs, content octets, in order).
    pub policies: Vec<Vec<u8>>,
    /// `PolicyMappings` (issuerDomainPolicy, subjectDomainPolicy).
    pub policy_mappings: Vec<(Vec<u8>, Vec<u8>)>,
    /// `RequireExplicitPolicy` when present (`Some(0)`: `RequireExplicitPolicyZero`).
    pub require_explicit_policy: Option<i64>,
    /// `InhibitPolicyMapping` when present.
    pub inhibit_policy_mapping: Option<i64>,
    /// `InhibitAnyPolicy` when present.
    pub inhibit_any_policy: Option<i64>,
    pub unhandled_critical_extensions: bool,
    /// `Extensions`, in certificate order.
    pub extensions: Vec<Extension>,
    /// `OCSPServer` (authorityInfoAccess id-ad-ocsp URIs).
    pub ocsp_server: Vec<String>,
    /// `IssuingCertificateURL` (authorityInfoAccess id-ad-caIssuers URIs).
    pub issuing_certificate_url: Vec<String>,
    /// Formerly a part Go validates that this parser could not; every such part is checked
    /// now (P-224 points, ML-DSA and DSA keys, times in names), so this is always `None`
    /// (kept for callers that read it).
    pub unverified: Option<&'static str>,
}

/// A `pkix.Extension`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// The OID's content octets (e.g. `2b 06 01 05 05 07 01 18` for the TLS feature).
    pub id: Vec<u8>,
    pub critical: bool,
    pub value: Vec<u8>,
}

/// `crypto/x509.ParseCertificate`'s failure: a short reason (the parse error texts are not
/// reproduced, see [`parse_certificate`]).
fn bad() -> Error {
    // Go's parser rejects these too (differential corpora); its usual text.
    Error::Go("x509: malformed certificate".into())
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

fn parse_name(
    raw: &[u8],
    cn: &mut String,
    org: &mut Vec<String>,
    doubt: &mut Option<&'static str>,
) -> Option<()> {
    let mut seq = Der::new(raw);
    while !seq.is_empty() {
        let set = seq.expect(TAG_SET)?;
        let mut atvs = Der::new(set.content);
        while !atvs.is_empty() {
            let atv = atvs.expect(TAG_SEQUENCE)?;
            let mut a = Der::new(atv.content);
            let oid = a.expect(TAG_OID)?;
            if !valid_oid(oid.content) {
                return None;
            }
            let val = a.read()?;
            check_attribute_value(&val, doubt)?;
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
/// `id-ml-dsa-44/65/87` (2.16.840.1.101.3.4.3.17-19) without the last arc.
const OID_MLDSA_PREFIX: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

/// `x509.ParseCertificate` (the fields verification reads). Certificates Go rejects are
/// rejected (`x509: malformed certificate`, see [`parse_error_text`]); callers treat
/// rejection as Go's "skip" (`AppendCertsFromPEM`) or Go's handshake failure (TLS).
pub fn parse_certificate(der: &[u8]) -> Result<Certificate> {
    parse(der).ok_or_else(bad)
}

/// Go's specific `x509.ParseCertificate` error for a certificate [`parse_certificate`]
/// rejects, where it is known: a well-formed start with a negative serial number
/// (`x509: negative serial number`, Go 1.23+). `None`: Go's usual text applies.
pub fn parse_error_text(der: &[u8]) -> Option<String> {
    let mut top = Der::new(der);
    let cert = top.expect(TAG_SEQUENCE)?;
    let mut c = Der::new(cert.content);
    let tbs = c.expect(TAG_SEQUENCE)?;
    let mut t = Der::new(tbs.content);
    if let Some(v) = t.optional(0xa0)? {
        let mut vv = Der::new(v.content);
        let int = vv.expect(TAG_INTEGER)?;
        if !matches!(int.content, [0] | [1] | [2]) {
            return None;
        }
    }
    let serial = t.expect(TAG_INTEGER)?;
    serial
        .content
        .first()
        .is_some_and(|b| b & 0x80 != 0)
        .then(|| "x509: negative serial number".to_string())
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
        name_constraints: None,
        has_policy_constraints: false,
        policies: Vec::new(),
        policy_mappings: Vec::new(),
        require_explicit_policy: None,
        inhibit_policy_mapping: None,
        inhibit_any_policy: None,
        unhandled_critical_extensions: false,
        extensions: Vec::new(),
        ocsp_server: Vec::new(),
        issuing_certificate_url: Vec::new(),
        unverified: None,
    };
    let mut v = Der::new(validity.content);
    out.not_before = parse_time(&v.read()?)?;
    out.not_after = parse_time(&v.read()?)?;
    if !v.is_empty() {
        return None;
    }
    let mut doubt = None;
    parse_name(
        issuer.content,
        &mut String::new(),
        &mut Vec::new(),
        &mut doubt,
    )?;
    parse_name(
        subject.content,
        &mut out.subject_common_name,
        &mut out.subject_organization,
        &mut doubt,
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
        o if o.starts_with(OID_MLDSA_PREFIX)
            && matches!(o.get(OID_MLDSA_PREFIX.len()..), Some([0x11..=0x13])) =>
        {
            PublicKeyAlgorithm::MlDsa
        }
        // Go parses RSA-PSS keys as unknown (PublicKey nil).
        o if o == OID_RSA_PSS => PublicKeyAlgorithm::Unknown,
        _ => PublicKeyAlgorithm::Unknown,
    };
    let params = a.data;
    check_public_key(alg_oid.content, params, pk_bytes, &mut doubt)?;
    out.unverified = doubt;
    // issuerUniqueID [1], subjectUniqueID [2]
    let _ = t.optional(0x81)?;
    let _ = t.optional(0x82)?;
    if let Some(exts) = t.optional(0xa3)? {
        if version != 3 {
            return None;
        }
        // Go reads the SEQUENCE and ignores what follows it inside [3].
        let mut e = Der::new(exts.content);
        let list = e.expect(TAG_SEQUENCE)?;
        let mut l = Der::new(list.content);
        let mut seen: Vec<&[u8]> = Vec::new();
        while !l.is_empty() {
            let ext = l.expect(TAG_SEQUENCE)?;
            let mut x = Der::new(ext.content);
            let oid = x.expect(TAG_OID)?;
            if !valid_oid(oid.content) {
                return None; // "x509: malformed extension OID field"
            }
            let mut critical = false;
            if let Some(b) = x.optional(TAG_BOOLEAN)? {
                critical = match b.content {
                    [0xff] => true,
                    [0x00] => false,
                    _ => return None,
                };
            }
            // parseExtension does not look past the value.
            let value = x.expect(TAG_OCTET_STRING)?;
            if seen.contains(&oid.content) {
                // "x509: certificate contains duplicate extensions"
                return None;
            }
            seen.push(oid.content);
            out.extensions.push(Extension {
                id: oid.content.to_vec(),
                critical,
                value: value.content.to_vec(),
            });
            check_extension(oid.content, value.content, critical, &mut out.unverified)?;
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

/// `readASN1ObjectIdentifier`'s validity (base-128 components below 2^31, minimal).
pub(crate) fn valid_oid(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        let mut v: u64 = 0;
        let mut n = 0;
        loop {
            if n == 5 {
                return false;
            }
            let Some(&x) = b.get(i) else { return false };
            if n == 0 && x == 0x80 {
                return false;
            }
            v = (v << 7) | u64::from(x & 0x7f);
            i += 1;
            n += 1;
            if x & 0x80 == 0 {
                if v > i32::MAX as u64 {
                    return false;
                }
                break;
            }
        }
    }
    true
}

/// cryptobyte's `checkASN1Integer` (+ fits in an int64 when `int64`).
fn valid_integer(b: &[u8], int64: bool) -> bool {
    match b {
        [] => false,
        [0, x, ..] if x & 0x80 == 0 => false,
        [0xff, x, ..] if x & 0x80 != 0 => false,
        _ => !int64 || b.len() <= 8,
    }
}

/// A minimal two's-complement INTEGER of at most 8 bytes as `ReadASN1Int64` reads it.
fn int64(b: &[u8]) -> Option<i64> {
    if !valid_integer(b, true) {
        return None;
    }
    let neg = b.first().is_some_and(|x| x & 0x80 != 0);
    let mut v: i64 = if neg { -1 } else { 0 };
    for &x in b {
        v = (v << 8) | i64::from(x);
    }
    Some(v)
}

/// `readASN1Any` + `parseASN1String` for a name attribute value: `None` when Go's parser
/// rejects it; times (which Go parses) are recorded as a doubt.
fn check_attribute_value(v: &Tlv<'_>, _doubt: &mut Option<&'static str>) -> Option<()> {
    let c = v.content;
    let ok = match v.tag {
        // T61String, OCTET STRING, NULL: any content.
        0x14 | 0x04 | 0x05 => true,
        0x13 => c.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || (b'\''..=b')').contains(&b)
                || (b'+'..=b'/').contains(&b)
                || matches!(b, b' ' | b':' | b'=' | b'?' | b'*' | b'&')
        }),
        0x0c => std::str::from_utf8(c).is_ok(),
        0x1e => {
            let mut c = c;
            if !c.len().is_multiple_of(2) {
                return None;
            }
            if c.len() >= 2 && c.ends_with(&[0, 0]) {
                c = c.get(..c.len() - 2)?;
            }
            c.chunks(2).all(|p| {
                let point = u16::from_be_bytes([
                    p.first().copied().unwrap_or(0),
                    p.get(1).copied().unwrap_or(0),
                ]);
                !(point == 0xfffe
                    || point == 0xffff
                    || (0xfdd0..=0xfdef).contains(&point)
                    || (0xd800..=0xdfff).contains(&point))
            })
        }
        0x16 => c.is_ascii(),
        0x12 => c.iter().all(|&b| b.is_ascii_digit() || b == b' '),
        0x02 => valid_integer(c, true),
        0x03 => match c.split_first() {
            Some((&p, rest)) => {
                p <= 7
                    && !(rest.is_empty() && p != 0)
                    && rest.last().is_none_or(|l| l & ((1u8 << p) - 1) == 0)
            }
            None => false,
        },
        0x06 => valid_oid(c),
        0x01 => c == [0x00] || c == [0xff],
        // UTCTime / GeneralizedTime: Go parses them as times.
        0x17 | 0x18 => parse_time(v).is_some(),
        _ => true,
    };
    ok.then_some(())
}

/// `parsePublicKey`'s checks: `None` when Go rejects the key.
fn check_public_key(
    oid: &[u8],
    params: &[u8],
    key: &[u8],
    _doubt: &mut Option<&'static str>,
) -> Option<()> {
    const P224: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x21];
    const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
    const MLDSA: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
    if oid == OID_RSA {
        if params != [0x05, 0x00] {
            return None;
        }
        let mut d = Der::new(key);
        let seq = d.expect(TAG_SEQUENCE)?;
        let mut k = Der::new(seq.content);
        let n = k.expect(TAG_INTEGER)?;
        let e = k.expect(TAG_INTEGER)?;
        if !valid_integer(n.content, false) || !valid_integer(e.content, true) {
            return None;
        }
        let positive =
            |b: &[u8]| b.first().is_some_and(|x| x & 0x80 == 0) && b.iter().any(|&x| x != 0);
        if !positive(n.content) || !positive(e.content) {
            return None;
        }
    } else if oid == OID_EC {
        let mut p = Der::new(params);
        let curve = p.expect(TAG_OID)?;
        let ok = match curve.content {
            P256 => p256::PublicKey::from_sec1_bytes(key).is_ok() && key.len() == 65,
            P384 => p384::PublicKey::from_sec1_bytes(key).is_ok() && key.len() == 97,
            P521 => p521::PublicKey::from_sec1_bytes(key).is_ok() && key.len() == 133,
            P224 => p224::PublicKey::from_sec1_bytes(key).is_ok() && key.len() == 57,
            // "x509: unsupported elliptic curve" (or invalid parameters).
            _ => false,
        };
        if !ok || key.first() != Some(&0x04) {
            return None;
        }
    } else if oid == OID_ED25519 || oid == OID_X25519 {
        if !params.is_empty() || key.len() != 32 {
            return None;
        }
    } else if oid.starts_with(MLDSA) && matches!(oid.get(MLDSA.len()..), Some([0x11..=0x13])) {
        // ML-DSA-44/65/87: no parameters, a key of the parameter set's size.
        let want = match oid.get(MLDSA.len()..) {
            Some([0x11]) => 1312,
            Some([0x12]) => 1952,
            _ => 2592,
        };
        if !params.is_empty() || key.len() != want {
            return None;
        }
    } else if oid == OID_DSA {
        // parsePublicKey: y and the parameters p, q, g must be positive INTEGERs.
        let positive =
            |b: &[u8]| b.first().is_some_and(|x| x & 0x80 == 0) && b.iter().any(|&x| x != 0);
        let y = Der::new(key).expect(TAG_INTEGER)?;
        let mut p = Der::new(params);
        let seq = p.expect(TAG_SEQUENCE)?;
        let mut q = Der::new(seq.content);
        let (pp, qq, gg) = (
            q.expect(TAG_INTEGER)?,
            q.expect(TAG_INTEGER)?,
            q.expect(TAG_INTEGER)?,
        );
        if ![y.content, pp.content, qq.content, gg.content]
            .iter()
            .all(|c| valid_integer(c, false) && positive(c))
        {
            return None;
        }
    }
    Some(())
}

/// cryptobyte's `ReadASN1BitString` validity.
fn valid_bit_string(c: &[u8]) -> bool {
    match c.split_first() {
        Some((&p, rest)) => {
            p <= 7
                && !(rest.is_empty() && p != 0)
                && rest.last().is_none_or(|l| l & ((1u8 << p) - 1) == 0)
        }
        None => false,
    }
}

/// An OID `newOIDFromDER` rejects (empty, truncated, non-minimal); OIDs it accepts that
/// `valid_oid` does not (components of 2^31 and more) are a doubt.
fn policy_oid(b: &[u8], doubt: &mut Option<&'static str>) -> Option<()> {
    if b.is_empty() || b.last().is_some_and(|x| x & 0x80 != 0) {
        return None;
    }
    let mut start = true;
    for &x in b {
        if start && x == 0x80 {
            return None;
        }
        start = x & 0x80 == 0;
    }
    // Larger components than `valid_oid` takes are fine for Go's `OID` type.
    let _ = doubt;
    Some(())
}

/// The structure checks of Go's `processExtensions` (`parser.go`) for the extensions it
/// parses: `None` where Go's parser fails; a doubt where this port does not follow Go.
fn check_extension(
    oid: &[u8],
    value: &[u8],
    critical: bool,
    doubt: &mut Option<&'static str>,
) -> Option<()> {
    let seq = |v: &[u8]| -> Option<Vec<u8>> {
        Der::new(v).expect(TAG_SEQUENCE).map(|t| t.content.to_vec())
    };
    if oid == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01] {
        if critical {
            return None;
        }
        let body = seq(value)?;
        let mut s = Der::new(&body);
        while !s.is_empty() {
            let ad = s.expect(TAG_SEQUENCE)?;
            let mut a = Der::new(ad.content);
            let m = a.expect(TAG_OID)?;
            if !valid_oid(m.content) {
                return None;
            }
            if a.peek_tag() != Some(0x86) {
                continue;
            }
            a.read()?;
        }
        return Some(());
    }
    let Some(&[id]) = oid.strip_prefix(EXT_PREFIX) else {
        return Some(());
    };
    match id {
        15 => {
            let b = Der::new(value).expect(TAG_BIT_STRING)?;
            valid_bit_string(b.content).then_some(())
        }
        19 => {
            let body = seq(value)?;
            let mut s = Der::new(&body);
            if s.peek_tag() == Some(TAG_BOOLEAN) {
                let b = s.read()?;
                if b.content != [0x00] && b.content != [0xff] {
                    return None;
                }
            }
            if s.peek_tag() == Some(TAG_INTEGER) {
                let n = s.read()?;
                // ReadASN1Integer(&uint): non-negative, minimal, at most MaxInt.
                if !valid_integer(n.content, false)
                    || n.content.first().is_some_and(|b| b & 0x80 != 0)
                    || n.content.len() > 8
                {
                    return None;
                }
            }
            Some(())
        }
        17 => {
            let body = seq(value)?;
            let mut s = Der::new(&body);
            while !s.is_empty() {
                // cryptobyte does not read high tag numbers: Go's parser fails.
                if s.peek_tag().is_some_and(|t| t & 0x1f == 0x1f) {
                    return None;
                }
                let n = s.read()?;
                match n.tag {
                    0x81 | 0x82 if !n.content.is_ascii() => return None,
                    0x86 => {
                        if !n.content.is_ascii() {
                            return None;
                        }
                        // `url.Parse`, then a host must be a valid domain name.
                        let text = std::str::from_utf8(n.content).ok()?;
                        let u = crate::url::parse(text).ok()?;
                        if !u.host.is_empty()
                            && !crate::constraints::domain_name_valid(&u.host, false)
                        {
                            return None;
                        }
                    }
                    0x87 => match n.content.len() {
                        4 => {}
                        16 => {
                            let v4_mapped = n
                                .content
                                .get(..10)
                                .is_some_and(|z| z.iter().all(|&b| b == 0))
                                && n.content.get(10..12) == Some(&[0xff, 0xff]);
                            if v4_mapped {
                                return None;
                            }
                        }
                        _ => return None,
                    },
                    _ => {}
                }
            }
            Some(())
        }
        30 => crate::constraints::parse_name_constraints(value).map(|_| ()),
        31 => {
            let body = seq(value)?;
            let mut s = Der::new(&body);
            while !s.is_empty() {
                let dp = s.expect(TAG_SEQUENCE)?;
                let mut d = Der::new(dp.content);
                if d.peek_tag() != Some(0xa0) {
                    continue;
                }
                let name = d.read()?;
                let mut n = Der::new(name.content);
                let inner = n.expect(0xa0)?;
                let mut u = Der::new(inner.content);
                while !u.is_empty() {
                    if u.peek_tag() != Some(0x86) {
                        break;
                    }
                    u.read()?;
                }
            }
            Some(())
        }
        35 => {
            if critical {
                return None;
            }
            let body = seq(value)?;
            let mut s = Der::new(&body);
            if s.peek_tag() == Some(0x80) {
                s.read()?;
            }
            Some(())
        }
        14 => {
            if critical {
                return None;
            }
            Der::new(value).expect(TAG_OCTET_STRING).map(|_| ())
        }
        37 => {
            let body = seq(value)?;
            let mut s = Der::new(&body);
            while !s.is_empty() {
                let o = s.expect(TAG_OID)?;
                if !valid_oid(o.content) {
                    return None;
                }
            }
            Some(())
        }
        32 => {
            let body = seq(value)?;
            let mut s = Der::new(&body);
            let mut seen: Vec<Vec<u8>> = Vec::new();
            while !s.is_empty() {
                let cp = s.expect(TAG_SEQUENCE)?;
                let o = Der::new(cp.content).expect(TAG_OID)?;
                if seen.iter().any(|x| x == o.content) {
                    return None;
                }
                seen.push(o.content.to_vec());
                policy_oid(o.content, doubt)?;
            }
            Some(())
        }
        33 => {
            let body = seq(value)?;
            let mut s = Der::new(&body);
            while !s.is_empty() {
                let m = s.expect(TAG_SEQUENCE)?;
                let mut x = Der::new(m.content);
                x.expect(TAG_OID)?;
                x.expect(TAG_OID)?;
            }
            Some(())
        }
        36 => {
            let body = seq(value)?;
            let mut s = Der::new(&body);
            for tag in [0x80, 0x81] {
                if s.peek_tag() == Some(tag) {
                    let v = s.read()?;
                    if !valid_integer(v.content, true) {
                        return None;
                    }
                }
            }
            Some(())
        }
        54 => {
            let v = Der::new(value).expect(TAG_INTEGER)?;
            valid_integer(v.content, true).then_some(())
        }
        _ => Some(()),
    }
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
                    if n.content.len() > 8 || n.content.first().is_some_and(|b| b & 0x80 != 0) {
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
                let (nc, unhandled) = crate::constraints::parse_name_constraints(value)?;
                out.name_constraints = Some(nc);
                return Some(!unhandled);
            }
            31 => return Some(true),
            32 => {
                let seq = Der::new(value).expect(TAG_SEQUENCE)?;
                let mut s = Der::new(seq.content);
                while !s.is_empty() {
                    let pi = s.expect(TAG_SEQUENCE)?;
                    let o = Der::new(pi.content).expect(TAG_OID)?;
                    out.policies.push(o.content.to_vec());
                }
                return Some(true);
            }
            33 => {
                out.has_policy_constraints = true;
                let seq = Der::new(value).expect(TAG_SEQUENCE)?;
                let mut s = Der::new(seq.content);
                while !s.is_empty() {
                    let m = s.expect(TAG_SEQUENCE)?;
                    let mut x = Der::new(m.content);
                    let a = x.expect(TAG_OID)?.content.to_vec();
                    let b = x.expect(TAG_OID)?.content.to_vec();
                    out.policy_mappings.push((a, b));
                }
                return Some(true);
            }
            36 => {
                out.has_policy_constraints = true;
                let seq = Der::new(value).expect(TAG_SEQUENCE)?;
                let mut s = Der::new(seq.content);
                if s.peek_tag() == Some(0x80) {
                    out.require_explicit_policy = Some(int64(s.read()?.content)?);
                }
                if s.peek_tag() == Some(0x81) {
                    out.inhibit_policy_mapping = Some(int64(s.read()?.content)?);
                }
                return Some(true);
            }
            54 => {
                out.has_policy_constraints = true;
                let v = Der::new(value).expect(TAG_INTEGER)?;
                out.inhibit_any_policy = Some(int64(v.content)?);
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
        // parseAuthorityInfoAccess: SEQUENCE OF AccessDescription; only URI locations kept.
        if critical {
            return None;
        }
        let mut d = Der::new(value);
        let seq = d.expect(TAG_SEQUENCE)?;
        let mut s = Der::new(seq.content);
        while !s.is_empty() {
            let ad = s.expect(TAG_SEQUENCE)?;
            let mut a = Der::new(ad.content);
            let method = a.expect(TAG_OID)?;
            if a.peek_tag() != Some(0x86) {
                continue;
            }
            let loc = a.read()?;
            let uri = String::from_utf8(loc.content.to_vec()).ok()?;
            match method.content {
                [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01] => out.ocsp_server.push(uri),
                [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02] => {
                    out.issuing_certificate_url.push(uri);
                }
                _ => {}
            }
        }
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
    /// `CertPool.systemPool`: a copy of the system pool (windows: verification goes to the
    /// platform verifier first; only read there).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) system: bool,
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
        if cfg!(windows) || cfg!(target_os = "macos") {
            // `loadSystemRoots` on windows and macOS: an empty pool marked as the system's
            // (SSL_CERT_FILE/SSL_CERT_DIR are not read); `Verify` asks CryptoAPI or
            // Security.framework (`systemVerify`).
            return Ok(CertPool {
                certs: Vec::new(),
                system: true,
            });
        }
        let file = std::env::var("SSL_CERT_FILE").unwrap_or_default();
        let dir = std::env::var("SSL_CERT_DIR").unwrap_or_default();
        load_on_disk_roots(&file, &dir)
    })
}

/// Go's `*PathError` text for a failed `os.ReadFile`/`os.ReadDir`.
fn path_error(op: &str, path: &str, e: &std::io::Error) -> Error {
    match gosys::oserror::path_error_any(op, path, e) {
        Ok(t) => Error::Go(t),
        Err(r) => Error::Go(r),
    }
}

fn is_not_exist(e: &std::io::Error) -> bool {
    gosys::osfile::is_not_exist(e)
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
                    let op = if gosys::osfile::is_dir_read_error(&e) {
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
    // `roots` is empty here, so some read failed and set `first_err`.
    Err(first_err.unwrap_or_else(|| Error::Go("x509: failed to load system roots".into())))
}

/// `readUniqueDirectoryEntries`: entries sorted by name (`os.ReadDir`), without symlinks
/// that point into the same directory.
fn read_unique_directory_entries(dir: &str) -> std::io::Result<Vec<String>> {
    if dir.is_empty() {
        // os.ReadDir("") fails with ENOENT.
        return Err(std::io::Error::from_raw_os_error(
            gosys::errno::consts::ENOENT as i32,
        ));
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
