//! Go's `x509.Certificate.Verify` (`verify.go`, Go 1.27.3) for TLS server certificates:
//! system roots, leaf validity, `VerifyHostname`, `buildChains` with Go's candidate order and
//! hint errors, extended key usage, distrusted SPKI hashes, name constraints
//! (`src/constraints.rs`) and certificate policies (`src/policies.rs`).

use std::sync::Arc;

use rustls_pki_types::SignatureVerificationAlgorithm;
use sha2::Digest;

use crate::gotime::{local_offset, now, rfc3339};
use crate::x509::{CertPool, Certificate, ExtKeyUsage, PublicKeyAlgorithm, system_roots};
use crate::{Error, Result};

/// `x509.VerifyOptions` (the fields the TLS client sets).
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// `DNSName`: checked with `VerifyHostname` when not empty.
    pub dns_name: String,
    /// `Intermediates`.
    pub intermediates: CertPool,
    /// `Roots` (`None`: the system roots).
    pub roots: Option<CertPool>,
    /// `CurrentTime` as unix seconds and nanoseconds (`None`: now).
    pub current_time: Option<(i64, u32)>,
    /// `KeyUsages` (empty: server auth).
    pub key_usages: Vec<ExtKeyUsage>,
    /// The UTC offset (seconds) of `time.Local` for error texts (`None`: from `TZ`, as Go).
    pub local_offset: Option<i32>,
}

const MAX_CHAIN_SIGNATURE_CHECKS: usize = 100;

const SIGNATURE_LIMIT: &str =
    "x509: signature check attempts limit reached while verifying certificate chain";

const DISTRUSTED_SPKI_HASHES: &[&str] = &[
    "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
    "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
    "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
    "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
    "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
    "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
    "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
    "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
];

/// An error inside chain building: a Go error text (`Unsupported` is never produced).
#[derive(Debug, Clone)]
enum VErr {
    Go(String),
    Unsupported(String),
}

impl From<VErr> for Error {
    fn from(e: VErr) -> Error {
        match e {
            VErr::Go(s) => Error::Go(s),
            VErr::Unsupported(s) => Error::Unsupported(s),
        }
    }
}

impl From<Error> for VErr {
    fn from(e: Error) -> VErr {
        match e {
            Error::Go(s) => VErr::Go(s),
            Error::Unsupported(s) => VErr::Unsupported(s),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CertType {
    Leaf,
    Intermediate,
    Root,
}

struct Ctx<'a> {
    roots: &'a CertPool,
    intermediates: &'a CertPool,
    now: (i64, u32),
    offset: Option<i32>,
}

/// `Certificate.Verify(opts)`: `Ok(())` when Go returns at least one chain.
pub fn verify(c: &Certificate, opts: &VerifyOptions) -> Result<()> {
    verify_chains(c, opts).map(|_| ())
}

/// `Certificate.Verify(opts)`: the verified chains in Go's order (leaf first, root last).
pub fn verify_chains(c: &Certificate, opts: &VerifyOptions) -> Result<Vec<Vec<Arc<Certificate>>>> {
    // windows and macOS: no roots, or roots from `SystemCertPool()`, go to the platform
    // verifier (`systemVerify`); with extra roots in a system pool, Go's own algorithm runs
    // when the platform verifier fails.
    #[cfg(any(windows, target_os = "macos"))]
    {
        let system = opts.roots.as_ref().is_none_or(|r| r.system);
        if system {
            #[cfg(target_os = "macos")]
            use crate::darwinverify::system_verify;
            #[cfg(windows)]
            use crate::winverify::system_verify;
            let r = system_verify(
                c,
                &opts.intermediates.certs,
                &opts.dns_name,
                &opts.key_usages,
                opts.current_time,
            );
            if r.is_ok() || opts.roots.as_ref().is_none_or(|p| p.certs.is_empty()) {
                return r;
            }
        }
    }
    let roots = match &opts.roots {
        Some(r) => r,
        None => match system_roots() {
            Ok(r) => r,
            Err(Error::Go(e)) => {
                return Err(Error::Go(format!(
                    "x509: failed to load system roots and no roots provided; {e}"
                )));
            }
            Err(e) => return Err(e.clone()),
        },
    };
    let ctx = Ctx {
        roots,
        intermediates: &opts.intermediates,
        now: opts.current_time.unwrap_or_else(now),
        offset: opts.local_offset,
    };
    is_valid(c, CertType::Leaf, &[], &ctx).map_err(Error::from)?;
    if !opts.dns_name.is_empty() {
        verify_hostname(c, &opts.dns_name)?;
    }
    let leaf = Arc::new(c.clone());
    let candidate_chains: Vec<Vec<Arc<Certificate>>> = if roots.contains(c) {
        vec![vec![leaf]]
    } else {
        let mut sig_checks = 0usize;
        build_chains(&leaf, std::slice::from_ref(&leaf), &mut sig_checks, &ctx)
            .map_err(Error::from)?
    };
    let key_usages = if opts.key_usages.is_empty() {
        vec![ExtKeyUsage::ServerAuth]
    } else {
        opts.key_usages.clone()
    };
    let any_key_usage = key_usages.contains(&ExtKeyUsage::Any);
    let mut incompatible = 0usize;
    let mut invalid_policies = 0usize;
    let mut constraints_hint: Option<String> = None;
    let mut valid = 0usize;
    let mut chains = Vec::new();
    for chain in &candidate_chains {
        if !crate::policies::policies_valid(chain) {
            invalid_policies += 1;
            continue;
        }
        if !any_key_usage && !check_chain_for_key_usage(chain, &key_usages) {
            incompatible += 1;
            continue;
        }
        if let Err(detail) = crate::constraints::check_chain_constraints(chain) {
            constraints_hint.get_or_insert(detail);
            continue;
        }
        if contains_distrusted_spki_hash(chain) {
            continue;
        }
        valid += 1;
        chains.push(chain.clone());
    }
    if valid == 0 {
        if let Some(d) = constraints_hint {
            return Err(Error::Go(format!(
                "x509: a root or intermediate certificate is not authorized to sign for this name: {d}"
            )));
        }
        let mut details = Vec::new();
        if incompatible > 0 {
            if invalid_policies == 0 {
                return Err(Error::Go(
                    "x509: certificate specifies an incompatible key usage".into(),
                ));
            }
            details.push(format!(
                "{incompatible} candidate chains with incompatible key usage"
            ));
        }
        if invalid_policies > 0 {
            details.push(format!(
                "{invalid_policies} candidate chains with invalid policies"
            ));
        }
        return Err(Error::Go(if details.is_empty() {
            "x509: no valid chains built".into()
        } else {
            format!("x509: no valid chains built: {}", details.join(", "))
        }));
    }
    Ok(chains)
}

pub(crate) fn contains_distrusted_spki_hash(chain: &[Arc<Certificate>]) -> bool {
    chain.iter().any(|c| {
        let h = sha2::Sha256::digest(&c.raw_spki);
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        DISTRUSTED_SPKI_HASHES.contains(&hex.as_str())
    })
}

/// `checkChainForKeyUsage`.
pub(crate) fn check_chain_for_key_usage(
    chain: &[Arc<Certificate>],
    key_usages: &[ExtKeyUsage],
) -> bool {
    let mut usages: Vec<Option<ExtKeyUsage>> = key_usages.iter().copied().map(Some).collect();
    if chain.is_empty() {
        return false;
    }
    let mut remaining = usages.len();
    'next_cert: for cert in chain.iter().rev() {
        if cert.ext_key_usage.is_empty() && cert.unknown_ext_key_usage == 0 {
            continue;
        }
        if cert.ext_key_usage.contains(&ExtKeyUsage::Any) {
            continue 'next_cert;
        }
        for u in usages.iter_mut() {
            let Some(requested) = *u else { continue };
            if cert.ext_key_usage.contains(&requested) {
                continue;
            }
            *u = None;
            remaining -= 1;
            if remaining == 0 {
                return false;
            }
        }
    }
    true
}

fn expired_text(
    c: &Certificate,
    now: (i64, u32),
    offset: Option<i32>,
) -> std::result::Result<Option<String>, VErr> {
    let (secs, nanos) = now;
    let before = secs < c.not_before;
    let after = secs > c.not_after || (secs == c.not_after && nanos > 0);
    if !before && !after {
        return Ok(None);
    }
    let off = match offset {
        Some(o) => o,
        None => local_offset(secs)?,
    };
    let now_s = rfc3339(secs, off);
    let detail = if before {
        format!(
            "current time {now_s} is before {}",
            rfc3339(c.not_before, 0)
        )
    } else {
        format!("current time {now_s} is after {}", rfc3339(c.not_after, 0))
    };
    Ok(Some(format!(
        "x509: certificate has expired or is not yet valid: {detail}"
    )))
}

/// `isValid`.
fn is_valid(
    c: &Certificate,
    cert_type: CertType,
    current_chain: &[Arc<Certificate>],
    ctx: &Ctx<'_>,
) -> std::result::Result<(), VErr> {
    if c.unhandled_critical_extensions {
        return Err(VErr::Go("x509: unhandled critical extension".into()));
    }
    if let Some(child) = current_chain.last()
        && child.raw_issuer != c.raw_subject
    {
        return Err(VErr::Go(
            "x509: issuer name does not match subject from issuing certificate".into(),
        ));
    }
    if let Some(t) = expired_text(c, ctx.now, ctx.offset)? {
        return Err(VErr::Go(t));
    }
    if cert_type == CertType::Intermediate && (!c.basic_constraints_valid || !c.is_ca) {
        return Err(VErr::Go(
            "x509: certificate is not authorized to sign other certificates".into(),
        ));
    }
    if c.basic_constraints_valid && c.max_path_len >= 0 {
        let num_intermediates = current_chain.len() as i64 - 1;
        if num_intermediates > c.max_path_len {
            return Err(VErr::Go(
                "x509: too many intermediates for path length constraint".into(),
            ));
        }
    }
    Ok(())
}

/// `alreadyInChain`.
fn already_in_chain(candidate: &Certificate, chain: &[Arc<Certificate>]) -> bool {
    for cert in chain {
        if candidate.raw_subject != cert.raw_subject || candidate.raw_spki != cert.raw_spki {
            continue;
        }
        match (&candidate.san_ext, &cert.san_ext) {
            (None, None) => return true,
            (Some(a), Some(b)) => {
                if a == b {
                    return true;
                }
            }
            _ => return false,
        }
    }
    false
}

/// `buildChains`.
fn build_chains(
    c: &Arc<Certificate>,
    current_chain: &[Arc<Certificate>],
    sig_checks: &mut usize,
    ctx: &Ctx<'_>,
) -> std::result::Result<Vec<Vec<Arc<Certificate>>>, VErr> {
    let mut hint: Option<(String, Arc<Certificate>)> = None;
    let mut chains: Vec<Vec<Arc<Certificate>>> = Vec::new();
    let mut err: Option<VErr> = None;
    let groups = [
        (CertType::Root, ctx.roots.find_potential_parents(c)),
        (
            CertType::Intermediate,
            ctx.intermediates.find_potential_parents(c),
        ),
    ];
    'candidates: for (cert_type, potentials) in groups {
        for candidate in potentials {
            *sig_checks += 1;
            if *sig_checks > MAX_CHAIN_SIGNATURE_CHECKS {
                err = Some(VErr::Go(SIGNATURE_LIMIT.into()));
                break 'candidates;
            }
            if candidate.public_key_algorithm == PublicKeyAlgorithm::Unknown
                || already_in_chain(&candidate, current_chain)
            {
                continue;
            }
            if let Err(e) = check_signature_from(c, &candidate)? {
                if hint.is_none() {
                    hint = Some((e, candidate.clone()));
                }
                continue;
            }
            match is_valid(&candidate, cert_type, current_chain, ctx) {
                Ok(()) => {}
                Err(VErr::Go(e)) => {
                    // Go assigns the outer `err` here, and keeps it.
                    err = Some(VErr::Go(e.clone()));
                    if hint.is_none() {
                        hint = Some((e, candidate.clone()));
                    }
                    continue;
                }
                Err(u) => return Err(u),
            }
            let mut next = current_chain.to_vec();
            next.push(candidate.clone());
            match cert_type {
                CertType::Root => {
                    // Go: err = candidate.cert.isValid(...) assigned nil above.
                    err = None;
                    chains.push(next);
                }
                CertType::Intermediate => match build_chains(&candidate, &next, sig_checks, ctx) {
                    Ok(child) => {
                        err = None;
                        chains.extend(child);
                    }
                    Err(VErr::Unsupported(s)) => return Err(VErr::Unsupported(s)),
                    Err(VErr::Go(e)) => {
                        let limit = e == SIGNATURE_LIMIT;
                        err = Some(VErr::Go(e));
                        if limit {
                            break 'candidates;
                        }
                    }
                },
                CertType::Leaf => {}
            }
        }
    }
    if !chains.is_empty() {
        return Ok(chains);
    }
    if let Some(e) = err {
        return Err(e);
    }
    let mut s = "x509: certificate signed by unknown authority".to_string();
    if let Some((e, hc)) = hint {
        let mut name = hc.subject_common_name.clone();
        if name.is_empty() {
            name = match hc.subject_organization.first() {
                Some(o) => o.clone(),
                None => format!("serial:{}", hc.serial_string()),
            };
        }
        s.push_str(&format!(
            " (possibly because of {} while trying to verify candidate authority certificate {})",
            go_quote(&e)?,
            go_quote(&name)?
        ));
    }
    Err(VErr::Go(s))
}

/// `strconv.Quote` (Go's printability tables).
fn go_quote(s: &str) -> std::result::Result<String, VErr> {
    Ok(gojson::quote::quote_str(s))
}

enum SigHash {
    Ok,
    Insecure(&'static str),
    Unknown,
}

/// The key algorithm and hash class of a signatureAlgorithm (AlgorithmIdentifier content),
/// as Go's `signatureAlgorithmDetails`.
fn signature_algorithm(alg: &[u8]) -> (PublicKeyAlgorithm, SigHash) {
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
    const ECDSA_SHA2: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03];
    const ECDSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
    const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    const MLDSA: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
    let oid = match alg {
        [0x06, len, rest @ ..] => rest.get(..usize::from(*len)).unwrap_or_default(),
        _ => &[],
    };
    if let Some(last) = oid.strip_prefix(RSA) {
        return match last {
            [11] | [12] | [13] | [10] => (PublicKeyAlgorithm::Rsa, SigHash::Ok),
            [5] => (PublicKeyAlgorithm::Rsa, SigHash::Insecure("SHA1-RSA")),
            [4] => (PublicKeyAlgorithm::Rsa, SigHash::Insecure("MD5-RSA")),
            _ => (PublicKeyAlgorithm::Unknown, SigHash::Unknown),
        };
    }
    if let Some(last) = oid.strip_prefix(ECDSA_SHA2) {
        return match last {
            [2] | [3] | [4] => (PublicKeyAlgorithm::Ecdsa, SigHash::Ok),
            _ => (PublicKeyAlgorithm::Unknown, SigHash::Unknown),
        };
    }
    if oid == ECDSA_SHA1 {
        return (PublicKeyAlgorithm::Ecdsa, SigHash::Insecure("ECDSA-SHA1"));
    }
    if oid == ED25519 {
        return (PublicKeyAlgorithm::Ed25519, SigHash::Ok);
    }
    // ML-DSA-44/65/87 (Go 1.27): the parameters must be absent.
    if let Some([0x11..=0x13]) = oid.strip_prefix(MLDSA)
        && alg.len() == oid.len() + 2
    {
        return (PublicKeyAlgorithm::MlDsa, SigHash::Ok);
    }
    (PublicKeyAlgorithm::Unknown, SigHash::Unknown)
}

/// RSA PKCS#1 v1.5 signature OIDs (1.2.840.113549.1.1.{11,12,13}), whose NULL parameters
/// Go accepts absent.
const RSA_PKCS1_SIG_OIDS: &[u8] = &[11, 12, 13];

/// [`check_signature_from`] with the crate's error type.
#[cfg(windows)]
pub(crate) fn check_signature_from_text(
    c: &Certificate,
    parent: &Certificate,
) -> Result<std::result::Result<(), String>> {
    check_signature_from(c, parent).map_err(Error::from)
}

/// `c.CheckSignatureFrom(parent)`: `Ok(Ok(()))` valid, `Ok(Err(go text))` invalid,
/// `Err` an error passed on from the signature check.
fn check_signature_from(
    c: &Certificate,
    parent: &Certificate,
) -> std::result::Result<std::result::Result<(), String>, VErr> {
    const CONSTRAINT: &str =
        "x509: invalid signature: parent certificate cannot sign this kind of certificate";
    if parent.version == 3 && !parent.basic_constraints_valid
        || parent.basic_constraints_valid && !parent.is_ca
    {
        return Ok(Err(CONSTRAINT.into()));
    }
    // KeyUsageCertSign is bit 5.
    if parent.key_usage != 0 && parent.key_usage & (1 << 5) == 0 {
        return Ok(Err(CONSTRAINT.into()));
    }
    if parent.public_key_algorithm == PublicKeyAlgorithm::Unknown {
        return Ok(Err(
            "x509: cannot verify signature: algorithm unimplemented".into(),
        ));
    }
    // checkSignature: the algorithm's hash, then the key type, then the signature.
    let (sig_key, sig_name) = signature_algorithm(&c.signature_alg);
    match sig_name {
        SigHash::Unknown => {
            return Ok(Err(
                "x509: cannot verify signature: algorithm unimplemented".into(),
            ));
        }
        SigHash::Insecure(name) => {
            return Ok(Err(format!(
                "x509: cannot verify signature: insecure algorithm {name}"
            )));
        }
        SigHash::Ok => {}
    }
    let (have, type_name) = match parent.public_key_algorithm {
        PublicKeyAlgorithm::Rsa => (PublicKeyAlgorithm::Rsa, "*rsa.PublicKey"),
        PublicKeyAlgorithm::Ecdsa => (PublicKeyAlgorithm::Ecdsa, "*ecdsa.PublicKey"),
        PublicKeyAlgorithm::Ed25519 => (PublicKeyAlgorithm::Ed25519, "ed25519.PublicKey"),
        PublicKeyAlgorithm::Dsa => (PublicKeyAlgorithm::Dsa, "*dsa.PublicKey"),
        PublicKeyAlgorithm::X25519 => (PublicKeyAlgorithm::X25519, "*ecdh.PublicKey"),
        PublicKeyAlgorithm::MlDsa => (PublicKeyAlgorithm::MlDsa, "*mldsa.PublicKey"),
        // Checked above (Go: algorithm unimplemented).
        PublicKeyAlgorithm::Unknown => {
            return Ok(Err(
                "x509: cannot verify signature: algorithm unimplemented".into(),
            ));
        }
    };
    if matches!(have, PublicKeyAlgorithm::Dsa | PublicKeyAlgorithm::X25519) {
        // Go: "x509: cannot verify signature: algorithm unimplemented" for these.
        return Ok(Err(
            "x509: cannot verify signature: algorithm unimplemented".into(),
        ));
    }
    if have != sig_key {
        let want = match sig_key {
            PublicKeyAlgorithm::Rsa => "RSA",
            PublicKeyAlgorithm::Ecdsa => "ECDSA",
            PublicKeyAlgorithm::Ed25519 => "Ed25519",
            PublicKeyAlgorithm::Dsa => "DSA",
            // ML-DSA signature algorithms (Go's `pubKeyAlgo` ML-DSA).
            _ => "ML-DSA",
        };
        return Ok(Err(format!(
            "x509: signature algorithm specifies an {want} public key, but have public key of type {type_name}"
        )));
    }
    let mut sig_alg = c.signature_alg.clone();
    // 06 09 2a864886f70d01010b (sha256WithRSAEncryption) without parameters.
    if sig_alg.len() == 11
        && sig_alg.get(..10) == Some(&[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01])
        && sig_alg
            .get(10)
            .is_some_and(|b| RSA_PKCS1_SIG_OIDS.contains(b))
    {
        sig_alg.extend_from_slice(&[0x05, 0x00]);
    }
    let algs = rustls_rustcrypto::provider().signature_verification_algorithms;
    let alg: Option<&&dyn SignatureVerificationAlgorithm> = algs.all.iter().find(|a| {
        AsRef::<[u8]>::as_ref(&a.public_key_alg_id()) == parent.spki_alg.as_slice()
            && AsRef::<[u8]>::as_ref(&a.signature_alg_id()) == sig_alg.as_slice()
    });
    let Some(alg) = alg else {
        // Pairs the rustls provider does not list (RSA-PSS with NULL hash parameters,
        // P-224, SHA-1 or mixed curve/hash ECDSA, ...): Go's `checkSignature` as ported for
        // OCSP.
        let algo = crate::ocsp::certificate_signature_algorithm(c).map_err(VErr::from)?;
        return Ok(
            match crate::ocsp::check_signature(parent, algo, &c.raw_tbs, &c.signature) {
                Ok(()) => Ok(()),
                Err(crate::Error::Go(t)) => Err(t),
                Err(e) => return Err(VErr::from(e)),
            },
        );
    };
    match alg.verify_signature(&parent.public_key, &c.raw_tbs, &c.signature) {
        Ok(()) => Ok(Ok(())),
        Err(_) => Ok(Err(match parent.public_key_algorithm {
            PublicKeyAlgorithm::Rsa => "crypto/rsa: verification error".into(),
            PublicKeyAlgorithm::Ecdsa => "x509: ECDSA verification failure".into(),
            PublicKeyAlgorithm::Ed25519 => "x509: Ed25519 verification failure".into(),
            _ => "x509: cannot verify signature: algorithm unimplemented".into(),
        })),
    }
}

fn to_lower_ascii(s: &str) -> String {
    s.bytes()
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect::<String>()
}

fn valid_hostname(host: &str, is_pattern: bool) -> bool {
    let host = if is_pattern {
        host
    } else {
        host.strip_suffix('.').unwrap_or(host)
    };
    if host.is_empty() || host == "*" {
        return false;
    }
    for (i, part) in host.split('.').enumerate() {
        if part.is_empty() {
            return false;
        }
        if is_pattern && i == 0 && part == "*" {
            continue;
        }
        for (j, c) in part.chars().enumerate() {
            if c.is_ascii_alphanumeric() || (c == '-' && j != 0) || c == '_' {
                continue;
            }
            return false;
        }
    }
    true
}

fn match_exactly(a: &str, b: &str) -> bool {
    if a.is_empty() || a == "." || b.is_empty() || b == "." {
        return false;
    }
    to_lower_ascii(a) == to_lower_ascii(b)
}

fn split_hostname(host: &str) -> Vec<String> {
    let h = to_lower_ascii(host.strip_suffix('.').unwrap_or(host));
    h.split('.').map(str::to_string).collect()
}

fn match_hostnames(pattern: &str, host_parts: &[String]) -> bool {
    let pattern = to_lower_ascii(pattern);
    if pattern.is_empty() || host_parts.is_empty() {
        return false;
    }
    let parts: Vec<&str> = pattern.split('.').collect();
    if parts.len() != host_parts.len() {
        return false;
    }
    for (i, p) in parts.iter().enumerate() {
        if i == 0 && *p == "*" {
            continue;
        }
        if host_parts.get(i).map(String::as_str) != Some(*p) {
            return false;
        }
    }
    true
}

/// `Certificate.VerifyHostname(h)` with `HostnameError`'s text.
pub fn verify_hostname(c: &Certificate, h: &str) -> Result<()> {
    let candidate_ip = if h.len() >= 3 && h.starts_with('[') && h.ends_with(']') {
        h.get(1..h.len() - 1).unwrap_or_default()
    } else {
        h
    };
    // Go 1.27 parses with `netip.ParseAddr` (scoped IPv6 addresses allowed) and compares
    // the address without its zone.
    if let Some((ip, _)) = gonet::ip::parse_addr(candidate_ip) {
        if c.ip_addresses.iter().any(|a| a.to16() == ip.to16()) {
            return Ok(());
        }
        return Err(Error::Go(hostname_error(c, &ip.go_string())));
    }
    let candidate = to_lower_ascii(h);
    let valid_candidate = valid_hostname(&candidate, false);
    let host_parts = split_hostname(&candidate);
    for m in &c.dns_names {
        if valid_candidate && valid_hostname(m, true) {
            if match_hostnames(m, &host_parts) {
                return Ok(());
            }
        } else if match_exactly(m, &candidate) {
            return Ok(());
        }
    }
    Err(Error::Go(hostname_error(c, h)))
}

/// `HostnameError.Error()`.
pub(crate) fn hostname_error(c: &Certificate, host: &str) -> String {
    const MAX: usize = 100;
    if !c.has_san_extension() && match_hostnames(&c.subject_common_name, &split_hostname(host)) {
        return "x509: certificate relies on legacy Common Name field, use SANs instead".into();
    }
    let valid = if gonet::ip::parse_addr(host).is_some_and(|(_, z)| z.is_empty()) {
        if c.ip_addresses.is_empty() {
            return format!(
                "x509: cannot validate certificate for {host} because it doesn't contain any IP SANs"
            );
        }
        if c.ip_addresses.len() >= MAX {
            return format!(
                "x509: certificate is valid for {} IP SANs, but none matched {host}",
                c.ip_addresses.len()
            );
        }
        c.ip_addresses
            .iter()
            .map(|i| i.go_string())
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        if c.dns_names.len() >= MAX {
            return format!(
                "x509: certificate is valid for {} names, but none matched {host}",
                c.dns_names.len()
            );
        }
        c.dns_names.join(", ")
    };
    if valid.is_empty() {
        return format!("x509: certificate is not valid for any names, but wanted to match {host}");
    }
    format!("x509: certificate is valid for {valid}, not {host}")
}
