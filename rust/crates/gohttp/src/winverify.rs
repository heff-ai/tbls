//! Go's `(*Certificate).systemVerify` on windows (`crypto/x509/root_windows.go`): with no
//! roots, or roots from `SystemCertPool()`, Go asks CryptoAPI to build and check the chain
//! (`CertGetCertificateChain` over an in-memory store holding the leaf and the
//! intermediates, then `CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL)` when a DNS
//! name is set) instead of its own algorithm, and maps the outcome to its errors:
//!
//! - chain trust status `CERT_TRUST_IS_NOT_TIME_VALID`: `x509: certificate has expired or is
//!   not yet valid: ` (empty detail), `CERT_TRUST_IS_NOT_VALID_FOR_USAGE`: `x509: certificate
//!   specifies an incompatible key usage`, any other status: `x509: certificate signed by
//!   unknown authority`;
//! - SSL policy `CERT_E_EXPIRED`: the expiry text, `CERT_E_CN_NO_MATCH`: Go's
//!   `HostnameError`, anything else: unknown authority;
//! - the highest-quality chain and the lower-quality ones that pass, without chains through
//!   Go's distrusted SPKI hashes; ECDSA signatures re-checked (CVE-2020-0601);
//! - nothing left: the top chain's error, or `x509: no valid chains built`.
//!
//! `unsafe` is confined to this module (CryptoAPI calls with Go's arguments).
#![allow(unsafe_code)]

use std::sync::Arc;

use windows_sys::Win32::Foundation::{CERT_E_CN_NO_MATCH, CERT_E_EXPIRED, FILETIME};
use windows_sys::Win32::Security::Cryptography::{
    AUTHTYPE_SERVER, CERT_CHAIN_CONTEXT, CERT_CHAIN_PARA, CERT_CHAIN_POLICY_PARA,
    CERT_CHAIN_POLICY_SSL, CERT_CHAIN_POLICY_STATUS, CERT_CONTEXT, CERT_STORE_ADD_ALWAYS,
    CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG, CERT_STORE_PROV_MEMORY,
    CERT_TRUST_IS_NOT_TIME_VALID, CERT_TRUST_IS_NOT_VALID_FOR_USAGE,
    CertAddCertificateContextToStore, CertCloseStore, CertCreateCertificateContext,
    CertFreeCertificateChain, CertFreeCertificateContext, CertGetCertificateChain, CertOpenStore,
    CertVerifyCertificateChainPolicy, HTTPSPolicyCallbackData, PKCS_7_ASN_ENCODING,
    USAGE_MATCH_TYPE_AND, USAGE_MATCH_TYPE_OR, X509_ASN_ENCODING,
};

use crate::x509::{Certificate, ExtKeyUsage, PublicKeyAlgorithm, parse_certificate};
use crate::{Error, Result};

const EXPIRED: &str = "x509: certificate has expired or is not yet valid: ";
const UNKNOWN_AUTHORITY: &str = "x509: certificate signed by unknown authority";
const INCOMPATIBLE_USAGE: &str = "x509: certificate specifies an incompatible key usage";

/// Go's `windowsExtKeyUsageOIDs`: the dotted OIDs, NUL-terminated.
fn eku_oid(u: ExtKeyUsage) -> Option<&'static [u8]> {
    Some(match u {
        ExtKeyUsage::Any => return None,
        ExtKeyUsage::ServerAuth => b"1.3.6.1.5.5.7.3.1\0",
        ExtKeyUsage::ClientAuth => b"1.3.6.1.5.5.7.3.2\0",
        ExtKeyUsage::CodeSigning => b"1.3.6.1.5.5.7.3.3\0",
        ExtKeyUsage::EmailProtection => b"1.3.6.1.5.5.7.3.4\0",
        ExtKeyUsage::IpsecEndSystem => b"1.3.6.1.5.5.7.3.5\0",
        ExtKeyUsage::IpsecTunnel => b"1.3.6.1.5.5.7.3.6\0",
        ExtKeyUsage::IpsecUser => b"1.3.6.1.5.5.7.3.7\0",
        ExtKeyUsage::TimeStamping => b"1.3.6.1.5.5.7.3.8\0",
        ExtKeyUsage::OcspSigning => b"1.3.6.1.5.5.7.3.9\0",
        ExtKeyUsage::MicrosoftServerGatedCrypto => b"1.3.6.1.4.1.311.10.3.3\0",
        ExtKeyUsage::NetscapeServerGatedCrypto => b"2.16.840.1.113730.4.1\0",
        ExtKeyUsage::MicrosoftCommercialCodeSigning => b"1.3.6.1.4.1.311.2.1.22\0",
        ExtKeyUsage::MicrosoftKernelCodeSigning => b"1.3.6.1.4.1.311.61.1.1\0",
    })
}

/// Go's `distrustedSPKIHashes` (`verify.go`): SHA-256 of the SubjectPublicKeyInfo.
const DISTRUSTED_SPKI: &[&str] = &[
    "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
    "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
    "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
    "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
    "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
    "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
    "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
    "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
];

fn distrusted(chain: &[Arc<Certificate>]) -> bool {
    use sha2::Digest;
    chain.iter().any(|c| {
        let h = sha2::Sha256::digest(&c.raw_spki);
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        DISTRUSTED_SPKI.contains(&hex.as_str())
    })
}

/// A CERT_CONTEXT freed on drop.
struct Ctx(*const CERT_CONTEXT);
impl Drop for Ctx {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the context came from CryptoAPI and is freed once.
            unsafe { CertFreeCertificateContext(self.0) };
        }
    }
}

/// A chain context freed on drop.
struct Chain(*const CERT_CHAIN_CONTEXT);
impl Drop for Chain {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: as above.
            unsafe { CertFreeCertificateChain(self.0) };
        }
    }
}

/// The failed CryptoAPI call's `syscall.Errno` text (Go returns the error as it is).
fn last_error_text(call: &str) -> Error {
    let _ = call;
    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    Error::Go(gosys::errno::errno_text(i64::from(code)).unwrap_or_else(|| format!("errno {code}")))
}

fn create_context(der: &[u8]) -> Result<Ctx> {
    // SAFETY: `der` is valid for its length during the call; CryptoAPI copies it.
    let p = unsafe {
        CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
        )
    };
    if p.is_null() {
        return Err(last_error_text("CertCreateCertificateContext"));
    }
    Ok(Ctx(p))
}

/// `createStoreContext`: the leaf's context in a memory store with the intermediates.
fn create_store_context(leaf: &Certificate, intermediates: &[Arc<Certificate>]) -> Result<Ctx> {
    let leaf_ctx = create_context(&leaf.raw)?;
    // SAFETY: an in-memory store with Go's flags.
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_MEMORY,
            0,
            0,
            CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG,
            std::ptr::null(),
        )
    };
    if store.is_null() {
        return Err(last_error_text("CertOpenStore"));
    }
    struct Store(*mut core::ffi::c_void);
    impl Drop for Store {
        fn drop(&mut self) {
            // SAFETY: the store is open; CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG keeps it
            // alive while a context from it is.
            unsafe { CertCloseStore(self.0, 0) };
        }
    }
    let store = Store(store);
    let mut store_ctx: *mut CERT_CONTEXT = std::ptr::null_mut();
    // SAFETY: valid store and context; `store_ctx` receives the store's copy.
    if unsafe {
        CertAddCertificateContextToStore(store.0, leaf_ctx.0, CERT_STORE_ADD_ALWAYS, &mut store_ctx)
    } == 0
    {
        return Err(last_error_text("CertAddCertificateContextToStore"));
    }
    let store_ctx = Ctx(store_ctx);
    for i in intermediates {
        let ctx = create_context(&i.raw)?;
        // SAFETY: as above, without keeping the store's copy.
        if unsafe {
            CertAddCertificateContextToStore(
                store.0,
                ctx.0,
                CERT_STORE_ADD_ALWAYS,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(last_error_text("CertAddCertificateContextToStore"));
        }
    }
    Ok(store_ctx)
}

/// `extractSimpleChain` of the last simple chain.
fn extract_simple_chain(ctx: &CERT_CHAIN_CONTEXT) -> Result<Vec<Arc<Certificate>>> {
    if ctx.rgpChain.is_null() || ctx.cChain == 0 {
        return Err(Error::Go("x509: invalid simple chain".into()));
    }
    // SAFETY: CryptoAPI returned `cChain` simple chains, each with `cElement` elements.
    let chains = unsafe { std::slice::from_raw_parts(ctx.rgpChain, ctx.cChain as usize) };
    let Some(&last) = chains.last() else {
        return Err(Error::Go("x509: invalid simple chain".into()));
    };
    // SAFETY: as above.
    let last = unsafe { &*last };
    let mut out = Vec::new();
    if last.cElement == 0 || last.rgpElement.is_null() {
        return Ok(out);
    }
    // SAFETY: as above.
    let elems = unsafe { std::slice::from_raw_parts(last.rgpElement, last.cElement as usize) };
    for &e in elems {
        // SAFETY: each element holds a certificate context with its encoded bytes.
        let cert = unsafe { &*(*e).pCertContext };
        // SAFETY: `pbCertEncoded` holds `cbCertEncoded` bytes.
        let der =
            unsafe { std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize) };
        out.push(Arc::new(parse_certificate(der)?));
    }
    Ok(out)
}

/// `checkChainSSLServerPolicy`.
fn check_ssl_policy(c: &Certificate, ctx: *const CERT_CHAIN_CONTEXT, dns_name: &str) -> Result<()> {
    let name = dns_name.strip_suffix('.').unwrap_or(dns_name);
    if name.contains('\0') {
        return Err(Error::Go("invalid argument".into()));
    }
    let mut wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: an all-zero structure is valid; the fields are set below.
    let mut ssl: HTTPSPolicyCallbackData = unsafe { std::mem::zeroed() };
    ssl.Anonymous.cbSize = std::mem::size_of::<HTTPSPolicyCallbackData>() as u32;
    ssl.dwAuthType = AUTHTYPE_SERVER;
    ssl.pwszServerName = wide.as_mut_ptr();
    // SAFETY: as above.
    let mut para: CERT_CHAIN_POLICY_PARA = unsafe { std::mem::zeroed() };
    para.cbSize = std::mem::size_of::<CERT_CHAIN_POLICY_PARA>() as u32;
    para.pvExtraPolicyPara = (&mut ssl as *mut HTTPSPolicyCallbackData).cast();
    // SAFETY: as above.
    let mut status: CERT_CHAIN_POLICY_STATUS = unsafe { std::mem::zeroed() };
    status.cbSize = std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>() as u32;
    // SAFETY: every pointer is valid for the call; `wide` outlives it.
    if unsafe { CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, ctx, &para, &mut status) }
        == 0
    {
        return Err(last_error_text("CertVerifyCertificateChainPolicy"));
    }
    match status.dwError as i32 {
        0 => Ok(()),
        e if e == CERT_E_EXPIRED => Err(Error::Go(EXPIRED.into())),
        e if e == CERT_E_CN_NO_MATCH => Err(Error::Go(crate::verify::hostname_error(c, dns_name))),
        _ => Err(Error::Go(UNKNOWN_AUTHORITY.into())),
    }
}

/// `verifyChain`.
fn verify_chain(
    c: &Certificate,
    ctx: *const CERT_CHAIN_CONTEXT,
    dns_name: &str,
) -> Result<Vec<Arc<Certificate>>> {
    // SAFETY: `ctx` is a chain context CryptoAPI returned.
    let r = unsafe { &*ctx };
    match r.TrustStatus.dwErrorStatus {
        0 => {}
        CERT_TRUST_IS_NOT_TIME_VALID => return Err(Error::Go(EXPIRED.into())),
        CERT_TRUST_IS_NOT_VALID_FOR_USAGE => return Err(Error::Go(INCOMPATIBLE_USAGE.into())),
        _ => return Err(Error::Go(UNKNOWN_AUTHORITY.into())),
    }
    if !dns_name.is_empty() {
        check_ssl_policy(c, ctx, dns_name)?;
    }
    let chain = extract_simple_chain(r)?;
    if chain.is_empty() {
        return Err(Error::Go(
            "x509: internal error: system verifier returned an empty chain".into(),
        ));
    }
    for (child, parent) in chain.iter().zip(chain.iter().skip(1)) {
        if parent.public_key_algorithm != PublicKeyAlgorithm::Ecdsa {
            continue;
        }
        match crate::verify::check_signature_from_text(child, parent)? {
            Ok(()) => {}
            Err(t) => return Err(Error::Go(t)),
        }
    }
    Ok(chain)
}

/// `(*Certificate).systemVerify(opts)`.
pub(crate) fn system_verify(
    c: &Certificate,
    intermediates: &[Arc<Certificate>],
    dns_name: &str,
    key_usages: &[ExtKeyUsage],
    current_time: Option<(i64, u32)>,
) -> Result<Vec<Vec<Arc<Certificate>>>> {
    let store_ctx = create_store_context(c, intermediates)?;
    let usages: Vec<ExtKeyUsage> = if key_usages.is_empty() {
        vec![ExtKeyUsage::ServerAuth]
    } else {
        key_usages.to_vec()
    };
    let mut oids: Option<Vec<*mut u8>> = Some(Vec::new());
    for u in &usages {
        match eku_oid(*u) {
            None => {
                oids = None;
                break;
            }
            Some(o) => {
                if let Some(v) = oids.as_mut() {
                    v.push(o.as_ptr().cast_mut());
                }
            }
        }
    }
    // SAFETY: an all-zero CERT_CHAIN_PARA is valid; the fields are set below.
    let mut para: CERT_CHAIN_PARA = unsafe { std::mem::zeroed() };
    para.cbSize = std::mem::size_of::<CERT_CHAIN_PARA>() as u32;
    match oids.as_mut() {
        Some(v) if !v.is_empty() => {
            para.RequestedUsage.dwType = USAGE_MATCH_TYPE_OR;
            para.RequestedUsage.Usage.cUsageIdentifier = v.len() as u32;
            para.RequestedUsage.Usage.rgpszUsageIdentifier = v.as_mut_ptr();
        }
        _ => {
            para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
        }
    }
    let ft = current_time.map(|(secs, nanos)| {
        // syscall.NsecToFiletime: 100-ns intervals since 1601.
        let nsec = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
        let t = (nsec / 100 + 116_444_736_000_000_000) as u64;
        FILETIME {
            dwLowDateTime: t as u32,
            dwHighDateTime: (t >> 32) as u32,
        }
    });
    const CERT_CHAIN_RETURN_LOWER_QUALITY_CONTEXTS: u32 = 0x80;
    let mut top: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
    // SAFETY: valid context, store, parameters and output pointer; `oids` and `ft` outlive
    // the call.
    let ok = unsafe {
        CertGetCertificateChain(
            std::ptr::null_mut(),
            store_ctx.0,
            ft.as_ref()
                .map_or(std::ptr::null(), |f| f as *const FILETIME),
            (*store_ctx.0).hCertStore,
            &para,
            CERT_CHAIN_RETURN_LOWER_QUALITY_CONTEXTS,
            std::ptr::null(),
            &mut top,
        )
    };
    if ok == 0 {
        return Err(last_error_text("CertGetCertificateChain"));
    }
    let top = Chain(top);
    let mut chains = Vec::new();
    let top_result = verify_chain(c, top.0, dns_name);
    let top_err = match top_result {
        Ok(ch) => {
            chains.push(ch);
            None
        }
        Err(e) => Some(e),
    };
    // SAFETY: `top` is valid; the lower-quality contexts are owned by it.
    let t = unsafe { &*top.0 };
    if t.cLowerQualityChainContext > 0 && !t.rgpLowerQualityChainContext.is_null() {
        // SAFETY: as above.
        let lq = unsafe {
            std::slice::from_raw_parts(
                t.rgpLowerQualityChainContext,
                t.cLowerQualityChainContext as usize,
            )
        };
        for &ctx in lq {
            if let Ok(ch) = verify_chain(c, ctx, dns_name) {
                chains.push(ch);
            }
        }
    }
    chains.retain(|ch| !distrusted(ch));
    if chains.is_empty() {
        return Err(top_err.unwrap_or_else(|| Error::Go("x509: no valid chains built".into())));
    }
    Ok(chains)
}
