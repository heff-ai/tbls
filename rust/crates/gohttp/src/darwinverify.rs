//! Go's `(*Certificate).systemVerify` on macOS (`crypto/x509/root_darwin.go`): with no roots,
//! or roots from `SystemCertPool()`, Go asks Security.framework to build and evaluate the chain
//! (`SecTrustCreateWithCertificates` over the leaf and the intermediates with an SSL policy for
//! the DNS name, `SecTrustSetVerifyDate` when a time is set, `SecTrustEvaluateWithError`), so
//! roots and distrust settings that exist only in the keychains (MDM or administrator trust
//! settings) apply exactly as for other macOS programs. Outcomes map to Go's errors:
//!
//! - `errSecCertificateExpired`: `x509: certificate has expired or is not yet valid: <the
//!   framework's description>`;
//! - `errSecHostNameMismatch`: Go's `HostnameError`;
//! - `errSecNotTrusted`: `x509: certificate signed by unknown authority`;
//! - any other code: `x509: <the framework's description>`.
//!
//! On success the evaluated chain (leaf first), then Go's own host name check and its key
//! usage check (`ExtKeyUsageServerAuth` by default).
//!
//! `unsafe` is confined to this module (Security/CoreFoundation calls with Go's arguments).
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::Arc;

use core_foundation_sys::array::{CFArrayAppendValue, CFArrayCreateMutable, kCFTypeArrayCallBacks};
use core_foundation_sys::base::{CFIndex, CFRelease, CFTypeRef, kCFAllocatorDefault};
use core_foundation_sys::data::{CFDataCreate, CFDataGetBytePtr, CFDataGetLength};
use core_foundation_sys::date::CFDateCreate;
use core_foundation_sys::error::{CFErrorCopyDescription, CFErrorGetCode, CFErrorRef};
use core_foundation_sys::string::{
    CFStringCreateWithBytes, CFStringGetBytes, CFStringGetLength, CFStringRef,
    kCFStringEncodingUTF8,
};
use security_framework_sys::certificate::{SecCertificateCopyData, SecCertificateCreateWithData};
use security_framework_sys::policy::SecPolicyCreateSSL;
use security_framework_sys::trust::{
    SecTrustCreateWithCertificates, SecTrustEvaluateWithError, SecTrustGetCertificateCount,
    SecTrustRef, SecTrustSetVerifyDate,
};

use crate::x509::{Certificate, ExtKeyUsage, parse_certificate};
use crate::{Error, Result};

const ERR_SEC_CERTIFICATE_EXPIRED: CFIndex = -67818;
const ERR_SEC_HOST_NAME_MISMATCH: CFIndex = -67602;
const ERR_SEC_NOT_TRUSTED: CFIndex = -67843;

/// A CoreFoundation object released on drop.
struct Owned(CFTypeRef);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: an object this module created or copied (one reference).
            unsafe { CFRelease(self.0) };
        }
    }
}

/// `macOS.OSStatus` text of a failed call.
fn os_status(call: &str, status: i32) -> Error {
    Error::Go(format!("{call} error: {status}"))
}

/// `SecCertificateCreateWithData(der)`.
fn sec_certificate(der: &[u8]) -> Option<Owned> {
    let len = CFIndex::try_from(der.len()).ok()?;
    // SAFETY: `der` is valid for `len` bytes; CFDataCreate copies it.
    let data = Owned(unsafe { CFDataCreate(kCFAllocatorDefault, der.as_ptr(), len) }.cast());
    if data.0.is_null() {
        return None;
    }
    // SAFETY: a valid CFData.
    let cert = unsafe { SecCertificateCreateWithData(kCFAllocatorDefault, data.0.cast()) };
    (!cert.is_null()).then(|| Owned(cert.cast()))
}

/// `CFStringToString` (UTF-8).
fn cf_string(s: CFStringRef) -> String {
    if s.is_null() {
        return String::new();
    }
    // SAFETY: a valid CFString.
    let n = unsafe { CFStringGetLength(s) };
    let mut used: CFIndex = 0;
    // SAFETY: a length query (null buffer).
    unsafe {
        CFStringGetBytes(
            s,
            core_foundation_sys::base::CFRange {
                location: 0,
                length: n,
            },
            kCFStringEncodingUTF8,
            0,
            0,
            std::ptr::null_mut(),
            0,
            &mut used,
        );
    }
    let mut buf = vec![0u8; usize::try_from(used).unwrap_or(0)];
    // SAFETY: `buf` holds `used` bytes.
    unsafe {
        CFStringGetBytes(
            s,
            core_foundation_sys::base::CFRange {
                location: 0,
                length: n,
            },
            kCFStringEncodingUTF8,
            0,
            0,
            buf.as_mut_ptr(),
            used,
            &mut used,
        );
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// `SecCertificateCopyData` + `ParseCertificate`.
fn export_certificate(cert: *const c_void) -> Result<Certificate> {
    // SAFETY: a certificate owned by the trust object.
    let data = Owned(unsafe { SecCertificateCopyData(cert.cast_mut().cast()) }.cast());
    if data.0.is_null() {
        return Err(os_status("SecCertificateCopyData", 0));
    }
    // SAFETY: a valid CFData.
    let (p, n) = unsafe {
        (
            CFDataGetBytePtr(data.0.cast()),
            CFDataGetLength(data.0.cast()),
        )
    };
    // SAFETY: CFData's bytes, valid while `data` lives.
    let der = unsafe { std::slice::from_raw_parts(p, usize::try_from(n).unwrap_or(0)) }.to_vec();
    parse_certificate(&der)
}

#[allow(deprecated)]
fn certificate_at(trust: SecTrustRef, i: CFIndex) -> *const c_void {
    // SAFETY: a valid trust object and an index below its count (Go calls the same).
    unsafe { security_framework_sys::trust::SecTrustGetCertificateAtIndex(trust, i) }.cast()
}

/// `(*Certificate).systemVerify(opts)`.
pub(crate) fn system_verify(
    c: &Certificate,
    intermediates: &[Arc<Certificate>],
    dns_name: &str,
    key_usages: &[ExtKeyUsage],
    current_time: Option<(i64, u32)>,
) -> Result<Vec<Vec<Arc<Certificate>>>> {
    // SAFETY: CFArrayCreateMutable with the CFType callbacks (retains its values).
    let certs = Owned(
        unsafe { CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks) }.cast(),
    );
    let leaf =
        sec_certificate(&c.raw).ok_or_else(|| Error::Go("invalid leaf certificate".into()))?;
    // SAFETY: valid array and value (retained by the array).
    unsafe { CFArrayAppendValue(certs.0.cast_mut().cast(), leaf.0) };
    let mut held = vec![leaf];
    for ic in intermediates {
        let sc =
            sec_certificate(&ic.raw).ok_or_else(|| os_status("SecCertificateCreateWithData", 0))?;
        // SAFETY: as above.
        unsafe { CFArrayAppendValue(certs.0.cast_mut().cast(), sc.0) };
        held.push(sc);
    }
    // SAFETY: as above.
    let policies = Owned(
        unsafe { CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks) }.cast(),
    );
    let host = if dns_name.is_empty() {
        None
    } else {
        // SAFETY: `dns_name` is valid UTF-8 for its length.
        let s = unsafe {
            CFStringCreateWithBytes(
                kCFAllocatorDefault,
                dns_name.as_ptr(),
                CFIndex::try_from(dns_name.len()).unwrap_or(0),
                kCFStringEncodingUTF8,
                0,
            )
        };
        Some(Owned(s.cast()))
    };
    // SAFETY: a null or valid host name string.
    let policy =
        unsafe { SecPolicyCreateSSL(1, host.as_ref().map_or(std::ptr::null(), |h| h.0.cast())) };
    if policy.is_null() {
        return Err(os_status("SecPolicyCreateSSL", 0));
    }
    let policy = Owned(policy.cast());
    // SAFETY: valid array and value.
    unsafe { CFArrayAppendValue(policies.0.cast_mut().cast(), policy.0) };
    let mut trust: SecTrustRef = std::ptr::null_mut();
    // SAFETY: valid arrays and output pointer.
    let st = unsafe { SecTrustCreateWithCertificates(certs.0, policies.0, &mut trust) };
    if st != 0 {
        return Err(os_status("SecTrustCreateWithCertificates", st));
    }
    let trust_owned = Owned(trust.cast());
    if let Some((secs, nanos)) = current_time {
        // TimeToCFDateRef: seconds since 2001-01-01 UTC.
        let abs = (secs - 978_307_200) as f64 + f64::from(nanos) / 1e9;
        // SAFETY: CFDateCreate with a finite time.
        let date = Owned(unsafe { CFDateCreate(kCFAllocatorDefault, abs) }.cast());
        // SAFETY: valid trust and date.
        let st = unsafe { SecTrustSetVerifyDate(trust, date.0.cast()) };
        if st != 0 {
            return Err(os_status("SecTrustSetVerifyDate", st));
        }
    }
    let mut err: CFErrorRef = std::ptr::null_mut();
    // SAFETY: valid trust and output pointer.
    let ok = unsafe { SecTrustEvaluateWithError(trust, &mut err) };
    if !ok {
        let e = Owned(err.cast());
        let (code, desc) = if e.0.is_null() {
            (0, String::new())
        } else {
            // SAFETY: a valid CFError.
            let d = Owned(unsafe { CFErrorCopyDescription(err) }.cast());
            // SAFETY: as above.
            (unsafe { CFErrorGetCode(err) }, cf_string(d.0.cast()))
        };
        return Err(Error::Go(match code {
            ERR_SEC_CERTIFICATE_EXPIRED => {
                format!("x509: certificate has expired or is not yet valid: {desc}")
            }
            ERR_SEC_HOST_NAME_MISMATCH => crate::verify::hostname_error(c, dns_name),
            ERR_SEC_NOT_TRUSTED => "x509: certificate signed by unknown authority".into(),
            _ => format!("x509: {desc}"),
        }));
    }
    let mut chain: Vec<Arc<Certificate>> = Vec::new();
    // SAFETY: a valid, evaluated trust object.
    let n = unsafe { SecTrustGetCertificateCount(trust) };
    for i in 0..n {
        let cr = certificate_at(trust, i);
        if cr.is_null() {
            return Err(os_status("SecTrustGetCertificateAtIndex", 0));
        }
        chain.push(Arc::new(export_certificate(cr)?));
    }
    drop(trust_owned);
    drop(held);
    let Some(first) = chain.first() else {
        return Err(Error::Go(
            "x509: macos certificate verification internal error".into(),
        ));
    };
    // `containsDistrustedSPKIHash(chain[0])`: CertificateInvalidError{NoValidChains, ""}.
    if crate::verify::contains_distrusted_spki_hash(&chain) {
        return Err(Error::Go("x509: no valid chains built".into()));
    }
    if !dns_name.is_empty() {
        crate::verify::verify_hostname(first, dns_name)?;
    }
    let usages: Vec<ExtKeyUsage> = if key_usages.is_empty() {
        vec![ExtKeyUsage::ServerAuth]
    } else {
        key_usages.to_vec()
    };
    if usages.contains(&ExtKeyUsage::Any) {
        return Ok(vec![chain]);
    }
    if !crate::verify::check_chain_for_key_usage(&chain, &usages) {
        return Err(Error::Go(
            "x509: certificate specifies an incompatible key usage".into(),
        ));
    }
    Ok(vec![chain])
}
