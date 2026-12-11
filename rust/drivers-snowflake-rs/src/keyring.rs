//! gosnowflake's credential cache on macOS and Windows (`secure_storage_manager_notlinux.go`:
//! `keyringSecureStorageManager` on 99designs/keyring v1.2.2 with
//! `ServiceName = WinCredPrefix = "snowflake_credential_cache"`), ADR-020 item 4.
//!
//! - macOS (the release binary is built with cgo, so keyring's `keychain` backend on
//!   99designs/go-keychain): a generic password item with service
//!   `snowflake_credential_cache` and account = the token key
//!   (`SnowflakeTokenCache.v2.<type>.<sha256>`, [`crate::credcache::Spec::build_key`]).
//!   `Set` adds it with `kSecAttrAccess` = `SecAccessCreate("", [])` (no application is
//!   trusted: macOS asks the user before any program, tbls included, reads it, exactly as for
//!   the Go binary's items); on `errSecDuplicateItem` it looks the item up and updates its
//!   data (`SecItemUpdate`). `Get` is `SecItemCopyMatching` (match limit one, attributes and
//!   data), `Remove` `SecItemDelete`.
//! - Windows (keyring's `wincred` backend on danieljoos/wincred): a generic credential
//!   `snowflake_credential_cache:snowflake_credential_cache:<key>` (`CredReadW`,
//!   `CredWriteW` with `CRED_PERSIST_LOCAL_MACHINE`, an empty comment and no user name,
//!   `CredDeleteW`).
//!
//! Every failure is a debug line in Go (not printed at tbls' `error` level) and leaves the
//! cache unused; a missing item reads as "". Tokens are only passed to the OS API: never
//! logged, printed or written elsewhere. The OS calls are behind [`Keyring`], so the logic
//! is tested on any platform with an in-memory keyring.

use crate::credcache::{Spec, Store};
use crate::errors::Result;

/// `keyringServiceName`.
pub const SERVICE: &str = "snowflake_credential_cache";

/// One keyring backend (`keyring.Keyring` as gosnowflake uses it).
pub trait Keyring {
    /// `ring.Get(key)`: the item's data, `None` when it does not exist or cannot be read.
    fn get(&self, key: &str) -> Option<Vec<u8>>;
    /// `ring.Set(keyring.Item{Key: key, Data: data})` (errors ignored, as Go logs them at
    /// debug level).
    fn set(&self, key: &str, data: &[u8]);
    /// `ring.Remove(key)` (errors ignored).
    fn remove(&self, key: &str);
}

/// `keyringSecureStorageManager` over a [`Keyring`].
pub struct KeyringStore<K: Keyring> {
    pub ring: K,
}

impl<K: Keyring> Store for KeyringStore<K> {
    fn get(&self, spec: &Spec) -> Result<String> {
        let Some(key) = spec.build_key()? else {
            return Ok(String::new());
        };
        match self.ring.get(&key) {
            None => Ok(String::new()),
            Some(d) => {
                // string(data): the item's bytes as a Go string (ADR-018).
                Ok(schema_rs::gostr::from_go_bytes(&d).into_owned())
            }
        }
    }

    fn set(&self, spec: &Spec, value: &str) -> Result<()> {
        if value.is_empty() {
            return Ok(());
        }
        let Some(key) = spec.build_key()? else {
            return Ok(());
        };
        self.ring.set(&key, value.as_bytes());
        Ok(())
    }

    fn delete(&self, spec: &Spec) -> Result<()> {
        let Some(key) = spec.build_key()? else {
            return Ok(());
        };
        self.ring.remove(&key);
        Ok(())
    }
}

/// The OS keyring of this platform (macOS Keychain Services, Windows Credential Manager).
#[cfg(any(target_os = "macos", windows))]
pub fn os_keyring() -> KeyringStore<OsKeyring> {
    KeyringStore { ring: OsKeyring }
}

/// The platform keyring.
#[cfg(any(target_os = "macos", windows))]
pub struct OsKeyring;

#[cfg(target_os = "macos")]
mod macos {
    #![allow(unsafe_code)]
    use core_foundation::array::CFArray;
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::{CFDictionary, CFMutableDictionary};
    use core_foundation::string::{CFString, CFStringRef};
    use core_foundation_sys::array::CFArrayRef;
    use core_foundation_sys::base::{CFRelease, CFTypeRef, OSStatus};
    use security_framework_sys::base::{SecAccessRef, errSecDuplicateItem};
    use security_framework_sys::item::{
        kSecAttrAccount, kSecAttrService, kSecClass, kSecClassGenericPassword, kSecMatchLimit,
        kSecReturnAttributes, kSecReturnData, kSecValueData,
    };
    use security_framework_sys::keychain_item::{
        SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate,
    };

    // Security.framework (linked by security-framework-sys): the legacy access object
    // go-keychain attaches to new items, and the match-limit value it queries with.
    unsafe extern "C" {
        static kSecAttrAccess: CFStringRef;
        static kSecMatchLimitOne: CFStringRef;
        fn SecAccessCreate(
            descriptor: CFStringRef,
            trustedlist: CFArrayRef,
            access_ref: *mut SecAccessRef,
        ) -> OSStatus;
    }

    fn key(k: CFStringRef) -> CFString {
        // SAFETY: the Security.framework constants are valid CFStrings for the process.
        unsafe { CFString::wrap_under_get_rule(k) }
    }

    /// class, service and account (`gokeychain.NewItem` + `SetSecClass`, `SetService`,
    /// `SetAccount`).
    fn base(account: &str) -> CFMutableDictionary<CFType, CFType> {
        let mut d = CFMutableDictionary::new();
        d.set(
            key(unsafe { kSecClass }).as_CFType(),
            key(unsafe { kSecClassGenericPassword }).as_CFType(),
        );
        d.set(
            key(unsafe { kSecAttrService }).as_CFType(),
            CFString::new(super::SERVICE).as_CFType(),
        );
        d.set(
            key(unsafe { kSecAttrAccount }).as_CFType(),
            CFString::new(account).as_CFType(),
        );
        d
    }

    fn match_one(d: &mut CFMutableDictionary<CFType, CFType>) {
        d.set(
            key(unsafe { kSecMatchLimit }).as_CFType(),
            key(unsafe { kSecMatchLimitOne }).as_CFType(),
        );
    }

    pub(super) fn get(account: &str) -> Option<Vec<u8>> {
        let mut q = base(account);
        match_one(&mut q);
        q.set(
            key(unsafe { kSecReturnAttributes }).as_CFType(),
            CFBoolean::true_value().as_CFType(),
        );
        q.set(
            key(unsafe { kSecReturnData }).as_CFType(),
            CFBoolean::true_value().as_CFType(),
        );
        let q: CFDictionary<CFType, CFType> = q.to_immutable();
        let mut out: CFTypeRef = std::ptr::null();
        // SAFETY: a valid query dictionary and out pointer; the result follows the create
        // rule and is released below.
        let st = unsafe { SecItemCopyMatching(q.as_concrete_TypeRef(), &mut out) };
        if st != 0 || out.is_null() {
            return None;
        }
        // SAFETY: `out` is an owned CF object (create rule).
        let result = unsafe { CFType::wrap_under_create_rule(out) };
        let dict = result.downcast::<CFDictionary>()?;
        let dict: CFDictionary<CFType, CFType> =
            // SAFETY: the same dictionary, viewed with CFType keys and values.
            unsafe { CFDictionary::wrap_under_get_rule(dict.as_concrete_TypeRef()) };
        let data = dict.find(key(unsafe { kSecValueData }).as_CFType())?;
        let data = data.downcast::<CFData>()?;
        Some(data.bytes().to_vec())
    }

    pub(super) fn set(account: &str, data: &[u8]) {
        let mut add = base(account);
        add.set(
            key(unsafe { kSecValueData }).as_CFType(),
            CFData::from_buffer(data).as_CFType(),
        );
        // Access{Label: "", TrustedApplications: []string{}}: SecAccessCreate("", []).
        let empty: CFArray<CFType> = CFArray::from_CFTypes(&[]);
        let mut access: SecAccessRef = std::ptr::null_mut();
        // SAFETY: valid label and array; `access` receives an owned reference.
        let st = unsafe {
            SecAccessCreate(
                CFString::new("").as_concrete_TypeRef(),
                empty.as_concrete_TypeRef(),
                &mut access,
            )
        };
        if st != 0 || access.is_null() {
            return;
        }
        // SAFETY: `access` is an owned CF object.
        let access = unsafe { CFType::wrap_under_create_rule(access as CFTypeRef) };
        add.set(key(unsafe { kSecAttrAccess }).as_CFType(), access);
        let add: CFDictionary<CFType, CFType> = add.to_immutable();
        // SAFETY: valid attributes dictionary, no result requested.
        let st = unsafe { SecItemAdd(add.as_concrete_TypeRef(), std::ptr::null_mut()) };
        if st != errSecDuplicateItem {
            return;
        }
        // updateItem: the item must be found first, then SecItemUpdate(query, item without
        // its access object).
        let mut q = base(account);
        match_one(&mut q);
        q.set(
            key(unsafe { kSecReturnAttributes }).as_CFType(),
            CFBoolean::true_value().as_CFType(),
        );
        let q: CFDictionary<CFType, CFType> = q.to_immutable();
        let mut out: CFTypeRef = std::ptr::null();
        // SAFETY: as in `get`.
        let st = unsafe { SecItemCopyMatching(q.as_concrete_TypeRef(), &mut out) };
        if !out.is_null() {
            // SAFETY: owned result (create rule).
            unsafe { CFRelease(out) };
        }
        if st != 0 || out.is_null() {
            return;
        }
        let mut q = base(account);
        match_one(&mut q);
        q.set(
            key(unsafe { kSecReturnAttributes }).as_CFType(),
            CFBoolean::true_value().as_CFType(),
        );
        let q: CFDictionary<CFType, CFType> = q.to_immutable();
        let mut upd = base(account);
        upd.set(
            key(unsafe { kSecValueData }).as_CFType(),
            CFData::from_buffer(data).as_CFType(),
        );
        let upd: CFDictionary<CFType, CFType> = upd.to_immutable();
        // SAFETY: two valid dictionaries.
        let _ = unsafe { SecItemUpdate(q.as_concrete_TypeRef(), upd.as_concrete_TypeRef()) };
    }

    pub(super) fn remove(account: &str) {
        let q: CFDictionary<CFType, CFType> = base(account).to_immutable();
        // SAFETY: a valid query dictionary.
        let _ = unsafe { SecItemDelete(q.as_concrete_TypeRef()) };
    }
}

#[cfg(target_os = "macos")]
impl Keyring for OsKeyring {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        macos::get(key)
    }
    fn set(&self, key: &str, data: &[u8]) {
        macos::set(key, data);
    }
    fn remove(&self, key: &str) {
        macos::remove(key);
    }
}

#[cfg(windows)]
mod win {
    #![allow(unsafe_code)]
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };

    /// `windowsKeyring.credentialName`: `<prefix>:<name>:<key>`.
    fn target(key: &str) -> Vec<u16> {
        format!("{}:{}:{key}", super::SERVICE, super::SERVICE)
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) fn get(key: &str) -> Option<Vec<u8>> {
        let t = target(key);
        let mut p: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: a NUL-terminated target name and a valid out pointer; the buffer is freed
        // with CredFree below.
        let ok = unsafe { CredReadW(t.as_ptr(), CRED_TYPE_GENERIC, 0, &mut p) };
        if ok == 0 || p.is_null() {
            return None;
        }
        // SAFETY: CredReadW returned a valid CREDENTIALW whose blob has CredentialBlobSize
        // bytes.
        let data = unsafe {
            let c = &*p;
            if c.CredentialBlob.is_null() || c.CredentialBlobSize == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize).to_vec()
            }
        };
        // SAFETY: `p` came from CredReadW.
        unsafe { CredFree(p as *const core::ffi::c_void) };
        Some(data)
    }

    pub(super) fn set(key: &str, data: &[u8]) {
        let mut t = target(key);
        let mut comment: Vec<u16> = vec![0];
        let mut blob = data.to_vec();
        let c = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: t.as_mut_ptr(),
            Comment: comment.as_mut_ptr(),
            LastWritten: windows_sys::Win32::Foundation::FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            },
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: if blob.is_empty() {
                std::ptr::null_mut()
            } else {
                blob.as_mut_ptr()
            },
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: std::ptr::null_mut(),
            UserName: std::ptr::null_mut(),
        };
        // SAFETY: every pointer in `c` points into buffers that outlive the call.
        let _ = unsafe { CredWriteW(&c, 0) };
    }

    pub(super) fn remove(key: &str) {
        let t = target(key);
        // SAFETY: a NUL-terminated target name.
        let _ = unsafe { CredDeleteW(t.as_ptr(), CRED_TYPE_GENERIC, 0) };
    }
}

#[cfg(windows)]
impl Keyring for OsKeyring {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        win::get(key)
    }
    fn set(&self, key: &str, data: &[u8]) {
        win::set(key, data);
    }
    fn remove(&self, key: &str) {
        win::remove(key);
    }
}

/// An in-memory keyring (tests of the non-Linux logic on any platform).
#[derive(Default)]
pub struct MemKeyring {
    pub items: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
}

impl Keyring for MemKeyring {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        let g = self
            .items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    }
    fn set(&self, key: &str, data: &[u8]) {
        let mut g = self
            .items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match g.iter_mut().find(|(k, _)| k == key) {
            Some(slot) => slot.1 = data.to_vec(),
            None => g.push((key.to_string(), data.to_vec())),
        }
    }
    fn remove(&self, key: &str) {
        let mut g = self
            .items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.retain(|(k, _)| k != key);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::credcache::{Spec, TokenType};

    #[test]
    fn keyring_store_semantics() {
        let s = KeyringStore {
            ring: MemKeyring::default(),
        };
        let spec = Spec::HostUser {
            tt: TokenType::IdToken,
            snowflake: "Acct.Snowflakecomputing.com:443".into(),
            username: "Alice".into(),
        };
        assert_eq!(s.get(&spec).unwrap(), "");
        // An empty value is never stored ("no token provided").
        s.set(&spec, "").unwrap();
        assert!(s.ring.items.lock().unwrap().is_empty());
        s.set(&spec, "tok1").unwrap();
        s.set(&spec, "tok2").unwrap();
        assert_eq!(s.get(&spec).unwrap(), "tok2");
        let items = s.ring.items.lock().unwrap().clone();
        assert_eq!(items.len(), 1);
        // The account is gosnowflake's v2 key (same as the Linux file cache's JSON key).
        assert_eq!(items[0].0, spec.build_key().unwrap().unwrap());
        assert!(items[0].0.starts_with("SnowflakeTokenCache.v2.IdToken."));
        s.delete(&spec).unwrap();
        assert_eq!(s.get(&spec).unwrap(), "");
        // A spec without a user has no key: nothing is read or written.
        let anon = Spec::HostUser {
            tt: TokenType::MfaToken,
            snowflake: "h".into(),
            username: String::new(),
        };
        s.set(&anon, "x").unwrap();
        assert_eq!(s.get(&anon).unwrap(), "");
        assert!(s.ring.items.lock().unwrap().is_empty());
    }
}
