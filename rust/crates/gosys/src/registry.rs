//! String values under `HKEY_LOCAL_MACHINE`, as `golang.org/x/sys/windows/registry` reads them:
//! `OpenKey(LOCAL_MACHINE, path, QUERY_VALUE)` then `GetStringValue(name)` (`REG_SZ` or
//! `REG_EXPAND_SZ`, not expanded; the UTF-16 data up to its first NUL, invalid surrogates as
//! U+FFFD). One `RegGetValueW` call does both steps; the `unsafe` FFI is confined to this
//! module. Off windows there is no registry: [`local_machine_string`] answers
//! [`RegError::NoRegistry`].
//!
//! Used for the machine checks the Google libraries make on windows (gcpauth), read in-process
//! instead of through an external program (DECISIONS.md ADR-032).

/// Why a value could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegError {
    /// The windows error code (`ERROR_FILE_NOT_FOUND` for a missing key or value,
    /// `ERROR_UNSUPPORTED_TYPE` for a value that is not a string, ...).
    Os(u32),
    /// The path or name contains a NUL (`syscall.UTF16PtrFromString`'s `EINVAL`).
    InvalidName,
    /// Not windows.
    NoRegistry,
}

impl std::fmt::Display for RegError {
    /// Go's `error.Error()`: `syscall.Errno` text (`FormatMessage` on windows), `invalid
    /// argument` for a NUL in a name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(windows)]
            RegError::Os(code) => match crate::errno::errno_text(i64::from(*code)) {
                Some(t) => f.write_str(&t),
                None => write!(f, "winapi error #{code}"),
            },
            // No FormatMessage off windows (where no code can arise).
            #[cfg(not(windows))]
            RegError::Os(code) => write!(f, "winapi error #{code}"),
            RegError::InvalidName => f.write_str("invalid argument"),
            RegError::NoRegistry => f.write_str("not supported by windows"),
        }
    }
}

/// `syscall.UTF16ToString` of a value's data (UTF-16 code units): up to the first NUL,
/// invalid surrogates as U+FFFD.
pub fn decode_reg_sz(units: &[u16]) -> String {
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(units.get(..end).unwrap_or_default())
}

/// The UTF-16 units of `bytes` (a value's data, little-endian; an odd last byte dropped, as
/// Go's `len(data)/2`).
pub fn units_of(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|p| match p {
            [a, b] => u16::from_le_bytes([*a, *b]),
            _ => 0,
        })
        .collect()
}

/// `registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)` +
/// `k.GetStringValue(name)`.
pub fn local_machine_string(path: &str, name: &str) -> Result<String, RegError> {
    #[cfg(windows)]
    {
        win::get_string(path, name)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, name);
        Err(RegError::NoRegistry)
    }
}

#[cfg(windows)]
mod win {
    use super::RegError;
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW,
    };

    fn wide(s: &str) -> Result<Vec<u16>, RegError> {
        if s.contains('\0') {
            return Err(RegError::InvalidName);
        }
        Ok(s.encode_utf16().chain(std::iter::once(0)).collect())
    }

    /// `RegGetValueW(HKLM, path, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND)`
    /// into a buffer grown until the value fits (it may change between calls).
    pub(super) fn get_string(path: &str, name: &str) -> Result<String, RegError> {
        let path = wide(path)?;
        let name = wide(name)?;
        let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
        let mut buf: Vec<u16> = vec![0; 64];
        loop {
            let mut size = u32::try_from(buf.len() * 2).unwrap_or(u32::MAX);
            // SAFETY: `path` and `name` are NUL-terminated UTF-16 strings that outlive the
            // call; `buf` is a writable buffer of `size` bytes; the type pointer may be null.
            #[allow(unsafe_code)]
            let rc = unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    path.as_ptr(),
                    name.as_ptr(),
                    flags,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            match rc {
                ERROR_SUCCESS => {
                    let n = (size as usize / 2).min(buf.len());
                    return Ok(super::decode_reg_sz(buf.get(..n).unwrap_or_default()));
                }
                ERROR_MORE_DATA => {
                    let want = (size as usize).div_ceil(2).max(buf.len() * 2);
                    buf = vec![0; want];
                }
                code => return Err(RegError::Os(code)),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn decode_as_go() {
        let w: Vec<u16> = "Google".encode_utf16().chain([0, 0x41]).collect();
        assert_eq!(decode_reg_sz(&w), "Google");
        assert_eq!(decode_reg_sz(&[]), "");
        // An unpaired surrogate is U+FFFD (utf16.Decode).
        assert_eq!(decode_reg_sz(&[0x47, 0xd800, 0x6f]), "G\u{fffd}o");
        // Little-endian bytes, an odd trailing byte dropped.
        assert_eq!(units_of(&[0x47, 0, 0x6f, 0, 0x6f]), vec![0x47, 0x6f]);
        assert_eq!(
            decode_reg_sz(&units_of(b"G\0o\0o\0g\0l\0e\0\0\0")),
            "Google"
        );
    }

    #[test]
    fn error_texts() {
        #[cfg(windows)]
        assert_eq!(
            RegError::Os(2).to_string(),
            "The system cannot find the file specified."
        );
        assert_eq!(RegError::InvalidName.to_string(), "invalid argument");
        #[cfg(not(windows))]
        assert_eq!(
            local_machine_string(r"SYSTEM\HardwareConfig\Current", "SystemProductName"),
            Err(RegError::NoRegistry)
        );
    }

    /// A real `RegGetValueW` round trip (windows, or wine): a value every installation has,
    /// a missing value and a missing key (`ERROR_FILE_NOT_FOUND`), and a NUL in a name.
    #[cfg(windows)]
    #[test]
    fn reads_the_registry() {
        let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let v = local_machine_string(key, "CurrentVersion").unwrap();
        assert!(!v.is_empty() && !v.contains('\0'), "{v:?}");
        assert_eq!(
            local_machine_string(key, "NoSuchValueR2"),
            Err(RegError::Os(2))
        );
        assert_eq!(
            local_machine_string(r"SYSTEM\NoSuchKeyR2", "x"),
            Err(RegError::Os(2))
        );
        assert_eq!(
            local_machine_string(key, "a\0b"),
            Err(RegError::InvalidName)
        );
    }
}
