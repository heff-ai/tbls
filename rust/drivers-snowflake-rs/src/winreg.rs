//! gosnowflake's `getWindowsOSVersion` (`os_specific_windows.go`): the
//! `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` values, read the way
//! `golang.org/x/sys/windows/registry` reads them (`OpenKey` with `QUERY_VALUE`,
//! `GetStringValue`, `GetIntegerValue`), through windows-sys (OS bindings, no C).
//!
//! Not run on a Windows machine yet (see the crate README).
#![allow(unsafe_code)]

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_QWORD, REG_SZ,
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Go's `syscall.Errno(code).Error()`.
fn errno_text(code: u32) -> String {
    gosys::errno::errno_text(i64::from(code)).unwrap_or_else(|| format!("winapi error #{code}"))
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful RegOpenKeyExW and is closed once.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

/// `k.getValue(name, buf)`: the value's type and bytes (growing the buffer on
/// `ERROR_MORE_DATA`, as Go does).
fn get_value(k: &Key, name: &str) -> Result<(u32, Vec<u8>), String> {
    let n = wide(name);
    let mut buf: Vec<u8> = vec![0; 64];
    loop {
        let mut typ: u32 = 0;
        let mut len: u32 = buf.len() as u32;
        // SAFETY: `n` is NUL-terminated, `buf` is writable for `len` bytes, the out
        // pointers are valid for the call.
        let r = unsafe {
            RegQueryValueExW(
                k.0,
                n.as_ptr(),
                std::ptr::null(),
                &mut typ,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if r == ERROR_SUCCESS {
            buf.truncate(len as usize);
            return Ok((typ, buf));
        }
        if r != ERROR_MORE_DATA {
            return Err(errno_text(r));
        }
        if (len as usize) <= buf.len() {
            buf.resize(buf.len() * 2, 0);
        } else {
            buf.resize(len as usize, 0);
        }
    }
}

/// `GetStringValue`: REG_SZ / REG_EXPAND_SZ as `UTF16ToString` (up to the first NUL).
fn get_string(k: &Key, name: &str) -> Result<String, String> {
    let (typ, data) = get_value(k, name)?;
    if typ != REG_SZ && typ != REG_EXPAND_SZ {
        return Err("unexpected key value type".to_string());
    }
    let u: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&c| c != 0)
        .collect();
    Ok(String::from_utf16_lossy(&u))
}

/// `GetIntegerValue`: REG_DWORD / REG_QWORD.
fn get_integer(k: &Key, name: &str) -> Result<u64, String> {
    let (typ, data) = get_value(k, name)?;
    match typ {
        REG_DWORD if data.len() >= 4 => Ok(u64::from(u32::from_le_bytes([
            data[0], data[1], data[2], data[3],
        ]))),
        REG_QWORD if data.len() >= 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[..8]);
            Ok(u64::from_le_bytes(b))
        }
        REG_DWORD | REG_QWORD => Err("unexpected key value type".to_string()),
        _ => Err("unexpected key value type".to_string()),
    }
}

/// `getWindowsOSVersion`.
pub fn windows_os_version() -> String {
    let path = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let mut h: HKEY = std::ptr::null_mut();
    // SAFETY: `path` is NUL-terminated, `h` is a valid out pointer.
    let r = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut h,
        )
    };
    if r != ERROR_SUCCESS {
        return format!("cannot open Windows registry key: {}", errno_text(r));
    }
    let k = Key(h);
    let cv = get_string(&k, "CurrentVersion").unwrap_or_else(|_| "CurrentVersion=unknown".into());
    let pn = get_string(&k, "ProductName").unwrap_or_else(|_| "ProductName=unknown".into());
    let maj = get_integer(&k, "CurrentMajorVersionNumber").unwrap_or(0);
    let min = get_integer(&k, "CurrentMinorVersionNumber").unwrap_or(0);
    let cb = get_string(&k, "CurrentBuild").unwrap_or_else(|_| "CurrentBuild=unknown".into());
    format!(
        "CurrentVersion={cv}; ProductName={pn}; MajorVersion={maj}; MinorVersion={min}; CurrentBuild={cb}"
    )
}
