//! The windows calls this crate makes, with exactly Go 1.27.3's arguments: `FormatMessageW`
//! (`syscall.Errno.error()`, `syscall_windows.go`) and `MoveFileExW` (`os.Rename`).

use windows_sys::Win32::System::Diagnostics::Debug::{
    FORMAT_MESSAGE_ARGUMENT_ARRAY, FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
    FormatMessageW,
};

const LANG_ENGLISH: u32 = 0x09;
const SUBLANG_ENGLISH_US: u32 = 0x01;

fn format_message(code: u32, langid: u32, buf: &mut [u16; 300]) -> u32 {
    let flags =
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ARGUMENT_ARRAY | FORMAT_MESSAGE_IGNORE_INSERTS;
    // SAFETY: `buf` is a valid, writable buffer of `buf.len()` UTF-16 units; no source module
    // and no insert arguments are passed (FORMAT_MESSAGE_IGNORE_INSERTS), as in Go.
    #[allow(unsafe_code)]
    unsafe {
        FormatMessageW(
            flags,
            std::ptr::null(),
            code,
            langid,
            buf.as_mut_ptr(),
            buf.len() as u32,
            std::ptr::null(),
        )
    }
}

/// Go's `Errno(code).error()`: en-US, then the default language, else `winapi error #N`;
/// trailing `\r` and `\n` trimmed; `UTF16ToString` (up to the first NUL, invalid surrogates
/// as U+FFFD).
pub(crate) fn errno_error(code: u32) -> String {
    let mut buf = [0u16; 300];
    let mut n = format_message(code, (SUBLANG_ENGLISH_US << 10) | LANG_ENGLISH, &mut buf);
    if n == 0 {
        n = format_message(code, 0, &mut buf);
        if n == 0 {
            return format!("winapi error #{code}");
        }
    }
    let mut n = (n as usize).min(buf.len());
    while n > 0 && matches!(buf.get(n - 1), Some(&0x0a) | Some(&0x0d)) {
        n -= 1;
    }
    let s = buf.get(..n).unwrap_or_default();
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(s.get(..end).unwrap_or_default())
}

/// `MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING)` (Go's `os.Rename` on windows, for paths
/// `fixLongPath` leaves alone). A NUL byte fails as `UTF16PtrFromString` does (`EINVAL`, as an
/// `InvalidInput` error without an OS code).
pub(crate) fn move_file_ex_replace(from: &str, to: &str) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MoveFileExW};
    fn wide(s: &str) -> std::io::Result<Vec<u16>> {
        if s.contains('\0') {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
        }
        Ok(s.encode_utf16().chain(std::iter::once(0)).collect())
    }
    let (f, t) = (wide(from)?, wide(to)?);
    // SAFETY: both pointers are NUL-terminated UTF-16 strings that outlive the call.
    #[allow(unsafe_code)]
    let ok = unsafe { MoveFileExW(f.as_ptr(), t.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `syscall.CloseHandle(h)` for an owned file (Go's `(*os.File).Close` on windows).
pub(crate) fn close_handle(f: std::fs::File) -> std::io::Result<()> {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::Foundation::CloseHandle;
    let h = f.into_raw_handle();
    // SAFETY: `h` was just taken out of an owned `File`, so it is open and nothing else
    // closes it.
    #[allow(unsafe_code)]
    let ok = unsafe { CloseHandle(h as _) };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `syscall.GetUserNameEx(NameSamCompatible, &name[0], &size)` with lib/pq's buffer (128
/// units, size 127, no retry): the name (`UTF16ToString`), or the error code
/// (`errnoErr(GetLastError())`; Go turns 0 into `EINVAL`).
pub(crate) fn user_name_sam_compatible() -> Result<String, i64> {
    use windows_sys::Win32::Security::Authentication::Identity::{
        GetUserNameExW, NameSamCompatible,
    };
    let mut name = [0u16; 128];
    let mut size: u32 = 127;
    // SAFETY: `name` holds 128 writable units and `size` (127) does not exceed it.
    #[allow(unsafe_code)]
    let ok = unsafe { GetUserNameExW(NameSamCompatible, name.as_mut_ptr(), &mut size) };
    if ok == 0 {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(if code == 0 {
            crate::tables::windows::EINVAL
        } else {
            i64::from(code)
        });
    }
    Ok(crate::user::utf16_to_string(&name))
}

/// `GetFullPathNameW(path)` as Go's `addExtendedPrefix` calls it (`None` on failure or a NUL).
pub(crate) fn full_path_name(path: &str) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::GetFullPathNameW;
    if path.contains('\0') {
        return None;
    }
    let p: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut n = p.len() as u32 + 1;
    loop {
        let mut buf = vec![0u16; n as usize];
        // SAFETY: `p` is NUL-terminated; `buf` holds `n` writable units.
        #[allow(unsafe_code)]
        let r = unsafe { GetFullPathNameW(p.as_ptr(), n, buf.as_mut_ptr(), std::ptr::null_mut()) };
        if r == 0 {
            return None;
        }
        if r <= n {
            buf.truncate(r as usize);
            return Some(String::from_utf16_lossy(&buf));
        }
        n = r;
    }
}

/// Go `syscall.FullPath(path)`: `GetFullPathNameW` from 100 units, grown as asked; the error
/// is the Errno of `GetLastError` (a NUL in `path` is `EINVAL`, from `UTF16PtrFromString`).
pub(crate) fn full_path(path: &str) -> Result<String, i64> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::GetFullPathNameW;
    if path.contains('\0') {
        return Err(crate::errno::consts::EINVAL);
    }
    let p: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut n: u32 = 100;
    loop {
        let mut buf = vec![0u16; n as usize];
        // SAFETY: `p` is NUL-terminated; `buf` holds `n` writable units.
        #[allow(unsafe_code)]
        let r = unsafe { GetFullPathNameW(p.as_ptr(), n, buf.as_mut_ptr(), std::ptr::null_mut()) };
        if r == 0 {
            // SAFETY: reads the calling thread's last-error value.
            #[allow(unsafe_code)]
            let code = unsafe { GetLastError() };
            return Err(i64::from(code));
        }
        if r <= n {
            buf.truncate(r as usize);
            return Ok(crate::user::utf16_to_string(&buf));
        }
        n = r;
    }
}

/// `Token.GetUserProfileDirectory()` of `syscall.OpenCurrentProcessToken()` (the `HomeDir`
/// of Go's windows `user.Current()`): 100 units first, grown on `ERROR_INSUFFICIENT_BUFFER`.
pub(crate) fn user_profile_directory() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo handle of this process and a writable token handle.
    #[allow(unsafe_code)]
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let mut n: u32 = 100;
    let r = loop {
        let mut b = vec![0u16; n as usize];
        let len = b.len() as u32;
        // SAFETY: `b` holds `n` writable units; `token` is open.
        #[allow(unsafe_code)]
        let ok = unsafe { GetUserProfileDirectoryW(token, b.as_mut_ptr(), &mut n) };
        if ok != 0 {
            break Some(crate::user::utf16_to_string(&b));
        }
        let e = std::io::Error::last_os_error().raw_os_error();
        if e != Some(122) || n <= len {
            break None;
        }
    };
    // SAFETY: the token handle is open and closed once.
    #[allow(unsafe_code)]
    unsafe {
        CloseHandle(token)
    };
    r
}
