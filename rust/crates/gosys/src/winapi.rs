//! The one windows call this crate makes: `FormatMessageW`, with exactly the arguments Go's
//! `syscall.Errno.error()` passes (`syscall_windows.go`, Go 1.27.3).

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
