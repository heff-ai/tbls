//! `syscall.Errno.Error()` and the `syscall.E*` constants.
//!
//! Unix (`syscall_unix.go`): `errors[n]` when `0 <= n < len(errors)` and the entry is not
//! empty, else `errno N`. Windows (`syscall_windows.go`): the invented errnos
//! (`APPLICATION_ERROR + iota`) from the table, every other number from
//! `FormatMessageW(FROM_SYSTEM|ARGUMENT_ARRAY|IGNORE_INSERTS, 0, n, en-US, buf[300])`, then
//! with language 0, else `winapi error #N`; trailing `\r`/`\n` trimmed.

use crate::tables;
use crate::{Goarch, Goos};

/// The running OS's `syscall.E*` constants (linux, darwin or windows; on windows `ENOENT` and
/// `ENOTDIR` are `ERROR_FILE_NOT_FOUND` and `ERROR_PATH_NOT_FOUND`, the others are Go's
/// invented numbers no system call returns).
pub mod consts {
    #[cfg(target_os = "macos")]
    pub use crate::tables::darwin::*;
    #[cfg(not(any(target_os = "macos", windows)))]
    pub use crate::tables::linux::*;
    #[cfg(windows)]
    pub use crate::tables::windows::*;
}

fn unix_table(goos: Goos, goarch: Goarch) -> Option<&'static [&'static str]> {
    Some(match (goos, goarch) {
        (Goos::Linux, Goarch::Amd64) => tables::LINUX_AMD64_ERRORS,
        (Goos::Linux, Goarch::Arm64) => tables::LINUX_ARM64_ERRORS,
        (Goos::Darwin, Goarch::Amd64) => tables::DARWIN_AMD64_ERRORS,
        (Goos::Darwin, Goarch::Arm64) => tables::DARWIN_ARM64_ERRORS,
        (Goos::Windows, _) => return None,
    })
}

/// Go's lookup in a Unix-style table: the entry, else `None`.
pub(crate) fn lookup(table: &[&'static str], n: i64) -> Option<&'static str> {
    let i = usize::try_from(n).ok()?;
    table.get(i).copied().filter(|s| !s.is_empty())
}

/// `syscall.Errno(n).Error()` on `goos`/`goarch` when it is a table lookup: always on Unix;
/// on windows only Go's invented errnos (`None` for the numbers windows' `FormatMessageW`
/// answers, see [`errno_text`]).
pub fn errno_text_for(goos: Goos, goarch: Goarch, n: i64) -> Option<String> {
    match unix_table(goos, goarch) {
        Some(t) => Some(match lookup(t, n) {
            Some(s) => s.to_string(),
            None => format!("errno {n}"),
        }),
        None => windows_invented(n).map(str::to_string),
    }
}

/// The text of one of Go's invented windows errnos (`EACCES` = `APPLICATION_ERROR + 1`, ...).
pub fn windows_invented(n: i64) -> Option<&'static str> {
    let idx = n.checked_sub(tables::WINDOWS_APPLICATION_ERROR)?;
    let idx = usize::try_from(idx).ok()?;
    tables::WINDOWS_ERRORS.get(idx).copied()
}

/// `syscall.Errno(n).Error()` on the running platform; `None` where it is not reproduced
/// (an OS or architecture without Go tables here).
pub fn errno_text(n: i64) -> Option<String> {
    let Some((goos, goarch)) = crate::platform() else {
        // A platform without tables: Go's generic `syscall.Errno.Error()` form.
        return Some(format!("errno {n}"));
    };
    if goos == Goos::Windows {
        if let Some(s) = windows_invented(n) {
            return Some(s.to_string());
        }
        // `FormatMessage` failed: Go's `"winapi error #" + itoa(int(e))`.
        return windows_format_message(n).or_else(|| Some(format!("winapi error #{n}")));
    }
    errno_text_for(goos, goarch, n)
}

#[cfg(windows)]
fn windows_format_message(n: i64) -> Option<String> {
    // syscall.Errno is a uintptr; the error codes Rust reports are u32 (GetLastError).
    let code = u32::try_from(n).ok()?;
    Some(crate::winapi::errno_error(code))
}

#[cfg(not(windows))]
fn windows_format_message(_n: i64) -> Option<String> {
    None
}

/// The text Go prints for the error code of a Rust I/O error (`raw_os_error`, Go's
/// `syscall.Errno` for the same failed system call), on the running platform. An error
/// without an OS code (std refused the call before making it) is Go's text for the same
/// refusal: a NUL in a path is `EINVAL` (Go's `ByteSliceFromString`), a short write is
/// `io.ErrShortWrite`, an early EOF `io.ErrUnexpectedEOF`; anything else is std's message.
pub fn io_errno_text(e: &std::io::Error) -> Option<String> {
    if let Some(n) = e.raw_os_error() {
        return errno_text(i64::from(n));
    }
    Some(match e.kind() {
        std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidFilename => {
            errno_text(consts::EINVAL).unwrap_or_else(|| "invalid argument".into())
        }
        std::io::ErrorKind::WriteZero => "short write".into(),
        std::io::ErrorKind::UnexpectedEof => "unexpected EOF".into(),
        _ => e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn darwin_refused_is_not_linux_61() {
        assert_eq!(
            errno_text_for(Goos::Darwin, Goarch::Arm64, 61).as_deref(),
            Some("connection refused")
        );
        assert_eq!(
            errno_text_for(Goos::Linux, Goarch::Amd64, 61).as_deref(),
            Some("no data available")
        );
        assert_eq!(
            errno_text_for(Goos::Windows, Goarch::Amd64, tables::windows::ECONNREFUSED).as_deref(),
            Some("connection refused")
        );
        assert_eq!(errno_text_for(Goos::Windows, Goarch::Amd64, 2), None);
    }
}
