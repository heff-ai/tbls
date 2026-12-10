//! `*os.PathError`, `*os.LinkError` and `*os.SyscallError` texts (`io/fs`, `os/error.go`).

use crate::errno::{errno_text, io_errno_text};

/// `(&PathError{Op: op, Path: path, Err: err}).Error()`.
pub fn path_error_text(op: &str, path: &str, err: &str) -> String {
    format!("{op} {path}: {err}")
}

/// `(&LinkError{Op: op, Old: old, New: new, Err: err}).Error()`.
pub fn link_error_text(op: &str, old: &str, new: &str, err: &str) -> String {
    format!("{op} {old} {new}: {err}")
}

/// `os.NewSyscallError(syscall, err).Error()`.
pub fn syscall_error_text(syscall: &str, err: &str) -> String {
    format!("{syscall}: {err}")
}

/// The `EINVAL` text every OS gives for a path with a NUL byte: Go refuses it before the
/// system call (`syscall.ByteSliceFromString` / `UTF16FromString`).
pub fn einval_text() -> Option<String> {
    errno_text(crate::errno::consts::EINVAL)
}

/// The `*PathError` text Go prints for a Rust I/O error from the same system call, when its
/// errno is one of `allowed` (the caller's list of errnos whose system call matches Go's;
/// pass constants from [`crate::errno::consts`] so the list follows the running OS).
/// `Err(reason)` when the errno is not in the list or not reproduced (the caller declines).
pub fn path_error(
    op: &str,
    path: &str,
    e: &std::io::Error,
    allowed: &[i64],
) -> Result<String, String> {
    if path.contains('\0') {
        return einval_text()
            .map(|t| path_error_text(op, path, &t))
            .ok_or_else(|| format!("{op} {path}: {e}"));
    }
    match e.raw_os_error().map(i64::from) {
        Some(n) if allowed.contains(&n) => io_errno_text(e)
            .map(|t| path_error_text(op, path, &t))
            .ok_or_else(|| format!("{op} {path}: {e}")),
        _ => Err(format!("{op} {path}: {e}")),
    }
}

/// [`path_error`] for any errno (the caller's system call is known to be Go's).
pub fn path_error_any(op: &str, path: &str, e: &std::io::Error) -> Result<String, String> {
    if path.contains('\0') {
        return einval_text()
            .map(|t| path_error_text(op, path, &t))
            .ok_or_else(|| format!("{op} {path}: {e}"));
    }
    io_errno_text(e)
        .map(|t| path_error_text(op, path, &t))
        .ok_or_else(|| format!("{op} {path}: {e}"))
}
