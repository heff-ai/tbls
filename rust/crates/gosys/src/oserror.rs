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

/// The `*PathError` text Go prints for a Rust I/O error from the same system call. `allowed`
/// lists the errnos the caller knows Go meets in the same system call (constants from
/// [`crate::errno::consts`]); any other errno gets the same `op path: <errno text>` form (Go
/// fails there too; when its failing call differs, this is the closest faithful text).
/// Always `Ok` (the `Result` is kept for callers).
pub fn path_error(
    op: &str,
    path: &str,
    e: &std::io::Error,
    allowed: &[i64],
) -> Result<String, String> {
    let _ = allowed;
    path_error_any(op, path, e)
}

/// [`path_error`] for any errno (the caller's system call is known to be Go's).
pub fn path_error_any(op: &str, path: &str, e: &std::io::Error) -> Result<String, String> {
    let text = if path.contains('\0') {
        einval_text()
    } else {
        io_errno_text(e)
    };
    Ok(path_error_text(
        op,
        path,
        &text.unwrap_or_else(|| e.to_string()),
    ))
}
