//! Go standard library behavior the gviz output depends on: `path/filepath` (through
//! config-rs), `os.MkdirAll`, `os.OpenFile` and the text of `*os.PathError`.

use schema_rs::{Error, Result};

pub use config_rs::gopath::{abs, clean, join};

/// An error the Go original returns too, with Go's exact message.
pub fn go_err(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

/// The text of Go's `syscall.Errno` on Linux (`zerrors_linux_amd64.go`) for the errors a
/// file or directory operation commonly meets.
fn errno_text(code: i32) -> Option<&'static str> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    Some(match code {
        1 => "operation not permitted",
        2 => "no such file or directory",
        5 => "input/output error",
        13 => "permission denied",
        17 => "file exists",
        20 => "not a directory",
        21 => "is a directory",
        24 => "too many open files",
        28 => "no space left on device",
        30 => "read-only file system",
        36 => "file name too long",
        40 => "too many levels of symbolic links",
        122 => "disk quota exceeded",
        _ => return None,
    })
}

/// Go `&PathError{Op: op, Path: path, Err: errno}.Error()`; an errno this port does not
/// know is [`Error::Unsupported`].
pub fn path_error(op: &str, path: &str, e: &std::io::Error) -> Error {
    match e.raw_os_error().and_then(errno_text) {
        Some(t) => go_err(format!("{op} {path}: {t}")),
        None => Error::Unsupported(format!("{op} {path}: {e}")),
    }
}

/// Go `os.MkdirAll(path, 0755)` (Unix).
pub fn mkdir_all(path: &str) -> Result<()> {
    if path.contains('\0') {
        return Err(go_err(format!("mkdir {path}: invalid argument")));
    }
    match std::fs::metadata(path) {
        Ok(md) if md.is_dir() => return Ok(()),
        Ok(_) => return Err(go_err(format!("mkdir {path}: not a directory"))),
        Err(_) => {}
    }
    // Slow path: make sure the parent exists, then call Mkdir for path.
    let bytes = path.as_bytes();
    let mut i = bytes.len();
    while i > 0 && bytes[i - 1] == b'/' {
        i -= 1;
    }
    let mut j = i;
    while j > 0 && bytes[j - 1] != b'/' {
        j -= 1;
    }
    if j > 1 {
        mkdir_all(&path[..j - 1])?;
    }
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o755);
    }
    if let Err(e) = b.create(path) {
        // Handle arguments like "foo/." by double-checking that the directory exists.
        if std::fs::symlink_metadata(path).is_ok_and(|md| md.is_dir()) {
            return Ok(());
        }
        return Err(path_error("mkdir", path, &e));
    }
    Ok(())
}

/// Go `os.OpenFile(path, O_WRONLY|O_CREATE|O_TRUNC, 0644)`.
pub fn create(path: &str) -> Result<std::fs::File> {
    if path.contains('\0') {
        return Err(go_err(format!("open {path}: invalid argument")));
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o644);
    }
    o.open(path).map_err(|e| path_error("open", path, &e))
}

/// Go `os.Lstat(path) == nil`.
pub fn lexists(path: &str) -> bool {
    !path.contains('\0') && std::fs::symlink_metadata(path).is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn mkdir_all_errors_like_go() {
        let base = std::env::temp_dir().join(format!("gviz-mkdir-{}", std::process::id()));
        let base = base.to_string_lossy().to_string();
        let _ = std::fs::remove_dir_all(&base);
        assert!(mkdir_all(&join(&base, "a/b")).is_ok());
        let f = join(&base, "file");
        assert!(std::fs::write(&f, b"x").is_ok());
        assert_eq!(
            mkdir_all(&f).err().map(|e| e.to_string()),
            Some(format!("mkdir {f}: not a directory"))
        );
        assert_eq!(
            mkdir_all(&join(&f, "sub")).err().map(|e| e.to_string()),
            Some(format!("mkdir {f}: not a directory"))
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
