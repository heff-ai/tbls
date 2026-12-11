//! Go standard library behavior the gviz output depends on: `path/filepath` (through
//! config-rs), `os.MkdirAll`, `os.OpenFile` and the text of `*os.PathError`.

use schema_rs::{Error, Result};

pub use config_rs::gopath::{abs, clean, join};

/// An error the Go original returns too, with Go's exact message.
pub fn go_err(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

/// The errnos a file or directory operation commonly meets (the running OS's numbers and
/// texts, from `gosys`; on windows only `ENOENT`/`ENOTDIR`, file and path not found, match).
fn known_errnos() -> [i64; 13] {
    use gosys::errno::consts::*;
    [
        EPERM,
        ENOENT,
        EIO,
        EACCES,
        EEXIST,
        ENOTDIR,
        EISDIR,
        EMFILE,
        ENOSPC,
        EROFS,
        ENAMETOOLONG,
        ELOOP,
        EDQUOT,
    ]
}

/// Go `&PathError{Op: op, Path: path, Err: errno}.Error()`; an errno this port does not
/// know is [`Error::Unsupported`].
pub fn path_error(op: &str, path: &str, e: &std::io::Error) -> Error {
    if path.contains('\0') {
        // Not a system call error in Rust; the callers refuse NUL bytes before (EINVAL).
        return Error::Unsupported(format!("{op} {path}: {e}"));
    }
    match gosys::oserror::path_error(op, path, e, &known_errnos()) {
        Ok(t) => go_err(t),
        Err(r) => Error::Unsupported(r),
    }
}

/// Go `&PathError{Op, Path, Err: errno}` for an errno Go picks itself.
fn errno_error(op: &str, path: &str, errno: i64) -> Error {
    match gosys::errno::errno_text(errno) {
        Some(t) => go_err(gosys::oserror::path_error_text(op, path, &t)),
        None => Error::Unsupported(format!("{op} {path}: errno {errno}")),
    }
}

/// The OS path of a Go path; in an escaped run (`config_rs::argbytes`) the bytes its escapes
/// stand for.
fn os(path: &str, escaped: bool) -> std::path::PathBuf {
    if escaped {
        config_rs::argbytes::os_path(path)
    } else {
        std::path::PathBuf::from(path)
    }
}

/// Go `os.MkdirAll(path, 0755)` (the running OS's separators and volume names).
pub fn mkdir_all(path: &str, escaped: bool) -> Result<()> {
    use gosys::errno::consts::{EINVAL, ENOTDIR};
    if path.contains('\0') {
        return Err(errno_error("mkdir", path, EINVAL));
    }
    match std::fs::metadata(os(path, escaped)) {
        Ok(md) if md.is_dir() => return Ok(()),
        Ok(_) => return Err(errno_error("mkdir", path, ENOTDIR)),
        Err(_) => {}
    }
    // Slow path: make sure the parent exists, then call Mkdir for path.
    let is_sep = |c: u8| gosys::filepath::NATIVE.is_sep(c);
    let bytes = path.as_bytes();
    let mut i = bytes.len();
    while i > 0 && is_sep(bytes[i - 1]) {
        i -= 1;
    }
    let mut j = i;
    while j > 0 && !is_sep(bytes[j - 1]) {
        j -= 1;
    }
    // parent = path[:j-1] when it is longer than the volume name.
    let parent = &path[..j.saturating_sub(1)];
    if parent.len() > gosys::filepath::NATIVE.volume_name_len(path) {
        mkdir_all(parent, escaped)?;
    }
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o755);
    }
    if let Err(e) = b.create(os(path, escaped)) {
        // Handle arguments like "foo/." by double-checking that the directory exists.
        if std::fs::symlink_metadata(os(path, escaped)).is_ok_and(|md| md.is_dir()) {
            return Ok(());
        }
        return Err(path_error("mkdir", path, &e));
    }
    Ok(())
}

/// Go `os.OpenFile(path, O_WRONLY|O_CREATE|O_TRUNC, 0644)`.
pub fn create(path: &str, escaped: bool) -> Result<std::fs::File> {
    if path.contains('\0') {
        return Err(errno_error("open", path, gosys::errno::consts::EINVAL));
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o644);
    }
    o.open(os(path, escaped))
        .map_err(|e| path_error("open", path, &e))
}

/// Go `os.Lstat(path) == nil`.
pub fn lexists(path: &str, escaped: bool) -> bool {
    !path.contains('\0') && std::fs::symlink_metadata(os(path, escaped)).is_ok()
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
        assert!(mkdir_all(&join(&base, "a/b"), false).is_ok());
        let f = join(&base, "file");
        assert!(std::fs::write(&f, b"x").is_ok());
        assert_eq!(
            mkdir_all(&f, false).err().map(|e| e.to_string()),
            Some(format!("mkdir {f}: not a directory"))
        );
        assert_eq!(
            mkdir_all(&join(&f, "sub"), false)
                .err()
                .map(|e| e.to_string()),
            Some(format!("mkdir {f}: not a directory"))
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
