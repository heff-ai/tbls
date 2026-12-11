//! Go `path/filepath` and `os` helpers used by config loading, for the running OS (the shared
//! `gosys` crate: Unix or Windows path rules, `os.Getwd`, `filepath.Abs`, errno texts).

use crate::error::{Result, go_err, unsupported};

/// Go `filepath.Clean`.
pub fn clean(path: &str) -> String {
    gosys::filepath::clean(path)
}

/// Go `filepath.Join(a, b)`.
pub fn join(a: &str, b: &str) -> String {
    gosys::filepath::join(&[a, b])
}

fn os_error(e: gosys::filepath::OsError) -> crate::error::Error {
    match e {
        gosys::filepath::OsError::Go(m) => go_err(m),
        gosys::filepath::OsError::Unsupported(r) => unsupported(r),
    }
}

/// Go `os.Getwd` (Unix: `$PWD` when it names the current directory, else `getcwd`; windows:
/// `GetCurrentDirectoryW`).
pub fn getwd() -> Result<String> {
    gosys::filepath::getwd().map_err(os_error)
}

/// Go `filepath.Abs`.
pub fn abs(path: &str) -> Result<String> {
    gosys::filepath::abs(path).map_err(os_error)
}

/// Go `os.ReadFile(path)` with Go's `*PathError` texts for the common failures (`open`:
/// missing, permission, not a directory; `read`: a directory). Other errors decline.
pub fn read_file(path: &str) -> Result<Vec<u8>> {
    read_file_at(path, std::path::Path::new(path))
}

/// [`read_file`] of the OS path `os` whose Go text (in error messages) is `path`.
pub fn read_file_at(path: &str, os: &std::path::Path) -> Result<Vec<u8>> {
    use gosys::errno::consts::{EACCES, EISDIR, ENOENT, ENOTDIR, EPERM};
    use std::io::Read;
    let fail = |op: &str, e: &std::io::Error, known: &[i64]| match gosys::oserror::path_error(
        op, path, e, known,
    ) {
        Ok(t) => go_err(t),
        Err(_) => unsupported(format!("reading {path}: {e}")),
    };
    let mut f =
        std::fs::File::open(os).map_err(|e| fail("open", &e, &[ENOENT, EPERM, EACCES, ENOTDIR]))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)
        .map_err(|e| fail("read", &e, &[EISDIR]))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    #[test]
    fn cleans() {
        let clean = |p: &str| gosys::filepath::Unix.clean(p);
        let join = |a: &str, b: &str| gosys::filepath::Unix.join(&[a, b]);
        assert_eq!(clean(""), ".");
        assert_eq!(clean("a/../.."), "..");
        assert_eq!(clean("/../a/./b/"), "/a/b");
        assert_eq!(clean("a//b"), "a/b");
        assert_eq!(join("", "x"), "x");
        assert_eq!(join("dbdoc", "schema.json"), "dbdoc/schema.json");
        assert_eq!(join("", ""), "");
    }
}
