//! Go `path/filepath` and `os` helpers used by config loading, for the running OS (the shared
//! `gosys` crate: Unix or Windows path rules, `os.Getwd`, `filepath.Abs`, errno texts).

use crate::error::{Result, go_err};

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
    }
}

/// Go `os.Getwd` (Unix: `$PWD` when it names the current directory, else `getcwd`; windows:
/// `GetCurrentDirectoryW`), in the escape convention of [`crate::argbytes`]: a directory
/// that is not UTF-8 (or holds U+10FF80..U+10FFFF) is carried as escapes; the front door
/// runs such a process as an escaped run, so outside one this is the plain text.
pub fn getwd() -> Result<String> {
    gosys::filepath::getwd()
        .map(|b| crate::argbytes::escape_bytes(&b))
        .map_err(os_error)
}

/// Go `filepath.Abs`. Unix: `Clean(path)` when absolute, else `Join(Getwd(), path)` (string
/// operations on `/` and `.`, the same on escaped text); windows: `syscall.FullPath`.
pub fn abs(path: &str) -> Result<String> {
    if cfg!(windows) {
        return gosys::filepath::abs(path.as_bytes())
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .map_err(os_error);
    }
    if gosys::filepath::is_abs(path) {
        return Ok(clean(path));
    }
    let wd = getwd()?;
    Ok(gosys::filepath::join(&[&wd, path]))
}

/// Go `os.ReadFile(path)` with Go's `*PathError` texts (`open` or `read`, the errno's text).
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
        Ok(t) | Err(t) => go_err(t),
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
