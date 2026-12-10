//! Go `path/filepath` (Unix) and `os` helpers used by config loading.

use crate::error::{Result, go_err, unsupported};

/// Go `filepath.Clean` (Unix).
pub fn clean(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let rooted = path.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(last) = out.last()
                    && *last != ".."
                {
                    out.pop();
                } else if !rooted {
                    out.push("..");
                }
            }
            p => out.push(p),
        }
    }
    let joined = out.join("/");
    if rooted {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

/// Go `filepath.Join(a, b)`.
pub fn join(a: &str, b: &str) -> String {
    let parts: Vec<&str> = [a, b].into_iter().filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return String::new();
    }
    clean(&parts.join("/"))
}

/// Go `os.Getwd` on Unix: `$PWD` when it names the current directory, else `getcwd`.
pub fn getwd() -> Result<String> {
    let dot = std::fs::metadata(".").map_err(|e| unsupported(format!("stat .: {e}")))?;
    if let Some(pwd) = std::env::var_os("PWD")
        && let Some(pwd) = pwd.to_str()
        && pwd.starts_with('/')
        && let Ok(d) = std::fs::metadata(pwd)
        && same_file(&dot, &d)
    {
        return Ok(pwd.to_string());
    }
    let cwd = std::env::current_dir().map_err(|e| unsupported(format!("getwd: {e}")))?;
    cwd.to_str()
        .map(str::to_string)
        .ok_or_else(|| unsupported("current directory is not UTF-8"))
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_a: &std::fs::Metadata, _b: &std::fs::Metadata) -> bool {
    false
}

/// Go `filepath.Abs`.
pub fn abs(path: &str) -> Result<String> {
    if path.starts_with('/') {
        return Ok(clean(path));
    }
    if !cfg!(unix) {
        return Err(unsupported("filepath.Abs outside Unix"));
    }
    Ok(join(&getwd()?, path))
}

/// Go `os.ReadFile(path)` with Go's error messages for the common failures.
pub fn read_file(path: &str) -> Result<Vec<u8>> {
    match std::fs::read(path) {
        Ok(b) => Ok(b),
        Err(e) => {
            use std::io::ErrorKind::*;
            let msg = match e.kind() {
                NotFound => format!("open {path}: no such file or directory"),
                PermissionDenied => format!("open {path}: permission denied"),
                IsADirectory => format!("read {path}: is a directory"),
                NotADirectory => format!("open {path}: not a directory"),
                _ => return Err(unsupported(format!("reading {path}: {e}"))),
            };
            Err(go_err(msg))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans() {
        assert_eq!(clean(""), ".");
        assert_eq!(clean("a/../.."), "..");
        assert_eq!(clean("/../a/./b/"), "/a/b");
        assert_eq!(clean("a//b"), "a/b");
        assert_eq!(join("", "x"), "x");
        assert_eq!(join("dbdoc", "schema.json"), "dbdoc/schema.json");
        assert_eq!(join("", ""), "");
    }
}
