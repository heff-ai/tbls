//! The Go `os` and `path/filepath` operations the doc writer and `tbls diff` use, with
//! Go's error messages (`*PathError`: `OP PATH: ERRNO TEXT`). Relative paths are resolved
//! against an explicit working directory when one is given (tests), else the process's.

use config_rs::gopath;
use schema_rs::{Error, Result};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::PathBuf;

/// The process context Go reads implicitly: the working directory (`os.Getwd`) and
/// go-runewidth's East Asian mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoEnv {
    /// Working directory; `None` means the process's (`os.Getwd`, read when needed).
    pub cwd: Option<String>,
    /// go-runewidth `EastAsianWidth`.
    pub east_asian: bool,
    /// An escaped run (`config_rs::argbytes`): paths hold escapes for bytes that are not
    /// UTF-8; the file system sees the bytes, and directory entries come back escaped.
    pub escaped: bool,
}

impl GoEnv {
    /// The running process: its working directory and environment.
    pub fn process() -> Self {
        GoEnv {
            cwd: None,
            east_asian: crate::runewidth::default_east_asian(),
            escaped: false,
        }
    }

    /// Go `os.Getwd`.
    pub(crate) fn getwd(&self) -> Result<String> {
        match &self.cwd {
            Some(c) => Ok(c.clone()),
            None => gopath::getwd(),
        }
    }

    /// Go `filepath.Abs` (the running OS's; against `cwd` when given).
    pub(crate) fn abs(&self, p: &str) -> Result<String> {
        if self.cwd.is_none() {
            return gopath::abs(p);
        }
        if gosys::filepath::is_abs(p) {
            return Ok(gopath::clean(p));
        }
        Ok(gopath::join(&self.getwd()?, p))
    }

    /// The OS path for a Go path (relative ones against `cwd` when given).
    pub(crate) fn os_path(&self, p: &str) -> PathBuf {
        let text = match &self.cwd {
            Some(c) if !gosys::filepath::is_abs(p) => gopath::join(c, p),
            _ => p.to_string(),
        };
        if self.escaped {
            config_rs::argbytes::os_path(&text)
        } else {
            PathBuf::from(text)
        }
    }
}

/// The errnos a file operation can plausibly return whose system call is Go's too (the
/// running OS's numbers, from `gosys`; on windows only `ENOENT`/`ENOTDIR`, file and path not
/// found, can match).
fn known_errnos() -> [i64; 22] {
    use gosys::errno::consts::*;
    [
        EPERM,
        ENOENT,
        EIO,
        ENOMEM,
        EACCES,
        EBUSY,
        EEXIST,
        ENOTDIR,
        EISDIR,
        EINVAL,
        ENFILE,
        EMFILE,
        ETXTBSY,
        EFBIG,
        ENOSPC,
        EROFS,
        EMLINK,
        ENAMETOOLONG,
        ENOTEMPTY,
        ELOOP,
        EOPNOTSUPP,
        EDQUOT,
    ]
}

/// Go `&PathError{Op, Path, Err}` from a Rust I/O error (a NUL byte in the path: Go's
/// `EINVAL` before the system call).
pub(crate) fn path_error(op: &str, path: &str, e: &io::Error) -> Error {
    match gosys::oserror::path_error(op, path, e, &known_errnos()) {
        Ok(t) => Error::Go(t),
        Err(r) => Error::Unsupported(r),
    }
}

/// Go `&PathError{Op, Path, Err: errno}` for an errno Go picks itself.
fn errno_error(op: &str, path: &str, errno: i64) -> Error {
    match gosys::errno::errno_text(errno) {
        Some(t) => Error::Go(gosys::oserror::path_error_text(op, path, &t)),
        None => Error::Unsupported(format!("{op} {path}: errno {errno}")),
    }
}

/// `os.IsPathSeparator` of the running OS.
fn is_sep(c: u8) -> bool {
    gosys::filepath::NATIVE.is_sep(c)
}

/// Go `os.Lstat(path) == nil`.
pub(crate) fn lstat_ok(env: &GoEnv, path: &str) -> bool {
    !path.contains('\0') && fs::symlink_metadata(env.os_path(path)).is_ok()
}

/// Go `os.Create(path)` (`O_RDWR|O_CREATE|O_TRUNC`, 0666).
pub(crate) fn create(env: &GoEnv, path: &str) -> Result<File> {
    if path.contains('\0') {
        return Err(Error::Go(format!("open {path}: invalid argument")));
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(env.os_path(path))
        .map_err(|e| path_error("open", path, &e))
}

/// Go `os.ReadFile(path)`.
pub(crate) fn read_file(env: &GoEnv, path: &str) -> Result<Vec<u8>> {
    if path.contains('\0') {
        return Err(Error::Go(format!("open {path}: invalid argument")));
    }
    let p = env.os_path(path);
    let mut f = File::open(&p).map_err(|e| path_error("open", path, &e))?;
    let mut buf = Vec::new();
    io::Read::read_to_end(&mut f, &mut buf).map_err(|e| path_error("read", path, &e))?;
    Ok(buf)
}

/// Go `os.MkdirAll(path, 0755)`.
pub(crate) fn mkdir_all(env: &GoEnv, path: &str) -> Result<()> {
    if path.contains('\0') {
        return Err(Error::Unsupported(format!(
            "MkdirAll of a path with a NUL byte ({path:?})"
        )));
    }
    if let Ok(m) = fs::metadata(env.os_path(path)) {
        if m.is_dir() {
            return Ok(());
        }
        return Err(errno_error("mkdir", path, gosys::errno::consts::ENOTDIR));
    }
    let b = path.as_bytes();
    let mut i = b.len();
    while i > 0 && is_sep(b[i - 1]) {
        i -= 1;
    }
    while i > 0 && !is_sep(b[i - 1]) {
        i -= 1;
    }
    // Go: i is the index of the separator (or 0); parent = path[:i], recursed into when it
    // is longer than the volume name.
    let parent_end = i.saturating_sub(1);
    let parent = &path[..parent_end];
    if parent.len() > gosys::filepath::NATIVE.volume_name_len(path) {
        mkdir_all(env, parent)?;
    }
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o755);
    }
    if let Err(e) = builder.create(env.os_path(path)) {
        if let Ok(m) = fs::symlink_metadata(env.os_path(path))
            && m.is_dir()
        {
            return Ok(());
        }
        return Err(path_error("mkdir", path, &e));
    }
    Ok(())
}

/// Go `os.ReadDir(path)`: entry names sorted by bytes.
pub(crate) fn read_dir_names(env: &GoEnv, path: &str) -> Result<Vec<String>> {
    if path.contains('\0') {
        return Err(Error::Go(format!("open {path}: invalid argument")));
    }
    let p = env.os_path(path);
    let rd = fs::read_dir(&p).map_err(|e| path_error("open", path, &e))?;
    let mut names = Vec::new();
    for ent in rd {
        let ent = ent.map_err(|e| Error::Unsupported(format!("readdirent {path}: {e}")))?;
        let name = if schema_rs::gostr::active() {
            // ADR-018: names compared with a schema holding Go bytes (escaped like its text).
            go_bytes_name(&ent.file_name())
        } else if env.escaped {
            config_rs::argbytes::escape_os(&ent.file_name())
        } else {
            ent.file_name().into_string().ok()
        }
        .ok_or_else(|| Error::Unsupported(format!("non-UTF-8 file name in {path}")))?;
        names.push(name);
    }
    // Go sorts the names' bytes.
    names.sort_by_cached_key(|n| config_rs::argbytes::unescape(n));
    Ok(names)
}

/// A directory entry's name as Go's bytes, escaped like a schema's text (`schema_rs::gostr`).
fn go_bytes_name(name: &std::ffi::OsStr) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(schema_rs::gostr::from_go_bytes(name.as_bytes()).into_owned())
    }
    #[cfg(not(unix))]
    {
        name.to_str().map(str::to_string)
    }
}

/// Go `os.RemoveAll(path)` (errors are not reproduced).
pub(crate) fn remove_all(env: &GoEnv, path: &str) -> Result<()> {
    let p = env.os_path(path);
    let res = match fs::symlink_metadata(&p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() => fs::remove_dir_all(&p),
        Ok(_) => fs::remove_file(&p),
    };
    res.map_err(|e| Error::Unsupported(format!("RemoveAll {path}: {e}")))
}
