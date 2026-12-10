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
}

impl GoEnv {
    /// The running process: its working directory and environment.
    pub fn process() -> Self {
        GoEnv {
            cwd: None,
            east_asian: crate::runewidth::default_east_asian(),
        }
    }

    /// Go `os.Getwd`.
    pub(crate) fn getwd(&self) -> Result<String> {
        match &self.cwd {
            Some(c) => Ok(c.clone()),
            None => gopath::getwd(),
        }
    }

    /// Go `filepath.Abs`.
    pub(crate) fn abs(&self, p: &str) -> Result<String> {
        if p.starts_with('/') {
            return Ok(gopath::clean(p));
        }
        Ok(gopath::join(&self.getwd()?, p))
    }

    /// The OS path for a Go path (relative ones against `cwd` when given).
    pub(crate) fn os_path(&self, p: &str) -> PathBuf {
        match &self.cwd {
            Some(c) if !p.starts_with('/') => PathBuf::from(gopath::join(c, p)),
            _ => PathBuf::from(p),
        }
    }
}

/// Go's `syscall.Errno.Error()` for the errors a file operation can plausibly return.
fn errno_text(code: i32) -> Option<&'static str> {
    Some(match code {
        1 => "operation not permitted",
        2 => "no such file or directory",
        5 => "input/output error",
        12 => "cannot allocate memory",
        13 => "permission denied",
        16 => "device or resource busy",
        17 => "file exists",
        20 => "not a directory",
        21 => "is a directory",
        22 => "invalid argument",
        23 => "too many open files in system",
        24 => "too many open files",
        26 => "text file busy",
        27 => "file too large",
        28 => "no space left on device",
        30 => "read-only file system",
        31 => "too many links",
        36 => "file name too long",
        39 => "directory not empty",
        40 => "too many levels of symbolic links",
        95 => "operation not supported",
        122 => "disk quota exceeded",
        _ => return None,
    })
}

/// Go `&PathError{Op, Path, Err}` from a Rust I/O error.
pub(crate) fn path_error(op: &str, path: &str, e: &io::Error) -> Error {
    if path.contains('\0') {
        // Go refuses a NUL byte before the system call: EINVAL.
        return Error::Go(format!("{op} {path}: invalid argument"));
    }
    match e.raw_os_error().and_then(errno_text) {
        Some(t) => Error::Go(format!("{op} {path}: {t}")),
        None => Error::Unsupported(format!("{op} {path}: {e}")),
    }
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
        return Err(Error::Go(format!("mkdir {path}: not a directory")));
    }
    let b = path.as_bytes();
    let mut i = b.len();
    while i > 0 && b[i - 1] == b'/' {
        i -= 1;
    }
    while i > 0 && b[i - 1] != b'/' {
        i -= 1;
    }
    // Go: i is the index of the separator (or 0); parent = path[:i].
    let parent_end = i.saturating_sub(1);
    let parent = &path[..parent_end];
    if !parent.is_empty() {
        mkdir_all(env, parent)?;
    }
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
        let name = ent
            .file_name()
            .into_string()
            .map_err(|_| Error::Unsupported(format!("non-UTF-8 file name in {path}")))?;
        names.push(name);
    }
    names.sort();
    Ok(names)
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
