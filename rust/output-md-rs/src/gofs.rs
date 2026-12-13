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

    /// This environment with paths read as escaped Go bytes (`config_rs::argbytes`; the
    /// Go-bytes scope of `schema_rs::gostr` uses the same escapes).
    pub(crate) fn bytes(&self) -> GoEnv {
        GoEnv {
            escaped: true,
            ..self.clone()
        }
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

/// Go `&PathError{Op, Path, Err}` from a Rust I/O error of the same system call (a NUL byte
/// in the path: Go's `EINVAL` before the system call).
pub(crate) fn path_error(op: &str, path: &str, e: &io::Error) -> Error {
    Error::Go(gosys::oserror::path_error_any(op, path, e).unwrap_or_else(|t| t))
}

/// Go `&PathError{Op, Path, Err: errno}` for an errno Go picks itself.
fn errno_error(op: &str, path: &str, errno: i64) -> Error {
    let text = gosys::errno::errno_text(errno).unwrap_or_else(|| format!("errno {errno}"));
    Error::Go(gosys::oserror::path_error_text(op, path, &text))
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

/// Go `f.Close()` on a file [`create`] opened: `close <path>: <errno>` when the system call
/// fails (Rust's `File` would drop that error).
pub(crate) fn close(f: File, path: &str) -> Result<()> {
    gosys::osfile::close(f).map_err(|e| path_error("close", path, &e))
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
    // A NUL byte: Stat fails (EINVAL), the parents are made, then Mkdir fails with EINVAL.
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
    // Windows: Go 1.27's os.ReadDir opens with syscall.Open(O_RDONLY|O_DIRECTORY):
    // CreateFileW(OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS), so a missing directory is
    // ERROR_FILE_NOT_FOUND (FindFirstFileW, under fs::read_dir, says ERROR_PATH_NOT_FOUND),
    // and a regular file is `open <path>: ENOTDIR` (= ERROR_PATH_NOT_FOUND) from the
    // directory check after the open (syscall_windows.go).
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&p)
            .map_err(|e| path_error("open", path, &e))?;
        if f.metadata().is_ok_and(|m| !m.is_dir()) {
            return Err(errno_error("open", path, gosys::errno::consts::ENOTDIR));
        }
    }
    let rd = fs::read_dir(&p).map_err(|e| path_error("open", path, &e))?;
    let mut names = Vec::new();
    for ent in rd {
        let ent = ent.map_err(|e| path_error("readdirent", path, &e))?;
        let name = if schema_rs::gostr::active() {
            // ADR-018: names compared with a schema holding Go bytes (escaped like its text).
            go_bytes_name(&ent.file_name())
        } else {
            // Go's bytes of the name, escaped where they are not UTF-8 (the caller removes
            // them through an escaped environment, `GoEnv::bytes`).
            match ent.file_name().into_string() {
                Ok(n) if env.escaped => config_rs::argbytes::escape_os(std::ffi::OsStr::new(&n)),
                Ok(n) => Some(n),
                Err(os) => config_rs::argbytes::escape_os(&os),
            }
        }
        .unwrap_or_default();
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

/// Go `os.RemoveAll(path)` (`removeall_at.go`): `Remove`, else the entries of the
/// directory depth first (in directory order), then the directory; the first error is a
/// `*PathError` naming the entry (`unlinkat`, `openfdat`, `readdirnames`).
pub(crate) fn remove_all(env: &GoEnv, path: &str) -> Result<()> {
    if path.is_empty() {
        return Ok(());
    }
    // endsWithDot
    if path == "."
        || (path.len() >= 2 && path.ends_with('.') && is_sep(path.as_bytes()[path.len() - 2]))
    {
        return Err(errno_error("RemoveAll", path, gosys::errno::consts::EINVAL));
    }
    let p = env.os_path(path);
    // Simple case: Remove (unlink, then rmdir).
    let first = match fs::remove_file(&p) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    if fs::remove_dir(&p).is_ok() || is_not_exist(&first) {
        return Ok(());
    }
    let (parent, base) = split_path(path);
    if let Err(e) = fs::metadata(env.os_path(&parent)) {
        if is_not_exist(&e) {
            return Ok(());
        }
        return Err(path_error("open", &parent, &e));
    }
    remove_all_from(env, &parent, &base).map_err(|(op, rel, e)| {
        path_error(
            op,
            &format!("{parent}{}{rel}", std::path::MAIN_SEPARATOR),
            &e,
        )
    })
}

/// `splitPath`: the parent directory (`.` for a relative name) and the base name.
fn split_path(path: &str) -> (String, String) {
    let b = path.as_bytes();
    let mut i = b.len();
    while i > 1 && is_sep(b[i - 1]) {
        i -= 1;
    }
    let trimmed = &path[..i];
    match trimmed.rfind(|c: char| c.is_ascii() && is_sep(c as u8)) {
        Some(0) => ("/".to_string(), trimmed[1..].to_string()),
        Some(k) => (trimmed[..k].to_string(), trimmed[k + 1..].to_string()),
        None => (".".to_string(), trimmed.to_string()),
    }
}

fn is_not_exist(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
}

/// `removeAllFrom(parent, base)`: the error's op, the path relative to the parent, and the
/// error.
fn remove_all_from(
    env: &GoEnv,
    parent: &str,
    base: &str,
) -> std::result::Result<(), (&'static str, String, io::Error)> {
    let full = gopath::join(parent, base);
    let p = env.os_path(&full);
    let u_err = match fs::remove_file(&p) {
        Ok(()) => return Ok(()),
        Err(e) if is_not_exist(&e) => return Ok(()),
        Err(e) => e,
    };
    use gosys::errno::consts::{EACCES, EISDIR, EPERM};
    let code = u_err.raw_os_error().map(i64::from);
    let dir_like = matches!(code, Some(c) if c == EISDIR || c == EPERM || c == EACCES)
        || u_err.kind() == io::ErrorKind::IsADirectory;
    if !dir_like {
        return Err(("unlinkat", base.to_string(), u_err));
    }
    let mut recurse_err: Option<(&'static str, String, io::Error)> = None;
    match fs::read_dir(&p) {
        Err(e) if is_not_exist(&e) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => {
            return Err(("unlinkat", base.to_string(), u_err));
        }
        Err(e) => recurse_err = Some(("openfdat", base.to_string(), e)),
        Ok(rd) => {
            let mut names = Vec::new();
            for ent in rd {
                match ent {
                    Ok(ent) => names.push(os_name(&ent.file_name())),
                    Err(e) => return Err(("readdirnames", base.to_string(), e)),
                }
            }
            for name in names {
                if let Err((op, rel, e)) = remove_all_from(env, &full, &name)
                    && recurse_err.is_none()
                {
                    recurse_err =
                        Some((op, format!("{base}{}{rel}", std::path::MAIN_SEPARATOR), e));
                }
            }
        }
    }
    match fs::remove_dir(&p) {
        Ok(()) => Ok(()),
        Err(e) if is_not_exist(&e) => Ok(()),
        Err(e) => Err(recurse_err.unwrap_or(("unlinkat", base.to_string(), e))),
    }
}

/// A directory entry's name as Go's bytes, in the escaping of `env.os_path`'s caller.
fn os_name(name: &std::ffi::OsStr) -> String {
    match name.to_str() {
        Some(s) if !schema_rs::gostr::has_escapes(s) => s.to_string(),
        _ => config_rs::argbytes::escape_os(name).unwrap_or_default(),
    }
}
