//! `os` file operations whose system call differs between Go and Rust's `std` on a platform.

/// `os.Rename(from, to)`'s system call, as a Rust I/O result (the caller formats Go's
/// `*LinkError`); always `Some` (kept as an `Option` for the callers).
///
/// Unix: `rename(2)`, which `std::fs::rename` also calls. Windows: Go calls
/// `MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING)` (`internal/syscall/windows.Rename`), while
/// `std` first tries a POSIX-semantics rename that also replaces a target other processes hold
/// open, so this calls `MoveFileExW` itself, with the paths Go's `fixLongPath` passes
/// ([`add_extended_prefix`]).
pub fn rename(from: &str, to: &str) -> Option<std::io::Result<()>> {
    #[cfg(windows)]
    {
        Some(crate::winapi::move_file_ex_replace(
            &add_extended_prefix(from),
            &add_extended_prefix(to),
        ))
    }
    #[cfg(not(windows))]
    {
        Some(std::fs::rename(from, to))
    }
}

/// `(*os.File).Close()`'s system call, as a Rust I/O result (the caller formats Go's
/// `*PathError` with op `close`). Rust's `File` ignores a failing close when dropped; Go
/// reports it (`close <name>: <errno>`; e.g. `EIO` from a delayed write error on NFS or a
/// full disk). Unix: `close(2)` once, never retried (Go's `poll.FD.destroy` calls
/// `syscall.Close` once; Linux frees the descriptor even when it reports `EINTR`).
/// Windows: `CloseHandle`, as Go's `syscall.CloseHandle`.
pub fn close(f: std::fs::File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::IntoRawFd;
        let fd = f.into_raw_fd();
        // SAFETY: `fd` was just taken out of an owned `File`, so it is open and nothing
        // else closes it.
        #[allow(unsafe_code)]
        let r = unsafe { libc::close(fd) };
        if r == -1 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        crate::winapi::close_handle(f)
    }
    #[cfg(not(any(unix, windows)))]
    {
        drop(f);
        Ok(())
    }
}

/// Whether [`rename`] answers for these paths: always (windows paths Go's `fixLongPath`
/// changes get the same `\\?\` form, [`add_extended_prefix`]).
pub fn rename_reproduced(_from: &str, _to: &str) -> bool {
    true
}

/// `addExtendedPrefix(path)` (`os/path_windows.go`, a process that is not long-path aware):
/// paths already in `\\?\` / `\??\` form and paths under 248 bytes (a relative one counted
/// after `Getwd()` and a separator) stay; others become `\\?\` + `GetFullPathNameW(path)`
/// (UNC paths `\\?\UNC\...`, device paths `\\.\...` without a prefix). Off windows the
/// path as it is.
pub fn add_extended_prefix(path: &str) -> String {
    if fix_long_path_unchanged(path) || !cfg!(windows) {
        return path.to_string();
    }
    let b = path.as_bytes();
    let sep = |c: Option<&u8>| matches!(c, Some(b'\\' | b'/'));
    let (unc, device) = if b.len() >= 2 && sep(b.first()) && sep(b.get(1)) {
        if b.len() >= 4 && b.get(2) == Some(&b'.') && sep(b.get(3)) {
            (false, true)
        } else {
            (true, false)
        }
    } else {
        (false, false)
    };
    #[cfg(windows)]
    let full = crate::winapi::full_path_name(path);
    #[cfg(not(windows))]
    let full: Option<String> = None;
    let Some(full) = full else {
        return path.to_string();
    };
    if unc {
        format!("\\\\?\\UNC\\{}", full.get(2..).unwrap_or_default())
    } else if device {
        full
    } else {
        format!("\\\\?\\{full}")
    }
}

/// `addExtendedPrefix(path) == path` (`os/path_windows.go`), for a process that is not
/// long-path aware.
fn fix_long_path_unchanged(path: &str) -> bool {
    let b = path.as_bytes();
    let sep = |c: u8| c == b'\\' || c == b'/';
    if b.len() >= 4 {
        if b.starts_with(b"\\??\\") {
            return true;
        }
        if let [a, c, b'?', d, ..] = b
            && sep(*a)
            && sep(*c)
            && sep(*d)
        {
            return true;
        }
    }
    let mut n = b.len();
    if !crate::filepath::Rules::Windows.is_abs(path) {
        n += crate::filepath::getwd().map_or(0, |d| d.len()) + 1;
    }
    n < 248
}

/// Why a file operation failed, as the caller reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    /// Go's error text (`open <path>: ...`, `read <path>: ...`), exactly.
    Go(String),
    /// A port bug, kept for the callers' matches: never produced since wave 11 (every errno has Go's
    /// text, `oserror::path_error_any`).
    Internal(String),
}

impl FileError {
    /// The Go text, or the reason it is not reproduced.
    pub fn text(&self) -> &str {
        match self {
            FileError::Go(t) | FileError::Internal(t) => t,
        }
    }
}

fn path_err(op: &str, path: &str, e: &std::io::Error) -> FileError {
    let (Ok(t) | Err(t)) = crate::oserror::path_error_any(op, path, e);
    FileError::Go(t)
}

/// windows: Go opens files with `FILE_FLAG_BACKUP_SEMANTICS`, so `os.Open` of a directory
/// succeeds and its first read fails with `ERROR_INVALID_FUNCTION`; Rust's `std` opens
/// without that flag and gets `ERROR_ACCESS_DENIED`. The caller's open error, or Go's read
/// error for a directory.
fn open_error(path: &str, e: &std::io::Error) -> FileError {
    if cfg!(windows)
        && e.raw_os_error() == Some(5)
        && std::fs::metadata(path).is_ok_and(|m| m.is_dir())
    {
        return path_err("read", path, &std::io::Error::from_raw_os_error(1));
    }
    path_err("open", path, e)
}

/// `os.Open(path)` followed by reading it all, as `os.ReadFile` and the `bufio.Scanner`
/// loops over an `os.Open`ed file do: `open <path>: <errno>` when the open fails,
/// `read <path>: <errno>` when a read does (a directory: `is a directory` on Unix,
/// `Incorrect function.` on windows), with the running OS's `syscall.Errno` texts.
pub fn read_file(path: &str) -> Result<Vec<u8>, FileError> {
    use std::io::Read;
    if path.contains('\0') {
        return Err(path_err(
            "open",
            path,
            &std::io::Error::from(std::io::ErrorKind::InvalidInput),
        ));
    }
    let mut f = std::fs::File::open(path).map_err(|e| open_error(path, &e))?;
    let mut b = Vec::new();
    f.read_to_end(&mut b)
        .map_err(|e| path_err("read", path, &e))?;
    Ok(b)
}

/// Whether a failed `os.Open`/`os.Stat` is `errors.Is(err, fs.ErrNotExist)`: `ENOENT` on
/// Unix; windows `ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND` and `ERROR_BAD_NETPATH`
/// (`syscall.Errno.Is`). A directory opened as a file on windows is not.
pub fn is_not_exist(e: &std::io::Error) -> bool {
    match e.raw_os_error().map(i64::from) {
        Some(n) if cfg!(windows) => matches!(n, 2 | 3 | 53),
        Some(n) => n == crate::errno::consts::ENOENT,
        None => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// lib/pq's `pqutil.ErrNotExists`: the `*PathError`'s errno is `syscall.ENOENT` or
/// `syscall.ENOTDIR` (windows: `ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND`).
pub fn is_enoent_or_enotdir(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error().map(i64::from),
        Some(n) if n == crate::errno::consts::ENOENT || n == crate::errno::consts::ENOTDIR
    )
}

/// Whether a failed open or read is Go's `EISDIR` (`read <path>: is a directory`): a Unix
/// read of a directory. windows reports such reads as `ERROR_INVALID_FUNCTION` instead
/// ([`read_file`] handles both).
pub fn is_dir_read_error(e: &std::io::Error) -> bool {
    e.raw_os_error().map(i64::from) == Some(crate::errno::consts::EISDIR) && !cfg!(windows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_file_texts() {
        let dir = std::env::temp_dir().join(format!("gosys-rf-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let d = dir.to_string_lossy().into_owned();
        let missing = crate::filepath::join(&[&d, "missing"]);
        let r = read_file(&missing);
        let want_missing = if cfg!(windows) {
            format!("open {missing}: The system cannot find the file specified.")
        } else {
            format!("open {missing}: no such file or directory")
        };
        assert_eq!(r, Err(FileError::Go(want_missing)));
        let want_dir = if cfg!(windows) {
            format!("read {d}: Incorrect function.")
        } else {
            format!("read {d}: is a directory")
        };
        assert_eq!(read_file(&d), Err(FileError::Go(want_dir)));
        let nul = format!("{d}\0x");
        assert_eq!(
            read_file(&nul),
            Err(FileError::Go(format!("open {nul}: invalid argument")))
        );
        let f = crate::filepath::join(&[&d, "f"]);
        let _ = std::fs::write(&f, b"abc");
        assert_eq!(read_file(&f), Ok(b"abc".to_vec()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn long_paths_are_reproduced() {
        let long = "x".repeat(300);
        assert!(rename_reproduced(&long, "y"));
        assert_eq!(add_extended_prefix("a"), "a");
        if cfg!(windows) {
            let p = format!("C:\\{}", "x".repeat(300));
            assert_eq!(add_extended_prefix(&p), format!("\\\\?\\{p}"));
            let unc = format!("\\\\srv\\share\\{}", "x".repeat(300));
            assert_eq!(
                add_extended_prefix(&unc),
                format!("\\\\?\\UNC\\srv\\share\\{}", "x".repeat(300))
            );
        } else {
            assert_eq!(add_extended_prefix(&long), long);
        }
    }

    #[test]
    fn fix_long_path_rules() {
        let long = format!("C:\\{}", "x".repeat(300));
        assert!(!fix_long_path_unchanged(&long));
        assert!(fix_long_path_unchanged(&format!("\\\\?\\{long}")));
        assert!(fix_long_path_unchanged(&format!("//?/{long}")));
        assert!(fix_long_path_unchanged(&format!("\\??\\{long}")));
        assert!(fix_long_path_unchanged(&format!("C:\\{}", "x".repeat(244))));
        assert!(!fix_long_path_unchanged(&format!(
            "C:\\{}",
            "x".repeat(245)
        )));
        // A relative path counts the working directory and a separator.
        let cwd = crate::filepath::getwd().map_or(0, |d| d.len());
        let rel = "y".repeat(248 - cwd - 1);
        assert!(!fix_long_path_unchanged(&rel));
        assert!(fix_long_path_unchanged(&rel[1..]));
    }

    #[cfg(unix)]
    #[test]
    fn rename_is_rename2() {
        let d = std::env::temp_dir().join(format!("gosys-osfile-{}", std::process::id()));
        std::fs::create_dir_all(&d).ok();
        let (a, b) = (d.join("a"), d.join("b"));
        std::fs::write(&a, "1").ok();
        std::fs::write(&b, "2").ok();
        let r = rename(&a.to_string_lossy(), &b.to_string_lossy());
        assert!(matches!(r, Some(Ok(()))));
        assert_eq!(std::fs::read_to_string(&b).ok().as_deref(), Some("1"));
        let missing = rename(&a.to_string_lossy(), &b.to_string_lossy());
        assert_eq!(
            missing.and_then(|r| r.err()).and_then(|e| e.raw_os_error()),
            Some(2)
        );
        std::fs::remove_dir_all(&d).ok();
    }
}
