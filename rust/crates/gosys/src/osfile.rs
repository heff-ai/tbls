//! `os` file operations whose system call differs between Go and Rust's `std` on a platform.

/// `os.Rename(from, to)`'s system call, as a Rust I/O result (the caller formats Go's
/// `*LinkError`), or `None` where it is not reproduced (the caller declines).
///
/// Unix: `rename(2)`, which `std::fs::rename` also calls. Windows: Go calls
/// `MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING)` (`internal/syscall/windows.Rename`), while
/// `std` first tries a POSIX-semantics rename that also replaces a target other processes hold
/// open, so this calls `MoveFileExW` itself, for the paths Go's `fixLongPath` leaves alone
/// ([`rename_reproduced`]); the others (where Go adds `\\?\`) answer `None`.
pub fn rename(from: &str, to: &str) -> Option<std::io::Result<()>> {
    if !rename_reproduced(from, to) {
        return None;
    }
    #[cfg(windows)]
    {
        Some(crate::winapi::move_file_ex_replace(from, to))
    }
    #[cfg(not(windows))]
    {
        Some(std::fs::rename(from, to))
    }
}

/// Whether [`rename`] answers for these paths: always off windows; on windows when Go's
/// `fixLongPath` leaves both alone (already `\\?\` / `\??\` paths, or under 248 bytes with
/// a relative path counted after `Getwd()` and a separator), so `MoveFileExW` gets Go's strings.
pub fn rename_reproduced(from: &str, to: &str) -> bool {
    !cfg!(windows) || (fix_long_path_unchanged(from) && fix_long_path_unchanged(to))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_paths_answer_off_windows_only() {
        let long = "x".repeat(300);
        assert_eq!(rename_reproduced(&long, "y"), !cfg!(windows));
        assert!(rename_reproduced("a", "b"));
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
