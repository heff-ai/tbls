//! `os/user.Current()` and the user name lookups tbls' drivers make, per OS.
//!
//! - darwin: Go's `os/user` always asks libSystem (`cgo_lookup_unix.go` over
//!   `cgo_lookup_syscall.go`, with or without cgo): `getpwuid_r(getuid())` with a buffer of
//!   `sysconf(_SC_GETPW_R_SIZE_MAX)` bytes (1024 when that is not positive or above 1 MiB),
//!   doubled on `ERANGE` up to 1 MiB. No entry is `user: unknown userid N`, another errno
//!   `user: lookup userid N: <errno text>`. [`current`] calls the same function.
//! - linux: the callers keep their own lookups (`/etc/passwd`, what the netgo/osusergo
//!   build does); [`current`] answers [`UserError::Internal`] there.
//! - windows: lib/pq's `pqutil.User()` calls `GetUserNameExW(NameSamCompatible)` with a
//!   128-unit buffer and size 127 (no retry) and keeps `filepath.Base` of the answer
//!   ([`windows_sam_compatible_base`]).

/// What a lookup returns when it fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserError {
    /// Go's error text, exactly.
    Go(String),
    /// This crate has no lookup for the OS (the callers read the user themselves there): a
    /// port bug if it reaches a caller, reported as an internal error, never a fallback.
    Internal(String),
}

/// The fields of Go's `*user.User` the callers read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub uid: String,
    pub username: String,
    pub home_dir: String,
}

/// `user.Current()`.
pub fn current() -> Result<User, UserError> {
    #[cfg(target_os = "macos")]
    {
        crate::darwin::current_user()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(UserError::Internal(
            "user.Current() is read by the caller on this OS".into(),
        ))
    }
}

/// `user.Current().HomeDir` where Go asks the OS: darwin `getpwuid_r` ([`current`]), windows
/// the profile directory of the process token (`GetUserProfileDirectoryW`); `None` when
/// `user.Current()` fails there, and on linux (the callers read `/etc/passwd`).
pub fn current_home_dir() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        current().ok().map(|u| u.home_dir)
    }
    #[cfg(windows)]
    {
        crate::winapi::user_profile_directory()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        None
    }
}

/// lib/pq's windows `pqutil.User()`: `GetUserNameExW(NameSamCompatible)` (`DOMAIN\name`),
/// then `filepath.Base`. Off windows [`UserError::Internal`].
pub fn windows_sam_compatible_base() -> Result<String, UserError> {
    #[cfg(windows)]
    {
        let name = crate::winapi::user_name_sam_compatible()
            .map_err(|code| UserError::Go(crate::errno::errno_text(code).unwrap_or_default()))?;
        Ok(crate::filepath::Rules::Windows.base(&name))
    }
    #[cfg(not(windows))]
    {
        Err(UserError::Internal(
            "GetUserNameExW exists only on windows".into(),
        ))
    }
}

/// Go's `syscall.UTF16ToString`: up to the first NUL, unpaired surrogates as U+FFFD.
pub fn utf16_to_string(s: &[u16]) -> String {
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(s.get(..end).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16() {
        assert_eq!(
            utf16_to_string(&[0x61, 0xd800, 0x62, 0, 0x63]),
            "a\u{fffd}b"
        );
        assert_eq!(utf16_to_string(&[]), "");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_current_matches_id() {
        let u = current();
        assert!(
            matches!(&u, Ok(u) if !u.username.is_empty() && u.home_dir.starts_with('/')),
            "{u:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_user_has_no_domain() {
        let n = windows_sam_compatible_base();
        assert!(
            matches!(&n, Ok(n) if !n.is_empty() && !n.contains('\\')),
            "{n:?}"
        );
    }
}
