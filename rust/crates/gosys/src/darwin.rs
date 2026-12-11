//! The libSystem calls Go's darwin `os/user` makes (`cgo_lookup_syscall.go`), with Go's
//! buffer sizes and error mapping (`cgo_lookup_unix.go`).

use crate::user::{User, UserError};

const MAX_BUFFER_SIZE: usize = 1 << 20;

/// `bufferKind.initialSize()` for `_SC_GETPW_R_SIZE_MAX`.
fn initial_size() -> usize {
    // SAFETY: sysconf has no preconditions.
    #[allow(unsafe_code)]
    let sz = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    if sz == -1 {
        return 1024;
    }
    match usize::try_from(sz) {
        Ok(n) if n > 0 && n <= MAX_BUFFER_SIZE => n,
        _ => MAX_BUFFER_SIZE,
    }
}

fn c_string(p: *const libc::c_char) -> Result<String, UserError> {
    if p.is_null() {
        return Ok(String::new());
    }
    // SAFETY: getpwuid_r filled `p` with a NUL-terminated string inside the caller's buffer,
    // which is alive while this runs.
    #[allow(unsafe_code)]
    let b = unsafe { std::ffi::CStr::from_ptr(p) };
    // macOS keeps directory-service records and file names in UTF-8, so a field is UTF-8;
    // Go would keep any other byte, read here as U+FFFD.
    Ok(b.to_string_lossy().into_owned())
}

/// `user.Current()` = `lookupUnixUid(syscall.Getuid())`.
pub(crate) fn current_user() -> Result<User, UserError> {
    // SAFETY: getuid has no preconditions.
    #[allow(unsafe_code)]
    let uid = unsafe { libc::getuid() };
    let mut buf: Vec<libc::c_char> = vec![0; initial_size()];
    loop {
        // SAFETY: an all-zero passwd is a valid value of this plain C struct.
        #[allow(unsafe_code)]
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call; `buf.len()` is the buffer's size.
        #[allow(unsafe_code)]
        let errno =
            unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
        if errno == libc::ERANGE {
            let n = buf.len() * 2;
            if n > MAX_BUFFER_SIZE {
                return Err(UserError::Go(format!(
                    "user: lookup userid {uid}: internal buffer exceeds {MAX_BUFFER_SIZE} bytes"
                )));
            }
            buf = vec![0; n];
            continue;
        }
        if errno == libc::ENOENT || (errno == 0 && result.is_null()) {
            return Err(UserError::Go(format!("user: unknown userid {uid}")));
        }
        if errno != 0 {
            return Err(UserError::Go(format!(
                "user: lookup userid {uid}: {}",
                crate::errno::errno_text(i64::from(errno)).unwrap_or_default()
            )));
        }
        return Ok(User {
            uid: pwd.pw_uid.to_string(),
            username: c_string(pwd.pw_name)?,
            home_dir: c_string(pwd.pw_dir)?,
        });
    }
}
