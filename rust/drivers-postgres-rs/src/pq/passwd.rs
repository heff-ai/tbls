//! Go's cgo `os/user.Current()` on linux and the other unix systems (`cgo_lookup_unix.go`):
//! `getpwuid_r(getuid())` through the C library (NSS: `/etc/passwd`, LDAP, sssd, ...), with
//! Go's buffer sizes (`sysconf(_SC_GETPW_R_SIZE_MAX)`, 1024 when that is not positive or above
//! 1 MiB, doubled on `ERANGE` up to 1 MiB) and errors (`user: unknown userid N`,
//! `user: lookup userid N: <errno text>`). The reference build of tbls has cgo enabled.
#![allow(unsafe_code)]

use crate::pq::go_text;

const MAX_BUFFER_SIZE: usize = 1 << 20;

fn initial_size() -> usize {
    // SAFETY: sysconf has no preconditions.
    let sz = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    if sz == -1 {
        return 1024;
    }
    match usize::try_from(sz) {
        Ok(n) if n > 0 && n <= MAX_BUFFER_SIZE => n,
        _ => MAX_BUFFER_SIZE,
    }
}

fn c_string(p: *const libc::c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: getpwuid_r filled `p` with a NUL-terminated string inside the caller's buffer,
    // which is alive while this runs.
    let b = unsafe { std::ffi::CStr::from_ptr(p) };
    go_text(b.to_bytes())
}

/// `user.Current()`: (`Username`, `HomeDir`), or Go's error text.
pub(crate) fn current_user() -> Result<(String, String), String> {
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let mut buf: Vec<libc::c_char> = vec![0; initial_size()];
    loop {
        // SAFETY: an all-zero passwd is a valid value of this plain C struct.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call; `buf.len()` is the buffer's size.
        let errno =
            unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
        if errno == libc::ERANGE {
            let n = buf.len() * 2;
            if n > MAX_BUFFER_SIZE {
                return Err(format!(
                    "user: lookup userid {uid}: internal buffer exceeds {MAX_BUFFER_SIZE} bytes"
                ));
            }
            buf = vec![0; n];
            continue;
        }
        if errno == libc::ENOENT || (errno == 0 && result.is_null()) {
            return Err(format!("user: unknown userid {uid}"));
        }
        if errno != 0 {
            return Err(format!(
                "user: lookup userid {uid}: {}",
                gosys::errno::errno_text(i64::from(errno)).unwrap_or_default()
            ));
        }
        return Ok((c_string(pwd.pw_name), c_string(pwd.pw_dir)));
    }
}
