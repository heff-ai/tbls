//! Go's `syscall.Errno.Error()` texts of the running platform, from the shared `gosys`
//! tables (`zerrors_linux_*.go`, `zerrors_darwin_*.go`; `FormatMessageW` on windows).

/// `syscall.Errno(n).Error()` on the running platform. Off the platforms `gosys` covers
/// (linux, darwin, windows on amd64/arm64) it is `errno <n>`; gonet's entry points decline
/// there before any error is printed.
pub fn errno_text(n: i32) -> String {
    gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| format!("errno {n}"))
}

/// The running OS's `syscall.E*` constants (as `i32`, the type `std::io::Error` uses).
pub mod consts {
    macro_rules! c {
        ($($name:ident),*) => {
            $(
                #[allow(missing_docs)]
                pub const $name: i32 = gosys::errno::consts::$name as i32;
            )*
        };
    }
    c!(EINVAL, EISDIR, EMFILE);
}
