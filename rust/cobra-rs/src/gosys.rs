//! Go's `syscall.Errno.Error()` and `syscall.Signal.String()` texts of the running platform
//! (`zerrors_{linux,darwin}_*.go`, `FormatMessageW` on windows), from the shared `gosys`
//! crate. `None` where the platform is not reproduced (the caller declines).

/// `syscall.Errno(n).Error()`.
pub fn errno_text(n: i32) -> Option<String> {
    gosys::errno::errno_text(i64::from(n))
}
