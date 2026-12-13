//! Go's `syscall.Errno.Error()` and `syscall.Signal.String()` texts of the running platform
//! (`zerrors_{linux,darwin}_*.go`, `FormatMessageW` on windows), from the shared `gosys`
//! crate. `None` on a platform without Go's tables.

/// `syscall.Errno(n).Error()`.
pub fn errno_text(n: i32) -> Option<String> {
    gosys::errno::errno_text(i64::from(n))
}
