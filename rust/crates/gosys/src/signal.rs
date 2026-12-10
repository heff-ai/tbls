//! `syscall.Signal.String()` (`syscall_unix.go`, `syscall_windows.go`): the table entry, else
//! `signal N`.

use crate::errno::lookup;
use crate::tables;
use crate::{Goarch, Goos};

fn table(goos: Goos, goarch: Goarch) -> &'static [&'static str] {
    match (goos, goarch) {
        (Goos::Linux, Goarch::Amd64) => tables::LINUX_AMD64_SIGNALS,
        (Goos::Linux, Goarch::Arm64) => tables::LINUX_ARM64_SIGNALS,
        (Goos::Darwin, Goarch::Amd64) => tables::DARWIN_AMD64_SIGNALS,
        (Goos::Darwin, Goarch::Arm64) => tables::DARWIN_ARM64_SIGNALS,
        (Goos::Windows, _) => tables::WINDOWS_SIGNALS,
    }
}

/// `syscall.Signal(n).String()` on `goos`/`goarch`.
pub fn signal_text_for(goos: Goos, goarch: Goarch, n: i64) -> String {
    match lookup(table(goos, goarch), n) {
        Some(s) => s.to_string(),
        None => format!("signal {n}"),
    }
}

/// `syscall.Signal(n).String()` on the running platform (`None` off the reproduced ones).
pub fn signal_text(n: i64) -> Option<String> {
    let (goos, goarch) = crate::platform()?;
    Some(signal_text_for(goos, goarch, n))
}
