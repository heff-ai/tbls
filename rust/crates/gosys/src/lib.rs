//! Go 1.27.3's OS-dependent standard-library behavior that shows in tbls' output, for the
//! platforms tbls is released for (`.goreleaser/`: linux amd64/arm64, darwin amd64/arm64,
//! windows amd64), in one place:
//!
//! - [`errno`], `syscall.Errno.Error()` per GOOS/GOARCH (`zerrors_{linux,darwin}_*.go`; on
//!   windows the invented errnos of `zerrors_windows.go` and `FormatMessageW` with Go's
//!   arguments for every other number) and the `syscall.E*` constants;
//! - [`signal`], `syscall.Signal.String()`;
//! - [`oserror`], `*os.PathError`, `*os.LinkError`, `*os.SyscallError` texts from a Rust
//!   [`std::io::Error`];
//! - [`process`], `(*os.ProcessState).String()` (`exit status N`, `signal: killed`, windows'
//!   hexadecimal exit codes);
//! - [`osfile`], `os.Rename`'s system call (`MoveFileExW` on windows);
//! - [`filelock`], windows `LockFileEx`/`UnlockFileEx` byte-range locks and mapped-view
//!   copies (SQLite's win32 VFS locks and `-shm` access, for drivers-sqlite-rs' writes);
//! - [`user`], `os/user.Current()` on darwin (libSystem's `getpwuid_r`) and lib/pq's windows
//!   user name (`GetUserNameExW`);
//! - [`registry`], string values under `HKEY_LOCAL_MACHINE` (`golang.org/x/sys/windows/registry`
//!   `OpenKey` + `GetStringValue`, `RegGetValueW`), for gcpauth's windows machine checks;
//! - [`filepath`], `path/filepath` and `internal/filepathlite` for Unix and Windows (`Clean`,
//!   `Join`, `Split`, `Dir`, `Base`, `Ext`, `IsAbs`, `VolumeName` with drive letters, UNC and
//!   `\\?\` / `\\.\` device paths, `SplitList` with windows' quotes), and `Abs` / `os.Getwd`
//!   for the running OS.
//!
//! Every function that depends on the running platform selects it with `cfg(target_os)` /
//! `cfg(target_arch)`; the `*_for` variants take the platform as an argument so the tables of
//! all platforms are tested on any host. Whatever is not reproduced on a platform answers
//! `None` (the caller declines).
//!
//! Proof: `probes/gen.sh` generates [`tables`] and `tests/golden/` from build-tag-free copies
//! of Go's tables (the linux/amd64 copy is checked against the real `syscall` package);
//! `tests/filepath.rs` compares the Unix and Windows path functions with Go's own (real
//! `path/filepath` for Unix, a build-tag-free copy of the Windows sources) over a generated
//! corpus. What needs a real macOS or Windows machine is listed in the README.

#[cfg(target_os = "macos")]
mod darwin;
pub mod errno;
pub mod filelock;
pub mod filepath;
pub mod oserror;
pub mod osfile;
pub mod process;
pub mod registry;
pub mod signal;
pub mod tables;
pub mod user;
#[cfg(windows)]
mod winapi;
pub mod wintz;

/// A Go `GOOS` this crate has tables for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Goos {
    Linux,
    Darwin,
    Windows,
}

/// A Go `GOARCH` this crate has tables for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Goarch {
    Amd64,
    Arm64,
}

/// The `GOOS` of the running build, if it is one Go's tables are reproduced for.
pub const GOOS: Option<Goos> = if cfg!(target_os = "linux") {
    Some(Goos::Linux)
} else if cfg!(target_os = "macos") {
    Some(Goos::Darwin)
} else if cfg!(target_os = "windows") {
    Some(Goos::Windows)
} else {
    None
};

/// The `GOARCH` of the running build, if it is one Go's tables are reproduced for.
pub const GOARCH: Option<Goarch> = if cfg!(target_arch = "x86_64") {
    Some(Goarch::Amd64)
} else if cfg!(target_arch = "aarch64") {
    Some(Goarch::Arm64)
} else {
    None
};

/// The running platform, if both its GOOS and GOARCH are reproduced.
pub fn platform() -> Option<(Goos, Goarch)> {
    Some((GOOS?, GOARCH?))
}
