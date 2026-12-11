//! What gosnowflake reports about the client in the login request's `CLIENT_ENVIRONMENT`
//! (`newAuthRequestClientEnvironment`): the fields the port still sends.
//!
//! ADR-019: Go also reports `OS_DETAILS` (`/etc/os-release`), `ISA`, `CORE_LOAD_ERROR`,
//! `CGO_ENABLED`, `LINKING_MODE` (`/proc/self/exe` parsed as ELF) and `LIBC_FAMILY` /
//! `LIBC_VERSION` (`/proc/self/maps` and the libc's ELF version definitions). All are
//! `omitempty` descriptive fields the login does not need (Go itself leaves them out on
//! other systems or builds); the port computes and sends none of them.

use crate::errors::Result;
#[cfg(any(target_os = "linux", not(any(unix, windows))))]
use crate::errors::unsupported;

/// The fields that do not depend on the configuration.
#[derive(Debug, Clone, Default)]
pub struct ClientEnv {
    pub os: String,
    pub os_version: String,
}

pub fn client_env() -> Result<ClientEnv> {
    Ok(ClientEnv {
        os: crate::rest::goos().to_string(),
        os_version: os_version()?,
    })
}

/// `getOSVersion` on Linux: `uname` sysname + "-" + release (Go panics if uname fails),
/// read from procfs (the kernel's `utsname` fields).
#[cfg(target_os = "linux")]
fn os_version() -> Result<String> {
    let read = |p: &str| -> Result<String> {
        std::fs::read_to_string(p)
            .map(|s| s.trim_end_matches('\n').to_string())
            .map_err(|e| unsupported(format!("reading {p}: {e}")))
    };
    Ok(format!(
        "{}-{}",
        read("/proc/sys/kernel/ostype")?,
        read("/proc/sys/kernel/osrelease")?
    ))
}

/// `getOSVersion` on other Unix systems (`unix.Uname`, through rustix: libc on macOS).
#[cfg(all(unix, not(target_os = "linux")))]
fn os_version() -> Result<String> {
    let u = rustix::system::uname();
    // unix.ByteSliceToString: up to the first NUL (CStr), bytes as they are.
    let s = |c: &std::ffi::CStr| String::from_utf8_lossy(c.to_bytes()).into_owned();
    Ok(format!("{}-{}", s(u.sysname()), s(u.release())))
}

/// `getWindowsOSVersion`: the `CurrentVersion` registry key's values.
#[cfg(windows)]
fn os_version() -> Result<String> {
    Ok(crate::winreg::windows_os_version())
}

#[cfg(not(any(unix, windows)))]
fn os_version() -> Result<String> {
    Err(unsupported("CLIENT_ENVIRONMENT OS_VERSION on this OS"))
}
