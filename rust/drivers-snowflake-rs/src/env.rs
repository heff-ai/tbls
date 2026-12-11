//! What gosnowflake reports about the client in the login request's `CLIENT_ENVIRONMENT`
//! (`newAuthRequestClientEnvironment`): the fields the port still sends.
//!
//! ADR-019: Go also reports `OS_DETAILS` (`/etc/os-release`), `ISA`, `CORE_LOAD_ERROR`,
//! `CGO_ENABLED`, `LINKING_MODE` (`/proc/self/exe` parsed as ELF) and `LIBC_FAMILY` /
//! `LIBC_VERSION` (`/proc/self/maps` and the libc's ELF version definitions). All are
//! `omitempty` descriptive fields the login does not need (Go itself leaves them out on
//! other systems or builds); the port computes and sends none of them.
//!
//! ADR-019: `OS_VERSION` is the host's kernel or Windows release in Go (`getOSVersion`:
//! `uname` sysname + "-" + release, e.g. `Linux-6.8.0-45-generic`; `getWindowsOSVersion`:
//! the `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` product name and build). The
//! login does not use it, but the key is not `omitempty`, so the port sends `unknown` (as
//! for `APPLICATION_PATH`) and reads neither `uname` nor the registry.

use crate::errors::Result;

/// The `OS_VERSION` the port sends (ADR-019).
pub const OS_VERSION: &str = "unknown";

/// The fields that do not depend on the configuration.
#[derive(Debug, Clone, Default)]
pub struct ClientEnv {
    pub os: String,
    pub os_version: String,
}

pub fn client_env() -> Result<ClientEnv> {
    Ok(ClientEnv {
        os: crate::rest::goos().to_string(),
        os_version: OS_VERSION.to_string(),
    })
}
