//! Pure-Rust port of the Microsoft Entra ID (Azure AD) token acquisition that tbls reaches
//! through go-mssqldb's `azuread` connector (`azuresql://`, `fedauth=`): azidentity v1.14.1,
//! azcore v1.23.1's HTTP pipeline (telemetry, retries) and microsoft-authentication-library-
//! for-go (MSAL) v1.8.0's confidential, public and managed identity clients, on
//! `crates/gohttp` (Go's `net/http` and `crypto/tls`).
//!
//! Every request is the one Go sends (method, URL, headers, form body); every error is
//! azidentity's text. What this crate does not reproduce is `Error::Unsupported` (the caller
//! falls back to Go), notably every flow that runs an external program (Azure CLI, Azure
//! Developer CLI, Azure PowerShell) or a browser (ADR-020).
//!
//! The process environment is read through a [`Getenv`] so callers can supply Go's view of
//! it (variables earlier DSNs set with `os.Setenv`).

#![forbid(unsafe_code)]

mod cert;
mod creds;
pub mod gostr;
mod jsonfmt;
mod mi;
mod msal;
mod pipeline;

pub use cert::{Certificate, PrivateKey, parse_certificates};
pub use creds::{
    Credential, ManagedId, Options, chained_or_default, new_client_assertion_credential,
    new_client_certificate_credential, new_client_secret_credential, new_default_azure_credential,
    new_environment_credential, new_managed_identity_credential, new_username_password_credential,
    new_workload_identity_credential,
};

/// An error: `Go(text)` is exactly what Go's `err.Error()` prints; `Unsupported(why)` means
/// the caller must fall back to the Go original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Go(String),
    Unsupported(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Go(m) => f.write_str(m),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Go's view of the environment: `os.LookupEnv` (`None`: unset).
pub type Getenv<'a> = &'a dyn Fn(&str) -> Option<String>;

/// `os.Getenv`: unset and empty are the same.
pub(crate) fn getenv(env: Getenv<'_>, key: &str) -> String {
    env(key).unwrap_or_default()
}

pub(crate) fn unsupported<T>(why: impl Into<String>) -> Result<T> {
    Err(Error::Unsupported(why.into()))
}

impl From<gohttp::Error> for Error {
    fn from(e: gohttp::Error) -> Error {
        match e {
            gohttp::Error::Go(m) => Error::Go(m),
            gohttp::Error::Unsupported(m) => Error::Unsupported(m),
        }
    }
}

/// azcore's internal logging (`AZURE_SDK_GO_LOGGING=all` prints timestamped log lines to
/// stderr): user-configurable logging is a feature (ADR-019), not reproduced yet.
pub(crate) fn check_logging(env: Getenv<'_>) -> Result<()> {
    if getenv(env, "AZURE_SDK_GO_LOGGING") == "all" {
        return unsupported("AZURE_SDK_GO_LOGGING=all (azcore log lines on stderr)");
    }
    Ok(())
}
