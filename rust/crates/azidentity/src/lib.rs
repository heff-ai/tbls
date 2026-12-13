//! Pure-Rust port of the Microsoft Entra ID (Azure AD) token acquisition that tbls reaches
//! through go-mssqldb's `azuread` connector (`azuresql://`, `fedauth=`): azidentity v1.14.1,
//! azcore v1.23.1's HTTP pipeline (telemetry, retries) and microsoft-authentication-library-
//! for-go (MSAL) v1.8.0's confidential, public and managed identity clients, on
//! `crates/gohttp` (Go's `net/http` and `crypto/tls`).
//!
//! Every request is the one Go sends (method, URL, headers, form body); every error is
//! azidentity's text (a meaningful text where Go's is an internal decoder diagnostic and both
//! fail). The developer tools (Azure CLI, Azure Developer CLI, Azure PowerShell) and the
//! browser / device code sign-ins run as Go runs them (ADR-020). Nothing falls back to Go.
//!
//! The process environment is read through a [`Getenv`] so callers can supply Go's view of
//! it (variables earlier DSNs set with `os.Setenv`).

#![deny(unsafe_code)]

mod azlog;
mod cert;
mod creds;
mod devtools;
pub mod gostr;
mod jsonfmt;
mod jsonv;
mod mi;
mod msal;
mod pipeline;
mod pkcs12;
mod public;
mod wstrust;

pub use cert::{Certificate, PrivateKey, parse_certificates};
pub use creds::{
    Credential, ManagedId, Options, chained_or_default, new_azure_cli_credential,
    new_azure_developer_cli_credential, new_azure_pipelines_credential,
    new_azure_powershell_credential, new_client_assertion_credential,
    new_client_certificate_credential, new_client_secret_credential, new_default_azure_credential,
    new_device_code_credential, new_environment_credential, new_interactive_browser_credential,
    new_managed_identity_credential, new_on_behalf_of_credential_with_assertion,
    new_on_behalf_of_credential_with_certificate, new_on_behalf_of_credential_with_secret,
    new_username_password_credential, new_workload_identity_credential,
};

/// An error: `Go(text)` is what Go's `err.Error()` prints.
///
/// `Internal` (a port bug) is kept only so that callers written against the earlier API still
/// compile; this crate never returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Go(String),
    Internal(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Go(m) => f.write_str(m),
            Error::Internal(m) => f.write_str(m),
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

impl From<gohttp::Error> for Error {
    fn from(e: gohttp::Error) -> Error {
        match e {
            gohttp::Error::Go(m) | gohttp::Error::Internal(m) => Error::Go(m),
        }
    }
}
