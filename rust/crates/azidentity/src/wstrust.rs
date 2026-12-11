//! MSAL v1.8.0's WS-Trust flow for a federated user realm (`ActiveDirectoryPassword` with an
//! account whose realm is `Federated`): the MEX document, the WS-Trust 1.3 username/password
//! request and the SAML bearer grant.
//!
//! OPEN (wave 11, P6): not ported yet; reported in the feature-parity ledger. Go signs in
//! through the federation server here.

use crate::msal::{Fail, MsalErr, UserRealm};
use crate::pipeline::Pipeline;

/// The token of a federated account (not ported yet: an error that says so).
pub(crate) fn federated_token(
    _p: &Pipeline,
    _token_endpoint: &str,
    realm: &UserRealm,
    _client_id: &str,
    _username: &str,
    _password: &str,
    _scopes: &[String],
) -> Result<String, Fail> {
    Err(Fail::Go(MsalErr::plain(format!(
        "problem getting mex doc from federated url({}): WS-Trust sign-in for federated accounts is not implemented in this build",
        realm.federation_metadata_url
    ))))
}
