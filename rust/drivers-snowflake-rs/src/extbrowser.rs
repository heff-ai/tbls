//! `authenticator=externalbrowser` (gosnowflake `authexternalbrowser.go`:
//! `authenticateByExternalBrowser`, `doAuthenticateByExternalBrowser`, `getIdpURLProofKey`,
//! `getLoginURL`), ADR-020 item 1.
//!
//! A loopback listener on a free port; the IdP URL and proof key from
//! `/session/authenticator-request` (`disableConsoleLogin`, the default) or the console login
//! URL with a fresh proof key; the browser opened on that URL ([`crate::browser::open_browser`]);
//! the SAML token from the callback ([`crate::browser::receive_external_browser_callback`]),
//! `url.QueryUnescape`d. The whole flow is bounded by `externalBrowserTimeout` (default
//! 120 s; `authentication timed out`). The login request then carries
//! `AUTHENTICATOR=EXTERNALBROWSER`, the proof key and the token; with
//! `clientStoreTemporaryCredential` the ID token from the cache (`AUTHENTICATOR=ID_TOKEN`)
//! replaces the browser, and the ID token of a successful login is cached.

use std::time::Instant;

use serde_json::Value;

use crate::auth::LoginInput;
use crate::browser::{AccountUrl, Callback};
use crate::config::Bool;
use crate::errors::{Result, SQL_STATE_CONNECTION_REJECTED, SnowflakeError, go, unsupported};
use crate::gojson::{JsonWriter, field, field_bool, field_str};
use crate::responses::{AUTH_RESPONSE, AUTH_RESPONSE_MAIN};
use crate::rest::Rest;

/// `consoleLoginRequestPath`.
const CONSOLE_LOGIN_REQUEST_PATH: &str = "/console/login";

/// What the browser step produced for the login request.
#[derive(Debug, Clone, Default)]
pub struct BrowserLogin {
    /// `sc.idToken` (from the credential cache).
    pub id_token: String,
    /// The unescaped SAML token.
    pub saml_response: Vec<u8>,
    pub proof_key: Vec<u8>,
}

fn timed_out() -> crate::errors::Error {
    go("authentication timed out")
}

/// `getIdpURLProofKey`'s request body (`authRequest` without session parameters).
fn idp_request_body(input: &LoginInput, authenticator: &str, port: u16) -> Vec<u8> {
    let cfg = input.cfg;
    let mut w = JsonWriter::new();
    w.begin_object();
    w.key("data");
    w.begin_object_value();
    w.key("CLIENT_APP_ID");
    w.string("Go");
    w.key("CLIENT_APP_VERSION");
    w.string(crate::rest::SNOWFLAKE_GO_DRIVER_VERSION);
    w.key("SVN_REVISION");
    w.string("");
    w.key("ACCOUNT_NAME");
    w.string(&cfg.account);
    if !cfg.user.is_empty() {
        w.key("LOGIN_NAME");
        w.string(&cfg.user);
    }
    w.key("AUTHENTICATOR");
    w.string(authenticator);
    crate::auth::write_client_env(
        &mut w,
        input.env,
        &crate::auth::ClientEnvFields {
            application: &cfg.application,
            application_path: "",
            ocsp_mode: "",
            oauth_type: "",
            cert_revocation_check_mode: "",
            platform_disabled: false,
        },
    );
    w.key("BROWSER_MODE_REDIRECT_PORT");
    w.string(&port.to_string());
    w.end_object();
    w.end_object();
    w.finish().into_bytes()
}

/// `getIdpURLProofKey`: the SSO URL and proof key.
fn get_idp_url_proof_key(
    rest: &Rest,
    input: &LoginInput,
    authenticator: &str,
    port: u16,
) -> Result<(String, String)> {
    let respd: Value =
        crate::okta::post_auth_saml(rest, idp_request_body(input, authenticator, port))?;
    if !field_bool(&respd, &AUTH_RESPONSE, "success") {
        rest.logger
            .error("authexternalbrowser.go:148", "Authentication FAILED", None);
        rest.set_tokens("", "", -1);
        let code = field_str(&respd, &AUTH_RESPONSE, "code");
        let n = crate::gostrconv::atoi(&code)?;
        return Err(SnowflakeError::with_state(
            n,
            SQL_STATE_CONNECTION_REJECTED,
            field_str(&respd, &AUTH_RESPONSE, "message"),
        )
        .into());
    }
    let data = field(&respd, &AUTH_RESPONSE, "data")
        .cloned()
        .unwrap_or(Value::Null);
    Ok((
        field_str(&data, &AUTH_RESPONSE_MAIN, "ssoUrl"),
        field_str(&data, &AUTH_RESPONSE_MAIN, "proofKey"),
    ))
}

/// `generateProofKey`: 32 bytes of `crypto/rand`, standard base64.
fn generate_proof_key() -> Result<String> {
    use base64::Engine;
    let mut b = [0u8; 32];
    // crypto/rand never fails on the platforms tbls ships for.
    getrandom::getrandom(&mut b)
        .map_err(|e| crate::errors::internal(format!("no OS random source: {e}")))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(b))
}

/// `getLoginURL`: the console login URL and its proof key.
fn get_login_url(rest: &Rest, user: &str, port: u16) -> Result<(String, String)> {
    let proof_key = generate_proof_key()?;
    let mut params = datasource_rs::neturl::Values::new();
    for (k, v) in [
        ("login_name", user.to_string()),
        ("browser_mode_redirect_port", port.to_string()),
        ("proof_key", proof_key.clone()),
    ] {
        params.entry(k.to_string()).or_default().push(v);
    }
    let u = rest.full_url(CONSOLE_LOGIN_REQUEST_PATH, Some(&params));
    Ok((u.string(), proof_key))
}

/// `authenticateByExternalBrowser`: the SAML token and the proof key.
pub fn authenticate_by_external_browser(
    rest: &Rest,
    input: &LoginInput,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let cfg = input.cfg;
    let deadline = Instant::now() + cfg.external_browser_timeout.std();
    let listener = crate::browser::create_local_tcp_listener(0, &rest.logger)?;
    let port = listener
        .local_addr()
        // A bound listener always has its address.
        .map_err(|e| crate::errors::internal(format!("listener address: {e}")))?
        .port();
    let (login_url, proof_key) = if cfg.disable_console_login == Bool::True {
        get_idp_url_proof_key(rest, input, cfg.authenticator.as_str(), port)?
    } else {
        get_login_url(rest, &cfg.user, port)?
    };
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    let logger = rest.logger.clone();
    let url = login_url.clone();
    match crate::browser::with_deadline(deadline, move || {
        crate::browser::open_browser(&url, &logger)
    }) {
        None => return Err(timed_out()),
        Some(r) => r?,
    }
    let account = AccountUrl {
        scheme: rest.protocol.clone(),
        host: rest.host.clone(),
        port: rest.port.to_string(),
    };
    let encoded = match crate::browser::receive_external_browser_callback(
        listener,
        &account,
        &cfg.application,
        deadline,
        &rest.logger,
    )? {
        Callback::Token(t) => t,
        Callback::TimedOut => return Err(timed_out()),
    };
    let saml = match gohttp::url::query_unescape(&encoded) {
        Ok(s) => s,
        Err(gohttp::Error::Go(e)) => {
            rest.logger.error(
                "authexternalbrowser.go:510",
                &format!("unable to unescape saml response. err: {e}"),
                None,
            );
            return Err(go(e));
        }
        Err(gohttp::Error::Unsupported(u)) => return Err(unsupported(u)),
    };
    Ok((saml.into_bytes(), proof_key.into_bytes()))
}
