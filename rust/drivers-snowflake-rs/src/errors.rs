//! gosnowflake's `SnowflakeError` (`internal/errors/errors.go`) and the error codes and
//! messages this port produces.

pub use schema_rs::{Error, Result};

/// `SnowflakeError` with its `Error()` text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnowflakeError {
    pub number: i64,
    pub sql_state: String,
    pub query_id: String,
    /// The message, already formatted with its `MessageArgs`.
    pub message: String,
    /// `IncludeQueryID`: `Error()` puts the query id before the message.
    pub include_query_id: bool,
}

/// Go `fmt.Sprintf("%06d", n)` for an `int`.
pub fn fmt06(n: i64) -> String {
    if n < 0 {
        // Go pads after the sign: -1 -> "-00001".
        format!("-{:05}", n.unsigned_abs())
    } else {
        format!("{n:06}")
    }
}

impl SnowflakeError {
    pub fn new(number: i64, message: impl Into<String>) -> Self {
        SnowflakeError {
            number,
            message: message.into(),
            ..Default::default()
        }
    }

    pub fn with_state(number: i64, sql_state: &str, message: impl Into<String>) -> Self {
        SnowflakeError {
            number,
            sql_state: sql_state.to_string(),
            message: message.into(),
            ..Default::default()
        }
    }

    /// `(*SnowflakeError).Error()`.
    pub fn text(&self) -> String {
        if !self.sql_state.is_empty() {
            if self.include_query_id {
                return format!(
                    "{} ({}): {}: {}",
                    fmt06(self.number),
                    self.sql_state,
                    self.query_id,
                    self.message
                );
            }
            return format!(
                "{} ({}): {}",
                fmt06(self.number),
                self.sql_state,
                self.message
            );
        }
        if self.include_query_id {
            return format!(
                "{}: {}: {}",
                fmt06(self.number),
                self.query_id,
                self.message
            );
        }
        format!("{}: {}", fmt06(self.number), self.message)
    }
}

impl From<SnowflakeError> for Error {
    fn from(e: SnowflakeError) -> Self {
        Error::Go(e.text())
    }
}

/// Shorthand for an exact Go error text.
pub fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

/// An internal error: a state the code cannot reach for any input (an invariant the
/// callers keep). Printed like any error (exit status 1); never a fallback to Go.
pub fn internal(reason: impl Into<String>) -> Error {
    Error::Go(format!(
        "internal error: snowflake driver: {}",
        reason.into()
    ))
}

/// Passes a shared crate's decline through (gohttp, gonet, goexec, awscore,
/// datasource-rs): this crate creates none of its own.
pub fn unsupported(reason: impl Into<String>) -> Error {
    Error::Unsupported(reason.into())
}

// Error codes (internal/errors/errors.go).
pub const ERR_CODE_EMPTY_ACCOUNT: i64 = 260000;
pub const ERR_CODE_EMPTY_USERNAME: i64 = 260001;
pub const ERR_CODE_EMPTY_PASSWORD: i64 = 260002;
pub const ERR_CODE_FAILED_TO_PARSE_HOST: i64 = 260003;
pub const ERR_CODE_FAILED_TO_PARSE_PORT: i64 = 260004;
pub const ERR_CODE_SERVICE_UNAVAILABLE: i64 = 260007;
pub const ERR_CODE_FAILED_TO_CONNECT: i64 = 260008;
pub const ERR_CODE_PRIVATE_KEY_PARSE_ERROR: i64 = 260010;
pub const ERR_CODE_FAILED_TO_PARSE_AUTHENTICATOR: i64 = 260011;
pub const ERR_CODE_EMPTY_OAUTH_PARAMETERS: i64 = 260017;
pub const ERR_CODE_MISSING_TLS_CONFIG: i64 = 260019;
pub const ERR_CODE_EMPTY_TOKEN: i64 = 260020;
pub const ERR_CODE_HOST_WITH_SCHEME: i64 = 260021;
pub const ERR_CODE_WIF_NON_SNOWFLAKE_HOST: i64 = 260022;
pub const ERR_CODE_INVALID_ACCOUNT_IDENTIFIER: i64 = 260023;
pub const ERR_FAILED_TO_POST_QUERY: i64 = 261000;
pub const ERR_FAILED_TO_RENEW_SESSION: i64 = 261001;
pub const ERR_FAILED_TO_CLOSE_SESSION: i64 = 261003;
pub const ERR_FAILED_TO_AUTH: i64 = 261004;
pub const ERR_FAILED_TO_HEARTBEAT: i64 = 261010;
pub const ERR_FAILED_TO_GET_CHUNK: i64 = 262000;

// SQL states (sqlstate.go).
pub const SQL_STATE_CONNECTION_WAS_NOT_ESTABLISHED: &str = "08001";
pub const SQL_STATE_CONNECTION_REJECTED: &str = "08004";
pub const SQL_STATE_CONNECTION_FAILURE: &str = "08006";

// Server codes (errors.go).
pub const QUERY_IN_PROGRESS_CODE: &str = "333333";
pub const QUERY_IN_PROGRESS_ASYNC_CODE: &str = "333334";
pub const SESSION_EXPIRED_CODE: &str = "390112";
pub const INVALID_OAUTH_ACCESS_TOKEN_CODE: &str = "390303";
pub const EXPIRED_OAUTH_ACCESS_TOKEN_CODE: &str = "390318";
pub const ERR_MISSING_ACCESS_TOKEN_BUT_REFRESH_TOKEN_PRESENT: &str = "260018";

pub fn err_empty_account() -> SnowflakeError {
    SnowflakeError::new(ERR_CODE_EMPTY_ACCOUNT, "account is empty")
}

pub fn err_empty_username() -> SnowflakeError {
    SnowflakeError::new(ERR_CODE_EMPTY_USERNAME, "user is empty")
}

pub fn err_empty_password() -> SnowflakeError {
    SnowflakeError::new(ERR_CODE_EMPTY_PASSWORD, "password is empty")
}

pub fn err_empty_token() -> SnowflakeError {
    SnowflakeError::new(
        ERR_CODE_EMPTY_TOKEN,
        "token is empty: set Token or TokenFilePath",
    )
}

pub fn err_empty_oauth_parameters() -> SnowflakeError {
    SnowflakeError::new(
        ERR_CODE_EMPTY_OAUTH_PARAMETERS,
        "client ID or client secret are empty",
    )
}

pub fn err_host_with_scheme(host: &str) -> SnowflakeError {
    SnowflakeError::new(
        ERR_CODE_HOST_WITH_SCHEME,
        format!(
            "host includes a URL scheme (e.g. \"https://\"). Specify the hostname only, without a scheme prefix. Use \"myorg-myaccount.snowflakecomputing.com\" instead of \"https://myorg-myaccount.snowflakecomputing.com\". Got: {host}"
        ),
    )
}

pub fn err_wif_non_snowflake_host(host: &str) -> SnowflakeError {
    SnowflakeError::new(
        ERR_CODE_WIF_NON_SNOWFLAKE_HOST,
        format!(
            "WORKLOAD_IDENTITY requires a recognized Snowflake host (*.snowflakecomputing.com, .cn or .mil). Got: {host}"
        ),
    )
}
