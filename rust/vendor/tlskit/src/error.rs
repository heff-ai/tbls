//! The error type and the TLS alert descriptions.
//!
//! `Error` payloads are `&'static str` and never carry input data, so a key, a ticket or a plaintext octet cannot
//! reach a log through an error. `Alert` holds the `AlertDescription` code points read from RFC 9846 section 6
//! (the TLS 1.3 enumeration); alerts that only TLS 1.2 defines are carried as `Alert::Unknown` until their rows
//! read the TLS 1.2 text.

use core::fmt;

/// A TLS alert description, the second octet of an alert message.
///
/// Code points are those of the RFC 9846 section 6 enumeration. Every value not listed is `Unknown` and, as the
/// specification says, is treated as an error alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Alert {
    /// `close_notify` (0).
    CloseNotify,
    /// `unexpected_message` (10).
    UnexpectedMessage,
    /// `bad_record_mac` (20).
    BadRecordMac,
    /// `record_overflow` (22).
    RecordOverflow,
    /// `handshake_failure` (40).
    HandshakeFailure,
    /// `bad_certificate` (42).
    BadCertificate,
    /// `unsupported_certificate` (43).
    UnsupportedCertificate,
    /// `certificate_revoked` (44).
    CertificateRevoked,
    /// `certificate_expired` (45).
    CertificateExpired,
    /// `certificate_unknown` (46).
    CertificateUnknown,
    /// `illegal_parameter` (47).
    IllegalParameter,
    /// `unknown_ca` (48).
    UnknownCa,
    /// `access_denied` (49).
    AccessDenied,
    /// `decode_error` (50).
    DecodeError,
    /// `decrypt_error` (51).
    DecryptError,
    /// `protocol_version` (70).
    ProtocolVersion,
    /// `insufficient_security` (71).
    InsufficientSecurity,
    /// `internal_error` (80).
    InternalError,
    /// `inappropriate_fallback` (86).
    InappropriateFallback,
    /// `user_canceled` (90).
    UserCanceled,
    /// `missing_extension` (109).
    MissingExtension,
    /// `unsupported_extension` (110).
    UnsupportedExtension,
    /// `unrecognized_name` (112).
    UnrecognizedName,
    /// `bad_certificate_status_response` (113).
    BadCertificateStatusResponse,
    /// `unknown_psk_identity` (115).
    UnknownPskIdentity,
    /// `certificate_required` (116).
    CertificateRequired,
    /// `general_error` (117).
    GeneralError,
    /// `no_renegotiation` (100), defined by RFC 5246 section 7.2 (TLS 1.2 only; RFC 9846 does not list it).
    NoRenegotiation,
    /// `no_application_protocol` (120).
    NoApplicationProtocol,
    /// A code point this crate does not name; the value is the octet as received.
    Unknown(u8),
}

impl Alert {
    /// The alert for a wire octet. Total: an unlisted value becomes `Unknown`.
    #[must_use]
    pub const fn from_u8(code: u8) -> Self {
        match code {
            0 => Self::CloseNotify,
            10 => Self::UnexpectedMessage,
            20 => Self::BadRecordMac,
            22 => Self::RecordOverflow,
            40 => Self::HandshakeFailure,
            42 => Self::BadCertificate,
            43 => Self::UnsupportedCertificate,
            44 => Self::CertificateRevoked,
            45 => Self::CertificateExpired,
            46 => Self::CertificateUnknown,
            47 => Self::IllegalParameter,
            48 => Self::UnknownCa,
            49 => Self::AccessDenied,
            50 => Self::DecodeError,
            51 => Self::DecryptError,
            70 => Self::ProtocolVersion,
            71 => Self::InsufficientSecurity,
            80 => Self::InternalError,
            86 => Self::InappropriateFallback,
            90 => Self::UserCanceled,
            109 => Self::MissingExtension,
            110 => Self::UnsupportedExtension,
            112 => Self::UnrecognizedName,
            113 => Self::BadCertificateStatusResponse,
            115 => Self::UnknownPskIdentity,
            116 => Self::CertificateRequired,
            117 => Self::GeneralError,
            100 => Self::NoRenegotiation,
            120 => Self::NoApplicationProtocol,
            other => Self::Unknown(other),
        }
    }

    /// The wire octet of this alert.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::CloseNotify => 0,
            Self::UnexpectedMessage => 10,
            Self::BadRecordMac => 20,
            Self::RecordOverflow => 22,
            Self::HandshakeFailure => 40,
            Self::BadCertificate => 42,
            Self::UnsupportedCertificate => 43,
            Self::CertificateRevoked => 44,
            Self::CertificateExpired => 45,
            Self::CertificateUnknown => 46,
            Self::IllegalParameter => 47,
            Self::UnknownCa => 48,
            Self::AccessDenied => 49,
            Self::DecodeError => 50,
            Self::DecryptError => 51,
            Self::ProtocolVersion => 70,
            Self::InsufficientSecurity => 71,
            Self::InternalError => 80,
            Self::InappropriateFallback => 86,
            Self::UserCanceled => 90,
            Self::MissingExtension => 109,
            Self::UnsupportedExtension => 110,
            Self::UnrecognizedName => 112,
            Self::BadCertificateStatusResponse => 113,
            Self::UnknownPskIdentity => 115,
            Self::CertificateRequired => 116,
            Self::GeneralError => 117,
            Self::NoRenegotiation => 100,
            Self::NoApplicationProtocol => 120,
            Self::Unknown(code) => code,
        }
    }

    /// Whether the alert is a closure alert rather than an error alert. `user_canceled` is a closure alert in
    /// RFC 9846 section 6.1; everything else, unknown values included, is an error alert.
    #[must_use]
    pub const fn is_closure(self) -> bool {
        matches!(self, Self::CloseNotify | Self::UserCanceled)
    }
}

/// Why an operation failed. Payloads are fixed strings that name the rule, never the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ended before a complete item; more octets may complete it.
    Truncated,
    /// The input is complete but breaks a rule of the specification.
    Invalid(&'static str),
    /// The input is well formed but asks for something this crate does not implement.
    Unsupported(&'static str),
    /// A length or count exceeds the limit the specification or this crate sets.
    TooLong(&'static str),
    /// The peer sent, or the engine must send, this alert.
    Alert(Alert),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated input"),
            Self::Invalid(why) => write!(f, "invalid: {why}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::TooLong(what) => write!(f, "too long: {what}"),
            Self::Alert(alert) => write!(f, "alert {alert:?} ({})", alert.to_u8()),
        }
    }
}

impl core::error::Error for Error {}

/// The result type of this crate.
pub type Result<T> = core::result::Result<T, Error>;
