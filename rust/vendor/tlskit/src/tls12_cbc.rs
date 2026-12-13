//! The CBC-HMAC cipher suites of the TLS 1.2 client: the code points, the suite parameters, the explicit-IV
//! entropy hand-off and the [`Config`] helper that enables them. Sources and mutation checks are in
//! `docs/notes/cbc12.md`.
//!
//! The six suites are `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_{128,256}_CBC_SHA` (RFC 8422 section 6) and
//! `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_{128_CBC_SHA256,256_CBC_SHA384}` (RFC 5289 section 3.1). They are never in
//! [`Config::default`]: the caller enables them with [`Config::with_cbc_suites`], which appends them last, after
//! every AEAD suite (decision D2: a server may offer nothing else). The record protection itself (MAC then
//! encrypt, the data-independent MAC over every candidate length, one `bad_record_mac`) is
//! [`crate::record::Tls12Protection::AesCbcHmac`]; this module only chooses its parameters.
//!
//! `encrypt_then_mac` (RFC 7366) is not offered and so never negotiated: the engine refuses a `ServerHello` that
//! carries it as an unsolicited extension.

use crate::record::Entropy;
use crate::tls12::{Config, Random};
use crate::tls12_msg::{Bulk, CipherSuite, KeyExchange, PrfHash, SuiteParams};

impl CipherSuite {
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA` (RFC 8422 section 6). Off unless enabled by the caller.
    pub const ECDHE_ECDSA_AES_128_CBC_SHA: Self = Self(0xc009);
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA` (RFC 8422 section 6).
    pub const ECDHE_ECDSA_AES_256_CBC_SHA: Self = Self(0xc00a);
    /// `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` (RFC 8422 section 6).
    pub const ECDHE_RSA_AES_128_CBC_SHA: Self = Self(0xc013);
    /// `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA` (RFC 8422 section 6).
    pub const ECDHE_RSA_AES_256_CBC_SHA: Self = Self(0xc014);
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256` (RFC 5289 section 3.1).
    pub const ECDHE_ECDSA_AES_128_CBC_SHA256: Self = Self(0xc023);
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384` (RFC 5289 section 3.1).
    pub const ECDHE_ECDSA_AES_256_CBC_SHA384: Self = Self(0xc024);
    /// `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` (RFC 5289 section 3.1).
    pub const ECDHE_RSA_AES_128_CBC_SHA256: Self = Self(0xc027);
    /// `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384` (RFC 5289 section 3.1).
    pub const ECDHE_RSA_AES_256_CBC_SHA384: Self = Self(0xc028);

    /// The CBC-HMAC suites in the order [`Config::with_cbc_suites`] offers them: SHA-256 and SHA-384 MACs before
    /// the SHA-1 ones, ECDSA before RSA, AES-128 before AES-256 within one MAC.
    pub const CBC_SUITES: [Self; 8] = [
        Self::ECDHE_ECDSA_AES_128_CBC_SHA256,
        Self::ECDHE_RSA_AES_128_CBC_SHA256,
        Self::ECDHE_ECDSA_AES_256_CBC_SHA384,
        Self::ECDHE_RSA_AES_256_CBC_SHA384,
        Self::ECDHE_ECDSA_AES_128_CBC_SHA,
        Self::ECDHE_RSA_AES_128_CBC_SHA,
        Self::ECDHE_ECDSA_AES_256_CBC_SHA,
        Self::ECDHE_RSA_AES_256_CBC_SHA,
    ];
}

/// The parameters of a CBC-HMAC suite code point, or `None`. The PRF is SHA-256 for the `_SHA` and `_SHA256`
/// suites (RFC 5246 section 5: the default for every suite that names none) and SHA-384 for `_SHA384`
/// (RFC 5289 section 3.1).
#[must_use]
pub(crate) const fn cbc_params(code: u16) -> Option<SuiteParams> {
    let (kx, bulk, prf) = match code {
        0xc009 => (
            KeyExchange::EcdheEcdsa,
            Bulk::Aes128CbcSha1,
            PrfHash::Sha256,
        ),
        0xc00a => (
            KeyExchange::EcdheEcdsa,
            Bulk::Aes256CbcSha1,
            PrfHash::Sha256,
        ),
        0xc013 => (KeyExchange::EcdheRsa, Bulk::Aes128CbcSha1, PrfHash::Sha256),
        0xc014 => (KeyExchange::EcdheRsa, Bulk::Aes256CbcSha1, PrfHash::Sha256),
        0xc023 => (
            KeyExchange::EcdheEcdsa,
            Bulk::Aes128CbcSha256,
            PrfHash::Sha256,
        ),
        0xc024 => (
            KeyExchange::EcdheEcdsa,
            Bulk::Aes256CbcSha384,
            PrfHash::Sha384,
        ),
        0xc027 => (
            KeyExchange::EcdheRsa,
            Bulk::Aes128CbcSha256,
            PrfHash::Sha256,
        ),
        0xc028 => (
            KeyExchange::EcdheRsa,
            Bulk::Aes256CbcSha384,
            PrfHash::Sha384,
        ),
        _ => return None,
    };
    Some(SuiteParams { kx, bulk, prf })
}

impl Config {
    /// Enables the CBC-HMAC suites: appends [`CipherSuite::CBC_SUITES`] after the current list (so they are offered
    /// last), skipping any already present. Without this call, or an explicit entry in
    /// [`Config::cipher_suites`], no CBC suite is offered.
    #[must_use]
    pub fn with_cbc_suites(mut self) -> Self {
        for s in CipherSuite::CBC_SUITES {
            if !self.cipher_suites.contains(&s) {
                self.cipher_suites.push(s);
            }
        }
        self
    }
}

/// Lends the handshake engine's [`Random`] to the record sender for one write, so that the CBC explicit IV comes from
/// the one caller-supplied source, in program order, without a second owner of it (a second owner would need a lock,
/// and the engine is `Send` without one).
pub(crate) struct Lent<'a>(pub(crate) &'a mut (dyn Random + Send));

impl Entropy for Lent<'_> {
    fn fill(&mut self, out: &mut [u8]) {
        self.0.fill(out);
    }
}
