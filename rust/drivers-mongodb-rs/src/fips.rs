//! Go's FIPS 140-3 "only" mode (`GODEBUG=fips140=only`, read by gohttp as Go's
//! `crypto/internal/fips140` does; every other GODEBUG setting is ignored, D6): the
//! non-approved primitives mongo-go-driver uses then panic in Go 1.27.3's `crypto` packages,
//! and the process dies (exit 2). The port records the same panic (ADR-024, D7) at the same
//! points: `godiag` prints Go's first line.

use schema_rs::{Error, Result};

/// `fips140only.Enforced()`.
pub(crate) fn only() -> bool {
    gohttp::fips140_mode().as_deref() == Some("only")
}

fn crash(msg: &str) -> Error {
    Error::Unsupported(godiag::crash::panic(msg))
}

/// `md5.New()` ... `Sum`: `crypto/md5`'s `checkSum` panics.
pub(crate) fn md5() -> Result<()> {
    if only() {
        return Err(crash(
            "crypto/md5: use of MD5 is not allowed in FIPS 140-only mode",
        ));
    }
    Ok(())
}

/// `crypto/hmac.New(h, key)`: the key length is checked first, then the hash (SHA-2 and
/// SHA-3 are approved).
pub(crate) fn hmac(key_len: usize, sha2: bool) -> Result<()> {
    if !only() {
        return Ok(());
    }
    if key_len < 112 / 8 {
        return Err(crash(
            "crypto/hmac: use of keys shorter than 112 bits is not allowed in FIPS 140-only mode",
        ));
    }
    if !sha2 {
        return Err(crash(
            "crypto/hmac: use of hash functions other than SHA-2 or SHA-3 is not allowed in FIPS 140-only mode",
        ));
    }
    Ok(())
}
