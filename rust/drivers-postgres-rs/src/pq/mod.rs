//! The parts of `github.com/lib/pq` v1.12.3 (and of Go's `database/sql`) that tbls'
//! PostgreSQL driver relies on: DSN parsing (`connector.go`), connecting (`conn.go`
//! `Connector.open`, `ssl`, `startup`, `auth`), the simple and extended query protocols with
//! text-format results, error texts (`error.go`), and `pq.Array` scanning (`array.go`).
//!
//! Written on `std::net` (no async runtime).

pub mod array;
pub(crate) mod buf;
pub mod config;
pub mod conn;
pub mod netip;
#[cfg(not(any(target_os = "macos", windows)))]
mod passwd;
pub mod scan;
pub mod scram;
pub(crate) mod ssl;
pub(crate) mod strconv;
pub mod value;

use schema_rs::{Error, Result};

/// Go `%q` of a string (Go's bytes: a string may carry bytes that are not UTF-8 as
/// `schema_rs::gostr` escapes, ADR-018). Never fails; the `Result` is kept for the callers.
pub(crate) fn quote(s: &str) -> Result<String> {
    datasource_rs::goquote::go_quote_bytes(&schema_rs::gostr::unescape(s))
        .or_else(|_| Ok(format!("{s:?}")))
}

/// Where Go panics (ADR-024, D7): records Go's panic for the front door, which prints
/// Go's first line (`panic: <value>`) and exits 2; the error only carries the crash up.
pub(crate) fn crash(value: impl Into<String>) -> Error {
    Error::Unsupported(godiag::crash::panic(value))
}

/// A Go runtime error panic (`runtime error: ...`), see [`crash`].
pub(crate) fn runtime_crash(detail: impl std::fmt::Display) -> Error {
    crash(format!("runtime error: {detail}"))
}

/// An internal invariant of this port that cannot fail for a valid program state: an
/// ordinary error (exit 1), never a fallback to Go.
pub(crate) fn internal(reason: impl std::fmt::Display) -> Error {
    Error::Go(format!("pq: internal error: {reason}"))
}

/// Text from the server, a file or the environment: Go keeps the bytes in its strings;
/// bytes that are not UTF-8 are carried as `schema_rs::gostr` escapes (ADR-018).
pub(crate) fn go_text(b: &[u8]) -> String {
    schema_rs::gostr::from_go_bytes(b).into_owned()
}

/// [`go_text`] of a value that goes into the schema: escapes are noted for the driver
/// ([`take_go_bytes`]).
pub(crate) fn go_value(b: &[u8]) -> String {
    let s = schema_rs::gostr::from_go_bytes(b);
    if let std::borrow::Cow::Owned(_) = s {
        SAW_GO_BYTES.with(|c| c.set(true));
    }
    s.into_owned()
}

thread_local! {
    static SAW_GO_BYTES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether [`go_value`] escaped bytes since the last call (and resets the note).
pub(crate) fn take_go_bytes() -> bool {
    SAW_GO_BYTES.with(|c| c.replace(false))
}

pub(crate) fn go(msg: impl Into<String>) -> Error {
    Error::Go(msg.into())
}

/// ADR-018: a driver answer that carries Go's bytes (escaped values in the schema, or an
/// error text with escapes) is only handed out when the command prints them as Go's bytes
/// (`schema_rs::gostr::allow_go_bytes`, set by cmd-rs per command); `Ok(true)` asks the
/// caller to mark the schema. The same gate as `drivers-sqlite-rs` (cross-package: cmd-rs
/// switches it on for every command that prints a schema or a driver error).
pub(crate) fn go_bytes_gate(saw_values: bool, err: Option<&Error>) -> Result<bool> {
    let in_err = matches!(err, Some(Error::Go(m)) if schema_rs::gostr::has_escapes(m));
    if !saw_values && !in_err {
        return Ok(false);
    }
    if !schema_rs::gostr::go_bytes_allowed() {
        return Err(Error::Unsupported(
            "text that is not valid UTF-8 (this command does not print it as Go's bytes yet)"
                .into(),
        ));
    }
    Ok(saw_values)
}

/// `GODEBUG=fips140=only` (crypto/internal/fips140only.Enabled): the last `fips140` setting
/// of `GODEBUG` is `only`. Go then panics on non-approved algorithms: lib/pq's MD5 password
/// hash (`crypto/md5`) and an HMAC key shorter than 112 bits (SCRAM with a short password).
pub(crate) fn fips140_only() -> bool {
    let Some(v) = std::env::var_os("GODEBUG") else {
        return false;
    };
    let v = v.to_string_lossy();
    v.split(',')
        .rev()
        .find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k == "fips140").then(|| v.split('#').next().unwrap_or_default().to_string())
        })
        .is_some_and(|m| m == "only")
}
