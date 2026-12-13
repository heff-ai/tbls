//! Go's bytes in Rust strings (ADR-018): text from the server that is not UTF-8 (values,
//! column names, error messages) is carried as `schema_rs::gostr` escapes, and Go's
//! number and time formatting for the values go-sql-driver hands to `database/sql`.

use schema_rs::{Error, Result};

/// Go's string of `b` (escaped where not UTF-8).
pub(crate) fn go_text(b: &[u8]) -> String {
    schema_rs::gostr::from_go_bytes(b).into_owned()
}

thread_local! {
    static SAW_GO_BYTES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// [`go_text`] of a value that goes into the schema: escapes are noted ([`take_go_bytes`]).
pub(crate) fn go_value(b: &[u8]) -> String {
    let s = schema_rs::gostr::from_go_bytes(b);
    if let std::borrow::Cow::Owned(_) = s {
        SAW_GO_BYTES.with(|c| c.set(true));
    }
    s.into_owned()
}

/// Go's bytes of a driver string for the wire (DSN parts, queries, arguments): every
/// escape (`schema_rs::gostr`, `config_rs::argbytes`; one escape per byte that is not
/// UTF-8, collision-free) is its byte, as Go's string holds it (`testdb%FF` sends 0xFF).
pub(crate) fn wire(s: &str) -> std::borrow::Cow<'_, [u8]> {
    schema_rs::gostr::unescape(s)
}

/// Whether [`go_value`] escaped bytes since the last call (and resets the note).
pub(crate) fn take_go_bytes() -> bool {
    SAW_GO_BYTES.with(|c| c.replace(false))
}

/// ADR-018: whether a driver answer carries Go's bytes (escaped values in the schema, or an
/// error text with escapes); `Ok(true)` asks the caller to mark the schema
/// (`Schema::holds_go_bytes`). The front door turns `schema_rs::gostr::allow_go_bytes` on
/// for every command before anything runs, so such an answer is always printed as Go's
/// bytes (formerly a stop for library callers without the switch; never a fallback).
pub(crate) fn go_bytes_gate(saw_values: bool, _err: Option<&Error>) -> Result<bool> {
    Ok(saw_values)
}

/// Go `strconv.FormatFloat(f, 'g', -1, bits)` (`fmt` `%v` and database/sql's `asString` of
/// a float32 / float64).
pub(crate) fn format_float(f: f64, bits: u32) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.into();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0" } else { "0" }.into();
    }
    // The shortest digits that round-trip at this precision: "1.2345e3".
    let e = if bits == 32 {
        format!("{:e}", (f as f32).abs())
    } else {
        format!("{:e}", f.abs())
    };
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i64 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let nd = digits.len() as i64;
    let mut out = String::new();
    if f < 0.0 {
        out.push('-');
    }
    // %e when the exponent is < -4 or >= 6 (eprec 6 for the shortest form).
    if !(-4..6).contains(&exp) {
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        let a = exp.unsigned_abs();
        if a < 10 {
            out.push('0');
        }
        out.push_str(&a.to_string());
        return out;
    }
    let dp = exp + 1;
    if dp <= 0 {
        out.push_str("0.");
        for _ in 0..(-dp) {
            out.push('0');
        }
        out.push_str(&digits);
    } else if nd <= dp {
        out.push_str(&digits);
        for _ in 0..(dp - nd) {
            out.push('0');
        }
    } else {
        let (a, b) = digits.split_at(dp as usize);
        out.push_str(a);
        out.push('.');
        out.push_str(b);
    }
    out
}

/// `GODEBUG=fips140=only` (crypto/internal/fips140only.Enabled): the last `fips140` setting
/// of `GODEBUG` is `only`. Go then refuses non-approved algorithms (SHA-1, MD5, short HMAC
/// keys): go-sql-driver's `mysql_native_password` panics, RSA-OAEP with SHA-1 fails.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_like_go() {
        for (f, bits, s) in [
            (1.5, 64, "1.5"),
            (1e6, 64, "1e+06"),
            (123456.0, 64, "123456"),
            (0.1, 32, "0.1"),
            (f64::from(0.1f32), 64, "0.10000000149011612"),
            (3.4e38, 32, "3.4e+38"),
            (-2.5e-7, 64, "-2.5e-07"),
        ] {
            assert_eq!(format_float(f, bits), s, "{f} {bits}");
        }
    }
}
