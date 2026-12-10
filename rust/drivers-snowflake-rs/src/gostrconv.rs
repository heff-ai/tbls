//! The parts of Go's `strconv` the DSN parser uses, with Go's error texts.

use crate::errors::{Error, Result, go, unsupported};

fn quote(s: &str) -> Result<String> {
    datasource_rs::goquote::go_quote(s).map_err(|e| match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(r) => Error::Unsupported(r),
    })
}

fn syntax(func: &str, s: &str) -> Error {
    match quote(s) {
        Ok(q) => go(format!("strconv.{func}: parsing {q}: invalid syntax")),
        Err(e) => e,
    }
}

fn range(func: &str, s: &str) -> Error {
    match quote(s) {
        Ok(q) => go(format!("strconv.{func}: parsing {q}: value out of range")),
        Err(e) => e,
    }
}

/// Go `strconv.ParseBool`.
pub fn parse_bool(s: &str) -> Result<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(syntax("ParseBool", s)),
    }
}

/// Go `strconv.ParseInt(s, 10, 64)` reporting errors as `func` (`ParseInt` or `Atoi`).
fn parse_i64(func: &str, s: &str) -> Result<i64> {
    if s.is_empty() {
        return Err(syntax(func, s));
    }
    let b = s.as_bytes();
    let (neg, digits) = match b.first() {
        Some(b'+') => (false, &b[1..]),
        Some(b'-') => (true, &b[1..]),
        _ => (false, b),
    };
    if digits.is_empty() {
        return Err(syntax(func, s));
    }
    // ParseUint: a non-digit is a syntax error, an overflow a range error, whichever
    // comes first (Go returns at the first problem).
    let mut n: u64 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            return Err(syntax(func, s));
        }
        match n
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(c - b'0')))
        {
            Some(v) => n = v,
            None => return Err(range(func, s)),
        }
    }
    let cutoff: u64 = 1 << 63;
    if (!neg && n >= cutoff) || (neg && n > cutoff) {
        return Err(range(func, s));
    }
    if neg {
        if n == cutoff {
            return Ok(i64::MIN);
        }
        let v = i64::try_from(n).map_err(|_| unsupported("ParseInt overflow"))?;
        Ok(-v)
    } else {
        i64::try_from(n).map_err(|_| unsupported("ParseInt overflow"))
    }
}

/// The value Go's `strconv.Atoi` returns along with an error: the clamped bound for a range
/// error, 0 for a syntax error.
pub fn atoi_value_on_error(s: &str) -> i64 {
    match atoi(s) {
        Ok(v) => v,
        Err(Error::Go(m)) if m.ends_with("value out of range") => {
            if s.starts_with('-') {
                i64::MIN
            } else {
                i64::MAX
            }
        }
        Err(_) => 0,
    }
}

/// Go `strconv.ParseInt(s, 10, 64)`.
pub fn parse_int(s: &str) -> Result<i64> {
    parse_i64("ParseInt", s)
}

/// Go `strconv.Atoi` (64-bit `int`).
pub fn atoi(s: &str) -> Result<i64> {
    parse_i64("Atoi", s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        assert_eq!(
            parse_bool("yes").unwrap_err(),
            go("strconv.ParseBool: parsing \"yes\": invalid syntax")
        );
        assert_eq!(
            atoi("").unwrap_err(),
            go("strconv.Atoi: parsing \"\": invalid syntax")
        );
        assert_eq!(atoi("+12").unwrap(), 12);
        assert_eq!(atoi("-0").unwrap(), 0);
        assert_eq!(
            atoi("99999999999999999999").unwrap_err(),
            go("strconv.Atoi: parsing \"99999999999999999999\": value out of range")
        );
        assert_eq!(
            atoi("99999999999999999999x").unwrap_err(),
            go("strconv.Atoi: parsing \"99999999999999999999x\": value out of range")
        );
        assert_eq!(atoi("-9223372036854775808").unwrap(), i64::MIN);
        assert_eq!(
            parse_int("1_0").unwrap_err(),
            go("strconv.ParseInt: parsing \"1_0\": invalid syntax")
        );
    }
}
