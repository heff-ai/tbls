//! The parts of Go's `strconv` the DSN parser uses, with Go's error texts.

use crate::errors::{Error, Result, go};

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
        // n < 1<<63 here.
        let v = i64::try_from(n).map_err(|_| crate::errors::internal("ParseInt bound"))?;
        Ok(-v)
    } else {
        i64::try_from(n).map_err(|_| crate::errors::internal("ParseInt bound"))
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

/// Go `encoding/base64` `DecodeString` of the standard (`url == false`) or URL alphabet,
/// with `=` padding or without (`pad`): the bytes, or the `CorruptInputError` text.
pub fn b64_decode(src: &[u8], url: bool, pad: bool) -> std::result::Result<Vec<u8>, String> {
    let map = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' if !url => 62,
            b'/' if !url => 63,
            b'-' if url => 62,
            b'_' if url => 63,
            _ => return None,
        })
    };
    let corrupt = |at: usize| format!("illegal base64 data at input byte {at}");
    let nl = |c: u8| c == b'\n' || c == b'\r';
    let mut out = Vec::with_capacity(src.len() / 4 * 3 + 3);
    let mut si = 0usize;
    while si < src.len() {
        let mut dbuf = [0u32; 4];
        let mut dlen = 4usize;
        let mut err: Option<String> = None;
        let mut j = 0usize;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return Ok(out);
                }
                if j == 1 || pad {
                    return Err(corrupt(si - j));
                }
                dlen = j;
                break;
            }
            let c = src[si];
            si += 1;
            if let Some(v) = map(c) {
                dbuf[j] = v;
                j += 1;
                continue;
            }
            if nl(c) {
                continue;
            }
            if !pad || c != b'=' {
                return Err(corrupt(si - 1));
            }
            match j {
                0 | 1 => return Err(corrupt(si - 1)),
                2 => {
                    while si < src.len() && nl(src[si]) {
                        si += 1;
                    }
                    if si == src.len() {
                        return Err(corrupt(src.len()));
                    }
                    if src[si] != b'=' {
                        return Err(corrupt(si - 1));
                    }
                    si += 1;
                }
                _ => {}
            }
            while si < src.len() && nl(src[si]) {
                si += 1;
            }
            if si < src.len() {
                err = Some(corrupt(si));
            }
            dlen = j;
            break;
        }
        let val = (dbuf[0] << 18) | (dbuf[1] << 12) | (dbuf[2] << 6) | dbuf[3];
        let bytes = [(val >> 16) as u8, (val >> 8) as u8, val as u8];
        out.extend_from_slice(&bytes[..dlen.saturating_sub(1)]);
        if let Some(e) = err {
            return Err(e);
        }
        if dlen < 4 {
            break;
        }
    }
    Ok(out)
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
