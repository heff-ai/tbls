//! Small Go standard-library helpers whose texts show in mongo-go-driver errors:
//! `strconv.Quote` (`%q`), `strconv.Atoi` and its `NumError` texts, `url.QueryUnescape` /
//! `url.PathUnescape` and their `EscapeError` texts, `strconv.ParseBool`.

use schema_rs::{Error, Result};

/// `strconv.Quote` for text it reproduces exactly (ASCII, and non-ASCII letters, digits and
/// common punctuation, which Go prints as is); other text is Unsupported.
pub fn quote(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if c.is_ascii_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if c.is_ascii() => out.push(c),
            c if c.is_alphanumeric() => out.push(c),
            _ => {
                return Err(Error::Unsupported(
                    "Go's %q quoting of a non-ASCII character outside letters and digits".into(),
                ));
            }
        }
    }
    out.push('"');
    Ok(out)
}

/// `strconv.Atoi` (64-bit `int`): the value, or the `*NumError` text.
pub fn atoi(s: &str) -> std::result::Result<i64, String> {
    let fail = |what: &str| -> Result<String> { Ok(format!("strconv.Atoi: parsing {}: {what}", quote(s)?)) };
    let bad = |what: &str| -> String {
        match fail(what) {
            Ok(t) => t,
            Err(_) => String::new(),
        }
    };
    let b = s.as_bytes();
    if b.is_empty() {
        return Err(bad("invalid syntax"));
    }
    let (neg, digits) = match b.first() {
        Some(b'+') => (false, b.get(1..).unwrap_or_default()),
        Some(b'-') => (true, b.get(1..).unwrap_or_default()),
        _ => (false, b),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(bad("invalid syntax"));
    }
    let mut v: i128 = 0;
    for &d in digits {
        v = v * 10 + i128::from(d - b'0');
        if v > i128::from(i64::MAX) + 1 {
            return Err(bad("value out of range"));
        }
    }
    let v = if neg { -v } else { v };
    i64::try_from(v).map_err(|_| bad("value out of range"))
}

/// True when [`atoi`]'s error text could not be built exactly (a quoting it declines).
pub fn atoi_text_ok(e: &str) -> bool {
    !e.is_empty()
}

fn unhex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Go `url.unescape` in query-component (`plus`) or path-segment mode: the bytes, or the
/// `EscapeError` text (`invalid URL escape "%zz"`).
pub fn unescape_bytes(s: &str, plus: bool) -> std::result::Result<Vec<u8>, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b.get(i).copied() {
            Some(b'%') => {
                let (Some(h), Some(l)) = (
                    b.get(i + 1).copied().and_then(unhex),
                    b.get(i + 2).copied().and_then(unhex),
                ) else {
                    let rest = b.get(i..).unwrap_or_default();
                    let bad = rest.get(..3.min(rest.len())).unwrap_or_default();
                    let bad = String::from_utf8_lossy(bad).into_owned();
                    return Err(match quote(&bad) {
                        Ok(q) => format!("invalid URL escape {q}"),
                        Err(_) => String::new(),
                    });
                };
                out.push(h << 4 | l);
                i += 3;
            }
            Some(b'+') if plus => {
                out.push(b' ');
                i += 1;
            }
            Some(c) => {
                out.push(c);
                i += 1;
            }
            None => break,
        }
    }
    Ok(out)
}

/// [`unescape_bytes`] as a Rust string: an escape error is `Err(Some(text))` (empty text when
/// it cannot be reproduced), bytes that are not UTF-8 are `Err(None)`.
pub fn unescape(s: &str, plus: bool) -> std::result::Result<String, Option<String>> {
    let b = unescape_bytes(s, plus).map_err(Some)?;
    String::from_utf8(b).map_err(|_| None)
}

/// `strconv.ParseBool`.
pub fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// Go's `time.Duration.String()` for whole seconds and milliseconds (what the driver's
/// messages print: `90s`, `1m30s`, `10s`, `500ms`).
pub fn duration_string(nanos: i128) -> String {
    if nanos == 0 {
        return "0s".to_string();
    }
    let neg = nanos < 0;
    let mut u = nanos.unsigned_abs();
    let mut out = String::new();
    if u < 1_000_000_000 {
        // Sub-second: ns, µs or ms with a fraction.
        let (unit, div) = if u < 1_000 {
            ("ns", 1u128)
        } else if u < 1_000_000 {
            ("µs", 1_000)
        } else {
            ("ms", 1_000_000)
        };
        out.push_str(&frac(u, div));
        out.push_str(unit);
    } else {
        let h = u / 3_600_000_000_000;
        u -= h * 3_600_000_000_000;
        let m = u / 60_000_000_000;
        u -= m * 60_000_000_000;
        if h > 0 {
            out.push_str(&format!("{h}h"));
        }
        if h > 0 || m > 0 {
            out.push_str(&format!("{m}m"));
        }
        out.push_str(&frac(u, 1_000_000_000));
        out.push('s');
    }
    if neg {
        out.insert(0, '-');
    }
    out
}

fn frac(v: u128, div: u128) -> String {
    let whole = v / div;
    let mut rem = v % div;
    if rem == 0 {
        return whole.to_string();
    }
    let mut digits = String::new();
    let mut d = div;
    while rem > 0 && d > 1 {
        d /= 10;
        digits.push(char::from(b'0' + u8::try_from(rem / d).unwrap_or(0)));
        rem %= d;
    }
    let digits = digits.trim_end_matches('0');
    format!("{whole}.{digits}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_texts() {
        assert_eq!(atoi("+5"), Ok(5));
        assert_eq!(atoi("-0"), Ok(0));
        assert_eq!(
            atoi("x1"),
            Err(r#"strconv.Atoi: parsing "x1": invalid syntax"#.to_string())
        );
        assert_eq!(
            atoi("99999999999999999999"),
            Err(r#"strconv.Atoi: parsing "99999999999999999999": value out of range"#.to_string())
        );
        assert_eq!(atoi("-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(
            unescape_bytes("a%zzb", false),
            Err(r#"invalid URL escape "%zz""#.to_string())
        );
        assert_eq!(
            unescape_bytes("a%2", false),
            Err(r#"invalid URL escape "%2""#.to_string())
        );
        assert_eq!(unescape_bytes("a+b%41", true), Ok(b"a bA".to_vec()));
        assert_eq!(unescape_bytes("a+b", false), Ok(b"a+b".to_vec()));
        assert_eq!(quote("a\"b\\\n").unwrap(), r#""a\"b\\\n""#);
        assert_eq!(duration_string(90_000_000_000), "1m30s");
        assert_eq!(duration_string(10_000_000_000), "10s");
        assert_eq!(duration_string(1_500_000_000), "1.5s");
        assert_eq!(duration_string(3_600_000_000_000), "1h0m0s");
    }
}
