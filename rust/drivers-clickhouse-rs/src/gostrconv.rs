//! Go `strconv` (`ParseBool`, `Atoi`, `ParseInt`, `ParseUint`) and `time.ParseDuration`
//! with their exact error texts, as clickhouse-go's DSN parsing reports them.

use schema_rs::{Error, Result};

/// `strconv.Quote` (datasource-rs's port; `Unsupported` for runes it cannot classify).
pub(crate) fn quote(s: &str) -> Result<String> {
    datasource_rs::goquote::go_quote(s).map_err(|e| match e {
        datasource_rs::Error::Go(t) | datasource_rs::Error::Unsupported(t) => Error::Unsupported(t),
    })
}

/// `*strconv.NumError` text.
fn num_error(func: &str, s: &str, range: bool) -> Result<String> {
    Ok(format!(
        "strconv.{func}: parsing {}: {}",
        quote(s)?,
        if range {
            "value out of range"
        } else {
            "invalid syntax"
        }
    ))
}

/// `Ok(Ok(v))`, `Ok(Err(go error text))`, or `Err(Unsupported)` when the text cannot be
/// reproduced.
pub(crate) type GoResult<T> = Result<std::result::Result<T, String>>;

/// `strconv.ParseBool`.
pub(crate) fn parse_bool(s: &str) -> GoResult<bool> {
    Ok(match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(num_error("ParseBool", s, false)?),
    })
}

/// `strconv.ParseUint(s, 10, bit_size)` (`bit_size` 0 = 64).
pub(crate) fn parse_uint(s: &str, bit_size: u32) -> GoResult<u64> {
    parse_uint_as("ParseUint", s, s, bit_size)
}

fn parse_uint_as(func: &str, s: &str, s0: &str, bit_size: u32) -> GoResult<u64> {
    let bits = if bit_size == 0 { 64 } else { bit_size };
    let max: u64 = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    if s.is_empty() {
        return Ok(Err(num_error(func, s0, false)?));
    }
    let cutoff = u64::MAX / 10 + 1;
    let mut n: u64 = 0;
    for c in s.bytes() {
        if !c.is_ascii_digit() {
            return Ok(Err(num_error(func, s0, false)?));
        }
        let d = u64::from(c - b'0');
        if n >= cutoff {
            return Ok(Err(num_error(func, s0, true)?));
        }
        n *= 10;
        let n1 = n.wrapping_add(d);
        if n1 < n || n1 > max {
            return Ok(Err(num_error(func, s0, true)?));
        }
        n = n1;
    }
    Ok(Ok(n))
}

/// `strconv.ParseInt(s, 10, bit_size)` (`bit_size` 0 = 64).
pub(crate) fn parse_int(s: &str, bit_size: u32) -> GoResult<i64> {
    parse_int_as("ParseInt", s, bit_size)
}

fn parse_int_as(func: &str, s0: &str, bit_size: u32) -> GoResult<i64> {
    if s0.is_empty() {
        return Ok(Err(num_error(func, s0, false)?));
    }
    let (neg, s) = match s0.as_bytes().first() {
        Some(b'+') => (false, &s0[1..]),
        Some(b'-') => (true, &s0[1..]),
        _ => (false, s0),
    };
    let bits = if bit_size == 0 { 64 } else { bit_size };
    let un = match parse_uint_as(func, s, s0, bits)? {
        Ok(v) => v,
        Err(e) => {
            if !e.ends_with("value out of range") {
                return Ok(Err(e));
            }
            // ParseUint's maxVal for this bit size.
            if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            }
        }
    };
    let cutoff = 1u64 << (bits - 1);
    if !neg && un >= cutoff {
        return Ok(Err(num_error(func, s0, true)?));
    }
    if neg && un > cutoff {
        return Ok(Err(num_error(func, s0, true)?));
    }
    // un <= cutoff <= 2^63 here.
    let v = if neg {
        0i64.wrapping_sub_unsigned(un)
    } else {
        i64::try_from(un).unwrap_or(i64::MAX)
    };
    Ok(Ok(v))
}

/// `strconv.Atoi` (64-bit `int`).
pub(crate) fn atoi(s: &str) -> GoResult<i64> {
    if !s.is_empty() && s.len() < 19 {
        let b = s.as_bytes();
        let digits = match b.first() {
            Some(b'+') | Some(b'-') => &b[1..],
            _ => b,
        };
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Ok(Err(num_error("Atoi", s, false)?));
        }
    }
    parse_int_as("Atoi", s, 0)
}

/// `time`'s own `quote` for duration errors.
fn time_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for (i, c) in s.char_indices() {
        if (c as u32) >= 0x80 || c < ' ' {
            for b in s.as_bytes().get(i..i + c.len_utf8()).unwrap_or_default() {
                out.push_str(&format!("\\x{b:02x}"));
            }
        } else {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out.push('"');
    out
}

/// `time.ParseDuration` (nanoseconds) with its error texts.
pub(crate) fn parse_duration(orig: &str) -> std::result::Result<i64, String> {
    let invalid = || format!("time: invalid duration {}", time_quote(orig));
    let mut s = orig;
    let mut neg = false;
    if let Some(c) = s.as_bytes().first()
        && (*c == b'-' || *c == b'+')
    {
        neg = *c == b'-';
        s = &s[1..];
    }
    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(invalid());
    }
    let mut d: u64 = 0;
    const LIMIT: u64 = 1 << 63;
    while !s.is_empty() {
        let b = s.as_bytes();
        if !(b[0] == b'.' || b[0].is_ascii_digit()) {
            return Err(invalid());
        }
        let mut i = 0;
        let mut v: u64 = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            if v > LIMIT / 10 {
                return Err(invalid());
            }
            v = v * 10 + u64::from(b[i] - b'0');
            if v > LIMIT {
                return Err(invalid());
            }
            i += 1;
        }
        let pre = i != 0;
        s = &s[i..];
        let (mut f, mut scale, mut post) = (0u64, 1f64, false);
        if s.as_bytes().first() == Some(&b'.') {
            s = &s[1..];
            let b = s.as_bytes();
            let mut i = 0;
            let mut overflow = false;
            while i < b.len() && b[i].is_ascii_digit() {
                if !overflow {
                    if f > (LIMIT - 1) / 10 {
                        overflow = true;
                    } else {
                        let y = f * 10 + u64::from(b[i] - b'0');
                        if y > LIMIT {
                            overflow = true;
                        } else {
                            f = y;
                            scale *= 10.0;
                        }
                    }
                }
                i += 1;
            }
            post = i != 0;
            s = &s[i..];
        }
        if !pre && !post {
            return Err(invalid());
        }
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() && !(b[i] == b'.' || b[i].is_ascii_digit()) {
            i += 1;
        }
        if i == 0 {
            return Err(format!(
                "time: missing unit in duration {}",
                time_quote(orig)
            ));
        }
        let u = &s[..i];
        s = &s[i..];
        let unit: u64 = match u {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => {
                return Err(format!(
                    "time: unknown unit {} in duration {}",
                    time_quote(u),
                    time_quote(orig)
                ));
            }
        };
        if v > LIMIT / unit {
            return Err(invalid());
        }
        v *= unit;
        if f > 0 {
            #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
            let frac = (f as f64 * (unit as f64 / scale)) as u64;
            v += frac;
            if v > LIMIT {
                return Err(invalid());
            }
        }
        d += v;
        if d > LIMIT {
            return Err(invalid());
        }
    }
    if neg {
        return Ok(0i64.wrapping_sub_unsigned(d));
    }
    i64::try_from(d).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e<T: std::fmt::Debug>(r: GoResult<T>) -> String {
        match r {
            Ok(Err(t)) => t,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn strconv_texts() {
        assert_eq!(
            e(parse_bool("yes")),
            "strconv.ParseBool: parsing \"yes\": invalid syntax"
        );
        assert_eq!(parse_bool("True").ok(), Some(Ok(true)));
        assert_eq!(
            e(atoi("12x")),
            "strconv.Atoi: parsing \"12x\": invalid syntax"
        );
        assert_eq!(e(atoi("")), "strconv.Atoi: parsing \"\": invalid syntax");
        assert_eq!(
            e(atoi("99999999999999999999")),
            "strconv.Atoi: parsing \"99999999999999999999\": value out of range"
        );
        assert_eq!(atoi("-0012").ok(), Some(Ok(-12)));
        assert_eq!(atoi("+7").ok(), Some(Ok(7)));
        assert_eq!(
            e(parse_int("128", 8)),
            "strconv.ParseInt: parsing \"128\": value out of range"
        );
        assert_eq!(parse_int("-128", 8).ok(), Some(Ok(-128)));
        assert_eq!(
            e(parse_int("+", 8)),
            "strconv.ParseInt: parsing \"+\": invalid syntax"
        );
        assert_eq!(
            e(parse_uint("256", 8)),
            "strconv.ParseUint: parsing \"256\": value out of range"
        );
        assert_eq!(
            e(parse_uint("+1", 8)),
            "strconv.ParseUint: parsing \"+1\": invalid syntax"
        );
        assert_eq!(
            e(parse_uint("999x", 8)),
            "strconv.ParseUint: parsing \"999x\": value out of range"
        );
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("1.5s"), Ok(1_500_000_000));
        assert_eq!(parse_duration("-2m"), Ok(-120_000_000_000));
        assert_eq!(
            parse_duration("5"),
            Err("time: missing unit in duration \"5\"".into())
        );
        assert_eq!(
            parse_duration("5q"),
            Err("time: unknown unit \"q\" in duration \"5q\"".into())
        );
        assert_eq!(
            parse_duration(""),
            Err("time: invalid duration \"\"".into())
        );
    }
}
