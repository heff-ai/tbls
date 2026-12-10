//! The Go `strconv` parsers lib/pq uses for DSN values, with Go's exact error texts.

use crate::pq::quote;
use schema_rs::Result;

/// Go `strconv.ParseUint(s, 10, bit_size)`; the error is `*NumError.Error()`.
pub(crate) fn parse_uint(
    func: &str,
    s: &str,
    bit_size: u32,
) -> Result<std::result::Result<u64, String>> {
    let max: u64 = if bit_size >= 64 {
        u64::MAX
    } else {
        (1u64 << bit_size) - 1
    };
    let syntax = || -> Result<std::result::Result<u64, String>> {
        Ok(Err(format!(
            "strconv.{func}: parsing {}: invalid syntax",
            quote(s)?
        )))
    };
    let range = || -> Result<std::result::Result<u64, String>> {
        Ok(Err(format!(
            "strconv.{func}: parsing {}: value out of range",
            quote(s)?
        )))
    };
    if s.is_empty() {
        return syntax();
    }
    // cutoff = maxUint64/10 + 1 (base 10)
    let cutoff = u64::MAX / 10 + 1;
    let mut n: u64 = 0;
    for c in s.bytes() {
        if !c.is_ascii_digit() {
            return syntax();
        }
        let d = u64::from(c - b'0');
        if n >= cutoff {
            return range();
        }
        n *= 10;
        let n1 = n.wrapping_add(d);
        if n1 < n || n1 > max {
            return range();
        }
        n = n1;
    }
    Ok(Ok(n))
}

/// Go `strconv.ParseInt(s, 10, 64)`.
pub(crate) fn parse_int64(s: &str) -> Result<std::result::Result<i64, String>> {
    let syntax = || -> Result<std::result::Result<i64, String>> {
        Ok(Err(format!(
            "strconv.ParseInt: parsing {}: invalid syntax",
            quote(s)?
        )))
    };
    let range = || -> Result<std::result::Result<i64, String>> {
        Ok(Err(format!(
            "strconv.ParseInt: parsing {}: value out of range",
            quote(s)?
        )))
    };
    if s.is_empty() {
        return syntax();
    }
    let (neg, digits) = match s.as_bytes()[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    let un = match parse_uint("ParseInt", digits, 64)? {
        Ok(n) => n,
        Err(e) => {
            // Go re-labels the inner error with the original string.
            return if e.ends_with("value out of range") {
                range()
            } else {
                syntax()
            };
        }
    };
    let cutoff = 1u64 << 63;
    if !neg && un >= cutoff {
        return range();
    }
    if neg && un > cutoff {
        return range();
    }
    let n = if neg {
        (un as i64).wrapping_neg()
    } else {
        un as i64
    };
    Ok(Ok(n))
}

/// lib/pq `pqutil.ParseBool`.
pub(crate) fn parse_bool(s: &str) -> Result<std::result::Result<bool, String>> {
    Ok(match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" | "yes" | "on" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" | "no" | "off" => Ok(false),
        _ => Err(format!(
            "strconv.ParseBool: parsing {}: invalid syntax",
            quote(s)?
        )),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uint_like_go() {
        let p = |s: &str| parse_uint("ParseUint", s, 16).unwrap_or(Err("?".into()));
        assert_eq!(p("5432"), Ok(5432));
        assert_eq!(p("65535"), Ok(65535));
        assert_eq!(
            p("65536"),
            Err("strconv.ParseUint: parsing \"65536\": value out of range".into())
        );
        assert_eq!(
            p("99999x"),
            Err("strconv.ParseUint: parsing \"99999x\": value out of range".into())
        );
        assert_eq!(
            p("+1"),
            Err("strconv.ParseUint: parsing \"+1\": invalid syntax".into())
        );
        assert_eq!(
            p(""),
            Err("strconv.ParseUint: parsing \"\": invalid syntax".into())
        );
    }

    #[test]
    fn int_like_go() {
        let p = |s: &str| parse_int64(s).unwrap_or(Err("?".into()));
        assert_eq!(p("-5"), Ok(-5));
        assert_eq!(p("+7"), Ok(7));
        assert_eq!(p("-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(
            p("9223372036854775808"),
            Err("strconv.ParseInt: parsing \"9223372036854775808\": value out of range".into())
        );
        assert_eq!(
            p("1.5"),
            Err("strconv.ParseInt: parsing \"1.5\": invalid syntax".into())
        );
    }
}
