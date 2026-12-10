//! Scalar classification shared by the `k1LoW/expand` pre-pass and the decoder: ports of
//! go-yaml v1.19.2 `token.New` / `toNumber` / `IsNeedQuoted` / `isTimestamp` and of
//! expand v0.16.7 `getNumberStat`.

use crate::error::{Result, unsupported};

/// The value go-yaml's lexer gives a plain scalar (`token.New`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Plain {
    Null,
    Bool(bool),
    /// Go `int64` (negative numbers).
    Int(i64),
    /// Go `uint64` (non-negative integers).
    Uint(u64),
    Float(f64),
    /// `.inf` / `-.inf` / `.nan`: not reproduced.
    Special,
    Str,
}

const NULL_KEYWORDS: [&str; 4] = ["null", "Null", "NULL", "~"];
const BOOL_TRUE: [&str; 3] = ["true", "True", "TRUE"];
const BOOL_FALSE: [&str; 3] = ["false", "False", "FALSE"];
const LEGACY_BOOL: [&str; 16] = [
    "y", "Y", "yes", "Yes", "YES", "n", "N", "no", "No", "NO", "on", "On", "ON", "off", "Off",
    "OFF",
];
const INF_NAN: [&str; 9] = [
    ".inf", ".Inf", ".INF", "-.inf", "-.Inf", "-.INF", ".nan", ".NaN", ".NAN",
];

/// go-yaml `token.New(value, ...)` type resolution of a plain scalar.
pub(crate) fn resolve_plain(v: &str) -> Plain {
    if NULL_KEYWORDS.contains(&v) {
        return Plain::Null;
    }
    if BOOL_TRUE.contains(&v) {
        return Plain::Bool(true);
    }
    if BOOL_FALSE.contains(&v) {
        return Plain::Bool(false);
    }
    if INF_NAN.contains(&v) {
        return Plain::Special;
    }
    match to_number(v) {
        Ok(Some(n)) => n,
        _ => Plain::Str,
    }
}

/// True when go-yaml's lexer makes a `StringType` token of this plain scalar.
pub(crate) fn is_string_token(v: &str) -> bool {
    matches!(resolve_plain(v), Plain::Str)
}

#[derive(Debug)]
pub(crate) enum NumErr {
    Syntax,
    Range,
}

fn parse_uint_radix(s: &str, base: u32) -> std::result::Result<u64, NumErr> {
    if s.is_empty() {
        return Err(NumErr::Syntax);
    }
    let mut v: u64 = 0;
    let mut overflow = false;
    for c in s.chars() {
        let d = c.to_digit(base).ok_or(NumErr::Syntax)?;
        match v
            .checked_mul(u64::from(base))
            .and_then(|x| x.checked_add(u64::from(d)))
        {
            Some(x) => v = x,
            None => overflow = true,
        }
    }
    if overflow {
        return Err(NumErr::Range);
    }
    Ok(v)
}

/// Go `strconv.ParseInt(text, base, 64)` where `text` is `-` + digits (no other sign).
fn parse_neg_int(digits: &str, base: u32) -> std::result::Result<i64, NumErr> {
    let u = parse_uint_radix(digits, base)?;
    if u > (i64::MAX as u64) + 1 {
        return Err(NumErr::Range);
    }
    Ok((u as i128).wrapping_neg() as i64)
}

/// Strict check for the decimal float syntax Go's `strconv.ParseFloat` accepts once the
/// text is known to contain exactly one `.` and no underscores, sign handled by caller.
fn is_decimal_float_syntax(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    let mut mant_digits = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
        mant_digits += 1;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            mant_digits += 1;
        }
    }
    if mant_digits == 0 {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let st = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == st {
            return false;
        }
    }
    i == b.len()
}

/// Port of go-yaml `toNumber`. `Ok(None)` is "not a number" without error.
pub(crate) fn to_number(value: &str) -> std::result::Result<Option<Plain>, NumErr> {
    if value.is_empty() || value.starts_with('_') {
        return Ok(None);
    }
    let dot_count = value.matches('.').count();
    if dot_count > 1 {
        return Ok(None);
    }
    let is_negative = value.starts_with('-');
    let t1 = value.strip_prefix('+').unwrap_or(value);
    let t2 = t1.strip_prefix('-').unwrap_or(t1);
    let mut normalized = t2.replace('_', "");
    #[derive(PartialEq)]
    enum T {
        Dec,
        Float,
        Other,
    }
    let (typ, base) = if let Some(r) = normalized.strip_prefix("0x") {
        normalized = r.to_string();
        (T::Other, 16)
    } else if let Some(r) = normalized.strip_prefix("0o") {
        normalized = r.to_string();
        (T::Other, 8)
    } else if let Some(r) = normalized.strip_prefix("0b") {
        normalized = r.to_string();
        (T::Other, 2)
    } else if normalized.starts_with('0') && normalized.len() > 1 && dot_count == 0 {
        (T::Other, 8)
    } else if dot_count == 1 {
        (T::Float, 10)
    } else {
        (T::Dec, 10)
    };
    if typ == T::Float {
        // strconv.ParseFloat(text, 64), text = ["-"] + normalized
        if !is_decimal_float_syntax(&normalized) {
            // Anything else either fails in Go too or is an exotic form (hex float,
            // "inf" has no dot); a syntax error is the faithful answer for one-dot
            // inputs that are not decimal floats... except forms Go accepts that this
            // checker does not, which cannot contain exactly one '.' and no hex prefix.
            return Err(NumErr::Syntax);
        }
        let f: f64 = normalized.parse().map_err(|_| NumErr::Syntax)?;
        if f.is_infinite() {
            return Err(NumErr::Range);
        }
        if f == 0.0 && normalized.bytes().any(|b| (b'1'..=b'9').contains(&b)) {
            // Underflow: Go's exact behavior is not reproduced here; treat as an error so
            // callers fall back.
            return Err(NumErr::Range);
        }
        return Ok(Some(Plain::Float(if is_negative { -f } else { f })));
    }
    let _ = typ;
    if is_negative {
        parse_neg_int(&normalized, base).map(|i| Some(Plain::Int(i)))
    } else {
        parse_uint_radix(&normalized, base).map(|u| Some(Plain::Uint(u)))
    }
}

/// go-yaml `isNumber` (true also for out-of-range numbers).
fn is_number(value: &str) -> bool {
    match to_number(value) {
        Ok(n) => n.is_some(),
        Err(NumErr::Range) => true,
        Err(NumErr::Syntax) => false,
    }
}

/// expand's `getNumberStat(str).isNum`.
pub(crate) fn number_stat_is_num(s: &str) -> bool {
    if s.is_empty() || s == "-" || s == "." || s == "+" || s == "_" {
        return false;
    }
    let b = s.as_bytes();
    if b[0] == b'_' {
        return false;
    }
    let mut dot_found = false;
    let is_negative = b[0] == b'-';
    let mut is_exponent = false;
    for (idx, c) in s.char_indices() {
        match c {
            'x' | 'o' => {
                if (is_negative && idx == 2) || (!is_negative && idx == 1) {
                    continue;
                }
            }
            '0'..='9' => continue,
            'a'..='f' | 'A'..='F' => {
                if (b.len() > 2 && b[0] == b'0' && b[1] == b'x')
                    || (b.len() > 3 && is_negative && b[1] == b'0' && b[2] == b'x')
                {
                    continue;
                }
                if c == 'b' && ((is_negative && idx == 2) || (!is_negative && idx == 1)) {
                    continue;
                }
                if (c == 'e' || c == 'E') && dot_found {
                    is_exponent = true;
                    continue;
                }
            }
            '.' => {
                if dot_found {
                    return false;
                }
                dot_found = true;
                continue;
            }
            '-' | '+' => {
                if idx == 0 || is_exponent {
                    continue;
                }
            }
            '_' => continue,
            _ => {}
        }
        return false;
    }
    true
}

/// go-yaml `isTimestamp`, exactly where it can be decided cheaply; `Err` (Unsupported)
/// for shapes whose answer needs Go's `time.Parse` in full.
fn is_timestamp(v: &str) -> Result<bool> {
    let b = v.as_bytes();
    if b.is_empty() || !b[0].is_ascii_digit() {
        // Every layout starts with a digit field.
        return Ok(false);
    }
    // "15:4": hour (1-2 digits, < 24) ':' minute (1-2 digits, < 60), nothing else.
    if let Some((h, m)) = v.split_once(':')
        && !h.is_empty()
        && h.len() <= 2
        && h.bytes().all(|c| c.is_ascii_digit())
        && !m.is_empty()
        && m.len() <= 2
        && m.bytes().all(|c| c.is_ascii_digit())
    {
        let hh: u32 = h.parse().unwrap_or(99);
        let mm: u32 = m.parse().unwrap_or(99);
        return Ok(hh < 24 && mm < 60);
    }
    let date_prefix = b.len() >= 10
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit);
    if date_prefix {
        if b.len() == 10 {
            let y: i64 = v[..4].parse().unwrap_or(0);
            let mo: u32 = v[5..7].parse().unwrap_or(0);
            let d: u32 = v[8..10].parse().unwrap_or(0);
            return Ok((1..=12).contains(&mo) && d >= 1 && d <= days_in(mo, y));
        }
        if matches!(b[10], b' ' | b'T' | b't') {
            return Err(unsupported(format!(
                "YAML scalar {v:?} may be a timestamp (time.Parse not reproduced)"
            )));
        }
        return Ok(false);
    }
    // Other shapes: "15:4" needs exactly digits ':' digits; the date layouts need
    // `dddd-dd-dd`. A leading digit run followed by ':' with extra text is "extra text".
    Ok(false)
}

fn days_in(m: u32, y: i64) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
    }
}

/// go-yaml `token.IsNeedQuoted`.
pub(crate) fn is_need_quoted(value: &str) -> Result<bool> {
    if value.is_empty() {
        return Ok(true);
    }
    if NULL_KEYWORDS.contains(&value)
        || BOOL_TRUE.contains(&value)
        || BOOL_FALSE.contains(&value)
        || LEGACY_BOOL.contains(&value)
    {
        return Ok(true);
    }
    if is_number(value) {
        return Ok(true);
    }
    if value == "-" {
        return Ok(true);
    }
    let b = value.as_bytes();
    if matches!(
        b[0],
        b'*' | b'&'
            | b'['
            | b'{'
            | b'}'
            | b']'
            | b','
            | b'!'
            | b'|'
            | b'>'
            | b'%'
            | b'\''
            | b'"'
            | b'@'
            | b' '
            | b'`'
    ) {
        return Ok(true);
    }
    if matches!(b[b.len() - 1], b':' | b' ') {
        return Ok(true);
    }
    if is_timestamp(value)? {
        return Ok(true);
    }
    for (i, c) in value.char_indices() {
        match c {
            '#' | '\\' => return Ok(true),
            ':' | '-' if i + 1 < b.len() && b[i + 1] == b' ' => return Ok(true),
            _ => {}
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(resolve_plain("0x10"), Plain::Uint(16));
        assert_eq!(resolve_plain("010"), Plain::Uint(8));
        assert_eq!(resolve_plain("1_000"), Plain::Uint(1000));
        assert_eq!(resolve_plain("1e3"), Plain::Str);
        assert_eq!(resolve_plain("1.50"), Plain::Float(1.5));
        assert_eq!(resolve_plain("-3"), Plain::Int(-3));
        assert_eq!(resolve_plain("+5"), Plain::Uint(5));
        assert_eq!(resolve_plain("99999999999999999999"), Plain::Str);
        assert_eq!(resolve_plain("-"), Plain::Str);
        assert_eq!(resolve_plain("."), Plain::Str);
        assert_eq!(resolve_plain("1.0.0"), Plain::Str);
        assert_eq!(resolve_plain("08"), Plain::Str);
    }

    #[test]
    fn need_quoted() {
        let t = |s: &str| is_need_quoted(s).unwrap();
        assert!(t("yes"));
        assert!(t("y"));
        assert!(!t("x"));
        assert!(t("12:30"));
        assert!(t("2020-01-01"));
        assert!(!t("2020-13-01"));
        assert!(t("a#c"));
        assert!(t("a: b"));
        assert!(!t("a:b"));
        assert!(t("99999999999999999999"));
        assert!(!t("1e3"));
    }
}
