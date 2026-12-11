//! The parts of Go's `strconv` the template parser uses: `ParseInt`/`ParseUint` with base 0,
//! `ParseFloat` (decimal syntax), `Unquote` and `UnquoteChar`.

/// Outcome of a conversion: Go's error is only "failed" here (the parser maps it to its own
/// texts), and `Unsupported` marks inputs this port does not reproduce.
#[derive(Debug, PartialEq)]
pub(crate) enum Conv<T> {
    Ok(T),
    Err,
    Unsupported(String),
}

/// Go `underscoreOK`.
fn underscore_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let mut saw = b'^';
    let mut i = 0;
    if !b.is_empty() && (b[0] == b'-' || b[0] == b'+') {
        i = 1;
    }
    let mut hex = false;
    if b.len() - i >= 2 && b[i] == b'0' {
        let c = b[i + 1] | 0x20;
        if c == b'b' || c == b'o' || c == b'x' {
            hex = c == b'x';
            i += 2;
            saw = b'0';
        }
    }
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() || (hex && (c | 0x20).is_ascii_hexdigit()) {
            saw = b'0';
            i += 1;
            continue;
        }
        if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
            i += 1;
            continue;
        }
        if saw == b'_' {
            return false;
        }
        saw = b'!';
        i += 1;
    }
    saw != b'_'
}

/// Go `strconv.ParseUint(s, 0, 64)`.
pub(crate) fn parse_uint0(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let s0 = s;
    let b = s.as_bytes();
    let (base, digits): (u64, &str) = if b[0] == b'0' {
        if b.len() >= 3 && (b[1] | 0x20) == b'b' {
            (2, &s[2..])
        } else if b.len() >= 3 && (b[1] | 0x20) == b'o' {
            (8, &s[2..])
        } else if b.len() >= 3 && (b[1] | 0x20) == b'x' {
            (16, &s[2..])
        } else {
            (8, &s[1..])
        }
    } else {
        (10, s)
    };
    let mut n: u64 = 0;
    let mut underscores = false;
    for c in digits.bytes() {
        let d = match c {
            b'_' => {
                underscores = true;
                continue;
            }
            b'0'..=b'9' => u64::from(c - b'0'),
            b'a'..=b'z' => u64::from(c - b'a') + 10,
            b'A'..=b'Z' => u64::from(c - b'A') + 10,
            _ => return None,
        };
        if d >= base {
            return None;
        }
        n = n.checked_mul(base)?.checked_add(d)?;
    }
    if underscores && !underscore_ok(s0) {
        return None;
    }
    Some(n)
}

/// Go `strconv.ParseInt(s, 0, 64)`.
pub(crate) fn parse_int0(s: &str) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = match s.as_bytes()[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    let un = parse_uint0(rest)?;
    if neg {
        if un > 1u64 << 63 {
            return None;
        }
        Some((un as i64).wrapping_neg())
    } else {
        if un >= 1u64 << 63 {
            return None;
        }
        Some(un as i64)
    }
}

/// Go `strconv.ParseFloat(s, 64)` with the overflow/syntax distinction (`Err(true)`: range).
pub(crate) fn parse_float_full(s: &str) -> Result<f64, bool> {
    let b = s.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    if b.len() >= i + 2 && b[i] == b'0' && (b[i + 1] | 0x20) == b'x' {
        if s.contains('_') && !underscore_ok(s) {
            return Err(false);
        }
        return parse_hex_float(s);
    }
    let lower = s.to_ascii_lowercase();
    let body = lower.trim_start_matches(['+', '-']);
    if body == "inf" || body == "infinity" {
        return Ok(if s.starts_with('-') {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        });
    }
    if lower == "nan" {
        return Ok(f64::NAN);
    }
    match parse_float(s) {
        Conv::Ok(f) => Ok(f),
        _ => {
            // parse_float folds overflow into a failure: tell the two apart.
            let t: String = s.chars().filter(|&c| c != '_').collect();
            match t.parse::<f64>() {
                Ok(f) if f.is_infinite() => Err(true),
                _ => Err(false),
            }
        }
    }
}

/// Go `strconv.ParseFloat(s, 64)` for the inputs the template lexer produces.
pub(crate) fn parse_float(s: &str) -> Conv<f64> {
    let b = s.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    if b.len() >= i + 2 && b[i] == b'0' && (b[i + 1] | 0x20) == b'x' {
        // readFloat accepts underscores only where underscoreOK does; ParseFloat's range
        // error (±Inf) is a failure for the parser, like a syntax error.
        if s.contains('_') && !underscore_ok(s) {
            return Conv::Err;
        }
        return match parse_hex_float(s) {
            Ok(f) => Conv::Ok(f),
            Err(_) => Conv::Err,
        };
    }
    // Go readFloat, base 10.
    let mut underscores = false;
    let mut saw_dot = false;
    let mut saw_digits = false;
    let mut clean = String::new();
    if i == 1 {
        clean.push(b[0] as char);
    }
    while i < b.len() {
        let c = b[i];
        if c == b'_' {
            underscores = true;
            i += 1;
            continue;
        }
        if c == b'.' {
            if saw_dot {
                break;
            }
            saw_dot = true;
            clean.push('.');
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            saw_digits = true;
            clean.push(c as char);
            i += 1;
            continue;
        }
        break;
    }
    if !saw_digits {
        return Conv::Err;
    }
    if i < b.len() && (b[i] | 0x20) == b'e' {
        clean.push('e');
        i += 1;
        if i >= b.len() {
            return Conv::Err;
        }
        if b[i] == b'+' || b[i] == b'-' {
            clean.push(b[i] as char);
            i += 1;
        }
        if i >= b.len() || !b[i].is_ascii_digit() {
            return Conv::Err;
        }
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
            if b[i] == b'_' {
                underscores = true;
            } else {
                clean.push(b[i] as char);
            }
            i += 1;
        }
    }
    if i != b.len() {
        return Conv::Err;
    }
    if underscores && !underscore_ok(s) {
        return Conv::Err;
    }
    match clean.parse::<f64>() {
        Ok(f) if f.is_infinite() => Conv::Err,
        Ok(f) => Conv::Ok(f),
        Err(_) => Conv::Err,
    }
}

/// Go `strconv.ParseFloat(s, 64)` of a hexadecimal float (`readFloat` with base 16, then
/// `atofHex` for float64): `Err(true)` on overflow, `Err(false)` on a syntax error.
fn parse_hex_float(s: &str) -> Result<f64, bool> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    if !(i + 2 < b.len() && b[i] == b'0' && (b[i + 1] | 0x20) == b'x') {
        return Err(false);
    }
    i += 2;
    let max_mant_digits = 16;
    let (mut sawdot, mut sawdigits) = (false, false);
    let (mut nd, mut nd_mant, mut dp): (i64, i64, i64) = (0, 0, 0);
    let mut mantissa: u64 = 0;
    let mut trunc = false;
    while i < b.len() {
        let c = b[i];
        let lc = c | 0x20;
        if c == b'_' {
            i += 1;
            continue;
        } else if c == b'.' {
            if sawdot {
                break;
            }
            sawdot = true;
            dp = nd;
        } else if c.is_ascii_digit() {
            sawdigits = true;
            if c == b'0' && nd == 0 {
                dp -= 1;
                i += 1;
                continue;
            }
            nd += 1;
            if nd_mant < max_mant_digits {
                mantissa = mantissa * 16 + u64::from(c - b'0');
                nd_mant += 1;
            } else if c != b'0' {
                trunc = true;
            }
        } else if (b'a'..=b'f').contains(&lc) {
            sawdigits = true;
            nd += 1;
            if nd_mant < max_mant_digits {
                mantissa = mantissa * 16 + u64::from(lc - b'a' + 10);
                nd_mant += 1;
            } else {
                trunc = true;
            }
        } else {
            break;
        }
        i += 1;
    }
    if !sawdigits {
        return Err(false);
    }
    if !sawdot {
        dp = nd;
    }
    dp *= 4;
    nd_mant *= 4;
    if !(i < b.len() && (b[i] | 0x20) == b'p') {
        return Err(false);
    }
    i += 1;
    if i >= b.len() {
        return Err(false);
    }
    let mut esign = 1i64;
    if b[i] == b'+' {
        i += 1;
    } else if b[i] == b'-' {
        i += 1;
        esign = -1;
    }
    if i >= b.len() || !b[i].is_ascii_digit() {
        return Err(false);
    }
    let mut e: i64 = 0;
    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
        if b[i] != b'_' && e < 10000 {
            e = e * 10 + i64::from(b[i] - b'0');
        }
        i += 1;
    }
    dp += e * esign;
    if i != b.len() {
        return Err(false);
    }
    let mut exp: i64 = 0;
    if mantissa != 0 {
        exp = dp - nd_mant;
    }
    // atofHex with float64info (mantbits 52, expbits 11, bias -1023).
    let (mantbits, bias) = (52u32, -1023i64);
    let max_exp = (1i64 << 11) + bias - 2;
    let min_exp = bias + 1;
    exp += i64::from(mantbits);
    while mantissa != 0 && mantissa >> (mantbits + 2) == 0 {
        mantissa <<= 1;
        exp -= 1;
    }
    if trunc {
        mantissa |= 1;
    }
    while mantissa >> (1 + mantbits + 2) != 0 {
        mantissa = (mantissa >> 1) | (mantissa & 1);
        exp += 1;
    }
    while mantissa > 1 && exp < min_exp - 2 {
        mantissa = (mantissa >> 1) | (mantissa & 1);
        exp += 1;
    }
    let mut round = mantissa & 3;
    mantissa >>= 2;
    round |= mantissa & 1;
    exp += 2;
    if round == 3 {
        mantissa += 1;
        if mantissa == 1 << (1 + mantbits) {
            mantissa >>= 1;
            exp += 1;
        }
    }
    if mantissa >> mantbits == 0 {
        exp = bias;
    }
    let mut range = false;
    if exp > max_exp {
        mantissa = 1 << mantbits;
        exp = max_exp + 1;
        range = true;
    }
    let mut bits = mantissa & ((1u64 << mantbits) - 1);
    bits |= (((exp - bias) & ((1 << 11) - 1)) as u64) << mantbits;
    if neg {
        bits |= 1u64 << 63;
    }
    let f = f64::from_bits(bits);
    if range { Err(true) } else { Ok(f) }
}

fn unhex(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some(u32::from(c - b'0')),
        b'a'..=b'f' => Some(u32::from(c - b'a') + 10),
        b'A'..=b'F' => Some(u32::from(c - b'A') + 10),
        _ => None,
    }
}

/// One decoded element: a rune, or a single byte from `\x`/octal escapes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Unq {
    Rune(char),
    Byte(u8),
}

/// Go `strconv.UnquoteChar(s, quote)`: the value, and the number of bytes consumed.
pub(crate) fn unquote_char(s: &str, quote: u8) -> Option<(Unq, usize)> {
    let b = s.as_bytes();
    let c = *b.first()?;
    if c == quote && (quote == b'\'' || quote == b'"') {
        return None;
    }
    if c < 0x80 {
        if c != b'\\' {
            return Some((Unq::Rune(c as char), 1));
        }
    } else {
        let ch = s.chars().next()?;
        return Some((Unq::Rune(ch), ch.len_utf8()));
    }
    if b.len() <= 1 {
        return None;
    }
    let c = b[1];
    let simple = match c {
        b'a' => Some('\u{7}'),
        b'b' => Some('\u{8}'),
        b'f' => Some('\u{c}'),
        b'n' => Some('\n'),
        b'r' => Some('\r'),
        b't' => Some('\t'),
        b'v' => Some('\u{b}'),
        b'\\' => Some('\\'),
        _ => None,
    };
    if let Some(r) = simple {
        return Some((Unq::Rune(r), 2));
    }
    match c {
        b'x' | b'u' | b'U' => {
            let n = match c {
                b'x' => 2,
                b'u' => 4,
                _ => 8,
            };
            if b.len() < 2 + n {
                return None;
            }
            let mut v: u32 = 0;
            for &d in &b[2..2 + n] {
                v = (v << 4) | unhex(d)?;
            }
            if c == b'x' {
                return Some((Unq::Byte(v as u8), 2 + n));
            }
            let ch = char::from_u32(v)?;
            Some((Unq::Rune(ch), 2 + n))
        }
        b'0'..=b'7' => {
            if b.len() < 4 {
                return None;
            }
            let mut v: u32 = 0;
            for &d in &b[1..4] {
                if !(b'0'..=b'7').contains(&d) {
                    return None;
                }
                v = (v << 3) | u32::from(d - b'0');
            }
            if v > 255 {
                return None;
            }
            Some((Unq::Byte(v as u8), 4))
        }
        b'\'' | b'"' => {
            if c != quote {
                return None;
            }
            Some((Unq::Rune(c as char), 2))
        }
        _ => None,
    }
}

/// Go `strconv.Unquote` for `"..."` and `` `...` `` literals.
pub(crate) fn unquote(s: &str) -> Conv<String> {
    let b = s.as_bytes();
    if b.len() < 2 {
        return Conv::Err;
    }
    let quote = b[0];
    if quote != b[b.len() - 1] {
        return Conv::Err;
    }
    let inner = &s[1..s.len() - 1];
    match quote {
        b'`' => {
            if inner.contains('`') {
                return Conv::Err;
            }
            Conv::Ok(inner.replace('\r', ""))
        }
        b'"' => {
            if inner.contains('\n') {
                return Conv::Err;
            }
            let mut out: Vec<u8> = Vec::with_capacity(inner.len());
            let mut rest = inner;
            while !rest.is_empty() {
                let Some((u, n)) = unquote_char(rest, b'"') else {
                    return Conv::Err;
                };
                match u {
                    Unq::Rune(c) => {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    }
                    Unq::Byte(x) => out.push(x),
                }
                rest = &rest[n..];
            }
            match String::from_utf8(out) {
                Ok(s) => Conv::Ok(s),
                Err(_) => Conv::Unsupported(format!("string constant {s} is not valid UTF-8")),
            }
        }
        _ => Conv::Err,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ints() {
        assert_eq!(parse_uint0("0x1F"), Some(31));
        assert_eq!(parse_uint0("017"), Some(15));
        assert_eq!(parse_uint0("0o17"), Some(15));
        assert_eq!(parse_uint0("1_000"), Some(1000));
        assert_eq!(parse_uint0("1__0"), None);
        assert_eq!(parse_uint0("089"), None);
        assert_eq!(parse_int0("-0x10"), Some(-16));
        assert_eq!(parse_int0("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse_int0("9223372036854775808"), None);
    }

    #[test]
    fn floats() {
        assert_eq!(parse_float("1.5"), Conv::Ok(1.5));
        assert_eq!(parse_float("1e3"), Conv::Ok(1000.0));
        assert_eq!(parse_float(".5"), Conv::Ok(0.5));
        assert_eq!(parse_float("1_0.5"), Conv::Ok(10.5));
        assert_eq!(parse_float("1e400"), Conv::Err);
        assert_eq!(parse_float("."), Conv::Err);
    }
}
