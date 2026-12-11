//! Small ports of Go `fmt` / `strconv` formatting used in expr messages.

use crate::unicode::is_print;
use std::fmt::Write;

/// `strconv.Quote` (also what `%#v` / `%q` print for a string).
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
            out.push(c);
            continue;
        }
        if is_print(c) {
            out.push(c);
            continue;
        }
        match c {
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            _ => {
                let v = c as u32;
                if v < 0x20 || v == 0x7f {
                    let _ = write!(out, "\\x{v:02x}");
                } else if v < 0x10000 {
                    let _ = write!(out, "\\u{v:04x}");
                } else {
                    let _ = write!(out, "\\U{v:08x}");
                }
            }
        }
    }
    out.push('"');
    out
}

/// `strconv.QuoteRune`.
pub fn quote_rune(c: char) -> String {
    let mut out = String::from("'");
    match c {
        '\'' | '\\' => {
            out.push('\\');
            out.push(c);
        }
        c if is_print(c) => out.push(c),
        '\u{7}' => out.push_str("\\a"),
        '\u{8}' => out.push_str("\\b"),
        '\u{c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{b}' => out.push_str("\\v"),
        c => {
            let v = c as u32;
            if v < 0x20 || v == 0x7f {
                let _ = write!(out, "\\x{v:02x}");
            } else if v < 0x10000 {
                let _ = write!(out, "\\u{v:04x}");
            } else {
                let _ = write!(out, "\\U{v:08x}");
            }
        }
    }
    out.push('\'');
    out
}

/// `strconv.Quote` of arbitrary bytes (invalid UTF-8 bytes become `\\xHH`).
pub fn quote_bytes(b: &[u8]) -> String {
    let mut out = String::new();
    for chunk in b.utf8_chunks() {
        let q = quote(chunk.valid());
        out.push_str(&q[1..q.len() - 1]);
        for x in chunk.invalid() {
            let _ = write!(out, "\\x{x:02x}");
        }
    }
    format!("\"{out}\"")
}

/// `fmt.Sprintf("%#U", r)`.
pub fn sharp_u(c: char) -> String {
    let mut s = format!("U+{:04X}", c as u32);
    if is_print(c) {
        s.push_str(" '");
        s.push(c);
        s.push('\'');
    }
    s
}

/// `strconv.FormatFloat(f, 'g', -1, 64)` / `fmt` `%v` for float64.
pub fn format_float(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    let neg = f.is_sign_negative();
    let a = f.abs();
    if a == 0.0 {
        return if neg { "-0" } else { "0" }.to_string();
    }
    // Shortest round-trip digits, e.g. "1.234567e6".
    let (dbytes, dp) = shortest_digits(a);
    let digits: String = String::from_utf8_lossy(&dbytes).into_owned();
    let nd = digits.len() as i64;
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    let x = dp - 1;
    if !(-4..6).contains(&x) {
        // %e with nd-1 fraction digits
        let mut it = digits.chars();
        if let Some(c0) = it.next() {
            out.push(c0);
        }
        let rest: String = it.collect();
        if !rest.is_empty() {
            out.push('.');
            out.push_str(&rest);
        }
        out.push('e');
        if x < 0 {
            out.push('-');
        } else {
            out.push('+');
        }
        let ax = x.unsigned_abs();
        if ax < 10 {
            out.push('0');
        }
        let _ = write!(out, "{ax}");
    } else {
        // %f with max(nd-dp, 0) fraction digits
        if dp <= 0 {
            out.push('0');
        } else {
            for i in 0..dp {
                out.push(
                    digits
                        .as_bytes()
                        .get(i as usize)
                        .map_or('0', |b| *b as char),
                );
            }
        }
        let frac = (nd - dp).max(0);
        if frac > 0 {
            out.push('.');
            for i in 0..frac {
                let idx = dp + i;
                if idx < 0 {
                    out.push('0');
                } else {
                    out.push(
                        digits
                            .as_bytes()
                            .get(idx as usize)
                            .map_or('0', |b| *b as char),
                    );
                }
            }
        }
    }
    out
}

/// Result of a Go `strconv` number parse.
pub enum NumErr {
    Syntax,
    Range,
}

/// `strconv.ParseUint(s, base, 64)` semantics for the subset expr uses
/// (base 0 or 10, no sign).
pub fn parse_uint(s: &str, base0: bool) -> Result<u64, NumErr> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Err(NumErr::Syntax);
    }
    let mut base: u64 = 10;
    let mut i = 0usize;
    let mut base_prefixed = false;
    if base0 && b[0] == b'0' {
        let l = b.get(1).map(|c| c | 0x20);
        if b.len() >= 3 && l == Some(b'b') {
            base = 2;
            i = 2;
        } else if b.len() >= 3 && l == Some(b'o') {
            base = 8;
            i = 2;
        } else if b.len() >= 3 && l == Some(b'x') {
            base = 16;
            i = 2;
        } else {
            base = 8;
            i = 1;
        }
        base_prefixed = true;
    }
    let _ = base_prefixed;
    let max_val: u64 = u64::MAX;
    let cutoff: u64 = max_val / base + 1;
    let mut n: u64 = 0;
    let mut underscores = false;
    for &c in &b[i..] {
        let d: u64 = match c {
            b'_' if base0 => {
                underscores = true;
                continue;
            }
            b'0'..=b'9' => u64::from(c - b'0'),
            b'a'..=b'z' => u64::from(c - b'a') + 10,
            b'A'..=b'Z' => u64::from(c - b'A') + 10,
            _ => return Err(NumErr::Syntax),
        };
        if d >= base {
            return Err(NumErr::Syntax);
        }
        if n >= cutoff {
            return Err(NumErr::Range);
        }
        n *= base;
        let n1 = n.wrapping_add(d);
        if n1 < n || n1 > max_val {
            return Err(NumErr::Range);
        }
        n = n1;
    }
    if underscores && !underscore_ok(s) {
        return Err(NumErr::Syntax);
    }
    Ok(n)
}

/// `strconv.ParseInt(s, base, 64)` for unsigned-looking input (no sign).
pub fn parse_int(s: &str, base0: bool) -> Result<i64, NumErr> {
    if s.is_empty() {
        return Err(NumErr::Syntax);
    }
    let (neg, body) = match s.as_bytes()[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    let un = match parse_uint(body, base0) {
        Ok(v) => v,
        Err(NumErr::Syntax) => return Err(NumErr::Syntax),
        Err(NumErr::Range) => return Err(NumErr::Range),
    };
    let cutoff: u64 = 1u64 << 63;
    if !neg && un >= cutoff {
        return Err(NumErr::Range);
    }
    if neg && un > cutoff {
        return Err(NumErr::Range);
    }
    if neg {
        Ok((un as i64).wrapping_neg())
    } else {
        Ok(un as i64)
    }
}

/// `strconv.Atoi`.
pub fn atoi(s: &str) -> Option<i64> {
    // Atoi == ParseInt(s, 10, 0); underscores are not allowed in base 10.
    if s.is_empty() {
        return None;
    }
    parse_int(s, false).ok()
}

fn underscore_present(b: &[u8]) -> bool {
    b.contains(&b'_')
}

fn underscore_ok(s: &str) -> bool {
    let mut b = s.as_bytes();
    let mut saw = b'^';
    let mut i = 0usize;
    if let Some(&c) = b.first()
        && (c == b'-' || c == b'+')
    {
        b = &b[1..];
    }
    let mut hex = false;
    if b.len() >= 2 && b[0] == b'0' {
        let l = b[1] | 0x20;
        if l == b'b' || l == b'o' || l == b'x' {
            i = 2;
            saw = b'0';
            hex = l == b'x';
        }
    }
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() || (hex && (c | 0x20) >= b'a' && (c | 0x20) <= b'f') {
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

/// Outcome of `strconv.ParseFloat(s, 64)`.
pub enum FloatParse {
    Ok(f64),
    Syntax,
    Range,
}

/// `strconv.ParseFloat(s, 64)`.
pub fn parse_float(s: &str) -> FloatParse {
    let b = s.as_bytes();
    // special()
    if !b.is_empty() {
        let (sign, rest, nsign) = match b[0] {
            b'+' => (1.0, &b[1..], 1),
            b'-' => (-1.0, &b[1..], 1),
            _ => (1.0, b, 0),
        };
        let first = b[0];
        if nsign == 1 || first == b'i' || first == b'I' {
            let n = common_prefix_ci(rest, b"infinity");
            let n = if 3 < n && n < 8 { 3 } else { n };
            if n == 3 || n == 8 {
                return if nsign + n == b.len() {
                    FloatParse::Ok(sign * f64::INFINITY)
                } else {
                    FloatParse::Syntax
                };
            }
        } else if (first == b'n' || first == b'N') && common_prefix_ci(b, b"nan") == 3 {
            return if b.len() == 3 {
                FloatParse::Ok(f64::NAN)
            } else {
                FloatParse::Syntax
            };
        }
    }
    // readFloat()
    let mut i = 0usize;
    let mut underscores = false;
    if i >= b.len() {
        return FloatParse::Syntax;
    }
    if b[i] == b'+' || b[i] == b'-' {
        i += 1;
    }
    if i + 2 < b.len() && b[i] == b'0' && (b[i + 1] | 0x20) == b'x' {
        if underscore_present(b) && !underscore_ok(s) {
            return FloatParse::Syntax;
        }
        return parse_hex_float(&b[i..], b[0] == b'-');
    }
    let mut sawdot = false;
    let mut sawdigits = false;
    while i < b.len() {
        let c = b[i];
        if c == b'_' {
            underscores = true;
        } else if c == b'.' {
            if sawdot {
                break;
            }
            sawdot = true;
        } else if c.is_ascii_digit() {
            sawdigits = true;
        } else {
            break;
        }
        i += 1;
    }
    if !sawdigits {
        return FloatParse::Syntax;
    }
    if i < b.len() && (b[i] | 0x20) == b'e' {
        i += 1;
        if i >= b.len() {
            return FloatParse::Syntax;
        }
        if b[i] == b'+' || b[i] == b'-' {
            i += 1;
        }
        if i >= b.len() || !b[i].is_ascii_digit() {
            return FloatParse::Syntax;
        }
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
            if b[i] == b'_' {
                underscores = true;
            }
            i += 1;
        }
    }
    if underscores && !underscore_ok(&s[..i]) {
        return FloatParse::Syntax;
    }
    if i != b.len() {
        return FloatParse::Syntax;
    }
    // `clean` is `[+-]? digits? (. digits?)? ([eE] [+-]? digits)?` with at least one digit
    // (checked above), a form Rust's parser accepts; it rounds correctly, as Go does.
    let clean: String = s.chars().filter(|c| *c != '_').collect();
    match clean.parse::<f64>() {
        Ok(v) if v.is_infinite() => FloatParse::Range,
        Ok(v) => FloatParse::Ok(v),
        Err(_) => FloatParse::Syntax,
    }
}

/// Shortest round-trip decimal digits of a finite non-zero `a > 0` and the
/// decimal point position (`strconv`'s `digs.d`, `digs.dp`).
///
/// Go 1.27's `shortFloat` returns the correctly rounded value (round half
/// to even) at the shortest precision; Rust's shortest formatting breaks
/// exact ties upwards, so ties are resolved here against the exact binary
/// value.
fn shortest_digits(a: f64) -> (Vec<u8>, i64) {
    let e = format!("{a:e}");
    let (mant, exp) = match e.split_once('e') {
        Some(p) => p,
        None => (e.as_str(), "0"),
    };
    let mut digits: Vec<u8> = mant.bytes().filter(|c| *c != b'.').collect();
    let exp10: i64 = exp.parse().unwrap_or(0);
    let dp = exp10 + 1;
    if let Some(alt) = half_even_alternative(a, &digits, dp) {
        digits = alt;
    }
    (digits, dp)
}

/// Exact decimal digits and decimal point of a finite positive double.
fn exact_decimal(a: f64) -> (Vec<u8>, i64) {
    let bits = a.to_bits();
    let exp_bits = ((bits >> 52) & 0x7FF) as i64;
    let mut mant = bits & ((1u64 << 52) - 1);
    let mut exp = exp_bits;
    if exp_bits == 0 {
        exp = 1;
    } else {
        mant |= 1u64 << 52;
    }
    exp -= 1075;
    // value = mant * 2^exp; as a big integer in base 1e9 (little endian).
    let mut big: Vec<u64> = vec![mant % 1_000_000_000, mant / 1_000_000_000];
    let mul = |big: &mut Vec<u64>, m: u64| {
        let mut carry = 0u64;
        for limb in big.iter_mut() {
            let v = *limb * m + carry;
            *limb = v % 1_000_000_000;
            carry = v / 1_000_000_000;
        }
        while carry > 0 {
            big.push(carry % 1_000_000_000);
            carry /= 1_000_000_000;
        }
    };
    let mut frac_digits = 0i64;
    if exp >= 0 {
        for _ in 0..exp {
            mul(&mut big, 2);
        }
    } else {
        // mant / 2^k = mant * 5^k / 10^k
        for _ in 0..(-exp) {
            mul(&mut big, 5);
        }
        frac_digits = -exp;
    }
    let mut s = String::new();
    let mut first = true;
    for limb in big.iter().rev() {
        if first {
            if *limb == 0 && big.len() > 1 {
                continue;
            }
            s.push_str(&limb.to_string());
            first = false;
        } else {
            s.push_str(&format!("{limb:09}"));
        }
    }
    let raw: Vec<u8> = s.into_bytes();
    let int_len = raw.len() as i64 - frac_digits;
    // strip leading zeros
    let lead = raw.iter().take_while(|c| **c == b'0').count();
    let digits: Vec<u8> = raw[lead..].to_vec();
    let dp = int_len - lead as i64;
    let end = digits.iter().rposition(|c| *c != b'0').map_or(0, |i| i + 1);
    (digits[..end].to_vec(), dp)
}

/// When the exact value lies exactly halfway between two shortest
/// candidates and Rust picked the odd one, the even one (if it still
/// round-trips).
fn half_even_alternative(a: f64, digits: &[u8], dp: i64) -> Option<Vec<u8>> {
    let n = digits.len();
    let last = *digits.last()?;
    if (last - b'0').is_multiple_of(2) {
        return None;
    }
    // The other candidate at this length is one unit lower (Rust rounds
    // ties up); only if it also round-trips can there be a tie.
    let mut lower = digits.to_vec();
    lower[n - 1] -= 1;
    let mut s = String::from("0.");
    s.push_str(&String::from_utf8_lossy(&lower));
    s.push_str(&format!("e{dp}"));
    if s.parse::<f64>() != Ok(a) {
        return None;
    }
    let (ex, edp) = exact_decimal(a);
    if edp == dp && ex.len() == n + 1 && ex[n] == b'5' && ex[..n] == lower[..] {
        return Some(lower);
    }
    None
}

fn special(f: f64) -> Option<String> {
    if f.is_nan() {
        return Some("NaN".into());
    }
    if f.is_infinite() {
        return Some(if f > 0.0 { "+Inf" } else { "-Inf" }.into());
    }
    None
}

/// `strconv.FormatFloat(f, 'e', -1, 64)`.
pub fn format_float_e(f: f64) -> String {
    if let Some(s) = special(f) {
        return s;
    }
    let mut out = String::new();
    if f.is_sign_negative() {
        out.push('-');
    }
    let a = f.abs();
    let (digits, dp) = if a == 0.0 {
        (vec![b'0'], 1)
    } else {
        shortest_digits(a)
    };
    out.push(char::from(digits[0]));
    if digits.len() > 1 {
        out.push('.');
        for d in &digits[1..] {
            out.push(char::from(*d));
        }
    }
    out.push('e');
    let x = if a == 0.0 { 0 } else { dp - 1 };
    out.push(if x < 0 { '-' } else { '+' });
    let ax = x.unsigned_abs();
    if ax < 10 {
        out.push('0');
    }
    let _ = write!(out, "{ax}");
    out
}

/// `strconv.FormatFloat(f, 'f', -1, 64)`.
pub fn format_float_f(f: f64) -> String {
    if let Some(s) = special(f) {
        return s;
    }
    let mut out = String::new();
    if f.is_sign_negative() {
        out.push('-');
    }
    let a = f.abs();
    if a == 0.0 {
        out.push('0');
        return out;
    }
    let (digits, dp) = shortest_digits(a);
    let nd = digits.len() as i64;
    if dp <= 0 {
        out.push('0');
    } else {
        for i in 0..dp {
            out.push(digits.get(i as usize).map_or('0', |b| char::from(*b)));
        }
    }
    let frac = (nd - dp).max(0);
    if frac > 0 {
        out.push('.');
        for i in 0..frac {
            let idx = dp + i;
            if idx < 0 {
                out.push('0');
            } else {
                out.push(digits.get(idx as usize).map_or('0', |b| char::from(*b)));
            }
        }
    }
    out
}

/// Hexadecimal form of `strconv.readFloat`; `b` starts with `0x` (after
/// the sign).
fn parse_hex_float(b: &[u8], neg: bool) -> FloatParse {
    let mut i = 2;
    let mut mantissa: u64 = 0;
    let mut trunc = false;
    let mut sawdot = false;
    let mut sawdigits = false;
    let mut nd: i64 = 0;
    let mut nd_mant: i64 = 0;
    let mut dp: i64 = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'_' {
            i += 1;
            continue;
        }
        if c == b'.' {
            if sawdot {
                break;
            }
            sawdot = true;
            dp = nd;
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            sawdigits = true;
            if c == b'0' && nd == 0 {
                dp -= 1;
                i += 1;
                continue;
            }
            nd += 1;
            if nd_mant < 16 {
                mantissa = mantissa * 16 + u64::from(c - b'0');
                nd_mant += 1;
            } else if c != b'0' {
                trunc = true;
            }
            i += 1;
            continue;
        }
        let l = c | 0x20;
        if (b'a'..=b'f').contains(&l) {
            sawdigits = true;
            nd += 1;
            if nd_mant < 16 {
                mantissa = mantissa * 16 + u64::from(l - b'a' + 10);
                nd_mant += 1;
            } else {
                trunc = true;
            }
            i += 1;
            continue;
        }
        break;
    }
    if !sawdigits {
        return FloatParse::Syntax;
    }
    if !sawdot {
        dp = nd;
    }
    dp *= 4;
    nd_mant *= 4;
    if i < b.len() && (b[i] | 0x20) == b'p' {
        i += 1;
        if i >= b.len() {
            return FloatParse::Syntax;
        }
        let mut esign = 1i64;
        if b[i] == b'+' {
            i += 1;
        } else if b[i] == b'-' {
            i += 1;
            esign = -1;
        }
        if i >= b.len() || !b[i].is_ascii_digit() {
            return FloatParse::Syntax;
        }
        let mut e: i64 = 0;
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
            if b[i] != b'_' && e < 10000 {
                e = e * 10 + i64::from(b[i] - b'0');
            }
            i += 1;
        }
        dp += e * esign;
    } else {
        return FloatParse::Syntax;
    }
    if i != b.len() {
        return FloatParse::Syntax;
    }
    let exp = if mantissa != 0 { dp - nd_mant } else { 0 };
    atof_hex(mantissa, exp, neg, trunc)
}

/// `strconv.atofHex` for float64.
fn atof_hex(mut mantissa: u64, mut exp: i64, neg: bool, trunc: bool) -> FloatParse {
    const MANTBITS: i64 = 52;
    const BIAS: i64 = -1023;
    let maxexp = (1i64 << 11) + BIAS - 2;
    let minexp = BIAS + 1;
    exp += MANTBITS;
    while mantissa != 0 && mantissa >> (MANTBITS + 2) == 0 {
        mantissa <<= 1;
        exp -= 1;
    }
    if trunc {
        mantissa |= 1;
    }
    while mantissa >> (1 + MANTBITS + 2) != 0 {
        mantissa = mantissa >> 1 | mantissa & 1;
        exp += 1;
    }
    while mantissa > 1 && exp < minexp - 2 {
        mantissa = mantissa >> 1 | mantissa & 1;
        exp += 1;
    }
    let mut round = mantissa & 3;
    mantissa >>= 2;
    round |= mantissa & 1;
    exp += 2;
    if round == 3 {
        mantissa += 1;
        if mantissa == 1 << (1 + MANTBITS) {
            mantissa >>= 1;
            exp += 1;
        }
    }
    if mantissa >> MANTBITS == 0 {
        exp = BIAS;
    }
    let mut range = false;
    if exp > maxexp {
        mantissa = 1 << MANTBITS;
        exp = maxexp + 1;
        range = true;
    }
    let mut bits = mantissa & ((1 << MANTBITS) - 1);
    bits |= (((exp - BIAS) as u64) & ((1 << 11) - 1)) << MANTBITS;
    if neg {
        bits |= 1 << 63;
    }
    let f = f64::from_bits(bits);
    if range {
        return FloatParse::Range;
    }
    FloatParse::Ok(f)
}

fn common_prefix_ci(s: &[u8], prefix: &[u8]) -> usize {
    let mut n = 0;
    for (a, p) in s.iter().zip(prefix.iter()) {
        if a.to_ascii_lowercase() != *p {
            break;
        }
        n += 1;
    }
    n
}

/// `fmt.Sprintf(format)` with no arguments (Go's `doPrintf` with `len(a) == 0`): every verb
/// is `%!v(MISSING)`, `%%` is `%`, and `*`, `[n]`, a trailing `%` follow Go's rules
/// (`%!(BADWIDTH)`, `%!(BADPREC)`, `%!v(BADINDEX)`, `%!(NOVERB)`). `format` may carry
/// [`crate::gobytes`] escapes; an escaped byte used as a verb is Go's `RuneError`.
pub fn sprintf_no_args(format: &str) -> String {
    fn parsenum(s: &[u8], start: usize, end: usize) -> (i64, bool, usize) {
        if start >= end {
            return (0, false, end);
        }
        let (mut num, mut isnum, mut i) = (0i64, false, start);
        while i < end && s[i].is_ascii_digit() {
            if !(-1_000_000..=1_000_000).contains(&num) {
                return (0, false, end);
            }
            num = num * 10 + i64::from(s[i] - b'0');
            isnum = true;
            i += 1;
        }
        (num, isnum, i)
    }
    // `p.argNumber` with no arguments: (new i, found, good).
    fn arg_number(s: &[u8], i: usize) -> (usize, bool, bool) {
        if i >= s.len() || s[i] != b'[' {
            return (i, false, true);
        }
        let f = &s[i..];
        if f.len() < 3 {
            return (i + 1, false, false);
        }
        for j in 1..f.len() {
            if f[j] == b']' {
                let (_, ok, newi) = parsenum(f, 1, j);
                if !ok || newi != j {
                    return (i + j + 1, false, false);
                }
                // ok, but no argument has that index.
                return (i + j + 1, true, false);
            }
        }
        (i + 1, false, false)
    }
    let s = format.as_bytes();
    let end = s.len();
    let mut out: Vec<u8> = Vec::with_capacity(end);
    let mut i = 0;
    while i < end {
        let mut good = true;
        let lasti = i;
        while i < end && s[i] != b'%' {
            i += 1;
        }
        out.extend_from_slice(&s[lasti..i]);
        if i >= end {
            break;
        }
        i += 1;
        while i < end && matches!(s[i], b'#' | b'0' | b'+' | b'-' | b' ') {
            i += 1;
        }
        let (ni, mut after_index, g) = arg_number(s, i);
        i = ni;
        good &= g;
        if i < end && s[i] == b'*' {
            i += 1;
            out.extend_from_slice(b"%!(BADWIDTH)");
            after_index = false;
        } else {
            let (_, present, ni) = parsenum(s, i, end);
            i = ni;
            if after_index && present {
                good = false;
            }
        }
        if i + 1 < end && s[i] == b'.' {
            i += 1;
            if after_index {
                good = false;
            }
            let (ni, ai, g) = arg_number(s, i);
            i = ni;
            after_index = ai;
            good &= g;
            if i < end && s[i] == b'*' {
                i += 1;
                out.extend_from_slice(b"%!(BADPREC)");
                after_index = false;
            } else {
                i = parsenum(s, i, end).2;
            }
        }
        if !after_index {
            let (ni, _, g) = arg_number(s, i);
            i = ni;
            good &= g;
        }
        if i >= end {
            out.extend_from_slice(b"%!(NOVERB)");
            break;
        }
        // The verb: the next character of the text (an escaped byte is Go's RuneError).
        let rest = std::str::from_utf8(&s[i..])
            .ok()
            .and_then(|r| r.chars().next());
        let (verb, size) = match rest {
            Some(c) => (c, c.len_utf8()),
            None => ('\u{FFFD}', 1),
        };
        i += size;
        let verb = if crate::gobytes::is_escape(verb) {
            '\u{FFFD}'
        } else {
            verb
        };
        let mut buf = [0u8; 4];
        let vb = verb.encode_utf8(&mut buf).as_bytes();
        if verb == '%' {
            out.push(b'%');
        } else if !good {
            out.extend_from_slice(b"%!");
            out.extend_from_slice(vb);
            out.extend_from_slice(b"(BADINDEX)");
        } else {
            out.extend_from_slice(b"%!");
            out.extend_from_slice(vb);
            out.extend_from_slice(b"(MISSING)");
        }
    }
    // Only whole characters of `format` and ASCII were copied, so this is valid UTF-8.
    String::from_utf8(out).unwrap_or_default()
}
