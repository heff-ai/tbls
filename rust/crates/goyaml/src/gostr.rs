//! Go standard-library behavior goccy/go-yaml relies on: `strconv.Quote`,
//! `strconv.IsPrint`, `strconv.ParseUint/ParseInt/ParseFloat` acceptance and `time.Parse`
//! acceptance for the layouts of `token.isTimestamp`.

use crate::isprint_tables::{IS_NOT_PRINT16, IS_NOT_PRINT32, IS_PRINT16, IS_PRINT32};

/// Go `strconv.IsPrint`.
pub fn is_print(r: char) -> bool {
    let r = r as u32;
    if r <= 0xFF {
        if (0x20..=0x7E).contains(&r) {
            return true;
        }
        if (0xA1..=0xFF).contains(&r) {
            return r != 0xAD;
        }
        return false;
    }
    if r < 1 << 16 {
        let rr = r as u16;
        let i = IS_PRINT16.partition_point(|&x| x < rr);
        if i >= IS_PRINT16.len() || rr < IS_PRINT16[i & !1] || IS_PRINT16[i | 1] < rr {
            return false;
        }
        return IS_NOT_PRINT16.binary_search(&rr).is_err();
    }
    let i = IS_PRINT32.partition_point(|&x| x < r);
    if i >= IS_PRINT32.len() || r < IS_PRINT32[i & !1] || IS_PRINT32[i | 1] < r {
        return false;
    }
    if r >= 0x20000 {
        return true;
    }
    let rr = (r - 0x10000) as u16;
    IS_NOT_PRINT32.binary_search(&rr).is_err()
}

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

fn push_hex(out: &mut String, v: u32, digits: u32) {
    for k in (0..digits).rev() {
        out.push(LOWER_HEX[((v >> (4 * k)) & 0xF) as usize] as char);
    }
}

/// Go `strconv.Quote` (the input is valid UTF-8, so the `\x` form only appears for
/// ASCII control characters).
pub fn go_quote(s: &str) -> String {
    go_quote_with(s, '"')
}

/// Go `strconv.QuoteRune`.
pub fn go_quote_rune(r: char) -> String {
    let mut out = String::from("'");
    escape_rune(&mut out, r, '\'');
    out.push('\'');
    out
}

fn go_quote_with(s: &str, quote: char) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for r in s.chars() {
        escape_rune(&mut out, r, quote);
    }
    out.push(quote);
    out
}

fn escape_rune(out: &mut String, r: char, quote: char) {
    if r == quote || r == '\\' {
        out.push('\\');
        out.push(r);
        return;
    }
    if is_print(r) {
        out.push(r);
        return;
    }
    match r {
        '\u{7}' => out.push_str("\\a"),
        '\u{8}' => out.push_str("\\b"),
        '\u{c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{b}' => out.push_str("\\v"),
        _ => {
            let v = r as u32;
            if v < 0x20 || v == 0x7F {
                out.push_str("\\x");
                push_hex(out, v, 2);
            } else if v < 0x10000 {
                out.push_str("\\u");
                push_hex(out, v, 4);
            } else {
                out.push_str("\\U");
                push_hex(out, v, 8);
            }
        }
    }
}

/// Error kind of Go's numeric parsers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumErr {
    Syntax,
    Range,
}

/// Go `strconv.ParseUint(s, base, 64)` (explicit base, no underscores accepted).
pub fn parse_uint(s: &str, base: u32) -> Result<u64, NumErr> {
    if s.is_empty() {
        return Err(NumErr::Syntax);
    }
    let cutoff: u64 = u64::MAX / u64::from(base) + 1;
    let mut n: u64 = 0;
    for c in s.bytes() {
        let lc = c | 0x20;
        let d: u32 = if c.is_ascii_digit() {
            u32::from(c - b'0')
        } else if lc.is_ascii_lowercase() {
            u32::from(lc - b'a') + 10
        } else {
            return Err(NumErr::Syntax);
        };
        if d >= base {
            return Err(NumErr::Syntax);
        }
        if n >= cutoff {
            return Err(NumErr::Range);
        }
        n *= u64::from(base);
        let n1 = n.wrapping_add(u64::from(d));
        if n1 < n {
            return Err(NumErr::Range);
        }
        n = n1;
    }
    Ok(n)
}

/// Go `strconv.ParseInt(s, base, 64)` (explicit base).
pub fn parse_int(s: &str, base: u32) -> Result<i64, NumErr> {
    if s.is_empty() {
        return Err(NumErr::Syntax);
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else {
        (false, s)
    };
    let un = parse_uint(rest, base)?;
    let cutoff: u64 = 1 << 63;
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

/// Go `strconv.ParseFloat(s, 64)` acceptance: `Ok(())` for a valid in-range number,
/// `Err(Range)` on overflow, `Err(Syntax)` otherwise. Always `Some` (the `Option` is kept for
/// the callers).
pub fn parse_float_check(s: &str) -> Option<Result<(), NumErr>> {
    let b = s.as_bytes();
    // special(): inf/infinity/nan (case-insensitive, optional sign), whole string.
    {
        let mut t = s;
        let mut signed = false;
        if let Some(r) = t.strip_prefix('+').or_else(|| t.strip_prefix('-')) {
            t = r;
            signed = true;
        }
        let lt = t.to_ascii_lowercase();
        if lt == "infinity" || lt == "inf" || (lt == "nan" && !signed) {
            return Some(Ok(()));
        }
    }
    // readFloat
    let mut i = 0usize;
    if i >= b.len() {
        return Some(Err(NumErr::Syntax));
    }
    if b[i] == b'+' || b[i] == b'-' {
        i += 1;
    }
    let mut hex = false;
    let mut max_mant_digits = 19;
    let mut base: u64 = 10;
    if i + 2 < b.len() && b[i] == b'0' && (b[i + 1] | 0x20) == b'x' {
        base = 16;
        max_mant_digits = 16;
        i += 2;
        hex = true;
    }
    let mut sawdot = false;
    let mut sawdigits = false;
    let mut nd: i64 = 0;
    let mut nd_mant: i64 = 0;
    let mut dp: i64 = 0;
    let mut mantissa: u64 = 0;
    let mut trunc = false;
    while i < b.len() {
        let c = b[i];
        if c == b'_' {
            // Underscores are only valid with a base prefix (underscoreOK); tbls never
            // passes underscores here (they are removed before), but stay faithful.
            return Some(Err(NumErr::Syntax));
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
                mantissa = mantissa
                    .wrapping_mul(base)
                    .wrapping_add(u64::from(c - b'0'));
                nd_mant += 1;
            } else if c != b'0' {
                trunc = true;
            }
        } else if base == 16 && (b'a'..=b'f').contains(&(c | 0x20)) {
            sawdigits = true;
            nd += 1;
            if nd_mant < max_mant_digits {
                mantissa = mantissa
                    .wrapping_mul(16)
                    .wrapping_add(u64::from((c | 0x20) - b'a' + 10));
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
        return Some(Err(NumErr::Syntax));
    }
    if !sawdot {
        dp = nd;
    }
    if base == 16 {
        dp *= 4;
        nd_mant *= 4;
    }
    let exp_char = if hex { b'p' } else { b'e' };
    if i < b.len() && (b[i] | 0x20) == exp_char {
        i += 1;
        if i >= b.len() {
            return Some(Err(NumErr::Syntax));
        }
        let mut esign = 1i64;
        if b[i] == b'+' {
            i += 1;
        } else if b[i] == b'-' {
            i += 1;
            esign = -1;
        }
        if i >= b.len() || !b[i].is_ascii_digit() {
            return Some(Err(NumErr::Syntax));
        }
        let mut e: i64 = 0;
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
            if b[i] == b'_' {
                return Some(Err(NumErr::Syntax));
            }
            if e < 10000 {
                e = e * 10 + i64::from(b[i] - b'0');
            }
            i += 1;
        }
        dp += e * esign;
    } else if hex {
        return Some(Err(NumErr::Syntax));
    }
    if i != b.len() {
        return Some(Err(NumErr::Syntax));
    }
    if hex {
        if mantissa == 0 {
            return Some(Ok(()));
        }
        let exp = dp - nd_mant;
        let bits = i64::from(64 - mantissa.leading_zeros());
        let top = exp + bits; // value in [2^(top-1), 2^top)
        if top > 1024 {
            return Some(Err(NumErr::Range));
        }
        if top < 1024 {
            return Some(Ok(()));
        }
        if bits <= 53 && !trunc {
            return Some(Ok(()));
        }
        // Right at the boundary: rounding decides (Go's atofHex, ported in parse_hex_float).
        return Some(parse_hex_float(s).map(|_| ()));
    }
    // Decimal: Rust's correctly rounded parser agrees with Go on overflow.
    let txt = s.replace('_', "");
    // The text passed the grammar above, which Rust's parser accepts.
    match txt.parse::<f64>() {
        Ok(f) if f.is_infinite() => Some(Err(NumErr::Range)),
        Ok(_) => Some(Ok(())),
        Err(_) => Some(Err(NumErr::Syntax)),
    }
}

/// Go `fmt.Sprint(f)` for a float64 (`%v`, i.e. `strconv.FormatFloat(f, 'g', -1, 64)`).
pub fn go_format_float_v(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 {
            "+Inf".into()
        } else {
            "-Inf".into()
        };
    }
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0".into()
        } else {
            "0".into()
        };
    }
    // Shortest round-trip digits, from Rust's `{:e}` (e.g. "1.5e0", "-1.2345e-7").
    let e = format!("{:e}", f);
    let (mant, exp) = match e.split_once('e') {
        Some(x) => x,
        None => return e,
    };
    let exp: i32 = exp.parse().unwrap_or(0);
    let neg = mant.starts_with('-');
    let digits: String = mant.chars().filter(|c| c.is_ascii_digit()).collect();
    let nd = digits.len() as i32;
    // %e is used if the exponent from the conversion is less than -4 or greater than or
    // equal to the precision; shortest uses precision 6 for this decision, except that
    // eprec grows to nd when nd > 6 and the number is an integer... Go:
    //   eprec := prec (-1 -> digs.nd); if eprec > digs.nd && digs.nd >= digs.dp {eprec = digs.nd}
    //   if shortest {eprec = 6}
    let eprec = 6;
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    if exp < -4 || exp >= eprec {
        // d.ddddde±dd
        s.push_str(&digits[..1]);
        if nd > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        s.push('e');
        if exp < 0 {
            s.push('-');
        } else {
            s.push('+');
        }
        let a = exp.unsigned_abs();
        if a < 10 {
            s.push('0');
        }
        s.push_str(&a.to_string());
    } else {
        // %f with the shortest digits
        let dp = exp + 1; // digits before the decimal point
        if dp <= 0 {
            s.push_str("0.");
            for _ in 0..(-dp) {
                s.push('0');
            }
            s.push_str(&digits);
        } else if dp >= nd {
            s.push_str(&digits);
            for _ in 0..(dp - nd) {
                s.push('0');
            }
        } else {
            s.push_str(&digits[..dp as usize]);
            s.push('.');
            s.push_str(&digits[dp as usize..]);
        }
    }
    s
}

/// Go `strconv.underscoreOK`: underscores only between digits (or after a base prefix).
fn underscore_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let mut saw = b'^';
    let mut i = 0;
    let b = if !b.is_empty() && (b[0] == b'-' || b[0] == b'+') {
        &b[1..]
    } else {
        b
    };
    let mut hex = false;
    if b.len() >= 2 && b[0] == b'0' && matches!(b[1] | 0x20, b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = (b[1] | 0x20) == b'x';
    }
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() || (hex && (b'a'..=b'f').contains(&(c | 0x20))) {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
        i += 1;
    }
    saw != b'_'
}

/// Go `strconv.ParseFloat(s, 64)` of a hexadecimal literal (`readFloat` + `atofHex`).
fn parse_hex_float(s: &str) -> Result<f64, NumErr> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    if !(i + 2 < b.len() && b[i] == b'0' && (b[i + 1] | 0x20) == b'x') {
        return Err(NumErr::Syntax);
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
        return Err(NumErr::Syntax);
    }
    if !sawdot {
        dp = nd;
    }
    dp *= 4;
    nd_mant *= 4;
    if !(i < b.len() && (b[i] | 0x20) == b'p') {
        return Err(NumErr::Syntax);
    }
    i += 1;
    if i >= b.len() {
        return Err(NumErr::Syntax);
    }
    let mut esign = 1i64;
    if b[i] == b'+' {
        i += 1;
    } else if b[i] == b'-' {
        i += 1;
        esign = -1;
    }
    if i >= b.len() || !b[i].is_ascii_digit() {
        return Err(NumErr::Syntax);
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
        return Err(NumErr::Syntax);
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
    if range { Err(NumErr::Range) } else { Ok(f) }
}

/// Go `strconv.ParseFloat(s, 64)`: `Ok(f)`, `Err(Syntax)` (Go returns 0) or `Err(Range)`
/// (Go returns ±Inf).
pub fn go_parse_float(s: &str) -> Result<f64, NumErr> {
    // special(): inf/infinity/nan (no underscores).
    {
        let t = s.strip_prefix('+').unwrap_or(s);
        let (neg, body) = match t.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, t),
        };
        let signed = s.starts_with(['+', '-']);
        let lb = body.to_ascii_lowercase();
        if lb == "inf" || lb == "infinity" {
            return Ok(if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            });
        }
        if lb == "nan" && !signed {
            return Ok(f64::NAN);
        }
    }
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    if body.len() > 2 && body.as_bytes()[0] == b'0' && (body.as_bytes()[1] | 0x20) == b'x' {
        let r = parse_hex_float(s);
        if s.contains('_') && r.is_ok() && !underscore_ok(s) {
            return Err(NumErr::Syntax);
        }
        return r;
    }
    let owned;
    let t = if s.contains('_') {
        if !underscore_ok(s) {
            return Err(NumErr::Syntax);
        }
        owned = s.replace('_', "");
        owned.as_str()
    } else {
        s
    };
    match parse_float_check(t) {
        Some(Err(e)) => Err(e),
        // A valid decimal (the check's grammar), which Rust parses with Go's rounding.
        _ => Ok(t.parse::<f64>().unwrap_or(0.0)),
    }
}

/// Go `strconv.Atoi(s)` as `i, _ := strconv.Atoi(s)` sees it: the value, clamped on
/// overflow, 0 on a syntax error.
pub fn go_atoi_lenient(s: &str) -> i64 {
    match parse_int(s, 10) {
        Ok(v) => v,
        Err(NumErr::Syntax) => 0,
        Err(NumErr::Range) => {
            if s.starts_with('-') {
                i64::MIN
            } else {
                i64::MAX
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// time.Parse acceptance for the timestamp layouts of go-yaml `token.isTimestamp`.

#[derive(Clone, Copy)]
enum Elem {
    Lit(&'static str),
    LongYear,
    ZeroMonth,
    ZeroDay,
    Hour,
    ZeroMinute,
    Minute,
    ZeroSecond,
    FracSecond9,
    IsoColonTz,
}

fn is_digit(s: &[u8], i: usize) -> bool {
    i < s.len() && s[i].is_ascii_digit()
}

/// Go `getnum`.
fn getnum(s: &[u8], fixed: bool) -> Option<(i64, &[u8])> {
    if !is_digit(s, 0) {
        return None;
    }
    if !is_digit(s, 1) {
        if fixed {
            return None;
        }
        return Some((i64::from(s[0] - b'0'), &s[1..]));
    }
    Some((
        i64::from(s[0] - b'0') * 10 + i64::from(s[1] - b'0'),
        &s[2..],
    ))
}

/// Go `skip` (a space in the layout matches any run of spaces, even none at the end).
fn skip<'a>(mut value: &'a [u8], prefix: &str) -> Option<&'a [u8]> {
    let mut p = prefix.as_bytes();
    while !p.is_empty() {
        if p[0] == b' ' {
            if !value.is_empty() && value[0] != b' ' {
                return None;
            }
            while !p.is_empty() && p[0] == b' ' {
                p = &p[1..];
            }
            while !value.is_empty() && value[0] == b' ' {
                value = &value[1..];
            }
            continue;
        }
        if value.is_empty() || value[0] != p[0] {
            return None;
        }
        p = &p[1..];
        value = &value[1..];
    }
    Some(value)
}

fn days_in(month: i64, year: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 31,
    }
}

fn time_parse_ok(layout: &[Elem], value: &str) -> bool {
    let mut v = value.as_bytes();
    let mut month: i64 = -1;
    let mut day: i64 = -1;
    let mut year: i64 = 0;
    for (k, e) in layout.iter().enumerate() {
        match *e {
            Elem::Lit(p) => match skip(v, p) {
                Some(r) => v = r,
                None => return false,
            },
            Elem::LongYear => {
                if v.len() < 4 || !is_digit(v, 0) {
                    return false;
                }
                if !v[..4].iter().all(u8::is_ascii_digit) {
                    return false;
                }
                year = v[..4].iter().fold(0, |a, &c| a * 10 + i64::from(c - b'0'));
                v = &v[4..];
            }
            Elem::ZeroMonth => match getnum(v, true) {
                Some((m, r)) => {
                    if !(1..=12).contains(&m) {
                        return false;
                    }
                    month = m;
                    v = r;
                }
                None => return false,
            },
            Elem::ZeroDay => match getnum(v, true) {
                Some((d, r)) => {
                    day = d;
                    v = r;
                }
                None => return false,
            },
            Elem::Hour => match getnum(v, false) {
                Some((h, r)) => {
                    if !(0..24).contains(&h) {
                        return false;
                    }
                    v = r;
                }
                None => return false,
            },
            Elem::ZeroMinute | Elem::Minute => match getnum(v, matches!(e, Elem::ZeroMinute)) {
                Some((m, r)) => {
                    if !(0..60).contains(&m) {
                        return false;
                    }
                    v = r;
                }
                None => return false,
            },
            Elem::ZeroSecond => match getnum(v, true) {
                Some((s, r)) => {
                    if !(0..60).contains(&s) {
                        return false;
                    }
                    v = r;
                    if v.len() >= 2 && (v[0] == b'.' || v[0] == b',') && is_digit(v, 1) {
                        let next_is_frac = matches!(layout.get(k + 1), Some(Elem::FracSecond9));
                        if !next_is_frac {
                            let mut n = 2;
                            while n < v.len() && is_digit(v, n) {
                                n += 1;
                            }
                            v = &v[n..];
                        }
                    }
                }
                None => return false,
            },
            Elem::FracSecond9 => {
                if v.len() < 2 || !(v[0] == b'.' || v[0] == b',') || !v[1].is_ascii_digit() {
                    continue;
                }
                let mut i = 0;
                while i + 1 < v.len() && v[i + 1].is_ascii_digit() {
                    i += 1;
                }
                v = &v[1 + i..];
            }
            Elem::IsoColonTz => {
                if !v.is_empty() && v[0] == b'Z' {
                    v = &v[1..];
                    continue;
                }
                if v.len() < 6 || v[3] != b':' {
                    return false;
                }
                let sign = v[0];
                let (h, m) = (&v[1..3], &v[4..6]);
                v = &v[6..];
                let hr = match getnum(h, true) {
                    Some((x, _)) => x,
                    None => return false,
                };
                let mm = match getnum(m, true) {
                    Some((x, _)) => x,
                    None => return false,
                };
                if hr > 24 || mm > 60 {
                    return false;
                }
                if sign != b'+' && sign != b'-' {
                    return false;
                }
            }
        }
    }
    if !v.is_empty() {
        return false;
    }
    if month < 0 {
        month = 1;
    }
    if day < 0 {
        day = 1;
    }
    day >= 1 && day <= days_in(month, year)
}

const RFC3339_NANO: [Elem; 13] = [
    Elem::LongYear,
    Elem::Lit("-"),
    Elem::ZeroMonth,
    Elem::Lit("-"),
    Elem::ZeroDay,
    Elem::Lit("T"),
    Elem::Hour,
    Elem::Lit(":"),
    Elem::ZeroMinute,
    Elem::Lit(":"),
    Elem::ZeroSecond,
    Elem::FracSecond9,
    Elem::IsoColonTz,
];
const RFC3339_NANO_LOWER_T: [Elem; 13] = [
    Elem::LongYear,
    Elem::Lit("-"),
    Elem::ZeroMonth,
    Elem::Lit("-"),
    Elem::ZeroDay,
    Elem::Lit("t"),
    Elem::Hour,
    Elem::Lit(":"),
    Elem::ZeroMinute,
    Elem::Lit(":"),
    Elem::ZeroSecond,
    Elem::FracSecond9,
    Elem::IsoColonTz,
];
const DATE_TIME: [Elem; 11] = [
    Elem::LongYear,
    Elem::Lit("-"),
    Elem::ZeroMonth,
    Elem::Lit("-"),
    Elem::ZeroDay,
    Elem::Lit(" "),
    Elem::Hour,
    Elem::Lit(":"),
    Elem::ZeroMinute,
    Elem::Lit(":"),
    Elem::ZeroSecond,
];
const DATE_ONLY: [Elem; 5] = [
    Elem::LongYear,
    Elem::Lit("-"),
    Elem::ZeroMonth,
    Elem::Lit("-"),
    Elem::ZeroDay,
];
const HOUR_MIN: [Elem; 3] = [Elem::Hour, Elem::Lit(":"), Elem::Minute];

/// go-yaml `token.isTimestamp` (time.Parse with its five layouts).
pub fn is_timestamp(value: &str) -> bool {
    time_parse_ok(&RFC3339_NANO, value)
        || time_parse_ok(&RFC3339_NANO_LOWER_T, value)
        || time_parse_ok(&DATE_TIME, value)
        || time_parse_ok(&DATE_ONLY, value)
        || time_parse_ok(&HOUR_MIN, value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote() {
        assert_eq!(
            go_quote("a\"b\\c\n\t\u{7}\u{a0}é"),
            "\"a\\\"b\\\\c\\n\\t\\a\\u00a0é\""
        );
        assert_eq!(go_quote("\u{1}\u{7f}"), "\"\\x01\\x7f\"");
        assert_eq!(go_quote_rune('@'), "'@'");
    }

    #[test]
    fn timestamps() {
        assert!(is_timestamp("12:30"));
        assert!(is_timestamp("1:2"));
        assert!(!is_timestamp("24:00"));
        assert!(is_timestamp("2020-01-01"));
        assert!(!is_timestamp("2020-02-30"));
        assert!(is_timestamp("2020-01-01 1:02:03"));
        assert!(is_timestamp("2020-01-01T01:02:03.5+24:00"));
    }

    #[test]
    fn numbers() {
        assert_eq!(parse_uint("99999999999999999999x", 10), Err(NumErr::Range));
        assert_eq!(parse_int("-9223372036854775808", 10), Ok(i64::MIN));
        assert_eq!(parse_float_check("1.5e400"), Some(Err(NumErr::Range)));
        assert_eq!(parse_float_check("1.5e-400"), Some(Ok(())));
        assert_eq!(parse_float_check("0X1.8P3"), Some(Ok(())));
        assert_eq!(parse_float_check("1.5x"), Some(Err(NumErr::Syntax)));
    }
}
