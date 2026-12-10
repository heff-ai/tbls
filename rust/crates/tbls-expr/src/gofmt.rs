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
    let e = format!("{a:e}");
    let (mant, exp) = match e.split_once('e') {
        Some(p) => p,
        None => (e.as_str(), "0"),
    };
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let exp10: i64 = exp.parse().unwrap_or(0);
    let nd = digits.len() as i64;
    let dp = exp10 + 1;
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
    /// Valid Go syntax we do not reproduce (hex floats).
    Unsupported,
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
        return FloatParse::Unsupported;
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
    let clean: String = s.chars().filter(|c| *c != '_').collect();
    match clean.parse::<f64>() {
        Ok(v) if v.is_infinite() => FloatParse::Range,
        Ok(v) => FloatParse::Ok(v),
        Err(_) => FloatParse::Unsupported,
    }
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

/// `fmt.Sprintf(format)` with no operands (used where Go passes a message
/// as a format string). `None` for forms not reproduced (`*`, `[n]`).
pub fn sprintf_no_args(format: &str) -> Option<String> {
    let mut out = String::with_capacity(format.len());
    let mut it = format.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        while matches!(it.peek(), Some('#' | '0' | '+' | '-' | ' ')) {
            it.next();
        }
        if matches!(it.peek(), Some('*' | '[')) {
            return None;
        }
        while matches!(it.peek(), Some('0'..='9')) {
            it.next();
        }
        if it.peek() == Some(&'.') {
            it.next();
            if matches!(it.peek(), Some('*' | '[')) {
                return None;
            }
            while matches!(it.peek(), Some('0'..='9')) {
                it.next();
            }
        }
        match it.next() {
            None => out.push_str("%!(NOVERB)"),
            Some('%') => out.push('%'),
            Some(v) => {
                out.push_str("%!");
                out.push(v);
                out.push_str("(MISSING)");
            }
        }
    }
    Some(out)
}
