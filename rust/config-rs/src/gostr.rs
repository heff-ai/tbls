//! Small ports of Go standard library string helpers (`strconv`, `strings`) that the YAML
//! pre-pass and decoder depend on.

/// Go `strings.TrimSpace` (Unicode `White_Space` as Go's `unicode.IsSpace` defines it).
pub(crate) fn go_trim_space(s: &str) -> &str {
    s.trim_matches(go_is_space)
}

/// Go `unicode.IsSpace`.
pub(crate) fn go_is_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{85}' | '\u{A0}'
    ) || (c as u32 > 0xFF && c.is_whitespace())
}

/// Go `strings.Trim(s, " ")`.
pub(crate) fn trim_spaces(s: &str) -> &str {
    s.trim_matches(' ')
}

fn unhex(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

/// One unquoted character: a rune (multibyte) or a raw byte.
enum Unq {
    Rune(char),
    Byte(u8),
}

/// Go `strconv.UnquoteChar` on bytes. Returns the value and the number of bytes consumed.
fn unquote_char(s: &[u8], quote: u8) -> Option<(Unq, usize)> {
    let c = *s.first()?;
    if c == quote && (quote == b'\'' || quote == b'"') {
        return None;
    }
    if c >= 0x80 {
        // Go decodes the rune; invalid UTF-8 yields RuneError of size 1.
        let (r, size) = decode_rune(s);
        return Some((Unq::Rune(r), size));
    }
    if c != b'\\' {
        return Some((Unq::Byte(c), 1));
    }
    let c = *s.get(1)?;
    let rest = &s[2..];
    let v = match c {
        b'a' => Unq::Byte(0x07),
        b'b' => Unq::Byte(0x08),
        b'f' => Unq::Byte(0x0C),
        b'n' => Unq::Byte(b'\n'),
        b'r' => Unq::Byte(b'\r'),
        b't' => Unq::Byte(b'\t'),
        b'v' => Unq::Byte(0x0B),
        b'x' | b'u' | b'U' => {
            let n = match c {
                b'x' => 2,
                b'u' => 4,
                _ => 8,
            };
            if rest.len() < n {
                return None;
            }
            let mut v: u32 = 0;
            for &b in &rest[..n] {
                v = (v << 4) | unhex(b)?;
            }
            if c == b'x' {
                // single byte, possibly not UTF-8
                return Some((byte_or_rune(v), 2 + n));
            }
            let ch = char::from_u32(v)?;
            return Some((Unq::Rune(ch), 2 + n));
        }
        b'0'..=b'7' => {
            let mut v = u32::from(c - b'0');
            if rest.len() < 2 {
                return None;
            }
            for &b in &rest[..2] {
                if !(b'0'..=b'7').contains(&b) {
                    return None;
                }
                v = (v << 3) | u32::from(b - b'0');
            }
            if v > 255 {
                return None;
            }
            return Some((byte_or_rune(v), 4));
        }
        b'\\' => Unq::Byte(b'\\'),
        b'\'' | b'"' => {
            if c != quote {
                return None;
            }
            Unq::Byte(c)
        }
        _ => return None,
    };
    Some((v, 2))
}

/// `\x` and octal escapes give a rune value < 256 that Go appends as one byte when
/// `!multibyte`.
fn byte_or_rune(v: u32) -> Unq {
    Unq::Byte((v & 0xFF) as u8)
}

/// Go `utf8.DecodeRune`: invalid input yields (U+FFFD, 1).
pub(crate) fn decode_rune(s: &[u8]) -> (char, usize) {
    for len in 1..=4.min(s.len()) {
        if let Ok(st) = std::str::from_utf8(&s[..len])
            && let Some(c) = st.chars().next()
        {
            return (c, len);
        }
    }
    ('\u{FFFD}', if s.is_empty() { 0 } else { 1 })
}

/// Go `strconv.Unquote`. Returns the raw bytes (which may be invalid UTF-8), or `None` on
/// `ErrSyntax`.
pub(crate) fn go_unquote(s: &str) -> Option<Vec<u8>> {
    let inb = s.as_bytes();
    if inb.len() < 2 {
        return None;
    }
    let quote = inb[0];
    let end = inb[1..].iter().position(|&b| b == quote)? + 2;
    match quote {
        b'`' => {
            let body = &inb[1..end - 1];
            let out: Vec<u8> = body.iter().copied().filter(|&b| b != b'\r').collect();
            if end != inb.len() {
                return None;
            }
            Some(out)
        }
        b'"' | b'\'' => {
            let head = &inb[..end];
            if !head.contains(&b'\\') && !head.contains(&b'\n') {
                let body = &inb[1..end - 1];
                let valid = if quote == b'"' {
                    std::str::from_utf8(body).is_ok()
                } else {
                    let (r, n) = decode_rune(body);
                    1 + n + 1 == end && (r != '\u{FFFD}' || n != 1)
                };
                if valid {
                    if end != inb.len() {
                        return None;
                    }
                    return Some(body.to_vec());
                }
            }
            let mut buf = Vec::new();
            let mut i = 1;
            while i < inb.len() && inb[i] != quote {
                if inb[i] == b'\n' {
                    return None;
                }
                let (v, n) = unquote_char(&inb[i..], quote)?;
                i += n;
                match v {
                    Unq::Byte(b) => buf.push(b),
                    Unq::Rune(c) => {
                        let mut tmp = [0u8; 4];
                        buf.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
                    }
                }
                if quote == b'\'' {
                    break;
                }
            }
            if !(i < inb.len() && inb[i] == quote) {
                return None;
            }
            i += 1;
            if i != inb.len() {
                return None;
            }
            Some(buf)
        }
        _ => None,
    }
}

/// A double-quoted YAML/Go string literal for `s` whose YAML value is exactly `s`.
///
/// This stands in for Go `strconv.Quote` where only the decoded value matters (the text is
/// parsed again by this crate's YAML reader). The first and last characters follow Go:
/// `"` for the delimiters and `\"` for a leading or trailing double quote, which is what
/// `k1LoW/expand`'s `quoteLine` inspects.
pub(crate) fn quote_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20
                || (0x7F..=0x9F).contains(&(c as u32))
                || matches!(c, '\u{2028}' | '\u{2029}' | '\u{FEFF}') =>
            {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Go `fmt.Sprint(f)` for a float64 (`%v`, i.e. `strconv.FormatFloat(f, 'g', -1, 64)`).
pub(crate) fn go_format_float_v(f: f64) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unquote() {
        assert_eq!(go_unquote("''"), Some(vec![]));
        assert_eq!(go_unquote("'a'"), Some(b"a".to_vec()));
        assert_eq!(go_unquote("'ab'"), None);
        assert_eq!(go_unquote("'\\n'"), Some(b"\n".to_vec()));
        assert_eq!(go_unquote("\"x\\ey\""), None);
        assert_eq!(go_unquote("\"a\\x41\""), Some(b"aA".to_vec()));
        assert_eq!(go_unquote("\"a\"b\""), None);
        assert_eq!(go_unquote("`abc`"), Some(b"abc".to_vec()));
        assert_eq!(go_unquote("\"\\101\""), Some(b"A".to_vec()));
    }

    #[test]
    fn float_v() {
        for (f, s) in [
            (1.5, "1.5"),
            (1.0, "1"),
            (100.0, "100"),
            (1e6, "1e+06"),
            (123456.0, "123456"),
            (1e-5, "1e-05"),
            (0.0001, "0.0001"),
            (1.5e300, "1.5e+300"),
            (-2.25, "-2.25"),
            (0.1, "0.1"),
            (1234567.0, "1.234567e+06"),
        ] {
            assert_eq!(go_format_float_v(f), s, "{f}");
        }
    }
}
