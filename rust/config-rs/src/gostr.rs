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
#[cfg(test)]
pub(crate) fn go_unquote(s: &str) -> Option<Vec<u8>> {
    go_unquote_bytes(s.as_bytes())
}

/// [`go_unquote`] of Go's bytes.
pub(crate) fn go_unquote_bytes(inb: &[u8]) -> Option<Vec<u8>> {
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
}
