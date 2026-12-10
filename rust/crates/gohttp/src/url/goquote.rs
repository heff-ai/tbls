//! Go `strconv.Quote` (as used by `%q` and `%#v` on strings).

// Copied verbatim from datasource-rs (its lints allow indexing; the bounds are checked by
// the surrounding logic there and covered by its tests).
#![allow(clippy::indexing_slicing, clippy::collapsible_if, clippy::unwrap_used)]

use crate::{Error, Result};

/// Go `strconv.Quote` over raw bytes (a Go string may hold invalid UTF-8).
///
/// ASCII and invalid bytes are reproduced exactly. Valid non-ASCII runes are kept when
/// they are Latin-1 printable; any other non-ASCII rune needs Go's `unicode.IsPrint`
/// tables and returns `Unsupported`.
pub fn go_quote_bytes(s: &[u8]) -> Result<String> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b < 0x80 {
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                0x07 => out.push_str("\\a"),
                0x08 => out.push_str("\\b"),
                0x0c => out.push_str("\\f"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                0x0b => out.push_str("\\v"),
                0x20..=0x7e => out.push(b as char),
                _ => out.push_str(&format!("\\x{b:02x}")),
            }
            i += 1;
            continue;
        }
        // decode one rune like utf8.DecodeRune
        let len = utf8_len(&s[i..]);
        match len {
            None => {
                out.push_str(&format!("\\x{b:02x}"));
                i += 1;
            }
            Some(n) => {
                let ch = std::str::from_utf8(&s[i..i + n])
                    .ok()
                    .and_then(|x| x.chars().next())
                    .ok_or_else(|| Error::unsupported("utf-8 decoding"))?;
                let c = ch as u32;
                if (0xa1..=0xff).contains(&c) && c != 0xad {
                    out.push(ch);
                } else {
                    return Err(Error::unsupported(format!(
                        "strconv.Quote of non-ASCII rune U+{c:04X}"
                    )));
                }
                i += n;
            }
        }
    }
    out.push('"');
    Ok(out)
}

/// Go `strconv.Quote` of a (valid UTF-8) string.
pub fn go_quote(s: &str) -> Result<String> {
    go_quote_bytes(s.as_bytes())
}

/// Length of the valid UTF-8 sequence at the start of `s`, like Go's `utf8.DecodeRune`
/// (which rejects surrogates and overlong forms, as Rust does).
fn utf8_len(s: &[u8]) -> Option<usize> {
    let b = *s.first()?;
    let n = match b {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    if s.len() < n {
        return None;
    }
    std::str::from_utf8(&s[..n]).ok().map(|_| n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes() {
        assert_eq!(go_quote("a\"b\\c").unwrap(), r#""a\"b\\c""#);
        assert_eq!(go_quote("\x01\x7f").unwrap(), r#""\x01\x7f""#);
        assert_eq!(go_quote_bytes(b"%\xc3").unwrap(), r#""%\xc3""#);
        assert_eq!(go_quote("é").unwrap(), "\"é\"");
        assert!(go_quote("日").is_err());
    }
}
