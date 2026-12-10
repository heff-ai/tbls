//! Go's `strconv.Quote` (`%q`) and `encoding/json`'s `quoteChar`, for the inputs whose
//! output is fully determined without Go's Unicode tables (ASCII and Latin-1); anything
//! else returns `None` so the caller can decline.

/// `strconv.IsPrint` for runes up to U+00FF (U+00A0 and U+00AD are not printable).
fn is_print_latin1(r: u32) -> Option<bool> {
    match r {
        0x20..=0x7E => Some(true),
        0x00..=0x1F | 0x7F..=0xA0 | 0xAD => Some(false),
        0xA1..=0xFF => Some(true),
        _ => None,
    }
}

fn push_escaped_rune(out: &mut String, r: u32, quote: char) -> Option<()> {
    let c = char::from_u32(r)?;
    if c == quote || c == '\\' {
        out.push('\\');
        out.push(c);
        return Some(());
    }
    if is_print_latin1(r)? {
        out.push(c);
        return Some(());
    }
    match c {
        '\u{7}' => out.push_str("\\a"),
        '\u{8}' => out.push_str("\\b"),
        '\u{c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{b}' => out.push_str("\\v"),
        _ if r < 0x20 || r == 0x7F => out.push_str(&format!("\\x{r:02x}")),
        _ => out.push_str(&format!("\\u{r:04x}")),
    }
    Some(())
}

/// `strconv.IsPrint(c)` where it is known without Go's tables (Latin-1, U+FEFF, U+FFFD).
pub fn is_print(c: char) -> Option<bool> {
    match c as u32 {
        0xFEFF => Some(false),
        0xFFFD => Some(true),
        r => is_print_latin1(r),
    }
}

/// `strconv.QuoteRune(r)` (None beyond the runes [`is_print`] knows).
pub fn quote_rune(c: char) -> Option<String> {
    let mut out = String::from("'");
    let r = c as u32;
    if c == '\'' || c == '\\' {
        out.push('\\');
        out.push(c);
    } else if is_print(c)? {
        out.push(c);
    } else {
        match c {
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            _ if r < 0x20 || r == 0x7F => out.push_str(&format!("\\x{r:02x}")),
            _ if r < 0x10000 => out.push_str(&format!("\\u{r:04x}")),
            _ => out.push_str(&format!("\\U{r:08x}")),
        }
    }
    out.push('\'');
    Some(out)
}

/// `strconv.Quote(s)`, or None when `s` has a rune above U+00FF (Go's printability tables
/// are not reproduced) — invalid UTF-8 cannot occur in a Rust `str`.
pub fn quote(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        push_escaped_rune(&mut out, c as u32, '"')?;
    }
    out.push('"');
    Some(out)
}

/// `strconv.Quote` of a byte string that may hold invalid UTF-8 (each invalid byte is
/// written as `\xNN`, as Go does).
pub fn quote_bytes(b: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(b.len() + 2);
    out.push('"');
    let mut i = 0;
    while i < b.len() {
        let rest = b.get(i..).unwrap_or_default();
        let (c, n) = crate::gojson::decode_rune(rest);
        if c == '\u{FFFD}' && n == 1 {
            out.push_str(&format!("\\x{:02x}", rest.first().copied().unwrap_or(0)));
            i += 1;
            continue;
        }
        push_escaped_rune(&mut out, c as u32, '"')?;
        i += n.max(1);
    }
    out.push('"');
    Some(out)
}

/// `encoding/json` `quoteChar(c)` (always Latin-1, so always determined).
pub fn quote_char(c: u8) -> String {
    if c == b'\'' {
        return "'\\''".to_string();
    }
    if c == b'"' {
        return "'\"'".to_string();
    }
    let mut out = String::from("'");
    // string(c) is the rune U+00XX.
    let _ = push_escaped_rune(&mut out, u32::from(c), '"');
    out.push('\'');
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn quotes() {
        assert_eq!(
            quote("a\"b\\\n\u{1}é").as_deref(),
            Some("\"a\\\"b\\\\\\n\\x01é\"")
        );
        assert_eq!(quote("\u{a0}\u{ad}").as_deref(), Some("\"\\u00a0\\u00ad\""));
        assert_eq!(quote("日"), None);
        assert_eq!(quote_char(b'x'), "'x'");
        assert_eq!(quote_char(b'\''), "'\\''");
        assert_eq!(quote_char(b'\n'), "'\\n'");
        assert_eq!(quote_char(0xff), "'ÿ'");
        assert_eq!(quote_char(0x80), "'\\u0080'");
        assert_eq!(quote_bytes(b"a\xffb").as_deref(), Some("\"a\\xffb\""));
    }
}
