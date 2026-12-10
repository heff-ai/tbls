//! Go's `strconv.Quote` (`%q`), `strconv.QuoteRune` and `encoding/json`'s `quoteChar`, with
//! Go 1.27.3's own printability tables (so every rune quotes as Go quotes it; the `Option`
//! results are kept for older callers and are always `Some`).

fn push_escaped_rune(out: &mut String, r: u32, quote: char) -> Option<()> {
    let c = char::from_u32(r)?;
    if c == quote || c == '\\' {
        out.push('\\');
        out.push(c);
        return Some(());
    }
    if is_print(c)? {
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
        _ if r < 0x10000 => out.push_str(&format!("\\u{r:04x}")),
        _ => out.push_str(&format!("\\U{r:08x}")),
    }
    Some(())
}

/// Go's `bsearch`: the first index whose value is >= `x`, and whether it equals `x`.
fn bsearch<T: Ord + Copy>(s: &[T], x: T) -> (usize, bool) {
    let i = s.partition_point(|&v| v < x);
    (i, s.get(i) == Some(&x))
}

/// Go 1.27.3 `strconv.IsPrint(c)` (Go's own tables, `strconv/isprint.go`). Always `Some`;
/// the `Option` is kept for the callers written when only Latin-1 was known.
pub fn is_print(c: char) -> Option<bool> {
    use crate::isprint::*;
    let r = c as u32;
    if r <= 0xFF {
        return Some(match r {
            0x20..=0x7E => true,
            0xA1..=0xFF => r != 0xAD,
            _ => false,
        });
    }
    if let Ok(rr) = u16::try_from(r) {
        let (i, _) = bsearch(IS_PRINT16, rr);
        let (lo, hi) = (IS_PRINT16.get(i & !1), IS_PRINT16.get(i | 1));
        match (lo, hi) {
            (Some(&lo), Some(&hi)) if lo <= rr && rr <= hi => {}
            _ => return Some(false),
        }
        return Some(!bsearch(IS_NOT_PRINT16, rr).1);
    }
    let (i, _) = bsearch(IS_PRINT32, r);
    let (lo, hi) = (IS_PRINT32.get(i & !1), IS_PRINT32.get(i | 1));
    match (lo, hi) {
        (Some(&lo), Some(&hi)) if lo <= r && r <= hi => {}
        _ => return Some(false),
    }
    if r >= 0x20000 {
        return Some(true);
    }
    let low = u16::try_from(r - 0x10000).ok()?;
    Some(!bsearch(IS_NOT_PRINT32, low).1)
}

/// `strconv.QuoteRune(r)`.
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

/// `strconv.Quote(s)` (invalid UTF-8 cannot occur in a Rust `str`).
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
        let (c, n) = crate::decode_rune(rest);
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
        assert_eq!(quote("日").as_deref(), Some("\"日\""));
        assert_eq!(
            quote("\u{feff}\u{200b}\u{1F600}\u{E0001}\u{10FFFF}").as_deref(),
            Some("\"\\ufeff\\u200b\u{1F600}\\U000e0001\\U0010ffff\"")
        );
        assert_eq!(quote_rune('\u{2028}').as_deref(), Some("'\\u2028'"));
        assert_eq!(quote_rune('€').as_deref(), Some("'€'"));
        assert_eq!(quote_char(b'x'), "'x'");
        assert_eq!(quote_char(b'\''), "'\\''");
        assert_eq!(quote_char(b'\n'), "'\\n'");
        assert_eq!(quote_char(0xff), "'ÿ'");
        assert_eq!(quote_char(0x80), "'\\u0080'");
        assert_eq!(quote_bytes(b"a\xffb").as_deref(), Some("\"a\\xffb\""));
    }
}
