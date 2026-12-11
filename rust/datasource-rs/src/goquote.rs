//! Go `strconv.Quote` (as used by `%q` and `%#v` on strings).

use crate::error::Result;

/// Go `strconv.Quote` over raw bytes (a Go string may hold invalid UTF-8: each invalid byte
/// is `\xNN`), with Go 1.27.3's `IsPrint` tables (`gojson::quote`). Never fails; the
/// `Result` is kept for the callers.
pub fn go_quote_bytes(s: &[u8]) -> Result<String> {
    Ok(gojson::quote::quote_bytes_str(s))
}

/// Go `strconv.Quote` of a (valid UTF-8) string, as other crates call it.
pub fn go_quote(s: &str) -> Result<String> {
    go_quote_bytes(s.as_bytes())
}

/// Go `strconv.Quote` of a Go string in the escaped form of [`crate::gobytes`] (its escapes
/// are Go's bytes: `"\xff"`). What this crate quotes (`%q`, `%#v`) is such a string.
pub fn go_quote_go(s: &str) -> Result<String> {
    go_quote_bytes(&crate::gobytes::unescape(s))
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
        assert_eq!(go_quote_go("a\u{10FFFF}").unwrap(), r#""a\xff""#);
        assert_eq!(go_quote("a\u{10FFFF}").unwrap(), r#""a\U0010ffff""#);
        // Go's IsPrint tables: printable runes stay, others are escaped (Go 1.27.3 output).
        assert_eq!(
            go_quote("日\u{200b}\u{e000}").unwrap(),
            "\"日\\u200b\\ue000\""
        );
    }
}
