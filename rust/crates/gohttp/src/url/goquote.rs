//! Go `strconv.Quote` (as used by `%q` and `%#v` on strings).

#![cfg_attr(test, allow(clippy::unwrap_used))]

use crate::Result;

/// Go `strconv.Quote` over raw bytes (a Go string may hold invalid UTF-8), with Go's
/// printability tables (`gojson::quote`); always `Ok`.
pub fn go_quote_bytes(s: &[u8]) -> Result<String> {
    Ok(gojson::quote::quote_bytes_str(s))
}

/// Go `strconv.Quote` of a (valid UTF-8) string.
pub fn go_quote(s: &str) -> Result<String> {
    go_quote_bytes(s.as_bytes())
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
        assert_eq!(go_quote("日").unwrap(), "\"日\"");
        assert_eq!(go_quote("\u{200b}").unwrap(), r#""\u200b""#);
    }
}
