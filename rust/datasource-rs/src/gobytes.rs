//! Go strings that are not UTF-8 inside this crate's Rust `String`s (ADR-018, the convention
//! of `config_rs::argbytes` and `schema_rs::gostr`).
//!
//! Each byte Go's `utf8.DecodeRune` rejects is one character U+10FF00 + byte
//! (U+10FF80..=U+10FFFF); a real character of that range is carried byte by byte (four
//! escapes), so the mapping is lossless and collision-free. The front door hands this crate
//! DSNs in that form when an argument or environment value is not UTF-8, and
//! [`crate::neturl`]'s percent-decoding produces it when `%XX` escapes decode to bytes that
//! are not UTF-8 (`postgres://h/db?application_name=%FF`): Go keeps the raw bytes there.
//! Escaping (`url.QueryEscape`, `Values.Encode`, `URL.String`) and quoting (`%q`, `%#v`)
//! work on [`unescape`]'s bytes, so they give Go's text (`%FF`, `"\xff"`).

/// The first escape character: U+10FF00 + byte, for bytes 0x80..=0xFF.
const BASE: u32 = 0x10FF00;

/// Whether `c` is one of the escape characters.
pub fn is_escape(c: char) -> bool {
    (BASE + 0x80..=BASE + 0xFF).contains(&u32::from(c))
}

/// Whether `s` holds an escape character.
pub fn has_escapes(s: &str) -> bool {
    s.chars().any(is_escape)
}

/// Go's bytes of an escaped text.
pub fn unescape(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        if is_escape(c) {
            out.push(u8::try_from(u32::from(c) - BASE).unwrap_or(0));
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

/// The escaped text of Go string `b`: valid UTF-8 without characters of the escape range is
/// returned as it is.
pub fn escape(b: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(b)
        && !has_escapes(s)
    {
        return s.to_string();
    }
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while let Some(rest) = b.get(i..).filter(|r| !r.is_empty()) {
        let (c, w) = gojson::decode_rune(rest);
        let w = w.max(1);
        let invalid = c == '\u{FFFD}' && w == 1;
        if invalid || is_escape(c) {
            for &x in rest.get(..w).unwrap_or_default() {
                push_escape(&mut out, x);
            }
        } else {
            out.push(c);
        }
        i += w;
    }
    out
}

fn push_escape(out: &mut String, b: u8) {
    if let Some(c) = char::from_u32(BASE + u32::from(b)) {
        out.push(c);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for b in [
            &b"plain"[..],
            b"a\xffb",
            b"\xe9t\xc3\xa9",
            b"\xf0\x9f",
            "\u{10FFFF}x".as_bytes(),
            b"\xed\xa0\x80",
        ] {
            assert_eq!(unescape(&escape(b)), b, "{b:?}");
        }
        assert_eq!(escape(b"caf\xc3\xa9"), "café");
        assert_eq!(escape(b"a\xffb"), "a\u{10FFFF}b");
        // A real U+10FFFF is carried as its four bytes.
        assert_eq!(escape("\u{10FFFF}".as_bytes()).chars().count(), 4);
        // A replacement character in the input is a real one.
        assert_eq!(escape("\u{FFFD}".as_bytes()), "\u{FFFD}");
    }
}
