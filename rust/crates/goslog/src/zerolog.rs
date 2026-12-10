//! `github.com/rs/zerolog` v1.35.1 JSON lines as `zerolog.New(w).With().Timestamp()` writes
//! them: `{"level":"..","time":"<RFC 3339, local>","message":".."}`, strings escaped by
//! zerolog's own encoder (`internal/json/string.go`: `"` `\\` `\b` `\f` `\n` `\r` `\t`, other
//! bytes below 0x20 and DEL as `\u00xx`, invalid UTF-8 as the six characters `�`, no
//! HTML escaping).

/// zerolog's `AppendString` (without the quotes) of the bytes of a Go string.
pub fn escape_into(out: &mut String, s: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0;
    while i < s.len() {
        let b = s.get(i).copied().unwrap_or(0);
        if b >= 0x80 {
            let (c, n) = gojson::decode_rune(s.get(i..).unwrap_or_default());
            if c == '\u{fffd}' && n == 1 {
                out.push_str("\\ufffd");
            } else {
                out.push(c);
            }
            i += n.max(1);
            continue;
        }
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0..=0x1f | 0x7f => {
                out.push_str("\\u00");
                out.push(char::from(*HEX.get(usize::from(b >> 4)).unwrap_or(&b'0')));
                out.push(char::from(*HEX.get(usize::from(b & 15)).unwrap_or(&b'0')));
            }
            _ => out.push(char::from(b)),
        }
        i += 1;
    }
}

/// One line: level name, time (already formatted), message bytes.
pub fn line(level: &str, time: &str, msg: &[u8]) -> String {
    let mut out = String::from("{\"level\":\"");
    escape_into(&mut out, level.as_bytes());
    out.push_str("\",\"time\":\"");
    escape_into(&mut out, time.as_bytes());
    out.push_str("\",\"message\":\"");
    escape_into(&mut out, msg);
    out.push_str("\"}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        let mut s = String::new();
        escape_into(&mut s, b"a\"\\\x08\x0c\n\r\t\x01\x7f<>&\xff\xc3\xa9");
        assert_eq!(s, "a\\\"\\\\\\b\\f\\n\\r\\t\\u0001\\u007f<>&\\ufffdé");
        assert_eq!(
            line("info", "T", b"setting log level to info"),
            "{\"level\":\"info\",\"time\":\"T\",\"message\":\"setting log level to info\"}\n"
        );
    }
}
