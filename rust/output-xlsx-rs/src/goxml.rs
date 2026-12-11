//! The two text escapers the workbook parts go through: Go `encoding/xml` (`escapeText`,
//! `EscapeString`) for everything excl encodes with `xml.Encoder`, and excl's own byte-level
//! `escapeText` for shared strings.

/// Go `xml.isInCharacterRange`.
fn in_character_range(r: char) -> bool {
    let r = u32::from(r);
    r == 0x09
        || r == 0x0A
        || r == 0x0D
        || (0x20..=0xD7FF).contains(&r)
        || (0xE000..=0xFFFD).contains(&r)
        || (0x10000..=0x10FFFF).contains(&r)
}

/// Go `encoding/xml` `escapeText(w, s, escapeNewline)`: `EncodeToken(CharData)` passes
/// `false` (a line feed stays literal), attribute values (`EscapeString`) escape it.
/// Characters outside the XML character range become U+FFFD, and so does each byte that is
/// not UTF-8 (text carried as escapes inside a `schema_rs::gostr::Scope`, ADR-018).
pub fn escape(out: &mut String, s: &str, escape_newline: bool) {
    if schema_rs::gostr::active() && schema_rs::gostr::has_escapes(s) {
        // ADR-018: Go's bytes; each byte that is not UTF-8 is U+FFFD, and a real character
        // of the escape range stays escaped (its bytes are written back later).
        for ch in schema_rs::gostr::go_runes(s) {
            if schema_rs::gostr::is_escape(ch) {
                let mut b = [0u8; 4];
                out.push_str(&schema_rs::gostr::from_go_bytes(
                    ch.encode_utf8(&mut b).as_bytes(),
                ));
            } else {
                escape_char(out, ch, escape_newline);
            }
        }
        return;
    }
    for ch in s.chars() {
        escape_char(out, ch, escape_newline);
    }
}

fn escape_char(out: &mut String, ch: char, escape_newline: bool) {
    match ch {
        '"' => out.push_str("&#34;"),
        '\'' => out.push_str("&#39;"),
        '&' => out.push_str("&amp;"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        '\t' => out.push_str("&#x9;"),
        '\n' if escape_newline => out.push_str("&#xA;"),
        '\r' => out.push_str("&#xD;"),
        c if !in_character_range(c) => out.push('\u{FFFD}'),
        c => out.push(c),
    }
}

/// Character data written with `EncodeToken(xml.CharData)`.
pub fn char_data(out: &mut String, s: &str) {
    escape(out, s, false);
}

/// An attribute value.
pub fn attr(out: &mut String, s: &str) {
    escape(out, s, true);
}

/// excl `shared_strings.go` `escapeText`: byte-level, no character-range check (control
/// characters are written as they are, which Excel rejects: kept as in Go).
pub fn excl_escape(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        let mut s = String::new();
        char_data(&mut s, "a\"'&<>\t\n\r\u{1}\u{FFFE}é");
        assert_eq!(s, "a&#34;&#39;&amp;&lt;&gt;&#x9;\n&#xD;\u{FFFD}\u{FFFD}é");
        let mut s = String::new();
        attr(&mut s, "a\nb");
        assert_eq!(s, "a&#xA;b");
        let mut s = String::new();
        excl_escape(&mut s, "\u{1}\n");
        assert_eq!(s, "\u{1}&#xA;");
    }
}
