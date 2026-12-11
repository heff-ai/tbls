//! Port of `output.Funcs` (the template functions of `output/output.go`) and of the
//! `text/template` builtins the embedded templates call (`html`).
//!
//! Every function takes and returns what the Go function does; the dictionary-bound
//! `lookup` takes the dictionary explicitly.

use schema_rs::{Cardinality, Dict, Labels};

/// Go `strings.NewReplacer("\r\n", to, "\n", to, "\r", to).Replace(text)`: every line
/// break (CRLF counted once) becomes `to`.
fn replace_newlines(text: &str, to: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(['\r', '\n']) {
        out.push_str(&rest[..i]);
        out.push_str(to);
        let skip = if rest[i..].starts_with("\r\n") { 2 } else { 1 };
        rest = &rest[i + skip..];
    }
    out.push_str(rest);
    out
}

/// `nl2br`.
pub fn nl2br(text: &str) -> String {
    replace_newlines(text, "<br />")
}

/// `nl2br_slash` (same as `nl2br`).
pub fn nl2br_slash(text: &str) -> String {
    replace_newlines(text, "<br />")
}

/// `nl2mdnl`.
pub fn nl2mdnl(text: &str) -> String {
    replace_newlines(text, "  \n")
}

/// `nl2space`.
pub fn nl2space(text: &str) -> String {
    replace_newlines(text, " ")
}

/// `escape_nl`: line breaks become the two characters `\n`.
pub fn escape_nl(text: &str) -> String {
    replace_newlines(text, "\\n")
}

/// `escape_double_quote`.
pub fn escape_double_quote(text: &str) -> String {
    text.replace('"', "#quot;")
}

/// `show_only_first_paragraph` (Go `output.ShowOnlyFirstParagraph`).
pub fn show_only_first_paragraph(text: &str) -> String {
    for sep in ["\r\n\r\n", "\r\r"] {
        if let Some(i) = text.find(sep) {
            return text[..i].to_string();
        }
    }
    match text.find("\n\n") {
        Some(i) => text[..i].to_string(),
        None => text.to_string(),
    }
}

/// `lookup` (bound to `config.MergedDict` in Go).
pub fn lookup(d: &Dict, text: &str) -> String {
    d.lookup(text).to_string()
}

/// `label_join` (Go `output.LabelJoin`).
pub fn label_join(labels: &Labels) -> String {
    if labels.is_empty() {
        return String::new();
    }
    let names: Vec<&str> = labels.iter().map(|l| l.name.as_str()).collect();
    format!("`{}`", names.join("` `"))
}

/// `escape`: `gitlab.com/golang-commonmark/mdurl.Encode`, over Go's bytes (text that is not
/// UTF-8 carried as escapes, `schema_rs::gostr`): a rune of 0x80 or more, valid or not
/// (`utf8.RuneError` of width 1), has each of its bytes percent-encoded.
pub fn escape(rawurl: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    const KEEP: &[u8] =
        b"!#$&'()*+,-./0123456789:;=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~";
    let b = schema_rs::gostr::go_bytes(rawurl);
    let b: &[u8] = &b;
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c >= 0x80 {
            out.push(b'%');
            out.push(HEX[usize::from(c >> 4)]);
            out.push(HEX[usize::from(c & 0xf)]);
            i += 1;
            continue;
        }
        if c == b'%' {
            if i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
                out.push(b'%');
                out.push(b[i + 1].to_ascii_uppercase());
                out.push(b[i + 2].to_ascii_uppercase());
                i += 3;
            } else {
                out.extend_from_slice(b"%25");
                i += 1;
            }
            continue;
        }
        if KEEP.contains(&c) {
            out.push(c);
        } else {
            out.push(b'%');
            out.push(HEX[usize::from(c >> 4)]);
            out.push(HEX[usize::from(c & 0xf)]);
        }
        i += 1;
    }
    // Every byte of 0x80 or more was percent-encoded: the result is ASCII.
    String::from_utf8_lossy(&out).into_owned()
}

/// `escape_mermaid`: every rune outside `[a-zA-Z0-9_\-]` becomes `_` (Go's `regexp` reads
/// each byte that is not UTF-8 as one rune).
pub fn escape_mermaid(text: &str) -> String {
    schema_rs::gostr::go_runes(text)
        .into_iter()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// `lcardi`.
pub fn lcardi(c: Cardinality) -> &'static str {
    match c {
        Cardinality::ZeroOrOne => "|o",
        Cardinality::ExactlyOne => "||",
        Cardinality::ZeroOrMore => "}o",
        Cardinality::OneOrMore => "}|",
        Cardinality::Unknown => "}",
    }
}

/// `rcardi`.
pub fn rcardi(c: Cardinality) -> &'static str {
    match c {
        Cardinality::ZeroOrOne => "o|",
        Cardinality::ExactlyOne => "||",
        Cardinality::ZeroOrMore => "o{",
        Cardinality::OneOrMore => "|{",
        Cardinality::Unknown => "",
    }
}

/// The `text/template` builtin `html` on a string (Go `template.HTMLEscapeString`).
pub fn html(s: &str) -> String {
    if !s.contains(['\'', '"', '&', '<', '>', '\0']) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '\0' => out.push('\u{FFFD}'),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newlines() {
        assert_eq!(
            nl2br("a\r\nb\nc\rd\n\re"),
            "a<br />b<br />c<br />d<br /><br />e"
        );
        assert_eq!(escape_nl("a\r\n"), "a\\n");
        assert_eq!(nl2mdnl("a\nb"), "a  \nb");
        assert_eq!(nl2space("a\r\r\nb"), "a  b");
    }

    #[test]
    fn first_paragraph() {
        assert_eq!(show_only_first_paragraph("a\n\nb\r\rc"), "a\n\nb");
        assert_eq!(show_only_first_paragraph("a\n\nb"), "a");
        assert_eq!(show_only_first_paragraph("ab"), "ab");
        assert_eq!(show_only_first_paragraph("a\r\n\r\nb\n\nc"), "a");
    }

    #[test]
    fn mdurl_encode() {
        assert_eq!(escape("a b%41%4g%"), "a%20b%41%254g%25");
        assert_eq!(escape("%4a"), "%4A");
        assert_eq!(escape("é\""), "%C3%A9%22");
    }

    #[test]
    fn html_escape() {
        assert_eq!(
            html("<a href='x'>&\"\0"),
            "&lt;a href=&#39;x&#39;&gt;&amp;&#34;\u{FFFD}"
        );
    }
}
