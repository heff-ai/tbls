//! `json.Indent(dst, body, "", "  ")` as Go 1.27's encoding/json (on json/v2's
//! `jsontext.AppendFormat` with raw strings preserved) formats a response body.

/// The indented body, or `None` when Go's `json.Indent` fails (the caller prints the body as
/// it is). Bytes that are not UTF-8 inside strings are kept as replacement characters.
pub(crate) fn indent(src: &[u8]) -> Option<String> {
    if gojson::check_valid(src).is_err() {
        return None;
    }
    let owned = String::from_utf8_lossy(src).into_owned();
    let text = owned.as_str();
    let mut out = String::with_capacity(src.len() * 2);
    let mut depth = 0usize;
    let mut need_indent = false;
    let mut in_str = false;
    let mut esc = false;
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    };
    let body = text.trim_start_matches([' ', '\t', '\n', '\r']);
    let trimmed = body.trim_end_matches([' ', '\t', '\n', '\r']);
    let trailing = &body[trimmed.len()..];
    for c in trimmed.chars() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if matches!(c, ' ' | '\t' | '\n' | '\r') {
            continue;
        }
        if need_indent && c != '}' && c != ']' {
            need_indent = false;
            depth += 1;
            newline(&mut out, depth);
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '{' | '[' => {
                need_indent = true;
                out.push(c);
            }
            ',' => {
                out.push(c);
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            '}' | ']' => {
                if need_indent {
                    need_indent = false;
                } else {
                    depth = depth.saturating_sub(1);
                    newline(&mut out, depth);
                }
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out.push_str(trailing);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indents_like_go() {
        let got = indent(br#"{"a":[1,{"b":"x y"}],"c":{},"d":[] }"#).unwrap_or_default();
        assert_eq!(
            got,
            "{\n  \"a\": [\n    1,\n    {\n      \"b\": \"x y\"\n    }\n  ],\n  \"c\": {},\n  \"d\": []\n}"
        );
        assert_eq!(indent(b"[1]\n").as_deref(), Some("[\n  1\n]\n"));
        assert_eq!(indent(b"not json"), None);
    }
}
