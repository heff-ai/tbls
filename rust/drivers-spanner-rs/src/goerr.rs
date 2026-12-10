//! Go texts: `strconv.Quote`, `url.QueryEscape`, and `*spanner.Error`'s `Error()`.

use crate::grpc::{Code, code_string};
use crate::{Error, Result};

/// Go `strconv.Quote` over the bytes of a Go string.
///
/// Non-printable runes (Go 1.27.3's `strconv.IsPrint`) are escaped as `\u`/`\U`.
pub fn quote(s: &[u8]) -> Result<String> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut rest = s;
    while let Some(&b) = rest.first() {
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
            rest = rest.get(1..).unwrap_or_default();
            continue;
        }
        let n = match b {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 0,
        };
        let ch = rest
            .get(..n)
            .and_then(|c| std::str::from_utf8(c).ok())
            .and_then(|c| c.chars().next());
        match ch {
            None => {
                out.push_str(&format!("\\x{b:02x}"));
                rest = rest.get(1..).unwrap_or_default();
            }
            Some(c) => {
                if crate::isprint::is_print(c) {
                    out.push(c);
                } else {
                    let cp = c as u32;
                    if cp < 0x10000 {
                        out.push_str(&format!("\\u{cp:04x}"));
                    } else {
                        out.push_str(&format!("\\U{cp:08x}"));
                    }
                }
                rest = rest.get(n..).unwrap_or_default();
            }
        }
    }
    out.push('"');
    Ok(out)
}

/// Go `url.QueryEscape`.
pub fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A `*spanner.Error` as Go prints it.
#[derive(Debug, Clone, PartialEq)]
pub struct SpannerError {
    pub code: Code,
    pub desc: Vec<u8>,
    pub request_id: String,
}

impl SpannerError {
    pub fn new(code: Code, desc: impl Into<Vec<u8>>) -> Self {
        SpannerError {
            code,
            desc: desc.into(),
            request_id: String::new(),
        }
    }

    /// `(*Error).decorate`.
    pub fn decorate(mut self, info: &str) -> Self {
        let mut d = format!("{info}, ").into_bytes();
        d.extend_from_slice(&self.desc);
        self.desc = d;
        self
    }

    /// `(*Error).Error()`.
    pub fn text(&self) -> Result<String> {
        let mut s = format!(
            "spanner: code = {}, desc = {}",
            quote(code_string(self.code).as_bytes())?,
            quote(&self.desc)?
        );
        if !self.request_id.is_empty() {
            s.push_str(&format!(
                ", requestID = {}",
                quote(self.request_id.as_bytes())?
            ));
        }
        Ok(s)
    }

    pub fn into_error(self) -> Error {
        match self.text() {
            Ok(t) => Error::Go(t),
            Err(e) => e,
        }
    }
}

impl From<SpannerError> for Error {
    fn from(e: SpannerError) -> Error {
        e.into_error()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_matches_go() {
        assert_eq!(quote(b"a\"b\\c\n").unwrap_or_default(), r#""a\"b\\c\n""#);
        assert_eq!(quote(b"\xff\x01").unwrap_or_default(), r#""\xff\x01""#);
        assert_eq!(
            quote("é\u{85}".as_bytes()).unwrap_or_default(),
            "\"é\\u0085\""
        );
        assert_eq!(
            quote("日\u{2028}\u{1f600}\u{e0001}".as_bytes()).unwrap_or_default(),
            "\"日\\u2028😀\\U000e0001\""
        );
    }

    #[test]
    fn query_escape_matches_go() {
        assert_eq!(
            query_escape("projects/p/instances/i/databases/d b~"),
            "projects%2Fp%2Finstances%2Fi%2Fdatabases%2Fd+b~"
        );
    }
}
