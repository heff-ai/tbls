//! What the ported templates share: Go `text/template` execution errors (exact message,
//! partial output written first) and the config switches every ER output reads.

use config_rs::Config;
use schema_rs::{Error, Result};
use std::io::Write;

/// A rendered template: the bytes Go writes, and the execution error Go returns after
/// writing them (Go's `Execute` writes straight to the writer, so a failing template
/// leaves its partial output behind).
pub(crate) struct Rendered {
    pub(crate) out: String,
    pub(crate) err: Option<Error>,
}

impl Rendered {
    pub(crate) fn ok(out: String) -> Self {
        Rendered { out, err: None }
    }

    /// Write the output, then return the template error if any. An `Unsupported` error
    /// writes nothing (the caller falls back to Go, which writes everything itself).
    pub(crate) fn emit(self, wr: &mut dyn Write) -> Result<()> {
        if let Some(e @ Error::Unsupported(_)) = self.err {
            return Err(e);
        }
        wr.write_all(self.out.as_bytes())
            .map_err(|e| Error::Unsupported(format!("write error: {e}")))?;
        match self.err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// Go `strconv.Quote` for the template names that can be reproduced with certainty:
/// ASCII, and non-ASCII letters and numbers (always printable for Go). Anything else is
/// `None` (Go's `unicode.IsPrint` tables are not reproduced).
fn go_quote(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_ascii() => {
                if (' '..='~').contains(&c) {
                    out.push(c);
                } else {
                    out.push_str(&format!("\\x{:02x}", u32::from(c)));
                }
            }
            c if c.is_alphabetic() || c.is_numeric() => out.push(c),
            _ => return None,
        }
    }
    out.push('"');
    Some(out)
}

/// The error Go's `text/template` returns when a builtin call fails:
/// `template: NAME:LINE:COL: executing "NAME" at <CONTEXT>: error calling FN: MSG`.
pub(crate) fn exec_error(name: &str, line: usize, col: usize, context: &str, msg: &str) -> Error {
    match go_quote(name) {
        Some(q) => Error::Go(format!(
            "template: {name}:{line}:{col}: executing {q} at <{context}>: {msg}"
        )),
        None => Error::Unsupported(format!(
            "template error message would quote the template name {name:?} with Go's unicode.IsPrint"
        )),
    }
}

/// The message of `index x 0` on an empty slice.
pub(crate) const INDEX_OUT_OF_RANGE: &str =
    "error calling index: reflect: slice index out of range";

/// `showComment` (`er.comment`) and `showDef` (`!er.hideDef`).
pub(crate) fn er_switches(c: &Config) -> (bool, bool) {
    (c.er.comment, !c.er.hide_def)
}

/// `*config.ER.Distance` (Go dereferences it; a nil pointer panics).
pub(crate) fn er_distance(c: &Config) -> Result<i64> {
    c.er.distance.ok_or_else(|| {
        Error::Unsupported("er.distance is nil (Go dereferences a nil *int and panics)".into())
    })
}

/// A user template from `templates:` in the config: not reproduced.
pub(crate) fn custom_template(kind: &str, path: &str) -> Result<()> {
    if path.is_empty() {
        return Ok(());
    }
    Err(Error::Unsupported(format!(
        "custom {kind} template ({path}) is not reproduced"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote() {
        assert_eq!(go_quote("x\"yé\u{1}").as_deref(), Some("\"x\\\"yé\\x01\""));
        assert_eq!(go_quote("v\tp").as_deref(), Some("\"v\\tp\""));
        assert_eq!(go_quote("a\u{7f}").as_deref(), Some("\"a\\x7f\""));
        assert_eq!(go_quote("a\u{2028}"), None);
    }
}
