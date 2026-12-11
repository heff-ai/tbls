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
        // Go's bytes (text that is not UTF-8 carried as escapes, `schema_rs::gostr`).
        wr.write_all(&schema_rs::gostr::go_bytes(&self.out))
            .map_err(|e| Error::Unsupported(format!("write error: {e}")))?;
        match self.err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// The error Go's `text/template` returns when a builtin call fails:
/// `template: NAME:LINE:COL: executing "NAME" at <CONTEXT>: error calling FN: MSG`.
/// A name holding `%` is not reproduced (Go uses the location as a format string).
pub(crate) fn exec_error(name: &str, line: usize, col: usize, context: &str, msg: &str) -> Error {
    if name.contains('%') {
        return Error::Unsupported(format!(
            "template error message for a template name holding '%' ({name:?})"
        ));
    }
    let q = gotemplate::fmt::quote(name);
    Error::Go(format!(
        "template: {name}:{line}:{col}: executing {q} at <{context}>: {msg}"
    ))
}

/// The message of `index x 0` on an empty slice.
pub(crate) const INDEX_OUT_OF_RANGE: &str =
    "error calling index: reflect: slice index out of range";

/// `showComment` (`er.comment`) and `showDef` (`!er.hideDef`).
pub(crate) fn er_switches(c: &Config) -> (bool, bool) {
    (c.er.comment, !c.er.hide_def)
}

/// `*config.ER.Distance` (Go dereferences it; a nil pointer panics, ADR-024). `Config.Load`
/// always sets it, so the nil case is a guard for configs that were never loaded.
pub(crate) fn er_distance(c: &Config) -> Result<i64> {
    c.er.distance
        .ok_or_else(|| Error::Unsupported(godiag::crash::nil_dereference()))
}

/// The text of the user template at `path` (`templates:` in the config), if one is set:
/// Go `os.ReadFile(path)`, relative paths against `cwd` (the process's when `None`).
pub(crate) fn user_template(path: &str, cwd: Option<&std::path::Path>) -> Result<Option<String>> {
    if path.is_empty() {
        return Ok(None);
    }
    crate::tmpl::read_template(path, cwd).map(Some)
}

/// Execute a user template named `name` over `data` with `output.Funcs(&MergedDict)`.
pub(crate) fn run_user<'a>(
    name: &str,
    text: &str,
    c: &'a Config,
    data: gotemplate::value::Val<'a>,
) -> Result<Rendered> {
    let r = crate::tmpl::execute(name, text, &c.merged_dict, data)?;
    Ok(Rendered {
        out: r.out,
        err: r.err,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_names() {
        let e = exec_error("x\"yé\u{1}\u{2028}", 1, 2, "c", "m");
        assert_eq!(
            e,
            Error::Go(
                "template: x\"yé\u{1}\u{2028}:1:2: executing \"x\\\"yé\\x01\\u2028\" at <c>: m"
                    .into()
            )
        );
        assert!(exec_error("a%b", 1, 2, "c", "m").is_unsupported());
    }
}
