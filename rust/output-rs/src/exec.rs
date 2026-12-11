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
    /// See [`crate::tmpl::Rendered::raw`].
    pub(crate) raw: bool,
}

impl Rendered {
    pub(crate) fn ok(out: String) -> Self {
        Rendered {
            out,
            err: None,
            raw: false,
        }
    }

    /// Write the output, then return the template error if any (a recorded Go crash,
    /// `Unsupported`, is returned after what Go wrote before it).
    pub(crate) fn emit(self, wr: &mut dyn Write) -> Result<()> {
        // Go's bytes (text that is not UTF-8 carried as escapes, `schema_rs::gostr`).
        // text/template returns the writer's error as it is (the callers write to memory).
        wr.write_all(&crate::tmpl::write_form(&self.out, self.raw))
            .map_err(|e| {
                Error::Go(gosys::errno::io_errno_text(&e).unwrap_or_else(|| e.to_string()))
            })?;
        match self.err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// The error Go's `text/template` returns when a builtin call fails:
/// `template: NAME:LINE:COL: executing "NAME" at <CONTEXT>: error calling FN: MSG`.
/// Go splices the location into its format string, so a `%` in the name is read as a verb
/// there; the port prints the name as written (both fail, exit 1; as crates/gotemplate does).
pub(crate) fn exec_error(name: &str, line: usize, col: usize, context: &str, msg: &str) -> Error {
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
        raw: r.raw,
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
        assert_eq!(
            exec_error("a%b", 1, 2, "c", "m"),
            Error::Go("template: a%b:1:2: executing \"a%b\" at <c>: m".into())
        );
    }
}
