//! Byte-for-byte reimplementation of how tbls evaluates `--when` conditions
//! with `github.com/expr-lang/expr` v1.17.8:
//!
//! ```go
//! expr.Compile(when, expr.Patch(&EnvPatcher{}), expr.AsBool(), expr.Env(whenEnv))
//! expr.Run(program, whenEnv)
//! ```
//!
//! Results are either a boolean, the exact Go error string, or
//! [`Outcome::Unsupported`] for constructs this port does not reproduce.

mod ast;
mod checker;
mod eval;
mod gofmt;
mod gomath;
mod lexer;
mod optimizer;
mod parser;
mod regex_go;
mod unicode;
mod unicode_tables;
mod value;

use std::collections::BTreeMap;

/// Result of evaluating a `--when` expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The expression evaluated to this boolean.
    Bool(bool),
    /// Go returned an error; this is exactly `err.Error()`.
    Error(String),
    /// The expression uses something this port does not reproduce exactly.
    Unsupported(String),
}

/// Port of `cmdutil.IsAllowedToExecute(when)` where `env` is the process
/// environment (`WhenEnv.Env`).
pub fn is_allowed_to_execute(when: &str, env: &BTreeMap<String, String>) -> Outcome {
    if when.is_empty() {
        return Outcome::Bool(true);
    }
    let mut tree = match parser::parse(when) {
        Err(parser::Unsup(u)) => return Outcome::Unsupported(u),
        Ok(Err(e)) => return Outcome::Error(bind(when, e.from, &e.message)),
        Ok(Ok(t)) => t,
    };
    ast::walk(&mut tree, &mut env_patch);
    match checker::check(&mut tree) {
        Err(parser::Unsup(u)) => return Outcome::Unsupported(u),
        Ok(checker::Checked::Err(e)) => return Outcome::Error(bind(when, e.from, &e.message)),
        Ok(checker::Checked::Plain(m)) => return Outcome::Error(m),
        Ok(checker::Checked::Ok) => {}
    }
    match optimizer::optimize(&mut tree) {
        Err(parser::Unsup(u)) => return Outcome::Unsupported(u),
        Ok(Err(e)) => return Outcome::Error(bind(when, e.from, &e.message)),
        Ok(Ok(())) => {}
    }
    match eval::run(&tree, env) {
        Ok(b) => Outcome::Bool(b),
        Err(eval::Fault::Panic { loc, msg }) => Outcome::Error(bind(when, loc, &msg)),
        Err(eval::Fault::Unsup(u)) => Outcome::Unsupported(u),
        Err(eval::Fault::ChainNil) => Outcome::Unsupported("optional chain outside chain".into()),
    }
}

/// `EnvPatcher`: `$NAME` (except `$env`) becomes `Env["NAME"]`.
fn env_patch(node: &mut ast::Node) {
    let ast::NodeKind::Ident(name) = &node.kind else {
        return;
    };
    if !name.starts_with('$') || name == "$env" {
        return;
    }
    let prop = name[1..].to_string();
    node.kind = ast::NodeKind::Member {
        node: Box::new(ast::Node::new(ast::NodeKind::Ident("Env".into()), 0)),
        prop: Box::new(ast::Node::new(ast::NodeKind::Str(prop), 0)),
        optional: false,
        method: false,
    };
}

/// `file.Error.Bind` followed by `Error()`.
fn bind(src: &str, from: usize, message: &str) -> String {
    let mut line = 1usize;
    let mut column = 0usize;
    let mut line_start = 0usize;
    for (rune_count, (i, r)) in src.char_indices().enumerate() {
        if rune_count == from {
            break;
        }
        if r == '\n' {
            line_start = i + 1;
            line += 1;
            column = 0;
        } else {
            column += 1;
        }
    }
    let rest = &src[line_start..];
    let line_end = match rest.find('\n') {
        Some(p) => line_start + p,
        None => src.len(),
    };
    if line_start == line_end {
        return message.to_string();
    }
    let text = src[line_start..line_end].replace('\t', " ");
    format!(
        "{message} ({line}:{})\n | {text}\n | {}^",
        column + 1,
        ".".repeat(column)
    )
}
