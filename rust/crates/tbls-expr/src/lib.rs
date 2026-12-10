//! Byte-for-byte reimplementation of how tbls evaluates `--when` conditions
//! with `github.com/expr-lang/expr` v1.17.8:
//!
//! ```go
//! expr.Compile(when, expr.Patch(&EnvPatcher{}), expr.AsBool(), expr.Env(whenEnv))
//! expr.Run(program, whenEnv)
//! ```
//!
//! The whole language is reproduced: the parser, the two checker passes of
//! `PatchAndCheck`, every optimizer pass, the bytecode compiler and VM,
//! closures (`all`, `map`, `reduce`, ... with `#`, `#index`, `#acc`), every
//! builtin, the `time` values `now()`/`date()`/`duration()`/`timezone()`
//! return and their methods, `encoding/json`, and Go's RE2 for `matches`.
//!
//! Results are a boolean, the exact Go error string, or
//! [`Outcome::Unsupported`] where Go's own answer is not reproducible (it
//! prints memory addresses, depends on Go type-descriptor addresses or on
//! the CPU architecture, or crashes the process).

mod ast;
mod builtins;
mod checker;
mod compiler;
mod funcs;
mod gofmt;
mod gojson;
mod gomath;
mod gosort;
pub mod gotime;
mod lexer;
mod methods;
mod nature;
mod optimizer;
mod parser;
mod regex_go;
mod regex_tables;
mod types;
mod unicode;
mod unicode_tables;
mod value;
mod vm;

use std::collections::BTreeMap;
use std::sync::Arc;

pub use gotime::{Clock, ClockReading};

/// Result of evaluating a `--when` expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The expression evaluated to this boolean.
    Bool(bool),
    /// Go returned an error; this is exactly `err.Error()`.
    Error(String),
    /// Go's own result is not reproducible (see the crate documentation).
    Unsupported(String),
}

/// Evaluation settings; the defaults are what the `tbls` process uses.
#[derive(Clone, Default)]
pub struct Options {
    /// Replaces the real clock behind `now()` (tests).
    pub clock: Option<Clock>,
    /// `time.Local`, as Go would load it for this `TZ` value (`Some(None)`:
    /// TZ unset). `None`: the process environment, like Go at start-up.
    pub tz: Option<Option<String>>,
}

/// Port of `cmdutil.IsAllowedToExecute(when)` where `env` is the process
/// environment (`WhenEnv.Env`).
pub fn is_allowed_to_execute(when: &str, env: &BTreeMap<String, String>) -> Outcome {
    is_allowed_to_execute_with(when, env, &Options::default())
}

/// [`is_allowed_to_execute`] with explicit [`Options`].
pub fn is_allowed_to_execute_with(
    when: &str,
    env: &BTreeMap<String, String>,
    opts: &Options,
) -> Outcome {
    if when.is_empty() {
        return Outcome::Bool(true);
    }
    let local = match &opts.tz {
        None => gotime::process_local(),
        Some(tz) => Arc::new(gotime::local_for_tz(tz.as_deref())),
    };
    let clock = opts.clock;
    // The pipeline recurses over the syntax tree (up to 10000 nodes deep, as
    // in Go), so it runs on a thread with a generous stack.
    std::thread::scope(|scope| {
        let local2 = local.clone();
        let worker = std::thread::Builder::new()
            .name("tbls-expr".into())
            .stack_size(STACK_SIZE)
            .spawn_scoped(scope, move || {
                gotime::set_context(local2, clock);
                evaluate(when, env)
            });
        match worker {
            Ok(handle) => handle
                .join()
                .unwrap_or_else(|_| Outcome::Unsupported("internal error".into())),
            // Short inputs cannot nest deeply; evaluate them in place.
            Err(_) if when.len() <= INLINE_MAX_LEN => {
                gotime::set_context(local, clock);
                evaluate(when, env)
            }
            Err(e) => Outcome::Unsupported(format!("cannot start evaluation thread: {e}")),
        }
    })
}

/// Inputs this short are evaluated on the caller's stack if no thread can
/// be started.
const INLINE_MAX_LEN: usize = 256;

/// Stack for the evaluation thread (reserved lazily by the OS).
const STACK_SIZE: usize = 256 * 1024 * 1024;

fn evaluate(when: &str, env: &BTreeMap<String, String>) -> Outcome {
    let mut tree = match parser::parse(when) {
        Err(parser::Unsup(u)) => return Outcome::Unsupported(u),
        Ok(Err(e)) => return Outcome::Error(bind(when, e.from, &e.message)),
        Ok(Ok(t)) => t,
    };
    // PatchAndCheck: a check pass before the patcher runs (its natures stay
    // on the tree), the EnvPatcher, then the real check.
    if let Err(parser::Unsup(u)) = checker::check(&mut tree, false) {
        return Outcome::Unsupported(u);
    }
    ast::walk(&mut tree, &mut env_patch);
    match checker::check(&mut tree, true) {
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
    let program = match compiler::compile(&tree) {
        Ok(p) => p,
        Err(parser::Unsup(u)) => return Outcome::Unsupported(u),
    };
    match vm::run(&program, env) {
        Ok(b) => Outcome::Bool(b),
        Err(vm::Fault::Panic { loc, msg }) => Outcome::Error(bind(when, loc, &msg)),
        Err(vm::Fault::Unsup(u)) => Outcome::Unsupported(u),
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
    let prop = name.as_bytes()[1..].to_vec();
    node.kind = ast::NodeKind::Member {
        node: Box::new(ast::Node::new(ast::NodeKind::Ident("Env".into()), 0)),
        prop: Box::new(ast::Node::new(ast::NodeKind::Str(prop), 0)),
        optional: false,
        method: false,
    };
    node.nat = nature::Nature::unknown();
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
