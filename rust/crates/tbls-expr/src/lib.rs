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
mod gobytes;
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
    /// Go returned an error; this is exactly `err.Error()` (bytes that are not UTF-8 are
    /// replaced by U+FFFD here; [`is_allowed_to_execute_bytes`] gives Go's exact bytes).
    Error(String),
    /// Never produced (kept so callers' matches compile): expr-lang recovers every panic of
    /// an evaluation into an error, so `cmdutil.IsAllowedToExecute` never crashes the Go
    /// process; this port's own invariants are internal errors ([`Outcome::Error`]).
    Unsupported(String),
}

/// Result of [`is_allowed_to_execute_bytes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BytesOutcome {
    /// The expression evaluated to this boolean.
    Bool(bool),
    /// Go returned an error: exactly the bytes of `err.Error()`.
    Error(Vec<u8>),
    /// Never produced (see [`Outcome::Unsupported`]).
    Crash(String),
}

/// Prefix of a stop reason that is a Go error text (an `error` Go returns where this port
/// stops a stage early).
const GO_ERROR: &str = "\u{0}go-error:";

/// A stop reason carrying Go's error text `msg`.
pub(crate) fn go_error(msg: &str) -> String {
    format!("{GO_ERROR}{msg}")
}

/// What replaces the goroutine stack Go appends to a recovered compiler panic
/// (`fmt.Errorf("%v\n%s", r, debug.Stack())`): Go's text holds addresses and build paths,
/// so a fixed placeholder is printed (class G of the decline inventory).
pub(crate) const STACK_PLACEHOLDER: &str =
    "goroutine 1 [running]:\n\t(goroutine stack trace not reproduced)\n";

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
    let env: BTreeMap<String, String> = env
        .iter()
        .map(|(k, v)| (gobytes::esc(k.as_bytes()), gobytes::esc(v.as_bytes())))
        .collect();
    match run(&gobytes::esc(when.as_bytes()), &env, opts) {
        BytesOutcome::Bool(b) => Outcome::Bool(b),
        BytesOutcome::Error(e) => Outcome::Error(String::from_utf8_lossy(&e).into_owned()),
        BytesOutcome::Crash(r) => Outcome::Unsupported(r),
    }
}

/// [`is_allowed_to_execute_with`] on Go's bytes: the expression and the environment may hold
/// bytes that are not UTF-8 (Unix argv and environment values are bytes in Go), and the
/// error is Go's exact bytes (it can hold such bytes, e.g. from a `"\xff"` literal).
pub fn is_allowed_to_execute_bytes(
    when: &[u8],
    env: &BTreeMap<Vec<u8>, Vec<u8>>,
    opts: &Options,
) -> BytesOutcome {
    let env: BTreeMap<String, String> = env
        .iter()
        .map(|(k, v)| (gobytes::esc(k), gobytes::esc(v)))
        .collect();
    run(&gobytes::esc(when), &env, opts)
}

/// `when` and `env` carry invalid bytes as [`gobytes`] escapes.
fn run(when: &str, env: &BTreeMap<String, String>, opts: &Options) -> BytesOutcome {
    match run_text(when, env, opts) {
        Outcome::Bool(b) => BytesOutcome::Bool(b),
        Outcome::Error(e) => BytesOutcome::Error(gobytes::unesc(&e)),
        Outcome::Unsupported(r) => BytesOutcome::Crash(r),
    }
}

/// The evaluation; `Outcome::Error` texts carry [`gobytes`] escapes here.
fn run_text(when: &str, env: &BTreeMap<String, String>, opts: &Options) -> Outcome {
    if when.is_empty() {
        return Outcome::Bool(true);
    }
    let local = match &opts.tz {
        None => gotime::process_local(),
        Some(tz) => Arc::new(gotime::local_for_tz(tz.as_deref())),
    };
    let clock = opts.clock;
    // The pipeline recurses over the syntax tree (at most 10000 nodes, as in Go) and the
    // parser over parentheses, which nest without a limit (Go has none either): the stack
    // grows with the input length. The memory is reserved lazily by the OS.
    let stack = STACK_SIZE.saturating_add(when.len().saturating_mul(STACK_PER_BYTE));
    std::thread::scope(|scope| {
        for size in [stack, STACK_SIZE, 32 << 20] {
            let local2 = local.clone();
            let worker = std::thread::Builder::new()
                .name("tbls-expr".into())
                .stack_size(size)
                .spawn_scoped(scope, move || {
                    gotime::set_context(local2, clock);
                    evaluate(when, env)
                });
            if let Ok(handle) = worker {
                return handle
                    .join()
                    .unwrap_or_else(|_| internal("the evaluation thread stopped"));
            }
        }
        // No thread could be started (Go needs none): evaluate on the caller's stack.
        gotime::set_context(local, clock);
        evaluate(when, env)
    })
}

/// Stack for the evaluation thread (reserved lazily by the OS).
const STACK_SIZE: usize = 256 * 1024 * 1024;

/// Extra stack per input byte (a `(` nests the parser one level deeper).
const STACK_PER_BYTE: usize = 4096;

/// An internal invariant of this port failed (a bug, never a Go behaviour): a plain error
/// with exit code 1, never a fallback.
fn internal(what: &str) -> Outcome {
    Outcome::Error(format!("tbls-expr: internal error: {what}"))
}

/// The outcome of a stage that stopped early: a Go error text, or an internal error.
fn stop(reason: String) -> Outcome {
    if let Some(e) = reason.strip_prefix(GO_ERROR) {
        return Outcome::Error(e.to_string());
    }
    internal(reason.strip_prefix("internal: ").unwrap_or(&reason))
}

fn evaluate(when: &str, env: &BTreeMap<String, String>) -> Outcome {
    let mut tree = match parser::parse(when) {
        Err(parser::Unsup(u)) => return stop(u),
        Ok(Err(e)) => return Outcome::Error(bind(when, e.from, &e.message)),
        Ok(Ok(t)) => t,
    };
    // PatchAndCheck: a check pass before the patcher runs (its natures stay
    // on the tree), the EnvPatcher, then the real check.
    if let Err(parser::Unsup(u)) = checker::check(&mut tree, false) {
        return stop(u);
    }
    ast::walk(&mut tree, &mut env_patch);
    match checker::check(&mut tree, true) {
        Err(parser::Unsup(u)) => return stop(u),
        Ok(checker::Checked::Err(e)) => return Outcome::Error(bind(when, e.from, &e.message)),
        Ok(checker::Checked::Plain(m)) => return Outcome::Error(m),
        Ok(checker::Checked::Ok) => {}
    }
    match optimizer::optimize(&mut tree) {
        Err(parser::Unsup(u)) => return stop(u),
        Ok(Err(e)) => return Outcome::Error(bind(when, e.from, &e.message)),
        Ok(Ok(())) => {}
    }
    let program = match compiler::compile(&tree) {
        Ok(p) => p,
        Err(parser::Unsup(u)) => return stop(u),
    };
    match vm::run(&program, env) {
        Ok(b) => Outcome::Bool(b),
        Err(vm::Fault::Panic { loc, msg }) => Outcome::Error(bind(when, loc, &msg)),
        Err(vm::Fault::Unsup(u)) => stop(u),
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
    // `src` carries invalid bytes as gobytes escapes; runes are counted as Go counts them.
    let mut line = 1usize;
    let mut column = 0usize;
    let mut line_start = 0usize;
    let mut rune_count = 0usize;
    let mut i = 0usize;
    while let Some((r, n)) = gobytes::rune_at(src, i) {
        if rune_count == from {
            break;
        }
        if r == '\n' {
            line_start = i + n;
            line += 1;
            column = 0;
        } else {
            column += 1;
        }
        rune_count += 1;
        i += n;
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

#[cfg(test)]
mod invariant_tests {
    use super::*;

    /// FIN (wave 11): every internal-invariant stop of the parser, checker, optimizer,
    /// compiler and VM (`Unsup("internal: ...")`, `unsup(...)`) is a plain error with exit
    /// code 1 (`Outcome::Error`), never `Outcome::Unsupported` (which would mean a fallback).
    #[test]
    fn internal_stops_are_plain_errors() {
        assert_eq!(
            stop("internal: unknown binary operator".into()),
            Outcome::Error("tbls-expr: internal error: unknown binary operator".into())
        );
        assert_eq!(
            stop("bad constant index".into()),
            Outcome::Error("tbls-expr: internal error: bad constant index".into())
        );
        assert_eq!(stop(go_error("boom")), Outcome::Error("boom".into()));
    }
}
