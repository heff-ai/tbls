//! Pure-Rust port of Go 1.27.3 `text/template` and `text/template/parse`.
//!
//! Templates are parsed exactly as Go parses them (lexer with trim markers and comments,
//! `define`/`block`/`template`, `if`/`else if`/`with`/`else with`/`range` with
//! `break`/`continue`, pipelines, variables) and executed over typed values
//! ([`value::Val`], a model of `reflect.Value`) with Go's semantics: field, method and map
//! access, the builtins (`and`, `or`, `not`, `len`, `index`, `slice`, `call`, `print`,
//! `printf`, `println`, `html`, `js`, `urlquery`, `eq`, `ne`, `lt`, `le`, `gt`, `ge`),
//! printing through a port of `fmt`, and the `missingkey` option. Parse and execution
//! errors carry Go's exact texts; output written before an execution error is returned
//! with it, as Go leaves it in the writer.
//!
//! What is not reproduced returns [`Error::Unsupported`] (see the README for the list).

pub mod escape;
mod exec;
pub mod fmt;
mod funcs;
pub mod gobytes;
mod lex;
pub mod node;
pub mod parse;
mod strconv;
mod unicode;
mod unicode_tables;
pub mod value;

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use value::{FuncSig, V};

/// An error from parsing or executing a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Go's error text.
    Go(String),
    /// A Go crash recorded with `godiag::crash` (a goroutine stack past 1 GB), or the
    /// caller's data that cannot produce a value (`CallErr::Unsupported`, passed on); the
    /// engine itself never declines.
    Unsupported(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Go(m) => f.write_str(m),
            Error::Unsupported(r) => write!(f, "unsupported: {r}"),
        }
    }
}

impl std::error::Error for Error {}

/// A function in a `FuncMap`.
#[derive(Clone)]
pub struct Func<'a> {
    pub sig: FuncSig,
    pub imp: value::FuncImpl<'a>,
}

/// Go `template.FuncMap`.
pub type FuncMap<'a> = BTreeMap<String, Func<'a>>;

/// Go's `missingkey` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MissingKey {
    #[default]
    Invalid,
    Zero,
    Error,
}

/// A template and its associated templates (Go `*template.Template` after
/// `New(name).Funcs(funcs).Parse(text)`).
pub struct Template<'a> {
    name: String,
    text: Rc<str>,
    trees: BTreeMap<String, parse::Tree>,
    funcs: FuncMap<'a>,
    missing_key: MissingKey,
}

impl<'a> Template<'a> {
    /// Go `template.New(name)`.
    pub fn new(name: &str) -> Self {
        Template {
            name: name.to_string(),
            text: Rc::from(""),
            trees: BTreeMap::new(),
            funcs: FuncMap::new(),
            missing_key: MissingKey::Invalid,
        }
    }

    /// Go `Funcs(funcMap)`.
    pub fn funcs(mut self, funcs: FuncMap<'a>) -> Self {
        self.funcs.extend(funcs);
        self
    }

    /// Go `Option("missingkey=...")`.
    pub fn missing_key(mut self, m: MissingKey) -> Self {
        self.missing_key = m;
        self
    }

    /// Go `Parse(text)` (once per template). `text` is plain text.
    pub fn parse(self, text: &str) -> Result<Self, Error> {
        self.parse_go_bytes(text.as_bytes())
    }

    /// Go `Parse(string(b))`: template text that need not be UTF-8 (a template file is
    /// bytes in Go; see [`gobytes`]).
    pub fn parse_go_bytes(mut self, text: &[u8]) -> Result<Self, Error> {
        let text = gobytes::from_bytes(text);
        let names: BTreeSet<String> = self.funcs.keys().cloned().collect();
        let trees = parse::parse(&self.name, &text, "", "", &names)?;
        self.text = Rc::from(text.as_str());
        self.trees = trees;
        Ok(self)
    }

    /// The template's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Go `Execute(wr, data)`: the output written, and the error that stopped execution.
    /// `data` is the value inside the `any` (`None` for nil).
    /// The output holds Go's bytes that are not UTF-8 as [`gobytes`] escapes.
    pub fn execute(&self, data: V<'a>) -> (String, Option<Error>) {
        exec::execute(self, data)
    }

    /// [`Template::execute`] with the output as Go's bytes.
    pub fn execute_bytes(&self, data: V<'a>) -> (Vec<u8>, Option<Error>) {
        let (out, err) = exec::execute(self, data);
        (gobytes::to_bytes(&out).into_owned(), err)
    }
}
