//! Rust port of tbls' `output` package (`output/output.go`: the `Output` interface and the
//! template functions `Funcs`) and of the text ER outputs `output/dot`, `output/plantuml`
//! and `output/mermaid` with their embedded default templates.
//!
//! The default templates are ported as code that writes exactly the bytes Go's
//! `text/template` writes (whitespace trimming, `range`/`if`/`continue`, the `html`
//! builtin and every function the templates call). User templates (`templates:` in the
//! config) run on `crates/gotemplate` (a port of `text/template`) over the Go values
//! tbls passes them ([`tmpl`]). Anything not reproduced returns [`Error::Unsupported`],
//! so the caller can fall back to the Go original.
//!
//! As in Go, a template that fails while executing (`index` on a relation without
//! columns in the dot templates) writes its partial output to the writer before the
//! error is returned; every `Unsupported` is returned before anything is written.

mod exec;

pub mod dot;
pub mod funcs;
pub mod mermaid;
pub mod plantuml;
pub mod tmpl;

pub use dot::Dot;
pub use mermaid::Mermaid;
pub use plantuml::PlantUml;
pub use schema_rs::{Error, Result};

use schema_rs::{Schema, TableId};
use std::io::Write;

/// Go `output.Output`.
pub trait Output {
    /// Go `OutputSchema(wr, s)`.
    fn output_schema(&self, wr: &mut dyn Write, s: &Schema) -> Result<()>;
    /// Go `OutputTable(wr, t)`; `t` is a table of `s` (Go's `*Table` reaches the rest of
    /// the schema through its relations).
    fn output_table(&self, wr: &mut dyn Write, s: &Schema, t: TableId) -> Result<()>;
}
