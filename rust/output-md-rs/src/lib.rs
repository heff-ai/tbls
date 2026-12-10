//! Rust port of tbls' `output/md` package (`md.go` and its embedded templates): the
//! Markdown documents (`README.md`, `<table>.md`, `viewpoint-N.md`), the doc file writer
//! `Output`, and the text of `tbls diff` (`DiffSchemas`, `DiffSchemaAndDocs`).
//!
//! It also ports the two libraries that output depends on byte for byte:
//! `github.com/mattn/go-runewidth` (display widths for `format.adjust`, with the
//! `uax29` grapheme segmentation it uses) in [`runewidth`], and
//! `github.com/pmezard/go-difflib` (unified diff) in [`difflib`].
//!
//! The embedded templates are ported as code; user templates (`templates.md.*` in the
//! config) return [`Error::Unsupported`], as does everything else not reproduced, always
//! before any side effect, so the caller can fall back to the Go original.

pub mod difflib;
mod doc;
mod gofs;
mod md;
pub mod runewidth;

pub use doc::{ErImageWriter, diff_schema_and_docs, diff_schemas, doc, output};
pub use gofs::GoEnv;
pub use md::Md;
pub use schema_rs::{Error, Result};
