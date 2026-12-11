//! Rust port of tbls' `config` package (`config/*.go`): the [`Config`] type and its YAML
//! loading (with `k1LoW/expand` environment expansion and goccy/go-yaml decoding), options,
//! validation, `ModifySchema`, `MaskedDSN`, and the lint rules of `lint.go` with the report
//! `tbls lint` prints ([`lint_report`]).
//!
//! Errors are [`Error::Go`] with Go's exact message, or [`Error::Unsupported`] for
//! behavior that is not reproduced (the caller falls back to the Go original).

pub mod argbytes;
pub mod config;
pub mod error;
pub mod gopath;
mod gostr;
mod gourl;
pub mod lint;
mod modify;
pub mod naming;
pub mod pluralize;
pub mod version;
pub mod yaml;

pub use config::*;
pub use error::{Error, Result};
pub use lint::*;
pub use modify::merge_detected_relations;
pub use naming::{NamingStrategy, select_naming_strategy};
pub use yaml::interpolate::EnvLookup;
