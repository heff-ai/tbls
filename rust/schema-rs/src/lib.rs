//! Rust port of tbls' `schema` package (`schema/*.go`) and `dict` package.
//!
//! The Go pointer graph is modeled with an arena per [`Schema`] and typed ids; see
//! [`model`] for the design. JSON encoding and decoding reproduce `encoding/json` byte for
//! byte (see [`Schema::to_json_output`], [`Schema::load_json`]). Behavior that is not
//! reproduced returns [`Error::Unsupported`].

pub mod cardinality;
pub mod dict;
pub mod error;
pub mod filter;
pub mod gostr;
mod json;
pub mod model;
mod schema;
pub mod wildcard;
mod yaml;

pub use cardinality::{Cardinality, to_cardinality};
pub use dict::Dict;
pub use error::{Error, Result};
pub use filter::FilterOption;
pub use json::go_json_string;
pub use model::*;
pub use wildcard::go_wildcard_match;
