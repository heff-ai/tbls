//! Rust port of tbls `output/yaml` (`tbls out -t yaml`, with the `MarshalYAML` methods
//! of `schema/yaml.go`) and `output/config` (`tbls out -t config`, with `DSN`/`Format`
//! `MarshalYAML` of `config/yaml.go`), byte for byte with goccy/go-yaml v1.19.2.
//!
//! goccy/go-yaml re-parses the bytes every `BytesMarshaler` returns and splices the
//! parsed AST into the outer document, so a faithful port needs the encoder, the AST
//! printer, the scanner, the parser and the syntax-error formatter: see [`goyaml`].
//! Errors are `Error::Go(msg)` with Go's exact `err.Error()` (tbls prints it and exits 1);
//! `Error::Unsupported` only carries a recorded Go crash (`godiag`, D7). Nothing falls back
//! to Go.

pub mod config_yaml;
pub mod error;
/// The goccy/go-yaml port, shared with `config-rs` (moved to `rust/crates/goyaml`).
pub use ::goyaml;
pub mod schema_yaml;

pub use config_yaml::{NO_COLUMN_COMMENT, NO_TABLE_COMMENT, fill_comments, output_config};
pub use error::{Error, Result};
pub use schema_yaml::{output_schema, output_table};

#[cfg(test)]
mod tests {
    use super::*;
    use schema_rs::{Schema, Table};

    /// Deeply nested re-parse input gives goccy's error (Go's text, exit 1) without
    /// overflowing the stack; never `Unsupported`.
    #[test]
    fn deep_reparse_does_not_crash() {
        for n in [150usize, 199, 250, 5000] {
            let mut s = Schema::new();
            let comment = format!("a\r{}{}\nb", "[".repeat(n), "]".repeat(n));
            s.push_table(Table {
                name: "t".into(),
                comment,
                ..Default::default()
            });
            let r = output_schema(&s);
            assert!(r.is_ok() || matches!(r, Err(Error::Go(_))), "{r:?}");
        }
    }

    /// ADR-018 outside a `MarshalYAML` value: a scalar goccy quotes is `strconv.Quote` of
    /// Go's bytes (`\xNN`), one it does not quote keeps the bytes (written by the caller).
    #[test]
    fn bytes_outside_marshal_values_are_quoted_like_go() {
        use goyaml::GoValue;
        let _scope = schema_rs::gostr::Scope::new(true);
        let ff = schema_rs::gostr::from_go_bytes(b"\xff").into_owned();
        let v = GoValue::Struct(vec![
            ("quoted".into(), GoValue::Str(format!(": {ff}"))),
            ("plain".into(), GoValue::Str(format!("a{ff}"))),
        ]);
        let mut fix = Vec::new();
        let v = schema_yaml::go_bytes_value(v, false, &mut fix).expect("value");
        let mut arena = goyaml::token::Arena::new();
        let out = goyaml::marshal(&mut arena, &v).expect("marshal");
        let out = schema_yaml::apply_quote_fixes(out, &fix).expect("fixes");
        assert_eq!(out, format!("quoted: \": \\xff\"\nplain: a{ff}\n"));
    }
}
