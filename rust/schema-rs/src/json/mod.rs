//! Go-exact JSON for the schema (port of `schema/json.go` plus what
//! `output/json` does with it).

mod decode;
mod encode;
mod parse;

use crate::error::{Error, Result};
use crate::model::{ColumnId, RelationId, Schema, TableId};

/// A syntax error text from `gojson` (Go's exact text).
fn syntax_error(text: String) -> Error {
    Error::go(text)
}

/// The tree of a value `gojson` already validated. Both readers implement RFC 8259 with Go's
/// `unquote`; should this reader ever reject what Go's check accepted, the tree is taken from
/// `gojson`'s own reader of validated input, so a valid document is always read.
fn parse_validated(input: &[u8]) -> Result<parse::Value> {
    Ok(parse::parse_unmarshal(input)
        .unwrap_or_else(|_| from_gojson(&gojson::parse_valid(input))))
}

/// `gojson`'s tree as this crate's [`parse::Value`].
fn from_gojson(n: &gojson::Node) -> parse::Value {
    use gojson::Kind;
    match &n.kind {
        Kind::Null => parse::Value::Null,
        Kind::Bool(b) => parse::Value::Bool(*b),
        Kind::Number(s) => parse::Value::Number(s.clone()),
        Kind::String(s) => parse::Value::String(s.clone()),
        Kind::Array(items) => parse::Value::Array(items.iter().map(from_gojson).collect()),
        Kind::Object(m) => {
            parse::Value::Object(m.iter().map(|(k, v)| (k.clone(), from_gojson(v))).collect())
        }
    }
}

impl Schema {
    fn from_value(v: &parse::Value) -> Result<Schema> {
        let mut s = Schema::new();
        let mut d = decode::Decoder::new(&mut s);
        d.schema(v);
        match d.finish() {
            Some(e) => Err(e),
            None => Ok(s),
        }
    }

    /// Go `json.NewDecoder(r).Decode(s)` into a fresh `&schema.Schema{}`, without `Repair`.
    /// Only the first JSON value is read; bytes after it are ignored, as in Go. Errors are
    /// Go 1.27.3's texts (`EOF`, `unexpected EOF`, syntax errors, `*UnmarshalTypeError`,
    /// `invalid cardinality: x`); see `decode.rs` for what is [`Error::Unsupported`].
    pub fn decode_json(input: &[u8]) -> Result<Schema> {
        let (start, end) = gojson::decoder_first_value(input).map_err(syntax_error)?;
        Schema::from_value(&parse_validated(&input[start..end])?)
    }

    /// Go `json.Unmarshal(b, s)` into a fresh `&schema.Schema{}`, without `Repair`.
    pub fn unmarshal_json(input: &[u8]) -> Result<Schema> {
        gojson::check_valid(input).map_err(syntax_error)?;
        Schema::from_value(&parse_validated(input)?)
    }

    /// What `datasource.AnalyzeJSON` and friends do: [`Schema::decode_json`] then
    /// [`Schema::repair`].
    pub fn load_json(input: &[u8]) -> Result<Schema> {
        let mut s = Schema::decode_json(input)?;
        s.repair()?;
        Ok(s)
    }

    /// Go `json.Marshal(s)` (the custom `Schema.MarshalJSON`): compact, no newline.
    pub fn marshal_json(&self) -> Vec<u8> {
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        let mut out = Vec::new();
        self.schema_json().write(&mut out, false, 0);
        out
    }

    /// `output/json` `OutputSchema`: `inline` is compact, otherwise
    /// `SetIndent("", "  ")`; both end with a newline.
    pub fn to_json_output(&self, inline: bool) -> Vec<u8> {
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        let mut out = Vec::new();
        self.schema_json().write(&mut out, !inline, 0);
        out.push(b'\n');
        out
    }

    /// Go `json.Marshal(t)` of a table (`Table.MarshalJSON`).
    pub fn table_marshal_json(&self, t: TableId) -> Vec<u8> {
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        let mut out = Vec::new();
        self.table_json(t).write(&mut out, false, 0);
        out
    }

    /// `output/json` `OutputTable`.
    pub fn table_to_json_output(&self, t: TableId, inline: bool) -> Vec<u8> {
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        let mut out = Vec::new();
        self.table_json(t).write(&mut out, !inline, 0);
        out.push(b'\n');
        out
    }

    /// Go `json.Marshal(c)` of a column (`Column.MarshalJSON`).
    pub fn column_marshal_json(&self, c: ColumnId) -> Vec<u8> {
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        let mut out = Vec::new();
        self.column_json(c).write(&mut out, false, 0);
        out
    }

    /// Go `json.Marshal(r)` of a relation (`Relation.MarshalJSON`).
    pub fn relation_marshal_json(&self, r: RelationId) -> Vec<u8> {
        let _go_bytes = crate::gostr::Scope::new(self.go_bytes || crate::gostr::active());
        let mut out = Vec::new();
        self.relation_json(r).write(&mut out, false, 0);
        out
    }
}

/// Go `encoding/json` string encoding (HTML-escaped), for other crates' JSON output.
pub fn go_json_string(s: &str) -> String {
    let mut out = Vec::new();
    encode::write_go_string(&mut out, s);
    String::from_utf8(out).unwrap_or_default()
}
