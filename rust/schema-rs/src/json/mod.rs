//! Go-exact JSON for the schema (port of `schema/json.go` plus what
//! `output/json` does with it).

mod decode;
mod encode;
mod parse;

use crate::error::{Error, Result};
use crate::model::{ColumnId, RelationId, Schema, TableId};
use parse::SyntaxError;

fn syntax_unsupported(e: SyntaxError) -> Error {
    match e {
        SyntaxError::TooDeep => Error::unsupported("JSON nested deeper than this port reads"),
        _ => {
            Error::unsupported("JSON syntax error (Go's *json.SyntaxError text is not reproduced)")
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
    /// Only the first JSON value is read; bytes after it are ignored, as in Go.
    /// Errors: `EOF` (empty input), `unexpected EOF` (truncated), `invalid cardinality: x`;
    /// anything else Go would report is [`Error::Unsupported`].
    pub fn decode_json(input: &[u8]) -> Result<Schema> {
        match parse::parse_decoder(input) {
            Ok(None) => Err(Error::go("EOF")),
            Ok(Some(v)) => Schema::from_value(&v),
            Err(SyntaxError::UnexpectedEof) => Err(Error::go("unexpected EOF")),
            Err(e) => Err(syntax_unsupported(e)),
        }
    }

    /// Go `json.Unmarshal(b, s)` into a fresh `&schema.Schema{}`, without `Repair`.
    pub fn unmarshal_json(input: &[u8]) -> Result<Schema> {
        match parse::parse_unmarshal(input) {
            Ok(v) => Schema::from_value(&v),
            Err(SyntaxError::UnexpectedEof) => Err(Error::go("unexpected end of JSON input")),
            Err(e) => Err(syntax_unsupported(e)),
        }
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
        let mut out = Vec::new();
        self.schema_json().write(&mut out, false, 0);
        out
    }

    /// `output/json` `OutputSchema`: `inline` is compact, otherwise
    /// `SetIndent("", "  ")`; both end with a newline.
    pub fn to_json_output(&self, inline: bool) -> Vec<u8> {
        let mut out = Vec::new();
        self.schema_json().write(&mut out, !inline, 0);
        out.push(b'\n');
        out
    }

    /// Go `json.Marshal(t)` of a table (`Table.MarshalJSON`).
    pub fn table_marshal_json(&self, t: TableId) -> Vec<u8> {
        let mut out = Vec::new();
        self.table_json(t).write(&mut out, false, 0);
        out
    }

    /// `output/json` `OutputTable`.
    pub fn table_to_json_output(&self, t: TableId, inline: bool) -> Vec<u8> {
        let mut out = Vec::new();
        self.table_json(t).write(&mut out, !inline, 0);
        out.push(b'\n');
        out
    }

    /// Go `json.Marshal(c)` of a column (`Column.MarshalJSON`).
    pub fn column_marshal_json(&self, c: ColumnId) -> Vec<u8> {
        let mut out = Vec::new();
        self.column_json(c).write(&mut out, false, 0);
        out
    }

    /// Go `json.Marshal(r)` of a relation (`Relation.MarshalJSON`).
    pub fn relation_marshal_json(&self, r: RelationId) -> Vec<u8> {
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
