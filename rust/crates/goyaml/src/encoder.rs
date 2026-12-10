//! Port of goccy/go-yaml v1.19.2 `Encoder` (encode.go) for the Go values tbls encodes.
//!
//! Go reflects over structs; here the caller builds a [`GoValue`] tree mirroring the Go
//! value (field order, `omitempty` decisions, `nil`s and `BytesMarshaler` types), and the
//! encoder turns it into the same AST Go builds, printed by the ported `String()` methods.

use crate::ast::{MappingNode, MappingValueNode, Node, SequenceNode};
use crate::gostr::go_quote;
use crate::parser::parse_document_body;
use crate::token::{self as tk, Arena, Position, is_need_quoted};
use crate::{Error, Result};

/// A Go value as goccy/go-yaml's encoder sees it.
#[derive(Debug, Clone)]
pub enum GoValue {
    /// A nil pointer or interface (`null`).
    Nil,
    Bool(bool),
    Int(i64),
    Str(String),
    /// A slice or array.
    Seq(Vec<GoValue>),
    /// A `map[string]V` (keys are sorted by the encoder, like Go's `fmt.Sprint` order).
    Map(Vec<(String, GoValue)>),
    /// A struct: its encoded fields in declaration order (omitted fields left out).
    Struct(Vec<(String, GoValue)>),
    /// A `BytesMarshaler` whose `MarshalYAML` returns `yaml.Marshal(inner)`.
    Marshal(Box<GoValue>),
    /// A value Go cannot encode without crashing (e.g. infinite `MarshalYAML` recursion).
    Crash(String),
}

/// One encoding (Go `yaml.NewEncoder` + `Encode`, or `yaml.Marshal`).
pub struct Encoder<'a> {
    arena: &'a mut Arena,
    column: i64,
}

const INDENT_NUM: i64 = 2;

impl<'a> Encoder<'a> {
    pub fn new(arena: &'a mut Arena) -> Self {
        Encoder { arena, column: 1 }
    }

    fn pos(&self, column: i64) -> Position {
        Position {
            line: 1,
            column,
            offset: 0,
            indent_num: INDENT_NUM,
            indent_level: 0,
        }
    }

    fn new_tok(&mut self, v: &str, column: i64) -> Result<tk::TokId> {
        let t = tk::new_token(v, v, self.pos(column))?;
        Ok(self.arena.alloc(t))
    }

    fn encode_string(&mut self, v: &str, column: i64) -> Result<Node> {
        let v = if is_need_quoted(v)? {
            go_quote(v)
        } else {
            v.to_string()
        };
        let id = self.new_tok(&v, column)?;
        Ok(Node::Str { tok: id, value: v })
    }

    /// Go `encodeValue`.
    pub fn encode_value(&mut self, v: &GoValue, column: i64) -> Result<Node> {
        match v {
            GoValue::Nil => {
                let c = self.column;
                Ok(Node::Null(self.new_tok("null", c)?))
            }
            GoValue::Bool(b) => {
                let c = self.column;
                let s = if *b { "true" } else { "false" };
                Ok(Node::Bool(self.new_tok(s, c)?))
            }
            GoValue::Int(i) => {
                let c = self.column;
                Ok(Node::Integer(self.new_tok(&i.to_string(), c)?))
            }
            GoValue::Str(s) => self.encode_string(s, column),
            GoValue::Seq(items) => {
                let c = self.column;
                let start = self.new_tok("-", c)?;
                let mut seq = SequenceNode {
                    start: Some(start),
                    end: None,
                    is_flow: false,
                    values: Vec::new(),
                    entries: Vec::new(),
                };
                for it in items {
                    let n = self.encode_value(it, c)?;
                    seq.values.push(n);
                }
                Ok(Node::Sequence(seq))
            }
            GoValue::Map(entries) => {
                let start = self.new_tok("", column)?;
                let mut node = MappingNode {
                    start: Some(start),
                    end: None,
                    is_flow: false,
                    values: Vec::new(),
                };
                let mut sorted: Vec<&(String, GoValue)> = entries.iter().collect();
                sorted.sort_by(|x, y| x.0.as_bytes().cmp(y.0.as_bytes()));
                for (k, val) in sorted {
                    let encoded = self.encode_value(val, column)?;
                    if encoded.is_map_node() {
                        encoded.add_column(self.arena, INDENT_NUM);
                    }
                    let key = self.encode_string(k, column)?;
                    node.values.push(MappingValueNode {
                        start: None,
                        collect_entry: None,
                        key: Box::new(key),
                        value: Box::new(encoded),
                    });
                }
                Ok(Node::Mapping(node))
            }
            GoValue::Struct(fields) => {
                let start = self.new_tok("", column)?;
                let mut node = MappingNode {
                    start: Some(start),
                    end: None,
                    is_flow: false,
                    values: Vec::new(),
                };
                for (name, val) in fields {
                    let encoded = self.encode_value(val, column)?;
                    if encoded.is_map_node() {
                        encoded.add_column(self.arena, INDENT_NUM);
                    }
                    let key = self.encode_string(name, column)?;
                    node.values.push(MappingValueNode {
                        start: None,
                        collect_entry: None,
                        key: Box::new(key),
                        value: Box::new(encoded),
                    });
                }
                Ok(Node::Mapping(node))
            }
            GoValue::Marshal(inner) => {
                let doc = marshal(self.arena, inner)?;
                match parse_document_body(self.arena, &doc)? {
                    Some(n) => Ok(n),
                    None => Err(Error::Unsupported(
                        "MarshalYAML output without a document body (Go dereferences nil)".into(),
                    )),
                }
            }
            GoValue::Crash(why) => Err(Error::Unsupported(why.clone())),
        }
    }
}

/// Go `yaml.Marshal(v)` (also what `NewEncoder(w).Encode(v)` writes for one document).
pub fn marshal(arena: &mut Arena, v: &GoValue) -> Result<String> {
    let node = Encoder::new(arena).encode_value(v, 1)?;
    Ok(format!("{}\n", node.string(arena)?))
}
