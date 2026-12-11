//! Port of the goccy/go-yaml v1.19.2 `ast` node kinds the encoder and the re-parse of
//! `MarshalYAML` output produce, with their `String()` (printing) and `AddColumn`.

use crate::gostr::go_quote;
use crate::token::{Arena, TT, TokId, detect_line_break_character, literal_block_header};
use crate::{Error, Result};

/// A go-yaml AST node.
#[derive(Debug, Clone)]
pub enum Node {
    Null(TokId),
    Bool(TokId),
    Integer(TokId),
    Float(TokId),
    Infinity(TokId),
    Nan(TokId),
    MergeKey(TokId),
    /// `StringNode`: `value` is the node's `Value` (the token value when created).
    Str {
        tok: TokId,
        value: String,
    },
    /// `LiteralNode` (literal or folded): `start` is the header token, `value_tok` the
    /// token of its `StringNode`.
    Literal {
        start: TokId,
        value_tok: TokId,
    },
    Mapping(MappingNode),
    Sequence(SequenceNode),
    /// `MappingKeyNode` (`? key`).
    MappingKey {
        start: TokId,
        value: Option<Box<Node>>,
    },
    /// `AnchorNode` (`&name value`).
    Anchor {
        start: TokId,
        name: Option<Box<Node>>,
        value: Option<Box<Node>>,
    },
    /// `AliasNode` (`*name`).
    Alias {
        start: TokId,
        value: Option<Box<Node>>,
    },
    /// `TagNode` (`!tag value`); `directive` is whether `Directive` is set (a `%TAG`
    /// directive for `!!` was seen).
    Tag {
        start: TokId,
        value: Option<Box<Node>>,
        directive: bool,
    },
    /// `DirectiveNode` (`%NAME values`).
    Directive {
        start: TokId,
        name: Option<Box<Node>>,
        values: Vec<Node>,
    },
}

fn need(n: &Option<Box<Node>>) -> Result<&Node> {
    n.as_deref().ok_or_else(nil_deref)
}

/// `ast.MappingNode`.
#[derive(Debug, Clone)]
pub struct MappingNode {
    pub start: Option<TokId>,
    pub end: Option<TokId>,
    pub is_flow: bool,
    pub values: Vec<MappingValueNode>,
}

/// `ast.MappingValueNode`.
#[derive(Debug, Clone)]
pub struct MappingValueNode {
    pub start: Option<TokId>,
    /// `CollectEntry`: the ',' before this entry in a flow mapping.
    pub collect_entry: Option<TokId>,
    pub key: Box<Node>,
    pub value: Box<Node>,
}

/// `ast.SequenceNode`.
#[derive(Debug, Clone)]
pub struct SequenceNode {
    pub start: Option<TokId>,
    pub end: Option<TokId>,
    pub is_flow: bool,
    pub values: Vec<Node>,
    /// `Entries[i].Start` of each value: the '-' (block) or ',' before it (flow).
    pub entries: Vec<Option<TokId>>,
}

/// goccy/go-yaml dereferences a nil token here: Go panics (ADR-024).
fn nil_deref() -> Error {
    Error::Unsupported(godiag::crash::nil_dereference())
}

/// Go `strings.Repeat(" ", n)`, which panics on a negative count.
pub(crate) fn spaces(n: i64) -> Result<String> {
    if n < 0 {
        return Err(Error::Unsupported(godiag::crash::panic(
            "strings: negative Repeat count",
        )));
    }
    Ok(" ".repeat(n as usize))
}

impl Node {
    /// Go `GetToken()`.
    pub fn token(&self) -> Option<TokId> {
        match self {
            Node::Null(t)
            | Node::Bool(t)
            | Node::Integer(t)
            | Node::Float(t)
            | Node::Infinity(t)
            | Node::Nan(t)
            | Node::MergeKey(t) => Some(*t),
            Node::Str { tok, .. } => Some(*tok),
            Node::Literal { start, .. } => Some(*start),
            Node::Mapping(m) => m.start,
            Node::Sequence(s) => s.start,
            Node::MappingKey { start, .. }
            | Node::Anchor { start, .. }
            | Node::Alias { start, .. }
            | Node::Tag { start, .. }
            | Node::Directive { start, .. } => Some(*start),
        }
    }

    fn tok(&self) -> Result<TokId> {
        self.token().ok_or_else(nil_deref)
    }

    /// Go's `ast.ScalarNode` interface.
    pub(crate) fn is_scalar(&self) -> bool {
        !matches!(
            self,
            Node::Mapping(_) | Node::Sequence(_) | Node::MappingKey { .. } | Node::Directive { .. }
        )
    }

    /// Go's `ast.MapNode` interface (`MappingNode`, `MappingValueNode`).
    pub fn is_map_node(&self) -> bool {
        matches!(self, Node::Mapping(_))
    }

    /// Go `AddColumn`.
    pub fn add_column(&self, a: &mut Arena, col: i64) {
        match self {
            Node::Null(t)
            | Node::Bool(t)
            | Node::Integer(t)
            | Node::Float(t)
            | Node::Infinity(t)
            | Node::Nan(t)
            | Node::MergeKey(t) => a.add_column(Some(*t), col),
            Node::Str { tok, .. } => a.add_column(Some(*tok), col),
            Node::Literal { start, value_tok } => {
                a.add_column(Some(*start), col);
                a.add_column(Some(*value_tok), col);
            }
            Node::Mapping(m) => {
                a.add_column(m.start, col);
                a.add_column(m.end, col);
                for v in &m.values {
                    v.add_column(a, col);
                }
            }
            Node::Sequence(s) => {
                a.add_column(s.start, col);
                a.add_column(s.end, col);
                for v in &s.values {
                    v.add_column(a, col);
                }
            }
            Node::MappingKey { start, value }
            | Node::Alias { start, value }
            | Node::Tag { start, value, .. } => {
                a.add_column(Some(*start), col);
                if let Some(v) = value {
                    v.add_column(a, col);
                }
            }
            Node::Anchor { start, name, value } => {
                a.add_column(Some(*start), col);
                if let Some(n) = name {
                    n.add_column(a, col);
                }
                if let Some(v) = value {
                    v.add_column(a, col);
                }
            }
            Node::Directive { name, values, .. } => {
                if let Some(n) = name {
                    n.add_column(a, col);
                }
                for v in values {
                    v.add_column(a, col);
                }
            }
        }
    }

    /// Go `String()`.
    pub fn string(&self, a: &Arena) -> Result<String> {
        match self {
            Node::Null(t) => {
                if a.get(*t).typ == TT::ImplicitNull {
                    Ok(String::new())
                } else {
                    Ok("null".into())
                }
            }
            Node::Bool(t)
            | Node::Integer(t)
            | Node::Float(t)
            | Node::Infinity(t)
            | Node::Nan(t)
            | Node::MergeKey(t) => Ok(a.get(*t).value.clone()),
            Node::Str { tok, value } => string_node_string(a, *tok, value),
            Node::Literal { start, value_tok } => {
                let origin = &a.get(*value_tok).origin;
                let lit = origin.trim_end_matches(' ').trim_end_matches('\n');
                Ok(format!("{}\n{}", a.get(*start).value, lit))
            }
            Node::Mapping(m) => m.string(a),
            Node::Sequence(s) => s.string(a),
            Node::MappingKey { start, value } => Ok(format!(
                "{} {}",
                a.get(*start).value,
                need(value)?.string(a)?
            )),
            Node::Anchor { name, value, .. } => {
                let anchor = format!("&{}", need(name)?.string(a)?);
                let v = need(value)?;
                let vs = v.string(a)?;
                if v.is_block_collection() {
                    return Ok(format!("{anchor}\n{vs}"));
                }
                if vs.is_empty() {
                    return Ok(anchor);
                }
                Ok(format!("{anchor} {vs}"))
            }
            Node::Alias { value, .. } => Ok(format!("*{}", need(value)?.string(a)?)),
            Node::Tag { start, value, .. } => {
                let v = need(value)?;
                let vs = v.string(a)?;
                if v.is_block_collection() {
                    return Ok(format!("{}\n{vs}", a.get(*start).value));
                }
                Ok(format!("{} {vs}", a.get(*start).value))
            }
            Node::Directive { name, values, .. } => {
                let mut parts = vec![format!("%{}", need(name)?.string(a)?)];
                for v in values {
                    parts.push(v.string(a)?);
                }
                Ok(parts.join(" "))
            }
        }
    }

    fn is_block_collection(&self) -> bool {
        match self {
            Node::Sequence(s) => !s.is_flow,
            Node::Mapping(m) => !m.is_flow,
            _ => false,
        }
    }

    fn type_is_string(&self) -> bool {
        matches!(self, Node::Str { .. })
    }

    fn type_is_literal(&self) -> bool {
        matches!(self, Node::Literal { .. })
    }
}

fn string_node_string(a: &Arena, tok: TokId, value: &str) -> Result<String> {
    let t = a.get(tok);
    match t.typ {
        TT::SingleQuote => return Ok(format!("'{}'", value.replace('\'', "''"))),
        TT::DoubleQuote => return Ok(go_quote(value)),
        _ => {}
    }
    let lbc = detect_line_break_character(value);
    if value.contains(lbc) {
        let header = literal_block_header(value);
        let space = spaces(t.pos.column - 1)?;
        let indent = spaces(t.pos.indent_num)?;
        let values: Vec<String> = value
            .split(lbc)
            .map(|v| format!("{space}{indent}{v}"))
            .collect();
        let joined = values.join(lbc);
        let s1 = format!("{lbc}{indent}{space}");
        let joined = joined.strip_suffix(&s1).unwrap_or(&joined);
        let s2 = format!("{indent}{space}");
        let block = joined.strip_suffix(&s2).unwrap_or(joined);
        return Ok(format!("{header}{lbc}{block}"));
    }
    if value.starts_with('{') || value.starts_with('[') {
        return Ok(format!("'{value}'"));
    }
    Ok(value.to_string())
}

impl MappingNode {
    fn string(&self, a: &Arena) -> Result<String> {
        if self.values.is_empty() {
            return Ok("{}".into());
        }
        if self.is_flow {
            let mut vs = Vec::new();
            for v in &self.values {
                vs.push(v.string(a)?.trim_start_matches(' ').to_string());
            }
            return Ok(format!("{{{}}}", vs.join(", ")));
        }
        let mut vs = Vec::new();
        for v in &self.values {
            vs.push(v.string(a)?);
        }
        Ok(vs.join("\n"))
    }
}

/// Go `checkLineBreak`.
fn check_line_break(a: &Arena, t: TokId) -> bool {
    let t = a.get(t);
    let Some(prev_id) = t.prev else {
        return false;
    };
    let lbc = "\n";
    let mut prev = a.get(prev_id);
    let mut adjustment: i64 = 0;
    if prev.typ == TT::SequenceEntry {
        adjustment = t.origin.trim_end_matches(lbc).matches(lbc).count() as i64;
        if let Some(pp) = prev.prev {
            prev = a.get(pp);
        }
    }
    let line_diff = t.pos.line - prev.pos.line - 1;
    if line_diff > 0 {
        if prev.typ == TT::String {
            adjustment += go_trim_space(&prev.origin)
                .trim_end_matches(lbc)
                .matches(lbc)
                .count() as i64;
        }
        if prev.typ == TT::Null || prev.typ == TT::ImplicitNull {
            return prev.origin.matches(lbc).count() > 0;
        }
        if line_diff - adjustment > 0 {
            return true;
        }
    }
    false
}

/// Go `strings.TrimSpace` (Unicode white space).
fn go_trim_space(s: &str) -> &str {
    let is_sp = |c: char| {
        matches!(
            c,
            '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{85}' | '\u{a0}'
        ) || (c as u32 >= 0x100 && c.is_whitespace() && c != '\u{200b}')
    };
    s.trim_matches(is_sp)
}

impl MappingValueNode {
    pub fn add_column(&self, a: &mut Arena, col: i64) {
        a.add_column(self.start, col);
        self.key.add_column(a, col);
        self.value.add_column(a, col);
    }

    fn string(&self, a: &Arena) -> Result<String> {
        let key_tok = self.key.tok()?;
        let mut space = spaces(a.get(key_tok).pos.column - 1)?;
        if check_line_break(a, key_tok) {
            space = format!("\n{space}");
        }
        let key_indent_level = a.get(key_tok).pos.indent_level;
        let value_indent_level = a.get(self.value.tok()?).pos.indent_level;
        let key = self.key.string(a)?;
        if self.value.is_scalar() {
            let value = self.value.string(a)?;
            if value.is_empty() {
                return Ok(format!("{space}{key}:"));
            }
            return Ok(format!("{space}{key}: {value}"));
        }
        let flow_or_empty = match &*self.value {
            Node::Mapping(m) => m.is_flow || m.values.is_empty(),
            Node::Sequence(s) => s.is_flow || s.values.is_empty(),
            _ => false,
        };
        if key_indent_level < value_indent_level {
            let mut value_str = self.value.string(a)?;
            let is_flow = match &*self.value {
                Node::Mapping(m) => m.is_flow,
                Node::Sequence(s) => s.is_flow,
                _ => false,
            };
            if is_flow {
                let vi = spaces(a.get(self.value.tok()?).pos.column - 1)?;
                value_str = format!("{vi}{value_str}");
            }
            return Ok(format!("{space}{key}:\n{value_str}"));
        }
        if flow_or_empty {
            return Ok(format!("{space}{key}: {}", self.value.string(a)?));
        }
        Ok(format!("{space}{key}:\n{}", self.value.string(a)?))
    }
}

impl SequenceNode {
    fn string(&self, a: &Arena) -> Result<String> {
        if self.is_flow || self.values.is_empty() {
            let mut vs = Vec::new();
            for v in &self.values {
                vs.push(v.string(a)?);
            }
            return Ok(format!("[{}]", vs.join(", ")));
        }
        self.block_style_string(a)
    }

    fn block_style_string(&self, a: &Arena) -> Result<String> {
        let start = self.start.ok_or_else(nil_deref)?;
        let space = spaces(a.get(start).pos.column - 1)?;
        let mut values: Vec<String> = Vec::new();
        for value in &self.values {
            let mut value_str = value.string(a)?;
            let mut new_line_prefix = "";
            if let Some(r) = value_str.strip_prefix('\n') {
                value_str = r.to_string();
                new_line_prefix = "\n";
            }
            let mut splitted: Vec<String> = value_str.split('\n').map(String::from).collect();
            let first = splitted[0].clone();
            let trimmed_first = first.trim_start_matches(' ').to_string();
            let diff_length = first.len() - trimmed_first.len();
            if (splitted.len() > 1 && value.type_is_string()) || value.type_is_literal() {
                let prefix = format!("{space}  ");
                for s in splitted.iter_mut().skip(1) {
                    if let Some(r) = s.strip_prefix(&prefix) {
                        *s = r.to_string();
                    }
                }
            }
            let mut new_values = vec![trimmed_first];
            for s in splitted.iter().skip(1) {
                // Go slices the line's bytes (`s[diffLength:]`), possibly inside a rune: the
                // result is carried as Go bytes (`schema_rs::gostr` escapes, ADR-018).
                let trimmed = match s.get(diff_length..) {
                    Some(t) if !schema_rs::gostr::has_escapes(s) => {
                        if s.len() <= diff_length {
                            new_values.push(String::new());
                            continue;
                        }
                        t.to_string()
                    }
                    _ => {
                        let b = schema_rs::gostr::unescape(s);
                        if b.len() <= diff_length {
                            new_values.push(String::new());
                            continue;
                        }
                        schema_rs::gostr::from_go_bytes(b.get(diff_length..).unwrap_or_default())
                            .into_owned()
                    }
                };
                new_values.push(format!("{space}  {trimmed}"));
            }
            let new_value = new_values.join("\n");
            values.push(format!("{new_line_prefix}{space}- {new_value}"));
        }
        Ok(values.join("\n"))
    }
}
