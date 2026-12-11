//! Port of goccy/go-yaml v1.19.2 `internal/format` (`FormatNodeWithResolvedAlias`): the
//! source text of a node that the decoder hands to a `BytesUnmarshaler`, rebuilt from the
//! tokens' `Origin`s, with aliases replaced by the text of their anchor's value.
//!
//! The decoder parses without `ParseComments`, so no node carries a comment and the
//! formatter always reads origins through its token-to-origin map (comment tokens become
//! the line breaks they contained).

use std::collections::HashMap;

use crate::ast::{MappingValueNode, Node};
use crate::token::{Arena, TT, TokId};
use crate::{Error, Result};

/// Go `anchorNodeMap`: anchor name to its value node (`None` while being resolved).
pub type AnchorNodes<'n> = HashMap<String, Option<&'n Node>>;

/// Recursion limit (Go recurses without one, e.g. on an alias inside its own anchor).
const MAX_DEPTH: usize = 1000;

fn unsupported(why: &str) -> Error {
    Error::Unsupported(format!("goccy/go-yaml format: {why}"))
}

/// Go `getFirstToken`.
pub fn first_token(n: &Node) -> Option<TokId> {
    match n {
        Node::Null(t)
        | Node::Bool(t)
        | Node::Integer(t)
        | Node::Float(t)
        | Node::Infinity(t)
        | Node::Nan(t)
        | Node::MergeKey(t) => Some(*t),
        Node::Str { tok, .. } => Some(*tok),
        Node::Literal { start, .. } => Some(*start),
        Node::Directive { start, .. }
        | Node::Tag { start, .. }
        | Node::MappingKey { start, .. }
        | Node::Anchor { start, .. }
        | Node::Alias { start, .. } => Some(*start),
        Node::Mapping(m) => {
            if m.is_flow || m.values.is_empty() {
                m.start
            } else {
                first_token(&m.values[0].key)
            }
        }
        Node::Sequence(s) => s.start,
    }
}

struct Formatter<'a, 'n> {
    a: &'a Arena,
    origins: HashMap<usize, String>,
    anchors: &'a AnchorNodes<'n>,
    depth: usize,
    /// The aliases being expanded on the current path. `anchorNodeMap` is fixed, so an alias
    /// met again inside its own expansion repeats forever: Go recurses until its goroutine
    /// stack limit (`fatal error: stack overflow`, ADR-024).
    expanding: Vec<String>,
}

/// Go `normalizeNewLineChars`.
fn normalize_new_line_chars(v: &str) -> String {
    v.replace("\r\n", "\n").replace('\r', "\n")
}

/// Go `FormatNodeWithResolvedAlias(n, anchorNodeMap)`.
pub fn format_node_with_resolved_alias(
    a: &Arena,
    n: &Node,
    anchors: &AnchorNodes<'_>,
) -> Result<String> {
    let Some(tk) = first_token(n) else {
        return Ok(String::new());
    };
    let mut f = Formatter {
        a,
        origins: HashMap::new(),
        anchors,
        depth: 0,
        expanding: Vec::new(),
    };
    // newFormatter
    let mut t = tk;
    let mut guard = 0usize;
    while let Some(p) = a.get(t).prev {
        t = p;
        guard += 1;
        if guard > 10_000_000 {
            // The scanner builds a finite, acyclic token list.
            return Err(crate::token::internal("token chain loops"));
        }
    }
    f.origins.insert(t.0, a.get(t).origin.clone());
    let mut origin = String::new();
    while let Some(nx) = a.get(t).next {
        t = nx;
        let tok = a.get(t);
        if tok.typ == TT::Comment {
            let n = normalize_new_line_chars(&tok.origin).matches('\n').count();
            origin.push_str(&"\n".repeat(n));
            continue;
        }
        origin.push_str(&tok.origin);
        f.origins.insert(t.0, std::mem::take(&mut origin));
        guard += 1;
        if guard > 10_000_000 {
            // The scanner builds a finite, acyclic token list.
            return Err(crate::token::internal("token chain loops"));
        }
    }
    let body = f.node(Some(n))?;
    let indent = indent_num_by_first_line_token(a, tk);
    let s = trim_indent_space(indent, trim_new_line_char_prefix(&body));
    Ok(s.trim_start_matches(' ').to_string())
}

/// Go `getIndentNumByFirstLineToken`.
fn indent_num_by_first_line_token(a: &Arena, tk: TokId) -> i64 {
    let t = a.get(tk);
    let default = t.pos.column - 1;
    if t.typ == TT::SequenceEntry {
        return default;
    }
    if let Some(n) = t.next
        && a.get(n).typ == TT::MappingValue
    {
        return default;
    }
    let Some(prev) = t.prev else {
        return default;
    };
    let p = a.get(prev);
    if p.typ == TT::MappingValue {
        return match p.prev {
            None => default,
            Some(pp) => a.get(pp).pos.column - 1,
        };
    }
    if p.typ == TT::SequenceEntry {
        return p.pos.column - 1;
    }
    default
}

fn trim_new_line_char_prefix(v: &str) -> &str {
    v.trim_start_matches(['\n', '\r'])
}

/// Go `trimIndentSpace`.
fn trim_indent_space(n: i64, v: &str) -> String {
    if n == 0 {
        return v.to_string();
    }
    let norm = normalize_new_line_chars(v);
    let out: Vec<&str> = norm
        .split('\n')
        .map(|line| {
            let mut cnt = 0i64;
            let mut idx = line.len();
            for (i, c) in line.char_indices() {
                cnt += 1;
                if !(c == ' ' && cnt <= n) {
                    idx = i;
                    break;
                }
            }
            &line[idx..]
        })
        .collect();
    out.join("\n")
}

/// Go `addIndentSpace`.
fn add_indent_space(n: i64, v: &str, ignore_first: bool) -> Result<String> {
    if n == 0 {
        return Ok(v.to_string());
    }
    if n < 0 {
        return Err(Error::Unsupported(godiag::crash::panic(
            "strings: negative Repeat count",
        )));
    }
    let indent = " ".repeat(n as usize);
    let norm = normalize_new_line_chars(v);
    let out: Vec<String> = norm
        .split('\n')
        .enumerate()
        .map(|(i, line)| {
            if line.is_empty() || (ignore_first && i == 0) {
                line.to_string()
            } else {
                format!("{indent}{line}")
            }
        })
        .collect();
    Ok(out.join("\n"))
}

impl Formatter<'_, '_> {
    fn origin(&self, t: Option<TokId>) -> &str {
        match t {
            None => "",
            Some(t) => self.origins.get(&t.0).map(String::as_str).unwrap_or(""),
        }
    }

    fn node(&mut self, n: Option<&Node>) -> Result<String> {
        self.depth += 1;
        if crate::stack::too_deep(self.depth, MAX_DEPTH) {
            return Err(unsupported("nesting deeper than this port recurses"));
        }
        let r = self.node_inner(n);
        self.depth -= 1;
        r
    }

    fn mapping_value(&mut self, mv: &MappingValueNode) -> Result<String> {
        let mut s = self.origin(mv.key.token()).to_string();
        s.push(':');
        s.push_str(&self.node(Some(&mv.value))?);
        Ok(s)
    }

    fn node_inner(&mut self, n: Option<&Node>) -> Result<String> {
        let Some(n) = n else {
            return Ok(String::new());
        };
        Ok(match n {
            Node::Null(t)
            | Node::Bool(t)
            | Node::Integer(t)
            | Node::Float(t)
            | Node::Infinity(t)
            | Node::Nan(t)
            | Node::MergeKey(t) => self.origin(Some(*t)).to_string(),
            Node::Str { tok, .. } => self.origin(Some(*tok)).to_string(),
            Node::Literal { start, value_tok } => {
                format!(
                    "{}{}",
                    self.origin(Some(*start)),
                    self.origin(Some(*value_tok))
                )
            }
            Node::Directive {
                start,
                name,
                values,
            } => {
                let mut s = self.origin(Some(*start)).to_string();
                s.push_str(&self.node(name.as_deref())?);
                for v in values {
                    s.push_str(&self.node(Some(v))?);
                }
                s
            }
            Node::Tag { start, value, .. } | Node::MappingKey { start, value } => {
                let mut s = self.origin(Some(*start)).to_string();
                s.push_str(&self.node(value.as_deref())?);
                s
            }
            Node::Mapping(m) => {
                let mut s = String::new();
                if m.is_flow {
                    s.push_str(self.origin(m.start));
                }
                for v in &m.values {
                    if v.collect_entry.is_some() {
                        s.push_str(self.origin(v.collect_entry));
                    }
                    s.push_str(&self.mapping_value(v)?);
                }
                if m.is_flow {
                    s.push_str(self.origin(m.end));
                }
                s
            }
            Node::Sequence(q) => {
                let mut s = String::new();
                if q.is_flow {
                    s.push_str(self.origin(q.start));
                }
                for (i, v) in q.values.iter().enumerate() {
                    let entry = q.entries.get(i).copied().flatten();
                    s.push_str(self.origin(entry));
                    s.push_str(&self.node(Some(v))?);
                }
                if q.is_flow {
                    s.push_str(self.origin(q.end));
                }
                s
            }
            Node::Anchor { start, name, value } => {
                let mut s = self.origin(Some(*start)).to_string();
                s.push_str(&self.node(name.as_deref())?);
                s.push_str(&self.node(value.as_deref())?);
                s
            }
            Node::Alias { start, value } => return self.alias(*start, value.as_deref()),
        })
    }

    /// Go `formatAlias` (a method of its own so that `node_inner`'s frame stays small: the
    /// formatter recurses once per nesting level).
    #[inline(never)]
    fn alias(&mut self, start: TokId, value: Option<&Node>) -> Result<String> {
        let v = value
            // `n.Value.GetToken()` on a nil Value.
            .ok_or_else(|| Error::Unsupported(godiag::crash::nil_dereference()))?;
        let name_tok = v
            .token()
            .ok_or_else(|| Error::Unsupported(godiag::crash::nil_dereference()))?;
        let name = self.a.get(name_tok).value.clone();
        if let Some(Some(node)) = self.anchors.get(&name) {
            let node: &Node = node;
            if self.expanding.contains(&name) {
                return Err(Error::Unsupported(godiag::crash::stack_overflow()));
            }
            self.expanding.push(name);
            let formatted = self.node(Some(node));
            self.expanding.pop();
            let mut formatted = formatted?;
            if formatted.contains('\n') {
                let ignore_first = !formatted.starts_with('\n');
                let indent = self.a.get(start).pos.indent_num;
                formatted = add_indent_space(indent, &formatted, ignore_first)?;
            }
            return Ok(formatted);
        }
        let mut s = self.origin(Some(start)).to_string();
        s.push_str(&self.node(Some(v))?);
        Ok(s)
    }
}
