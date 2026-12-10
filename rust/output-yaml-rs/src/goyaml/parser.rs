//! Port of goccy/go-yaml v1.19.2 `parser` (parser.go, token.go grouping, context.go,
//! node.go) for the documents `yaml.Marshal` produces, plus `internal/errors` syntax error
//! formatting.
//!
//! Comments, anchors, aliases, tags, directives and `?` keys cannot come out of the
//! encoder for tbls' values except through broken re-parses; documents containing them
//! return `Unsupported`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use super::ast::{MappingNode, MappingValueNode, Node, SequenceNode};
use super::printer::format_error;
use super::scanner::tokenize;
use super::token::{self as tk, Arena, TT, TokId};
use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GT {
    None,
    Document,
    Literal,
    Folded,
    MapKey,
    MapKeyValue,
}

type PT = Rc<RefCell<PTok>>;
type GroupRef = Rc<RefCell<Group>>;

#[derive(Debug)]
struct PTok {
    token: Option<TokId>,
    group: Option<GroupRef>,
}

#[derive(Debug)]
struct Group {
    typ: GT,
    tokens: Vec<PT>,
}

fn new_pt(token: Option<TokId>, group: Option<GroupRef>) -> PT {
    Rc::new(RefCell::new(PTok { token, group }))
}

fn new_group(typ: GT, tokens: Vec<PT>) -> GroupRef {
    Rc::new(RefCell::new(Group { typ, tokens }))
}

fn raw(t: &PT) -> Option<TokId> {
    let b = t.borrow();
    if let Some(id) = b.token {
        return Some(id);
    }
    let g = b.group.as_ref()?;
    let g = g.borrow();
    raw(g.tokens.first()?)
}

fn typ(a: &Arena, t: Option<&PT>) -> TT {
    let Some(t) = t else {
        return TT::Unknown;
    };
    let b = t.borrow();
    if let Some(id) = b.token {
        return a.get(id).typ;
    }
    match &b.group {
        Some(g) => typ(a, g.borrow().tokens.first()),
        None => TT::Unknown,
    }
}

fn group_type(t: Option<&PT>) -> GT {
    let Some(t) = t else {
        return GT::None;
    };
    let b = t.borrow();
    if b.token.is_some() {
        return GT::None;
    }
    match &b.group {
        Some(g) => g.borrow().typ,
        None => GT::None,
    }
}

fn group_of(t: &PT) -> Option<GroupRef> {
    t.borrow().group.clone()
}

fn line(a: &Arena, t: Option<&PT>) -> i64 {
    let Some(t) = t else {
        return 0;
    };
    let b = t.borrow();
    if let Some(id) = b.token {
        return a.get(id).pos.line;
    }
    match &b.group {
        Some(g) => line(a, g.borrow().tokens.first()),
        None => 0,
    }
}

fn column(a: &Arena, t: Option<&PT>) -> i64 {
    let Some(t) = t else {
        return 0;
    };
    let b = t.borrow();
    if let Some(id) = b.token {
        return a.get(id).pos.column;
    }
    match &b.group {
        Some(g) => column(a, g.borrow().tokens.first()),
        None => 0,
    }
}

fn group_first(g: &GroupRef) -> Option<PT> {
    g.borrow().tokens.first().cloned()
}

fn group_last(g: &GroupRef) -> Option<PT> {
    g.borrow().tokens.last().cloned()
}

fn unsupported(what: &str) -> Error {
    Error::Unsupported(format!(
        "goccy/go-yaml re-parse with {what} is not reproduced"
    ))
}

fn panic_unsupported() -> Error {
    Error::Unsupported("goccy/go-yaml parser dereferences a nil token here (Go panics)".into())
}

/// A syntax error (`errors.ErrSyntax(msg, tk)`) formatted as Go's `err.Error()`.
fn syntax(a: &Arena, msg: &str, t: Option<TokId>) -> Error {
    Error::Go(format_error(a, msg, t))
}

// ---------------------------------------------------------------------------------------
// Token grouping (parser/token.go).

fn is_scalar_type(a: &Arena, t: &PT) -> bool {
    if matches!(group_type(Some(t)), GT::MapKey | GT::MapKeyValue) {
        return false;
    }
    matches!(
        typ(a, Some(t)),
        TT::Anchor
            | TT::Alias
            | TT::Literal
            | TT::Folded
            | TT::Null
            | TT::ImplicitNull
            | TT::Bool
            | TT::Integer
            | TT::BinaryInteger
            | TT::OctetInteger
            | TT::HexInteger
            | TT::Float
            | TT::Infinity
            | TT::Nan
            | TT::String
            | TT::SingleQuote
            | TT::DoubleQuote
    )
}

fn is_not_map_key_type(a: &Arena, t: &PT) -> bool {
    matches!(
        typ(a, Some(t)),
        TT::Directive
            | TT::DocumentHeader
            | TT::DocumentEnd
            | TT::CollectEntry
            | TT::MappingStart
            | TT::MappingValue
            | TT::MappingEnd
            | TT::SequenceStart
            | TT::SequenceEntry
            | TT::SequenceEnd
    )
}

fn create_literal_and_folded_token_groups(a: &Arena, tokens: Vec<PT>) -> Vec<PT> {
    let mut ret = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        let gt = match typ(a, Some(t)) {
            TT::Literal => Some(GT::Literal),
            TT::Folded => Some(GT::Folded),
            _ => None,
        };
        if let Some(gt) = gt {
            let mut tks = vec![t.clone()];
            if i + 1 < tokens.len() {
                tks.push(tokens[i + 1].clone());
            }
            ret.push(new_pt(None, Some(new_group(gt, tks))));
            i += 2;
            continue;
        }
        ret.push(t.clone());
        i += 1;
    }
    ret
}

fn create_map_key_by_mapping_value(a: &Arena, tokens: Vec<PT>) -> Result<Vec<PT>> {
    let mut ret = Vec::with_capacity(tokens.len());
    for i in 0..tokens.len() {
        let t = &tokens[i];
        if typ(a, Some(t)) == TT::MappingValue {
            if i == 0 {
                return Err(syntax(a, "unexpected key name", raw(t)));
            }
            let map_key_tk = &tokens[i - 1];
            if is_not_map_key_type(a, map_key_tk) {
                return Err(syntax(a, "found an invalid key for this map", raw(t)));
            }
            let (tok, grp) = {
                let b = map_key_tk.borrow();
                (b.token, b.group.clone())
            };
            let new_tk = new_pt(tok, grp);
            let mut b = map_key_tk.borrow_mut();
            b.token = None;
            b.group = Some(new_group(GT::MapKey, vec![new_tk, t.clone()]));
        } else {
            ret.push(t.clone());
        }
    }
    Ok(ret)
}

fn create_map_key_value_token_groups(a: &Arena, tokens: Vec<PT>) -> Vec<PT> {
    let mut ret = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        if group_type(Some(t)) == GT::MapKey && i + 1 < tokens.len() {
            let value_tk = &tokens[i + 1];
            if line(a, Some(t)) == line(a, Some(value_tk)) && is_scalar_type(a, value_tk) {
                ret.push(new_pt(
                    None,
                    Some(new_group(
                        GT::MapKeyValue,
                        vec![t.clone(), value_tk.clone()],
                    )),
                ));
                i += 2;
                continue;
            }
        }
        ret.push(t.clone());
        i += 1;
    }
    ret
}

fn create_document_tokens(a: &Arena, tokens: &[PT]) -> Result<Vec<PT>> {
    let mut ret: Vec<PT> = Vec::new();
    for i in 0..tokens.len() {
        let t = &tokens[i];
        match typ(a, Some(t)) {
            TT::DocumentHeader => {
                if i != 0 {
                    ret.push(new_pt(
                        None,
                        Some(new_group(GT::None, tokens[..i].to_vec())),
                    ));
                }
                if i + 1 == tokens.len() {
                    ret.push(new_pt(None, Some(new_group(GT::Document, vec![t.clone()]))));
                    return Ok(ret);
                }
                if typ(a, Some(&tokens[i + 1])) == TT::DocumentHeader {
                    ret.push(new_pt(None, Some(new_group(GT::Document, vec![t.clone()]))));
                    return Ok(ret);
                }
                if line(a, Some(t)) == line(a, Some(&tokens[i + 1])) {
                    let nt = &tokens[i + 1];
                    if matches!(group_type(Some(nt)), GT::MapKey | GT::MapKeyValue)
                        || typ(a, Some(nt)) == TT::SequenceEntry
                    {
                        return Err(syntax(
                            a,
                            "value cannot be placed after document separator",
                            raw(nt),
                        ));
                    }
                }
                let tks = create_document_tokens(a, &tokens[i + 1..])?;
                if let Some(first) = tks.first() {
                    let g = group_of(first).ok_or_else(panic_unsupported)?;
                    {
                        let mut gb = g.borrow_mut();
                        gb.typ = GT::Document;
                        gb.tokens.insert(0, t.clone());
                    }
                    ret.extend(tks);
                    return Ok(ret);
                }
                ret.push(new_pt(None, Some(new_group(GT::Document, vec![t.clone()]))));
                return Ok(ret);
            }
            TT::DocumentEnd => {
                if i != 0 {
                    ret.push(new_pt(
                        None,
                        Some(new_group(GT::Document, tokens[..=i].to_vec())),
                    ));
                }
                if i + 1 == tokens.len() {
                    return Ok(ret);
                }
                if is_scalar_type(a, &tokens[i + 1]) {
                    return Err(syntax(a, "unexpected end content", raw(&tokens[i + 1])));
                }
                let tks = create_document_tokens(a, &tokens[i + 1..])?;
                ret.extend(tks);
                return Ok(ret);
            }
            _ => {}
        }
    }
    ret.push(new_pt(None, Some(new_group(GT::Document, tokens.to_vec()))));
    Ok(ret)
}

// ---------------------------------------------------------------------------------------
// Parser context (parser/context.go).

struct TokenRef {
    tokens: Vec<PT>,
    idx: usize,
}

#[derive(Clone)]
struct Ctx {
    tref: Rc<RefCell<TokenRef>>,
    path: String,
    is_flow: bool,
}

fn normalize_path(path: &str) -> String {
    if ["$", "*", ".", "[", "]"].iter().any(|c| path.contains(c)) {
        return format!("'{path}'");
    }
    path.to_string()
}

impl Ctx {
    fn current(&self) -> Option<PT> {
        let r = self.tref.borrow();
        r.tokens.get(r.idx).cloned()
    }
    fn next_token(&self) -> Option<PT> {
        let r = self.tref.borrow();
        r.tokens.get(r.idx + 1).cloned()
    }
    fn is_token_not_found(&self) -> bool {
        self.current().is_none()
    }
    fn with_group(&self, g: &GroupRef) -> Ctx {
        Ctx {
            tref: Rc::new(RefCell::new(TokenRef {
                tokens: g.borrow().tokens.clone(),
                idx: 0,
            })),
            path: self.path.clone(),
            is_flow: self.is_flow,
        }
    }
    fn with_tokens(&self, tokens: Vec<PT>) -> Ctx {
        Ctx {
            tref: Rc::new(RefCell::new(TokenRef { tokens, idx: 0 })),
            path: self.path.clone(),
            is_flow: self.is_flow,
        }
    }
    fn with_child(&self, path: &str) -> Ctx {
        Ctx {
            tref: self.tref.clone(),
            path: format!("{}.{}", self.path, normalize_path(path)),
            is_flow: self.is_flow,
        }
    }
    fn with_index(&self, idx: usize) -> Ctx {
        Ctx {
            tref: self.tref.clone(),
            path: format!("{}[{}]", self.path, idx),
            is_flow: self.is_flow,
        }
    }
    fn with_flow(&self, f: bool) -> Ctx {
        Ctx {
            tref: self.tref.clone(),
            path: self.path.clone(),
            is_flow: f,
        }
    }
    fn go_next(&self) {
        let mut r = self.tref.borrow_mut();
        let size = r.tokens.len();
        if size <= r.idx + 1 {
            r.idx = size;
        } else {
            r.idx += 1;
        }
    }
    fn next(&self) -> bool {
        let r = self.tref.borrow();
        r.idx < r.tokens.len()
    }

    fn create_implicit_null_token(&self, a: &mut Arena, base: &PT) -> Result<PT> {
        let base = raw(base).ok_or_else(panic_unsupported)?;
        let mut pos = a.get(base).pos;
        pos.column += 1;
        let mut t = tk::new_token("null", " null", pos)?;
        t.typ = TT::ImplicitNull;
        let id = a.alloc(t);
        Ok(new_pt(Some(id), None))
    }

    fn insert_null_token(&self, a: &mut Arena, t: &PT) -> Result<PT> {
        let null = self.create_implicit_null_token(a, t)?;
        self.insert_token(a, &null)?;
        self.go_next();
        Ok(null)
    }

    fn add_null_value_token(&self, a: &mut Arena, t: &PT) -> Result<PT> {
        let null = self.create_implicit_null_token(a, t)?;
        let rid = raw(&null).ok_or_else(panic_unsupported)?;
        a.get_mut(rid).pos.column += 1;
        self.add_token(a, &null)?;
        self.go_next();
        Ok(null)
    }

    fn insert_token(&self, a: &mut Arena, t: &PT) -> Result<()> {
        let mut r = self.tref.borrow_mut();
        let idx = r.idx;
        let size = r.tokens.len();
        if size < idx {
            return Ok(());
        }
        let tid = raw(t).ok_or_else(panic_unsupported)?;
        if size == idx {
            let cur = r
                .tokens
                .get(size.wrapping_sub(1))
                .cloned()
                .ok_or_else(panic_unsupported)?;
            let cid = raw(&cur).ok_or_else(panic_unsupported)?;
            a.get_mut(tid).next = Some(cid);
            a.get_mut(cid).prev = Some(tid);
            r.tokens.push(t.clone());
            return Ok(());
        }
        let cur = r.tokens[idx].clone();
        let cid = raw(&cur).ok_or_else(panic_unsupported)?;
        a.get_mut(tid).next = Some(cid);
        a.get_mut(cid).prev = Some(tid);
        r.tokens.insert(idx, t.clone());
        Ok(())
    }

    fn add_token(&self, a: &mut Arena, t: &PT) -> Result<()> {
        let mut r = self.tref.borrow_mut();
        let mut last = r.tokens.last().cloned().ok_or_else(panic_unsupported)?;
        if let Some(g) = group_of(&last) {
            last = group_last(&g).ok_or_else(panic_unsupported)?;
        }
        let lid = raw(&last).ok_or_else(panic_unsupported)?;
        let tid = raw(t).ok_or_else(panic_unsupported)?;
        a.get_mut(lid).next = Some(tid);
        a.get_mut(tid).prev = Some(lid);
        r.tokens.push(t.clone());
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// The parser (parser/parser.go).

struct Parser<'a> {
    a: &'a mut Arena,
    path_map: HashMap<String, TokId>,
}

fn str_node(a: &Arena, id: TokId) -> Node {
    Node::Str {
        tok: id,
        value: a.get(id).value.clone(),
    }
}

impl Parser<'_> {
    fn parse_document(&mut self, ctx: &Ctx, doc: &GroupRef) -> Result<Option<Node>> {
        let tokens = doc.borrow().tokens.clone();
        if tokens.is_empty() {
            return Ok(None);
        }
        self.path_map.clear();
        let mut toks = tokens;
        if typ(self.a, toks.first()) == TT::DocumentHeader {
            toks.remove(0);
        }
        // The DocumentEnd check reads the group's last token (before the header removal).
        let last_is_end = {
            let g = doc.borrow();
            typ(self.a, g.tokens.last()) == TT::DocumentEnd
        };
        if last_is_end {
            toks.pop();
        }
        if toks.is_empty() {
            return Ok(None);
        }
        let c = ctx.with_tokens(toks);
        let cur = c.current().ok_or_else(panic_unsupported)?;
        let node = self.parse_token(&c, Some(cur))?;
        if c.next() {
            let cur = c.current();
            return Err(syntax(
                self.a,
                "value is not allowed in this context",
                cur.as_ref().and_then(raw),
            ));
        }
        Ok(Some(node))
    }

    fn parse_token(&mut self, ctx: &Ctx, t: Option<PT>) -> Result<Node> {
        let t = t.ok_or_else(panic_unsupported)?;
        match group_type(Some(&t)) {
            GT::MapKey | GT::MapKeyValue => return self.parse_map(ctx).map(Node::Mapping),
            GT::Literal | GT::Folded => {
                let g = group_of(&t).ok_or_else(panic_unsupported)?;
                let n = self.parse_literal(&ctx.with_group(&g))?;
                ctx.go_next();
                return Ok(n);
            }
            _ => {}
        }
        match typ(self.a, Some(&t)) {
            TT::MappingStart => {
                return self.parse_flow_map(&ctx.with_flow(true)).map(Node::Mapping);
            }
            TT::SequenceStart => {
                return self
                    .parse_flow_sequence(&ctx.with_flow(true))
                    .map(Node::Sequence);
            }
            TT::SequenceEntry => return self.parse_sequence(ctx).map(Node::Sequence),
            TT::SequenceEnd => {
                return Err(syntax(
                    self.a,
                    "could not find '[' character corresponding to ']'",
                    raw(&t),
                ));
            }
            TT::MappingEnd => {
                return Err(syntax(
                    self.a,
                    "could not find '{' character corresponding to '}'",
                    raw(&t),
                ));
            }
            TT::MappingValue => {
                return Err(syntax(self.a, "found an invalid key for this map", raw(&t)));
            }
            _ => {}
        }
        let n = self.parse_scalar_value(ctx, &t)?;
        ctx.go_next();
        Ok(n)
    }

    fn parse_scalar_value(&mut self, ctx: &Ctx, t: &PT) -> Result<Node> {
        if let Some(g) = group_of(t) {
            let gt = g.borrow().typ;
            return match gt {
                GT::Literal | GT::Folded => self.parse_literal(&ctx.with_group(&g)),
                _ => Err(syntax(self.a, "unexpected scalar value", raw(t))),
            };
        }
        let id = raw(t).ok_or_else(panic_unsupported)?;
        Ok(match self.a.get(id).typ {
            TT::MergeKey => Node::MergeKey(id),
            TT::Null | TT::ImplicitNull => Node::Null(id),
            TT::Bool => Node::Bool(id),
            TT::Integer | TT::BinaryInteger | TT::OctetInteger | TT::HexInteger => {
                Node::Integer(id)
            }
            TT::Float => Node::Float(id),
            TT::Infinity => Node::Infinity(id),
            TT::Nan => Node::Nan(id),
            TT::String | TT::SingleQuote | TT::DoubleQuote => str_node(self.a, id),
            _ => return Err(syntax(self.a, "unexpected scalar value type", Some(id))),
        })
    }

    fn parse_flow_map(&mut self, ctx: &Ctx) -> Result<MappingNode> {
        let start = ctx.current().and_then(|t| raw(&t));
        let mut node = MappingNode {
            start,
            end: None,
            is_flow: true,
            values: Vec::new(),
        };
        ctx.go_next();
        let mut is_first = true;
        while ctx.next() {
            let t = ctx.current().ok_or_else(panic_unsupported)?;
            if typ(self.a, Some(&t)) == TT::MappingEnd {
                node.end = raw(&t);
                break;
            }
            let mut entry = false;
            if typ(self.a, Some(&t)) == TT::CollectEntry {
                entry = true;
                ctx.go_next();
            } else if !is_first {
                return Err(syntax(self.a, "',' or '}' must be specified", raw(&t)));
            }
            let _ = entry;
            if let Some(t2) = ctx.current()
                && typ(self.a, Some(&t2)) == TT::MappingEnd
            {
                node.end = raw(&t2);
                break;
            }
            let map_key_tk = ctx.current();
            match group_type(map_key_tk.as_ref()) {
                GT::MapKeyValue => {
                    let mk = map_key_tk.ok_or_else(panic_unsupported)?;
                    let g = group_of(&mk).ok_or_else(panic_unsupported)?;
                    let v = self.parse_map_key_value(&ctx.with_group(&g), &g)?;
                    node.values.push(v);
                    ctx.go_next();
                }
                GT::MapKey => {
                    let mk = map_key_tk.ok_or_else(panic_unsupported)?;
                    let g = group_of(&mk).ok_or_else(panic_unsupported)?;
                    let key = self.parse_map_key(&ctx.with_group(&g), &g)?;
                    let kt = self.map_key_text(&key);
                    let c = ctx.with_child(&kt);
                    let colon = group_last(&g).ok_or_else(panic_unsupported)?;
                    if self.is_flow_map_delim(c.next_token().as_ref()) {
                        let nt = c.insert_null_token(self.a, &colon)?;
                        let value = Node::Null(raw(&nt).ok_or_else(panic_unsupported)?);
                        node.values.push(MappingValueNode {
                            start: raw(&colon),
                            key: Box::new(key),
                            value: Box::new(value),
                        });
                        c.go_next();
                    } else {
                        c.go_next();
                        if c.is_token_not_found() {
                            return Err(syntax(self.a, "could not find map value", raw(&colon)));
                        }
                        let value = self.parse_token(&c, c.current())?;
                        node.values.push(MappingValueNode {
                            start: raw(&colon),
                            key: Box::new(key),
                            value: Box::new(value),
                        });
                    }
                }
                _ => {
                    if !self.is_flow_map_delim(ctx.next_token().as_ref()) {
                        let err_tk = map_key_tk.clone().unwrap_or(t.clone());
                        return Err(syntax(
                            self.a,
                            "could not find flow map content",
                            raw(&err_tk),
                        ));
                    }
                    let mk = map_key_tk.ok_or_else(panic_unsupported)?;
                    let key = self.parse_scalar_value(ctx, &mk)?;
                    let nt = ctx.insert_null_token(self.a, &mk)?;
                    let value = Node::Null(raw(&nt).ok_or_else(panic_unsupported)?);
                    node.values.push(MappingValueNode {
                        start: raw(&mk),
                        key: Box::new(key),
                        value: Box::new(value),
                    });
                    ctx.go_next();
                }
            }
            is_first = false;
        }
        if node.end.is_none() {
            return Err(syntax(
                self.a,
                "could not find flow mapping end token '}'",
                node.start,
            ));
        }
        ctx.go_next();
        Ok(node)
    }

    fn is_flow_map_delim(&self, t: Option<&PT>) -> bool {
        matches!(typ(self.a, t), TT::MappingEnd | TT::CollectEntry)
    }

    fn is_map_token(&self, t: &PT) -> bool {
        match group_of(t) {
            None => matches!(typ(self.a, Some(t)), TT::MappingStart | TT::MappingEnd),
            Some(g) => matches!(g.borrow().typ, GT::MapKey | GT::MapKeyValue),
        }
    }

    fn parse_map(&mut self, ctx: &Ctx) -> Result<MappingNode> {
        let key_tk = ctx.current().ok_or_else(panic_unsupported)?;
        let Some(key_group) = group_of(&key_tk) else {
            return Err(syntax(self.a, "unexpected map key", raw(&key_tk)));
        };
        let key_value_node = if key_group.borrow().typ == GT::MapKeyValue {
            let n = self.parse_map_key_value(&ctx.with_group(&key_group), &key_group)?;
            ctx.go_next();
            self.validate_map_key_value_next_token(ctx, &key_tk, ctx.current().as_ref())?;
            n
        } else {
            let key = self.parse_map_key(&ctx.with_group(&key_group), &key_group)?;
            ctx.go_next();
            let value_tk = ctx.current();
            if line(self.a, Some(&key_tk)) == line(self.a, value_tk.as_ref())
                && typ(self.a, value_tk.as_ref()) == TT::SequenceEntry
            {
                return Err(syntax(
                    self.a,
                    "block sequence entries are not allowed in this context",
                    value_tk.as_ref().and_then(raw),
                ));
            }
            let kt = self.map_key_text(&key);
            let c = ctx.with_child(&kt);
            let colon = group_last(&key_group).ok_or_else(panic_unsupported)?;
            let value = self.parse_map_value(&c, &key, &colon)?;
            MappingValueNode {
                start: raw(&colon),
                key: Box::new(key),
                value: Box::new(value),
            }
        };
        let mut map_node = MappingNode {
            start: key_value_node.start,
            end: None,
            is_flow: false,
            values: vec![key_value_node],
        };
        let key_col = column(self.a, Some(&key_tk));
        let mut t = ctx.current();
        while column(self.a, t.as_ref()) == key_col {
            let cur = t.clone().ok_or_else(panic_unsupported)?;
            let ty = typ(self.a, Some(&cur));
            if ctx.is_flow && ty == TT::SequenceEnd {
                break;
            }
            if !self.is_map_token(&cur) {
                return Err(syntax(self.a, "non-map value is specified", raw(&cur)));
            }
            if ty == TT::MappingEnd {
                ctx.go_next();
                break;
            }
            let node = self.parse_map(ctx)?;
            map_node.values.extend(node.values);
            t = ctx.current();
        }
        Ok(map_node)
    }

    fn validate_map_key_value_next_token(
        &self,
        ctx: &Ctx,
        key_tk: &PT,
        t: Option<&PT>,
    ) -> Result<()> {
        let Some(t) = t else {
            return Ok(());
        };
        if column(self.a, Some(t)) <= column(self.a, Some(key_tk)) {
            return Ok(());
        }
        if ctx.is_flow && matches!(typ(self.a, Some(t)), TT::CollectEntry | TT::SequenceEnd) {
            return Ok(());
        }
        Err(syntax(
            self.a,
            "value is not allowed in this context. map key-value is pre-defined",
            raw(t),
        ))
    }

    fn parse_map_key_value(&mut self, ctx: &Ctx, g: &GroupRef) -> Result<MappingValueNode> {
        if g.borrow().typ != GT::MapKeyValue {
            let r = g.borrow().tokens.first().and_then(raw);
            return Err(syntax(self.a, "unexpected map key-value pair", r));
        }
        let first = group_first(g).ok_or_else(panic_unsupported)?;
        let Some(key_group) = group_of(&first) else {
            let r = g.borrow().tokens.first().and_then(raw);
            return Err(syntax(self.a, "unexpected map key", r));
        };
        let key = self.parse_map_key(&ctx.with_group(&key_group), &key_group)?;
        let kt = self.map_key_text(&key);
        let c = ctx.with_child(&kt);
        let value = self.parse_token(&c, group_last(g))?;
        let colon = group_last(&key_group).ok_or_else(panic_unsupported)?;
        Ok(MappingValueNode {
            start: raw(&colon),
            key: Box::new(key),
            value: Box::new(value),
        })
    }

    fn parse_map_key(&mut self, ctx: &Ctx, g: &GroupRef) -> Result<Node> {
        if g.borrow().typ != GT::MapKey {
            let r = g.borrow().tokens.first().and_then(raw);
            return Err(syntax(self.a, "unexpected map key", r));
        }
        let first = group_first(g).ok_or_else(panic_unsupported)?;
        let last = group_last(g).ok_or_else(panic_unsupported)?;
        if typ(self.a, Some(&first)) == TT::MappingKey {
            return Err(unsupported("an explicit '?' map key"));
        }
        if typ(self.a, Some(&last)) != TT::MappingValue {
            return Err(syntax(
                self.a,
                "expected map key-value delimiter ':'",
                raw(&last),
            ));
        }
        let key = self.parse_scalar_value(ctx, &first)?;
        let kt = self.map_key_text(&key);
        let key_path = ctx.with_child(&kt).path;
        let ktok = key.token().ok_or_else(panic_unsupported)?;
        self.validate_map_key(ctx, ktok, &key_path, &last)?;
        self.path_map.insert(key_path, ktok);
        Ok(key)
    }

    fn validate_map_key(&self, ctx: &Ctx, t: TokId, key_path: &str, colon: &PT) -> Result<()> {
        if let Some(&n) = self.path_map.get(key_path) {
            let pos = self.a.get(n).pos;
            let msg = format!(
                "mapping key {} already defined at [{}:{}]",
                super::gostr::go_quote(&self.a.get(t).value),
                pos.line,
                pos.column
            );
            return Err(syntax(self.a, &msg, Some(t)));
        }
        let tok = self.a.get(t);
        let origin = tok.origin.trim_start_matches([' ', '\r', '\n']);
        if ctx.is_flow {
            if tok.typ == TT::String {
                let origin = origin.trim_end_matches([' ', '\r', '\n']);
                if tok.pos.line + new_line_character_num(origin) != line(self.a, Some(colon)) {
                    return Err(syntax(
                        self.a,
                        "map key definition includes an implicit line break",
                        Some(t),
                    ));
                }
            }
            return Ok(());
        }
        if !matches!(tok.typ, TT::String | TT::SingleQuote | TT::DoubleQuote) {
            return Ok(());
        }
        if new_line_character_num(origin) > 0 {
            return Err(syntax(self.a, "unexpected key name", Some(t)));
        }
        Ok(())
    }

    fn map_key_text(&self, n: &Node) -> String {
        match n.token() {
            Some(t) => self.a.get(t).value.clone(),
            None => String::new(),
        }
    }

    fn parse_map_value(&mut self, ctx: &Ctx, key: &Node, colon: &PT) -> Result<Node> {
        let Some(t) = ctx.current() else {
            let nt = ctx.add_null_value_token(self.a, colon)?;
            return Ok(Node::Null(raw(&nt).ok_or_else(panic_unsupported)?));
        };
        let ktok = key.token().ok_or_else(panic_unsupported)?;
        let key_col = self.a.get(ktok).pos.column;
        let key_line = self.a.get(ktok).pos.line;
        let tcol = column(self.a, Some(&t));
        if tcol != key_col
            && line(self.a, Some(&t)) == key_line
            && matches!(group_type(Some(&t)), GT::MapKey | GT::MapKeyValue)
        {
            return Err(syntax(
                self.a,
                "mapping value is not allowed in this context",
                raw(&t),
            ));
        }
        if tcol == key_col && self.is_map_token(&t) {
            let nt = ctx.insert_null_token(self.a, colon)?;
            return Ok(Node::Null(raw(&nt).ok_or_else(panic_unsupported)?));
        }
        if tcol < key_col {
            let nt = ctx.insert_null_token(self.a, colon)?;
            return Ok(Node::Null(raw(&nt).ok_or_else(panic_unsupported)?));
        }
        self.parse_token(ctx, ctx.current())
    }

    fn parse_literal(&mut self, ctx: &Ctx) -> Result<Node> {
        let start_pt = ctx.current().ok_or_else(panic_unsupported)?;
        let start = raw(&start_pt).ok_or_else(panic_unsupported)?;
        ctx.go_next();
        let Some(t) = ctx.current() else {
            let pos = self.a.get(start).pos;
            let tok = tk::new_token("", "", pos)?;
            let id = self.a.alloc(tok);
            return Ok(Node::Literal {
                start,
                value_tok: id,
            });
        };
        let value = self.parse_token(ctx, Some(t))?;
        match value {
            Node::Str { tok, .. } => Ok(Node::Literal {
                start,
                value_tok: tok,
            }),
            other => Err(syntax(
                self.a,
                "unexpected token. required string token",
                other.token(),
            )),
        }
    }

    fn parse_flow_sequence(&mut self, ctx: &Ctx) -> Result<SequenceNode> {
        let start = ctx.current().and_then(|t| raw(&t));
        let mut node = SequenceNode {
            start,
            end: None,
            is_flow: true,
            values: Vec::new(),
        };
        ctx.go_next();
        let mut is_first = true;
        while ctx.next() {
            let t = ctx.current().ok_or_else(panic_unsupported)?;
            if typ(self.a, Some(&t)) == TT::SequenceEnd {
                node.end = raw(&t);
                break;
            }
            if typ(self.a, Some(&t)) == TT::CollectEntry {
                if is_first {
                    return Err(syntax(
                        self.a,
                        "expected sequence element, but found ','",
                        raw(&t),
                    ));
                }
                ctx.go_next();
            } else if !is_first {
                return Err(syntax(self.a, "',' or ']' must be specified", raw(&t)));
            }
            if let Some(t2) = ctx.current()
                && typ(self.a, Some(&t2)) == TT::SequenceEnd
            {
                node.end = raw(&t2);
                break;
            }
            if ctx.is_token_not_found() {
                break;
            }
            let c = ctx.with_index(node.values.len());
            let value = self.parse_token(&c, c.current())?;
            node.values.push(value);
            is_first = false;
        }
        if node.end.is_none() {
            return Err(syntax(
                self.a,
                "sequence end token ']' not found",
                node.start,
            ));
        }
        ctx.go_next();
        Ok(node)
    }

    fn parse_sequence(&mut self, ctx: &Ctx) -> Result<SequenceNode> {
        let seq_tk = ctx.current().ok_or_else(panic_unsupported)?;
        let mut seq = SequenceNode {
            start: raw(&seq_tk),
            end: None,
            is_flow: false,
            values: Vec::new(),
        };
        let seq_col = column(self.a, Some(&seq_tk));
        let mut t = Some(seq_tk.clone());
        while typ(self.a, t.as_ref()) == TT::SequenceEntry && column(self.a, t.as_ref()) == seq_col
        {
            let cur = t.clone().ok_or_else(panic_unsupported)?;
            ctx.go_next();
            let c = ctx.with_index(seq.values.len());
            let value = self.parse_sequence_value(&c, &cur)?;
            seq.values.push(value);
            t = ctx.current();
        }
        Ok(seq)
    }

    fn parse_sequence_value(&mut self, ctx: &Ctx, seq_tk: &PT) -> Result<Node> {
        let Some(t) = ctx.current() else {
            let nt = ctx.add_null_value_token(self.a, seq_tk)?;
            return Ok(Node::Null(raw(&nt).ok_or_else(panic_unsupported)?));
        };
        let seq_col = column(self.a, Some(seq_tk));
        let tcol = column(self.a, Some(&t));
        if tcol == seq_col && typ(self.a, Some(&t)) == TT::SequenceEntry {
            let nt = ctx.insert_null_token(self.a, seq_tk)?;
            return Ok(Node::Null(raw(&nt).ok_or_else(panic_unsupported)?));
        }
        if tcol < seq_col {
            let nt = ctx.insert_null_token(self.a, seq_tk)?;
            return Ok(Node::Null(raw(&nt).ok_or_else(panic_unsupported)?));
        }
        self.parse_token(ctx, ctx.current())
    }
}

fn new_line_character_num(src: &str) -> i64 {
    let b = src.as_bytes();
    let mut num = 0;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\r' => {
                if i + 1 < b.len() && b[i + 1] == b'\n' {
                    i += 1;
                }
                num += 1;
            }
            b'\n' => num += 1,
            _ => {}
        }
        i += 1;
    }
    num
}

/// Go `encoder.encodeDocument`: `parser.ParseBytes(doc, 0)`, then the first document
/// with a body. `Ok(None)` when no document has a body.
pub fn parse_document_body(a: &mut Arena, doc: &str) -> Result<Option<Node>> {
    let ids = tokenize(a, doc)?;
    // Parse: the first invalid token is a syntax error.
    for &id in &ids {
        if a.get(id).typ == TT::Invalid {
            let msg = a.get(id).error.clone();
            return Err(syntax(a, &msg, Some(id)));
        }
    }
    for &id in &ids {
        match a.get(id).typ {
            TT::Comment => return Err(unsupported("a comment")),
            TT::Anchor | TT::Alias => return Err(unsupported("an anchor or alias")),
            TT::Tag => return Err(unsupported("a tag")),
            TT::Directive => return Err(unsupported("a directive")),
            TT::MappingKey => return Err(unsupported("an explicit '?' map key")),
            _ => {}
        }
    }
    let pts: Vec<PT> = ids.iter().map(|&id| new_pt(Some(id), None)).collect();
    let pts = create_literal_and_folded_token_groups(a, pts);
    let pts = create_map_key_by_mapping_value(a, pts)?;
    let pts = create_map_key_value_token_groups(a, pts);
    let docs = create_document_tokens(a, &pts)?;
    let root = Ctx {
        tref: Rc::new(RefCell::new(TokenRef {
            tokens: Vec::new(),
            idx: 0,
        })),
        path: "$".into(),
        is_flow: false,
    };
    let mut p = Parser {
        a,
        path_map: HashMap::new(),
    };
    let mut bodies = Vec::new();
    for d in &docs {
        let g = group_of(d).ok_or_else(panic_unsupported)?;
        bodies.push(p.parse_document(&root, &g)?);
    }
    Ok(bodies.into_iter().flatten().next())
}
