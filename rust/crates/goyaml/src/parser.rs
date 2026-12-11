//! Port of goccy/go-yaml v1.19.2 `parser` (parser.go, token.go grouping, context.go,
//! node.go) plus `internal/errors` syntax error formatting.
//!
//! Comments are dropped as `ParseBytes(src, 0)` does (no `ParseComments` mode).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::ast::{MappingNode, MappingValueNode, Node, SequenceNode};
use crate::gostr::go_quote;
use crate::printer::format_error;
use crate::scanner::tokenize;
use crate::token::{self as tk, Arena, TT, TokId};
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GT {
    None,
    Directive,
    DirectiveName,
    Document,
    Anchor,
    AnchorName,
    Alias,
    Literal,
    Folded,
    ScalarTag,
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
    /// For a document group: the offset of `tokens` in the array that
    /// `createDocumentTokens` sliced it from, when Go's group is such a slice (see
    /// [`DocArray`]); `None` when Go's group has an array of its own.
    base: Option<usize>,
}

fn new_pt(token: Option<TokId>, group: Option<GroupRef>) -> PT {
    Rc::new(RefCell::new(PTok { token, group }))
}

fn grp(typ: GT, tokens: Vec<PT>) -> PT {
    new_pt(
        None,
        Some(Rc::new(RefCell::new(Group {
            typ,
            tokens,
            base: None,
        }))),
    )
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

fn raw_opt(t: Option<&PT>) -> Option<TokId> {
    t.and_then(raw)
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

/// The goccy/go-yaml parser dereferences a nil value here: Go panics (ADR-024).
fn panic_unsupported() -> Error {
    Error::Unsupported(godiag::crash::nil_dereference())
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

fn is_flow_type(a: &Arena, t: &PT) -> bool {
    matches!(
        typ(a, Some(t)),
        TT::MappingStart | TT::MappingEnd | TT::SequenceStart | TT::SequenceEntry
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
            ret.push(grp(gt, tks));
            i += 2;
            continue;
        }
        ret.push(t.clone());
        i += 1;
    }
    ret
}

fn create_anchor_and_alias_token_groups(a: &Arena, tokens: Vec<PT>) -> Result<Vec<PT>> {
    let mut ret = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        match typ(a, Some(t)) {
            TT::Anchor => {
                if i + 1 >= tokens.len() {
                    return Err(syntax(a, "undefined anchor name", raw(t)));
                }
                if i + 2 >= tokens.len() {
                    return Err(syntax(a, "undefined anchor value", raw(t)));
                }
                let anchor_name = grp(GT::AnchorName, vec![t.clone(), tokens[i + 1].clone()]);
                let value_tk = &tokens[i + 2];
                let same_line = line(a, Some(t)) == line(a, Some(value_tk));
                if same_line && typ(a, Some(value_tk)) == TT::SequenceEntry {
                    return Err(syntax(
                        a,
                        "sequence entries are not allowed after anchor on the same line",
                        raw(value_tk),
                    ));
                }
                if same_line && is_scalar_type(a, value_tk) {
                    ret.push(grp(GT::Anchor, vec![anchor_name, value_tk.clone()]));
                    i += 1;
                } else {
                    ret.push(anchor_name);
                }
                i += 2;
            }
            TT::Alias => {
                if i + 1 == tokens.len() {
                    return Err(syntax(a, "undefined alias name", raw(t)));
                }
                ret.push(grp(GT::Alias, vec![t.clone(), tokens[i + 1].clone()]));
                i += 2;
            }
            _ => {
                ret.push(t.clone());
                i += 1;
            }
        }
    }
    Ok(ret)
}

fn create_scalar_tag_token_groups(a: &Arena, tokens: Vec<PT>) -> Result<Vec<PT>> {
    let mut ret = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        if typ(a, Some(t)) != TT::Tag {
            ret.push(t.clone());
            i += 1;
            continue;
        }
        let tag_value = raw(t).map(|id| a.get(id).value.clone()).unwrap_or_default();
        let next = tokens.get(i + 1);
        if tag_value.starts_with("!!") {
            match tag_value.as_str() {
                "!!int" | "!!float" | "!!str" | "!!binary" | "!!timestamp" | "!!bool"
                | "!!null" => {
                    let Some(n) = next else {
                        ret.push(t.clone());
                        i += 1;
                        continue;
                    };
                    if line(a, Some(t)) != line(a, Some(n)) || group_type(Some(n)) == GT::AnchorName
                    {
                        ret.push(t.clone());
                        i += 1;
                        continue;
                    }
                    if is_scalar_type(a, n) {
                        ret.push(grp(GT::ScalarTag, vec![t.clone(), n.clone()]));
                        i += 2;
                    } else {
                        ret.push(t.clone());
                        i += 1;
                    }
                }
                "!!merge" => {
                    let Some(n) = next else {
                        ret.push(t.clone());
                        i += 1;
                        continue;
                    };
                    if line(a, Some(t)) != line(a, Some(n)) || group_type(Some(n)) == GT::AnchorName
                    {
                        ret.push(t.clone());
                        i += 1;
                        continue;
                    }
                    if typ(a, Some(n)) != TT::MergeKey {
                        return Err(syntax(a, "could not find merge key", raw(n)));
                    }
                    ret.push(grp(GT::ScalarTag, vec![t.clone(), n.clone()]));
                    i += 2;
                }
                _ => {
                    ret.push(t.clone());
                    i += 1;
                }
            }
        } else {
            let Some(n) = next else {
                ret.push(t.clone());
                i += 1;
                continue;
            };
            if line(a, Some(t)) != line(a, Some(n))
                || group_type(Some(n)) == GT::AnchorName
                || is_flow_type(a, n)
            {
                ret.push(t.clone());
                i += 1;
                continue;
            }
            ret.push(grp(GT::ScalarTag, vec![t.clone(), n.clone()]));
            i += 2;
        }
    }
    Ok(ret)
}

fn create_anchor_with_scalar_tag_token_groups(a: &Arena, tokens: Vec<PT>) -> Result<Vec<PT>> {
    let mut ret = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        if group_type(Some(t)) == GT::AnchorName {
            let Some(value_tk) = tokens.get(i + 1) else {
                return Err(syntax(a, "undefined anchor value", raw(t)));
            };
            if line(a, Some(t)) == line(a, Some(value_tk))
                && group_type(Some(value_tk)) == GT::ScalarTag
            {
                ret.push(grp(GT::Anchor, vec![t.clone(), value_tk.clone()]));
                i += 2;
                continue;
            }
        }
        ret.push(t.clone());
        i += 1;
    }
    Ok(ret)
}

fn create_map_key_by_mapping_key(a: &Arena, tokens: Vec<PT>) -> Result<Vec<PT>> {
    let mut ret = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        if typ(a, Some(t)) == TT::MappingKey {
            let Some(n) = tokens.get(i + 1) else {
                return Err(syntax(a, "undefined map key", raw(t)));
            };
            ret.push(grp(GT::MapKey, vec![t.clone(), n.clone()]));
            i += 2;
            continue;
        }
        ret.push(t.clone());
        i += 1;
    }
    Ok(ret)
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
            let (tok, g) = {
                let b = map_key_tk.borrow();
                (b.token, b.group.clone())
            };
            let new_tk = new_pt(tok, g);
            let wrapped = grp(GT::MapKey, vec![new_tk, t.clone()]);
            let wg = group_of(&wrapped);
            let mut b = map_key_tk.borrow_mut();
            b.token = None;
            b.group = wg;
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
        if group_type(Some(t)) == GT::MapKey
            && let Some(value_tk) = tokens.get(i + 1)
            && line(a, Some(t)) == line(a, Some(value_tk))
            && group_type(Some(value_tk)) != GT::AnchorName
            && !(typ(a, Some(value_tk)) == TT::Tag && group_type(Some(value_tk)) != GT::ScalarTag)
            && (is_scalar_type(a, value_tk) || typ(a, Some(value_tk)) == TT::Tag)
        {
            ret.push(grp(GT::MapKeyValue, vec![t.clone(), value_tk.clone()]));
            i += 2;
            continue;
        }
        ret.push(t.clone());
        i += 1;
    }
    ret
}

fn create_directive_token_groups(a: &Arena, tokens: Vec<PT>) -> Result<Vec<PT>> {
    let mut ret = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        if typ(a, Some(t)) != TT::Directive {
            ret.push(t.clone());
            i += 1;
            continue;
        }
        let Some(n) = tokens.get(i + 1) else {
            return Err(syntax(a, "undefined directive value", raw(t)));
        };
        let directive_name = grp(GT::DirectiveName, vec![t.clone(), n.clone()]);
        i += 1;
        let mut value_tks = Vec::new();
        let mut j = i + 1;
        while j < tokens.len() {
            if line(a, Some(&tokens[j])) != line(a, Some(t)) {
                break;
            }
            value_tks.push(tokens[j].clone());
            i += 1;
            j += 1;
        }
        if i + 1 >= tokens.len() || typ(a, Some(&tokens[i + 1])) != TT::DocumentHeader {
            return Err(syntax(
                a,
                "unexpected directive value. document not started",
                raw(t),
            ));
        }
        if !value_tks.is_empty() {
            let mut tks = vec![directive_name];
            tks.extend(value_tks);
            ret.push(grp(GT::Directive, tks));
        } else {
            ret.push(directive_name);
        }
        i += 1;
    }
    Ok(ret)
}

/// A document group that is Go's `tokens[off:off+len]` slice of the grouped token array.
fn doc_slice(typ: GT, tokens: &[PT], off: usize) -> PT {
    let pt = grp(typ, tokens.to_vec());
    if let Some(g) = group_of(&pt) {
        g.borrow_mut().base = Some(off);
    }
    pt
}

/// `off` is the offset of `tokens` in the grouped token array (Go slices it, see
/// [`DocArray`]).
fn create_document_tokens(a: &Arena, tokens: &[PT], off: usize) -> Result<Vec<PT>> {
    let mut ret: Vec<PT> = Vec::new();
    for i in 0..tokens.len() {
        let t = &tokens[i];
        match typ(a, Some(t)) {
            TT::DocumentHeader => {
                if i != 0 {
                    ret.push(doc_slice(GT::None, &tokens[..i], off));
                }
                if i + 1 == tokens.len() {
                    ret.push(grp(GT::Document, vec![t.clone()]));
                    return Ok(ret);
                }
                if typ(a, Some(&tokens[i + 1])) == TT::DocumentHeader {
                    ret.push(grp(GT::Document, vec![t.clone()]));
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
                let tks = create_document_tokens(a, &tokens[i + 1..], off + i + 1)?;
                if let Some(first) = tks.first() {
                    let g = group_of(first).ok_or_else(panic_unsupported)?;
                    {
                        let mut gb = g.borrow_mut();
                        gb.typ = GT::Document;
                        // `append([]*Token{tk}, ...)`: an array of its own.
                        gb.tokens.insert(0, t.clone());
                        gb.base = None;
                    }
                    ret.extend(tks);
                    return Ok(ret);
                }
                ret.push(grp(GT::Document, vec![t.clone()]));
                return Ok(ret);
            }
            TT::DocumentEnd => {
                if i != 0 {
                    ret.push(doc_slice(GT::Document, &tokens[..=i], off));
                }
                if i + 1 == tokens.len() {
                    return Ok(ret);
                }
                if is_scalar_type(a, &tokens[i + 1]) {
                    return Err(syntax(a, "unexpected end content", raw(&tokens[i + 1])));
                }
                let tks = create_document_tokens(a, &tokens[i + 1..], off + i + 1)?;
                ret.extend(tks);
                return Ok(ret);
            }
            _ => {}
        }
    }
    ret.push(doc_slice(GT::Document, tokens, off));
    Ok(ret)
}

/// Go's document groups are slices of one array (`createDocumentTokens` slices the
/// grouped tokens; their capacity reaches the end of the array, whose capacity is the
/// length of `createDirectiveTokenGroups`' input), and the parser appends the implicit
/// null tokens it inserts to the document's slice. While that fits the capacity, `append`
/// writes in place: over a `...` that ended the document, then over the tokens of the
/// documents after it, which those documents then parse. This is that array.
struct DocArray {
    slots: Vec<Option<PT>>,
}

/// The document-level token slice of [`DocArray`] a [`TokenRef`] stands for.
struct Alias {
    off: usize,
    cap: usize,
    /// The tokens when an `append` first outgrew `cap` (Go copied them to a new array, and
    /// the shared one kept this state).
    frozen: Option<Vec<PT>>,
}

// ---------------------------------------------------------------------------------------
// Parser context (parser/context.go).

struct TokenRef {
    tokens: Vec<PT>,
    idx: usize,
    alias: Option<Alias>,
}

impl TokenRef {
    /// Before an `append` that makes the slice `len` long (see [`DocArray`]).
    fn grow_to(&mut self, len: usize) {
        if let Some(al) = &mut self.alias
            && al.frozen.is_none()
            && len > al.cap
        {
            al.frozen = Some(self.tokens.clone());
        }
    }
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
    fn with_tokens(&self, tokens: Vec<PT>) -> Ctx {
        Ctx {
            tref: Rc::new(RefCell::new(TokenRef {
                tokens,
                idx: 0,
                alias: None,
            })),
            path: self.path.clone(),
            is_flow: self.is_flow,
        }
    }
    fn with_group(&self, g: &GroupRef) -> Ctx {
        self.with_tokens(g.borrow().tokens.clone())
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
        r.grow_to(size + 1);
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
        let size = r.tokens.len();
        r.grow_to(size + 1);
        r.tokens.push(t.clone());
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// The parser (parser/parser.go, parser/node.go).

struct Parser<'a> {
    a: &'a mut Arena,
    depth: usize,
    path_map: HashMap<String, TokId>,
    yaml_version: String,
    secondary_tag_directive: bool,
}

fn str_node(a: &Arena, id: TokId) -> Node {
    Node::Str {
        tok: id,
        value: a.get(id).value.clone(),
    }
}

impl Parser<'_> {
    fn parse_document(
        &mut self,
        ctx: &Ctx,
        doc: &GroupRef,
        array: &mut DocArray,
    ) -> Result<Option<Node>> {
        let (mut tokens, base) = {
            let g = doc.borrow();
            (g.tokens.clone(), g.base)
        };
        // A slice of the shared array reads what earlier documents wrote over it.
        if let Some(off) = base {
            tokens = array
                .slots
                .get(off..off + tokens.len())
                .ok_or_else(panic_unsupported)?
                .iter()
                .map(|t| t.clone().ok_or_else(panic_unsupported))
                .collect::<Result<_>>()?;
        }
        if tokens.is_empty() {
            return Ok(None);
        }
        self.path_map.clear();
        let mut toks = tokens.clone();
        let mut alias = base.map(|off| Alias {
            off,
            cap: array.slots.len() - off,
            frozen: None,
        });
        if typ(self.a, tokens.first()) == TT::DocumentHeader {
            toks.remove(0);
            if let Some(al) = &mut alias {
                al.off += 1;
                al.cap -= 1;
            }
        }
        let has_end = typ(self.a, tokens.last()) == TT::DocumentEnd;
        if has_end {
            toks.pop();
        }
        let res = self.parse_document_tokens(ctx, toks, alias, array);
        if has_end {
            self.yaml_version.clear();
        }
        res
    }

    fn parse_document_tokens(
        &mut self,
        ctx: &Ctx,
        toks: Vec<PT>,
        alias: Option<Alias>,
        array: &mut DocArray,
    ) -> Result<Option<Node>> {
        if toks.is_empty() {
            return Ok(None);
        }
        let c = ctx.with_tokens(toks);
        c.tref.borrow_mut().alias = alias;
        let node = self.parse_token(&c, c.current())?;
        if c.next() {
            let cur = c.current();
            return Err(syntax(
                self.a,
                "value is not allowed in this context",
                raw_opt(cur.as_ref()),
            ));
        }
        // What the document's appends left in the shared array.
        let mut r = c.tref.borrow_mut();
        if let Some(al) = r.alias.take() {
            let written = al.frozen.unwrap_or_else(|| r.tokens.clone());
            for (i, t) in written.into_iter().enumerate() {
                if let Some(slot) = array.slots.get_mut(al.off + i) {
                    *slot = Some(t);
                }
            }
        }
        Ok(Some(node))
    }

    fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        if crate::stack::too_deep() {
            return Err(crate::stack::overflow());
        }
        Ok(())
    }

    fn parse_token(&mut self, ctx: &Ctx, t: Option<PT>) -> Result<Node> {
        self.enter()?;
        let r = self.parse_token_inner(ctx, t);
        self.depth -= 1;
        r
    }

    fn parse_map(&mut self, ctx: &Ctx) -> Result<MappingNode> {
        self.enter()?;
        let r = self.parse_map_inner(ctx);
        self.depth -= 1;
        r
    }

    fn parse_token_inner(&mut self, ctx: &Ctx, t: Option<PT>) -> Result<Node> {
        let t = t.ok_or_else(panic_unsupported)?;
        let g = group_of(&t);
        match group_type(Some(&t)) {
            GT::MapKey | GT::MapKeyValue => return self.parse_map(ctx).map(Node::Mapping),
            GT::Directive => {
                let g = g.ok_or_else(panic_unsupported)?;
                let n = self.parse_directive(&ctx.with_group(&g), &g)?;
                ctx.go_next();
                return Ok(n);
            }
            GT::DirectiveName => {
                let g = g.ok_or_else(panic_unsupported)?;
                let n = self.parse_directive_name(&ctx.with_group(&g))?;
                ctx.go_next();
                return Ok(n);
            }
            GT::Anchor => {
                let g = g.ok_or_else(panic_unsupported)?;
                let n = self.parse_anchor(&ctx.with_group(&g), &g)?;
                ctx.go_next();
                return Ok(n);
            }
            GT::AnchorName => {
                let g = g.ok_or_else(panic_unsupported)?;
                return self.parse_anchor_name_then_value(ctx, &g, &t);
            }
            GT::Alias => {
                let g = g.ok_or_else(panic_unsupported)?;
                let n = self.parse_alias(&ctx.with_group(&g))?;
                ctx.go_next();
                return Ok(n);
            }
            GT::Literal | GT::Folded => {
                let g = g.ok_or_else(panic_unsupported)?;
                let n = self.parse_literal(&ctx.with_group(&g))?;
                ctx.go_next();
                return Ok(n);
            }
            GT::ScalarTag => {
                let g = g.ok_or_else(panic_unsupported)?;
                let n = self.parse_tag(&ctx.with_group(&g))?;
                ctx.go_next();
                return Ok(n);
            }
            _ => {}
        }
        match typ(self.a, Some(&t)) {
            // Every entry point parses with mode 0 (`ParseBytes(src, 0)`: Go's decoder sets
            // ParseComments only for the CommentToMap option, which tbls never passes), so
            // comment tokens are filtered before grouping and never reach parseToken.
            TT::Comment => {
                return Err(crate::token::internal("comment token reached parseToken"));
            }
            TT::Tag => return self.parse_tag(ctx),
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
        let n = self.parse_scalar_value(ctx, Some(&t))?;
        ctx.go_next();
        Ok(n)
    }

    /// The `TokenGroupAnchorName` case of `parseToken` / `parseScalarValue`.
    fn parse_anchor_name_then_value(&mut self, ctx: &Ctx, g: &GroupRef, t: &PT) -> Result<Node> {
        let anchor = self.parse_anchor_name(&ctx.with_group(g))?;
        ctx.go_next();
        if ctx.is_token_not_found() {
            return Err(syntax(self.a, "could not find anchor value", raw(t)));
        }
        let value = self.parse_token(ctx, ctx.current())?;
        if matches!(value, Node::Anchor { .. }) {
            return Err(syntax(
                self.a,
                "anchors cannot be used consecutively",
                value.token(),
            ));
        }
        Ok(with_anchor_value(anchor, value))
    }

    fn parse_scalar_value(&mut self, ctx: &Ctx, t: Option<&PT>) -> Result<Node> {
        let t = t.ok_or_else(panic_unsupported)?;
        if let Some(g) = group_of(t) {
            let gt = g.borrow().typ;
            return match gt {
                GT::Anchor => self.parse_anchor(&ctx.with_group(&g), &g),
                GT::AnchorName => self.parse_anchor_name_then_value(ctx, &g, t),
                GT::Alias => self.parse_alias(&ctx.with_group(&g)),
                GT::Literal | GT::Folded => self.parse_literal(&ctx.with_group(&g)),
                GT::ScalarTag => self.parse_tag(&ctx.with_group(&g)),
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
            TT::Tag => return self.parse_scalar_tag(ctx),
            _ => return Err(syntax(self.a, "unexpected scalar value type", Some(id))),
        })
    }

    fn parse_flow_map(&mut self, ctx: &Ctx) -> Result<MappingNode> {
        let start = raw_opt(ctx.current().as_ref());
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
            let mut entry_tk = None;
            if typ(self.a, Some(&t)) == TT::CollectEntry {
                entry_tk = raw(&t);
                ctx.go_next();
            } else if !is_first {
                return Err(syntax(self.a, "',' or '}' must be specified", raw(&t)));
            }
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
                    let v = self.parse_map_key_value(&ctx.with_group(&g), &g, entry_tk)?;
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
                            collect_entry: entry_tk,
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
                            collect_entry: entry_tk,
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
                    let key = self.parse_scalar_value(ctx, Some(&mk))?;
                    let nt = ctx.insert_null_token(self.a, &mk)?;
                    let value = Node::Null(raw(&nt).ok_or_else(panic_unsupported)?);
                    node.values.push(MappingValueNode {
                        collect_entry: entry_tk,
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

    fn parse_map_inner(&mut self, ctx: &Ctx) -> Result<MappingNode> {
        let key_tk = ctx.current().ok_or_else(panic_unsupported)?;
        let key_value_node = self.parse_map_entry(ctx, &key_tk)?;
        let mut map_node = MappingNode {
            start: key_value_node.start,
            end: None,
            is_flow: false,
            values: vec![key_value_node],
        };
        // Go's parseMap parses each further entry by calling itself, and every nested call
        // keeps looping over the following entries of the same column, so Go recurses once
        // per entry. This loop is that recursion unrolled: `frames` counts the active Go
        // calls. A column change or a flow `]` ends every call at once (each re-checks the
        // same token); a `}` ends only the innermost one (it consumes the token).
        let key_col = column(self.a, Some(&key_tk));
        let mut frames = 1usize;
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
                frames -= 1;
                if frames == 0 {
                    break;
                }
                t = ctx.current();
                continue;
            }
            // The nested Go call: same depth bookkeeping as `parse_map`.
            self.enter()?;
            let r = self.parse_map_entry(ctx, &cur);
            self.depth -= 1;
            map_node.values.push(r?);
            frames += 1;
            t = ctx.current();
        }
        Ok(map_node)
    }

    /// The first part of Go's parseMap: the key-value entry at the current token.
    fn parse_map_entry(&mut self, ctx: &Ctx, key_tk: &PT) -> Result<MappingValueNode> {
        let key_tk = key_tk.clone();
        let Some(key_group) = group_of(&key_tk) else {
            return Err(syntax(self.a, "unexpected map key", raw(&key_tk)));
        };
        let key_value_node = if key_group.borrow().typ == GT::MapKeyValue {
            let n = self.parse_map_key_value(&ctx.with_group(&key_group), &key_group, None)?;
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
                    raw_opt(value_tk.as_ref()),
                ));
            }
            let kt = self.map_key_text(&key);
            let c = ctx.with_child(&kt);
            let colon = group_last(&key_group).ok_or_else(panic_unsupported)?;
            let value = self.parse_map_value(&c, &key, &colon)?;
            MappingValueNode {
                collect_entry: None,
                start: raw(&colon),
                key: Box::new(key),
                value: Box::new(value),
            }
        };
        Ok(key_value_node)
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

    fn parse_map_key_value(
        &mut self,
        ctx: &Ctx,
        g: &GroupRef,
        entry_tk: Option<TokId>,
    ) -> Result<MappingValueNode> {
        if g.borrow().typ != GT::MapKeyValue {
            let r = raw_opt(g.borrow().tokens.first());
            return Err(syntax(self.a, "unexpected map key-value pair", r));
        }
        let first = group_first(g).ok_or_else(panic_unsupported)?;
        let Some(key_group) = group_of(&first) else {
            let r = raw_opt(g.borrow().tokens.first());
            return Err(syntax(self.a, "unexpected map key", r));
        };
        let key = self.parse_map_key(&ctx.with_group(&key_group), &key_group)?;
        let kt = self.map_key_text(&key);
        let c = ctx.with_child(&kt);
        let value = self.parse_token(&c, group_last(g))?;
        let colon = group_last(&key_group).ok_or_else(panic_unsupported)?;
        Ok(MappingValueNode {
            collect_entry: entry_tk,
            start: raw(&colon),
            key: Box::new(key),
            value: Box::new(value),
        })
    }

    fn parse_map_key(&mut self, ctx: &Ctx, g: &GroupRef) -> Result<Node> {
        if g.borrow().typ != GT::MapKey {
            let r = raw_opt(g.borrow().tokens.first());
            return Err(syntax(self.a, "unexpected map key", r));
        }
        let first = group_first(g).ok_or_else(panic_unsupported)?;
        let last = group_last(g).ok_or_else(panic_unsupported)?;
        if typ(self.a, Some(&first)) == TT::MappingKey {
            let mut c = ctx.clone();
            if let Some(fg) = group_of(&first) {
                c = c.with_group(&fg);
            }
            let start = raw(&first).ok_or_else(panic_unsupported)?;
            c.go_next();
            if c.is_token_not_found() {
                return Err(syntax(
                    self.a,
                    "could not find value for mapping key",
                    Some(start),
                ));
            }
            let scalar = self.parse_scalar_value(&c, c.current().as_ref())?;
            let key_text = self.map_key_text(&scalar);
            let key_path = c.with_child(&key_text).path;
            let key = Node::MappingKey {
                start,
                value: Some(Box::new(scalar)),
            };
            self.validate_map_key(&c, start, &key_path, &last)?;
            self.path_map.insert(key_path, start);
            return Ok(key);
        }
        if typ(self.a, Some(&last)) != TT::MappingValue {
            return Err(syntax(
                self.a,
                "expected map key-value delimiter ':'",
                raw(&last),
            ));
        }
        let key = self.parse_scalar_value(ctx, Some(&first))?;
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
                go_quote(&self.a.get(t).value),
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

    /// Go `mapKeyText`.
    fn map_key_text(&self, n: &Node) -> String {
        match n {
            Node::MappingKey { value, .. }
            | Node::Tag { value, .. }
            | Node::Anchor { value, .. } => match value {
                Some(v) => self.map_key_text(v),
                None => String::new(),
            },
            Node::Alias { .. } => String::new(),
            _ => match n.token() {
                Some(t) => self.a.get(t).value.clone(),
                None => String::new(),
            },
        }
    }

    fn implicit_anchor(&mut self, ctx: &Ctx, t: &PT) -> Result<Node> {
        let null = ctx.create_implicit_null_token(self.a, t)?;
        let g = grp(GT::Anchor, vec![t.clone(), null]);
        let g = group_of(&g).ok_or_else(panic_unsupported)?;
        let n = self.parse_anchor(&ctx.with_group(&g), &g)?;
        ctx.go_next();
        Ok(n)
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
        let tline = line(self.a, Some(&t));
        let gt = group_type(Some(&t));
        if tcol != key_col && tline == key_line && matches!(gt, GT::MapKey | GT::MapKeyValue) {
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
        let next = ctx.next_token();
        if tline == key_line
            && gt == GT::AnchorName
            && column(self.a, next.as_ref()) == key_col
            && next.as_ref().map(|n| self.is_map_token(n)).unwrap_or(false)
        {
            return self.implicit_anchor(ctx, &t);
        }
        if tcol <= key_col && gt == GT::AnchorName {
            return Err(syntax(
                self.a,
                "anchor is not allowed in this context",
                raw(&t),
            ));
        }
        if tcol <= key_col && typ(self.a, Some(&t)) == TT::Tag {
            return Err(syntax(
                self.a,
                "tag is not allowed in this context",
                raw(&t),
            ));
        }
        if tcol < key_col {
            let nt = ctx.insert_null_token(self.a, colon)?;
            return Ok(Node::Null(raw(&nt).ok_or_else(panic_unsupported)?));
        }
        if tline == key_line && gt == GT::AnchorName && column(self.a, next.as_ref()) < key_col {
            return self.implicit_anchor(ctx, &t);
        }
        let value = self.parse_token(ctx, ctx.current())?;
        self.validate_anchor_value_in_map_or_seq(&value, key_col)?;
        Ok(value)
    }

    fn validate_anchor_value_in_map_or_seq(&self, value: &Node, col: i64) -> Result<()> {
        let Node::Anchor {
            start,
            value: Some(v),
            ..
        } = value
        else {
            return Ok(());
        };
        let Node::Tag {
            start: tag_start, ..
        } = &**v
        else {
            return Ok(());
        };
        let anchor_pos = self.a.get(*start).pos;
        let tag_pos = self.a.get(*tag_start).pos;
        if anchor_pos.line == tag_pos.line {
            return Ok(());
        }
        if tag_pos.column <= col {
            return Err(syntax(
                self.a,
                "tag is not allowed in this context",
                Some(*tag_start),
            ));
        }
        Ok(())
    }

    fn parse_anchor(&mut self, ctx: &Ctx, g: &GroupRef) -> Result<Node> {
        let first = group_first(g).ok_or_else(panic_unsupported)?;
        let name_group = group_of(&first).ok_or_else(panic_unsupported)?;
        let anchor = self.parse_anchor_name(&ctx.with_group(&name_group))?;
        ctx.go_next();
        if ctx.is_token_not_found() {
            return Err(syntax(
                self.a,
                "could not find anchor value",
                anchor.token(),
            ));
        }
        let value = self.parse_token(ctx, ctx.current())?;
        if matches!(value, Node::Anchor { .. }) {
            return Err(syntax(
                self.a,
                "anchors cannot be used consecutively",
                value.token(),
            ));
        }
        Ok(with_anchor_value(anchor, value))
    }

    fn parse_anchor_name(&mut self, ctx: &Ctx) -> Result<Node> {
        let start = raw_opt(ctx.current().as_ref()).ok_or_else(panic_unsupported)?;
        ctx.go_next();
        if ctx.is_token_not_found() {
            return Err(syntax(self.a, "could not find anchor value", Some(start)));
        }
        let name = self.parse_scalar_value(ctx, ctx.current().as_ref())?;
        Ok(Node::Anchor {
            start,
            name: Some(Box::new(name)),
            value: None,
        })
    }

    fn parse_alias(&mut self, ctx: &Ctx) -> Result<Node> {
        let start = raw_opt(ctx.current().as_ref()).ok_or_else(panic_unsupported)?;
        ctx.go_next();
        if ctx.is_token_not_found() {
            return Err(syntax(self.a, "could not find alias value", Some(start)));
        }
        let name = self.parse_scalar_value(ctx, ctx.current().as_ref())?;
        Ok(Node::Alias {
            start,
            value: Some(Box::new(name)),
        })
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

    fn parse_scalar_tag(&mut self, ctx: &Ctx) -> Result<Node> {
        let tag = self.parse_tag(ctx)?;
        let ok = matches!(&tag, Node::Tag { value: Some(v), .. } if v.is_scalar());
        if !ok {
            return Err(syntax(self.a, "specified not scalar tag", tag.token()));
        }
        Ok(tag)
    }

    fn parse_tag(&mut self, ctx: &Ctx) -> Result<Node> {
        let tag_tk = ctx.current();
        let start = raw_opt(tag_tk.as_ref()).ok_or_else(panic_unsupported)?;
        ctx.go_next();
        let value = if self.secondary_tag_directive {
            let id = raw_opt(ctx.current().as_ref()).ok_or_else(panic_unsupported)?;
            str_node(self.a, id)
        } else {
            self.parse_tag_value(ctx, start, ctx.current())?
        };
        Ok(Node::Tag {
            start,
            value: Some(Box::new(value)),
            directive: self.secondary_tag_directive,
        })
    }

    fn parse_tag_value(&mut self, ctx: &Ctx, tag_raw: TokId, t: Option<PT>) -> Result<Node> {
        let Some(t) = t else {
            let base = new_pt(Some(tag_raw), None);
            let nt = ctx.create_implicit_null_token(self.a, &base)?;
            return Ok(Node::Null(raw(&nt).ok_or_else(panic_unsupported)?));
        };
        let tag_value = self.a.get(tag_raw).value.clone();
        match tag_value.as_str() {
            "!!map" | "!!set" => {
                if !self.is_map_token(&t) {
                    return Err(syntax(self.a, "could not find map", raw(&t)));
                }
                if typ(self.a, Some(&t)) == TT::MappingStart {
                    return self.parse_flow_map(&ctx.with_flow(true)).map(Node::Mapping);
                }
                return self.parse_map(ctx).map(Node::Mapping);
            }
            "!!int" | "!!float" | "!!str" | "!!binary" | "!!timestamp" | "!!bool" | "!!null" => {
                if matches!(group_type(Some(&t)), GT::Literal | GT::Folded) {
                    let g = group_of(&t).ok_or_else(panic_unsupported)?;
                    return self.parse_literal(&ctx.with_group(&g));
                } else if matches!(typ(self.a, Some(&t)), TT::CollectEntry | TT::MappingValue) {
                    return self.new_tag_default_scalar_value_node(ctx, tag_raw);
                }
                let scalar = self.parse_scalar_value(ctx, Some(&t))?;
                ctx.go_next();
                return Ok(scalar);
            }
            "!!seq" | "!!omap" => {
                if typ(self.a, Some(&t)) == TT::SequenceStart {
                    return self
                        .parse_flow_sequence(&ctx.with_flow(true))
                        .map(Node::Sequence);
                }
                return self.parse_sequence(ctx).map(Node::Sequence);
            }
            _ => {}
        }
        self.parse_token(ctx, Some(t))
    }

    fn new_tag_default_scalar_value_node(&mut self, ctx: &Ctx, tag: TokId) -> Result<Node> {
        let mut pos = self.a.get(tag).pos;
        pos.column += 1;
        let tag_value = self.a.get(tag).value.clone();
        let (text, kind) = match tag_value.as_str() {
            "!!int" => ("0", 0),
            "!!float" => ("0", 1),
            "!!str" | "!!binary" | "!!timestamp" => ("", 2),
            "!!bool" => ("false", 3),
            "!!null" => ("null", 4),
            _ => {
                let msg = format!(
                    "cannot assign default value for {} tag",
                    go_quote(&tag_value)
                );
                return Err(syntax(self.a, &msg, Some(tag)));
            }
        };
        let t = tk::new_token(text, text, pos)?;
        let id = self.a.alloc(t);
        let node = match kind {
            0 => Node::Integer(id),
            1 => Node::Float(id),
            2 => str_node(self.a, id),
            3 => Node::Bool(id),
            _ => Node::Null(id),
        };
        ctx.insert_token(self.a, &new_pt(Some(id), None))?;
        ctx.go_next();
        Ok(node)
    }

    fn parse_flow_sequence(&mut self, ctx: &Ctx) -> Result<SequenceNode> {
        let start = raw_opt(ctx.current().as_ref());
        let mut node = SequenceNode {
            start,
            end: None,
            is_flow: true,
            values: Vec::new(),
            entries: Vec::new(),
        };
        ctx.go_next();
        let mut is_first = true;
        while ctx.next() {
            let t = ctx.current().ok_or_else(panic_unsupported)?;
            let mut entry_tk = None;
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
                entry_tk = raw(&t);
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
            node.entries.push(entry_tk);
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
            entries: Vec::new(),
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
            seq.entries.push(raw(&cur));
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
        let seq_line = line(self.a, Some(seq_tk));
        let tcol = column(self.a, Some(&t));
        let tline = line(self.a, Some(&t));
        let gt = group_type(Some(&t));
        if tcol == seq_col && typ(self.a, Some(&t)) == TT::SequenceEntry {
            let nt = ctx.insert_null_token(self.a, seq_tk)?;
            return Ok(Node::Null(raw(&nt).ok_or_else(panic_unsupported)?));
        }
        let next = ctx.next_token();
        if tline == seq_line
            && gt == GT::AnchorName
            && column(self.a, next.as_ref()) == seq_col
            && typ(self.a, next.as_ref()) == TT::SequenceEntry
        {
            return self.implicit_anchor(ctx, &t);
        }
        if tcol <= seq_col && gt == GT::AnchorName {
            return Err(syntax(
                self.a,
                "anchor is not allowed in this sequence context",
                raw(&t),
            ));
        }
        if tcol <= seq_col && typ(self.a, Some(&t)) == TT::Tag {
            return Err(syntax(
                self.a,
                "tag is not allowed in this sequence context",
                raw(&t),
            ));
        }
        if tcol < seq_col {
            let nt = ctx.insert_null_token(self.a, seq_tk)?;
            return Ok(Node::Null(raw(&nt).ok_or_else(panic_unsupported)?));
        }
        if tline == seq_line && gt == GT::AnchorName && column(self.a, next.as_ref()) < seq_col {
            return self.implicit_anchor(ctx, &t);
        }
        let value = self.parse_token(ctx, ctx.current())?;
        self.validate_anchor_value_in_map_or_seq(&value, seq_col)?;
        Ok(value)
    }

    fn parse_directive(&mut self, ctx: &Ctx, g: &GroupRef) -> Result<Node> {
        let first = group_first(g).ok_or_else(panic_unsupported)?;
        let name_group = group_of(&first).ok_or_else(panic_unsupported)?;
        let directive = self.parse_directive_name(&ctx.with_group(&name_group))?;
        let Node::Directive {
            start,
            name,
            mut values,
        } = directive
        else {
            return Err(panic_unsupported());
        };
        let name_str = match &name {
            Some(n) => n.string(self.a)?,
            None => return Err(panic_unsupported()),
        };
        let tokens = g.borrow().tokens.clone();
        match name_str.as_str() {
            "YAML" => {
                if tokens.len() != 2 {
                    return Err(syntax(
                        self.a,
                        "unexpected format YAML directive",
                        raw(&first),
                    ));
                }
                let value_raw = raw(&tokens[1]).ok_or_else(panic_unsupported)?;
                let value = self.a.get(value_raw).value.clone();
                if !matches!(value.as_str(), "1.0" | "1.1" | "1.2" | "1.3") {
                    let msg = format!("unknown YAML version {}", go_quote(&value));
                    return Err(syntax(self.a, &msg, Some(value_raw)));
                }
                if !self.yaml_version.is_empty() {
                    return Err(syntax(
                        self.a,
                        "YAML version has already been specified",
                        Some(value_raw),
                    ));
                }
                self.yaml_version = value;
                values.push(str_node(self.a, value_raw));
            }
            "TAG" => {
                if tokens.len() != 3 {
                    return Err(syntax(
                        self.a,
                        "unexpected format TAG directive",
                        raw(&first),
                    ));
                }
                let k = raw(&tokens[1]).ok_or_else(panic_unsupported)?;
                let key = str_node(self.a, k);
                if self.a.get(k).value == "!!" {
                    self.secondary_tag_directive = true;
                }
                let v = raw(&tokens[2]).ok_or_else(panic_unsupported)?;
                values.push(key);
                values.push(str_node(self.a, v));
            }
            _ => {
                for t in tokens.iter().skip(1) {
                    let id = raw(t).ok_or_else(panic_unsupported)?;
                    values.push(str_node(self.a, id));
                }
            }
        }
        Ok(Node::Directive {
            start,
            name,
            values,
        })
    }

    fn parse_directive_name(&mut self, ctx: &Ctx) -> Result<Node> {
        let start = raw_opt(ctx.current().as_ref()).ok_or_else(panic_unsupported)?;
        ctx.go_next();
        if ctx.is_token_not_found() {
            return Err(syntax(
                self.a,
                "could not find directive value",
                Some(start),
            ));
        }
        let name = self.parse_scalar_value(ctx, ctx.current().as_ref())?;
        Ok(Node::Directive {
            start,
            name: Some(Box::new(name)),
            values: Vec::new(),
        })
    }
}

fn with_anchor_value(anchor: Node, value: Node) -> Node {
    match anchor {
        Node::Anchor { start, name, .. } => Node::Anchor {
            start,
            name,
            value: Some(Box::new(value)),
        },
        other => other,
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

/// Go `parser.ParseBytes(src, 0)` (no `ParseComments`): the body of every document,
/// `None` for a document without one. Comment tokens are dropped before grouping but stay
/// linked in the arena (`Prev`/`Next`), as in Go.
pub fn parse_bytes(a: &mut Arena, src: &str) -> Result<Vec<Option<Node>>> {
    let ids = tokenize(a, src)?;
    parse_tokens(a, &ids)
}

/// Go `parser.Parse(tokens, 0)` over already scanned tokens.
pub fn parse_tokens(a: &mut Arena, ids: &[TokId]) -> Result<Vec<Option<Node>>> {
    // Parse: the first invalid token is a syntax error.
    for &id in ids {
        if a.get(id).typ == TT::Invalid {
            let msg = a.get(id).error.clone();
            return Err(syntax(a, &msg, Some(id)));
        }
    }
    let ids: Vec<TokId> = ids
        .iter()
        .copied()
        .filter(|&id| a.get(id).typ != TT::Comment)
        .collect();
    let doc_markers = ids
        .iter()
        .filter(|&&id| matches!(a.get(id).typ, TT::DocumentHeader | TT::DocumentEnd))
        .count();
    if crate::stack::too_many_documents(doc_markers) {
        return Err(crate::stack::overflow());
    }
    let pts: Vec<PT> = ids.iter().map(|&id| new_pt(Some(id), None)).collect();
    let pts = create_literal_and_folded_token_groups(a, pts);
    let pts = create_anchor_and_alias_token_groups(a, pts)?;
    let pts = create_scalar_tag_token_groups(a, pts)?;
    let pts = create_anchor_with_scalar_tag_token_groups(a, pts)?;
    let pts = create_map_key_by_mapping_key(a, pts)?;
    let pts = create_map_key_by_mapping_value(a, pts)?;
    let pts = create_map_key_value_token_groups(a, pts);
    let cap = pts.len();
    let pts = create_directive_token_groups(a, pts)?;
    let docs = create_document_tokens(a, &pts, 0)?;
    let mut array = DocArray {
        slots: pts.iter().cloned().map(Some).collect(),
    };
    array.slots.resize(cap.max(pts.len()), None);
    let root = Ctx {
        tref: Rc::new(RefCell::new(TokenRef {
            tokens: Vec::new(),
            idx: 0,
            alias: None,
        })),
        path: "$".into(),
        is_flow: false,
    };
    let mut p = Parser {
        a,
        path_map: HashMap::new(),
        depth: 0,
        yaml_version: String::new(),
        secondary_tag_directive: false,
    };
    let mut bodies = Vec::new();
    for d in &docs {
        let g = group_of(d).ok_or_else(panic_unsupported)?;
        bodies.push(p.parse_document(&root, &g, &mut array)?);
    }
    Ok(bodies)
}

/// Go `encoder.encodeDocument`: `parser.ParseBytes(doc, 0)`, then the body of the first
/// document that has one. `Ok(None)` when no document has a body.
pub fn parse_document_body(a: &mut Arena, doc: &str) -> Result<Option<Node>> {
    Ok(parse_bytes(a, doc)?.into_iter().flatten().next())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(doc: &str) -> Result<Option<Node>> {
        let mut a = Arena::new();
        parse_document_body(&mut a, doc)
    }

    /// Past the thread's stack (2 MiB here) nesting reports Go's fatal stack overflow (Go
    /// fails the same way past its 1 GB goroutine stack), never overflows.
    #[test]
    fn deep_nesting_past_the_stack_is_gos_stack_overflow() {
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(matches!(parse(&deep), Err(Error::Unsupported(_))));
        assert_eq!(
            godiag::crash::peek(),
            Some(godiag::crash::Crash::StackOverflow)
        );
        // Go's parseMap recurses once per entry; the port loops, so wide maps parse.
        let keys: String = (0..100_000).map(|i| format!("k{i}:\n")).collect();
        assert!(parse(&keys).is_ok());
        let docs = "---\na\n".repeat(100_000);
        assert!(matches!(parse(&docs), Err(Error::Unsupported(_))));
        let shallow = format!("{}{}", "[".repeat(150), "]".repeat(150));
        assert!(parse(&shallow).is_ok());
    }

    /// On a large-stack thread (the front door's command thread, as Go's growable stack)
    /// nesting and document counts are limited only by that stack, so they parse and decode
    /// like Go.
    #[test]
    fn deep_nesting_on_a_large_stack() {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn(|| {
                let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
                assert!(parse(&deep).is_ok());
                let docs = "---\na\n".repeat(10_000);
                assert!(parse(&docs).is_ok());
                let ty = crate::decode::Ty::Iface;
                let mut v = ty.zero();
                let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
                assert!(crate::decode::unmarshal(&deep, &ty, &mut v).is_ok());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Go's document groups share one array: the implicit nulls that `a:` and `b:` get
    /// overwrite the `...` slot and the first token of the next document, which then
    /// starts with a null and leaves `c:` over (go-yaml v1.19.2 reports this error).
    #[test]
    fn documents_share_the_token_array() {
        let mut a = Arena::new();
        let e = match parse_bytes(&mut a, "a:\nb:\n...\nc:\nd:\n") {
            Err(Error::Go(e)) => e,
            other => panic!("{other:?}"),
        };
        assert!(
            e.starts_with("[5:1] value is not allowed in this context"),
            "{e}"
        );
        let mut a = Arena::new();
        assert!(parse_bytes(&mut a, "a:\n...\nc:\nd:\n").is_ok());
    }
    /// goccy/go-yaml re-indents a block sequence's lines with `s[diffLength:]`, which can
    /// cut inside a rune: Go's `File.String()` (wanted here, less its last newline) then
    /// holds the bytes that are left (probe of v1.19.2). They are carried as `schema_rs::gostr` escapes.
    #[test]
    fn block_sequence_string_cut_inside_a_rune_keeps_gos_bytes() {
        for (src, want) in [
            ("- >\n é>\n: >\n", &b"- >\n  \xa9>: >\n\n"[..]),
            ("- |-\n é&x |\n: ", &b"- |-\n  \xa9&x |:\n"[..]),
            (
                "- - !!str : |-\n   é: #c  ",
                &b"- - !!str : |-\n    \xa9: #c\n"[..],
            ),
        ] {
            let mut a = Arena::new();
            let docs = parse_bytes(&mut a, src).unwrap();
            let body = docs[0].as_ref().unwrap().string(&a).unwrap();
            let got = schema_rs::gostr::unescape(&body).into_owned();
            assert_eq!(
                &got[..],
                want.strip_suffix(b"\n").unwrap_or(want),
                "{src:?}"
            );
        }
    }
}
