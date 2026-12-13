//! Port of goccy/go-yaml v1.19.2 `decode.go` (`yaml.Unmarshal`): `parser.ParseBytes(src, 0)`,
//! `nodeToValue` over every document (anchors, aliases, merge keys, tags), then
//! `decodeValue` of the first document into a Go value described by a [`Ty`], with
//! go-yaml's conversion rules and its exact error texts (`internal/errors`: syntax, type,
//! overflow, duplicate key and unexpected node type errors with `[line:col]` and the
//! source excerpt).
//!
//! Go values are modelled dynamically: [`Any`] is what `nodeToValue` returns (the dynamic
//! value of an `interface{}`), [`Val`] a value of a static Go type [`Ty`]. Types that
//! implement `BytesUnmarshaler` are [`Ty::Custom`]: they receive the node's text from
//! [`crate::format::format_node_with_resolved_alias`], as Go does.
//!
//! Everything this port cannot decide (Go panics, random map order, `time.Time` values,
//! hex floats, pointer aliasing through anchors) is [`DecErr::Unsupported`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use crate::Error;
use crate::ast::{MappingValueNode, Node};
use crate::format::{AnchorNodes, format_node_with_resolved_alias};
use crate::gostr::{NumErr, go_atoi_lenient, go_format_float_v, go_parse_float, go_quote};
use crate::parser::parse_bytes;
use crate::printer::print_error_token;
use crate::token::{Arena, NumValue, TokId, number_value};

// ---------------------------------------------------------------------------------------
// Errors (internal/errors).

/// The position part of a formatted error (`[line:col] ` and the source excerpt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loc {
    pub line: i64,
    pub column: i64,
    pub source: Excerpt,
}

/// The source excerpt of a [`Loc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Excerpt {
    Text(String),
    /// Still to be printed from this token (see [`DecErr::resolve`]).
    Pending(TokId),
}

/// Go formats an error's source excerpt only when `Error()` is called, and the decoder
/// keeps just the first of the errors it meets (one per element of a slice, for example).
/// Printing every excerpt eagerly costs a pass over the error's lines each time, which is
/// quadratic on a long line, so the excerpt is printed by [`DecErr::resolve`] when the
/// error leaves [`unmarshal`].
fn loc(a: &Arena, t: Option<TokId>) -> Option<Loc> {
    t.map(|t| {
        let p = a.get(t).pos;
        Loc {
            line: p.line,
            column: p.column,
            source: Excerpt::Pending(t),
        }
    })
}

/// A go-yaml decode error (its Go type decides how `errors.As` sees it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecErr {
    /// `*errors.SyntaxError` (also a parser error, already formatted, in `Plain`).
    Syntax { msg: String, at: Option<Loc> },
    /// `*errors.TypeError`.
    Type {
        dst: String,
        src: String,
        field: Option<String>,
        at: Option<Loc>,
    },
    /// `*errors.OverflowError`.
    Overflow {
        dst: String,
        num: String,
        at: Option<Loc>,
    },
    /// `*errors.DuplicateKeyError`.
    Duplicate { msg: String, at: Option<Loc> },
    /// `*errors.UnexpectedNodeTypeError`.
    UnexpectedNode {
        actual: &'static str,
        expected: &'static str,
        at: Option<Loc>,
    },
    /// Any other error, by its `Error()` text.
    Plain(String),
    /// A Go crash recorded with `godiag::crash` (D7), or an internal error (`internal: `
    /// prefix, mapped to `token::internal`); never a fallback.
    Unsupported(String),
}

fn format_error(msg: &str, at: &Option<Loc>) -> String {
    match at {
        None => msg.to_string(),
        Some(l) => {
            let src = match &l.source {
                Excerpt::Text(s) => s.as_str(),
                Excerpt::Pending(_) => "",
            };
            format!("[{}:{}] {msg}\n{src}", l.line, l.column)
        }
    }
}

impl DecErr {
    /// Go `err.Error()`.
    pub fn message(&self) -> String {
        match self {
            DecErr::Syntax { msg, at } | DecErr::Duplicate { msg, at } => format_error(msg, at),
            DecErr::Type {
                dst,
                src,
                field,
                at,
            } => {
                let m = match field {
                    Some(f) => {
                        format!("cannot unmarshal {src} into Go struct field {f} of type {dst}")
                    }
                    None => format!("cannot unmarshal {src} into Go value of type {dst}"),
                };
                format_error(&m, at)
            }
            DecErr::Overflow { dst, num, at } => format_error(
                &format!("cannot unmarshal {num} into Go value of type {dst} ( overflow )"),
                at,
            ),
            DecErr::UnexpectedNode {
                actual,
                expected,
                at,
            } => format_error(
                &format!("{actual} was used where {expected} is expected"),
                at,
            ),
            DecErr::Plain(m) => m.clone(),
            DecErr::Unsupported(m) => m.clone(),
        }
    }

    /// Prints the pending source excerpt (see [`loc`]) with the arena the error came from.
    fn resolve(mut self, a: &Arena) -> Self {
        let at = match &mut self {
            DecErr::Syntax { at, .. }
            | DecErr::Type { at, .. }
            | DecErr::Overflow { at, .. }
            | DecErr::Duplicate { at, .. }
            | DecErr::UnexpectedNode { at, .. } => at,
            DecErr::Plain(_) | DecErr::Unsupported(_) => return self,
        };
        if let Some(l) = at
            && let Excerpt::Pending(t) = l.source
        {
            l.source = Excerpt::Text(print_error_token(a, t));
        }
        self
    }

    /// As the crate-wide [`Error`] (`Go(err.Error())` or `Unsupported`).
    pub fn into_error(self) -> Error {
        match self {
            // An internal invariant (a bug of this port, never a Go behaviour): a plain error.
            DecErr::Unsupported(m) if m.starts_with("internal: ") => {
                crate::token::internal(m.trim_start_matches("internal: "))
            }
            DecErr::Unsupported(m) => Error::Unsupported(m),
            e => Error::Go(e.message()),
        }
    }
}

impl From<Error> for DecErr {
    fn from(e: Error) -> Self {
        match e {
            Error::Go(m) => DecErr::Plain(m),
            Error::Unsupported(m) => DecErr::Unsupported(m),
        }
    }
}

pub type DResult<T> = std::result::Result<T, DecErr>;

fn unsup<T>(why: impl Into<String>) -> DResult<T> {
    Err(DecErr::Unsupported(why.into()))
}

// ---------------------------------------------------------------------------------------
// Dynamic values (interface{}).

/// The dynamic value of a Go `interface{}` as `nodeToValue` builds it.
#[derive(Debug, Clone, PartialEq)]
pub enum Any {
    Nil,
    Str(String),
    I64(i64),
    U64(u64),
    F64(f64),
    Bool(bool),
    /// Go `int` (from `!!int` or `castToFloat`'s untyped 0).
    Int(i64),
    /// `map[string]interface{}`.
    Map(BTreeMap<String, Any>),
    /// `[]interface{}`.
    Seq(Vec<Any>),
    /// `[]byte` (`!!binary`).
    Bytes(Vec<u8>),
    /// `time.Time` (`!!timestamp`) by its `String()`; `None` where this port does not
    /// compute it (a numeric zone offset depends on the local time zone).
    Time(Option<String>),
}

impl Any {
    /// `reflect.TypeOf(v).String()` (`%!s(<nil>)` for nil, as `%s` of a nil Type prints).
    pub fn type_name(&self) -> &'static str {
        match self {
            Any::Nil => "%!s(<nil>)",
            Any::Str(_) => "string",
            Any::I64(_) => "int64",
            Any::U64(_) => "uint64",
            Any::F64(_) => "float64",
            Any::Bool(_) => "bool",
            Any::Int(_) => "int",
            Any::Map(_) => "map[string]interface {}",
            Any::Seq(_) => "[]interface {}",
            Any::Bytes(_) => "[]uint8",
            Any::Time(_) => "time.Time",
        }
    }

    /// Go `fmt.Sprint(v)`.
    pub fn sprint(&self) -> DResult<String> {
        Ok(match self {
            Any::Nil => "<nil>".into(),
            Any::Str(s) => s.clone(),
            Any::I64(i) | Any::Int(i) => i.to_string(),
            Any::U64(u) => u.to_string(),
            Any::F64(f) => go_format_float_v(*f),
            Any::Bool(b) => b.to_string(),
            Any::Map(m) => {
                let mut parts = Vec::with_capacity(m.len());
                for (k, v) in m {
                    parts.push(format!("{k}:{}", v.sprint()?));
                }
                format!("map[{}]", parts.join(" "))
            }
            Any::Seq(s) => {
                let mut parts = Vec::with_capacity(s.len());
                for v in s {
                    parts.push(v.sprint()?);
                }
                format!("[{}]", parts.join(" "))
            }
            Any::Bytes(b) => {
                let parts: Vec<String> = b.iter().map(|x| x.to_string()).collect();
                format!("[{}]", parts.join(" "))
            }
            Any::Time(Some(t)) => t.clone(),
            // parse_yaml_time always computes the time (with time.Local from TZ).
            Any::Time(None) => return unsup("internal: timestamp without a value"),
        })
    }
}

// ---------------------------------------------------------------------------------------
// Static types and their values.

/// A Go type the decoder fills.
#[derive(Debug, Clone)]
pub enum Ty {
    Str,
    Bool,
    /// Go `int` (64-bit).
    Int,
    /// `interface{}`.
    Iface,
    Ptr(Rc<Ty>),
    Slice(Rc<Ty>),
    /// `map[string]V`.
    MapStr(Rc<Ty>),
    Struct(Rc<StructTy>),
    /// A type whose pointer implements `BytesUnmarshaler`.
    Custom(Rc<CustomTy>),
}

/// A Go struct type.
#[derive(Debug)]
pub struct StructTy {
    /// `reflect.Type.Name()` (used in `Go struct field <Name>.<Field>`).
    pub name: &'static str,
    /// A unique identity (`reflect.Type.String()`).
    pub ident: &'static str,
    pub fields: Vec<FieldTy>,
}

/// A decoded (exported, not `yaml:"-"`) struct field.
#[derive(Debug)]
pub struct FieldTy {
    /// The Go field name.
    pub go_name: &'static str,
    /// The YAML key (`yaml:"<name>"`).
    pub render: &'static str,
    pub ty: Ty,
}

/// `UnmarshalYAML(data []byte) error` on `*T`: gets the node's text and the value to fill.
pub type UnmarshalFn = fn(&str, &mut Val) -> DResult<()>;

/// A type implementing `BytesUnmarshaler`.
pub struct CustomTy {
    pub ident: &'static str,
    /// The type's own representation (for its zero value).
    pub repr: Ty,
    pub unmarshal: UnmarshalFn,
}

impl std::fmt::Debug for CustomTy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CustomTy({})", self.ident)
    }
}

impl Ty {
    /// The type identity (`reflect.Type.String()` for the types tbls uses).
    pub fn ident(&self) -> String {
        match self {
            Ty::Str => "string".into(),
            Ty::Bool => "bool".into(),
            Ty::Int => "int".into(),
            Ty::Iface => "interface {}".into(),
            Ty::Ptr(t) => format!("*{}", t.ident()),
            Ty::Slice(t) => format!("[]{}", t.ident()),
            Ty::MapStr(t) => format!("map[string]{}", t.ident()),
            Ty::Struct(s) => s.ident.into(),
            Ty::Custom(c) => c.ident.into(),
        }
    }

    fn same(&self, o: &Ty) -> bool {
        self.ident() == o.ident()
    }

    /// `createDecodableValue`: the type with pointers removed.
    fn deref(&self) -> &Ty {
        let mut t = self;
        while let Ty::Ptr(i) = t {
            t = i;
        }
        t
    }

    /// The Go zero value.
    pub fn zero(&self) -> Val {
        match self {
            Ty::Str => Val::Str(String::new()),
            Ty::Bool => Val::Bool(false),
            Ty::Int => Val::Int(0),
            Ty::Iface => Val::Iface(Any::Nil),
            Ty::Ptr(_) => Val::Ptr(None),
            Ty::Slice(_) => Val::Slice(None),
            Ty::MapStr(_) => Val::Map(None),
            Ty::Struct(s) => Val::Struct(s.fields.iter().map(|f| f.ty.zero()).collect()),
            Ty::Custom(c) => c.repr.zero(),
        }
    }
}

/// A value of a [`Ty`].
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Str(String),
    Bool(bool),
    Int(i64),
    Iface(Any),
    Ptr(Option<Box<Val>>),
    /// `None` is a nil slice.
    Slice(Option<Vec<Val>>),
    /// `None` is a nil map.
    Map(Option<BTreeMap<String, Val>>),
    Struct(Vec<Val>),
}

// ---------------------------------------------------------------------------------------
// The decoder.

/// What the decoder remembers for an anchor (`anchorValueMap`): a dynamic value from
/// `nodeToValue`, or an addressable typed value from `decodeValue`.
#[derive(Clone)]
enum AVal {
    Any(Any),
    Typed(Ty, Val),
}

/// `context.Context` values the decoder reads: anchors being resolved and `withMerge`.
#[derive(Clone, Copy)]
struct Ctx<'c> {
    anchors: Option<&'c Anc<'c>>,
    merge: bool,
}

struct Anc<'c> {
    name: &'c str,
    parent: Option<&'c Anc<'c>>,
}

impl Ctx<'_> {
    fn has_anchor(&self, name: &str) -> bool {
        let mut a = self.anchors;
        while let Some(x) = a {
            if x.name == name {
                return true;
            }
            a = x.parent;
        }
        false
    }
}

struct Decoder<'n> {
    a: &'n Arena,
    anchor_nodes: AnchorNodes<'n>,
    anchor_values: HashMap<String, AVal>,
    depth: usize,
}

fn node_type_name(n: &Node) -> &'static str {
    match n {
        Node::Null(_) => "null",
        Node::Bool(_) => "boolean",
        Node::Integer(_) => "int",
        Node::Float(_) => "float",
        Node::Infinity(_) => "inf",
        Node::Nan(_) => "nan",
        Node::Str { .. } => "string",
        Node::MergeKey(_) => "merge key",
        Node::Literal { .. } => "scalar",
        Node::Mapping(_) => "mapping",
        Node::MappingKey { .. } => "key",
        Node::Sequence(_) => "sequence",
        Node::Anchor { .. } => "anchor",
        Node::Alias { .. } => "alias",
        Node::Directive { .. } => "directive",
        Node::Tag { .. } => "tag",
    }
}

/// Go `IsMergeKey()` of a map key node.
fn is_merge_key(n: &Node) -> bool {
    match n {
        Node::MergeKey(_) => true,
        Node::MappingKey { value, .. } | Node::Anchor { value, .. } | Node::Tag { value, .. } => {
            match value.as_deref() {
                Some(v @ (Node::Mapping(_) | Node::Sequence(_) | Node::Directive { .. })) => {
                    let _ = v;
                    false
                }
                Some(v) => is_merge_key(v),
                None => false,
            }
        }
        _ => false,
    }
}

/// goccy/go-yaml dereferences a nil node here: Go panics (ADR-024).
fn nil_panic<T>() -> DResult<T> {
    unsup(godiag::crash::nil_dereference())
}

/// Go `float64 -> int64` conversion on amd64 (CVTTSD2SQ: out of range gives MinInt64).
fn f64_to_i64_amd64(f: f64) -> i64 {
    if f.is_nan() || !(-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&f) {
        i64::MIN
    } else {
        f as i64
    }
}

/// Go `strconv.ParseBool`.
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// Go `base64.StdEncoding.DecodeString(s)` as `b, _ :=` sees it: the bytes decoded
/// before the first error (`decodeQuantum` one quantum at a time; CR and LF are skipped).
fn base64_std(s: &str) -> Vec<u8> {
    let src = s.as_bytes();
    let map = |c: u8| -> Option<u8> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let mut out = Vec::new();
    let mut si = 0usize;
    while si < src.len() {
        // decodeQuantum
        let mut dbuf = [0u8; 4];
        let mut dlen = 4usize;
        let mut err = false;
        let mut j = 0usize;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return out;
                }
                // j == 1, or padding is required: CorruptInputError, nothing written.
                return out;
            }
            let c = src[si];
            si += 1;
            if let Some(v) = map(c) {
                dbuf[j] = v;
                j += 1;
                continue;
            }
            if c == b'\n' || c == b'\r' {
                continue;
            }
            if c != b'=' {
                return out;
            }
            match j {
                0 | 1 => return out,
                2 => {
                    while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                        si += 1;
                    }
                    if si == src.len() || src[si] != b'=' {
                        return out;
                    }
                    si += 1;
                }
                _ => {}
            }
            while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                si += 1;
            }
            if si < src.len() {
                err = true;
            }
            dlen = j;
            break;
        }
        let val = (u32::from(dbuf[0]) << 18)
            | (u32::from(dbuf[1]) << 12)
            | (u32::from(dbuf[2]) << 6)
            | u32::from(dbuf[3]);
        let bytes = [(val >> 16) as u8, (val >> 8) as u8, val as u8];
        out.extend_from_slice(&bytes[..dlen - 1]);
        if err {
            return out;
        }
    }
    out
}

/// `time.Time{}.String()`.
const ZERO_TIME: &str = "0001-01-01 00:00:00 +0000 UTC";

/// Go `castToTime` of a string: `time.Parse` with each of go-yaml's
/// `allowedTimestampFormats` (in `time.UTC`, or the parsed offset: a numeric offset that
/// matches `time.Local` at that instant takes Local's zone name, as Go's `time.Parse` does),
/// then `fmt.Sprint` of the time; the zero time when no layout matches.
fn parse_yaml_time(s: &str) -> Option<String> {
    const LAYOUTS: [&str; 4] = [
        "2006-1-2T15:4:5.999999999Z07:00",
        "2006-1-2t15:4:5.999999999Z07:00",
        "2006-1-2 15:4:5.999999999",
        "2006-1-2",
    ];
    for layout in LAYOUTS {
        if let Ok(t) = tbls_expr::gotime::parse(layout.as_bytes(), s.as_bytes()) {
            return Some(t.string());
        }
    }
    Some(ZERO_TIME.into())
}

/// go-yaml's `maxDecodeDepth`: `stepIn` past it fails with `ErrExceededMaxDepth`.
const MAX_DECODE_DEPTH: usize = 10000;

/// `yaml.ErrExceededMaxDepth.Error()`.
const ERR_EXCEEDED_MAX_DEPTH: &str = "exceeded max depth";

impl<'n> Decoder<'n> {
    /// Go `d.stepIn()` + `defer d.stepOut()` + `if d.isExceededMaxDepth()`: one level
    /// deeper, failing with `exceeded max depth` past [`MAX_DECODE_DEPTH`] (Go's
    /// `ErrExceededMaxDepth`). On an error the level is left again here (Go's deferred
    /// `stepOut`), so callers that swallow the error (`castToTime`) keep the right depth;
    /// on success the caller decrements after the call.
    fn step_in(&mut self) -> DResult<()> {
        self.depth += 1;
        if self.depth > MAX_DECODE_DEPTH {
            self.depth -= 1;
            return Err(DecErr::Plain(ERR_EXCEEDED_MAX_DEPTH.into()));
        }
        if crate::stack::too_deep() {
            self.depth -= 1;
            return Err(DecErr::from(crate::stack::overflow()));
        }
        Ok(())
    }

    fn loc(&self, t: Option<TokId>) -> Option<Loc> {
        loc(self.a, t)
    }

    fn syntax<T>(&self, msg: String, t: Option<TokId>) -> DResult<T> {
        Err(DecErr::Syntax {
            msg,
            at: self.loc(t),
        })
    }

    fn unexpected<T>(&self, n: &Node, expected: &'static str, t: Option<TokId>) -> DResult<T> {
        Err(DecErr::UnexpectedNode {
            actual: node_type_name(n),
            expected,
            at: self.loc(t),
        })
    }

    fn type_err<T>(&self, dst: &str, src: &str, n: &Node) -> DResult<T> {
        Err(DecErr::Type {
            dst: dst.into(),
            src: src.into(),
            field: None,
            at: self.loc(n.token()),
        })
    }

    fn tok_value(&self, t: TokId) -> &'n str {
        &self.a.get(t).value
    }

    // --- nodeToValue --------------------------------------------------------------------

    fn node_to_value(&mut self, ctx: Ctx<'_>, node: Option<&'n Node>) -> DResult<Any> {
        self.step_in()?;
        let r = self.node_to_value_inner(ctx, node);
        self.depth -= 1;
        r
    }

    fn node_to_value_inner(&mut self, ctx: Ctx<'_>, node: Option<&'n Node>) -> DResult<Any> {
        let Some(n) = node else {
            return Ok(Any::Nil);
        };
        Ok(match n {
            Node::Null(_) | Node::MergeKey(_) | Node::Directive { .. } => Any::Nil,
            Node::Str { value, .. } => Any::Str(value.clone()),
            Node::Integer(t) => match number_value(self.tok_value(*t))? {
                Some(NumValue::I64(i)) => Any::I64(i),
                Some(NumValue::U64(u)) => Any::U64(u),
                // The scanner types a token as an integer only when ToNumber does.
                Some(NumValue::F64(_)) => {
                    return unsup("internal: integer token with a float value");
                }
                None => Any::Nil,
            },
            Node::Float(t) => match number_value(self.tok_value(*t))? {
                Some(NumValue::F64(f)) => Any::F64(f),
                _ => Any::F64(0.0),
            },
            Node::Bool(t) => Any::Bool(parse_bool(self.tok_value(*t)).unwrap_or(false)),
            Node::Infinity(t) => Any::F64(match self.tok_value(*t) {
                ".inf" | ".Inf" | ".INF" => f64::INFINITY,
                "-.inf" | "-.Inf" | "-.INF" => f64::NEG_INFINITY,
                _ => 0.0,
            }),
            Node::Nan(_) => Any::F64(f64::NAN),
            Node::Literal { value_tok, .. } => Any::Str(self.tok_value(*value_tok).to_string()),
            Node::MappingKey { value, .. } => return self.node_to_value(ctx, value.as_deref()),
            Node::Tag {
                start,
                value,
                directive,
            } => return self.tag_to_value(ctx, *start, value.as_deref(), *directive),
            Node::Anchor { name, value, .. } => {
                let Some(name) = name.as_deref() else {
                    return nil_panic();
                };
                let Some(nt) = name.token() else {
                    return nil_panic();
                };
                let anchor_name = self.tok_value(nt).to_string();
                self.anchor_nodes.insert(anchor_name.clone(), None);
                let anc = Anc {
                    name: &anchor_name,
                    parent: ctx.anchors,
                };
                let c2 = Ctx {
                    anchors: Some(&anc),
                    merge: ctx.merge,
                };
                match self.node_to_value(c2, value.as_deref()) {
                    Err(e) => {
                        self.anchor_nodes.remove(&anchor_name);
                        return Err(e);
                    }
                    Ok(v) => {
                        self.anchor_nodes
                            .insert(anchor_name.clone(), value.as_deref());
                        self.anchor_values
                            .insert(anchor_name.clone(), AVal::Any(v.clone()));
                        v
                    }
                }
            }
            Node::Alias { value, .. } => {
                let Some(v) = value.as_deref() else {
                    return nil_panic();
                };
                let text = v.string(self.a)?;
                if ctx.has_anchor(&text) {
                    return Ok(Any::Nil);
                }
                if let Some(av) = self.anchor_values.get(&text) {
                    return match av.clone() {
                        AVal::Any(a) => Ok(a),
                        AVal::Typed(t, val) => typed_to_any(&t, &val),
                    };
                }
                if let Some(node) = self.anchor_nodes.get(&text).copied() {
                    return self.node_to_value(ctx, node);
                }
                return self.syntax(
                    format!("could not find alias {}", go_quote(&text)),
                    v.token(),
                );
            }
            Node::Mapping(m) => {
                let mut map = BTreeMap::new();
                for mv in &m.values {
                    self.set_to_map_value(ctx, mv, &mut map)?;
                }
                Any::Map(map)
            }
            Node::Sequence(s) => {
                let mut out = Vec::with_capacity(s.values.len());
                for v in &s.values {
                    out.push(self.node_to_value(ctx, Some(v))?);
                }
                Any::Seq(out)
            }
        })
    }

    fn tag_to_value(
        &mut self,
        ctx: Ctx<'_>,
        start: TokId,
        value: Option<&'n Node>,
        directive: bool,
    ) -> DResult<Any> {
        if directive {
            let v = self.node_to_value(ctx, value)?;
            return Ok(match v {
                Any::Nil => Any::Str(String::new()),
                v => Any::Str(v.sprint()?),
            });
        }
        let value_tok = || value.and_then(Node::token);
        match self.tok_value(start) {
            "!!timestamp" => {
                // castToTime: errors are ignored (`t, _ := d.castToTime(...)`).
                if value.is_none() {
                    return Ok(Any::Time(Some(ZERO_TIME.into())));
                }
                Ok(Any::Time(match self.node_to_value(ctx, value) {
                    Err(DecErr::Unsupported(m)) => return Err(DecErr::Unsupported(m)),
                    Err(_) => Some(ZERO_TIME.into()),
                    Ok(Any::Time(t)) => t,
                    Ok(Any::Str(s)) => parse_yaml_time(&s),
                    Ok(_) => Some(ZERO_TIME.into()),
                }))
            }
            "!!int" => {
                let v = self.node_to_value(ctx, value)?;
                Ok(Any::Int(go_atoi_lenient(&v.sprint()?)))
            }
            "!!float" => {
                let v = self.node_to_value(ctx, value)?;
                Ok(match v {
                    Any::I64(i) | Any::Int(i) => Any::F64(i as f64),
                    Any::U64(u) => Any::F64(u as f64),
                    Any::F64(f) => Any::F64(f),
                    Any::Str(s) => match go_parse_float(&s) {
                        Ok(f) => Any::F64(f),
                        Err(NumErr::Syntax) => Any::F64(0.0),
                        Err(NumErr::Range) => {
                            let neg = s.starts_with('-');
                            Any::F64(if neg {
                                f64::NEG_INFINITY
                            } else {
                                f64::INFINITY
                            })
                        }
                    },
                    // `return 0`: an untyped constant, i.e. Go int.
                    _ => Any::Int(0),
                })
            }
            "!!null" => Ok(Any::Nil),
            "!!binary" => {
                let v = self.node_to_value(ctx, value)?;
                let Any::Str(s) = v else {
                    if value.is_none() {
                        return nil_panic();
                    }
                    let msg = format!("cannot convert {} to string", go_quote(&v.sprint()?));
                    return self.syntax(msg, value_tok());
                };
                Ok(Any::Bytes(base64_std(&s)))
            }
            "!!bool" => {
                let v = self.node_to_value(ctx, value)?;
                let sp = v.sprint()?;
                let low = if sp.is_ascii() {
                    sp.to_ascii_lowercase()
                } else {
                    // Only ASCII words match below; the text itself is reported unchanged.
                    String::from("\u{0}non-ascii")
                };
                if let Some(b) = parse_bool(&low) {
                    return Ok(Any::Bool(b));
                }
                match low.as_str() {
                    "yes" => Ok(Any::Bool(true)),
                    "no" => Ok(Any::Bool(false)),
                    _ => {
                        if value.is_none() {
                            return nil_panic();
                        }
                        self.syntax(
                            format!("cannot convert {} to boolean", go_quote(&sp)),
                            value_tok(),
                        )
                    }
                }
            }
            "!!str" => {
                let v = self.node_to_value(ctx, value)?;
                Ok(match v {
                    Any::Nil => Any::Str(String::new()),
                    v => Any::Str(v.sprint()?),
                })
            }
            _ => self.node_to_value(ctx, value),
        }
    }

    /// Go `setToMapValue` for one `MappingValueNode`.
    fn set_to_map_value(
        &mut self,
        ctx: Ctx<'_>,
        mv: &'n MappingValueNode,
        m: &mut BTreeMap<String, Any>,
    ) -> DResult<()> {
        self.step_in()?;
        let r = (|| {
            if is_merge_key(&mv.key) {
                let entries = self.get_map_node(&mv.value, true)?;
                for e in entries {
                    self.set_to_map_value(ctx, e, m)?;
                }
                return Ok(());
            }
            let key = self.map_key_node_to_string(ctx, &mv.key)?;
            let v = self.node_to_value(ctx, Some(&mv.value))?;
            m.insert(key, v);
            Ok(())
        })();
        self.depth -= 1;
        r
    }

    /// Go `mapKeyNodeToString`.
    fn map_key_node_to_string(&mut self, ctx: Ctx<'_>, key: &'n Node) -> DResult<String> {
        Ok(match self.node_to_value(ctx, Some(key))? {
            Any::Nil => "null".into(),
            Any::Str(s) => s,
            v => v.sprint()?,
        })
    }

    /// Go `getMapNode`: the entries of a map node (merging a sequence of maps when
    /// `is_merge`).
    fn get_map_node(
        &mut self,
        node: &'n Node,
        is_merge: bool,
    ) -> DResult<Vec<&'n MappingValueNode>> {
        self.step_in()?;
        let r = self.get_map_node_inner(node, is_merge);
        self.depth -= 1;
        r
    }

    fn get_map_node_inner(
        &mut self,
        node: &'n Node,
        is_merge: bool,
    ) -> DResult<Vec<&'n MappingValueNode>> {
        match node {
            Node::Mapping(m) => Ok(m.values.iter().collect()),
            Node::Anchor { name, value, .. } => {
                let Some(nt) = name.as_deref().and_then(Node::token) else {
                    return nil_panic();
                };
                let anchor_name = self.tok_value(nt).to_string();
                self.anchor_nodes.insert(anchor_name, value.as_deref());
                match value.as_deref() {
                    Some(v) => self.get_map_node(v, is_merge),
                    None => nil_panic(),
                }
            }
            Node::Alias { value, .. } => {
                let Some(nt) = value.as_deref().and_then(Node::token) else {
                    return nil_panic();
                };
                let alias_name = self.tok_value(nt).to_string();
                match self.anchor_nodes.get(&alias_name).copied().flatten() {
                    Some(n) => self.get_map_node(n, is_merge),
                    None => Err(DecErr::Plain(format!(
                        "cannot find anchor by alias name {alias_name}"
                    ))),
                }
            }
            Node::Sequence(s) if is_merge => {
                let mut out = Vec::new();
                for v in &s.values {
                    out.extend(self.get_map_node(v, false)?);
                }
                Ok(out)
            }
            n => self.unexpected(n, "mapping", n.token()),
        }
    }

    // --- decodeValue --------------------------------------------------------------------

    fn decode_value(&mut self, ctx: Ctx<'_>, dst: &mut Val, ty: &Ty, src: &'n Node) -> DResult<()> {
        self.step_in()?;
        let r = self.decode_value_inner(ctx, dst, ty, src);
        self.depth -= 1;
        r
    }

    fn decode_value_inner(
        &mut self,
        ctx: Ctx<'_>,
        dst: &mut Val,
        ty: &Ty,
        src: &'n Node,
    ) -> DResult<()> {
        if let Node::Anchor { name, value, .. } = src {
            let Some(nt) = name.as_deref().and_then(Node::token) else {
                return nil_panic();
            };
            let Some(v) = value.as_deref() else {
                return nil_panic();
            };
            let anchor_name = self.tok_value(nt).to_string();
            let anc = Anc {
                name: &anchor_name,
                parent: ctx.anchors,
            };
            let c2 = Ctx {
                anchors: Some(&anc),
                merge: ctx.merge,
            };
            self.decode_value(c2, dst, ty, v)?;
            self.anchor_values
                .insert(anchor_name.clone(), AVal::Typed(ty.clone(), dst.clone()));
            return Ok(());
        }
        if let Ty::Custom(c) = ty {
            let text = format_node_with_resolved_alias(self.a, src, &self.anchor_nodes)?;
            return (c.unmarshal)(&text, dst);
        }
        match ty {
            Ty::Ptr(inner) => {
                if matches!(dst, Val::Ptr(None)) {
                    return Ok(());
                }
                if matches!(src, Node::Null(_)) {
                    *dst = Val::Ptr(None);
                    return Ok(());
                }
                let it = inner.deref();
                let mut v = it.zero();
                self.decode_value(ctx, &mut v, it, src)?;
                *dst = Val::Ptr(Some(Box::new(v)));
                Ok(())
            }
            Ty::Iface => {
                let v = self.node_to_value(ctx, Some(src))?;
                *dst = Val::Iface(v);
                Ok(())
            }
            Ty::MapStr(vt) => self.decode_map(ctx, dst, vt, src),
            Ty::Slice(et) => self.decode_slice(ctx, dst, et, src),
            Ty::Struct(st) => self.decode_struct(ctx, dst, st, src),
            Ty::Int => {
                let v = self.node_to_value(ctx, Some(src))?;
                match &v {
                    Any::I64(i) => {
                        *dst = Val::Int(*i);
                        return Ok(());
                    }
                    Any::U64(u) => {
                        if *u <= i64::MAX as u64 {
                            *dst = Val::Int(*u as i64);
                            return Ok(());
                        }
                    }
                    Any::F64(f) => {
                        if *f <= 9_223_372_036_854_775_807.0 {
                            *dst = Val::Int(f64_to_i64_amd64(*f));
                            return Ok(());
                        }
                    }
                    Any::Str(s) => match go_parse_float(s) {
                        Ok(f) => {
                            if (0.0..=18_446_744_073_709_551_615.0).contains(&f) {
                                *dst = Val::Int(f64_to_i64_amd64(f));
                                return Ok(());
                            }
                        }
                        Err(_) => return self.type_err("int", "string", src),
                    },
                    other => return self.type_err("int", other.type_name(), src),
                }
                Err(DecErr::Overflow {
                    dst: "int".into(),
                    num: v.sprint()?,
                    at: self.loc(src.token()),
                })
            }
            Ty::Str | Ty::Bool => {
                let v = self.node_to_value(ctx, Some(src))?;
                if v == Any::Nil {
                    return Ok(());
                }
                *dst = self.convert_value(v, ty, src)?;
                Ok(())
            }
            Ty::Custom(_) => unreachable_custom(),
        }
    }

    /// Go `convertValue` for `string` and `bool` destinations.
    fn convert_value(&self, v: Any, ty: &Ty, src: &Node) -> DResult<Val> {
        match ty {
            Ty::Bool => match v {
                Any::Bool(b) => Ok(Val::Bool(b)),
                other => self.type_err("bool", other.type_name(), src),
            },
            _ => Ok(Val::Str(match v {
                Any::I64(i) | Any::Int(i) => i.to_string(),
                Any::U64(u) => u.to_string(),
                Any::F64(f) => go_format_float_v(f),
                Any::Bool(b) => b.to_string(),
                Any::Str(s) => s,
                // `string(b)`: Go's bytes, carried as `schema_rs::gostr` escapes where they
                // are not UTF-8 (ADR-018; the `config_rs::argbytes` convention).
                Any::Bytes(b) => match String::from_utf8(b) {
                    Ok(s) => s,
                    Err(e) => schema_rs::gostr::from_go_bytes(e.as_bytes()).into_owned(),
                },
                other => return self.type_err("string", other.type_name(), src),
            })),
        }
    }

    /// Go `castToAssignableValue` of an anchor's value (`None`: not assignable).
    fn cast_anchor_value(&self, av: &AVal, target: &Ty) -> DResult<Option<Val>> {
        match av {
            AVal::Any(Any::Nil) => Ok(None),
            AVal::Any(a) => Ok(match (a, target) {
                (_, Ty::Iface) => Some(Val::Iface(a.clone())),
                (Any::Str(s), Ty::Str) => Some(Val::Str(s.clone())),
                (Any::Bool(b), Ty::Bool) => Some(Val::Bool(*b)),
                _ => None,
            }),
            AVal::Typed(t, v) => {
                if t.same(target) {
                    return Ok(Some(v.clone()));
                }
                // castToAssignableValue: Go takes the address of the anchored (addressable)
                // value; the pointer field then shares the anchor's storage. Nothing decodes
                // into that storage again here, so a pointer to a copy reads the same.
                if let Ty::Ptr(inner) = target
                    && inner.same(t)
                {
                    return Ok(Some(Val::Ptr(Some(Box::new(v.clone())))));
                }
                if let Ty::Iface = target {
                    return Ok(Some(Val::Iface(typed_to_any(t, v)?)));
                }
                Ok(None)
            }
        }
    }

    /// Go `createDecodedNewValue`.
    fn create_decoded_new_value(
        &mut self,
        ctx: Ctx<'_>,
        ty: &Ty,
        default: Option<&Val>,
        node: &'n Node,
    ) -> DResult<Val> {
        let mut node = node;
        if let Node::Alias { value, .. } = node {
            let Some(nt) = value.as_deref().and_then(Node::token) else {
                return nil_panic();
            };
            let alias_name = self.tok_value(nt).to_string();
            if let Some(av) = self.anchor_values.get(&alias_name).cloned()
                && let Some(v) = self.cast_anchor_value(&av, ty)?
            {
                return Ok(v);
            }
            if let Some(a) = self.anchor_nodes.get(&alias_name).copied() {
                match a {
                    Some(a) => node = a,
                    None => return nil_panic(),
                }
            }
        }
        let is_null = matches!(node, Node::Null(_));
        let base = if is_null { ty } else { ty.deref() };
        let mut new = base.zero();
        // defaultVal with pointers removed, if assignable to the new value's type.
        let mut d = default;
        while let Some(Val::Ptr(p)) = d {
            d = p.as_deref();
        }
        if let Some(d) = d
            && !matches!(base, Ty::Ptr(_))
        {
            new = d.clone();
        }
        if !is_null {
            self.decode_value(ctx, &mut new, base, node)?;
        }
        if let Ty::Ptr(_) = ty
            && !is_null
        {
            return Ok(Val::Ptr(Some(Box::new(new))));
        }
        Ok(new)
    }

    /// Go `keyToNodeMap(node, false, value)`: `None` is the `(nil, nil)` Go returns when a
    /// key is not a string.
    fn key_to_value_node_map(
        &mut self,
        ctx: Ctx<'_>,
        node: &'n Node,
    ) -> DResult<Option<HashMap<String, &'n Node>>> {
        self.step_in()?;
        let r = self.key_to_value_node_map_inner(ctx, node);
        self.depth -= 1;
        r
    }

    fn key_to_value_node_map_inner(
        &mut self,
        ctx: Ctx<'_>,
        node: &'n Node,
    ) -> DResult<Option<HashMap<String, &'n Node>>> {
        let entries = self.get_map_node(node, false)?;
        let mut key_map: BTreeSet<String> = BTreeSet::new();
        let mut out: HashMap<String, &'n Node> = HashMap::new();
        for mv in entries {
            if is_merge_key(&mv.key) {
                let merged = self.key_to_value_node_map(ctx, &mv.value)?;
                let Some(merged) = merged else { continue };
                let dups: Vec<(&String, &&Node)> = merged
                    .iter()
                    .filter(|(k, _)| key_map.contains(*k))
                    .collect();
                // Go reports the first duplicate its map iteration meets (random order);
                // this port reports the smallest key, one of Go's possible answers (D8).
                let first = dups.iter().min_by(|a, b| a.0.cmp(b.0));
                if let Some((k, v)) = first {
                    return Err(DecErr::Duplicate {
                        msg: format!("duplicate key \"{k}\""),
                        at: self.loc(v.token()),
                    });
                }
                for (k, v) in merged {
                    key_map.insert(k.clone());
                    out.insert(k, v);
                }
                continue;
            }
            let Any::Str(key) = self.node_to_value(ctx, Some(&mv.key))? else {
                return Ok(None);
            };
            if key_map.contains(&key) {
                return Err(DecErr::Duplicate {
                    msg: format!("duplicate key \"{key}\""),
                    at: self.loc(mv.key.token()),
                });
            }
            key_map.insert(key.clone());
            out.insert(key, &mv.value);
        }
        Ok(Some(out))
    }

    fn decode_struct(
        &mut self,
        ctx: Ctx<'_>,
        dst: &mut Val,
        st: &StructTy,
        src: &'n Node,
    ) -> DResult<()> {
        self.step_in()?;
        let r = self.decode_struct_inner(ctx, dst, st, src);
        self.depth -= 1;
        r
    }

    fn decode_struct_inner(
        &mut self,
        ctx: Ctx<'_>,
        dst: &mut Val,
        st: &StructTy,
        src: &'n Node,
    ) -> DResult<()> {
        let Some(map) = self.key_to_value_node_map(ctx, src)? else {
            return Ok(());
        };
        let Val::Struct(fields) = dst else {
            return unsup("internal: struct value expected");
        };
        let mut found: Option<DecErr> = None;
        for (i, f) in st.fields.iter().enumerate() {
            let Some(&v) = map.get(f.render) else {
                continue;
            };
            match self.create_decoded_new_value(ctx, &f.ty, Some(&fields[i]), v) {
                Ok(nv) => fields[i] = nv,
                Err(DecErr::Unsupported(m)) => return Err(DecErr::Unsupported(m)),
                Err(e) => {
                    if found.is_none() {
                        found = Some(match e {
                            DecErr::Type { dst, src, at, .. } => DecErr::Type {
                                dst,
                                src,
                                field: Some(format!("{}.{}", st.name, f.go_name)),
                                at,
                            },
                            e => e,
                        });
                    }
                }
            }
        }
        match found {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Go `getArrayNode` (which steps one level in, as Go does) + `ArrayRange`.
    fn array_items(&mut self, node: &'n Node) -> DResult<Option<&'n [Node]>> {
        self.step_in()?;
        let r = self.array_items_inner(node);
        self.depth -= 1;
        r
    }

    /// Go `getArrayNode` + `ArrayRange`: the elements (`None` for a null node).
    fn array_items_inner(&self, node: &'n Node) -> DResult<Option<&'n [Node]>> {
        fn range(n: &Node) -> DResult<Option<&[Node]>> {
            match n {
                Node::Sequence(s) => Ok(Some(&s.values)),
                Node::Tag { value, .. } => match value.as_deref() {
                    Some(v @ (Node::Sequence(_) | Node::Tag { .. })) => range(v),
                    // TagNode.ArrayRange returns nil; ranging over it panics.
                    _ => nil_panic(),
                },
                _ => Ok(None),
            }
        }
        let is_array = |n: &Node| matches!(n, Node::Sequence(_) | Node::Tag { .. });
        match node {
            Node::Null(_) => Ok(None),
            Node::Anchor { value, .. } => match value.as_deref() {
                Some(v) if is_array(v) => range(v),
                Some(v) => self.unexpected(v, "sequence", node.token()),
                None => nil_panic(),
            },
            Node::Alias { value, .. } => {
                let Some(nt) = value.as_deref().and_then(Node::token) else {
                    return nil_panic();
                };
                let alias_name = self.tok_value(nt);
                match self.anchor_nodes.get(alias_name).copied().flatten() {
                    None => Err(DecErr::Plain(format!(
                        "cannot find anchor by alias name {alias_name}"
                    ))),
                    Some(n) if is_array(n) => range(n),
                    Some(n) => self.unexpected(n, "sequence", n.token()),
                }
            }
            n if is_array(n) => range(n),
            n => self.unexpected(n, "sequence", n.token()),
        }
    }

    fn decode_slice(&mut self, ctx: Ctx<'_>, dst: &mut Val, et: &Ty, src: &'n Node) -> DResult<()> {
        self.step_in()?;
        let r = self.decode_slice_inner(ctx, dst, et, src);
        self.depth -= 1;
        r
    }

    fn decode_slice_inner(
        &mut self,
        ctx: Ctx<'_>,
        dst: &mut Val,
        et: &Ty,
        src: &'n Node,
    ) -> DResult<()> {
        let Some(items) = self.array_items(src)? else {
            return Ok(());
        };
        let mut out = Vec::with_capacity(items.len());
        let mut found: Option<DecErr> = None;
        for v in items {
            if matches!(et, Ty::Ptr(_)) && matches!(v, Node::Null(_)) {
                out.push(Val::Ptr(None));
                continue;
            }
            match self.create_decoded_new_value(ctx, et, None, v) {
                Ok(x) => out.push(x),
                Err(DecErr::Unsupported(m)) => return Err(DecErr::Unsupported(m)),
                Err(e) => {
                    if found.is_none() {
                        found = Some(e);
                    }
                }
            }
        }
        *dst = Val::Slice(Some(out));
        match found {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn decode_map(&mut self, ctx: Ctx<'_>, dst: &mut Val, vt: &Ty, src: &'n Node) -> DResult<()> {
        self.step_in()?;
        let r = self.decode_map_inner(ctx, dst, vt, src);
        self.depth -= 1;
        r
    }

    fn decode_map_inner(
        &mut self,
        ctx: Ctx<'_>,
        dst: &mut Val,
        vt: &Ty,
        src: &'n Node,
    ) -> DResult<()> {
        let entries = self.get_map_node(src, ctx.merge)?;
        let mut map: BTreeMap<String, Val> = BTreeMap::new();
        let mut key_map: BTreeSet<String> = BTreeSet::new();
        let mut found: Option<DecErr> = None;
        for mv in entries {
            if is_merge_key(&mv.key) {
                let mc = Ctx {
                    anchors: ctx.anchors,
                    merge: true,
                };
                self.decode_map(mc, dst, vt, &mv.value)?;
                // validateDuplicateKey gets a reflect.Value here, not a string, so merged
                // keys are neither checked nor remembered as seen.
                if let Val::Map(Some(m)) = dst {
                    for (k, v) in m.clone() {
                        map.insert(k, v);
                    }
                }
                continue;
            }
            let k = match self.create_decoded_new_value(ctx, &Ty::Str, None, &mv.key)? {
                Val::Str(s) => s,
                _ => return unsup("internal: string map key expected"),
            };
            if key_map.contains(&k) {
                return Err(DecErr::Duplicate {
                    msg: format!("duplicate key \"{k}\""),
                    at: self.loc(mv.key.token()),
                });
            }
            key_map.insert(k.clone());
            if matches!(vt, Ty::Ptr(_)) && matches!(&*mv.value, Node::Null(_)) {
                map.insert(k, Val::Ptr(None));
                continue;
            }
            match self.create_decoded_new_value(ctx, vt, None, &mv.value) {
                Ok(v) => {
                    map.insert(k, v);
                }
                Err(DecErr::Unsupported(m)) => return Err(DecErr::Unsupported(m)),
                Err(e) => {
                    if found.is_none() {
                        found = Some(e);
                    }
                    map.remove(&k);
                }
            }
        }
        *dst = Val::Map(Some(map));
        match found {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

fn unreachable_custom() -> DResult<()> {
    unsup("internal: custom type reached the generic decoder")
}

/// `reflect.Value.Interface()` of an anchored typed value, as `nodeToValue` returns it.
fn typed_to_any(t: &Ty, v: &Val) -> DResult<Any> {
    match (t, v) {
        (Ty::Str, Val::Str(s)) => Ok(Any::Str(s.clone())),
        (Ty::Bool, Val::Bool(b)) => Ok(Any::Bool(*b)),
        (Ty::Int, Val::Int(i)) => Ok(Any::Int(*i)),
        (Ty::Iface, Val::Iface(a)) => Ok(a.clone()),
        // A struct, slice, map or pointer anchored in a typed field and aliased into an
        // `interface{}`: tbls' only `interface{}` field (Format's hideColumnsWithoutValues)
        // is decoded in an anonymous struct whose other fields are bools, and DSN/dict text is
        // decoded untyped, so no such anchor exists.
        _ => unsup(format!(
            "internal: an alias to an anchored {} value used as interface{{}}",
            t.ident()
        )),
    }
}

/// Go `yaml.Unmarshal(text, &v)` where `v` has type `ty` and holds `dst`: decodes the first
/// document over `dst`. A document-less input sets the zero value and returns `Ok(true)`.
pub fn unmarshal(text: &str, ty: &Ty, dst: &mut Val) -> DResult<bool> {
    let mut arena = Arena::new();
    let docs = parse_bytes(&mut arena, text)?;
    let mut d = Decoder {
        a: &arena,
        anchor_nodes: HashMap::new(),
        anchor_values: HashMap::new(),
        depth: 0,
    };
    let ctx = Ctx {
        anchors: None,
        merge: false,
    };
    // Decoder.parse: nodeToValue over every document; documents whose value is nil are
    // dropped unless the body is a null node.
    let mut kept: Vec<&Node> = Vec::new();
    for body in docs.iter() {
        let v = d
            .node_to_value(ctx, body.as_ref())
            .map_err(|e| e.resolve(&arena))?;
        if let Some(b) = body
            && (v != Any::Nil || matches!(b, Node::Null(_)))
        {
            kept.push(b);
        }
    }
    let Some(&body) = kept.first() else {
        *dst = ty.zero();
        return Ok(true);
    };
    d.anchor_values.clear();
    d.depth = 0;
    d.decode_value(ctx, dst, ty, body)
        .map_err(|e| e.resolve(&arena))?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIN (wave 11): the decoder's internal-invariant stops (`unsup("internal: ...")`, six
    /// sites, each shown unreachable in a comment) become a plain Go-style error (exit 1),
    /// never `Error::Unsupported` (a fallback / crash record).
    #[test]
    fn internal_stops_are_plain_errors() {
        let e = DecErr::Unsupported("internal: struct value expected".into()).into_error();
        assert_eq!(
            e,
            Error::Go("goyaml: internal error: struct value expected".into())
        );
    }

    fn s(fields: Vec<FieldTy>) -> Ty {
        Ty::Struct(Rc::new(StructTy {
            name: "T",
            ident: "main.T",
            fields,
        }))
    }

    #[test]
    fn basics() {
        let ty = s(vec![
            FieldTy {
                go_name: "A",
                render: "a",
                ty: Ty::Str,
            },
            FieldTy {
                go_name: "B",
                render: "b",
                ty: Ty::Int,
            },
            FieldTy {
                go_name: "C",
                render: "c",
                ty: Ty::Slice(Rc::new(Ty::Str)),
            },
        ]);
        let mut v = ty.zero();
        unmarshal("a: &x hello\nb: 0x10\nc: [*x, 2, 1.5, true]\n", &ty, &mut v).unwrap();
        assert_eq!(
            v,
            Val::Struct(vec![
                Val::Str("hello".into()),
                Val::Int(16),
                Val::Slice(Some(vec![
                    Val::Str("hello".into()),
                    Val::Str("2".into()),
                    Val::Str("1.5".into()),
                    Val::Str("true".into()),
                ])),
            ])
        );
        let mut v = ty.zero();
        let e = unmarshal("a: 1\nb: x\n", &ty, &mut v).unwrap_err();
        assert_eq!(
            e.message(),
            "[2:4] cannot unmarshal string into Go struct field T.B of type int\n   1 | a: 1\n>  2 | b: x\n          ^\n"
        );
    }

    /// go-yaml's `maxDecodeDepth` (10000): every `stepIn` counts, the transient ones of
    /// `getMapNode`/`getArrayNode` included. Expected answers from a Go probe of go-yaml
    /// v1.19.2 (`yaml.Unmarshal` into `interface{}` and `[]interface{}`); end to end,
    /// `tbls doc -c` prints `failed to load config file: exceeded max depth` at the same
    /// depths as `./tbls` (flow/block sequences and maps, merge keys).
    #[test]
    fn exceeded_max_depth_as_go() {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn(|| {
                let run = |ty: &Ty, open: &str, mid: &str, close: &str, n: usize| {
                    let mut v = ty.zero();
                    let src = format!("{}{mid}{}", open.repeat(n), close.repeat(n));
                    unmarshal(&src, ty, &mut v).map_err(|e| e.message())
                };
                let deep = Err(String::from("exceeded max depth"));
                let iface = Ty::Iface;
                let slice = Ty::Slice(Rc::new(Ty::Iface));
                assert!(run(&iface, "[", "", "]", 9999).is_ok());
                assert_eq!(run(&iface, "[", "", "]", 10000), deep);
                assert!(run(&iface, "{a: ", "1", "}", 4999).is_ok());
                assert_eq!(run(&iface, "{a: ", "1", "}", 5000), deep);
                assert!(run(&slice, "[", "", "]", 9998).is_ok());
                assert_eq!(run(&slice, "[", "", "]", 9999), deep);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Wave 11 (P2): sites that used to decline, against Go's answers (tbls 1.27.3 probe).
    #[test]
    fn closed_declines() {
        let f = |go_name, render, ty| FieldTy {
            go_name,
            render,
            ty,
        };
        // An alias of an int anchor into a *int field: Go takes the anchor's address.
        let ty = s(vec![
            f("A", "a", Ty::Int),
            f("P", "p", Ty::Ptr(Rc::new(Ty::Int))),
        ]);
        let mut v = ty.zero();
        unmarshal("a: &d 2\np: *d\n", &ty, &mut v).unwrap();
        match &v {
            Val::Struct(fs) => {
                assert!(matches!(&fs[1], Val::Ptr(Some(b)) if matches!(**b, Val::Int(2))))
            }
            _ => panic!("struct expected"),
        }
        // `!!binary` that is not UTF-8 into a string field: Go keeps the bytes (probe:
        // `"\xff"`); carried as a `schema_rs::gostr` escape.
        let ty = s(vec![f("A", "a", Ty::Str)]);
        let mut v = ty.zero();
        unmarshal("a: !!binary /w==\n", &ty, &mut v).unwrap();
        match &v {
            Val::Struct(fs) => match &fs[0] {
                Val::Str(x) => assert_eq!(&schema_rs::gostr::unescape(x)[..], b"\xff"),
                _ => panic!("string expected"),
            },
            _ => panic!("struct expected"),
        }
        // Hex floats at the float64 overflow boundary round as Go's atofHex.
        assert_eq!(
            crate::gostr::go_parse_float("0x1.fffffffffffff7p1023"),
            Ok(f64::MAX)
        );
        assert_eq!(
            crate::gostr::go_parse_float("0x1.fffffffffffff8p1023"),
            Err(NumErr::Range)
        );
        // A timestamp with a numeric offset (no Local zone matches it): Go prints the
        // offset twice; in UTC it is UTC.
        let t = parse_yaml_time("2001-12-14T21:59:43.1-05:00").unwrap_or_default();
        assert!(
            t == "2001-12-14 21:59:43.1 -0500 -0500" || t == "2001-12-14 21:59:43.1 -0500 EST",
            "{t}"
        );
        assert_eq!(
            parse_yaml_time("2001-12-14").as_deref(),
            Some("2001-12-14 00:00:00 +0000 UTC")
        );
        // Two keys of a merge map already present: the smallest is reported (D8).
        let ty = s(vec![f("A", "a", Ty::Str), f("B", "b", Ty::Str)]);
        let mut v = ty.zero();
        let e = unmarshal("a: x\nb: y\n<<: {b: 1, a: 2}\n", &ty, &mut v).unwrap_err();
        assert!(
            e.message().contains("duplicate key \"a\""),
            "{}",
            e.message()
        );
    }
}
