//! Port of goccy/go-yaml v1.19.2 `token` (the parts the encoder, scanner and parser use).
//!
//! Go tokens are heap objects linked by `Prev`/`Next` pointers and shared between AST
//! nodes; here they live in one [`Arena`] for the whole encoding and are addressed by
//! [`TokId`], so `AddColumn` on a token shared by two nodes shifts it twice, as in Go.

use crate::gostr::{NumErr, is_timestamp, parse_float_check, parse_int, parse_uint};
use crate::{Error, Result};

/// Go `token.Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TT {
    Unknown,
    DocumentHeader,
    DocumentEnd,
    SequenceEntry,
    MappingKey,
    MappingValue,
    MergeKey,
    CollectEntry,
    SequenceStart,
    SequenceEnd,
    MappingStart,
    MappingEnd,
    Comment,
    Anchor,
    Alias,
    Tag,
    Literal,
    Folded,
    SingleQuote,
    DoubleQuote,
    Directive,
    Null,
    ImplicitNull,
    Infinity,
    Nan,
    Integer,
    BinaryInteger,
    OctetInteger,
    HexInteger,
    Float,
    String,
    Bool,
    Invalid,
}

/// Go `token.Indicator` (only the distinction the scanner reads).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Indicator {
    Not,
    BlockStructure,
    FlowCollection,
    Comment,
    NodeProperty,
    BlockScalar,
    QuotedScalar,
    Directive,
}

/// Go `token.Position` (Go `int` fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Position {
    pub line: i64,
    pub column: i64,
    pub offset: i64,
    pub indent_num: i64,
    pub indent_level: i64,
}

/// Index of a token in the [`Arena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokId(pub usize);

/// Go `token.Token`.
#[derive(Debug, Clone)]
pub struct Token {
    pub typ: TT,
    pub indicator: Indicator,
    pub value: String,
    pub origin: String,
    pub error: String,
    pub pos: Position,
    pub next: Option<TokId>,
    pub prev: Option<TokId>,
}

/// All tokens of one encoding.
#[derive(Debug, Default)]
pub struct Arena {
    toks: Vec<Token>,
}

impl Arena {
    pub fn new() -> Self {
        Arena::default()
    }

    pub fn alloc(&mut self, t: Token) -> TokId {
        self.toks.push(t);
        TokId(self.toks.len() - 1)
    }

    pub fn get(&self, id: TokId) -> &Token {
        &self.toks[id.0]
    }

    pub fn get_mut(&mut self, id: TokId) -> &mut Token {
        &mut self.toks[id.0]
    }

    /// Go `(*Token).AddColumn` (nil-safe).
    pub fn add_column(&mut self, id: Option<TokId>, col: i64) {
        if let Some(id) = id {
            self.toks[id.0].pos.column += col;
        }
    }

    /// Go `Tokens.Add`: link `tk` after `last`.
    pub fn link(&mut self, last: TokId, tk: TokId) {
        self.toks[last.0].next = Some(tk);
        self.toks[tk.0].prev = Some(last);
    }
}

fn mk(typ: TT, indicator: Indicator, value: &str, org: &str, pos: Position) -> Token {
    Token {
        typ,
        indicator,
        value: value.to_string(),
        origin: org.to_string(),
        error: String::new(),
        pos,
        next: None,
        prev: None,
    }
}

const NULL_KEYWORDS: [&str; 4] = ["null", "Null", "NULL", "~"];
const BOOL_KEYWORDS: [&str; 6] = ["true", "True", "TRUE", "false", "False", "FALSE"];
const LEGACY_BOOL_KEYWORDS: [&str; 16] = [
    "y", "Y", "yes", "Yes", "YES", "n", "N", "no", "No", "NO", "on", "On", "ON", "off", "Off",
    "OFF",
];
const INF_KEYWORDS: [&str; 6] = [".inf", ".Inf", ".INF", "-.inf", "-.Inf", "-.INF"];
const NAN_KEYWORDS: [&str; 3] = [".nan", ".NaN", ".NAN"];

/// Go `reservedKeywordMap` lookup (decode side).
fn reserved_keyword_type(v: &str) -> Option<TT> {
    if NULL_KEYWORDS.contains(&v) {
        Some(TT::Null)
    } else if BOOL_KEYWORDS.contains(&v) {
        Some(TT::Bool)
    } else if INF_KEYWORDS.contains(&v) {
        Some(TT::Infinity)
    } else if NAN_KEYWORDS.contains(&v) {
        Some(TT::Nan)
    } else {
        None
    }
}

/// Go `token.NumberType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberType {
    Decimal,
    Binary,
    Octet,
    Hex,
    Float,
}

/// Go `toNumber`: `Ok(None)` is "not a number" without error. `Err(None)` is a case this
/// port cannot decide (a hex float at the overflow boundary).
fn to_number(value: &str) -> std::result::Result<Option<NumberType>, Option<NumErr>> {
    if value.is_empty() || value.starts_with('_') {
        return Ok(None);
    }
    let dot_count = value.matches('.').count();
    if dot_count > 1 {
        return Ok(None);
    }
    let is_negative = value.starts_with('-');
    let t1 = value.strip_prefix('+').unwrap_or(value);
    let t2 = t1.strip_prefix('-').unwrap_or(t1);
    let mut normalized = t2.replace('_', "");
    let (typ, base) = if let Some(r) = normalized.strip_prefix("0x") {
        normalized = r.to_string();
        (NumberType::Hex, 16)
    } else if let Some(r) = normalized.strip_prefix("0o") {
        normalized = r.to_string();
        (NumberType::Octet, 8)
    } else if let Some(r) = normalized.strip_prefix("0b") {
        normalized = r.to_string();
        (NumberType::Binary, 2)
    } else if normalized.starts_with('0') && normalized.len() > 1 && dot_count == 0 {
        (NumberType::Octet, 8)
    } else if dot_count == 1 {
        (NumberType::Float, 10)
    } else {
        (NumberType::Decimal, 10)
    };
    let text = if is_negative {
        format!("-{normalized}")
    } else {
        normalized
    };
    if typ == NumberType::Float {
        return match parse_float_check(&text) {
            Some(Ok(())) => Ok(Some(typ)),
            Some(Err(e)) => Err(Some(e)),
            None => Err(None),
        };
    }
    let r = if is_negative {
        parse_int(&text, base).map(|_| ())
    } else {
        parse_uint(&text, base).map(|_| ())
    };
    match r {
        Ok(()) => Ok(Some(typ)),
        Err(e) => Err(Some(e)),
    }
}

/// The `Value` of Go `token.ToNumber(value)`: `int64` (negative), `uint64`, or `float64`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NumValue {
    I64(i64),
    U64(u64),
    F64(f64),
}

/// Go `token.ToNumber(value).Value` (`None` when ToNumber returns nil).
pub fn number_value(value: &str) -> Result<Option<NumValue>> {
    if number_type(value)?.is_none() {
        return Ok(None);
    }
    let dot_count = value.matches('.').count();
    let is_negative = value.starts_with('-');
    let t1 = value.strip_prefix('+').unwrap_or(value);
    let t2 = t1.strip_prefix('-').unwrap_or(t1);
    let mut normalized = t2.replace('_', "");
    let (float, base) = if let Some(r) = normalized.strip_prefix("0x") {
        normalized = r.to_string();
        (false, 16)
    } else if let Some(r) = normalized.strip_prefix("0o") {
        normalized = r.to_string();
        (false, 8)
    } else if let Some(r) = normalized.strip_prefix("0b") {
        normalized = r.to_string();
        (false, 2)
    } else if normalized.starts_with('0') && normalized.len() > 1 && dot_count == 0 {
        (false, 8)
    } else if dot_count == 1 {
        (true, 10)
    } else {
        (false, 10)
    };
    let text = if is_negative {
        format!("-{normalized}")
    } else {
        normalized
    };
    // `number_type` accepted `value` with the same parsers, so these cannot fail.
    let undecided = || internal(&format!("number value of {value:?}"));
    if float {
        return match crate::gostr::go_parse_float(&text) {
            Ok(f) => Ok(Some(NumValue::F64(f))),
            Err(_) => Err(undecided()),
        };
    }
    if is_negative {
        parse_int(&text, base)
            .map(|v| Some(NumValue::I64(v)))
            .map_err(|_| undecided())
    } else {
        parse_uint(&text, base)
            .map(|v| Some(NumValue::U64(v)))
            .map_err(|_| undecided())
    }
}

/// Go `token.ToNumber` (nil on any parse error).
pub fn number_type(value: &str) -> Result<Option<NumberType>> {
    match to_number(value) {
        Ok(t) => Ok(t),
        Err(Some(_)) => Ok(None),
        Err(None) => Err(undecided(value)),
    }
}

/// `parse_float_check` always decides now (the hex boundary is rounded as Go's atofHex).
fn undecided(value: &str) -> Error {
    internal(&format!("number detection for {value:?}"))
}

/// An internal invariant of this port failed (a bug, never a Go behaviour): a plain error.
pub(crate) fn internal(what: &str) -> Error {
    Error::Go(format!("goyaml: internal error: {what}"))
}

/// Go `isNumber` (true also for out-of-range numbers).
fn is_number(value: &str) -> Result<bool> {
    match to_number(value) {
        Ok(t) => Ok(t.is_some()),
        Err(Some(NumErr::Range)) => Ok(true),
        Err(Some(NumErr::Syntax)) => Ok(false),
        Err(None) => Err(undecided(value)),
    }
}

/// Go `token.IsNeedQuoted`.
pub fn is_need_quoted(value: &str) -> Result<bool> {
    if value.is_empty() {
        return Ok(true);
    }
    if NULL_KEYWORDS.contains(&value)
        || BOOL_KEYWORDS.contains(&value)
        || LEGACY_BOOL_KEYWORDS.contains(&value)
    {
        return Ok(true);
    }
    if is_number(value)? {
        return Ok(true);
    }
    if value == "-" {
        return Ok(true);
    }
    let b = value.as_bytes();
    if matches!(
        b[0],
        b'*' | b'&'
            | b'['
            | b'{'
            | b'}'
            | b']'
            | b','
            | b'!'
            | b'|'
            | b'>'
            | b'%'
            | b'\''
            | b'"'
            | b'@'
            | b' '
            | b'`'
    ) {
        return Ok(true);
    }
    if matches!(b[b.len() - 1], b':' | b' ') {
        return Ok(true);
    }
    if is_timestamp(value) {
        return Ok(true);
    }
    for (i, c) in value.char_indices() {
        match c {
            '#' | '\\' => return Ok(true),
            ':' | '-' if i + 1 < b.len() && b[i + 1] == b' ' => return Ok(true),
            _ => {}
        }
    }
    Ok(false)
}

/// Go `token.DetectLineBreakCharacter`.
pub fn detect_line_break_character(src: &str) -> &'static str {
    let nc = src.matches('\n').count();
    let rc = src.matches('\r').count();
    let rnc = src.matches("\r\n").count();
    if nc == rnc && rc == rnc {
        "\r\n"
    } else if rc > nc {
        "\r"
    } else {
        "\n"
    }
}

/// Go `token.LiteralBlockHeader`.
pub fn literal_block_header(value: &str) -> &'static str {
    let lbc = detect_line_break_character(value);
    if !value.contains(lbc) {
        ""
    } else if value.ends_with(&format!("{lbc}{lbc}")) {
        "|+"
    } else if value.ends_with(lbc) {
        "|"
    } else {
        "|-"
    }
}

/// Go `token.New`.
pub fn new_token(value: &str, org: &str, pos: Position) -> Result<Token> {
    if let Some(t) = reserved_keyword_type(value) {
        return Ok(mk(t, Indicator::Not, value, org, pos));
    }
    if let Some(nt) = number_type(value)? {
        let typ = match nt {
            NumberType::Decimal => TT::Integer,
            NumberType::Float => TT::Float,
            NumberType::Binary => TT::BinaryInteger,
            NumberType::Octet => TT::OctetInteger,
            NumberType::Hex => TT::HexInteger,
        };
        return Ok(mk(typ, Indicator::Not, value, org, pos));
    }
    Ok(string(value, org, pos))
}

/// Go `token.String`.
pub fn string(value: &str, org: &str, pos: Position) -> Token {
    mk(TT::String, Indicator::Not, value, org, pos)
}

pub fn sequence_entry(org: &str, pos: Position) -> Token {
    mk(TT::SequenceEntry, Indicator::BlockStructure, "-", org, pos)
}

pub fn mapping_key(pos: Position) -> Token {
    mk(TT::MappingKey, Indicator::BlockStructure, "?", "?", pos)
}

pub fn mapping_value(pos: Position) -> Token {
    mk(TT::MappingValue, Indicator::BlockStructure, ":", ":", pos)
}

pub fn collect_entry(org: &str, pos: Position) -> Token {
    mk(TT::CollectEntry, Indicator::FlowCollection, ",", org, pos)
}

pub fn sequence_start(org: &str, pos: Position) -> Token {
    mk(TT::SequenceStart, Indicator::FlowCollection, "[", org, pos)
}

pub fn sequence_end(org: &str, pos: Position) -> Token {
    mk(TT::SequenceEnd, Indicator::FlowCollection, "]", org, pos)
}

pub fn mapping_start(org: &str, pos: Position) -> Token {
    mk(TT::MappingStart, Indicator::FlowCollection, "{", org, pos)
}

pub fn mapping_end(org: &str, pos: Position) -> Token {
    mk(TT::MappingEnd, Indicator::FlowCollection, "}", org, pos)
}

pub fn comment(value: &str, org: &str, pos: Position) -> Token {
    mk(TT::Comment, Indicator::Comment, value, org, pos)
}

pub fn anchor(org: &str, pos: Position) -> Token {
    mk(TT::Anchor, Indicator::NodeProperty, "&", org, pos)
}

pub fn alias(org: &str, pos: Position) -> Token {
    mk(TT::Alias, Indicator::NodeProperty, "*", org, pos)
}

pub fn tag(value: &str, org: &str, pos: Position) -> Token {
    mk(TT::Tag, Indicator::NodeProperty, value, org, pos)
}

pub fn literal(value: &str, org: &str, pos: Position) -> Token {
    mk(TT::Literal, Indicator::BlockScalar, value, org, pos)
}

pub fn folded(value: &str, org: &str, pos: Position) -> Token {
    mk(TT::Folded, Indicator::BlockScalar, value, org, pos)
}

pub fn single_quote(value: &str, org: &str, pos: Position) -> Token {
    mk(TT::SingleQuote, Indicator::QuotedScalar, value, org, pos)
}

pub fn double_quote(value: &str, org: &str, pos: Position) -> Token {
    mk(TT::DoubleQuote, Indicator::QuotedScalar, value, org, pos)
}

pub fn directive(org: &str, pos: Position) -> Token {
    mk(TT::Directive, Indicator::Directive, "%", org, pos)
}

pub fn merge_key(org: &str, pos: Position) -> Token {
    mk(TT::MergeKey, Indicator::Not, "<<", org, pos)
}

pub fn document_header(org: &str, pos: Position) -> Token {
    mk(TT::DocumentHeader, Indicator::Not, "---", org, pos)
}

pub fn document_end(org: &str, pos: Position) -> Token {
    mk(TT::DocumentEnd, Indicator::Not, "...", org, pos)
}

/// Go `token.Invalid`.
pub fn invalid(err: &str, org: &str, pos: Position) -> Token {
    let mut t = mk(TT::Invalid, Indicator::Not, org, org, pos);
    t.error = err.to_string();
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn need_quoted() {
        let t = |s: &str| is_need_quoted(s).unwrap_or(false);
        for s in [
            "",
            "yes",
            "on",
            "n",
            "Y",
            "1.0",
            "0123",
            "1_000",
            "-1",
            ".5",
            "15.0",
            "a#c",
            "back\\slash",
            "12:30",
            "1:2",
            "-",
            "a: b",
            "- x",
            "x:",
            "x ",
            " x",
        ] {
            assert!(t(s), "{s:?}");
        }
        for s in [
            "1e3", "1.0.0", "?q", "=", "<<", ".inf", ".nan", "a:b", "http://x", "x{y}", "a,b",
            "a]b", "08",
        ] {
            assert!(!t(s), "{s:?}");
        }
    }

    #[test]
    fn headers() {
        assert_eq!(literal_block_header("a\nb"), "|-");
        assert_eq!(literal_block_header("a\nb\n"), "|");
        assert_eq!(literal_block_header("a\nb\n\n"), "|+");
        assert_eq!(literal_block_header("ab"), "");
        assert_eq!(detect_line_break_character("ab"), "\r\n");
    }
}
