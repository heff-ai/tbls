//! The parts of Go 1.27 `encoding/json` (v1) that the Google auth libraries use, with Go's
//! exact error texts: `json.Unmarshal` into the credential structs (syntax errors from the
//! scanner, `*UnmarshalTypeError` with Go's struct/field context, case-insensitive field
//! matching), `json.NewDecoder(r).Decode`, `map[string]interface{}` lookups and string
//! encoding (`json.Marshal` with HTML escaping).

use crate::goquote::quote_char;

/// A parsed JSON value with the byte span of its literal text (for `json.RawMessage`).
#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Null,
    Bool(bool),
    /// The number literal as written.
    Number(String),
    String(String),
    Array(Vec<Node>),
    /// Keys in input order; duplicates kept (later ones win when decoding).
    Object(Vec<(String, Node)>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
}

impl Node {
    /// Go's value kind name in `*UnmarshalTypeError.Value` for non-number values.
    fn value_name(&self) -> &'static str {
        match self.kind {
            Kind::Null => "null",
            Kind::Bool(_) => "bool",
            Kind::Number(_) => "number",
            Kind::String(_) => "string",
            Kind::Array(_) => "array",
            Kind::Object(_) => "object",
        }
    }
}

const MAX_NESTING_DEPTH: usize = 10000;

#[derive(Clone, Copy, PartialEq)]
enum Step {
    BeginValue,
    BeginValueOrEmpty,
    BeginStringOrEmpty,
    BeginString,
    EndValue,
    EndTop,
    InString,
    InStringEsc,
    InStringEscU(u8),
    Neg,
    One,
    Zero,
    Dot,
    Dot0,
    E,
    ESign,
    E0,
    Lit(&'static [u8], &'static str, usize),
    Error,
}

#[derive(Clone, Copy, PartialEq)]
enum Parse {
    ObjectKey,
    ObjectValue,
    ArrayValue,
}

/// Port of Go's `encoding/json` scanner (validation only).
struct Scanner {
    step: Step,
    end_top: bool,
    parse_state: Vec<Parse>,
    err: Option<String>,
}

#[derive(PartialEq)]
enum Op {
    Continue,
    End,
    Error,
}

fn is_space(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\r' || c == b'\n'
}

fn is_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

impl Scanner {
    fn new() -> Self {
        Scanner {
            step: Step::BeginValue,
            end_top: false,
            parse_state: Vec::new(),
            err: None,
        }
    }

    fn error(&mut self, c: u8, context: &str) -> Op {
        self.step = Step::Error;
        self.err = Some(format!("invalid character {} {}", quote_char(c), context));
        Op::Error
    }

    fn push(&mut self, c: u8, p: Parse) -> Op {
        self.parse_state.push(p);
        if self.parse_state.len() <= MAX_NESTING_DEPTH {
            return Op::Continue;
        }
        self.error(c, "exceeded max depth")
    }

    fn pop(&mut self) {
        self.parse_state.pop();
        if self.parse_state.is_empty() {
            self.step = Step::EndTop;
            self.end_top = true;
        } else {
            self.step = Step::EndValue;
        }
    }

    fn eof(&mut self) -> Op {
        if self.err.is_some() {
            return Op::Error;
        }
        if self.end_top {
            return Op::End;
        }
        self.step(b' ');
        if self.end_top {
            return Op::End;
        }
        if self.err.is_none() {
            self.err = Some("unexpected end of JSON input".to_string());
        }
        Op::Error
    }

    fn begin_value(&mut self, c: u8) -> Op {
        if is_space(c) {
            return Op::Continue;
        }
        match c {
            b'{' => {
                self.step = Step::BeginStringOrEmpty;
                self.push(c, Parse::ObjectKey)
            }
            b'[' => {
                self.step = Step::BeginValueOrEmpty;
                self.push(c, Parse::ArrayValue)
            }
            b'"' => {
                self.step = Step::InString;
                Op::Continue
            }
            b'-' => {
                self.step = Step::Neg;
                Op::Continue
            }
            b'0' => {
                self.step = Step::Zero;
                Op::Continue
            }
            b't' => {
                self.step = Step::Lit(b"rue", "true", 0);
                Op::Continue
            }
            b'f' => {
                self.step = Step::Lit(b"alse", "false", 0);
                Op::Continue
            }
            b'n' => {
                self.step = Step::Lit(b"ull", "null", 0);
                Op::Continue
            }
            b'1'..=b'9' => {
                self.step = Step::One;
                Op::Continue
            }
            _ => self.error(c, "looking for beginning of value"),
        }
    }

    fn end_value(&mut self, c: u8) -> Op {
        let n = self.parse_state.len();
        if n == 0 {
            self.step = Step::EndTop;
            self.end_top = true;
            return self.end_top_step(c);
        }
        if is_space(c) {
            self.step = Step::EndValue;
            return Op::Continue;
        }
        let ps = self.parse_state[n - 1];
        match ps {
            Parse::ObjectKey => {
                if c == b':' {
                    self.parse_state[n - 1] = Parse::ObjectValue;
                    self.step = Step::BeginValue;
                    return Op::Continue;
                }
                self.error(c, "after object key")
            }
            Parse::ObjectValue => {
                if c == b',' {
                    self.parse_state[n - 1] = Parse::ObjectKey;
                    self.step = Step::BeginString;
                    return Op::Continue;
                }
                if c == b'}' {
                    self.pop();
                    return Op::Continue;
                }
                self.error(c, "after object key:value pair")
            }
            Parse::ArrayValue => {
                if c == b',' {
                    self.step = Step::BeginValue;
                    return Op::Continue;
                }
                if c == b']' {
                    self.pop();
                    return Op::Continue;
                }
                self.error(c, "after array element")
            }
        }
    }

    fn end_top_step(&mut self, c: u8) -> Op {
        if !is_space(c) {
            self.error(c, "after top-level value");
        }
        Op::End
    }

    fn step(&mut self, c: u8) -> Op {
        match self.step {
            Step::BeginValue => self.begin_value(c),
            Step::BeginValueOrEmpty => {
                if is_space(c) {
                    return Op::Continue;
                }
                if c == b']' {
                    return self.end_value(c);
                }
                self.begin_value(c)
            }
            Step::BeginStringOrEmpty => {
                if is_space(c) {
                    return Op::Continue;
                }
                if c == b'}' {
                    let n = self.parse_state.len();
                    if let Some(p) = n.checked_sub(1).and_then(|i| self.parse_state.get_mut(i)) {
                        *p = Parse::ObjectValue;
                    }
                    return self.end_value(c);
                }
                self.begin_string(c)
            }
            Step::BeginString => self.begin_string(c),
            Step::EndValue => self.end_value(c),
            Step::EndTop => self.end_top_step(c),
            Step::InString => {
                if c == b'"' {
                    self.step = Step::EndValue;
                    return Op::Continue;
                }
                if c == b'\\' {
                    self.step = Step::InStringEsc;
                    return Op::Continue;
                }
                if c < 0x20 {
                    return self.error(c, "in string literal");
                }
                Op::Continue
            }
            Step::InStringEsc => match c {
                b'b' | b'f' | b'n' | b'r' | b't' | b'\\' | b'/' | b'"' => {
                    self.step = Step::InString;
                    Op::Continue
                }
                b'u' => {
                    self.step = Step::InStringEscU(0);
                    Op::Continue
                }
                _ => self.error(c, "in string escape code"),
            },
            Step::InStringEscU(i) => {
                if is_hex(c) {
                    self.step = if i == 3 {
                        Step::InString
                    } else {
                        Step::InStringEscU(i + 1)
                    };
                    return Op::Continue;
                }
                self.error(c, "in \\u hexadecimal character escape")
            }
            Step::Neg => {
                if c == b'0' {
                    self.step = Step::Zero;
                    return Op::Continue;
                }
                if c.is_ascii_digit() {
                    self.step = Step::One;
                    return Op::Continue;
                }
                self.error(c, "in numeric literal")
            }
            Step::One => {
                if c.is_ascii_digit() {
                    return Op::Continue;
                }
                self.zero(c)
            }
            Step::Zero => self.zero(c),
            Step::Dot => {
                if c.is_ascii_digit() {
                    self.step = Step::Dot0;
                    return Op::Continue;
                }
                self.error(c, "after decimal point in numeric literal")
            }
            Step::Dot0 => {
                if c.is_ascii_digit() {
                    return Op::Continue;
                }
                if c == b'e' || c == b'E' {
                    self.step = Step::E;
                    return Op::Continue;
                }
                self.end_value(c)
            }
            Step::E => {
                if c == b'+' || c == b'-' {
                    self.step = Step::ESign;
                    return Op::Continue;
                }
                self.e_sign(c)
            }
            Step::ESign => self.e_sign(c),
            Step::E0 => {
                if c.is_ascii_digit() {
                    return Op::Continue;
                }
                self.end_value(c)
            }
            Step::Lit(rest, word, i) => {
                let want = rest.get(i).copied().unwrap_or(b' ');
                if c == want {
                    self.step = if i + 1 == rest.len() {
                        Step::EndValue
                    } else {
                        Step::Lit(rest, word, i + 1)
                    };
                    return Op::Continue;
                }
                let msg = format!("in literal {word} (expecting {})", quote_char(want));
                self.error(c, &msg)
            }
            Step::Error => Op::Error,
        }
    }

    fn begin_string(&mut self, c: u8) -> Op {
        if is_space(c) {
            return Op::Continue;
        }
        if c == b'"' {
            self.step = Step::InString;
            return Op::Continue;
        }
        self.error(c, "looking for beginning of object key string")
    }

    fn zero(&mut self, c: u8) -> Op {
        if c == b'.' {
            self.step = Step::Dot;
            return Op::Continue;
        }
        if c == b'e' || c == b'E' {
            self.step = Step::E;
            return Op::Continue;
        }
        self.end_value(c)
    }

    fn e_sign(&mut self, c: u8) -> Op {
        if c.is_ascii_digit() {
            self.step = Step::E0;
            return Op::Continue;
        }
        self.error(c, "in exponent of numeric literal")
    }
}

/// Go's `checkValid`: the `*json.SyntaxError` text, if any.
pub fn check_valid(data: &[u8]) -> Result<(), String> {
    let mut s = Scanner::new();
    for &c in data {
        if s.step(c) == Op::Error {
            return Err(s.err.unwrap_or_default());
        }
    }
    if s.eof() == Op::Error {
        return Err(s.err.unwrap_or_default());
    }
    Ok(())
}

/// Result of `json.NewDecoder(bytes).Decode(&v)`'s read of the first value: the byte range
/// of the value, or Go's error text (`EOF`, `unexpected EOF`, a syntax error).
pub fn decoder_first_value(data: &[u8]) -> Result<(usize, usize), String> {
    // Skip leading whitespace (Decoder.peek / readValue).
    let mut i = 0;
    while i < data.len() && data.get(i).is_some_and(|&c| is_space(c)) {
        i += 1;
    }
    if i == data.len() {
        return Err("EOF".to_string());
    }
    let start = i;
    let mut s = Scanner::new();
    // Go's Decoder.readValue: step through bytes; a value that ends at a delimiter is
    // complete when the scanner reports End (scanEnd is reported for the byte after it).
    let mut j = start;
    while j < data.len() {
        let c = data.get(j).copied().unwrap_or(b' ');
        // Go: "if v := scan.step(scan, c); v >= scanEndObject { switch v { case
        // scanEndObject, scanEndArray: if stateEndValue(scan, ' ') == scanEnd {
        // scanp = i+1; break Input } case scanEnd: break Input; case scanError: ... } }"
        let before_depth = s.parse_state.len();
        let op = s.step(c);
        match op {
            Op::Error => return Err(s.err.unwrap_or_default()),
            Op::End => return Ok((start, j)),
            Op::Continue => {
                if (c == b'}' || c == b']') && before_depth == 1 && s.parse_state.is_empty() {
                    return Ok((start, j + 1));
                }
            }
        }
        j += 1;
    }
    // At EOF: a complete top-level scalar is accepted (scan.eof() == scanEnd), else
    // io.ErrUnexpectedEOF.
    if s.eof() == Op::End {
        return Ok((start, data.len()));
    }
    // Go reports a syntax error found at EOF? scanner.eof only reports "unexpected end";
    // the Decoder maps a non-space-only remainder to io.ErrUnexpectedEOF.
    Err("unexpected EOF".to_string())
}

/// Go `utf8.DecodeRune`: (rune, size); invalid encodings give (U+FFFD, 1).
pub fn decode_rune(b: &[u8]) -> (char, usize) {
    let Some(&b0) = b.first() else {
        return ('\u{FFFD}', 0);
    };
    if b0 < 0x80 {
        return (b0 as char, 1);
    }
    let (need, min, lo, hi) = match b0 {
        0xC2..=0xDF => (1, 0x80u32, 0x80u8, 0xBFu8),
        0xE0 => (2, 0x800, 0xA0, 0xBF),
        0xE1..=0xEC | 0xEE..=0xEF => (2, 0x800, 0x80, 0xBF),
        0xED => (2, 0x800, 0x80, 0x9F),
        0xF0 => (3, 0x10000, 0x90, 0xBF),
        0xF1..=0xF3 => (3, 0x10000, 0x80, 0xBF),
        0xF4 => (3, 0x10000, 0x80, 0x8F),
        _ => return ('\u{FFFD}', 1),
    };
    let _ = min;
    let Some(b1) = b.get(1).copied() else {
        return ('\u{FFFD}', 1);
    };
    if b1 < lo || b1 > hi {
        return ('\u{FFFD}', 1);
    }
    let mut r: u32 = match need {
        1 => u32::from(b0 & 0x1F),
        2 => u32::from(b0 & 0x0F),
        _ => u32::from(b0 & 0x07),
    };
    r = (r << 6) | u32::from(b1 & 0x3F);
    for k in 2..=need {
        let Some(bk) = b.get(k).copied() else {
            return ('\u{FFFD}', 1);
        };
        if !(0x80..=0xBF).contains(&bk) {
            return ('\u{FFFD}', 1);
        }
        r = (r << 6) | u32::from(bk & 0x3F);
    }
    match char::from_u32(r) {
        Some(c) => (c, need + 1),
        None => ('\u{FFFD}', 1),
    }
}

/// Go's lossy byte-to-string conversion used by `unquote` (each invalid byte is U+FFFD).
pub fn go_string_lossy(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let (c, n) = decode_rune(b.get(i..).unwrap_or_default());
        out.push(c);
        i += n.max(1);
    }
    out
}

struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
}

fn hex4(b: &[u8]) -> Option<u32> {
    if b.len() < 4 {
        return None;
    }
    let s = std::str::from_utf8(b.get(..4)?).ok()?;
    u32::from_str_radix(s, 16).ok()
}

impl Parser<'_> {
    fn peek(&self) -> u8 {
        self.data.get(self.pos).copied().unwrap_or(0)
    }

    fn ws(&mut self) {
        while self.pos < self.data.len() && is_space(self.peek()) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Node {
        self.ws();
        let start = self.pos;
        let kind = match self.peek() {
            b'{' => {
                self.pos += 1;
                let mut members = Vec::new();
                self.ws();
                if self.peek() == b'}' {
                    self.pos += 1;
                } else {
                    loop {
                        self.ws();
                        let k = self.string();
                        self.ws();
                        self.pos += 1; // ':'
                        let v = self.value();
                        members.push((k, v));
                        self.ws();
                        let c = self.peek();
                        self.pos += 1;
                        if c != b',' {
                            break;
                        }
                    }
                }
                Kind::Object(members)
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == b']' {
                    self.pos += 1;
                } else {
                    loop {
                        items.push(self.value());
                        self.ws();
                        let c = self.peek();
                        self.pos += 1;
                        if c != b',' {
                            break;
                        }
                    }
                }
                Kind::Array(items)
            }
            b'"' => Kind::String(self.string()),
            b't' => {
                self.pos += 4;
                Kind::Bool(true)
            }
            b'f' => {
                self.pos += 5;
                Kind::Bool(false)
            }
            b'n' => {
                self.pos += 4;
                Kind::Null
            }
            _ => {
                let s = self.pos;
                while self.pos < self.data.len()
                    && matches!(self.peek(), b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    self.pos += 1;
                }
                Kind::Number(
                    String::from_utf8_lossy(self.data.get(s..self.pos).unwrap_or_default())
                        .into_owned(),
                )
            }
        };
        Node {
            kind,
            start,
            end: self.pos,
        }
    }

    /// Go `unquote` of a (valid) string literal at `pos`.
    fn string(&mut self) -> String {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let c = self.peek();
            if self.pos >= self.data.len() {
                break;
            }
            match c {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\\' => {
                    let e = self.data.get(self.pos + 1).copied().unwrap_or(0);
                    self.pos += 2;
                    match e {
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let r = hex4(self.data.get(self.pos..).unwrap_or_default())
                                .unwrap_or(0xFFFD);
                            self.pos += 4;
                            if (0xD800..0xE000).contains(&r) {
                                // utf16.IsSurrogate: try a following \uXXXX.
                                let rest = self.data.get(self.pos..).unwrap_or_default();
                                let mut done = false;
                                if rest.len() >= 6
                                    && rest.first() == Some(&b'\\')
                                    && rest.get(1) == Some(&b'u')
                                    && let Some(r2) = hex4(rest.get(2..).unwrap_or_default())
                                    && (0xD800..0xDC00).contains(&r)
                                    && (0xDC00..0xE000).contains(&r2)
                                {
                                    let dec = (((r - 0xD800) << 10) | (r2 - 0xDC00)) + 0x10000;
                                    if let Some(ch) = char::from_u32(dec) {
                                        out.push(ch);
                                        self.pos += 6;
                                        done = true;
                                    }
                                }
                                if !done {
                                    out.push('\u{FFFD}');
                                }
                            } else {
                                out.push(char::from_u32(r).unwrap_or('\u{FFFD}'));
                            }
                        }
                        other => out.push(other as char),
                    }
                }
                _ => {
                    let (ch, n) = decode_rune(self.data.get(self.pos..).unwrap_or_default());
                    out.push(ch);
                    self.pos += n.max(1);
                }
            }
        }
        out
    }
}

/// Parse already validated JSON (call [`check_valid`] first).
pub fn parse_valid(data: &[u8]) -> Node {
    let mut p = Parser { data, pos: 0 };
    p.value()
}

/// `json.Unmarshal` syntax phase: the tree, or Go's syntax error text.
pub fn parse(data: &[u8]) -> Result<Node, String> {
    check_valid(data)?;
    Ok(parse_valid(data))
}

// ---------------------------------------------------------------------------------------
// Typed decoding into Go structs.

/// Go field types used by the credential structs.
#[derive(Clone, Copy)]
pub enum Ty {
    Str,
    /// `int` / `int64` (both 64-bit on linux/amd64); the name is the Go type name.
    Int(&'static str),
    /// `*int`.
    PtrInt,
    StrSlice,
    StrMap,
    Struct(&'static StructDef),
    PtrStruct(&'static StructDef),
    /// `json.RawMessage`.
    Raw,
    /// `time.Time` (only `null` is reproduced; anything else is unsupported).
    Time,
    /// Go `oauth2.expirationTime` (custom UnmarshalJSON via json.Number); only numbers
    /// and null are reproduced.
    ExpirationTime,
}

pub struct FieldDef {
    /// The JSON name (from the tag, or the Go field name).
    pub name: &'static str,
    pub ty: Ty,
    /// For a field promoted from an embedded struct: the embedded field's Go name.
    pub embedded_in: Option<&'static str>,
}

pub struct StructDef {
    /// `reflect.Type.Name()` ("" for anonymous structs).
    pub name: &'static str,
    /// `reflect.Type.String()`.
    pub type_string: &'static str,
    pub fields: &'static [FieldDef],
}

/// A decoded field value.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Str(String),
    Int(i64),
    PtrInt(Option<i64>),
    StrSlice(Option<Vec<String>>),
    StrMap(Option<Vec<(String, String)>>),
    Struct(Rec),
    PtrStruct(Option<Rec>),
    Raw(Option<Vec<u8>>),
}

/// A decoded struct: field name -> value (fields never set keep their zero value).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Rec {
    pub vals: Vec<(&'static str, Val)>,
}

impl Rec {
    fn zero(def: &'static StructDef) -> Rec {
        Rec {
            vals: def
                .fields
                .iter()
                .map(|f| (f.name, zero_val(f.ty)))
                .collect(),
        }
    }

    fn get(&self, name: &str) -> Option<&Val> {
        self.vals.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    fn get_mut(&mut self, name: &str) -> Option<&mut Val> {
        self.vals
            .iter_mut()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v)
    }

    pub fn str(&self, name: &str) -> String {
        match self.get(name) {
            Some(Val::Str(s)) => s.clone(),
            _ => String::new(),
        }
    }

    pub fn int(&self, name: &str) -> i64 {
        match self.get(name) {
            Some(Val::Int(i)) => *i,
            Some(Val::PtrInt(Some(i))) => *i,
            _ => 0,
        }
    }

    pub fn ptr_int(&self, name: &str) -> Option<i64> {
        match self.get(name) {
            Some(Val::PtrInt(p)) => *p,
            _ => None,
        }
    }

    pub fn strs(&self, name: &str) -> Option<Vec<String>> {
        match self.get(name) {
            Some(Val::StrSlice(s)) => s.clone(),
            _ => None,
        }
    }

    pub fn map(&self, name: &str) -> Option<Vec<(String, String)>> {
        match self.get(name) {
            Some(Val::StrMap(m)) => m.clone(),
            _ => None,
        }
    }

    pub fn rec(&self, name: &str) -> Option<Rec> {
        match self.get(name) {
            Some(Val::Struct(r)) => Some(r.clone()),
            Some(Val::PtrStruct(r)) => r.clone(),
            _ => None,
        }
    }

    pub fn raw(&self, name: &str) -> Option<Vec<u8>> {
        match self.get(name) {
            Some(Val::Raw(r)) => r.clone(),
            _ => None,
        }
    }
}

fn zero_val(ty: Ty) -> Val {
    match ty {
        Ty::Str | Ty::Time => Val::Str(String::new()),
        Ty::Int(_) | Ty::ExpirationTime => Val::Int(0),
        Ty::PtrInt => Val::PtrInt(None),
        Ty::StrSlice => Val::StrSlice(None),
        Ty::StrMap => Val::StrMap(None),
        Ty::Struct(d) => Val::Struct(Rec::zero(d)),
        Ty::PtrStruct(_) => Val::PtrStruct(None),
        Ty::Raw => Val::Raw(None),
    }
}

/// Go's `foldName` for matching keys to field names (ASCII upper-casing plus the two
/// non-ASCII runes whose case orbit contains an ASCII letter).
fn fold_name(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => c.to_ascii_uppercase(),
            '\u{017F}' => 'S',
            '\u{212A}' => 'K',
            _ => c,
        })
        .collect()
}

#[derive(Debug)]
pub enum DecodeError {
    /// Go error text.
    Go(String),
    /// Behavior not reproduced.
    Unsupported(String),
}

struct Ctx<'a> {
    data: &'a [u8],
    saved: Option<DecodeError>,
}

struct ErrCtx {
    /// `reflect.Type.Name()` of the innermost struct, if any.
    struct_name: Option<&'static str>,
    stack: Vec<&'static str>,
}

impl Ctx<'_> {
    fn save_type_error(&mut self, ec: &ErrCtx, value: &str, type_string: &str) {
        if self.saved.is_some() {
            return;
        }
        let msg = if ec.struct_name.is_some() || !ec.stack.is_empty() {
            format!(
                "json: cannot unmarshal {value} into Go struct field {}.{} of type {type_string}",
                ec.struct_name.unwrap_or(""),
                ec.stack.join(".")
            )
        } else {
            format!("json: cannot unmarshal {value} into Go value of type {type_string}")
        };
        self.saved = Some(DecodeError::Go(msg));
    }

    fn unsupported(&mut self, why: &str) {
        if self.saved.is_none() {
            self.saved = Some(DecodeError::Unsupported(why.to_string()));
        }
    }
}

fn parse_go_int(s: &str) -> Option<i64> {
    // strconv.ParseInt(s, 10, 64): optional sign, decimal digits only.
    let (neg, digits) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: i128 = 0;
    for b in digits.bytes() {
        v = v * 10 + i128::from(b - b'0');
        if v > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    let v = if neg { -v } else { v };
    i64::try_from(v).ok()
}

fn decode_into(ctx: &mut Ctx, node: &Node, ty: Ty, cur: &mut Val, ec: &mut ErrCtx) {
    match ty {
        Ty::Str => match &node.kind {
            Kind::Null => {}
            Kind::String(s) => *cur = Val::Str(s.clone()),
            _ => ctx.save_type_error(ec, node.value_name(), "string"),
        },
        Ty::Int(tn) => match &node.kind {
            Kind::Null => {}
            Kind::Number(n) => match parse_go_int(n) {
                Some(i) => *cur = Val::Int(i),
                None => ctx.save_type_error(ec, &format!("number {n}"), tn),
            },
            _ => ctx.save_type_error(ec, node.value_name(), tn),
        },
        Ty::PtrInt => match &node.kind {
            Kind::Null => *cur = Val::PtrInt(None),
            Kind::Number(n) => match parse_go_int(n) {
                Some(i) => *cur = Val::PtrInt(Some(i)),
                None => {
                    // The pointer is allocated before the failed store.
                    if !matches!(cur, Val::PtrInt(Some(_))) {
                        *cur = Val::PtrInt(Some(0));
                    }
                    ctx.save_type_error(ec, &format!("number {n}"), "int")
                }
            },
            _ => {
                if !matches!(cur, Val::PtrInt(Some(_))) {
                    *cur = Val::PtrInt(Some(0));
                }
                ctx.save_type_error(ec, node.value_name(), "int")
            }
        },
        Ty::StrSlice => match &node.kind {
            Kind::Null => *cur = Val::StrSlice(None),
            Kind::Array(items) => {
                let mut prev = match cur {
                    Val::StrSlice(Some(v)) => std::mem::take(v),
                    _ => Vec::new(),
                };
                let mut out = Vec::with_capacity(items.len());
                for (i, it) in items.iter().enumerate() {
                    // Elements reuse the existing backing array (Go keeps old values for
                    // elements that are null).
                    let mut v = Val::Str(prev.get_mut(i).map(std::mem::take).unwrap_or_default());
                    decode_into(ctx, it, Ty::Str, &mut v, ec);
                    if let Val::Str(s) = v {
                        out.push(s);
                    }
                }
                *cur = Val::StrSlice(Some(out));
            }
            _ => ctx.save_type_error(ec, node.value_name(), "[]string"),
        },
        Ty::StrMap => match &node.kind {
            Kind::Null => *cur = Val::StrMap(None),
            Kind::Object(members) => {
                let mut m = match cur {
                    Val::StrMap(Some(m)) => std::mem::take(m),
                    _ => Vec::new(),
                };
                for (k, v) in members {
                    let mut ev = Val::Str(String::new());
                    decode_into(ctx, v, Ty::Str, &mut ev, ec);
                    let s = match ev {
                        Val::Str(s) => s,
                        _ => String::new(),
                    };
                    if let Some(e) = m.iter_mut().find(|(kk, _)| kk == k) {
                        e.1 = s;
                    } else {
                        m.push((k.clone(), s));
                    }
                }
                *cur = Val::StrMap(Some(m));
            }
            _ => ctx.save_type_error(ec, node.value_name(), "map[string]string"),
        },
        Ty::Struct(def) => {
            if !matches!(cur, Val::Struct(_)) {
                *cur = Val::Struct(Rec::zero(def));
            }
            if let Val::Struct(rec) = cur {
                decode_struct(ctx, node, def, rec, ec);
            }
        }
        Ty::PtrStruct(def) => {
            if matches!(node.kind, Kind::Null) {
                *cur = Val::PtrStruct(None);
                return;
            }
            let mut rec = match cur {
                Val::PtrStruct(Some(r)) => std::mem::take(r),
                _ => Rec::zero(def),
            };
            decode_struct(ctx, node, def, &mut rec, ec);
            *cur = Val::PtrStruct(Some(rec));
        }
        Ty::Raw => {
            let raw = ctx
                .data
                .get(node.start..node.end)
                .unwrap_or_default()
                .to_vec();
            *cur = Val::Raw(Some(raw));
        }
        Ty::Time => {
            if !matches!(node.kind, Kind::Null) {
                ctx.unsupported("a time.Time field (\"expiry\") in a token response");
            }
        }
        Ty::ExpirationTime => match &node.kind {
            Kind::Null => {}
            Kind::Number(n) => match parse_go_int(n) {
                Some(i) => *cur = Val::Int(i.min(i64::from(i32::MAX))),
                None => ctx.unsupported("a non-integer expires_in (json.Number.Int64 error)"),
            },
            _ => ctx.unsupported("a non-number expires_in (json.Number unmarshal)"),
        },
    }
}

fn decode_struct(ctx: &mut Ctx, node: &Node, def: &'static StructDef, rec: &mut Rec, ec: &mut ErrCtx) {
    let members = match &node.kind {
        Kind::Object(m) => m,
        Kind::Null => return,
        _ => {
            ctx.save_type_error(ec, node.value_name(), def.type_string);
            return;
        }
    };
    for (key, v) in members {
        let f = def
            .fields
            .iter()
            .find(|f| f.name == key)
            .or_else(|| {
                let fk = fold_name(key);
                def.fields.iter().find(|f| fold_name(f.name) == fk)
            });
        let Some(f) = f else {
            continue;
        };
        let orig_struct = ec.struct_name;
        let orig_len = ec.stack.len();
        if let Some(emb) = f.embedded_in {
            ec.stack.push(emb);
        }
        ec.struct_name = Some(def.name);
        ec.stack.push(f.name);
        if let Some(slot) = rec.get_mut(f.name) {
            let mut cur = std::mem::replace(slot, Val::Int(0));
            decode_into(ctx, v, f.ty, &mut cur, ec);
            if let Some(slot) = rec.get_mut(f.name) {
                *slot = cur;
            }
        }
        ec.stack.truncate(orig_len);
        ec.struct_name = orig_struct;
    }
}

/// `json.Unmarshal(data, &v)` where `v` is a `T` (or `*T`, allocated) with `T = def`.
pub fn unmarshal_struct(data: &[u8], def: &'static StructDef) -> Result<Rec, DecodeError> {
    let node = parse(data).map_err(DecodeError::Go)?;
    decode_node_struct(data, &node, def)
}

/// Decode an already parsed value into `def` (top level).
pub fn decode_node_struct(data: &[u8], node: &Node, def: &'static StructDef) -> Result<Rec, DecodeError> {
    let mut ctx = Ctx { data, saved: None };
    let mut ec = ErrCtx {
        struct_name: None,
        stack: Vec::new(),
    };
    let mut rec = Rec::zero(def);
    decode_struct(&mut ctx, node, def, &mut rec, &mut ec);
    match ctx.saved {
        Some(e) => Err(e),
        None => Ok(rec),
    }
}

/// `json.NewDecoder(strings.NewReader(s)).Decode(&v)` into a struct.
pub fn decoder_decode_struct(data: &[u8], def: &'static StructDef) -> Result<Rec, DecodeError> {
    let (s, e) = decoder_first_value(data).map_err(DecodeError::Go)?;
    let sub = data.get(s..e).unwrap_or_default();
    let node = parse_valid(sub);
    decode_node_struct(sub, &node, def)
}

/// `json.Unmarshal(data, &m)` with `m map[string]interface{}` and then `m[key].(string)`.
/// Errors are ignored by the callers; a key whose value is not a JSON string gives None.
pub fn map_string_value(data: &[u8], key: &str) -> Option<String> {
    let node = parse(data).ok()?;
    let Kind::Object(members) = node.kind else {
        return None;
    };
    let mut out = None;
    for (k, v) in members {
        if k == key {
            out = match v.kind {
                Kind::String(s) => Some(s),
                _ => None,
            };
        }
    }
    out
}

/// A `map[string]interface{}` value lookup result.
pub enum AnyVal {
    Missing,
    String(String),
    Other,
}

/// `json.Unmarshal(data, &m)` into `map[string]interface{}`: Ok(lookup of key), or the
/// error. Errors of numbers that overflow float64 are not reproduced.
pub fn map_lookup(data: &[u8], key: &str) -> Result<AnyVal, DecodeError> {
    let node = parse(data).map_err(DecodeError::Go)?;
    let Kind::Object(members) = &node.kind else {
        return Err(DecodeError::Go(format!(
            "json: cannot unmarshal {} into Go value of type map[string]interface {{}}",
            node.value_name()
        )));
    };
    if has_float_overflow(&node) {
        return Err(DecodeError::Unsupported(
            "a JSON number that overflows float64 in a subject token".into(),
        ));
    }
    let mut out = AnyVal::Missing;
    for (k, v) in members {
        if k == key {
            out = match &v.kind {
                Kind::String(s) => AnyVal::String(s.clone()),
                _ => AnyVal::Other,
            };
        }
    }
    Ok(out)
}

fn has_float_overflow(n: &Node) -> bool {
    match &n.kind {
        Kind::Number(s) => s.parse::<f64>().map(|f| f.is_infinite()).unwrap_or(true),
        Kind::Array(a) => a.iter().any(has_float_overflow),
        Kind::Object(m) => m.iter().any(|(_, v)| has_float_overflow(v)),
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------
// Encoding.

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Go's `appendString(dst, s, escapeHTML=true)` (json.Marshal of a string).
pub fn append_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' => push_u00(out, c as u8),
            c if (c as u32) < 0x20 => push_u00(out, c as u8),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_u00(out: &mut String, b: u8) {
    out.push_str("\\u00");
    out.push(HEX[usize::from(b >> 4)] as char);
    out.push(HEX[usize::from(b & 0xF)] as char);
}

/// `json.Marshal` of a `[]string` (non-nil).
pub fn append_str_slice(out: &mut String, v: &[String]) {
    out.push('[');
    for (i, s) in v.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        append_string(out, s);
    }
    out.push(']');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syntax_errors() {
        assert_eq!(check_valid(b"").unwrap_err(), "unexpected end of JSON input");
        assert_eq!(
            check_valid(b"x").unwrap_err(),
            "invalid character 'x' looking for beginning of value"
        );
        assert_eq!(
            check_valid(b"{\"a\" 1}").unwrap_err(),
            "invalid character '1' after object key"
        );
        assert_eq!(
            check_valid(b"tru").unwrap_err(),
            "unexpected end of JSON input"
        );
        assert_eq!(
            check_valid(b"trux").unwrap_err(),
            "invalid character 'x' in literal true (expecting 'e')"
        );
        assert_eq!(
            check_valid(b"{} x").unwrap_err(),
            "invalid character 'x' after top-level value"
        );
        assert!(check_valid(b" {\"a\":[1,2.5e3,\"x\\u00e9\"]} ").is_ok());
    }

    #[test]
    fn decoder_first() {
        assert_eq!(decoder_first_value(b"  ").unwrap_err(), "EOF");
        assert_eq!(decoder_first_value(b"{\"a\":").unwrap_err(), "unexpected EOF");
        assert_eq!(decoder_first_value(b"{} junk").unwrap(), (0, 2));
        assert_eq!(decoder_first_value(b" 12 ").unwrap(), (1, 3));
        assert_eq!(decoder_first_value(b"12").unwrap(), (0, 2));
    }

    #[test]
    fn strings() {
        let n = parse(b"\"a\\ud83d\\ude00\\ud800x\xffy\"").unwrap();
        assert_eq!(n.kind, Kind::String("a\u{1F600}\u{FFFD}x\u{FFFD}y".into()));
        let mut s = String::new();
        append_string(&mut s, "<a&b>\u{2028}\u{1}\"");
        assert_eq!(s, "\"\\u003ca\\u0026b\\u003e\\u2028\\u0001\\\"\"");
    }
}
