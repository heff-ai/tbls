//! The parts of Go 1.27 `encoding/json` (v1) that the Google auth libraries use, with Go's
//! exact error texts: `json.Unmarshal` into the credential structs (syntax errors from the
//! scanner, `*UnmarshalTypeError` with Go's struct/field context, case-insensitive field
//! matching), `json.NewDecoder(r).Decode`, `map[string]interface{}` lookups and string
//! encoding (`json.Marshal` with HTML escaping).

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

// Go 1.27's encoding/json is implemented on encoding/json/v2 (GOEXPERIMENT=jsonv2 is on by
// default): syntax errors come from jsontext's decoder, transformed by
// `transformSyntacticError` (" (expecting ...)" dropped unless "in literal", and v2's
// wording replaced by v1's).

/// A syntax error from the jsontext-style validator.
#[derive(Debug, Clone, PartialEq)]
pub enum Syntax {
    /// `io.ErrUnexpectedEOF` (Unmarshal: "unexpected end of JSON input"; Decoder:
    /// "unexpected EOF").
    Eof,
    /// The legacy message text.
    Msg(String),
    /// A message whose rune quoting needs Unicode tables beyond Latin-1.
    Unsupported,
}

fn is_ws(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\r' || c == b'\n'
}

/// `jsonwire.QuoteRune` of the first rune of `b`.
fn quote_rune(b: &[u8]) -> Option<String> {
    let (r, n) = decode_rune(b);
    if r == '\u{FFFD}' && n == 1 {
        return Some(format!("'\\x{:x}'", b.first().copied().unwrap_or(0)));
    }
    crate::goquote::quote_rune(r)
}

/// `NewInvalidCharacterError(b, where)` after the v1 transform.
fn invalid_char(b: &[u8], where_: &str) -> Syntax {
    let Some(q) = quote_rune(b) else {
        return Syntax::Unsupported;
    };
    let mut msg = format!("invalid character {q} {where_}");
    if let Some(i) = msg.find(" (expecting")
        && !msg.contains(" in literal")
    {
        msg.truncate(i);
    }
    for (from, to) in [
        ("object name", "object key"),
        ("at start of value", "looking for beginning of value"),
        (
            "at start of string",
            "looking for beginning of object key string",
        ),
        ("after object value", "after object key:value pair"),
        ("in number", "in numeric literal"),
    ] {
        if msg.contains(from) {
            msg = msg.replacen(from, to, 1);
            break;
        }
    }
    Syntax::Msg(msg)
}

/// `NewInvalidEscapeSequenceError(what)` (validateUTF8 is off in v1 mode).
fn invalid_escape(what: &[u8]) -> Syntax {
    let Ok(w) = std::str::from_utf8(what) else {
        return Syntax::Unsupported;
    };
    let need_escape = w.chars().any(|c| {
        c == '`'
            || c == '\u{FFFD}'
            || c.is_whitespace()
            || crate::goquote::is_print(c) != Some(true)
    });
    if w.chars()
        .any(|c| crate::goquote::is_print(c).is_none() && c != '\u{FFFD}')
    {
        return Syntax::Unsupported;
    }
    let what_s = if w.chars().count() == 1 {
        match quote_rune(what) {
            Some(q) => q,
            None => return Syntax::Unsupported,
        }
    } else if need_escape {
        match crate::goquote::quote(w) {
            Some(q) => q,
            None => return Syntax::Unsupported,
        }
    } else {
        format!("`{w}`")
    };
    Syntax::Msg(format!("invalid escape sequence {what_s} in string"))
}

struct V<'a> {
    b: &'a [u8],
}

impl V<'_> {
    fn at(&self, i: usize) -> Option<u8> {
        self.b.get(i).copied()
    }
    fn rest(&self, i: usize) -> &[u8] {
        self.b.get(i..).unwrap_or_default()
    }
    fn ws(&self, mut i: usize) -> usize {
        while self.at(i).is_some_and(is_ws) {
            i += 1;
        }
        i
    }

    fn value(&self, pos: usize, depth: usize) -> Result<usize, Syntax> {
        let Some(c) = self.at(pos) else {
            return Err(Syntax::Eof);
        };
        match c {
            b'n' => self.literal(pos, b"null"),
            b'f' => self.literal(pos, b"false"),
            b't' => self.literal(pos, b"true"),
            b'"' => self.string(pos),
            b'-' | b'0'..=b'9' => self.number(pos),
            b'{' => self.object(pos, depth),
            b'[' => self.array(pos, depth),
            _ => Err(invalid_char(self.rest(pos), "at start of value")),
        }
    }

    fn literal(&self, pos: usize, lit: &[u8]) -> Result<usize, Syntax> {
        let word = std::str::from_utf8(lit).unwrap_or("");
        for (i, &want) in lit.iter().enumerate() {
            match self.at(pos + i) {
                None => return Err(Syntax::Eof),
                Some(c) if c != want => {
                    return Err(invalid_char(
                        self.rest(pos + i),
                        &format!("in literal {word} (expecting '{}')", want as char),
                    ));
                }
                _ => {}
            }
        }
        Ok(pos + lit.len())
    }

    fn number(&self, pos: usize) -> Result<usize, Syntax> {
        let mut n = pos;
        if self.at(n) == Some(b'-') {
            n += 1;
        }
        match self.at(n) {
            None => return Err(Syntax::Eof),
            Some(b'0') => n += 1,
            Some(b'1'..=b'9') => {
                n += 1;
                while self.at(n).is_some_and(|c| c.is_ascii_digit()) {
                    n += 1;
                }
            }
            Some(_) => return Err(invalid_char(self.rest(n), "in number (expecting digit)")),
        }
        if self.at(n) == Some(b'.') {
            n += 1;
            match self.at(n) {
                None => return Err(Syntax::Eof),
                Some(c) if c.is_ascii_digit() => n += 1,
                Some(_) => return Err(invalid_char(self.rest(n), "in number (expecting digit)")),
            }
            while self.at(n).is_some_and(|c| c.is_ascii_digit()) {
                n += 1;
            }
        }
        if matches!(self.at(n), Some(b'e') | Some(b'E')) {
            n += 1;
            if matches!(self.at(n), Some(b'-') | Some(b'+')) {
                n += 1;
            }
            match self.at(n) {
                None => return Err(Syntax::Eof),
                Some(c) if c.is_ascii_digit() => n += 1,
                Some(_) => return Err(invalid_char(self.rest(n), "in number (expecting digit)")),
            }
            while self.at(n).is_some_and(|c| c.is_ascii_digit()) {
                n += 1;
            }
        }
        Ok(n)
    }

    fn string(&self, pos: usize) -> Result<usize, Syntax> {
        match self.at(pos) {
            None => return Err(Syntax::Eof),
            Some(b'"') => {}
            Some(_) => {
                return Err(invalid_char(
                    self.rest(pos),
                    "at start of string (expecting '\"')",
                ));
            }
        }
        let mut n = pos + 1;
        loop {
            let Some(c) = self.at(n) else {
                return Err(Syntax::Eof);
            };
            if (b' '..0x80).contains(&c) && c != b'\\' && c != b'"' {
                n += 1;
                continue;
            }
            if c == b'"' {
                return Ok(n + 1);
            }
            let (r, rn) = decode_rune(self.rest(n));
            if rn > 1 {
                n += rn;
            } else if r == '\\' {
                let Some(e) = self.at(n + 1) else {
                    return Err(Syntax::Eof);
                };
                match e {
                    b'/' | b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't' => n += 2,
                    b'u' => {
                        let rest = self.rest(n);
                        if rest.len() < 6 {
                            if has_escaped_utf16_prefix(rest) {
                                return Err(Syntax::Eof);
                            }
                            return Err(invalid_escape(rest));
                        }
                        let hex = rest.get(2..6).unwrap_or_default();
                        if !hex.iter().all(|c| c.is_ascii_hexdigit()) {
                            return Err(invalid_escape(rest.get(..6).unwrap_or_default()));
                        }
                        n += 6;
                    }
                    _ => return Err(invalid_escape(self.b.get(n..n + 2).unwrap_or_default())),
                }
            } else if r == '\u{FFFD}' {
                if !full_rune(self.rest(n)) {
                    return Err(Syntax::Eof);
                }
                n += 1;
            } else {
                // r < ' '
                return Err(invalid_char(
                    self.rest(n),
                    "in string (expecting non-control character)",
                ));
            }
        }
    }

    fn object(&self, pos: usize, depth: usize) -> Result<usize, Syntax> {
        if depth == MAX_NESTING_DEPTH + 1 {
            return Err(Syntax::Msg("exceeded max depth".into()));
        }
        let mut pos = self.ws(pos + 1);
        match self.at(pos) {
            None => return Err(Syntax::Eof),
            Some(b'}') => return Ok(pos + 1),
            _ => {}
        }
        loop {
            pos = self.ws(pos);
            pos = self.string(pos)?;
            pos = self.ws(pos);
            match self.at(pos) {
                None => return Err(Syntax::Eof),
                Some(b':') => pos += 1,
                Some(_) => {
                    return Err(invalid_char(
                        self.rest(pos),
                        "after object name (expecting ':')",
                    ));
                }
            }
            pos = self.ws(pos);
            pos = self.value(pos, depth + 1)?;
            pos = self.ws(pos);
            match self.at(pos) {
                None => return Err(Syntax::Eof),
                Some(b',') => pos += 1,
                Some(b'}') => return Ok(pos + 1),
                Some(_) => {
                    return Err(invalid_char(
                        self.rest(pos),
                        "after object value (expecting ',' or '}')",
                    ));
                }
            }
        }
    }

    fn array(&self, pos: usize, depth: usize) -> Result<usize, Syntax> {
        if depth == MAX_NESTING_DEPTH + 1 {
            return Err(Syntax::Msg("exceeded max depth".into()));
        }
        let mut pos = self.ws(pos + 1);
        match self.at(pos) {
            None => return Err(Syntax::Eof),
            Some(b']') => return Ok(pos + 1),
            _ => {}
        }
        loop {
            pos = self.ws(pos);
            pos = self.value(pos, depth + 1)?;
            pos = self.ws(pos);
            match self.at(pos) {
                None => return Err(Syntax::Eof),
                Some(b',') => pos += 1,
                Some(b']') => return Ok(pos + 1),
                Some(_) => {
                    return Err(invalid_char(
                        self.rest(pos),
                        "after array element (expecting ',' or ']')",
                    ));
                }
            }
        }
    }
}

/// `jsonwire.hasEscapedUTF16Prefix(b, false)`.
fn has_escaped_utf16_prefix(b: &[u8]) -> bool {
    for (i, &c) in b.iter().enumerate() {
        match i {
            0 if c != b'\\' => return false,
            1 if c != b'u' => return false,
            2..=5 if !c.is_ascii_hexdigit() => return false,
            _ => {}
        }
    }
    true
}

/// `utf8.FullRune(b)`.
fn full_rune(b: &[u8]) -> bool {
    let Some(&b0) = b.first() else {
        return false;
    };
    let (need, lo, hi) = match b0 {
        0x00..=0x7F => return true,
        0xC2..=0xDF => (2, 0x80, 0xBF),
        0xE0 => (3, 0xA0, 0xBF),
        0xE1..=0xEC | 0xEE..=0xEF => (3, 0x80, 0xBF),
        0xED => (3, 0x80, 0x9F),
        0xF0 => (4, 0x90, 0xBF),
        0xF1..=0xF3 => (4, 0x80, 0xBF),
        0xF4 => (4, 0x80, 0x8F),
        _ => return true,
    };
    if b.len() >= need {
        return true;
    }
    if b.get(1).is_some_and(|&c| c < lo || c > hi) {
        return true;
    }
    if b.get(2).is_some_and(|&c| !(0x80..=0xBF).contains(&c)) {
        return true;
    }
    false
}

/// `json.Unmarshal`'s syntax check: Err(message) as Go prints it.
pub fn check_valid(data: &[u8]) -> Result<(), String> {
    match check_valid_syntax(data) {
        Ok(()) => Ok(()),
        Err(Syntax::Eof) => Err("unexpected end of JSON input".into()),
        Err(Syntax::Msg(m)) => Err(m),
        Err(Syntax::Unsupported) => Err(UNSUPPORTED_SYNTAX.into()),
    }
}

/// Marker text for syntax errors whose rune quoting is not reproduced.
pub const UNSUPPORTED_SYNTAX: &str = "\u{0}gcpauth: unsupported JSON syntax error text";

fn check_valid_syntax(data: &[u8]) -> Result<(), Syntax> {
    let v = V { b: data };
    let pos = v.ws(0);
    let end = v.value(pos, 0)?;
    let end = v.ws(end);
    if end < data.len() {
        return Err(invalid_char(v.rest(end), "after top-level value"));
    }
    Ok(())
}

/// `json.NewDecoder(bytes).Decode(&v)`'s read of the first value: its byte range, or Go's
/// error text (`EOF`, `unexpected EOF`, a syntax error).
pub fn decoder_first_value(data: &[u8]) -> Result<(usize, usize), String> {
    let v = V { b: data };
    let pos = v.ws(0);
    if pos >= data.len() {
        return Err("EOF".to_string());
    }
    match v.value(pos, 0) {
        Ok(end) => Ok((pos, end)),
        Err(Syntax::Eof) => Err("unexpected EOF".to_string()),
        Err(Syntax::Msg(m)) => Err(m),
        Err(Syntax::Unsupported) => Err(UNSUPPORTED_SYNTAX.into()),
    }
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
        while self.pos < self.data.len() && is_ws(self.peek()) {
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

fn syntax_err(t: String) -> DecodeError {
    if t == UNSUPPORTED_SYNTAX {
        DecodeError::Unsupported("a JSON syntax error at a rune beyond Latin-1".into())
    } else {
        DecodeError::Go(t)
    }
}

// ---------------------------------------------------------------------------------------
// Typed decoding into Go structs.

/// Go field types used by the credential structs.
#[derive(Clone, Copy)]
pub enum Ty {
    Str,
    Bool,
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
    Bool(bool),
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

    pub fn bool(&self, name: &str) -> bool {
        matches!(self.get(name), Some(Val::Bool(true)))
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
        Ty::Bool => Val::Bool(false),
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

/// The error context of Go 1.27's encoding/json (implemented on json/v2, GOEXPERIMENT
/// jsonv2 is on by default): the root type's name and the JSON path of the value.
struct ErrCtx {
    /// `reflect.Type.Name()` of the value passed to Unmarshal (after one pointer):
    /// "" for anonymous structs and for `var f *T; json.Unmarshal(b, &f)`.
    root_name: &'static str,
    path: Vec<String>,
}

impl Ctx<'_> {
    fn save_type_error(&mut self, ec: &ErrCtx, value: &str, type_string: &str) {
        if self.saved.is_some() {
            return;
        }
        if ec.path.iter().any(|p| p.contains(['~', '/'])) {
            self.saved = Some(DecodeError::Unsupported(
                "a JSON path with '~' or '/' in a type error (JSON pointer escaping)".into(),
            ));
            return;
        }
        // In json/v2's UnmarshalTypeError conversion, Struct is only set for errors below
        // the root value.
        let msg = if !ec.path.is_empty() {
            let field = ec.path.join(".");
            let last = ec.path.last().map(String::as_str).unwrap_or("");
            let into_what = if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
                ""
            } else {
                "Go struct field "
            };
            format!(
                "json: cannot unmarshal {value} into {into_what}{}.{field} of type {type_string}",
                ec.root_name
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
        Ty::Bool => match &node.kind {
            Kind::Null => {}
            Kind::Bool(b) => *cur = Val::Bool(*b),
            _ => ctx.save_type_error(ec, node.value_name(), "bool"),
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
                    ec.path.push(i.to_string());
                    decode_into(ctx, it, Ty::Str, &mut v, ec);
                    ec.path.pop();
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
                    ec.path.push(k.clone());
                    decode_into(ctx, v, Ty::Str, &mut ev, ec);
                    ec.path.pop();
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
                Some(i) => *cur = Val::Int(i64::from(i.min(i64::from(i32::MAX)) as i32)),
                None => ctx.unsupported("a non-integer expires_in (json.Number.Int64 error)"),
            },
            _ => ctx.unsupported("a non-number expires_in (json.Number unmarshal)"),
        },
    }
}

fn decode_struct(
    ctx: &mut Ctx,
    node: &Node,
    def: &'static StructDef,
    rec: &mut Rec,
    ec: &mut ErrCtx,
) {
    let members = match &node.kind {
        Kind::Object(m) => m,
        Kind::Null => return,
        _ => {
            ctx.save_type_error(ec, node.value_name(), def.type_string);
            return;
        }
    };
    for (key, v) in members {
        let f = def.fields.iter().find(|f| f.name == key).or_else(|| {
            let fk = fold_name(key);
            def.fields.iter().find(|f| fold_name(f.name) == fk)
        });
        let Some(f) = f else {
            continue;
        };
        ec.path.push(key.clone());
        if let Some(slot) = rec.get_mut(f.name) {
            let mut cur = std::mem::replace(slot, Val::Int(0));
            decode_into(ctx, v, f.ty, &mut cur, ec);
            if let Some(slot) = rec.get_mut(f.name) {
                *slot = cur;
            }
        }
        ec.path.pop();
    }
}

/// `json.Unmarshal(data, &v)` where `v` is a `T` with `T = def`.
pub fn unmarshal_struct(data: &[u8], def: &'static StructDef) -> Result<Rec, DecodeError> {
    let node = parse(data).map_err(syntax_err)?;
    decode_node_struct(data, &node, def, def.name)
}

/// `var f *T; json.Unmarshal(data, &f)` (the root type is `*T`, whose name is "").
pub fn unmarshal_struct_ptr(data: &[u8], def: &'static StructDef) -> Result<Rec, DecodeError> {
    let node = parse(data).map_err(syntax_err)?;
    decode_node_struct(data, &node, def, "")
}

/// Decode an already parsed value into `def` (top level).
pub fn decode_node_struct(
    data: &[u8],
    node: &Node,
    def: &'static StructDef,
    root_name: &'static str,
) -> Result<Rec, DecodeError> {
    let mut ctx = Ctx { data, saved: None };
    let mut ec = ErrCtx {
        root_name,
        path: Vec::new(),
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
    let (s, e) = decoder_first_value(data).map_err(syntax_err)?;
    let sub = data.get(s..e).unwrap_or_default();
    let node = parse_valid(sub);
    decode_node_struct(sub, &node, def, def.name)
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
    let node = parse(data).map_err(syntax_err)?;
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
    out.push(char::from(
        HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
    ));
    out.push(char::from(
        HEX.get(usize::from(b & 0xF)).copied().unwrap_or(b'0'),
    ));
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
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    #[test]
    fn syntax_errors() {
        assert_eq!(
            check_valid(b"").unwrap_err(),
            "unexpected end of JSON input"
        );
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
        assert_eq!(
            decoder_first_value(b"{\"a\":").unwrap_err(),
            "unexpected EOF"
        );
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
