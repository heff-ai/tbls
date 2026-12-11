//! smithy-go's JSON codec (`transport/http/protocol/internal/json`, v1.28.9): the token
//! parser, the shape deserializer driven by the schemas exactly as the generated
//! `Deserialize` methods drive it (struct/list/map/union helpers of `smithy-go/serde.go`),
//! and the string escaping of the shape serializer.

use crate::schema::{Member, Model, Shape, Ty};

/// A deserialized value (enough of Go's typed values for this crate's callers).
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    /// A member never set / a zero list element.
    Zero,
    Bool(bool),
    Str(String),
    Int(i64),
    Float(f64),
    /// Seconds since the epoch (as read; timestamps keep their float value).
    Time(f64),
    Blob(Vec<u8>),
    List(Vec<Val>),
    Map(Vec<(String, Val)>),
    /// Struct members that were set, in input order (later duplicates replace).
    Struct(Vec<(String, Val)>),
    /// A union's single member.
    Union(String, Box<Val>),
    Document,
}

impl Val {
    pub fn get(&self, member: &str) -> Option<&Val> {
        match self {
            Val::Struct(ms) => ms.iter().find(|(n, _)| n == member).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn str(&self, member: &str) -> Option<&str> {
        match self.get(member) {
            Some(Val::Str(s)) => Some(s),
            _ => None,
        }
    }

    pub fn int(&self, member: &str) -> Option<i64> {
        match self.get(member) {
            Some(Val::Int(i)) => Some(*i),
            _ => None,
        }
    }

    pub fn list(&self, member: &str) -> Option<&[Val]> {
        match self.get(member) {
            Some(Val::List(l)) => Some(l),
            _ => None,
        }
    }
}

fn set_member(ms: &mut Vec<(String, Val)>, name: &str, v: Val) {
    if let Some(slot) = ms.iter_mut().find(|(n, _)| n == name) {
        slot.1 = v;
    } else {
        ms.push((name.to_string(), v));
    }
}

// ---------------------------------------------------------------------------------------
// parser.go

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    Value,
    ObjectKey,
    ObjectColon,
    ObjectComma,
    ObjectKeyAfterComma,
    ArrayValue,
    ArrayComma,
}

const MAX_DEPTH: usize = 10_000;

/// Errors: `Eof` is `io.EOF` (after the top-level value); `Msg` a Go error text.
#[derive(Debug, Clone, PartialEq)]
pub enum PErr {
    Eof,
    Msg(String),
}

impl PErr {
    pub fn text(&self) -> String {
        match self {
            PErr::Eof => "EOF".into(),
            PErr::Msg(m) => m.clone(),
        }
    }
}

fn msg(s: String) -> PErr {
    PErr::Msg(s)
}

/// Go's `%c` of a byte (`fmt.Sprintf("%c", c)` with a `byte`: the rune U+00XX).
fn pct_c(c: u8) -> char {
    char::from(c)
}

pub struct Parser<'a> {
    p: &'a [u8],
    i: usize,
    stack: Vec<bool>, // true: object
    done: bool,
    state: St,
    pub escaped: bool,
}

/// A token: a byte range of the input.
#[derive(Clone, Copy, Debug)]
pub struct Tok {
    start: usize,
    end: usize,
}

impl<'a> Parser<'a> {
    pub fn new(p: &'a [u8]) -> Parser<'a> {
        Parser {
            p,
            i: 0,
            stack: Vec::new(),
            done: false,
            state: St::Value,
            escaped: false,
        }
    }

    pub fn bytes(&self, t: Tok) -> &'a [u8] {
        self.p.get(t.start..t.end).unwrap_or_default()
    }

    fn first(&self, t: Tok) -> u8 {
        self.p.get(t.start).copied().unwrap_or(0)
    }

    fn at(&self, i: usize) -> u8 {
        self.p.get(i).copied().unwrap_or(0)
    }

    pub fn next_token(&mut self) -> Result<Tok, PErr> {
        if self.done {
            return Err(PErr::Eof);
        }
        loop {
            let mut i = self.i;
            while i < self.p.len() && matches!(self.at(i), b' ' | b'\t' | b'\n' | b'\r') {
                i += 1;
            }
            if i >= self.p.len() {
                self.i = i;
                return Err(msg("unexpected end of JSON input".into()));
            }
            let c = self.at(i);
            self.i = i;
            let next = if matches!(c, b'{' | b'}' | b'[' | b']' | b':' | b',') {
                self.i = i + 1;
                Tok {
                    start: i,
                    end: i + 1,
                }
            } else {
                match c {
                    b'"' => self.scan_string()?,
                    b't' => self.scan_literal(b"true")?,
                    b'f' => self.scan_literal(b"false")?,
                    b'n' => self.scan_literal(b"null")?,
                    _ => self.scan_number()?,
                }
            };
            let n0 = self.first(next);
            match self.state {
                St::Value => {
                    match n0 {
                        b'{' => {
                            self.state = St::ObjectKey;
                            return self.push(true, next);
                        }
                        b'[' => {
                            self.state = St::ArrayValue;
                            return self.push(false, next);
                        }
                        b',' | b':' | b'}' | b']' => return Err(unexpected(n0)),
                        _ => {}
                    }
                    self.after_value();
                    return Ok(next);
                }
                St::ObjectKey => match n0 {
                    b'"' => {
                        self.state = St::ObjectColon;
                        return Ok(next);
                    }
                    b'}' => {
                        self.close();
                        return Ok(next);
                    }
                    _ => return Err(unexpected(n0)),
                },
                St::ObjectColon => {
                    if n0 != b':' {
                        return Err(unexpected(n0));
                    }
                    self.state = St::Value;
                    continue;
                }
                St::ObjectComma => match n0 {
                    b',' => {
                        self.state = St::ObjectKeyAfterComma;
                        continue;
                    }
                    b'}' => {
                        self.close();
                        return Ok(next);
                    }
                    _ => return Err(unexpected(n0)),
                },
                St::ObjectKeyAfterComma => {
                    if n0 != b'"' {
                        return Err(unexpected(n0));
                    }
                    self.state = St::ObjectColon;
                    return Ok(next);
                }
                St::ArrayValue => {
                    if n0 == b']' {
                        self.close();
                        return Ok(next);
                    }
                    match n0 {
                        b'{' => {
                            self.state = St::ObjectKey;
                            return self.push(true, next);
                        }
                        b'[' => {
                            self.state = St::ArrayValue;
                            return self.push(false, next);
                        }
                        b',' | b':' | b'}' => return Err(unexpected(n0)),
                        _ => {}
                    }
                    self.after_value();
                    return Ok(next);
                }
                St::ArrayComma => match n0 {
                    b',' => {
                        self.state = St::Value;
                        continue;
                    }
                    b']' => {
                        self.close();
                        return Ok(next);
                    }
                    _ => return Err(unexpected(n0)),
                },
            }
        }
    }

    fn push(&mut self, obj: bool, t: Tok) -> Result<Tok, PErr> {
        self.stack.push(obj);
        if self.stack.len() > MAX_DEPTH {
            return Err(msg("exceeded max nesting depth".into()));
        }
        Ok(t)
    }

    pub fn skip(&mut self) -> Result<(), PErr> {
        let mut depth: i64 = 0;
        loop {
            let t = self.next_token()?;
            match self.first(t) {
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                return Ok(());
            }
        }
    }

    fn close(&mut self) {
        self.stack.pop();
        self.after_value();
    }

    fn after_value(&mut self) {
        match self.stack.last() {
            None => self.done = true,
            Some(true) => self.state = St::ObjectComma,
            Some(false) => self.state = St::ArrayComma,
        }
    }

    fn scan_string(&mut self) -> Result<Tok, PErr> {
        let start = self.i;
        let mut i = self.i + 1;
        self.escaped = false;
        while i < self.p.len() {
            let c = self.at(i);
            if c < 0x20 {
                self.i = i;
                return Err(msg(format!("invalid control character at offset {i}")));
            }
            if c == b'\\' {
                self.escaped = true;
                self.i = i + 1;
                self.scan_escape()?;
                i = self.i;
                continue;
            }
            if c == b'"' {
                i += 1;
                self.i = i;
                return Ok(Tok { start, end: i });
            }
            i += 1;
        }
        self.i = i;
        Err(msg(format!("unterminated string at offset {start}")))
    }

    fn scan_escape(&mut self) -> Result<(), PErr> {
        if self.i >= self.p.len() {
            return Err(msg(format!(
                "unterminated escape at offset {}",
                self.i as i64 - 1
            )));
        }
        let c = self.at(self.i);
        self.i += 1;
        match c {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => Ok(()),
            b'u' => {
                if self.i + 4 > self.p.len() {
                    return Err(msg(format!(
                        "incomplete unicode escape at offset {}",
                        self.i - 2
                    )));
                }
                for k in 0..4 {
                    let c = self.at(self.i + k);
                    if !c.is_ascii_hexdigit() {
                        return Err(msg(format!(
                            "invalid character '{}' in unicode escape at offset {}",
                            pct_c(c),
                            self.i - 2
                        )));
                    }
                }
                self.i += 4;
                Ok(())
            }
            _ => Err(msg(format!(
                "invalid escape character '{}' at offset {}",
                pct_c(c),
                self.i - 1
            ))),
        }
    }

    fn scan_number(&mut self) -> Result<Tok, PErr> {
        let mut i = self.i;
        if self.at(i) == b'-' && i < self.p.len() {
            i += 1;
        }
        let mut digit_start = i;
        while i < self.p.len() && self.at(i).is_ascii_digit() {
            i += 1;
        }
        if i == digit_start {
            return Err(msg(format!("unexpected token at offset {}", self.i)));
        }
        if self.at(digit_start) == b'0' && i - digit_start > 1 {
            return Err(msg(format!(
                "leading zeros not allowed at offset {digit_start}"
            )));
        }
        if i < self.p.len() && self.at(i) == b'.' {
            i += 1;
            digit_start = i;
            while i < self.p.len() && self.at(i).is_ascii_digit() {
                i += 1;
            }
            if i == digit_start {
                return Err(msg(format!("no digits after decimal point at offset {i}")));
            }
        }
        if i < self.p.len() && matches!(self.at(i), b'e' | b'E') {
            i += 1;
            if i < self.p.len() && matches!(self.at(i), b'+' | b'-') {
                i += 1;
            }
            digit_start = i;
            while i < self.p.len() && self.at(i).is_ascii_digit() {
                i += 1;
            }
            if i == digit_start {
                return Err(msg(format!("no digits after exponent at offset {i}")));
            }
        }
        let start = self.i;
        self.i = i;
        Ok(Tok { start, end: i })
    }

    fn scan_literal(&mut self, lit: &[u8]) -> Result<Tok, PErr> {
        let end = self.i + lit.len();
        if end > self.p.len() || self.p.get(self.i..end) != Some(lit) {
            return Err(msg(format!("invalid literal at offset {}", self.i)));
        }
        let start = self.i;
        self.i = end;
        Ok(Tok { start, end })
    }
}

fn unexpected(c: u8) -> PErr {
    msg(format!("unexpected token '{}'", pct_c(c)))
}

// ---------------------------------------------------------------------------------------
// encoding/json unquote (stdlib.UnquoteBytes)

/// `UnquoteBytes` of a scanned string token (always succeeds on tokens the parser
/// accepted): escapes decoded, invalid UTF-8 and lone surrogates become U+FFFD.
pub fn unquote(tok: &[u8]) -> Result<String, PErr> {
    let inner = tok
        .get(1..tok.len().saturating_sub(1))
        .ok_or_else(|| msg(format!("cannot unquote {}", String::from_utf8_lossy(tok))))?;
    let mut out = String::new();
    let mut i = 0;
    let get4 = |i: usize| -> Option<u32> {
        let s = std::str::from_utf8(inner.get(i..i + 4)?).ok()?;
        u32::from_str_radix(s, 16).ok()
    };
    while i < inner.len() {
        let c = inner.get(i).copied().unwrap_or(0);
        if c == b'\\' {
            let e = inner.get(i + 1).copied().unwrap_or(0);
            i += 2;
            match e {
                b'"' | b'\\' | b'/' | b'\'' => out.push(char::from(e)),
                b'b' => out.push('\u{8}'),
                b'f' => out.push('\u{c}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let Some(r) = get4(i) else {
                        return Err(msg(format!(
                            "cannot unquote {}",
                            String::from_utf8_lossy(tok)
                        )));
                    };
                    i += 4;
                    if (0xD800..0xE000).contains(&r) {
                        // utf16.IsSurrogate: try to combine with a following \uDC00..
                        if inner.get(i) == Some(&b'\\')
                            && inner.get(i + 1) == Some(&b'u')
                            && let Some(r2) = get4(i + 2)
                            && (0xD800..0xDC00).contains(&r)
                            && (0xDC00..0xE000).contains(&r2)
                        {
                            let c = 0x10000 + ((r - 0xD800) << 10) + (r2 - 0xDC00);
                            out.push(char::from_u32(c).unwrap_or('\u{FFFD}'));
                            i += 6;
                            continue;
                        }
                        out.push('\u{FFFD}');
                    } else {
                        out.push(char::from_u32(r).unwrap_or('\u{FFFD}'));
                    }
                }
                _ => {
                    return Err(msg(format!(
                        "cannot unquote {}",
                        String::from_utf8_lossy(tok)
                    )));
                }
            }
            continue;
        }
        if c < 0x20 {
            return Err(msg(format!(
                "cannot unquote {}",
                String::from_utf8_lossy(tok)
            )));
        }
        // A UTF-8 sequence (invalid bytes: U+FFFD each).
        let rest = inner.get(i..).unwrap_or_default();
        let (ch, n) = decode_rune(rest);
        out.push(ch);
        i += n;
    }
    Ok(out)
}

/// `utf8.DecodeRune`: (rune, size); invalid encodings give (U+FFFD, 1).
pub fn decode_rune(b: &[u8]) -> (char, usize) {
    let n = match b.first() {
        None => return ('\u{FFFD}', 0),
        Some(&c) if c < 0x80 => return (char::from(c), 1),
        Some(&c) if c & 0xE0 == 0xC0 => 2,
        Some(&c) if c & 0xF0 == 0xE0 => 3,
        Some(&c) if c & 0xF8 == 0xF0 => 4,
        _ => return ('\u{FFFD}', 1),
    };
    match b.get(..n).and_then(|s| std::str::from_utf8(s).ok()) {
        Some(s) => (s.chars().next().unwrap_or('\u{FFFD}'), n),
        None => ('\u{FFFD}', 1),
    }
}

// ---------------------------------------------------------------------------------------
// shape_deserializer.go

/// smithy-go `time.ParseDateTime`'s layouts, in order.
pub const DATE_TIME_LAYOUTS: &[&str] = &[
    "2006-01-02T15:04:05.999999999Z",
    "2006-01-02T15:04:05.999999999",
    "2006-01-02T15:04:05.999999999Z07:00",
    "2006-01-02T15:04:05Z07:00",
];

/// smithy-go `time.ParseHTTPDate`'s layouts, in order.
pub const HTTP_DATE_LAYOUTS: &[&str] = &[
    "Mon, 02 Jan 2006 15:04:05 GMT",
    "Mon, _2 Jan 2006 15:04:05 GMT",
    "Mon, _2 Jan 06 15:04:05 GMT",
    "Monday, 02-Jan-06 15:04:05 MST",
    "Mon Jan _2 15:04:05 2006",
];

/// smithy-go `tryParse`: the first layout `time.Parse` accepts, or Go's joined error text.
pub fn try_parse(v: &str, layouts: &[&str]) -> Result<tbls_expr::gotime::Time, String> {
    let mut errs = String::from("parse errors:");
    for l in layouts {
        match tbls_expr::gotime::parse(l.as_bytes(), v.as_bytes()) {
            Ok(t) => return Ok(t),
            Err(e) => errs.push_str(&format!("\n * \"{l}\": {e}")),
        }
    }
    Err(format!("unable to parse time string, {errs}"))
}

/// Unix nanoseconds of a parsed time, clamped to `i64` (the value only orders instants).
pub fn time_nanos(t: &tbls_expr::gotime::Time) -> i64 {
    let n = i128::from(t.unix()) * 1_000_000_000 + i128::from(t.nanosecond());
    i64::try_from(n).unwrap_or(if n < 0 { i64::MIN } else { i64::MAX })
}

/// Deserialization failure: a Go error text (`Unsupported` is kept for callers and never
/// produced).
#[derive(Debug, Clone, PartialEq)]
pub enum DErr {
    Go(String),
    Unsupported(String),
}

impl From<PErr> for DErr {
    fn from(e: PErr) -> DErr {
        DErr::Go(e.text())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ctx {
    List,
    Map,
    Struct,
    Union,
}

pub struct Deser<'a> {
    p: Parser<'a>,
    head: Vec<(Ctx, Option<&'a Shape>)>,
    peeked: Option<Tok>,
    peeked_escaped: bool,
    model: &'a Model,
    use_json_name: bool,
}

fn tok_str(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl<'a> Deser<'a> {
    pub fn new(model: &'a Model, payload: &'a [u8], use_json_name: bool) -> Deser<'a> {
        Deser {
            p: Parser::new(payload),
            head: Vec::new(),
            peeked: None,
            peeked_escaped: false,
            model,
            use_json_name,
        }
    }

    fn next(&mut self) -> Result<Tok, PErr> {
        if let Some(t) = self.peeked.take() {
            self.p.escaped = self.peeked_escaped;
            return Ok(t);
        }
        self.p.next_token()
    }

    fn peek(&mut self) -> Result<Tok, PErr> {
        if let Some(t) = self.peeked {
            return Ok(t);
        }
        let t = self.p.next_token()?;
        self.peeked = Some(t);
        self.peeked_escaped = self.p.escaped;
        Ok(t)
    }

    fn b(&self, t: Tok) -> &'a [u8] {
        self.p.bytes(t)
    }

    fn c0(&self, t: Tok) -> u8 {
        self.b(t).first().copied().unwrap_or(0)
    }

    /// `ReadNil`.
    pub fn read_nil(&mut self) -> Result<bool, PErr> {
        let t = self.peek()?;
        if self.c0(t) == b'n' {
            self.peeked = None;
            return Ok(true);
        }
        Ok(false)
    }

    fn read_int(&mut self, min: i64, max: i64) -> Result<i64, DErr> {
        let t = self.next()?;
        let b = self.b(t);
        if matches!(self.c0(t), b'"' | b'{' | b'[') {
            return Err(DErr::Go(format!("expected number, got {}", tok_str(b))));
        }
        let Some(n) = parse_int(b) else {
            return Err(DErr::Go(format!("invalid int: {}", tok_str(b))));
        };
        if n < min || n > max {
            return Err(DErr::Go(format!("int {n} exceeds range [{min}, {max}]")));
        }
        Ok(n)
    }

    fn read_float(&mut self) -> Result<f64, DErr> {
        let t = self.next()?;
        let b = self.b(t);
        if self.c0(t) == b'"' {
            let s = unquote(b)?;
            return match s.to_ascii_lowercase().as_str() {
                "nan" => Ok(f64::NAN),
                "infinity" => Ok(f64::INFINITY),
                "-infinity" => Ok(f64::NEG_INFINITY),
                _ => Err(DErr::Go(format!("unexpected string value for float: {s}"))),
            };
        }
        if let Some(n) = parse_int(b) {
            return Ok(n as f64);
        }
        go_parse_float(&tok_str(b))
    }

    fn read_bool(&mut self) -> Result<bool, DErr> {
        let t = self.next()?;
        match self.c0(t) {
            b't' => Ok(true),
            b'f' => Ok(false),
            _ => Err(DErr::Go(format!(
                "expected bool, got {}",
                tok_str(self.b(t))
            ))),
        }
    }

    fn read_string(&mut self) -> Result<String, DErr> {
        let t = self.next()?;
        let b = self.b(t);
        if self.c0(t) != b'"' {
            return Err(DErr::Go(format!("expected string, got {}", tok_str(b))));
        }
        if !self.p.escaped {
            let inner = b.get(1..b.len().saturating_sub(1)).unwrap_or_default();
            // Go's string(b) keeps the bytes; text here: invalid bytes become U+FFFD.
            return Ok(String::from_utf8_lossy(inner).into_owned());
        }
        Ok(unquote(b)?)
    }

    fn read_time(&mut self, m: &Member) -> Result<Val, DErr> {
        let format = m
            .traits
            .timestamp_format
            .clone()
            .unwrap_or_else(|| "epoch-seconds".into());
        match format.as_str() {
            "epoch-seconds" => Ok(Val::Time(self.read_float()?)),
            // smithytime.ParseDateTime / ParseHTTPDate of a JSON string, as seconds.
            "date-time" | "http-date" => {
                if self.read_nil()? {
                    return Ok(Val::Zero);
                }
                let s = self.read_string()?;
                let layouts = if format == "date-time" {
                    DATE_TIME_LAYOUTS
                } else {
                    HTTP_DATE_LAYOUTS
                };
                let t = try_parse(&s, layouts).map_err(DErr::Go)?;
                Ok(Val::Time(t.unix() as f64 + t.nanosecond() as f64 / 1e9))
            }
            other => Err(DErr::Go(format!("unknown timestamp format {other}"))),
        }
    }

    fn read_blob(&mut self) -> Result<Val, DErr> {
        if self.read_nil()? {
            return Ok(Val::Zero);
        }
        let t = self.next()?;
        let b = self.b(t);
        if self.c0(t) != b'"' {
            return Err(DErr::Go(format!("expected string, got {}", tok_str(b))));
        }
        let s = unquote(b)?;
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(s.as_bytes())
            .map(Val::Blob)
            .map_err(|_| DErr::Go("an invalid base64 blob".into()))
    }

    /// `ReadStruct` + `ReadStructMember` loop (`smithy.ReadStruct`).
    pub fn read_struct(&mut self, s: &'a Shape) -> Result<Val, DErr> {
        let mut out = Vec::new();
        // d.ReadStruct
        if !self.read_nil()? {
            let t = self.next()?;
            if self.c0(t) != b'{' {
                return Err(DErr::Go(format!(
                    "expected '{{', got {}",
                    tok_str(self.b(t))
                )));
            }
            self.head.push((Ctx::Struct, Some(s)));
        }
        loop {
            let Some(m) = self.read_struct_member()? else {
                return Ok(Val::Struct(out));
            };
            let v = self.read_member_value(m)?;
            set_member(&mut out, &m.name, v);
        }
    }

    fn member_from_token(
        &self,
        s: &'a Shape,
        tok: &[u8],
        escaped: bool,
    ) -> Result<Option<&'a Member>, DErr> {
        let inner = tok.get(1..tok.len().saturating_sub(1)).unwrap_or_default();
        if let Some(m) = s.members.iter().find(|m| m.name.as_bytes() == inner) {
            return Ok(Some(m));
        }
        if !escaped {
            return Ok(error_message_member(s, inner));
        }
        let unq = unquote(tok)?;
        if let Some(m) = s.member(&unq) {
            return Ok(Some(m));
        }
        Ok(error_message_member(s, unq.as_bytes()))
    }

    fn json_name_member(&self, s: &'a Shape, tok: &[u8]) -> Result<Option<&'a Member>, DErr> {
        let key = unquote(tok)?;
        Ok(s.members
            .iter()
            .find(|m| m.traits.json_name.as_deref() == Some(key.as_str())))
    }

    /// `ReadStructMember`: the next set member (null values and unknown keys skipped).
    fn read_struct_member(&mut self) -> Result<Option<&'a Member>, DErr> {
        loop {
            let t = self.next()?;
            if self.c0(t) == b'}' {
                self.head.pop();
                return Ok(None);
            }
            let s = match self.head.last() {
                Some((Ctx::Struct, Some(s))) => *s,
                _ => {
                    return Err(DErr::Go(
                        "ReadStructMember called without ReadStruct?".into(),
                    ));
                }
            };
            let b = self.b(t);
            let mut member = self.member_from_token(s, b, self.p.escaped)?;
            if member.is_none() && self.use_json_name {
                member = self.json_name_member(s, b)?;
            }
            let Some(member) = member else {
                self.p.skip()?;
                continue;
            };
            let pt = self.peek()?;
            if self.c0(pt) == b'n' {
                self.peeked = None;
                continue;
            }
            return Ok(Some(member));
        }
    }

    /// The value of a member (or list/map element) by its target's type, as the generated
    /// code reads it.
    fn read_member_value(&mut self, m: &'a Member) -> Result<Val, DErr> {
        let target = self
            .model
            .shape(&m.target)
            .ok_or_else(|| DErr::Go(format!("unknown shape {}", m.target)))?;
        match target.ty {
            Ty::Structure => self.read_struct(target),
            Ty::List => self.read_list(target),
            Ty::Map => self.read_map(target),
            Ty::Union => self.read_union(target),
            Ty::String | Ty::Enum => Ok(Val::Str(self.read_string()?)),
            Ty::Boolean => Ok(Val::Bool(self.read_bool()?)),
            Ty::Byte => Ok(Val::Int(self.read_int(i8::MIN.into(), i8::MAX.into())?)),
            Ty::Short => Ok(Val::Int(self.read_int(i16::MIN.into(), i16::MAX.into())?)),
            Ty::Integer | Ty::IntEnum => {
                Ok(Val::Int(self.read_int(i32::MIN.into(), i32::MAX.into())?))
            }
            Ty::Long => Ok(Val::Int(self.read_int(i64::MIN, i64::MAX)?)),
            Ty::Float | Ty::Double => Ok(Val::Float(self.read_float()?)),
            Ty::Timestamp => self.read_time(m),
            Ty::Blob => self.read_blob(),
            Ty::Document => {
                let t = self.next()?;
                self.skip_value(t)?;
                Ok(Val::Document)
            }
            Ty::BigDecimal | Ty::BigInteger => Err(DErr::Go("unimplemented".into())),
        }
    }

    /// `p.value(tok)` for a document (only well-formedness matters here).
    fn skip_value(&mut self, t: Tok) -> Result<(), DErr> {
        match self.c0(t) {
            b'{' => loop {
                let k = self.p.next_token()?;
                if self.c0(k) == b'}' {
                    return Ok(());
                }
                unquote(self.b(k))?;
                let v = self.p.next_token()?;
                self.skip_value(v)?;
            },
            b'[' => loop {
                let v = self.p.next_token()?;
                if self.c0(v) == b']' {
                    return Ok(());
                }
                self.skip_value(v)?;
            },
            b'"' => {
                unquote(self.b(t))?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// `smithy.ReadList` with the generated element function (nil elements: zero values).
    /// Go's helper returns nil when `ReadListItem` fails (the error resurfaces later).
    fn read_list(&mut self, s: &'a Shape) -> Result<Val, DErr> {
        let t = self.next()?;
        if self.c0(t) != b'[' {
            return Err(DErr::Go(format!(
                "expected '[', got {}",
                tok_str(self.b(t))
            )));
        }
        self.head.push((Ctx::List, None));
        let elem = s.member("member");
        let mut out = Vec::new();
        loop {
            // ReadListItem
            let pt = match self.peek() {
                Ok(t) => t,
                Err(_) => return Ok(Val::List(out)),
            };
            if self.c0(pt) == b']' {
                self.peeked = None;
                self.head.pop();
                return Ok(Val::List(out));
            }
            if self.read_nil()? {
                out.push(Val::Zero);
                continue;
            }
            let Some(elem) = elem else {
                return Err(DErr::Go("a list shape without member".into()));
            };
            out.push(self.read_member_value(elem)?);
        }
    }

    /// `smithy.ReadMap` with the generated value function.
    fn read_map(&mut self, s: &'a Shape) -> Result<Val, DErr> {
        let t = self.next()?;
        if self.c0(t) != b'{' {
            return Err(DErr::Go(format!(
                "expected '{{', got {}",
                tok_str(self.b(t))
            )));
        }
        self.head.push((Ctx::Map, None));
        let value = s.member("value");
        let mut out: Vec<(String, Val)> = Vec::new();
        loop {
            // ReadMapKey (errors end the helper with nil, as Go's `if !ok { return nil }`)
            let t = match self.next() {
                Ok(t) => t,
                Err(_) => return Ok(Val::Map(out)),
            };
            if self.c0(t) == b'}' {
                self.head.pop();
                return Ok(Val::Map(out));
            }
            let b = self.b(t);
            let key = if !self.p.escaped {
                // Go's string(b) keeps the bytes; text here: invalid bytes become U+FFFD.
                String::from_utf8_lossy(b.get(1..b.len().saturating_sub(1)).unwrap_or_default())
                    .into_owned()
            } else {
                match unquote(b) {
                    Ok(k) => k,
                    Err(_) => return Ok(Val::Map(out)),
                }
            };
            let v = if self.read_nil()? {
                Val::Zero
            } else {
                let Some(value) = value else {
                    return Err(DErr::Go("a map shape without value".into()));
                };
                self.read_member_value(value)?
            };
            set_member(&mut out, &key, v);
        }
    }

    /// `smithy.ReadUnion` with the generated member function.
    fn read_union(&mut self, s: &'a Shape) -> Result<Val, DErr> {
        let first = self.read_union_member(s)?;
        let Some(m) = first else {
            return Ok(Val::Zero);
        };
        let v = self.read_member_value(m)?;
        match self.read_union_member(s)? {
            None => Ok(Val::Union(m.name.clone(), Box::new(v))),
            Some(other) => Err(DErr::Go(format!(
                "union has more than one non-nil member: {}",
                other.name
            ))),
        }
    }

    fn read_union_member(&mut self, s: &'a Shape) -> Result<Option<&'a Member>, DErr> {
        let in_this =
            matches!(self.head.last(), Some((Ctx::Union, Some(top))) if std::ptr::eq(*top, s));
        if !in_this {
            if self.read_nil()? {
                return Ok(None);
            }
            let t = self.next()?;
            if self.c0(t) != b'{' {
                return Err(DErr::Go(format!(
                    "expected '{{', got {}",
                    tok_str(self.b(t))
                )));
            }
            self.head.push((Ctx::Union, Some(s)));
        }
        loop {
            let t = self.next()?;
            if self.c0(t) == b'}' {
                self.head.pop();
                return Ok(None);
            }
            let b = self.b(t);
            let mut member = self.member_from_token(s, b, self.p.escaped)?;
            if member.is_none() && self.use_json_name {
                member = self.json_name_member(s, b)?;
            }
            let Some(member) = member else {
                self.p.skip()?;
                continue;
            };
            let pt = self.peek()?;
            if self.c0(pt) == b'n' {
                self.peeked = None;
                continue;
            }
            return Ok(Some(member));
        }
    }
}

fn error_message_member<'a>(s: &'a Shape, name: &[u8]) -> Option<&'a Member> {
    let alt = match name {
        b"message" => "Message",
        b"Message" => "message",
        _ => return None,
    };
    s.traits.error.as_ref()?;
    s.member(alt)
}

/// smithy's `parseInt`.
fn parse_int(b: &[u8]) -> Option<i64> {
    let (neg, digits) = match b.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, b),
    };
    if digits.is_empty() {
        return None;
    }
    let mut n: u64 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
        if n > i64::MAX as u64 {
            if neg && n == i64::MAX as u64 + 1 {
                return Some(i64::MIN);
            }
            return None;
        }
    }
    let n = n as i64;
    Some(if neg { -n } else { n })
}

/// `strconv.ParseFloat(s, 64)` for the tokens the parser lets through (numbers that are
/// not integers, and the literals `true`/`false`/`null`).
fn go_parse_float(s: &str) -> Result<f64, DErr> {
    let numeric = !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E'));
    if numeric && let Ok(f) = s.parse::<f64>() {
        if f.is_infinite() {
            return Err(DErr::Go(format!(
                "strconv.ParseFloat: parsing \"{s}\": value out of range"
            )));
        }
        return Ok(f);
    }
    if numeric {
        return Err(DErr::Go(format!("a float token {s}")));
    }
    Err(DErr::Go(format!(
        "strconv.ParseFloat: parsing \"{s}\": invalid syntax"
    )))
}

// ---------------------------------------------------------------------------------------
// shape_serializer.go

/// `appendEscapedString`.
pub fn escape_string(out: &mut String, v: &str) {
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A struct of string members in the given order (`WriteStruct` + `WriteString`s).
pub fn struct_of_strings(members: &[(&str, &str)]) -> String {
    let mut out = String::from("{");
    for (i, (k, v)) in members.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        for c in k.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c => out.push(c),
            }
        }
        out.push_str("\":");
        escape_string(&mut out, v);
    }
    out.push('}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::model;

    fn de(id: &str, payload: &str) -> Result<Val, DErr> {
        let m = model().expect("model");
        let s = m.shape(id).expect("shape");
        Deser::new(m, payload.as_bytes(), false).read_struct(s)
    }

    #[test]
    fn list_tables() {
        let v = de(
            "com.amazonaws.dynamodb#ListTablesOutput",
            r#"{"TableNames":["a","bA",null],"Extra":{"x":[1,2]},"LastEvaluatedTableName":null}"#,
        )
        .expect("ok");
        assert_eq!(
            v.list("TableNames").expect("list"),
            &[Val::Str("a".into()), Val::Str("bA".into()), Val::Zero]
        );
        assert_eq!(v.get("LastEvaluatedTableName"), None);
    }

    #[test]
    fn errors() {
        let id = "com.amazonaws.dynamodb#ListTablesOutput";
        assert_eq!(
            de(id, r#"{"TableNames":"x"}"#),
            Err(DErr::Go("expected '[', got \"x\"".into()))
        );
        assert_eq!(
            de(id, r#"{"TableNames":[1]}"#),
            Err(DErr::Go("expected string, got 1".into()))
        );
        assert_eq!(de(id, "null"), Err(DErr::Go("EOF".into())));
        assert_eq!(
            de(id, r#"{"a" 1}"#),
            Err(DErr::Go("unexpected token '1'".into()))
        );
        assert_eq!(
            de(id, r#"{"a":tru}"#),
            Err(DErr::Go("invalid literal at offset 5".into()))
        );
        assert_eq!(
            de(
                "com.amazonaws.dynamodb#TableDescription",
                r#"{"ItemCount":1.5}"#
            ),
            Err(DErr::Go("invalid int: 1.5".into()))
        );
    }

    #[test]
    fn escaping() {
        assert_eq!(
            struct_of_strings(&[("TableName", "a\"b\\c\u{1}\u{7f}<>&é")]),
            "{\"TableName\":\"a\\\"b\\\\c\\u0001\\u007f<>&é\"}"
        );
    }
}
