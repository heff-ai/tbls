//! Go 1.27.3 `encoding/json` syntax handling, shared by the crates that reproduce Go's JSON
//! error texts (schema-rs for `json://` schemas, gcpauth, drivers-bq-rs, ...).
//!
//! Go 1.27's `encoding/json` is the v1 API implemented on `encoding/json/v2`
//! (GOEXPERIMENT=jsonv2 is on by default in that toolchain, and tbls is built with it): syntax
//! errors come from `jsontext`'s decoder and are rewritten by `transformSyntacticError`
//! (" (expecting ...)" dropped unless the message says "in literal", and v2's wording replaced
//! by v1's: "object name" -> "object key", ...). Every syntax error at the end of the input is
//! `io.ErrUnexpectedEOF` ("unexpected end of JSON input" from `json.Unmarshal`, "unexpected EOF"
//! from `json.Decoder.Decode`), escape errors read "invalid escape sequence `\\x` in string".
//!
//! - [`check_valid`]: `json.Unmarshal`'s syntax check, Go's text or [`UNSUPPORTED_SYNTAX`].
//! - [`decoder_first_value`]: `json.NewDecoder(r).Decode`'s read of the first value (its
//!   syntax errors depend on how much of the input jsontext's buffer holds).
//! - [`parse_valid`] / [`parse`]: the value tree ([`Node`]) with Go's `unquote` semantics
//!   (invalid UTF-8 and lone surrogates become U+FFFD).
//! - [`quote`]: `strconv.Quote` / `QuoteRune` for the runes known without Go's Unicode tables.

mod isprint;
pub mod quote;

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
    pub fn value_name(&self) -> &'static str {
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
    crate::quote::quote_rune(r)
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

/// `NewInvalidEscapeSequenceError(what)` (validateUTF8 is off in v1 mode, so `what` is at
/// most 6 bytes and the label is always "escape sequence"); `InvalidTextError.Error`.
fn invalid_escape(what: &[u8]) -> Syntax {
    let mut runes = Vec::new();
    let mut i = 0;
    while i < what.len() {
        let (r, n) = decode_rune(what.get(i..).unwrap_or_default());
        runes.push(r);
        i += n.max(1);
    }
    let what_s = if runes.len() == 1 {
        quote_rune(what)
    } else if runes.iter().any(|&c| {
        c == '`' || c == '\u{FFFD}' || c.is_whitespace() || crate::quote::is_print(c) != Some(true)
    }) {
        crate::quote::quote_bytes(what)
    } else {
        std::str::from_utf8(what).ok().map(|w| format!("`{w}`"))
    };
    match what_s {
        Some(w) => Syntax::Msg(format!("invalid escape sequence {w} in string")),
        None => Syntax::Unsupported,
    }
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

    /// One JSON value starting at `pos` (no leading whitespace): its end, or the first
    /// syntax error. Iterative (an explicit stack of open containers), so the 10000 levels
    /// Go accepts never overflow the Rust stack.
    fn value(&self, pos: usize) -> Result<usize, Syntax> {
        // Open containers: b'{' or b'['.
        let mut stack: Vec<u8> = Vec::new();
        let mut pos = pos;
        loop {
            // A value starts at `pos`.
            let Some(c) = self.at(pos) else {
                return Err(Syntax::Eof);
            };
            let mut end = match c {
                b'n' => self.literal(pos, b"null")?,
                b'f' => self.literal(pos, b"false")?,
                b't' => self.literal(pos, b"true")?,
                b'"' => self.string(pos)?,
                b'-' | b'0'..=b'9' => self.number(pos)?,
                b'{' | b'[' => {
                    if stack.len() == MAX_NESTING_DEPTH {
                        return Err(Syntax::Msg("exceeded max depth".into()));
                    }
                    let close = if c == b'{' { b'}' } else { b']' };
                    let p = self.ws(pos + 1);
                    match self.at(p) {
                        None => return Err(Syntax::Eof),
                        Some(x) if x == close => p + 1,
                        _ => {
                            stack.push(c);
                            pos = if c == b'{' { self.member_name(p)? } else { p };
                            continue;
                        }
                    }
                }
                _ => return Err(invalid_char(self.rest(pos), "at start of value")),
            };
            // The value ended at `end`: continue the enclosing containers.
            loop {
                let Some(&open) = stack.last() else {
                    return Ok(end);
                };
                let p = self.ws(end);
                let (close, what) = if open == b'{' {
                    (b'}', "after object value (expecting ',' or '}')")
                } else {
                    (b']', "after array element (expecting ',' or ']')")
                };
                match self.at(p) {
                    None => return Err(Syntax::Eof),
                    Some(b',') => {
                        let q = self.ws(p + 1);
                        pos = if open == b'{' {
                            self.member_name(q)?
                        } else {
                            q
                        };
                        break;
                    }
                    Some(x) if x == close => {
                        stack.pop();
                        end = p + 1;
                    }
                    Some(_) => return Err(invalid_char(self.rest(p), what)),
                }
            }
        }
    }

    /// An object member's name and colon at `pos`: the position of its value.
    fn member_name(&self, pos: usize) -> Result<usize, Syntax> {
        let mut pos = self.string(pos)?;
        pos = self.ws(pos);
        match self.at(pos) {
            None => Err(Syntax::Eof),
            Some(b':') => Ok(self.ws(pos + 1)),
            Some(_) => Err(invalid_char(
                self.rest(pos),
                "after object name (expecting ':')",
            )),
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
pub const UNSUPPORTED_SYNTAX: &str = "\u{0}gojson: unsupported JSON syntax error text";

fn check_valid_syntax(data: &[u8]) -> Result<(), Syntax> {
    let v = V { b: data };
    let pos = v.ws(0);
    let end = v.value(pos)?;
    let end = v.ws(end);
    if end < data.len() {
        return Err(invalid_char(v.rest(end), "after top-level value"));
    }
    Ok(())
}

/// The first value in `buf` (what jsontext's decoder sees): `None` when it needs more input.
fn first_value(buf: &[u8], more: bool) -> Option<Result<(usize, usize), String>> {
    let v = V { b: buf };
    let pos = v.ws(0);
    if pos >= buf.len() {
        return if more {
            None
        } else {
            Some(Err("EOF".to_string()))
        };
    }
    match v.value(pos) {
        Ok(end) if more && end == buf.len() => None,
        Ok(end) => Some(Ok((pos, end))),
        Err(Syntax::Eof) if more => None,
        Err(Syntax::Eof) => Some(Err("unexpected EOF".to_string())),
        Err(Syntax::Msg(m)) => Some(Err(m)),
        Err(Syntax::Unsupported) => Some(Err(UNSUPPORTED_SYNTAX.into())),
    }
}

/// `json.NewDecoder(r).Decode(&v)`'s read of the first value: its byte range, or Go's error
/// text (`EOF`, `unexpected EOF`, a syntax error), for a reader that returns full reads
/// (`os.File` on a regular file, `bytes.Reader`, `strings.Reader`, `bytes.Buffer` — which
/// `json.NewDecoder` hides from jsontext's whole-buffer shortcut —, a buffered HTTP body).
///
/// jsontext's decoder reads into a 64-byte buffer and, while the first value is incomplete,
/// doubles it and re-reads the value from its start; a syntax error is reported on the bytes
/// read so far, so a multi-byte rune cut by the buffer end is quoted as `'\xNN'` and a `\u`
/// escape cut by it is reported with only the bytes before the cut.
pub fn decoder_first_value(data: &[u8]) -> Result<(usize, usize), String> {
    let mut size = 64usize;
    loop {
        let n = size.min(data.len());
        let buf = data.get(..n).unwrap_or_default();
        if let Some(r) = first_value(buf, n < data.len()) {
            return r;
        }
        size = size.saturating_mul(2);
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
