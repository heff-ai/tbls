//! A JSON reader with Go `encoding/json` (v1) lexical semantics: RFC 8259 syntax, strings
//! decoded like Go's `unquote` (each invalid UTF-8 byte and each lone surrogate escape
//! becomes U+FFFD), numbers kept as their source text.

/// A parsed JSON value. Object members keep source order and duplicates.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    /// Go's name for the JSON kind in `UnmarshalTypeError` ("string", "number", ...).
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
}

/// Why the input is not one JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SyntaxError {
    /// Input ended inside a value (Go `io.ErrUnexpectedEOF` from a `Decoder`).
    UnexpectedEof,
    /// Any other syntax error (Go `*json.SyntaxError`); the message is not reproduced.
    Invalid,
    /// Nesting deeper than this reader supports.
    TooDeep,
}

/// Nesting bound (Go allows 10000; this recursive reader stops earlier).
const MAX_DEPTH: usize = 500;

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn skip_space(&mut self) {
        while let Some(c) = self.peek() {
            if !is_space(c) {
                break;
            }
            self.pos += 1;
        }
    }

    fn need(&self) -> Result<u8, SyntaxError> {
        self.peek().ok_or(SyntaxError::UnexpectedEof)
    }

    fn value(&mut self, depth: usize) -> Result<Value, SyntaxError> {
        self.skip_space();
        match self.need()? {
            b'{' => {
                if depth >= MAX_DEPTH {
                    return Err(SyntaxError::TooDeep);
                }
                self.pos += 1;
                let mut members = Vec::new();
                self.skip_space();
                if self.need()? == b'}' {
                    self.pos += 1;
                    return Ok(Value::Object(members));
                }
                loop {
                    self.skip_space();
                    if self.need()? != b'"' {
                        return Err(SyntaxError::Invalid);
                    }
                    let k = self.string()?;
                    self.skip_space();
                    if self.need()? != b':' {
                        return Err(SyntaxError::Invalid);
                    }
                    self.pos += 1;
                    let v = self.value(depth + 1)?;
                    members.push((k, v));
                    self.skip_space();
                    match self.need()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Value::Object(members));
                        }
                        _ => return Err(SyntaxError::Invalid),
                    }
                }
            }
            b'[' => {
                if depth >= MAX_DEPTH {
                    return Err(SyntaxError::TooDeep);
                }
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_space();
                if self.need()? == b']' {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.skip_space();
                    match self.need()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Value::Array(items));
                        }
                        _ => return Err(SyntaxError::Invalid),
                    }
                }
            }
            b'"' => Ok(Value::String(self.string()?)),
            b't' => self.literal(b"true", Value::Bool(true)),
            b'f' => self.literal(b"false", Value::Bool(false)),
            b'n' => self.literal(b"null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(SyntaxError::Invalid),
        }
    }

    fn literal(&mut self, lit: &[u8], v: Value) -> Result<Value, SyntaxError> {
        for &c in lit {
            if self.need()? != c {
                return Err(SyntaxError::Invalid);
            }
            self.pos += 1;
        }
        Ok(v)
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Value, SyntaxError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.need()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return Err(SyntaxError::Invalid),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.need()?.is_ascii_digit() {
                self.digits();
            } else {
                return Err(SyntaxError::Invalid);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.need()?, b'+' | b'-') {
                self.pos += 1;
            }
            if self.need()?.is_ascii_digit() {
                self.digits();
            } else {
                return Err(SyntaxError::Invalid);
            }
        }
        let text = String::from_utf8_lossy(&self.b[start..self.pos]).into_owned();
        Ok(Value::Number(text))
    }

    fn hex4(&mut self) -> Result<u32, SyntaxError> {
        let mut v = 0u32;
        for _ in 0..4 {
            let c = self.need()?;
            let d = (c as char).to_digit(16).ok_or(SyntaxError::Invalid)?;
            v = v * 16 + d;
            self.pos += 1;
        }
        Ok(v)
    }

    /// Parse a string starting at the opening quote, decoding like Go's `unquote`.
    fn string(&mut self) -> Result<String, SyntaxError> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.need()?;
            match c {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let e = self.need()?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let r = self.hex4()?;
                            if (0xD800..0xE000).contains(&r) {
                                // Go: try the next \uXXXX as the low half; when it does not
                                // pair, emit U+FFFD and leave the next escape alone.
                                let save = self.pos;
                                let mut paired = None;
                                if self.b.get(self.pos) == Some(&b'\\')
                                    && self.b.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    match self.hex4() {
                                        Ok(r2)
                                            if (0xD800..0xDC00).contains(&r)
                                                && (0xDC00..0xE000).contains(&r2) =>
                                        {
                                            paired = char::from_u32(
                                                0x10000 + ((r - 0xD800) << 10) + (r2 - 0xDC00),
                                            );
                                        }
                                        Ok(_) => {}
                                        Err(e) => return Err(e),
                                    }
                                }
                                match paired {
                                    Some(ch) => out.push(ch),
                                    None => {
                                        self.pos = save;
                                        out.push('\u{FFFD}');
                                    }
                                }
                            } else {
                                out.push(char::from_u32(r).unwrap_or('\u{FFFD}'));
                            }
                        }
                        _ => return Err(SyntaxError::Invalid),
                    }
                }
                0..=0x1f => return Err(SyntaxError::Invalid),
                0x20..=0x7f => {
                    out.push(c as char);
                    self.pos += 1;
                }
                _ => {
                    // Go utf8.DecodeRune: a valid sequence or one U+FFFD per invalid byte.
                    let end = (self.pos + 4).min(self.b.len());
                    let chunk = &self.b[self.pos..end];
                    let valid = match std::str::from_utf8(chunk) {
                        Ok(s) => s,
                        Err(e) => {
                            // valid_up_to is on a char boundary of the chunk.
                            std::str::from_utf8(&chunk[..e.valid_up_to()]).unwrap_or("")
                        }
                    };
                    match valid.chars().next() {
                        Some(ch) => {
                            out.push(ch);
                            self.pos += ch.len_utf8();
                        }
                        None => {
                            out.push('\u{FFFD}');
                            self.pos += 1;
                        }
                    }
                }
            }
        }
    }
}

/// Go `json.Unmarshal` syntax check: exactly one value, surrounded only by whitespace.
pub(crate) fn parse_unmarshal(b: &[u8]) -> Result<Value, SyntaxError> {
    let mut p = Parser { b, pos: 0 };
    let v = p.value(0)?;
    p.skip_space();
    if p.pos != b.len() {
        return Err(SyntaxError::Invalid);
    }
    Ok(v)
}

/// Go `json.NewDecoder(r).Decode(v)`: the first value of the stream; bytes after it are
/// not read. `Ok(None)` is an empty (whitespace-only) stream, which Go reports as `EOF`.
pub(crate) fn parse_decoder(b: &[u8]) -> Result<Option<Value>, SyntaxError> {
    let mut p = Parser { b, pos: 0 };
    p.skip_space();
    if p.pos == b.len() {
        return Ok(None);
    }
    let v = p.value(0)?;
    if let Value::Number(_) = v {
        // Go's scanner needs the byte after a top-level number to end it.
        if let Some(c) = p.peek()
            && !is_space(c)
        {
            return Err(SyntaxError::Invalid);
        }
    }
    Ok(Some(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(input: &[u8]) -> String {
        match parse_unmarshal(input) {
            Ok(Value::String(s)) => s,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn strings_like_go() {
        assert_eq!(s(br#""a\u00e9\ud83d\ude00""#), "a\u{e9}\u{1F600}");
        assert_eq!(s(br#""\ud83dx""#), "\u{FFFD}x");
        assert_eq!(s(br#""\ude00\u0041""#), "\u{FFFD}A");
        assert_eq!(s(br#""\ud83d\u0041""#), "\u{FFFD}A");
        assert_eq!(s(b"\"\xe2\x82A\""), "\u{FFFD}\u{FFFD}A");
        assert_eq!(s(b"\"\xed\xa0\x80\""), "\u{FFFD}\u{FFFD}\u{FFFD}");
        assert_eq!(s(b"\"\x7f\""), "\x7f");
        assert!(parse_unmarshal(b"\"\x01\"").is_err());
        assert!(parse_unmarshal(br#""\x""#).is_err());
    }

    #[test]
    fn numbers_and_eof() {
        assert!(parse_unmarshal(b"01").is_err());
        assert!(parse_unmarshal(b"1.").is_err());
        assert!(parse_unmarshal(b"-").is_err());
        assert_eq!(parse_unmarshal(b"{"), Err(SyntaxError::UnexpectedEof));
        assert_eq!(parse_decoder(b"  "), Ok(None));
        assert!(parse_decoder(b"{} trailing").is_ok());
        assert!(parse_unmarshal(b"{} trailing").is_err());
    }
}
