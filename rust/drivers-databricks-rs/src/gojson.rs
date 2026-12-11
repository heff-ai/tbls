//! A small JSON reader with the `encoding/json` semantics the Go code relies on: objects keep
//! every member in document order (so "last duplicate wins" and case-insensitive struct
//! field matching can be reproduced), invalid UTF-8 in strings becomes U+FFFD, numbers are
//! kept as written, and anything after the top-level value except white space is an error.
//! Syntax errors carry no Go text: callers either swallow them (as Go does there) or
//! report Go's syntax error text (`syntax_error`).

#[derive(Debug, Clone, PartialEq)]
pub enum JValue {
    Null,
    Bool(bool),
    /// The number as written.
    Num(String),
    Str(String),
    Arr(Vec<JValue>),
    Obj(Vec<(String, JValue)>),
}

const MAX_DEPTH: usize = 10_000;

/// `json.Unmarshal` syntax check + parse of a whole document.
pub fn parse(input: &[u8]) -> Option<JValue> {
    let mut p = Parser { b: input, i: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return None;
    }
    Some(v)
}

/// `json.NewDecoder(r).Decode(&v)`: the first value; trailing bytes are not read.
pub fn parse_first(input: &[u8]) -> Option<JValue> {
    let mut p = Parser { b: input, i: 0 };
    p.ws();
    p.value(0)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn lit(&mut self, s: &[u8]) -> Option<()> {
        if self.b.get(self.i..self.i + s.len())? == s {
            self.i += s.len();
            Some(())
        } else {
            None
        }
    }

    fn value(&mut self, depth: usize) -> Option<JValue> {
        if depth > MAX_DEPTH {
            return None;
        }
        match self.peek()? {
            b'n' => self.lit(b"null").map(|_| JValue::Null),
            b't' => self.lit(b"true").map(|_| JValue::Bool(true)),
            b'f' => self.lit(b"false").map(|_| JValue::Bool(false)),
            b'"' => self.string().map(JValue::Str),
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek()? == b']' {
                    self.i += 1;
                    return Some(JValue::Arr(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Some(JValue::Arr(items));
                        }
                        _ => return None,
                    }
                }
            }
            b'{' => {
                self.i += 1;
                let mut members = Vec::new();
                self.ws();
                if self.peek()? == b'}' {
                    self.i += 1;
                    return Some(JValue::Obj(members));
                }
                loop {
                    self.ws();
                    if self.peek()? != b'"' {
                        return None;
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.peek()? != b':' {
                        return None;
                    }
                    self.i += 1;
                    self.ws();
                    let v = self.value(depth + 1)?;
                    members.push((k, v));
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Some(JValue::Obj(members));
                        }
                        _ => return None,
                    }
                }
            }
            b'-' | b'0'..=b'9' => self.number().map(JValue::Num),
            _ => None,
        }
    }

    fn number(&mut self) -> Option<String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek()? {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        Some(String::from_utf8_lossy(&self.b[start..self.i]).into_owned())
    }

    fn hex4(&mut self) -> Option<u32> {
        let s = self.b.get(self.i..self.i + 4)?;
        let s = std::str::from_utf8(s).ok()?;
        let v = u32::from_str_radix(s, 16).ok()?;
        self.i += 4;
        Some(v)
    }

    fn string(&mut self) -> Option<String> {
        self.i += 1; // opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self.peek()?;
            match c {
                b'"' => {
                    self.i += 1;
                    // Go replaces invalid UTF-8 with U+FFFD.
                    return Some(String::from_utf8_lossy(&out).into_owned());
                }
                b'\\' => {
                    self.i += 1;
                    let e = self.peek()?;
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut r = self.hex4()?;
                            if (0xD800..0xDC00).contains(&r) {
                                // A surrogate pair, or U+FFFD for a lone surrogate.
                                let save = self.i;
                                if self.lit(b"\\u").is_some()
                                    && let Some(lo) = self.hex4()
                                    && (0xDC00..0xE000).contains(&lo)
                                {
                                    r = 0x10000 + ((r - 0xD800) << 10) + (lo - 0xDC00);
                                } else {
                                    self.i = save;
                                    r = 0xFFFD;
                                }
                            } else if (0xDC00..0xE000).contains(&r) {
                                r = 0xFFFD;
                            }
                            let ch = char::from_u32(r).unwrap_or('\u{FFFD}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return None,
                    }
                }
                0..=0x1f => return None,
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
    }
}

impl JValue {
    /// Exact-key lookup in an object, last duplicate wins (Go `map[string]any`).
    pub fn get(&self, key: &str) -> Option<&JValue> {
        match self {
            JValue::Obj(m) => m.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Struct-field lookup: the last member whose key equals `name` ignoring case
    /// (Go matches struct fields case-insensitively; every match overwrites).
    pub fn field(&self, name: &str) -> Option<&JValue> {
        match self {
            JValue::Obj(m) => m
                .iter()
                .rev()
                .find(|(k, _)| equal_fold(k, name))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JValue::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JValue::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// Go `strings.EqualFold` restricted to what struct tags need (ASCII names; non-ASCII keys
/// compare with simple Unicode lowercasing, which matches Go for the common cases).
pub fn equal_fold(a: &str, b: &str) -> bool {
    if a.len() == b.len() && a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(b);
    }
    let la: Vec<char> = a.chars().flat_map(char::to_lowercase).collect();
    let lb: Vec<char> = b.chars().flat_map(char::to_lowercase).collect();
    la == lb
}

/// A JSON value of the wrong type for a Go struct field (Go's error text is not reproduced).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeMismatch;

/// Decode a JSON string field into a Go `string` struct field: `Ok(None)` when absent or
/// null (Go leaves the field alone), `Err(TypeMismatch)` on a type mismatch.
pub fn string_field(obj: &JValue, name: &str) -> Result<Option<String>, TypeMismatch> {
    match obj.field(name) {
        None | Some(JValue::Null) => Ok(None),
        Some(JValue::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(TypeMismatch),
    }
}

/// Go `json.Marshal` of a string (HTML-escaping on, as `json.Marshal` does).
pub fn marshal_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u00{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Go's `json.Unmarshal` syntax error for bytes that are not one JSON value (Go's text when
/// `crates/gojson` reproduces it; a generic one for the rare forms it does not).
pub fn syntax_error(input: &[u8]) -> String {
    match gojsonc::check_valid(input) {
        Ok(()) => "unexpected end of JSON input".into(),
        Err(t) if t == gojsonc::UNSUPPORTED_SYNTAX => "invalid character in JSON input".into(),
        Err(t) => t,
    }
}

/// encoding/json's name of a JSON value's kind in type errors.
pub fn kind_name(v: &JValue) -> &'static str {
    match v {
        JValue::Null => "null",
        JValue::Bool(_) => "bool",
        JValue::Num(_) => "number",
        JValue::Str(_) => "string",
        JValue::Arr(_) => "array",
        JValue::Obj(_) => "object",
    }
}

/// `json: cannot unmarshal <kind> into Go struct field <struct>.<field> of type <type>`.
pub fn field_type_error(v: Option<&JValue>, st: &str, field: &str, ty: &str) -> String {
    let kind = v.map(kind_name).unwrap_or("value");
    format!("json: cannot unmarshal {kind} into Go struct field {st}.{field} of type {ty}")
}

/// `json: cannot unmarshal <kind> into Go value of type <type>`.
pub fn value_type_error(v: &JValue, ty: &str) -> String {
    format!(
        "json: cannot unmarshal {} into Go value of type {ty}",
        kind_name(v)
    )
}

/// `json.Marshal` of a decoded value (`json.RawMessage` re-encoded compactly; numbers as
/// written).
pub fn marshal_value(v: &JValue) -> String {
    match v {
        JValue::Null => "null".into(),
        JValue::Bool(b) => b.to_string(),
        JValue::Num(n) => n.clone(),
        JValue::Str(s) => marshal_string(s),
        JValue::Arr(a) => format!(
            "[{}]",
            a.iter().map(marshal_value).collect::<Vec<_>>().join(",")
        ),
        JValue::Obj(m) => format!(
            "{{{}}}",
            m.iter()
                .map(|(k, x)| format!("{}:{}", marshal_string(k), marshal_value(x)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}
