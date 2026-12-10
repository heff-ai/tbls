//! Port of the parts of Go's `encoding/json` used by `toJSON` (MarshalIndent
//! with two spaces), `ConstantNode.String()` (Marshal) and `fromJSON`
//! (Unmarshal into `interface {}`), with Go's exact error messages.

use crate::gotime::decode_rune;
use crate::value::{Env, MapV, V};
use std::collections::BTreeMap;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// `json.Marshal` (`indent == false`) or `json.MarshalIndent(v, "", "  ")`.
pub fn marshal(v: &V, indent: bool) -> Result<Vec<u8>, String> {
    marshal_env(v, indent, &Env::new())
}

pub fn marshal_env(v: &V, indent: bool, env: &Env) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    encode(&mut out, v, env)?;
    if indent {
        return Ok(indent_json(&out));
    }
    Ok(out)
}

fn unsupported_type(v: &V) -> String {
    format!("json: unsupported type: {}", v.type_name())
}

fn encode(out: &mut Vec<u8>, v: &V, env: &Env) -> Result<(), String> {
    match v {
        V::Nil => out.extend_from_slice(b"null"),
        V::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        V::Int(i) | V::Int64(i) | V::Duration(i) | V::Month(i) | V::Weekday(i) => {
            out.extend_from_slice(i.to_string().as_bytes())
        }
        V::U8(u) => out.extend_from_slice(u.to_string().as_bytes()),
        V::Float(f) => encode_float(out, *f)?,
        V::Str(s) => append_string(out, s),
        V::Slice(s) => {
            if s.nil {
                out.extend_from_slice(b"null");
                return Ok(());
            }
            if s.elem == crate::types::Type::Uint8 {
                let bytes: Vec<u8> = s
                    .items
                    .iter()
                    .map(|x| match x {
                        V::U8(b) => *b,
                        _ => 0,
                    })
                    .collect();
                out.push(b'"');
                out.extend_from_slice(crate::builtins::base64_encode(&bytes).as_bytes());
                out.push(b'"');
                return Ok(());
            }
            out.push(b'[');
            for (i, it) in s.items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode(out, it, env)?;
            }
            out.push(b']');
        }
        V::Pair(p) => {
            out.push(b'[');
            encode(out, &p[0], env)?;
            out.push(b',');
            encode(out, &p[1], env)?;
            out.push(b']');
        }
        V::Map(m) => match &**m {
            MapV::StrAny(m) => {
                out.push(b'{');
                for (i, (k, val)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    append_string(out, k);
                    out.push(b':');
                    encode(out, val, env)?;
                }
                out.push(b'}');
            }
            MapV::AnyKey { .. } => return Err(unsupported_type(v)),
            MapV::IntSet(s) => {
                let mut keys: Vec<String> = s.iter().map(i64::to_string).collect();
                keys.sort();
                out.push(b'{');
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    append_string(out, k.as_bytes());
                    out.extend_from_slice(b":{}");
                }
                out.push(b'}');
            }
            MapV::StrSet(s) => {
                out.push(b'{');
                for (i, k) in s.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    append_string(out, k);
                    out.extend_from_slice(b":{}");
                }
                out.push(b'}');
            }
        },
        V::EnvMap => encode_env(out, env),
        V::EnvPtr | V::EnvStruct => {
            out.extend_from_slice(b"{\"Env\":");
            encode_env(out, env);
            out.push(b'}');
        }
        V::Time(t) => match t.marshal_json() {
            Ok(b) => out.extend_from_slice(&b),
            Err(e) => {
                return Err(format!(
                    "json: error calling MarshalJSON for type time.Time: {e}"
                ));
            }
        },
        V::Loc(_) | V::LocStruct(_) => out.extend_from_slice(b"{}"),
        V::Func(_) => return Err(unsupported_type(v)),
    }
    Ok(())
}

fn encode_env(out: &mut Vec<u8>, env: &Env) {
    out.push(b'{');
    for (i, (k, val)) in env.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        append_string(out, k.as_bytes());
        out.push(b':');
        append_string(out, val.as_bytes());
    }
    out.push(b'}');
}

fn encode_float(out: &mut Vec<u8>, f: f64) -> Result<(), String> {
    if f.is_nan() || f.is_infinite() {
        return Err(format!(
            "json: unsupported value: {}",
            crate::gofmt::format_float(f)
        ));
    }
    let abs = f.abs();
    let e_fmt = abs != 0.0 && !(1e-6..1e21).contains(&abs);
    let mut s = if e_fmt {
        crate::gofmt::format_float_e(f)
    } else {
        crate::gofmt::format_float_f(f)
    };
    if e_fmt {
        let b = unsafe_free_bytes(&s);
        let n = b.len();
        if n >= 4 && b[n - 4] == b'e' && b[n - 3] == b'-' && b[n - 2] == b'0' {
            let last = b[n - 1];
            s.truncate(n - 2);
            s.push(char::from(last));
        }
    }
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn unsafe_free_bytes(s: &str) -> &[u8] {
    s.as_bytes()
}

/// `appendString` with `escapeHTML`.
pub fn append_string(dst: &mut Vec<u8>, src: &[u8]) {
    dst.push(b'"');
    let mut start = 0;
    let mut i = 0;
    while i < src.len() {
        let b = src[i];
        if b < 0x80 {
            let html_safe = b >= 0x20 && b != b'"' && b != b'\\' && b != b'<' && b != b'>' && b != b'&';
            if html_safe {
                i += 1;
                continue;
            }
            dst.extend_from_slice(&src[start..i]);
            match b {
                b'\\' | b'"' => {
                    dst.push(b'\\');
                    dst.push(b);
                }
                0x08 => dst.extend_from_slice(b"\\b"),
                0x0c => dst.extend_from_slice(b"\\f"),
                b'\n' => dst.extend_from_slice(b"\\n"),
                b'\r' => dst.extend_from_slice(b"\\r"),
                b'\t' => dst.extend_from_slice(b"\\t"),
                _ => {
                    dst.extend_from_slice(b"\\u00");
                    dst.push(HEX[usize::from(b >> 4)]);
                    dst.push(HEX[usize::from(b & 0xF)]);
                }
            }
            i += 1;
            start = i;
            continue;
        }
        let (c, size) = decode_rune(&src[i..]);
        if c == 0xFFFD && size == 1 {
            dst.extend_from_slice(&src[start..i]);
            dst.extend_from_slice(b"\\ufffd");
            i += size;
            start = i;
            continue;
        }
        if c == 0x2028 || c == 0x2029 {
            dst.extend_from_slice(&src[start..i]);
            dst.extend_from_slice(b"\\u202");
            dst.push(HEX[(c & 0xF) as usize]);
            i += size;
            start = i;
            continue;
        }
        i += size;
    }
    dst.extend_from_slice(&src[start..]);
    dst.push(b'"');
}

/// `json.Indent(dst, src, "", "  ")` for compact, valid input.
fn indent_json(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(src.len() * 2);
    let mut depth = 0usize;
    let mut need_indent = false;
    let mut in_string = false;
    let mut escaped = false;
    let newline = |dst: &mut Vec<u8>, depth: usize| {
        dst.push(b'\n');
        for _ in 0..depth {
            dst.extend_from_slice(b"  ");
        }
    };
    for &c in src {
        if in_string {
            dst.push(c);
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
            continue;
        }
        if need_indent && c != b']' && c != b'}' {
            need_indent = false;
            depth += 1;
            newline(&mut dst, depth);
        }
        match c {
            b'"' => {
                in_string = true;
                dst.push(c);
            }
            b'{' | b'[' => {
                need_indent = true;
                dst.push(c);
            }
            b',' => {
                dst.push(c);
                newline(&mut dst, depth);
            }
            b':' => {
                dst.push(c);
                dst.push(b' ');
            }
            b'}' | b']' => {
                if need_indent {
                    need_indent = false;
                } else {
                    depth = depth.saturating_sub(1);
                    newline(&mut dst, depth);
                }
                dst.push(c);
            }
            _ => dst.push(c),
        }
    }
    dst
}

// ---- Unmarshal ----

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    BeginValueOrEmpty,
    BeginValue,
    BeginStringOrEmpty,
    BeginString,
    EndValue,
    EndTop,
    InString,
    InStringEsc,
    InStringEscU,
    InStringEscU1,
    InStringEscU12,
    InStringEscU123,
    Neg,
    One,
    Zero,
    Dot,
    Dot0,
    E,
    ESign,
    E0,
    T,
    Tr,
    Tru,
    F,
    Fa,
    Fal,
    Fals,
    N,
    Nu,
    Nul,
    Error,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ps {
    ObjectKey,
    ObjectValue,
    ArrayValue,
}

const SCAN_CONTINUE: u8 = 0;
const SCAN_END: u8 = 10;
const SCAN_ERROR: u8 = 11;

struct Scanner {
    step: Step,
    end_top: bool,
    parse_state: Vec<Ps>,
    err: Option<String>,
}

fn is_space(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\r' || c == b'\n'
}

fn is_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// `quoteChar`
fn quote_char(c: u8) -> String {
    if c == b'\'' {
        return "'\\''".into();
    }
    if c == b'"' {
        return "'\"'".into();
    }
    let s = crate::gofmt::quote(&char::from(c).to_string());
    format!("'{}'", &s[1..s.len() - 1])
}

impl Scanner {
    fn new() -> Scanner {
        Scanner {
            step: Step::BeginValue,
            end_top: false,
            parse_state: Vec::new(),
            err: None,
        }
    }

    fn error(&mut self, c: u8, context: &str) -> u8 {
        self.step = Step::Error;
        self.err = Some(format!("invalid character {} {context}", quote_char(c)));
        SCAN_ERROR
    }

    fn push(&mut self, c: u8, ps: Ps) -> u8 {
        self.parse_state.push(ps);
        if self.parse_state.len() <= 10000 {
            return SCAN_CONTINUE;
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

    fn eof(&mut self) -> u8 {
        if self.err.is_some() {
            return SCAN_ERROR;
        }
        if self.end_top {
            return SCAN_END;
        }
        self.feed(b' ');
        if self.end_top {
            return SCAN_END;
        }
        if self.err.is_none() {
            self.err = Some("unexpected end of JSON input".into());
        }
        SCAN_ERROR
    }

    #[allow(clippy::too_many_lines)]
    fn feed(&mut self, c: u8) -> u8 {
        match self.step {
            Step::BeginValueOrEmpty => {
                if is_space(c) {
                    return SCAN_CONTINUE;
                }
                if c == b']' {
                    return self.end_value(c);
                }
                self.begin_value(c)
            }
            Step::BeginValue => self.begin_value(c),
            Step::BeginStringOrEmpty => {
                if is_space(c) {
                    return SCAN_CONTINUE;
                }
                if c == b'}' {
                    if let Some(last) = self.parse_state.last_mut() {
                        *last = Ps::ObjectValue;
                    }
                    return self.end_value(c);
                }
                self.begin_string(c)
            }
            Step::BeginString => self.begin_string(c),
            Step::EndValue => self.end_value(c),
            Step::EndTop => {
                if !is_space(c) {
                    self.error(c, "after top-level value");
                }
                SCAN_END
            }
            Step::InString => {
                if c == b'"' {
                    self.step = Step::EndValue;
                    return SCAN_CONTINUE;
                }
                if c == b'\\' {
                    self.step = Step::InStringEsc;
                    return SCAN_CONTINUE;
                }
                if c < 0x20 {
                    return self.error(c, "in string literal");
                }
                SCAN_CONTINUE
            }
            Step::InStringEsc => match c {
                b'b' | b'f' | b'n' | b'r' | b't' | b'\\' | b'/' | b'"' => {
                    self.step = Step::InString;
                    SCAN_CONTINUE
                }
                b'u' => {
                    self.step = Step::InStringEscU;
                    SCAN_CONTINUE
                }
                _ => self.error(c, "in string escape code"),
            },
            Step::InStringEscU | Step::InStringEscU1 | Step::InStringEscU12 | Step::InStringEscU123 => {
                if is_hex(c) {
                    self.step = match self.step {
                        Step::InStringEscU => Step::InStringEscU1,
                        Step::InStringEscU1 => Step::InStringEscU12,
                        Step::InStringEscU12 => Step::InStringEscU123,
                        _ => Step::InString,
                    };
                    return SCAN_CONTINUE;
                }
                self.error(c, "in \\u hexadecimal character escape")
            }
            Step::Neg => {
                if c == b'0' {
                    self.step = Step::Zero;
                    return SCAN_CONTINUE;
                }
                if (b'1'..=b'9').contains(&c) {
                    self.step = Step::One;
                    return SCAN_CONTINUE;
                }
                self.error(c, "in numeric literal")
            }
            Step::One => {
                if c.is_ascii_digit() {
                    return SCAN_CONTINUE;
                }
                self.state0(c)
            }
            Step::Zero => self.state0(c),
            Step::Dot => {
                if c.is_ascii_digit() {
                    self.step = Step::Dot0;
                    return SCAN_CONTINUE;
                }
                self.error(c, "after decimal point in numeric literal")
            }
            Step::Dot0 => {
                if c.is_ascii_digit() {
                    return SCAN_CONTINUE;
                }
                if c == b'e' || c == b'E' {
                    self.step = Step::E;
                    return SCAN_CONTINUE;
                }
                self.end_value(c)
            }
            Step::E => {
                if c == b'+' || c == b'-' {
                    self.step = Step::ESign;
                    return SCAN_CONTINUE;
                }
                self.e_sign(c)
            }
            Step::ESign => self.e_sign(c),
            Step::E0 => {
                if c.is_ascii_digit() {
                    return SCAN_CONTINUE;
                }
                self.end_value(c)
            }
            Step::T => self.lit(c, b'r', Step::Tr, "in literal true (expecting 'r')"),
            Step::Tr => self.lit(c, b'u', Step::Tru, "in literal true (expecting 'u')"),
            Step::Tru => self.lit(c, b'e', Step::EndValue, "in literal true (expecting 'e')"),
            Step::F => self.lit(c, b'a', Step::Fa, "in literal false (expecting 'a')"),
            Step::Fa => self.lit(c, b'l', Step::Fal, "in literal false (expecting 'l')"),
            Step::Fal => self.lit(c, b's', Step::Fals, "in literal false (expecting 's')"),
            Step::Fals => self.lit(c, b'e', Step::EndValue, "in literal false (expecting 'e')"),
            Step::N => self.lit(c, b'u', Step::Nu, "in literal null (expecting 'u')"),
            Step::Nu => self.lit(c, b'l', Step::Nul, "in literal null (expecting 'l')"),
            Step::Nul => self.lit(c, b'l', Step::EndValue, "in literal null (expecting 'l')"),
            Step::Error => SCAN_ERROR,
        }
    }

    fn lit(&mut self, c: u8, want: u8, next: Step, msg: &str) -> u8 {
        if c == want {
            self.step = next;
            return SCAN_CONTINUE;
        }
        self.error(c, msg)
    }

    fn e_sign(&mut self, c: u8) -> u8 {
        if c.is_ascii_digit() {
            self.step = Step::E0;
            return SCAN_CONTINUE;
        }
        self.error(c, "in exponent of numeric literal")
    }

    fn state0(&mut self, c: u8) -> u8 {
        if c == b'.' {
            self.step = Step::Dot;
            return SCAN_CONTINUE;
        }
        if c == b'e' || c == b'E' {
            self.step = Step::E;
            return SCAN_CONTINUE;
        }
        self.end_value(c)
    }

    fn begin_value(&mut self, c: u8) -> u8 {
        if is_space(c) {
            return SCAN_CONTINUE;
        }
        match c {
            b'{' => {
                self.step = Step::BeginStringOrEmpty;
                self.push(c, Ps::ObjectKey)
            }
            b'[' => {
                self.step = Step::BeginValueOrEmpty;
                self.push(c, Ps::ArrayValue)
            }
            b'"' => {
                self.step = Step::InString;
                SCAN_CONTINUE
            }
            b'-' => {
                self.step = Step::Neg;
                SCAN_CONTINUE
            }
            b'0' => {
                self.step = Step::Zero;
                SCAN_CONTINUE
            }
            b't' => {
                self.step = Step::T;
                SCAN_CONTINUE
            }
            b'f' => {
                self.step = Step::F;
                SCAN_CONTINUE
            }
            b'n' => {
                self.step = Step::N;
                SCAN_CONTINUE
            }
            b'1'..=b'9' => {
                self.step = Step::One;
                SCAN_CONTINUE
            }
            _ => self.error(c, "looking for beginning of value"),
        }
    }

    fn begin_string(&mut self, c: u8) -> u8 {
        if is_space(c) {
            return SCAN_CONTINUE;
        }
        if c == b'"' {
            self.step = Step::InString;
            return SCAN_CONTINUE;
        }
        self.error(c, "looking for beginning of object key string")
    }

    fn end_value(&mut self, c: u8) -> u8 {
        let n = self.parse_state.len();
        if n == 0 {
            self.step = Step::EndTop;
            self.end_top = true;
            if !is_space(c) {
                self.error(c, "after top-level value");
            }
            return SCAN_END;
        }
        if is_space(c) {
            self.step = Step::EndValue;
            return SCAN_CONTINUE;
        }
        match self.parse_state[n - 1] {
            Ps::ObjectKey => {
                if c == b':' {
                    self.parse_state[n - 1] = Ps::ObjectValue;
                    self.step = Step::BeginValue;
                    return SCAN_CONTINUE;
                }
                self.error(c, "after object key")
            }
            Ps::ObjectValue => {
                if c == b',' {
                    self.parse_state[n - 1] = Ps::ObjectKey;
                    self.step = Step::BeginString;
                    return SCAN_CONTINUE;
                }
                if c == b'}' {
                    self.pop();
                    return SCAN_CONTINUE;
                }
                self.error(c, "after object key:value pair")
            }
            Ps::ArrayValue => {
                if c == b',' {
                    self.step = Step::BeginValue;
                    return SCAN_CONTINUE;
                }
                if c == b']' {
                    self.pop();
                    return SCAN_CONTINUE;
                }
                self.error(c, "after array element")
            }
        }
    }
}

fn check_valid(data: &[u8]) -> Result<(), String> {
    let mut s = Scanner::new();
    for &c in data {
        if s.feed(c) == SCAN_ERROR {
            return Err(s.err.unwrap_or_default());
        }
    }
    if s.eof() == SCAN_ERROR {
        return Err(s.err.unwrap_or_default());
    }
    Ok(())
}

/// `json.Unmarshal(data, &v)` with `v interface {}`.
pub fn unmarshal(data: &[u8]) -> Result<V, String> {
    check_valid(data)?;
    let mut d = Decoder {
        data,
        off: 0,
        err: None,
    };
    let v = d.value();
    if let Some(e) = d.err {
        return Err(e);
    }
    Ok(v)
}

struct Decoder<'a> {
    data: &'a [u8],
    off: usize,
    err: Option<String>,
}

impl Decoder<'_> {
    fn skip_space(&mut self) {
        while self.off < self.data.len() && is_space(self.data[self.off]) {
            self.off += 1;
        }
    }

    /// Decode one (already validated) value.
    fn value(&mut self) -> V {
        self.skip_space();
        let Some(&c) = self.data.get(self.off) else {
            return V::Nil;
        };
        match c {
            b'{' => {
                self.off += 1;
                let mut m: BTreeMap<Vec<u8>, V> = BTreeMap::new();
                loop {
                    self.skip_space();
                    if self.data.get(self.off) == Some(&b'}') {
                        self.off += 1;
                        break;
                    }
                    let key = self.string();
                    self.skip_space();
                    self.off += 1; // ':'
                    let v = self.value();
                    m.insert(key, v);
                    self.skip_space();
                    match self.data.get(self.off) {
                        Some(b',') => self.off += 1,
                        _ => {
                            self.off += 1;
                            break;
                        }
                    }
                }
                V::Map(std::sync::Arc::new(MapV::StrAny(m)))
            }
            b'[' => {
                self.off += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_space();
                    if self.data.get(self.off) == Some(&b']') {
                        self.off += 1;
                        break;
                    }
                    items.push(self.value());
                    self.skip_space();
                    match self.data.get(self.off) {
                        Some(b',') => self.off += 1,
                        _ => {
                            self.off += 1;
                            break;
                        }
                    }
                }
                V::any_slice(items)
            }
            b'"' => V::b(&self.string()),
            b't' => {
                self.off += 4;
                V::Bool(true)
            }
            b'f' => {
                self.off += 5;
                V::Bool(false)
            }
            b'n' => {
                self.off += 4;
                V::Nil
            }
            _ => {
                let start = self.off;
                while self.off < self.data.len()
                    && matches!(self.data[self.off], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    self.off += 1;
                }
                let s = String::from_utf8_lossy(&self.data[start..self.off]).into_owned();
                match crate::gofmt::parse_float(&s) {
                    crate::gofmt::FloatParse::Ok(f) => V::Float(f),
                    _ => {
                        if self.err.is_none() {
                            self.err = Some(format!(
                                "json: cannot unmarshal number {s} into Go value of type float64"
                            ));
                        }
                        V::Nil
                    }
                }
            }
        }
    }

    /// A string literal starting at `off` (validated), unquoted like Go.
    fn string(&mut self) -> Vec<u8> {
        let s = self.data;
        let mut r = self.off + 1;
        let mut out = Vec::new();
        while r < s.len() {
            let c = s[r];
            if c == b'"' {
                r += 1;
                break;
            }
            if c == b'\\' {
                r += 1;
                match s.get(r) {
                    Some(b'b') => out.push(0x08),
                    Some(b'f') => out.push(0x0c),
                    Some(b'n') => out.push(b'\n'),
                    Some(b'r') => out.push(b'\r'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'u') => {
                        let mut rr = getu4(&s[r - 1..]);
                        r += 5;
                        if (0xd800..0xe000).contains(&rr) {
                            let rr1 = getu4(&s[r..]);
                            if (0xd800..0xdc00).contains(&rr) && (0xdc00..0xe000).contains(&rr1) {
                                let dec = 0x10000 + ((rr - 0xd800) << 10) + (rr1 - 0xdc00);
                                push_rune(&mut out, dec as u32);
                                r += 6;
                                continue;
                            }
                            rr = 0xFFFD;
                        }
                        push_rune(&mut out, rr as u32);
                        continue;
                    }
                    Some(&x) => out.push(x),
                    None => {}
                }
                r += 1;
                continue;
            }
            if c < 0x80 {
                out.push(c);
                r += 1;
                continue;
            }
            let (rr, size) = decode_rune(&s[r..]);
            if rr == 0xFFFD && size == 1 {
                push_rune(&mut out, 0xFFFD);
            } else {
                out.extend_from_slice(&s[r..r + size]);
            }
            r += size;
        }
        self.off = r;
        out
    }
}

fn getu4(s: &[u8]) -> i64 {
    if s.len() < 6 || s[0] != b'\\' || s[1] != b'u' {
        return -1;
    }
    let mut r: i64 = 0;
    for &c in &s[2..6] {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return -1,
        };
        r = r * 16 + i64::from(v);
    }
    r
}

fn push_rune(out: &mut Vec<u8>, r: u32) {
    let c = char::from_u32(r).unwrap_or('\u{FFFD}');
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}
