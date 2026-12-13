//! Go `encoding/json` behavior gosnowflake's requests and responses go through:
//! `json.Marshal` string escaping (HTML-safe), `json.Decoder.Decode` into typed structs
//! (case-insensitive field matching, `UnmarshalTypeError` texts) and
//! `strconv.FormatFloat(f, 'g', -1, 64)`.

use serde_json::{Map, Value};

use crate::errors::{Error, Result, go};

/// A writer producing exactly what `json.Marshal` writes.
pub struct JsonWriter {
    out: String,
    first: Vec<bool>,
    pending_value: bool,
}

impl Default for JsonWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonWriter {
    pub fn new() -> Self {
        JsonWriter {
            out: String::new(),
            first: Vec::new(),
            pending_value: false,
        }
    }

    fn sep(&mut self) {
        if let Some(f) = self.first.last_mut() {
            if *f {
                *f = false;
            } else {
                self.out.push(',');
            }
        }
    }

    pub fn begin_object(&mut self) {
        self.out.push('{');
        self.first.push(true);
    }

    pub fn end_object(&mut self) {
        self.first.pop();
        self.out.push('}');
    }

    pub fn begin_array(&mut self) {
        self.out.push('[');
        self.first.push(true);
    }

    pub fn end_array(&mut self) {
        self.first.pop();
        self.out.push(']');
    }

    /// An object key (followed by exactly one value).
    pub fn key(&mut self, k: &str) {
        self.sep();
        write_go_string(&mut self.out, k);
        self.out.push(':');
        // The value that follows must not write a separator.
        self.pending_value = true;
    }

    fn value_prefix(&mut self) {
        if self.pending_value {
            self.pending_value = false;
        } else {
            self.sep();
        }
    }

    pub fn string(&mut self, s: &str) {
        self.value_prefix();
        write_go_string(&mut self.out, s);
    }

    /// A Go string of bytes that may not be UTF-8 (`json.Marshal` writes `\ufffd` for each
    /// invalid byte).
    pub fn string_bytes(&mut self, b: &[u8]) {
        self.value_prefix();
        write_go_bytes_string(&mut self.out, b);
    }

    /// A Go string carried with ADR-018 escapes (bytes read from a file or the network):
    /// its bytes as `json.Marshal` writes them.
    pub fn string_go(&mut self, s: &str) {
        if schema_rs::gostr::has_escapes(s) {
            self.string_bytes(&schema_rs::gostr::unescape(s));
        } else {
            self.string(s);
        }
    }

    pub fn raw(&mut self, s: &str) {
        self.value_prefix();
        self.out.push_str(s);
    }

    pub fn bool(&mut self, b: bool) {
        self.raw(if b { "true" } else { "false" });
    }

    /// Start a nested object/array as a value.
    pub fn begin_object_value(&mut self) {
        self.value_prefix();
        self.begin_object();
    }

    pub fn begin_array_value(&mut self) {
        self.value_prefix();
        self.begin_array();
    }

    pub fn finish(self) -> String {
        self.out
    }
}

/// Go's `encodeState.string` with `escapeHTML` true.
pub fn write_go_string(out: &mut String, s: &str) {
    // A Go string carried with `gostr` escapes (DSN parts, file contents holding bytes that
    // are not UTF-8; one escape per byte): its bytes as `json.Marshal` writes them.
    if schema_rs::gostr::has_escapes(s) {
        write_go_bytes_string(out, &schema_rs::gostr::unescape(s));
        return;
    }
    write_go_text(out, s);
}

/// [`write_go_string`] of text taken as it is.
fn write_go_text(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{0}'..='\u{1f}' => {
                let b = c as u32 as u8;
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0xf) as usize] as char);
            }
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
    out.push('"');
}

/// Go's `encodeState.string` of bytes that may not be UTF-8: each invalid byte is the
/// escape `\ufffd`.
pub fn write_go_bytes_string(out: &mut String, b: &[u8]) {
    if let Ok(s) = std::str::from_utf8(b) {
        write_go_text(out, s);
        return;
    }
    out.push('"');
    let mut i = 0;
    while i < b.len() {
        let (c, n) = gojsonc::decode_rune(&b[i..]);
        if c == '\u{fffd}' && n == 1 {
            out.push_str("\\ufffd");
        } else {
            let mut one = String::new();
            write_go_text(&mut one, c.encode_utf8(&mut [0u8; 4]));
            out.push_str(&one[1..one.len() - 1]);
        }
        i += n.max(1);
    }
    out.push('"');
}

/// Go `json.Marshal` of a string.
pub fn go_string(s: &str) -> String {
    let mut out = String::new();
    write_go_string(&mut out, s);
    out
}

/// Go types of the response structs gosnowflake decodes into.
#[derive(Debug)]
pub enum GoType {
    Str,
    Bool,
    /// A signed integer kind with its Go type name (`int`, `int64`, `time.Duration`).
    Int(&'static str),
    /// `float64`.
    Float,
    /// `any` / `interface{}`.
    Any,
    /// `json.RawMessage`.
    Raw,
    /// A pointer; errors report the element type.
    Ptr(&'static GoType),
    /// A slice with its Go type string.
    Slice(&'static GoType, &'static str),
    /// `map[string]T` with its Go type string.
    Map(&'static GoType, &'static str),
    Struct(&'static StructDef),
    /// `encryptionWrapper`'s `UnmarshalJSON`: the value decodes into the first type when it
    /// can, else into the second (whose errors are reported), named by the type string.
    Either(&'static GoType, &'static GoType, &'static str),
}

#[derive(Debug)]
pub struct StructDef {
    /// `reflect.Type.Name()`.
    pub name: &'static str,
    /// `reflect.Type.String()`.
    pub type_string: &'static str,
    /// (json name, type) in declaration order.
    pub fields: &'static [(&'static str, GoType)],
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn type_string(t: &GoType) -> &'static str {
    match t {
        GoType::Str => "string",
        GoType::Bool => "bool",
        GoType::Int(n) => n,
        GoType::Float => "float64",
        GoType::Any => "interface {}",
        GoType::Raw => "json.RawMessage",
        GoType::Ptr(e) => type_string(e),
        GoType::Slice(_, s) | GoType::Map(_, s) => s,
        GoType::Struct(d) => d.type_string,
        GoType::Either(_, _, s) => s,
    }
}

/// Decoding state: Go 1.27's `encoding/json` (backed by json/v2) reports the root type's
/// name and the JSON Pointer of the failing value (as `a.b.0.c`).
struct Ctx {
    root: &'static str,
    path: Vec<String>,
    first: Option<Error>,
}

fn pointer_token(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

impl Ctx {
    fn type_error(&mut self, value: String, t: &GoType) {
        if self.first.is_some() {
            return;
        }
        let ts = type_string(t);
        let msg = if self.path.is_empty() {
            format!("json: cannot unmarshal {value} into Go value of type {ts}")
        } else {
            let field = self.path.join(".");
            let last = self.path.last().map(String::as_str).unwrap_or("");
            let into = if !last.is_empty() && last.bytes().all(|c| c.is_ascii_digit()) {
                ""
            } else {
                "Go struct field "
            };
            format!(
                "json: cannot unmarshal {value} into {into}{}.{field} of type {ts}",
                self.root
            )
        };
        self.first = Some(go(msg));
    }
}

/// Go's `foldName` comparison for ASCII keys (non-ASCII keys are compared exactly).
fn fold_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Look up the field a JSON key decodes into (exact name first, then case-insensitive).
pub fn find_field<'d>(def: &'d StructDef, key: &str) -> Option<&'d (&'static str, GoType)> {
    def.fields
        .iter()
        .find(|(n, _)| *n == key)
        .or_else(|| def.fields.iter().find(|(n, _)| fold_eq(n, key)))
}

fn check(v: &Value, t: &GoType, ctx: &mut Ctx) {
    if v.is_null() {
        return;
    }
    match t {
        GoType::Any | GoType::Raw => {}
        GoType::Either(a, b, _) => {
            let mut probe = Ctx {
                root: ctx.root,
                path: ctx.path.clone(),
                first: None,
            };
            check(v, a, &mut probe);
            if probe.first.is_some() {
                check(v, b, ctx);
            }
        }
        GoType::Ptr(e) => check(v, e, ctx),
        GoType::Str => {
            if !v.is_string() {
                ctx.type_error(kind(v).to_string(), t);
            }
        }
        GoType::Bool => {
            if !v.is_boolean() {
                ctx.type_error(kind(v).to_string(), t);
            }
        }
        GoType::Int(_) => match v {
            Value::Number(n) => {
                if !n.is_i64() {
                    // Values decoded by this crate keep integers exact; a fraction prints
                    // as Go's shortest form of the float (`1.5`).
                    let lit = match n.as_f64() {
                        Some(f) if !n.is_u64() => format_float_g(f),
                        _ => n.to_string(),
                    };
                    ctx.type_error(format!("number {lit}"), t);
                }
            }
            _ => ctx.type_error(kind(v).to_string(), t),
        },
        GoType::Float => match v {
            Value::Number(_) => {}
            _ => ctx.type_error(kind(v).to_string(), t),
        },
        GoType::Slice(e, _) => match v {
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    ctx.path.push(i.to_string());
                    check(x, e, ctx);
                    ctx.path.pop();
                }
            }
            _ => ctx.type_error(kind(v).to_string(), t),
        },
        GoType::Map(e, _) => match v {
            Value::Object(m) => {
                for (k, x) in m {
                    ctx.path.push(pointer_token(k));
                    check(x, e, ctx);
                    ctx.path.pop();
                }
            }
            _ => ctx.type_error(kind(v).to_string(), t),
        },
        GoType::Struct(def) => match v {
            Value::Object(m) => {
                for (k, x) in m {
                    if let Some((_, ft)) = find_field(def, k) {
                        ctx.path.push(pointer_token(k));
                        check(x, ft, ctx);
                        ctx.path.pop();
                    }
                }
            }
            _ => ctx.type_error(kind(v).to_string(), t),
        },
    }
}

/// The error `json.Decoder.Decode` returns for `v` decoded into `t` (`Ok` when none).
pub fn check_type(v: &Value, t: &'static GoType) -> Result<()> {
    let root = match t {
        GoType::Struct(d) => d.name,
        _ => "",
    };
    let mut ctx = Ctx {
        root,
        path: Vec::new(),
        first: None,
    };
    check(v, t, &mut ctx);
    match ctx.first {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// `json.NewDecoder(body).Decode(&v)` with `v` of Go type `t`, on Go 1.27's decoder: the
/// first value's syntax errors with Go's texts (`crates/gojson`), type errors in document
/// order (duplicate keys included, number literals as written), and the decoded value
/// (invalid UTF-8 as U+FFFD, later duplicate keys winning).
pub fn decode_typed(body: &[u8], t: &'static GoType) -> Result<Value> {
    let (start, end) = gojsonc::decoder_first_value(body).map_err(go)?;
    let node = gojsonc::parse_valid(body.get(start..end).unwrap_or_default());
    let root = match t {
        GoType::Struct(d) => d.name,
        _ => "",
    };
    let mut ctx = Ctx {
        root,
        path: Vec::new(),
        first: None,
    };
    check_node(&node, t, &mut ctx);
    if let Some(e) = ctx.first {
        return Err(e);
    }
    Ok(typed_value(&node, t))
}

/// `json.Unmarshal(body, &v)` with `v` of Go type `t`: the whole input must be one value
/// (Go's syntax error texts), then the type errors and the decoded value as
/// [`decode_typed`].
pub fn unmarshal_typed(body: &[u8], t: &'static GoType) -> Result<Value> {
    let node = gojsonc::parse(body).map_err(go)?;
    let root = match t {
        GoType::Struct(d) => d.name,
        _ => "",
    };
    let mut ctx = Ctx {
        root,
        path: Vec::new(),
        first: None,
    };
    check_node(&node, t, &mut ctx);
    if let Some(e) = ctx.first {
        return Err(e);
    }
    Ok(typed_value(&node, t))
}

/// `json.Unmarshal(body, &v)` with `v` of type `map[string]any` / `any`: the value tree
/// (later duplicate keys replace earlier ones), or Go's syntax error.
pub fn unmarshal_any(body: &[u8]) -> Result<Value> {
    let node = gojsonc::parse(body).map_err(go)?;
    Ok(node_value(&node))
}

/// The raw JSON text of a node (`json.RawMessage`): number literals as written, strings
/// re-escaped.
fn raw_text(n: &gojsonc::Node, out: &mut String) {
    use gojsonc::Kind;
    match &n.kind {
        Kind::Null => out.push_str("null"),
        Kind::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Kind::Number(l) => out.push_str(l),
        Kind::String(s) => write_go_string(out, s),
        Kind::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                raw_text(x, out);
            }
            out.push(']');
        }
        Kind::Object(o) => {
            out.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_go_string(out, k);
                out.push(':');
                raw_text(x, out);
            }
            out.push('}');
        }
    }
}

/// The value Go decodes a node into for type `t`: duplicate keys of a struct or map merge
/// into the value decoded so far (Go decodes into the existing struct, pointer target or
/// map), other values are replaced; `json.RawMessage` keeps the raw text (a string).
fn typed_value(n: &gojsonc::Node, t: &GoType) -> Value {
    use gojsonc::Kind;
    match (t, &n.kind) {
        (GoType::Raw, _) => {
            let mut s = String::new();
            raw_text(n, &mut s);
            Value::String(s)
        }
        (_, Kind::Null) => Value::Null,
        (GoType::Ptr(e), _) => typed_value(n, e),
        (GoType::Struct(def), Kind::Object(o)) => {
            let mut m = Map::new();
            for (k, x) in o {
                let Some((fname, ft)) = find_field(def, k) else {
                    continue;
                };
                let v = typed_value(x, ft);
                let key = (*fname).to_string();
                match (m.get_mut(&key), v) {
                    (Some(old @ Value::Object(_)), Value::Object(new))
                        if matches!(strip_ptr(ft), GoType::Struct(_) | GoType::Map(..)) =>
                    {
                        merge(old, new);
                    }
                    (_, v) => {
                        m.insert(key, v);
                    }
                }
            }
            Value::Object(m)
        }
        (GoType::Map(e, _), Kind::Object(o)) => {
            let mut m = Map::new();
            for (k, x) in o {
                m.insert(k.clone(), typed_value(x, e));
            }
            Value::Object(m)
        }
        (GoType::Slice(e, _), Kind::Array(a)) => {
            Value::Array(a.iter().map(|x| typed_value(x, e)).collect())
        }
        _ => node_value(n),
    }
}

fn strip_ptr(t: &GoType) -> &GoType {
    match t {
        GoType::Ptr(e) => strip_ptr(e),
        _ => t,
    }
}

/// Merges a later object into an earlier one (keys of `new` replace those of `old`).
fn merge(old: &mut Value, new: Map<String, Value>) {
    if let Value::Object(o) = old {
        for (k, v) in new {
            o.insert(k, v);
        }
    }
}

/// The value tree of a parsed node (`serde_json::Value`, keys in first-seen order).
fn node_value(n: &gojsonc::Node) -> Value {
    use gojsonc::Kind;
    match &n.kind {
        Kind::Null => Value::Null,
        Kind::Bool(b) => Value::Bool(*b),
        Kind::Number(lit) => {
            if let Ok(i) = lit.parse::<i64>() {
                Value::from(i)
            } else if let Ok(u) = lit.parse::<u64>() {
                Value::from(u)
            } else {
                match lit
                    .parse::<f64>()
                    .ok()
                    .and_then(serde_json::Number::from_f64)
                {
                    Some(f) => Value::Number(f),
                    // Out of float64 range: reported as a type error before.
                    None => Value::Null,
                }
            }
        }
        Kind::String(s) => Value::String(s.clone()),
        Kind::Array(a) => Value::Array(a.iter().map(node_value).collect()),
        Kind::Object(o) => {
            let mut m = Map::new();
            for (k, v) in o {
                m.insert(k.clone(), node_value(v));
            }
            Value::Object(m)
        }
    }
}

fn node_kind(n: &gojsonc::Node) -> &'static str {
    n.value_name()
}

/// [`check`] over a parsed node: document order, duplicate keys, number literals.
fn check_node(n: &gojsonc::Node, t: &GoType, ctx: &mut Ctx) {
    use gojsonc::Kind;
    if matches!(n.kind, Kind::Null) {
        return;
    }
    match t {
        GoType::Any => {
            fn finite(n: &gojsonc::Node) -> bool {
                match &n.kind {
                    Kind::Number(l) => l.parse::<f64>().is_ok_and(f64::is_finite),
                    Kind::Array(a) => a.iter().all(finite),
                    Kind::Object(o) => o.iter().all(|(_, v)| finite(v)),
                    _ => true,
                }
            }
            if !finite(n) {
                // Go reports the first such literal at the interface's own path.
                fn first_bad(n: &gojsonc::Node) -> Option<&str> {
                    match &n.kind {
                        Kind::Number(l) if !l.parse::<f64>().is_ok_and(f64::is_finite) => Some(l),
                        Kind::Array(a) => a.iter().find_map(first_bad),
                        Kind::Object(o) => o.iter().find_map(|(_, v)| first_bad(v)),
                        _ => None,
                    }
                }
                if let Some(l) = first_bad(n) {
                    ctx.type_error(format!("number {l}"), &GoType::Float);
                }
            }
        }
        GoType::Raw => {}
        GoType::Either(a, b, _) => {
            let mut probe = Ctx {
                root: ctx.root,
                path: ctx.path.clone(),
                first: None,
            };
            check_node(n, a, &mut probe);
            if probe.first.is_some() {
                check_node(n, b, ctx);
            }
        }
        GoType::Ptr(e) => check_node(n, e, ctx),
        GoType::Str => {
            if !matches!(n.kind, Kind::String(_)) {
                ctx.type_error(node_kind(n).to_string(), t);
            }
        }
        GoType::Bool => {
            if !matches!(n.kind, Kind::Bool(_)) {
                ctx.type_error(node_kind(n).to_string(), t);
            }
        }
        GoType::Int(_) => match &n.kind {
            // strconv.ParseInt(literal, 10, 64): fractions, exponents and overflow fail.
            Kind::Number(lit) => {
                if lit.parse::<i64>().is_err() {
                    ctx.type_error(format!("number {lit}"), t);
                }
            }
            _ => ctx.type_error(node_kind(n).to_string(), t),
        },
        GoType::Float => match &n.kind {
            Kind::Number(lit) => {
                if !lit.parse::<f64>().is_ok_and(f64::is_finite) {
                    ctx.type_error(format!("number {lit}"), t);
                }
            }
            _ => ctx.type_error(node_kind(n).to_string(), t),
        },
        GoType::Slice(e, _) => match &n.kind {
            Kind::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    ctx.path.push(i.to_string());
                    check_node(x, e, ctx);
                    ctx.path.pop();
                }
            }
            _ => ctx.type_error(node_kind(n).to_string(), t),
        },
        GoType::Map(e, _) => match &n.kind {
            Kind::Object(m) => {
                for (k, x) in m {
                    ctx.path.push(pointer_token(k));
                    check_node(x, e, ctx);
                    ctx.path.pop();
                }
            }
            _ => ctx.type_error(node_kind(n).to_string(), t),
        },
        GoType::Struct(def) => match &n.kind {
            Kind::Object(m) => {
                for (k, x) in m {
                    if let Some((_, ft)) = find_field(def, k) {
                        ctx.path.push(pointer_token(k));
                        check_node(x, ft, ctx);
                        ctx.path.pop();
                    }
                }
            }
            _ => ctx.type_error(node_kind(n).to_string(), t),
        },
    }
}

/// A field of a decoded struct (Go field-matching rules; the last matching key wins).
pub fn field<'v>(obj: &'v Value, def: &StructDef, name: &str) -> Option<&'v Value> {
    let m: &Map<String, Value> = obj.as_object()?;
    let mut found = None;
    for (k, v) in m {
        if let Some((n, _)) = find_field(def, k)
            && *n == name
            && !v.is_null()
        {
            found = Some(v);
        }
    }
    found
}

pub fn field_str(obj: &Value, def: &StructDef, name: &str) -> String {
    field(obj, def, name)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

pub fn field_bool(obj: &Value, def: &StructDef, name: &str) -> bool {
    field(obj, def, name)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub fn field_i64(obj: &Value, def: &StructDef, name: &str) -> i64 {
    field(obj, def, name).and_then(Value::as_i64).unwrap_or(0)
}

/// `strconv.FormatFloat(f, 'g', -1, 64)`.
pub fn format_float_g(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    // Rust's `{:e}` gives the shortest round-trip digits: "d.ddde<exp>".
    let s = format!("{f:e}");
    let (mant, exp) = s.split_once('e').unwrap_or((&s, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let neg = mant.starts_with('-');
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    if !(-4..6).contains(&exp) {
        // %e form with the shortest digits.
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exp.unsigned_abs()));
        return out;
    }
    // %f form: the decimal point dp = exp + 1.
    let dp = exp + 1;
    if dp <= 0 {
        out.push_str("0.");
        for _ in 0..(-dp) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        let dp = dp as usize;
        if digits.len() <= dp {
            out.push_str(&digits);
            for _ in digits.len()..dp {
                out.push('0');
            }
        } else {
            out.push_str(&digits[..dp]);
            out.push('.');
            out.push_str(&digits[dp..]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    /// Integration pass: a DSN part decoded to bytes that are not UTF-8 (`gostr` escapes)
    /// is written as `json.Marshal` writes Go's bytes (`\ufffd` per invalid byte).
    #[test]
    fn go_string_of_escapes() {
        assert_eq!(go_string("u\u{10FFFF}<"), r#""u\ufffd\u003c""#);
        assert_eq!(go_string("plain"), r#""plain""#);
    }

    use super::*;

    #[test]
    fn strings() {
        assert_eq!(
            go_string("a<b>&\"\\\n\u{1}\u{2028}é"),
            "\"a\\u003cb\\u003e\\u0026\\\"\\\\\\n\\u0001\\u2028é\""
        );
    }

    #[test]
    fn floats() {
        for (f, s) in [
            (3600.0, "3600"),
            (65280.0, "65280"),
            (1e6, "1e+06"),
            (123456.0, "123456"),
            (1234567.0, "1.234567e+06"),
            (0.5, "0.5"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (-2.5, "-2.5"),
            (1e21, "1e+21"),
        ] {
            assert_eq!(format_float_g(f), s);
        }
    }

    #[test]
    fn writer() {
        let mut w = JsonWriter::new();
        w.begin_object();
        w.key("a");
        w.string("x");
        w.key("b");
        w.begin_object_value();
        w.end_object();
        w.key("c");
        w.begin_array_value();
        w.string("1");
        w.bool(true);
        w.end_array();
        w.end_object();
        assert_eq!(w.finish(), r#"{"a":"x","b":{},"c":["1",true]}"#);
    }
}
