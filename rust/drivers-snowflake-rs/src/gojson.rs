//! Go `encoding/json` behavior gosnowflake's requests and responses go through:
//! `json.Marshal` string escaping (HTML-safe), `json.Decoder.Decode` into typed structs
//! (case-insensitive field matching, `UnmarshalTypeError` texts) and
//! `strconv.FormatFloat(f, 'g', -1, 64)`.

use serde_json::{Map, Value};

use crate::errors::{Error, Result, go, unsupported};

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

/// Go `json.Marshal` of a string.
pub fn go_string(s: &str) -> String {
    let mut out = String::new();
    write_go_string(&mut out, s);
    out
}

/// `json.NewDecoder(body).Decode(&v)`: the first JSON value of `body` (trailing data is
/// not read). Syntax errors other than EOF are not reproduced.
pub fn decode_first_value(body: &[u8]) -> Result<Value> {
    let rest = body
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
    let Some(start) = rest else {
        return Err(go("EOF"));
    };
    let slice = &body[start..];
    let mut it = serde_json::Deserializer::from_slice(slice).into_iter::<Value>();
    match it.next() {
        Some(Ok(v)) => Ok(v),
        Some(Err(e)) if e.is_eof() => Err(go("unexpected EOF")),
        Some(Err(e)) => Err(unsupported(format!(
            "malformed JSON in a server response (Go's syntax error text is not reproduced): {e}"
        ))),
        None => Err(go("EOF")),
    }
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
    /// A type with its own `UnmarshalJSON`: any non-null value is not reproduced.
    Custom(&'static str),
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
        GoType::Custom(s) => s,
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

    fn unsupported(&mut self, why: String) {
        if self.first.is_none() {
            self.first = Some(unsupported(why));
        }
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
        GoType::Custom(name) => ctx.unsupported(format!(
            "a value for a field of type {name} (custom UnmarshalJSON) in a server response"
        )),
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
                if n.is_u64() && !n.is_i64() {
                    ctx.type_error(format!("number {n}"), t);
                } else if !n.is_i64() {
                    // Go prints the literal; serde_json keeps only the float value.
                    ctx.unsupported(format!(
                        "non-integer number for a {} field in a server response",
                        type_string(t)
                    ));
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
    let (start, end) = match gojsonc::decoder_first_value(body) {
        Ok(r) => r,
        Err(m) if m == gojsonc::UNSUPPORTED_SYNTAX => {
            return Err(unsupported(
                "a JSON syntax error text Go quotes with Unicode tables",
            ));
        }
        Err(m) => return Err(go(m)),
    };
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
    node_value(&node)
}

/// The value tree of a parsed node (`serde_json::Value`, keys in first-seen order).
fn node_value(n: &gojsonc::Node) -> Result<Value> {
    use gojsonc::Kind;
    Ok(match &n.kind {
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
                    None => return Err(unsupported("a number out of float64 range")),
                }
            }
        }
        Kind::String(s) => Value::String(s.clone()),
        Kind::Array(a) => Value::Array(a.iter().map(node_value).collect::<Result<_>>()?),
        Kind::Object(o) => {
            let mut m = Map::new();
            for (k, v) in o {
                m.insert(k.clone(), node_value(v)?);
            }
            Value::Object(m)
        }
    })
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
                ctx.unsupported("a number out of float64 range in an interface value".into());
            }
        }
        GoType::Raw => {}
        GoType::Custom(name) => ctx.unsupported(format!(
            "a value for a field of type {name} (custom UnmarshalJSON) in a server response"
        )),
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
                let mut seen: Vec<&str> = Vec::new();
                for (k, x) in m {
                    if seen.contains(&k.as_str()) && matches!(x.kind, Kind::Object(_)) {
                        ctx.unsupported("a duplicate key with an object value (Go merges)".into());
                    }
                    seen.push(k.as_str());
                    ctx.path.push(pointer_token(k));
                    check_node(x, e, ctx);
                    ctx.path.pop();
                }
            }
            _ => ctx.type_error(node_kind(n).to_string(), t),
        },
        GoType::Struct(def) => match &n.kind {
            Kind::Object(m) => {
                let mut seen: Vec<&str> = Vec::new();
                for (k, x) in m {
                    if let Some((fname, ft)) = find_field(def, k) {
                        if seen.contains(fname) && matches!(x.kind, Kind::Object(_)) {
                            ctx.unsupported(
                                "a duplicate key with an object value (Go merges)".into(),
                            );
                        }
                        seen.push(*fname);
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
