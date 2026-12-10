//! `json.Unmarshal` of Go 1.27 (`encoding/json` v1 API implemented on json/v2, GOEXPERIMENT
//! jsonv2 on by default) into the BigQuery REST types of `google.golang.org/api/bigquery/v2`
//! (described by the generated [`crate::gotypes`] table), with Go's error texts, and the
//! `json.Encoder` (`SetIndent("", "  ")`) of the `interface{}` values `googleapi.Error`
//! prints.
//!
//! Syntax errors come from `gcpauth::gojson` (the same Go version's scanner texts). Decoding
//! keeps v1's legacy semantics, all checked against Go: case-insensitive member matching
//! (ASCII plus `ſ`/`K`), later duplicates merge into earlier values (structs field by field,
//! slices element by element and truncated, maps key by key with fresh elements), `null`
//! leaves scalars and structs alone and clears pointers, slices, maps and interfaces, the
//! first type error is reported after decoding the rest, `,string` integers (with the
//! string `"null"` meaning null).

use gcpauth::gojson::{Kind as JKind, Node, UNSUPPORTED_SYNTAX};

/// A Go type of the response structs.
pub(crate) struct TypeDef {
    /// `reflect.Type.String()`.
    pub string: &'static str,
    /// `*T` implements `json.Unmarshaler` (gensupport float handling).
    pub unmarshaler: bool,
    pub kind: Kind,
}

pub(crate) enum Kind {
    Bool,
    Str,
    Int64,
    Uint64,
    Int,
    Float64,
    Interface,
    Ptr(usize),
    Slice(usize),
    Map(usize),
    Struct(&'static [Field]),
}

pub(crate) struct Field {
    pub json: &'static str,
    pub ty: usize,
    /// The `,string` tag option.
    pub quoted: bool,
}

/// A decoded `interface{}` value.
#[derive(Debug, Clone, PartialEq)]
pub enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    /// Keys unique (a later duplicate replaced the earlier value).
    Obj(Vec<(String, JVal)>),
}

/// A decoded Go value. `Zero` is the zero value of any type (nil pointer/slice/map).
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Zero,
    Bool(bool),
    Str(String),
    Int(i64),
    Uint(u64),
    F64(f64),
    Ptr(Box<Val>),
    Slice(Vec<Val>),
    Map(Vec<(String, Val)>),
    Struct(Vec<Val>),
    Iface(JVal),
}

impl Val {
    /// Field `name` of a struct value (or of the struct a pointer points to).
    pub fn field(&self, ty: usize, name: &str) -> &Val {
        let (v, ty) = self.deref(ty);
        if let (
            Val::Struct(vals),
            Some(TypeDef {
                kind: Kind::Struct(fs),
                ..
            }),
        ) = (v, crate::gotypes::TYPES.get(ty))
            && let Some(i) = fs.iter().position(|f| f.json == name)
            && let Some(x) = vals.get(i)
        {
            return x;
        }
        &Val::Zero
    }

    /// The type index of field `name` of struct type `ty` (after pointers).
    pub fn field_ty(ty: usize, name: &str) -> usize {
        let ty = deref_ty(ty);
        if let Some(TypeDef {
            kind: Kind::Struct(fs),
            ..
        }) = crate::gotypes::TYPES.get(ty)
            && let Some(f) = fs.iter().find(|f| f.json == name)
        {
            return f.ty;
        }
        usize::MAX
    }

    fn deref(&self, ty: usize) -> (&Val, usize) {
        let mut v = self;
        let mut ty = ty;
        while let Some(TypeDef {
            kind: Kind::Ptr(e), ..
        }) = crate::gotypes::TYPES.get(ty)
        {
            match v {
                Val::Ptr(b) => v = b,
                _ => return (&Val::Zero, *e),
            }
            ty = *e;
        }
        (v, ty)
    }

    pub fn is_nil(&self) -> bool {
        matches!(self, Val::Zero)
    }

    pub fn str(&self) -> &str {
        match self {
            Val::Str(s) => s,
            Val::Ptr(b) => b.str(),
            _ => "",
        }
    }

    /// Elements of a slice (none for nil).
    pub fn items(&self) -> &[Val] {
        match self {
            Val::Slice(v) => v,
            _ => &[],
        }
    }

    /// Entries of a `map[string]string` (Go iterates maps in random order; callers sort).
    pub fn entries(&self) -> Vec<(String, String)> {
        match self {
            Val::Map(m) => m
                .iter()
                .map(|(k, v)| (k.clone(), v.str().to_string()))
                .collect(),
            _ => Vec::new(),
        }
    }
}

fn deref_ty(mut ty: usize) -> usize {
    while let Some(TypeDef {
        kind: Kind::Ptr(e), ..
    }) = crate::gotypes::TYPES.get(ty)
    {
        ty = *e;
    }
    ty
}

/// The result of `json.Unmarshal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Go's error text.
    Go(String),
    /// Behavior not reproduced.
    Unsupported(String),
}

struct Ctx {
    saved: Option<DecodeError>,
    /// Inside a type with a custom `UnmarshalJSON` (gensupport float fields).
    custom: usize,
}

impl Ctx {
    fn save(&mut self, e: DecodeError) {
        if self.saved.is_none() {
            self.saved = Some(e);
        }
    }

    /// An error returned by a custom `UnmarshalJSON` (gensupport floats). Reproduced only when
    /// no other error was recorded: how json/v2's legacy mode orders it against saved type
    /// errors is not reproduced.
    fn custom_error(&mut self, e: DecodeError) {
        self.saved = Some(match self.saved.take() {
            None => e,
            Some(_) => DecodeError::Unsupported(
                "a gensupport float error after another decoding error (error precedence)".into(),
            ),
        });
    }

    fn type_error(&mut self, path: &[String], value: &str, type_string: &str) {
        if self.custom > 0 {
            self.save(DecodeError::Unsupported(
                "a type error inside a value with a custom UnmarshalJSON (gensupport floats)"
                    .into(),
            ));
            return;
        }
        let msg = if path.is_empty() {
            format!("json: cannot unmarshal {value} into Go value of type {type_string}")
        } else {
            let field: Vec<String> = path.iter().map(|p| pointer_escape(p)).collect();
            let last = path.last().map(String::as_str).unwrap_or("");
            let into = if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
                ""
            } else {
                "Go struct field "
            };
            format!(
                "json: cannot unmarshal {value} into {into}.{} of type {type_string}",
                field.join(".")
            )
        };
        self.save(DecodeError::Go(msg));
    }
}

/// JSON Pointer token escaping (RFC 6901), as Go's error paths show member names.
fn pointer_escape(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

fn value_name(n: &Node) -> &'static str {
    match n.kind {
        JKind::Null => "null",
        JKind::Bool(_) => "bool",
        JKind::Number(_) => "number",
        JKind::String(_) => "string",
        JKind::Array(_) => "array",
        JKind::Object(_) => "object",
    }
}

/// Go's `foldName` for member matching (ASCII upper-casing plus the two non-ASCII runes whose
/// case orbit contains an ASCII letter).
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

/// `strconv.ParseInt(s, 10, 64)`.
fn parse_int(s: &str) -> Option<i64> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..)?),
        Some(b'+') => (false, s.get(1..)?),
        _ => (false, s),
    };
    let u = parse_uint(digits)?;
    if neg {
        if u <= 1u64 << 63 {
            Some(
                (u as i128)
                    .checked_neg()
                    .and_then(|v| i64::try_from(v).ok())?,
            )
        } else {
            None
        }
    } else {
        i64::try_from(u).ok()
    }
}

/// `strconv.ParseUint(s, 10, 64)`.
fn parse_uint(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: u64 = 0;
    for b in s.bytes() {
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(v)
}

/// A JSON number literal as a Go integer of the field's kind (an unquoted literal with a
/// fraction or exponent does not fit).
fn int_from_literal(kind: &Kind, lit: &str) -> Option<Val> {
    match kind {
        Kind::Int64 | Kind::Int => parse_int(lit).map(Val::Int),
        Kind::Uint64 => parse_uint(lit).map(Val::Uint),
        _ => None,
    }
}

fn int_from_quoted(kind: &Kind, s: &str) -> Option<Val> {
    int_from_literal(kind, s)
}

/// Go `strconv.ParseFloat(s, 64)` for a JSON number literal (Err: out of range).
fn parse_f64(lit: &str) -> Option<f64> {
    let f: f64 = lit.parse().ok()?;
    if f.is_finite() { Some(f) } else { None }
}

fn jval(ctx: &mut Ctx, n: &Node) -> JVal {
    match &n.kind {
        JKind::Null => JVal::Null,
        JKind::Bool(b) => JVal::Bool(*b),
        JKind::Number(lit) => match parse_f64(lit) {
            Some(f) => JVal::Num(f),
            None => {
                ctx.save(DecodeError::Go(format!(
                    "json: cannot unmarshal number {lit} into Go value of type float64"
                )));
                JVal::Null
            }
        },
        JKind::String(s) => JVal::Str(s.clone()),
        JKind::Array(items) => JVal::Arr(items.iter().map(|i| jval(ctx, i)).collect()),
        JKind::Object(members) => {
            let mut out: Vec<(String, JVal)> = Vec::new();
            for (k, v) in members {
                let x = jval(ctx, v);
                if let Some(e) = out.iter_mut().find(|(kk, _)| kk == k) {
                    e.1 = x;
                } else {
                    out.push((k.clone(), x));
                }
            }
            JVal::Obj(out)
        }
    }
}

fn decode(ctx: &mut Ctx, n: &Node, ty: usize, quoted: bool, cur: &mut Val, path: &mut Vec<String>) {
    let Some(td) = crate::gotypes::TYPES.get(ty) else {
        ctx.save(DecodeError::Unsupported("unknown Go type index".into()));
        return;
    };
    match &td.kind {
        Kind::Ptr(elem) => {
            if matches!(n.kind, JKind::Null) {
                *cur = Val::Zero;
                return;
            }
            if quoted
                && let JKind::String(s) = &n.kind
                && s == "null"
            {
                // `,string` with the string "null": nothing is stored.
                return;
            }
            let mut inner = match std::mem::replace(cur, Val::Zero) {
                Val::Ptr(b) => *b,
                _ => Val::Zero,
            };
            let custom = crate::gotypes::TYPES
                .get(*elem)
                .is_some_and(|t| t.unmarshaler && matches!(t.kind, Kind::Struct(_)));
            if custom {
                ctx.custom += 1;
            }
            decode(ctx, n, *elem, quoted, &mut inner, path);
            if custom {
                ctx.custom -= 1;
            }
            *cur = Val::Ptr(Box::new(inner));
        }
        Kind::Bool => match &n.kind {
            JKind::Null => {}
            JKind::Bool(b) => *cur = Val::Bool(*b),
            _ => ctx.type_error(path, value_name(n), td.string),
        },
        Kind::Str => match &n.kind {
            JKind::Null => {}
            JKind::String(s) => *cur = Val::Str(s.clone()),
            _ => ctx.type_error(path, value_name(n), td.string),
        },
        Kind::Int64 | Kind::Uint64 | Kind::Int => {
            if quoted {
                match &n.kind {
                    JKind::Null => {}
                    JKind::String(s) if s == "null" => {}
                    JKind::String(s) => match int_from_quoted(&td.kind, s) {
                        Some(v) => *cur = v,
                        None => ctx.type_error(path, &format!("number {s}"), td.string),
                    },
                    _ => ctx.type_error(path, value_name(n), td.string),
                }
            } else {
                match &n.kind {
                    JKind::Null => {}
                    JKind::Number(lit) => match int_from_literal(&td.kind, lit) {
                        Some(v) => *cur = v,
                        None => ctx.type_error(path, &format!("number {lit}"), td.string),
                    },
                    _ => ctx.type_error(path, value_name(n), td.string),
                }
            }
        }
        Kind::Float64 => {
            if ctx.custom == 0 {
                ctx.save(DecodeError::Unsupported(
                    "a float64 field outside gensupport's custom decoding".into(),
                ));
                return;
            }
            // gensupport.JSONFloat64: a number, or "NaN" / "Infinity" / "-Infinity".
            match &n.kind {
                JKind::Null => {}
                JKind::Number(lit) => match parse_f64(lit) {
                    Some(f) => *cur = Val::F64(f),
                    None => ctx.custom_error(DecodeError::Go(
                        "google.golang.org/api/internal: data not float or string".into(),
                    )),
                },
                JKind::String(s) if s == "NaN" => *cur = Val::F64(f64::NAN),
                JKind::String(s) if s == "Infinity" => *cur = Val::F64(f64::INFINITY),
                JKind::String(s) if s == "-Infinity" => *cur = Val::F64(f64::NEG_INFINITY),
                JKind::String(s) => ctx.custom_error(match gohttp::url::goquote::go_quote(s) {
                    Ok(q) => DecodeError::Go(format!(
                        "google.golang.org/api/internal: bad float string {q}"
                    )),
                    Err(_) => DecodeError::Unsupported(
                        "%q of a string Go quotes with Unicode tables".into(),
                    ),
                }),
                _ => ctx.custom_error(DecodeError::Go(
                    "google.golang.org/api/internal: data not float or string".into(),
                )),
            }
        }
        Kind::Interface => {
            *cur = Val::Iface(jval(ctx, n));
        }
        Kind::Slice(elem) => match &n.kind {
            JKind::Null => *cur = Val::Zero,
            JKind::Array(items) => {
                let mut old = match std::mem::replace(cur, Val::Zero) {
                    Val::Slice(v) => v,
                    _ => Vec::new(),
                };
                let mut out = Vec::with_capacity(items.len());
                for (i, it) in items.iter().enumerate() {
                    // Elements of the existing backing array are decoded into in place.
                    let mut v = old
                        .get_mut(i)
                        .map(|x| std::mem::replace(x, Val::Zero))
                        .unwrap_or(Val::Zero);
                    path.push(i.to_string());
                    decode(ctx, it, *elem, false, &mut v, path);
                    path.pop();
                    out.push(v);
                }
                *cur = Val::Slice(out);
            }
            _ => ctx.type_error(path, value_name(n), td.string),
        },
        Kind::Map(elem) => match &n.kind {
            JKind::Null => *cur = Val::Zero,
            JKind::Object(members) => {
                let mut m = match std::mem::replace(cur, Val::Zero) {
                    Val::Map(m) => m,
                    _ => Vec::new(),
                };
                for (k, v) in members {
                    let mut x = Val::Zero;
                    path.push(k.clone());
                    decode(ctx, v, *elem, false, &mut x, path);
                    path.pop();
                    if let Some(e) = m.iter_mut().find(|(kk, _)| kk == k) {
                        e.1 = x;
                    } else {
                        m.push((k.clone(), x));
                    }
                }
                *cur = Val::Map(m);
            }
            _ => ctx.type_error(path, value_name(n), td.string),
        },
        Kind::Struct(fields) => match &n.kind {
            JKind::Null => {}
            JKind::Object(members) => {
                let mut vals = match std::mem::replace(cur, Val::Zero) {
                    Val::Struct(v) if v.len() == fields.len() => v,
                    _ => vec![Val::Zero; fields.len()],
                };
                for (k, v) in members {
                    let i = fields.iter().position(|f| f.json == k).or_else(|| {
                        let fk = fold_name(k);
                        fields.iter().position(|f| fold_name(f.json) == fk)
                    });
                    let Some(i) = i else {
                        continue;
                    };
                    let Some(f) = fields.get(i) else { continue };
                    let Some(cell) = vals.get_mut(i) else {
                        continue;
                    };
                    path.push(k.clone());
                    decode(ctx, v, f.ty, f.quoted, cell, path);
                    path.pop();
                }
                *cur = Val::Struct(vals);
            }
            _ => ctx.type_error(path, value_name(n), td.string),
        },
    }
}

/// `json.Unmarshal(data, &ret)` with `ret` of the root type `ty` (`*bigquery.T`, already
/// pointing at a zero `T`, as the generated `Do` methods do).
pub fn unmarshal(data: &[u8], ty: usize) -> Result<Val, DecodeError> {
    let node = match gcpauth::gojson::parse(data) {
        Ok(n) => n,
        Err(t) if t == UNSUPPORTED_SYNTAX => {
            return Err(DecodeError::Unsupported(
                "a JSON syntax error at a rune beyond Latin-1".into(),
            ));
        }
        Err(t) => return Err(DecodeError::Go(t)),
    };
    let mut ctx = Ctx {
        saved: None,
        custom: 0,
    };
    // `ret` is a non-nil pointer to a zero struct: members merge into it.
    let mut v = Val::Ptr(Box::new(Val::Zero));
    let mut path = Vec::new();
    decode(&mut ctx, &node, ty, false, &mut v, &mut path);
    match ctx.saved {
        Some(e) => Err(e),
        None => Ok(v),
    }
}

/// `json.Unmarshal(body, &jsonArr)` with `jsonArr := []*T{first}` (googleapi's error-array
/// form): Ok(value of the first element) or the decode error.
pub fn unmarshal_into_array_first(data: &[u8], elem_ptr_ty: usize) -> Result<Val, DecodeError> {
    let node = match gcpauth::gojson::parse(data) {
        Ok(n) => n,
        Err(t) => return Err(DecodeError::Go(t)),
    };
    let mut ctx = Ctx {
        saved: None,
        custom: 0,
    };
    let mut first = Val::Ptr(Box::new(Val::Zero));
    match &node.kind {
        JKind::Null => {}
        JKind::Array(items) => {
            let mut path = Vec::new();
            for (i, it) in items.iter().enumerate() {
                path.push(i.to_string());
                if i == 0 {
                    decode(&mut ctx, it, elem_ptr_ty, false, &mut first, &mut path);
                } else {
                    let mut x = Val::Zero;
                    decode(&mut ctx, it, elem_ptr_ty, false, &mut x, &mut path);
                }
                path.pop();
            }
        }
        _ => ctx.save(DecodeError::Go(format!(
            "json: cannot unmarshal {} into Go value of type []*googleapi.errorReply",
            value_name(&node)
        ))),
    }
    match ctx.saved {
        Some(e) => Err(e),
        None => Ok(first),
    }
}

// ---------------------------------------------------------------------------------------
// Encoding (`json.NewEncoder(&buf)` with `SetIndent("", "  ")`, then `Encode(v)`).

/// Go's float64 encoding (`encoding/json` floatEncoder, bits 64).
pub fn format_float(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0".into()
        } else {
            "0".into()
        };
    }
    let abs = f.abs();
    // Shortest round-trip digits and decimal exponent from Rust's `{:e}`.
    let e = format!("{:e}", abs);
    let (mant, exp) = e.split_once('e').unwrap_or((e.as_str(), "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let neg = if f.is_sign_negative() { "-" } else { "" };
    if !(1e-6..1e21).contains(&abs) {
        // 'e' format: d[.ddd]e±dd, then "e-09" -> "e-9".
        let (first, rest) = digits.split_at(1.min(digits.len()));
        let mut s = String::from(neg);
        s.push_str(first);
        if !rest.is_empty() {
            s.push('.');
            s.push_str(rest);
        }
        s.push('e');
        s.push(if exp < 0 { '-' } else { '+' });
        let a = exp.unsigned_abs();
        if a < 10 {
            if exp < 0 {
                s.push_str(&a.to_string());
            } else {
                s.push('0');
                s.push_str(&a.to_string());
            }
        } else {
            s.push_str(&a.to_string());
        }
        return s;
    }
    // 'f' format with the shortest digits.
    let n = digits.len() as i32;
    let point = exp + 1; // digits before the decimal point
    let mut s = String::from(neg);
    if point <= 0 {
        s.push_str("0.");
        for _ in 0..(-point) {
            s.push('0');
        }
        s.push_str(&digits);
    } else if point >= n {
        s.push_str(&digits);
        for _ in 0..(point - n) {
            s.push('0');
        }
    } else {
        let (a, b) = digits.split_at(point as usize);
        s.push_str(a);
        s.push('.');
        s.push_str(b);
    }
    s
}

/// Go's JSON string encoding with HTML escaping (`json.Encoder` default).
pub fn append_string(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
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
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' | '\u{0}'..='\u{1f}' => {
                let v = c as u32;
                out.push_str("\\u");
                for shift in [12, 8, 4, 0] {
                    out.push(char::from(HEX[((v >> shift) & 0xF) as usize]));
                }
            }
            _ => out.push(c),
        }
    }
    out.push('"');
}

fn encode_indent(out: &mut String, v: &JVal, depth: usize) {
    let ind = |out: &mut String, d: usize| {
        out.push('\n');
        for _ in 0..d {
            out.push_str("  ");
        }
    };
    match v {
        JVal::Null => out.push_str("null"),
        JVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JVal::Num(f) => out.push_str(&format_float(*f)),
        JVal::Str(s) => append_string(out, s),
        JVal::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                ind(out, depth + 1);
                encode_indent(out, it, depth + 1);
            }
            ind(out, depth);
            out.push(']');
        }
        JVal::Obj(members) => {
            if members.is_empty() {
                out.push_str("{}");
                return;
            }
            let mut sorted: Vec<&(String, JVal)> = members.iter().collect();
            sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (k, it)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                ind(out, depth + 1);
                append_string(out, k);
                out.push_str(": ");
                encode_indent(out, it, depth + 1);
            }
            ind(out, depth);
            out.push('}');
        }
    }
}

/// `enc.Encode(v)` with `SetIndent("", "  ")` (the trailing newline included).
pub fn encode_indented(v: &JVal) -> String {
    let mut out = String::new();
    encode_indent(&mut out, v, 0);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats() {
        for (f, s) in [
            (0.000001, "0.000001"),
            (1.23e-18, "1.23e-18"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (12345678.9, "12345678.9"),
            (100.0, "100"),
            (1e21, "1e+21"),
            (1e-7, "1e-7"),
            (-1e-7, "-1e-7"),
            (2.5e-10, "2.5e-10"),
            (123456789012345678.0, "123456789012345680"),
            (1e20, "100000000000000000000"),
            (0.1, "0.1"),
        ] {
            assert_eq!(format_float(f), s, "{f}");
        }
    }
}
