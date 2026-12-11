//! The parts of Go 1.27 `encoding/json` (v1 API on json/v2, as tbls is built) that the Google
//! auth libraries use, with Go's exact error texts: `json.Unmarshal` into the credential
//! structs (`*UnmarshalTypeError` with Go's root type name and JSON path, case-insensitive
//! field matching), `json.NewDecoder(r).Decode`, `map[string]interface{}` lookups and string
//! encoding (`json.Marshal` with HTML escaping). The syntax check, the value tree and rune
//! quoting live in the shared `gojson` crate and are re-exported here.

pub use gojson::{
    Kind, Node, Syntax, UNSUPPORTED_SYNTAX, check_valid, decode_rune, decoder_first_value,
    go_string_lossy, parse, parse_valid,
};

fn syntax_err(t: String) -> DecodeError {
    // gojson quotes every rune with Go's tables: UNSUPPORTED_SYNTAX is never produced.
    let _ = UNSUPPORTED_SYNTAX;
    DecodeError::Go(t)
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
    /// Kept so that callers written against the earlier API still compile; this crate
    /// never returns it (every decoding error is Go's text).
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

    /// An error of a field's own `UnmarshalJSON` (the first one is returned).
    fn custom_error(&mut self, text: String) {
        if self.saved.is_none() {
            self.saved = Some(DecodeError::Go(text));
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
        Ty::Time => match &node.kind {
            // time.Time under json/v2's legacy v1 semantics: null is a no-op, a string is
            // `time.Parse(time.RFC3339, s)` (its error unwrapped); the valid text is kept
            // ([`Rec::str`]) for callers that need the instant.
            Kind::Null => {}
            Kind::String(s) => match crate::gotime::parse_rfc3339(s) {
                Ok(_) => *cur = Val::Str(s.clone()),
                Err(e) => ctx.custom_error(e.unwrap_or_default()),
            },
            _ => ctx.save_type_error(ec, node.value_name(), "time.Time"),
        },
        Ty::ExpirationTime => match &node.kind {
            Kind::Null => {}
            Kind::Number(n) => match parse_go_int(n) {
                Some(i) => *cur = Val::Int(i64::from(i.min(i64::from(i32::MAX)) as i32)),
                // json.Number.Int64: strconv.ParseInt's error.
                None => ctx.custom_error(format!(
                    "strconv.ParseInt: parsing {}: {}",
                    crate::goquote::quote_str(n),
                    if n.bytes().all(|c| c.is_ascii_digit() || c == b'-') {
                        "value out of range"
                    } else {
                        "invalid syntax"
                    }
                )),
            },
            Kind::String(s) => match parse_go_int(s) {
                // A string holding a number literal decodes into json.Number.
                Some(i) => *cur = Val::Int(i64::from(i.min(i64::from(i32::MAX)) as i32)),
                None => ctx.custom_error(format!(
                    "json: invalid number literal, trying to unmarshal {} into Number",
                    crate::goquote::quote_str(&format!("\"{s}\""))
                )),
            },
            _ => ctx.custom_error(format!(
                "json: cannot unmarshal {} into Go value of type json.Number",
                node.value_name()
            )),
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
        return Err(DecodeError::Go(
            "json: cannot unmarshal number into Go value of type float64".into(),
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
