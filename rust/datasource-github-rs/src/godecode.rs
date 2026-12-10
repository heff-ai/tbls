//! `encoding/json` decoding of Go 1.27 (the v1 API implemented on json/v2; GOEXPERIMENT
//! jsonv2 is on by default) into the go-github v90 types ghfs reads (described by the
//! generated [`crate::gotypes`] table), with Go's type-error texts.
//!
//! Adapted from `drivers-bq-rs/src/gojson.rs` (same Go version and legacy semantics, checked
//! against Go there and again here with `tests/probes/jsoncheck.go.txt`): case-insensitive
//! member matching, later duplicates merge into earlier values, `null` leaves scalars and
//! structs alone and clears pointers, slices, maps and interfaces, the first error wins (a
//! type error is saved and decoding goes on; an `UnmarshalJSON` error stops it).
//!
//! The two types with their own `UnmarshalJSON`:
//! - `github.Timestamp`: an integer literal, or an RFC 3339 string with nothing unusual in it,
//!   decodes; a literal that is certainly not a time (`true`, `{}`, `1.5`) is an error whose
//!   text is not reproduced ([`DecodeError::Custom`]); anything else (a string Go's lenient
//!   `time.Parse` might accept) is [`DecodeError::Unsupported`].
//! - `github.Error`: an object decodes into its four string fields (else the fallback into the
//!   `Message` string fails too: an error), a string becomes `Message`, `null` is a no-op.

use ::gojson::{Kind as JKind, Node};

/// A Go type of the response structs.
pub(crate) struct TypeDef {
    /// `reflect.Type.String()`.
    pub string: &'static str,
    /// `*T` implements `json.Unmarshaler`.
    pub unmarshaler: bool,
    pub kind: Kind,
}

pub(crate) enum Kind {
    Bool,
    Str,
    Int64,
    Int,
    Interface,
    Ptr(usize),
    Slice(usize),
    Map(usize),
    Struct(&'static [Field]),
}

pub(crate) struct Field {
    pub json: &'static str,
    pub ty: usize,
}

/// A decoded Go value. `Zero` is the zero value of any type (nil pointer/slice/map).
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Zero,
    Bool(bool),
    Str(String),
    Int(i64),
    Ptr(Box<Val>),
    Slice(Vec<Val>),
    Map(Vec<(String, Val)>),
    Struct(Vec<Val>),
    /// An `interface{}` value (its contents are never read).
    Iface,
}

fn ty_def(ty: usize) -> Option<&'static TypeDef> {
    crate::gotypes::TYPES.get(ty)
}

impl Val {
    /// Field `name` of a struct value of type `ty` (through pointers); the zero value when
    /// absent or nil.
    pub fn field(&self, ty: usize, name: &str) -> (&Val, usize) {
        let (v, ty) = self.deref(ty);
        if let Some(TypeDef {
            kind: Kind::Struct(fs),
            ..
        }) = ty_def(ty)
            && let Some(i) = fs.iter().position(|f| f.json == name)
            && let Some(f) = fs.get(i)
        {
            let x = match v {
                Val::Struct(vals) => vals.get(i).unwrap_or(&Val::Zero),
                _ => &Val::Zero,
            };
            return (x, f.ty);
        }
        (&Val::Zero, usize::MAX)
    }

    fn deref(&self, ty: usize) -> (&Val, usize) {
        let mut v = self;
        let mut ty = ty;
        while let Some(TypeDef {
            kind: Kind::Ptr(e), ..
        }) = ty_def(ty)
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

    /// A string or `*string` (`""` when nil: go-github's `GetX()` getters).
    pub fn str(&self) -> &str {
        match self {
            Val::Str(s) => s,
            Val::Ptr(b) => b.str(),
            _ => "",
        }
    }

    /// An int or `*int` (0 when nil).
    pub fn int(&self) -> i64 {
        match self {
            Val::Int(i) => *i,
            Val::Ptr(b) => b.int(),
            _ => 0,
        }
    }

    /// Elements of a slice (none for nil).
    pub fn items(&self) -> &[Val] {
        match self {
            Val::Slice(v) => v,
            _ => &[],
        }
    }
}

/// Why decoding failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Go's error text.
    Go(String),
    /// Go certainly returns an error here (a `github.Timestamp` that is no time), but its
    /// text is not reproduced.
    Custom(String),
    /// Behavior not reproduced.
    Unsupported(String),
}

struct Ctx<'a> {
    data: &'a [u8],
    saved: Option<DecodeError>,
    /// An `UnmarshalJSON` error stopped decoding.
    stopped: bool,
}

impl Ctx<'_> {
    fn save(&mut self, e: DecodeError) {
        if self.saved.is_none() {
            self.saved = Some(e);
        }
    }

    /// An error returned by a custom `UnmarshalJSON`: json/v2's legacy mode returns it at
    /// once (unless a type error was saved before, which wins).
    fn custom_error(&mut self, e: DecodeError) {
        self.save(e);
        self.stopped = true;
    }

    fn type_error(&mut self, path: &[String], value: &str, type_string: &str) {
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
    n.value_name()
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

/// `strconv.ParseInt(s, 10, 64)` (Ok only without error).
pub(crate) fn parse_int(s: &str) -> Option<i64> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..)?),
        Some(b'+') => (false, s.get(1..)?),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: u64 = 0;
    for b in digits.bytes() {
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    if neg {
        if v <= 1u64 << 63 {
            i64::try_from(-(i128::from(v))).ok()
        } else {
            None
        }
    } else {
        i64::try_from(v).ok()
    }
}

/// Whether a JSON number literal overflows float64 (`strconv.ParseFloat` range error).
fn float_out_of_range(lit: &str) -> bool {
    !lit.parse::<f64>().is_ok_and(f64::is_finite)
}

/// An `interface{}` value: only a number out of float64's range fails (a type error at its
/// path, like any other).
fn check_iface(ctx: &mut Ctx<'_>, n: &Node, path: &mut Vec<String>) {
    match &n.kind {
        JKind::Number(lit) if float_out_of_range(lit) => {
            ctx.type_error(path, &format!("number {lit}"), "float64")
        }
        JKind::Array(items) => {
            for (i, it) in items.iter().enumerate() {
                path.push(i.to_string());
                check_iface(ctx, it, path);
                path.pop();
            }
        }
        JKind::Object(members) => {
            for (k, v) in members {
                path.push(k.clone());
                check_iface(ctx, v, path);
                path.pop();
            }
        }
        _ => {}
    }
}

fn days_in(month: u32, year: u32) -> u32 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Whether `raw` (the JSON text, quotes included) is a plain RFC 3339 time
/// `"YYYY-MM-DDTHH:MM:SS[.f{1,9}](Z|±hh:mm)"` with every field in range: such a text certainly
/// parses with `time.Parse("\"2006-01-02T15:04:05Z07:00\"", raw)`.
pub(crate) fn plain_rfc3339(raw: &[u8]) -> bool {
    let num = |a: usize, b: usize| -> Option<u32> {
        let s = raw.get(a..b)?;
        if !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(s).ok()?.parse().ok()
    };
    let at = |i: usize, c: u8| raw.get(i) == Some(&c);
    if !(at(0, b'"') && at(5, b'-') && at(8, b'-') && at(11, b'T') && at(14, b':') && at(17, b':'))
    {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(min), Some(sec)) = (
        num(1, 5),
        num(6, 8),
        num(9, 11),
        num(12, 14),
        num(15, 17),
        num(18, 20),
    ) else {
        return false;
    };
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in(month, year)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return false;
    }
    let mut i = 20;
    if at(i, b'.') {
        let start = i + 1;
        let mut j = start;
        while raw.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        if j == start || j - start > 9 {
            return false;
        }
        i = j;
    }
    let rest = raw.get(i..).unwrap_or_default();
    match rest {
        b"Z\"" => true,
        [b'+' | b'-', h1, h2, b':', m1, m2, b'"'] => {
            let d = |a: &u8, b: &u8| {
                a.is_ascii_digit() && b.is_ascii_digit() && {
                    u32::from(a - b'0') * 10 + u32::from(b - b'0') <= 59
                }
            };
            d(h1, h2) && d(m1, m2) && u32::from(h1 - b'0') * 10 + u32::from(h2 - b'0') <= 23
        }
        _ => false,
    }
}

/// `(*github.Timestamp).UnmarshalJSON(raw)`.
fn timestamp(ctx: &mut Ctx<'_>, n: &Node) {
    let raw = ctx.data.get(n.start..n.end).unwrap_or_default();
    let text = String::from_utf8_lossy(raw);
    if parse_int(&text).is_some() {
        return;
    }
    match &n.kind {
        JKind::String(_) if plain_rfc3339(raw) => {}
        JKind::String(_) => ctx.custom_error(DecodeError::Unsupported(format!(
            "github.Timestamp {text}: Go's lenient time.Parse is not reproduced"
        ))),
        // ParseInt failed and the text does not start with `"`: time.Parse fails.
        _ => ctx.custom_error(DecodeError::Custom(format!(
            "github.Timestamp {text} is no time"
        ))),
    }
}

/// `(*github.Error).UnmarshalJSON(raw)`: the alias struct, else the `Message` string.
fn gh_error(ctx: &mut Ctx<'_>, n: &Node, fields: &'static [Field], cur: &mut Val) {
    match &n.kind {
        JKind::Null => {}
        JKind::String(s) => {
            let mut vals = match std::mem::replace(cur, Val::Zero) {
                Val::Struct(v) if v.len() == fields.len() => v,
                _ => vec![Val::Zero; fields.len()],
            };
            if let Some(i) = fields.iter().position(|f| f.json == "message")
                && let Some(c) = vals.get_mut(i)
            {
                *c = Val::Str(s.clone());
            }
            *cur = Val::Struct(vals);
        }
        JKind::Object(_) => {
            let mut sub = Ctx {
                data: ctx.data,
                saved: None,
                stopped: false,
            };
            let mut path = Vec::new();
            decode_struct(&mut sub, n, fields, "github.aliasError", cur, &mut path);
            match sub.saved {
                None => {}
                Some(DecodeError::Unsupported(r)) => ctx.custom_error(DecodeError::Unsupported(r)),
                // json.Unmarshal(object, &e.Message) fails as well.
                Some(_) => ctx.custom_error(DecodeError::Go(
                    "json: cannot unmarshal object into Go value of type string".into(),
                )),
            }
        }
        _ => ctx.custom_error(DecodeError::Go(format!(
            "json: cannot unmarshal {} into Go value of type string",
            value_name(n)
        ))),
    }
}

fn decode_struct(
    ctx: &mut Ctx<'_>,
    n: &Node,
    fields: &'static [Field],
    type_string: &str,
    cur: &mut Val,
    path: &mut Vec<String>,
) {
    match &n.kind {
        JKind::Null => {}
        JKind::Object(members) => {
            let mut vals = match std::mem::replace(cur, Val::Zero) {
                Val::Struct(v) if v.len() == fields.len() => v,
                _ => vec![Val::Zero; fields.len()],
            };
            for (k, v) in members {
                if ctx.stopped {
                    break;
                }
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
                decode(ctx, v, f.ty, cell, path);
                path.pop();
            }
            *cur = Val::Struct(vals);
        }
        _ => ctx.type_error(path, value_name(n), type_string),
    }
}

fn decode(ctx: &mut Ctx<'_>, n: &Node, ty: usize, cur: &mut Val, path: &mut Vec<String>) {
    if ctx.stopped {
        return;
    }
    let Some(td) = ty_def(ty) else {
        ctx.save(DecodeError::Unsupported("unknown Go type index".into()));
        return;
    };
    match &td.kind {
        Kind::Ptr(elem) => {
            if matches!(n.kind, JKind::Null) {
                *cur = Val::Zero;
                return;
            }
            let mut inner = match std::mem::replace(cur, Val::Zero) {
                Val::Ptr(b) => *b,
                _ => Val::Zero,
            };
            decode(ctx, n, *elem, &mut inner, path);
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
        Kind::Int64 | Kind::Int => match &n.kind {
            JKind::Null => {}
            JKind::Number(lit) => match parse_int(lit) {
                Some(v) => *cur = Val::Int(v),
                None => ctx.type_error(path, &format!("number {lit}"), td.string),
            },
            _ => ctx.type_error(path, value_name(n), td.string),
        },
        Kind::Interface => {
            check_iface(ctx, n, path);
            *cur = if matches!(n.kind, JKind::Null) {
                Val::Zero
            } else {
                Val::Iface
            };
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
                    decode(ctx, it, *elem, &mut v, path);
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
                    decode(ctx, v, *elem, &mut x, path);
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
        Kind::Struct(fields) => {
            if td.unmarshaler {
                match td.string {
                    "github.Timestamp" => timestamp(ctx, n),
                    "github.Error" => gh_error(ctx, n, fields, cur),
                    other => ctx.custom_error(DecodeError::Unsupported(format!(
                        "UnmarshalJSON of {other} is not reproduced"
                    ))),
                }
                return;
            }
            decode_struct(ctx, n, fields, td.string, cur, path);
        }
    }
}

/// Decodes the value `node` (parsed from `data`) into a fresh value of type `ty` (`Zero`
/// before: `var x *T; Decode(&x)` or `json.Unmarshal(data, &T{})`).
pub fn decode_value(data: &[u8], node: &Node, ty: usize) -> Result<Val, DecodeError> {
    let mut ctx = Ctx {
        data,
        saved: None,
        stopped: false,
    };
    let mut v = Val::Zero;
    let mut path = Vec::new();
    decode(&mut ctx, node, ty, &mut v, &mut path);
    match ctx.saved {
        Some(e) => Err(e),
        None => Ok(v),
    }
}

/// The element type of a `*T` / `**T` root (what `Decode(&x)` decodes into, `x` nil).
pub fn elem(ty: usize) -> usize {
    match ty_def(ty) {
        Some(TypeDef {
            kind: Kind::Ptr(e), ..
        }) => *e,
        _ => usize::MAX,
    }
}

/// The element type of a slice type.
pub fn slice_elem(ty: usize) -> usize {
    match ty_def(ty) {
        Some(TypeDef {
            kind: Kind::Slice(e),
            ..
        }) => *e,
        _ => usize::MAX,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339() {
        for ok in [
            "\"2020-01-01T00:00:00Z\"",
            "\"2020-02-29T23:59:59.123456789+09:00\"",
            "\"0000-12-31T00:00:00-23:59\"",
        ] {
            assert!(plain_rfc3339(ok.as_bytes()), "{ok}");
        }
        for bad in [
            "\"2021-02-29T00:00:00Z\"",
            "\"2020-01-01T24:00:00Z\"",
            "\"2020-01-01T00:00:00\"",
            "\"2020-01-01T00:00:00.Z\"",
            "\"2020-01-01T00:00:00.1234567890Z\"",
            "\"2020-01-01 00:00:00Z\"",
            "\"2020-01-01T00:00:00+24:00\"",
            "2020-01-01T00:00:00Z",
        ] {
            assert!(!plain_rfc3339(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn ints() {
        assert_eq!(parse_int("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse_int("9223372036854775808"), None);
        assert_eq!(parse_int("+1"), Some(1));
        assert_eq!(parse_int("1.0"), None);
        assert_eq!(parse_int(""), None);
    }
}
