//! Rows out of `PartialResultSet`s (`partialResultSetDecoder`) and `Row.Columns` decoding into
//! `string`, `spanner.NullString` and `bool`, with the Go client's error texts.

use crate::Error;
use crate::goerr::SpannerError;
use crate::pb::{Field, Kind, PartialResultSet};

const INVALID_ARGUMENT: u32 = 3;
const FAILED_PRECONDITION: u32 = 9;

/// A complete row.
#[derive(Debug, Clone)]
pub struct Row {
    pub fields: Vec<Option<Field>>,
    pub vals: Vec<Kind>,
}

/// `partialResultSetDecoder`.
#[derive(Debug, Default)]
pub struct Decoder {
    fields: Option<Vec<Option<Field>>>,
    vals: Vec<Kind>,
    chunked: bool,
}

/// A decoding failure: a Spanner error Go returns, or another error (a recorded Go crash).
#[derive(Debug)]
pub enum DecodeError {
    Spanner(SpannerError),
    Other(Error),
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Error {
        match e {
            DecodeError::Spanner(s) => s.into(),
            DecodeError::Other(e) => e,
        }
    }
}

fn spanner(code: u32, desc: String) -> DecodeError {
    DecodeError::Spanner(SpannerError::new(code, desc))
}

impl Decoder {
    fn nfields(&self) -> usize {
        self.fields.as_ref().map_or(0, Vec::len)
    }

    fn yield_row(&mut self, chunked: bool, last: bool) -> Option<Row> {
        if self.vals.len() == self.nfields() && (!chunked || !last) {
            return Some(Row {
                fields: self.fields.clone().unwrap_or_default(),
                vals: std::mem::take(&mut self.vals),
            });
        }
        None
    }

    /// `partialResultSetDecoder.add`.
    pub fn add(&mut self, r: &PartialResultSet) -> std::result::Result<Vec<Row>, DecodeError> {
        let mut rows = Vec::new();
        if r.has_metadata && self.fields.is_none() {
            // `p.row.fields = metadata.RowType.Fields`: nil (and set again by a later
            // metadata) when the row type has no fields.
            match &r.metadata_fields {
                None => {
                    // `metadata.RowType.Fields` on a nil RowType: Go panics (ADR-024).
                    return Err(DecodeError::Other(Error::Unsupported(
                        godiag::crash::nil_dereference(),
                    )));
                }
                Some(f) if !f.is_empty() => self.fields = Some(f.clone()),
                Some(_) => {}
            }
        }
        if r.values.is_empty() {
            return Ok(rows);
        }
        let mut values: &[Kind] = &r.values;
        if self.chunked {
            self.chunked = false;
            let Some(last) = self.vals.pop() else {
                return Err(spanner(
                    FAILED_PRECONDITION,
                    "got invalid chunked PartialResultSet with empty Row".into(),
                ));
            };
            let Some((first, rest)) = values.split_first() else {
                return Ok(rows);
            };
            self.vals.push(merge(last, first.clone())?);
            values = rest;
            if let Some(row) = self.yield_row(r.chunked_value, values.is_empty()) {
                rows.push(row);
            }
        }
        let n = values.len();
        for (i, v) in values.iter().enumerate() {
            self.vals.push(v.clone());
            if let Some(row) = self.yield_row(r.chunked_value, i + 1 == n) {
                rows.push(row);
            }
        }
        if r.chunked_value {
            self.chunked = true;
        }
        Ok(rows)
    }

    /// `partialResultSetDecoder.done`.
    pub fn done(&self) -> bool {
        self.vals.is_empty() && !self.chunked
    }
}

fn mergeable(k: &Kind) -> bool {
    matches!(k, Kind::Str(_) | Kind::List(_))
}

/// `partialResultSetDecoder.merge`.
fn merge(a: Kind, b: Kind) -> std::result::Result<Kind, DecodeError> {
    let type_err = spanner(
        FAILED_PRECONDITION,
        format!(
            "incompatible type in chunked PartialResultSet. expected ({}), got ({})",
            a.go_type(),
            b.go_type()
        ),
    );
    match (a, b) {
        (Kind::Str(x), Kind::Str(y)) => Ok(Kind::Str(x + &y)),
        (Kind::Str(_), _) => Err(type_err),
        (Kind::List(mut x), Kind::List(y)) => {
            if y.is_empty() {
                return Ok(Kind::List(x));
            }
            if x.is_empty() {
                return Ok(Kind::List(y));
            }
            let mut y = y.into_iter();
            if x.last().is_some_and(mergeable)
                && let (Some(lv), Some(first)) = (x.pop(), y.next())
            {
                x.push(merge(lv, first)?);
            }
            x.extend(y);
            Ok(Kind::List(x))
        }
        (Kind::List(_), _) => Err(type_err),
        (a, _) => Err(spanner(
            FAILED_PRECONDITION,
            format!("unsupported type merge ({})", a.go_type()),
        )),
    }
}

/// A `Row.Columns` destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dst {
    /// `*string`
    Str,
    /// `*spanner.NullString`
    NullStr,
    /// `*bool`
    Bool,
}

/// A decoded column.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Str(String),
    NullStr(Option<String>),
    Bool(bool),
}

impl Val {
    /// The string of a `string` or the `StringVal` of a `NullString` (empty when NULL).
    pub fn string(&self) -> String {
        match self {
            Val::Str(s) | Val::NullStr(Some(s)) => s.clone(),
            Val::NullStr(None) => String::new(),
            Val::Bool(_) => String::new(),
        }
    }
    pub fn boolean(&self) -> bool {
        matches!(self, Val::Bool(true))
    }
}

/// `sppb.TypeCode.String()`.
fn type_code_name(c: i32) -> String {
    match c {
        0 => "TYPE_CODE_UNSPECIFIED".into(),
        1 => "BOOL".into(),
        2 => "INT64".into(),
        3 => "FLOAT64".into(),
        15 => "FLOAT32".into(),
        4 => "TIMESTAMP".into(),
        5 => "DATE".into(),
        6 => "STRING".into(),
        7 => "BYTES".into(),
        8 => "ARRAY".into(),
        9 => "STRUCT".into(),
        10 => "NUMERIC".into(),
        11 => "JSON".into(),
        13 => "PROTO".into(),
        14 => "ENUM".into(),
        16 => "INTERVAL".into(),
        17 => "UUID".into(),
        n => n.to_string(),
    }
}

const TYPE_STRING: i32 = 6;
const TYPE_BOOL: i32 = 1;
const TYPE_ARRAY: i32 = 8;

fn decode(v: &Kind, field: &Field, dst: Dst) -> std::result::Result<Val, DecodeError> {
    let Some(t) = &field.ty else {
        return Err(spanner(
            FAILED_PRECONDITION,
            "unexpected nil Cloud Spanner data type in decoding".into(),
        ));
    };
    let mut acode = 0;
    if t.code == TYPE_ARRAY {
        match t.array_element {
            Some(c) => acode = c,
            None => {
                // errNilArrElemType: `array type %v is with nil array element type`, the Type
                // in protobuf-go's text format (whose spacing Go varies per build; the port
                // prints the plain form).
                return Err(spanner(
                    FAILED_PRECONDITION,
                    format!(
                        "array type {} is with nil array element type",
                        type_text(t.code)
                    ),
                ));
            }
        }
    }
    let go_t = match dst {
        Dst::Str => "*string",
        Dst::NullStr => "*spanner.NullString",
        Dst::Bool => "*bool",
    };
    let want = if dst == Dst::Bool {
        TYPE_BOOL
    } else {
        TYPE_STRING
    };
    if t.code != want {
        let mut s = type_code_name(t.code);
        if t.code == TYPE_ARRAY {
            s = format!("{s}[{}]", type_code_name(acode));
        }
        return Err(spanner(
            INVALID_ARGUMENT,
            format!("type {go_t} cannot be used for decoding {s}"),
        ));
    }
    // errSrcVal: `cannot use %v(Kind: %T) as <String|Bool> Value`, the Value in
    // protobuf-go's text format (plain spacing; see above).
    let src_err = || {
        let want = if dst == Dst::Bool { "Bool" } else { "String" };
        spanner(
            FAILED_PRECONDITION,
            format!(
                "cannot use {}(Kind: {}) as {want} Value",
                value_text(v),
                v.go_type()
            ),
        )
    };
    match (dst, v) {
        (Dst::Str | Dst::Bool, Kind::Null(_)) => Err(spanner(
            INVALID_ARGUMENT,
            format!("destination {go_t} cannot support NULL SQL values"),
        )),
        (Dst::NullStr, Kind::Null(_)) => Ok(Val::NullStr(None)),
        (Dst::Str, Kind::Str(s)) => Ok(Val::Str(s.clone())),
        (Dst::NullStr, Kind::Str(s)) => Ok(Val::NullStr(Some(s.clone()))),
        (Dst::Bool, Kind::Bool(b)) => Ok(Val::Bool(*b)),
        _ => Err(src_err()),
    }
}

impl Row {
    /// `Row.Columns(ptrs...)`.
    pub fn columns(&self, dsts: &[Dst]) -> std::result::Result<Vec<Val>, DecodeError> {
        if dsts.len() != self.vals.len() {
            return Err(spanner(
                INVALID_ARGUMENT,
                format!(
                    "Columns(): number of arguments ({}) does not match row size ({})",
                    dsts.len(),
                    self.vals.len()
                ),
            ));
        }
        if self.vals.len() != self.fields.len() {
            return Err(spanner(
                FAILED_PRECONDITION,
                format!(
                    "row has different number of fields({}) and values({})",
                    self.fields.len(),
                    self.vals.len()
                ),
            ));
        }
        let mut out = Vec::with_capacity(dsts.len());
        for (i, ((d, v), f)) in dsts.iter().zip(&self.vals).zip(&self.fields).enumerate() {
            let Some(f) = f else {
                return Err(spanner(
                    FAILED_PRECONDITION,
                    format!("column({i})'s type is nil"),
                ));
            };
            match decode(v, f, *d) {
                Ok(x) => out.push(x),
                Err(DecodeError::Spanner(e)) => {
                    return Err(DecodeError::Spanner(
                        e.decorate(&format!("failed to decode column {i}")),
                    ));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
}

/// protobuf-go's text format of a `spanner.v1.Type` holding only its code.
fn type_text(code: i32) -> String {
    format!("code:{}", type_code_name(code))
}

/// protobuf-go's text format of a `google.protobuf.Value` (single-line, plain spacing).
fn value_text(v: &Kind) -> String {
    match v {
        Kind::Unset => String::new(),
        Kind::Null(_) => "null_value:NULL_VALUE".into(),
        Kind::Number(f) => format!("number_value:{}", go_float(*f)),
        Kind::Str(s) => format!(
            "string_value:{}",
            crate::goerr::quote(s.as_bytes()).unwrap_or_default()
        ),
        Kind::Bool(b) => format!("bool_value:{b}"),
        Kind::Struct(_) => "struct_value:{}".into(),
        Kind::List(items) => {
            let vs: Vec<String> = items
                .iter()
                .map(|i| format!("values:{{{}}}", value_text(i)))
                .collect();
            format!("list_value:{{{}}}", vs.join(" "))
        }
    }
}

/// `strconv.FormatFloat(f, 'g', -1, 64)` as protobuf-go's text format writes doubles.
fn go_float(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    let s = format!("{f:e}");
    let exp: i32 = s
        .split_once('e')
        .and_then(|(_, e)| e.parse().ok())
        .unwrap_or(0);
    // %e when the exponent is < -4 or >= 6 (shortest 'g').
    if !(-4..6).contains(&exp) {
        // Rust `1e21` / `1.5e-7` -> Go `1e+21` / `1.5e-07`.
        let (m, e) = s.split_once('e').unwrap_or((&s, "0"));
        let (sign, digits) = match e.strip_prefix('-') {
            Some(d) => ('-', d),
            None => ('+', e),
        };
        let digits = if digits.len() < 2 {
            format!("0{digits}")
        } else {
            digits.to_string()
        };
        return format!("{m}e{sign}{digits}");
    }
    format!("{f}")
}
