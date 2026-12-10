//! The google.spanner.v1 / google.protobuf / google.rpc messages the driver sends and reads.

use crate::proto::{Reader, Wire, Writer, as_bytes, as_string, as_varint};
use crate::{Error, Result};

/// `google.spanner.v1.CreateSessionRequest{Database, Session: {CreatorRole, Multiplexed: true}}`.
pub fn create_session_request(database: &str, creator_role: &str) -> Vec<u8> {
    let mut session = Writer::new();
    session.string_nonempty(5, creator_role);
    session.bool_true(6, true);
    let mut w = Writer::new();
    w.string_nonempty(1, database);
    w.bytes(2, &session.buf);
    w.buf
}

/// The fields of `ExecuteSqlRequest` a `Single().Query` sets.
#[derive(Debug, Clone, Default)]
pub struct ExecuteSql<'a> {
    pub session: &'a str,
    pub sql: &'a str,
    pub seqno: i64,
    /// `SPANNER_OPTIMIZER_VERSION`.
    pub optimizer_version: &'a str,
    /// `SPANNER_OPTIMIZER_STATISTICS_PACKAGE`.
    pub optimizer_statistics_package: &'a str,
    pub resume_token: &'a [u8],
}

/// `google.spanner.v1.ExecuteSqlRequest` for a single-use strong read-only query
/// (`TransactionSelector{SingleUse: {ReadOnly: {Strong: true, ReturnReadTimestamp: true}}}`,
/// empty non-nil `Params`, `QueryOptions` and `RequestOptions`).
pub fn execute_sql_request(r: &ExecuteSql<'_>) -> Vec<u8> {
    // ReadOnly: return_read_timestamp (6) is a regular field, strong (1) a oneof member.
    let mut ro = Writer::new();
    ro.bool_true(6, true);
    ro.bool_true(1, true);
    let mut opts = Writer::new();
    opts.bytes(2, &ro.buf); // TransactionOptions.read_only (oneof mode)
    let mut sel = Writer::new();
    sel.bytes(1, &opts.buf); // TransactionSelector.single_use (oneof selector)
    let mut qo = Writer::new();
    qo.string_nonempty(1, r.optimizer_version);
    qo.string_nonempty(2, r.optimizer_statistics_package);

    let mut w = Writer::new();
    w.string_nonempty(1, r.session);
    w.bytes(2, &sel.buf);
    w.string_nonempty(3, r.sql);
    w.bytes(4, &[]); // params: &structpb.Struct{} (non-nil, empty)
    if !r.resume_token.is_empty() {
        w.bytes(6, r.resume_token);
    }
    // query_mode NORMAL (0) is omitted.
    w.int_nonzero(9, r.seqno);
    w.bytes(10, &qo.buf);
    w.bytes(11, &[]); // request_options: &RequestOptions{} (non-nil, empty)
    w.buf
}

/// `Session.name` of a CreateSession response.
pub fn session_name(b: &[u8]) -> Result<String> {
    let mut name = String::new();
    let mut r = Reader::new(b);
    while let Some((f, w)) = r.next_field()? {
        if f == 1 {
            name = as_string(w)?;
        }
    }
    Ok(name)
}

/// `google.protobuf.Value`'s oneof `kind`.
#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    /// No member set (`Kind == nil`).
    Unset,
    Null(i32),
    Number(f64),
    Str(String),
    Bool(bool),
    /// A struct value, kept encoded (never decoded by the driver).
    Struct(Vec<u8>),
    List(Vec<Kind>),
}

impl Kind {
    /// Go's `%T` of the oneof wrapper (`a.Kind`).
    pub fn go_type(&self) -> &'static str {
        match self {
            Kind::Unset => "<nil>",
            Kind::Null(_) => "*structpb.Value_NullValue",
            Kind::Number(_) => "*structpb.Value_NumberValue",
            Kind::Str(_) => "*structpb.Value_StringValue",
            Kind::Bool(_) => "*structpb.Value_BoolValue",
            Kind::Struct(_) => "*structpb.Value_StructValue",
            Kind::List(_) => "*structpb.Value_ListValue",
        }
    }
}

/// Decodes a `google.protobuf.Value` (the last oneof member on the wire wins).
pub fn decode_value(b: &[u8]) -> Result<Kind> {
    let mut k = Kind::Unset;
    let mut r = Reader::new(b);
    while let Some((f, w)) = r.next_field()? {
        k = match f {
            1 => Kind::Null(as_varint(w)? as i32),
            2 => match w {
                Wire::Fixed64(x) => Kind::Number(f64::from_le_bytes(x)),
                _ => return Err(mismatch()),
            },
            3 => Kind::Str(as_string(w)?),
            4 => Kind::Bool(as_varint(w)? != 0),
            5 => Kind::Struct(as_bytes(w)?.to_vec()),
            6 => {
                let mut vals = Vec::new();
                let mut lr = Reader::new(as_bytes(w)?);
                while let Some((lf, lw)) = lr.next_field()? {
                    if lf == 1 {
                        vals.push(decode_value(as_bytes(lw)?)?);
                    }
                }
                Kind::List(vals)
            }
            _ => continue,
        };
    }
    Ok(k)
}

fn mismatch() -> Error {
    Error::Unsupported("malformed protobuf in a Spanner response: wire type mismatch".into())
}

/// `google.spanner.v1.Type` (the parts decoding looks at).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Type {
    pub code: i32,
    /// `ArrayElementType.Code` when set.
    pub array_element: Option<i32>,
}

/// `google.spanner.v1.StructType.Field`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Field {
    pub name: String,
    /// None: `Field.Type == nil`.
    pub ty: Option<Type>,
}

fn decode_type(b: &[u8]) -> Result<Type> {
    let mut t = Type::default();
    let mut r = Reader::new(b);
    while let Some((f, w)) = r.next_field()? {
        match f {
            1 => t.code = as_varint(w)? as i32,
            2 => t.array_element = Some(decode_type(as_bytes(w)?)?.code),
            _ => {}
        }
    }
    Ok(t)
}

fn decode_field(b: &[u8]) -> Result<Option<Field>> {
    let mut fl = Field::default();
    let mut r = Reader::new(b);
    while let Some((f, w)) = r.next_field()? {
        match f {
            1 => fl.name = as_string(w)?,
            2 => fl.ty = Some(decode_type(as_bytes(w)?)?),
            _ => {}
        }
    }
    Ok(Some(fl))
}

/// `google.spanner.v1.PartialResultSet` (the parts the row decoder uses).
#[derive(Debug, Clone, Default)]
pub struct PartialResultSet {
    /// `Metadata.RowType.Fields` when `Metadata.RowType` is set.
    pub metadata_fields: Option<Vec<Option<Field>>>,
    /// True when `Metadata` was present (even without `RowType`).
    pub has_metadata: bool,
    pub values: Vec<Kind>,
    pub chunked_value: bool,
    pub resume_token: Vec<u8>,
    pub last: bool,
    /// Encoded size (`proto.Size`), for the 128 MiB resume-token threshold.
    pub size: usize,
}

pub fn decode_partial_result_set(b: &[u8]) -> Result<PartialResultSet> {
    let mut p = PartialResultSet {
        size: b.len(),
        ..PartialResultSet::default()
    };
    let mut r = Reader::new(b);
    while let Some((f, w)) = r.next_field()? {
        match f {
            1 => {
                p.has_metadata = true;
                let mut fields: Option<Vec<Option<Field>>> = None;
                let mut mr = Reader::new(as_bytes(w)?);
                while let Some((mf, mw)) = mr.next_field()? {
                    if mf == 1 {
                        // RowType: StructType{fields = 1}
                        let mut v = fields.take().unwrap_or_default();
                        let mut sr = Reader::new(as_bytes(mw)?);
                        while let Some((sf, sw)) = sr.next_field()? {
                            if sf == 1 {
                                v.push(decode_field(as_bytes(sw)?)?);
                            }
                        }
                        fields = Some(v);
                    }
                }
                // None: no RowType (protobuf-go would merge a repeated metadata field;
                // Spanner sends it once).
                p.metadata_fields = fields;
            }
            2 => p.values.push(decode_value(as_bytes(w)?)?),
            3 => p.chunked_value = as_varint(w)? != 0,
            4 => p.resume_token = as_bytes(w)?.to_vec(),
            9 => p.last = as_varint(w)? != 0,
            _ => {}
        }
    }
    Ok(p)
}

/// `google.rpc.RetryInfo.retry_delay` from `grpc-status-details-bin` (a `google.rpc.Status`),
/// as nanoseconds, when present (`ExtractRetryDelay`).
pub fn retry_delay_nanos(status: &[u8]) -> Result<Option<i128>> {
    let mut r = Reader::new(status);
    while let Some((f, w)) = r.next_field()? {
        if f != 3 {
            continue;
        }
        // details: google.protobuf.Any{type_url = 1, value = 2}
        let mut url = String::new();
        let mut value: &[u8] = &[];
        let mut ar = Reader::new(as_bytes(w)?);
        while let Some((af, aw)) = ar.next_field()? {
            match af {
                1 => url = as_string(aw)?,
                2 => value = as_bytes(aw)?,
                _ => {}
            }
        }
        if url.rsplit('/').next() != Some("google.rpc.RetryInfo") {
            continue;
        }
        let mut ir = Reader::new(value);
        let mut d: Option<i128> = None;
        while let Some((rf, rw)) = ir.next_field()? {
            if rf == 1 {
                let (mut secs, mut nanos) = (0i128, 0i128);
                let mut dr = Reader::new(as_bytes(rw)?);
                while let Some((df, dw)) = dr.next_field()? {
                    match df {
                        1 => secs = i128::from(as_varint(dw)? as i64),
                        2 => nanos = i128::from(as_varint(dw)? as i32),
                        _ => {}
                    }
                }
                d = Some(secs * 1_000_000_000 + nanos);
            }
        }
        return Ok(Some(d.unwrap_or(0)));
    }
    Ok(None)
}
