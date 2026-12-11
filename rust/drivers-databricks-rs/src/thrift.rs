//! Apache Thrift binary protocol (the parts of `github.com/apache/thrift/lib/go/thrift`
//! v0.24.0 `TBinaryProtocol` + `TStandardClient` that databricks-sql-go uses), on a dynamic
//! value tree. Requests are built field by field in the order the Go generated code writes
//! them; responses are decoded into [`TValue`]s and read with typed accessors that mirror
//! the generated `Read` methods (a field whose wire type differs from the IDL type is
//! skipped, a repeated field id keeps the last value).

use schema_rs::Result;

/// Thrift wire type ids.
pub mod ttype {
    pub const STOP: u8 = 0;
    pub const BOOL: u8 = 2;
    pub const BYTE: u8 = 3;
    pub const DOUBLE: u8 = 4;
    pub const I16: u8 = 6;
    pub const I32: u8 = 8;
    pub const I64: u8 = 10;
    pub const STRING: u8 = 11;
    pub const STRUCT: u8 = 12;
    pub const MAP: u8 = 13;
    pub const SET: u8 = 14;
    pub const LIST: u8 = 15;
    pub const UUID: u8 = 16;
}

/// Message types.
pub const CALL: u8 = 1;
pub const REPLY: u8 = 2;
pub const EXCEPTION: u8 = 3;

const VERSION_1: u32 = 0x8001_0000;
/// Go's default recursion depth (`DEFAULT_RECURSION_DEPTH`).
const MAX_DEPTH: usize = 64;

/// A Thrift value.
#[derive(Debug, Clone, PartialEq)]
pub enum TValue {
    Bool(bool),
    Byte(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    Double(f64),
    Binary(Vec<u8>),
    Struct(TStruct),
    Map(u8, u8, Vec<(TValue, TValue)>),
    Set(u8, Vec<TValue>),
    List(u8, Vec<TValue>),
    Uuid([u8; 16]),
}

impl TValue {
    /// The wire type of the value.
    pub fn ttype(&self) -> u8 {
        match self {
            TValue::Bool(_) => ttype::BOOL,
            TValue::Byte(_) => ttype::BYTE,
            TValue::I16(_) => ttype::I16,
            TValue::I32(_) => ttype::I32,
            TValue::I64(_) => ttype::I64,
            TValue::Double(_) => ttype::DOUBLE,
            TValue::Binary(_) => ttype::STRING,
            TValue::Struct(_) => ttype::STRUCT,
            TValue::Map(..) => ttype::MAP,
            TValue::Set(..) => ttype::SET,
            TValue::List(..) => ttype::LIST,
            TValue::Uuid(_) => ttype::UUID,
        }
    }

    /// A string value.
    pub fn str(s: &str) -> TValue {
        TValue::Binary(s.as_bytes().to_vec())
    }

    /// A `map<string,string>` in the order given (Go ranges over a map; callers pass a
    /// map with at most one entry or sort it, see the call sites).
    pub fn string_map(entries: &[(String, String)]) -> TValue {
        TValue::Map(
            ttype::STRING,
            ttype::STRING,
            entries
                .iter()
                .map(|(k, v)| (TValue::str(k), TValue::str(v)))
                .collect(),
        )
    }
}

/// A map field: key type, value type, entries.
pub type MapField<'a> = (u8, u8, &'a [(TValue, TValue)]);

/// A Thrift struct: its fields in wire order.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TStruct {
    pub fields: Vec<(i16, TValue)>,
}

impl TStruct {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a field (builder style).
    pub fn with(mut self, id: i16, v: TValue) -> Self {
        self.fields.push((id, v));
        self
    }

    /// Append a field.
    pub fn push(&mut self, id: i16, v: TValue) {
        self.fields.push((id, v));
    }

    /// The last field `id` with wire type `t` (what Go's generated `Read` keeps).
    pub fn get(&self, id: i16, t: u8) -> Option<&TValue> {
        self.fields
            .iter()
            .rev()
            .find(|(fid, v)| *fid == id && v.ttype() == t)
            .map(|(_, v)| v)
    }

    pub fn get_struct(&self, id: i16) -> Option<&TStruct> {
        match self.get(id, ttype::STRUCT) {
            Some(TValue::Struct(s)) => Some(s),
            _ => None,
        }
    }

    pub fn get_i32(&self, id: i16) -> Option<i32> {
        match self.get(id, ttype::I32) {
            Some(TValue::I32(v)) => Some(*v),
            _ => None,
        }
    }

    pub fn get_i64(&self, id: i16) -> Option<i64> {
        match self.get(id, ttype::I64) {
            Some(TValue::I64(v)) => Some(*v),
            _ => None,
        }
    }

    pub fn get_i16(&self, id: i16) -> Option<i16> {
        match self.get(id, ttype::I16) {
            Some(TValue::I16(v)) => Some(*v),
            _ => None,
        }
    }

    pub fn get_bool(&self, id: i16) -> Option<bool> {
        match self.get(id, ttype::BOOL) {
            Some(TValue::Bool(v)) => Some(*v),
            _ => None,
        }
    }

    pub fn get_double(&self, id: i16) -> Option<f64> {
        match self.get(id, ttype::DOUBLE) {
            Some(TValue::Double(v)) => Some(*v),
            _ => None,
        }
    }

    pub fn get_binary(&self, id: i16) -> Option<&[u8]> {
        match self.get(id, ttype::STRING) {
            Some(TValue::Binary(v)) => Some(v),
            _ => None,
        }
    }

    /// A string field. Go keeps the bytes as they are (a Go string may hold invalid
    /// UTF-8): such bytes are carried as ADR-018 escapes.
    pub fn get_string(&self, id: i16) -> Result<Option<String>> {
        Ok(self
            .get_binary(id)
            .map(|b| schema_rs::gostr::from_go_bytes(b).into_owned()))
    }

    /// A `list<...>` field, with its element type.
    pub fn get_list(&self, id: i16) -> Option<(u8, &[TValue])> {
        match self.get(id, ttype::LIST) {
            Some(TValue::List(et, items)) => Some((*et, items)),
            _ => None,
        }
    }

    pub fn get_map(&self, id: i16) -> Option<MapField<'_>> {
        match self.get(id, ttype::MAP) {
            Some(TValue::Map(kt, vt, e)) => Some((*kt, *vt, e)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------
// Encoding

fn write_value(out: &mut Vec<u8>, v: &TValue) {
    match v {
        TValue::Bool(b) => out.push(u8::from(*b)),
        TValue::Byte(b) => out.push(b.to_be_bytes()[0]),
        TValue::I16(i) => out.extend_from_slice(&i.to_be_bytes()),
        TValue::I32(i) => out.extend_from_slice(&i.to_be_bytes()),
        TValue::I64(i) => out.extend_from_slice(&i.to_be_bytes()),
        TValue::Double(d) => out.extend_from_slice(&d.to_bits().to_be_bytes()),
        TValue::Binary(b) => {
            out.extend_from_slice(&len_i32(b.len()).to_be_bytes());
            out.extend_from_slice(b);
        }
        TValue::Struct(s) => write_struct(out, s),
        TValue::Map(kt, vt, entries) => {
            out.push(*kt);
            out.push(*vt);
            out.extend_from_slice(&len_i32(entries.len()).to_be_bytes());
            for (k, v) in entries {
                write_value(out, k);
                write_value(out, v);
            }
        }
        TValue::Set(et, items) | TValue::List(et, items) => {
            out.push(*et);
            out.extend_from_slice(&len_i32(items.len()).to_be_bytes());
            for i in items {
                write_value(out, i);
            }
        }
        TValue::Uuid(u) => out.extend_from_slice(u),
    }
}

fn len_i32(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// Write a struct (fields in order, then STOP).
pub fn write_struct(out: &mut Vec<u8>, s: &TStruct) {
    for (id, v) in &s.fields {
        out.push(v.ttype());
        out.extend_from_slice(&id.to_be_bytes());
        write_value(out, v);
    }
    out.push(ttype::STOP);
}

/// `TStandardClient.Send`: strict message header, `<method>_args{1: req}`.
pub fn encode_call(method: &str, seq_id: i32, req: TStruct) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(VERSION_1 | u32::from(CALL)).to_be_bytes());
    out.extend_from_slice(&len_i32(method.len()).to_be_bytes());
    out.extend_from_slice(method.as_bytes());
    out.extend_from_slice(&seq_id.to_be_bytes());
    let args = TStruct::new().with(1, TValue::Struct(req));
    write_struct(&mut out, &args);
    out
}

/// Encode a reply (used by the test mock server): `<method>_result{0: resp}`.
pub fn encode_reply(method: &str, seq_id: i32, resp: TStruct) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(VERSION_1 | u32::from(REPLY)).to_be_bytes());
    out.extend_from_slice(&len_i32(method.len()).to_be_bytes());
    out.extend_from_slice(method.as_bytes());
    out.extend_from_slice(&seq_id.to_be_bytes());
    let result = TStruct::new().with(0, TValue::Struct(resp));
    write_struct(&mut out, &result);
    out
}

// ---------------------------------------------------------------------------------------
// Decoding

/// A decoding failure (Go's Thrift protocol error texts are internal; these are their
/// meaning).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Eof,
    Invalid(&'static str),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Eof => f.write_str("EOF"),
            DecodeError::Invalid(m) => f.write_str(m),
        }
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Eof)?;
        let s = self.buf.get(self.pos..end).ok_or(DecodeError::Eof)?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> std::result::Result<u8, DecodeError> {
        Ok(self.take(1)?.first().copied().unwrap_or(0))
    }

    fn arr<const N: usize>(&mut self) -> std::result::Result<[u8; N], DecodeError> {
        let s = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }

    pub fn i32(&mut self) -> std::result::Result<i32, DecodeError> {
        Ok(i32::from_be_bytes(self.arr::<4>()?))
    }

    fn size(&mut self) -> std::result::Result<usize, DecodeError> {
        let n = self.i32()?;
        let n = usize::try_from(n).map_err(|_| DecodeError::Invalid("negative size"))?;
        if n > self.remaining() {
            return Err(DecodeError::Eof);
        }
        Ok(n)
    }

    pub fn string(&mut self) -> std::result::Result<Vec<u8>, DecodeError> {
        let n = self.size()?;
        Ok(self.take(n)?.to_vec())
    }

    fn value(&mut self, t: u8, depth: usize) -> std::result::Result<TValue, DecodeError> {
        if depth > MAX_DEPTH {
            return Err(DecodeError::Invalid("depth limit exceeded"));
        }
        Ok(match t {
            ttype::BOOL => TValue::Bool(self.u8()? == 1),
            ttype::BYTE => TValue::Byte(i8::from_be_bytes(self.arr::<1>()?)),
            ttype::I16 => TValue::I16(i16::from_be_bytes(self.arr::<2>()?)),
            ttype::I32 => TValue::I32(i32::from_be_bytes(self.arr::<4>()?)),
            ttype::I64 => TValue::I64(i64::from_be_bytes(self.arr::<8>()?)),
            ttype::DOUBLE => TValue::Double(f64::from_bits(u64::from_be_bytes(self.arr::<8>()?))),
            ttype::STRING => TValue::Binary(self.string()?),
            ttype::STRUCT => TValue::Struct(self.read_struct(depth + 1)?),
            ttype::MAP => {
                let kt = self.u8()?;
                let vt = self.u8()?;
                let n = self.i32()?;
                let n = usize::try_from(n).map_err(|_| DecodeError::Invalid("negative size"))?;
                let mut e = Vec::new();
                for _ in 0..n {
                    let k = self.value(kt, depth + 1)?;
                    let v = self.value(vt, depth + 1)?;
                    e.push((k, v));
                }
                TValue::Map(kt, vt, e)
            }
            ttype::SET | ttype::LIST => {
                let et = self.u8()?;
                let n = self.i32()?;
                let n = usize::try_from(n).map_err(|_| DecodeError::Invalid("negative size"))?;
                if n > self.remaining() {
                    return Err(DecodeError::Eof);
                }
                let mut items = Vec::with_capacity(n.min(1 << 16));
                for _ in 0..n {
                    items.push(self.value(et, depth + 1)?);
                }
                if t == ttype::SET {
                    TValue::Set(et, items)
                } else {
                    TValue::List(et, items)
                }
            }
            ttype::UUID => TValue::Uuid(self.arr::<16>()?),
            _ => return Err(DecodeError::Invalid("unknown data type")),
        })
    }

    pub fn read_struct(&mut self, depth: usize) -> std::result::Result<TStruct, DecodeError> {
        if depth > MAX_DEPTH {
            return Err(DecodeError::Invalid("depth limit exceeded"));
        }
        let mut s = TStruct::new();
        loop {
            let t = self.u8()?;
            if t == ttype::STOP {
                return Ok(s);
            }
            let id = i16::from_be_bytes(self.arr::<2>()?);
            let v = self.value(t, depth)?;
            s.fields.push((id, v));
        }
    }
}

/// A decoded message.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub name: String,
    pub mtype: u8,
    pub seq_id: i32,
    pub body: TStruct,
}

/// Read a message (strict or old-style header) and its body struct.
pub fn decode_message(buf: &[u8]) -> std::result::Result<Message, DecodeError> {
    let mut r = Reader::new(buf);
    let size = r.i32()?;
    let (name, mtype, seq_id);
    if size < 0 {
        let v = u32::from_be_bytes(size.to_be_bytes());
        if v & 0xffff_0000 != VERSION_1 {
            return Err(DecodeError::Invalid("Bad version in ReadMessageBegin"));
        }
        mtype = (v & 0xff) as u8;
        name = r.string()?;
        seq_id = r.i32()?;
    } else {
        let n = usize::try_from(size).map_err(|_| DecodeError::Invalid("size"))?;
        name = r.take(n)?.to_vec();
        mtype = r.u8()?;
        seq_id = r.i32()?;
    }
    let body = r.read_struct(0)?;
    Ok(Message {
        name: String::from_utf8_lossy(&name).into_owned(),
        mtype,
        seq_id,
        body,
    })
}

/// `TApplicationException` text (`Error()` is the message, or the default text of its type).
pub fn application_exception_text(s: &TStruct) -> String {
    let msg = s
        .get_binary(1)
        .map(|b| String::from_utf8_lossy(b).into_owned());
    let t = s.get_i32(2).unwrap_or(0);
    match msg {
        Some(m) if !m.is_empty() => m,
        _ => match t {
            1 => "Unknown method",
            2 => "Invalid message type",
            3 => "Wrong method name",
            4 => "Bad sequence ID",
            5 => "Missing result",
            6 => "Internal error",
            7 => "Protocol error",
            8 => "Invalid transform",
            9 => "Invalid protocol",
            10 => "Unsupported client type",
            _ => "Unknown Exception",
        }
        .to_string(),
    }
}
