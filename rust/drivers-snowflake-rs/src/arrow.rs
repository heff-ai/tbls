//! An Arrow IPC stream reader (the result format gosnowflake reads by default, arrow-go's
//! `ipc.Reader`): the schema and the record batches of every Arrow type (primitive, binary
//! and string, decimal, temporal, interval, list, map, struct, union, run-end encoded and
//! view layouts), dictionary batches, LZ4-frame and ZSTD body compression. Values are kept
//! as arrow-go holds them (raw values with a validity bitmap) for `crate::convert`.
//! A stream that is not valid Arrow fails with an error (arrow-go fails on it too).

use crate::errors::Result;

fn bad(why: &str) -> crate::errors::Error {
    crate::errors::go(format!("arrow/ipc: invalid message: {why}"))
}

/// A flatbuffers table view.
#[derive(Clone, Copy)]
struct Table<'a> {
    buf: &'a [u8],
    pos: usize,
}

fn rd_u32(b: &[u8], at: usize) -> Result<u32> {
    let s = b
        .get(at..at + 4)
        .ok_or_else(|| bad("truncated flatbuffer"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd_i32(b: &[u8], at: usize) -> Result<i32> {
    rd_u32(b, at).map(|v| v as i32)
}

fn rd_u16(b: &[u8], at: usize) -> Result<u16> {
    let s = b
        .get(at..at + 2)
        .ok_or_else(|| bad("truncated flatbuffer"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn rd_i64(b: &[u8], at: usize) -> Result<i64> {
    let s = b
        .get(at..at + 8)
        .ok_or_else(|| bad("truncated flatbuffer"))?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Ok(i64::from_le_bytes(a))
}

impl<'a> Table<'a> {
    fn root(buf: &'a [u8]) -> Result<Self> {
        let off = rd_u32(buf, 0)? as usize;
        Ok(Table { buf, pos: off })
    }

    /// The position of field `i`, if present.
    fn field(&self, i: usize) -> Result<Option<usize>> {
        let soff = rd_i32(self.buf, self.pos)?;
        let vt = (self.pos as i64 - i64::from(soff)) as usize;
        let vt_size = rd_u16(self.buf, vt)? as usize;
        let slot = 4 + 2 * i;
        if slot + 2 > vt_size {
            return Ok(None);
        }
        let o = rd_u16(self.buf, vt + slot)? as usize;
        Ok((o != 0).then_some(self.pos + o))
    }

    fn u8(&self, i: usize, default: u8) -> Result<u8> {
        match self.field(i)? {
            Some(p) => self.buf.get(p).copied().ok_or_else(|| bad("truncated")),
            None => Ok(default),
        }
    }

    fn i16(&self, i: usize, default: i16) -> Result<i16> {
        match self.field(i)? {
            Some(p) => rd_u16(self.buf, p).map(|v| v as i16),
            None => Ok(default),
        }
    }

    fn i32(&self, i: usize, default: i32) -> Result<i32> {
        match self.field(i)? {
            Some(p) => rd_i32(self.buf, p),
            None => Ok(default),
        }
    }

    fn i64(&self, i: usize, default: i64) -> Result<i64> {
        match self.field(i)? {
            Some(p) => rd_i64(self.buf, p),
            None => Ok(default),
        }
    }

    fn deref(&self, p: usize) -> Result<usize> {
        Ok(p + rd_u32(self.buf, p)? as usize)
    }

    fn table(&self, i: usize) -> Result<Option<Table<'a>>> {
        match self.field(i)? {
            Some(p) => Ok(Some(Table {
                buf: self.buf,
                pos: self.deref(p)?,
            })),
            None => Ok(None),
        }
    }

    /// (start of elements, length) of a vector field.
    fn vector(&self, i: usize) -> Result<Option<(usize, usize)>> {
        match self.field(i)? {
            Some(p) => {
                let v = self.deref(p)?;
                Ok(Some((v + 4, rd_u32(self.buf, v)? as usize)))
            }
            None => Ok(None),
        }
    }

    /// A string field (`None` when absent).
    fn string(&self, i: usize) -> Result<Option<String>> {
        match self.field(i)? {
            Some(p) => {
                let v = self.deref(p)?;
                let len = rd_u32(self.buf, v)? as usize;
                let b = self
                    .buf
                    .get(v + 4..v + 4 + len)
                    .ok_or_else(|| bad("truncated string"))?;
                Ok(Some(schema_rs::gostr::from_go_bytes(b).into_owned()))
            }
            None => Ok(None),
        }
    }

    fn vector_table(&self, i: usize, k: usize) -> Result<Table<'a>> {
        let (start, len) = self.vector(i)?.ok_or_else(|| bad("missing vector"))?;
        if k >= len {
            return Err(bad("vector index"));
        }
        let p = start + 4 * k;
        Ok(Table {
            buf: self.buf,
            pos: self.deref(p)?,
        })
    }
}

/// A schema field: name, nullability, type.
#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub name: String,
    pub nullable: bool,
    pub ty: ArrowType,
}

/// `arrow.TimeUnit`: 0 s, 1 ms, 2 us, 3 ns.
fn unit_str(u: i16) -> &'static str {
    ["s", "ms", "us", "ns"][(u as usize) & 3]
}

/// The Arrow type of a field (arrow-go's `arrow.DataType`).
#[derive(Debug, Clone, PartialEq)]
pub enum ArrowType {
    Null,
    Bool,
    Int {
        bits: u8,
        signed: bool,
    },
    /// 16, 32 or 64 bits.
    Float(u8),
    Utf8,
    LargeUtf8,
    Binary,
    LargeBinary,
    FixedSizeBinary(i32),
    Date32,
    Date64,
    Time {
        bits: u8,
        unit: i16,
    },
    Timestamp {
        unit: i16,
        tz: Option<String>,
    },
    Duration(i16),
    /// 0 year-month, 1 day-time, 2 month-day-nano.
    Interval(i16),
    Decimal {
        precision: i32,
        scale: i32,
        bits: i32,
    },
    List(Box<Field>),
    LargeList(Box<Field>),
    FixedSizeList(Box<Field>, i32),
    ListView(Box<Field>),
    LargeListView(Box<Field>),
    Struct(Vec<Field>),
    /// The `entries` struct field (key, value) and `keysSorted`.
    Map(Box<Field>, bool),
    Union {
        dense: bool,
        ids: Vec<i32>,
        fields: Vec<Field>,
    },
    RunEndEncoded(Box<Field>, Box<Field>),
    Utf8View,
    BinaryView,
    /// A dictionary-encoded field: the index type and the value type.
    Dictionary {
        id: i64,
        index: Box<ArrowType>,
        value: Box<ArrowType>,
    },
}

impl ArrowType {
    /// `arrow.DataType.String()`.
    pub fn go_string(&self) -> String {
        let field = |f: &Field| f.ty.go_string();
        let elem = |kind: &str, f: &Field| {
            if f.nullable {
                format!("{kind}<{}: {}, nullable>", f.name, field(f))
            } else {
                format!("{kind}<{}: {}>", f.name, field(f))
            }
        };
        match self {
            ArrowType::Null => "null".into(),
            ArrowType::Bool => "bool".into(),
            ArrowType::Int { bits, signed } => {
                format!("{}int{bits}", if *signed { "" } else { "u" })
            }
            ArrowType::Float(b) => format!("float{b}"),
            ArrowType::Utf8 => "utf8".into(),
            ArrowType::LargeUtf8 => "large_utf8".into(),
            ArrowType::Binary => "binary".into(),
            ArrowType::LargeBinary => "large_binary".into(),
            ArrowType::FixedSizeBinary(w) => format!("fixed_size_binary[{w}]"),
            ArrowType::Date32 => "date32".into(),
            ArrowType::Date64 => "date64".into(),
            ArrowType::Time { bits, unit } => format!("time{bits}[{}]", unit_str(*unit)),
            ArrowType::Timestamp { unit, tz: None } => format!("timestamp[{}]", unit_str(*unit)),
            ArrowType::Timestamp { unit, tz: Some(z) } => {
                format!("timestamp[{}, tz={z}]", unit_str(*unit))
            }
            ArrowType::Duration(u) => format!("duration[{}]", unit_str(*u)),
            ArrowType::Interval(0) => "month_interval".into(),
            ArrowType::Interval(1) => "day_time_interval".into(),
            ArrowType::Interval(_) => "month_day_nano_interval".into(),
            ArrowType::Decimal {
                precision,
                scale,
                bits,
            } => {
                let name = match bits {
                    32 => "decimal32",
                    64 => "decimal64",
                    256 => "decimal256",
                    _ => "decimal",
                };
                format!("{name}({precision}, {scale})")
            }
            ArrowType::List(f) => elem("list", f),
            ArrowType::LargeList(f) => format!("large_{}", elem("list", f)),
            ArrowType::FixedSizeList(f, n) => format!("{}[{n}]", elem("fixed_size_list", f)),
            ArrowType::ListView(f) => elem("list_view", f),
            ArrowType::LargeListView(f) => format!("large_{}", elem("list_view", f)),
            ArrowType::Struct(fs) => {
                let parts: Vec<String> = fs
                    .iter()
                    .map(|f| format!("{}: {}", f.name, field(f)))
                    .collect();
                format!("struct<{}>", parts.join(", "))
            }
            ArrowType::Map(entries, sorted) => {
                let (k, v) = match &entries.ty {
                    ArrowType::Struct(kv) if kv.len() >= 2 => (&kv[0], &kv[1]),
                    _ => return "map<>".into(),
                };
                let mut o = format!("map<{}, {}", field(k), field(v));
                if *sorted {
                    o.push_str(", keys_sorted");
                }
                o.push_str(if v.nullable {
                    ", items_nullable"
                } else {
                    ", items_non_nullable"
                });
                o.push('>');
                o
            }
            ArrowType::Union { dense, ids, fields } => {
                let parts: Vec<String> = fields
                    .iter()
                    .zip(ids)
                    .map(|(f, id)| {
                        let n = if f.nullable { ", nullable" } else { "" };
                        format!("{}: type={}={id}{n}", f.name, field(f))
                    })
                    .collect();
                format!(
                    "{}<{}>",
                    if *dense {
                        "dense_union"
                    } else {
                        "sparse_union"
                    },
                    parts.join(", ")
                )
            }
            ArrowType::RunEndEncoded(r, v) => format!(
                "run_end_encoded<run_ends: {}, values: {}>",
                field(r),
                field(v)
            ),
            ArrowType::Utf8View => "string_view".into(),
            ArrowType::BinaryView => "binary_view".into(),
            ArrowType::Dictionary { index, value, .. } => format!(
                "dictionary<values={}, indices={}, ordered=false>",
                value.go_string(),
                index.go_string()
            ),
        }
    }

    /// The Go type of arrow-go's array for this type (`%T`, in type-assertion panics).
    pub fn array_type(&self) -> String {
        let s = match self {
            ArrowType::Null => "Null",
            ArrowType::Bool => "Boolean",
            ArrowType::Int { bits, signed } => {
                return format!("*array.{}nt{bits}", if *signed { "I" } else { "Ui" });
            }
            ArrowType::Float(b) => return format!("*array.Float{b}"),
            ArrowType::Utf8 => "String",
            ArrowType::LargeUtf8 => "LargeString",
            ArrowType::Binary => "Binary",
            ArrowType::LargeBinary => "LargeBinary",
            ArrowType::FixedSizeBinary(_) => "FixedSizeBinary",
            ArrowType::Date32 => "Date32",
            ArrowType::Date64 => "Date64",
            ArrowType::Time { bits: 32, .. } => "Time32",
            ArrowType::Time { .. } => "Time64",
            ArrowType::Timestamp { .. } => "Timestamp",
            ArrowType::Duration(_) => "Duration",
            ArrowType::Interval(0) => "MonthInterval",
            ArrowType::Interval(1) => "DayTimeInterval",
            ArrowType::Interval(_) => "MonthDayNanoInterval",
            ArrowType::Decimal { bits, .. } => {
                return format!("*array.Decimal{bits}");
            }
            ArrowType::List(_) => "List",
            ArrowType::LargeList(_) => "LargeList",
            ArrowType::FixedSizeList(..) => "FixedSizeList",
            ArrowType::ListView(_) => "ListView",
            ArrowType::LargeListView(_) => "LargeListView",
            ArrowType::Struct(_) => "Struct",
            ArrowType::Map(..) => "Map",
            ArrowType::Union { dense: true, .. } => "DenseUnion",
            ArrowType::Union { .. } => "SparseUnion",
            ArrowType::RunEndEncoded(..) => "RunEndEncoded",
            ArrowType::Utf8View => "StringView",
            ArrowType::BinaryView => "BinaryView",
            ArrowType::Dictionary { .. } => "Dictionary",
        };
        format!("*array.{s}")
    }
}

/// The values of a decoded column (raw values, also under null slots, as arrow-go keeps
/// them).
#[derive(Debug, Clone, PartialEq)]
pub enum Data {
    None,
    Ints(Vec<i64>),
    UInts(Vec<u64>),
    Floats(Vec<f64>),
    Bools(Vec<bool>),
    Bytes(Vec<Vec<u8>>),
    Decimals(Vec<i128>),
    /// Struct, union and run-end encoded children.
    Children(Vec<Column>),
    /// List-like: (start, end) of each row in the child.
    List(Vec<(usize, usize)>, Box<Column>),
}

/// A decoded column of a record batch.
#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    pub ty: ArrowType,
    pub valid: Vec<bool>,
    pub data: Data,
}

impl Column {
    pub fn len(&self) -> usize {
        self.valid.len()
    }

    pub fn is_empty(&self) -> bool {
        self.valid.is_empty()
    }

    /// `arrow.Array.IsNull(i)`.
    pub fn is_null(&self, i: usize) -> bool {
        self.valid.get(i).is_some_and(|v| !v)
    }

    /// The signed integer of row `i` (`Value(i)` of an `Int*` array).
    pub fn int(&self, i: usize) -> Option<i64> {
        match &self.data {
            Data::Ints(v) => v.get(i).copied(),
            _ => None,
        }
    }

    pub fn bytes(&self, i: usize) -> Option<&[u8]> {
        match &self.data {
            Data::Bytes(v) => v.get(i).map(Vec::as_slice),
            _ => None,
        }
    }

    pub fn children(&self) -> &[Column] {
        match &self.data {
            Data::Children(c) => c,
            _ => &[],
        }
    }
}

/// One record batch: its columns.
pub type Batch = Vec<Column>;

/// The schema field `f` (a `Field` table).
fn field(f: &Table<'_>) -> Result<Field> {
    let name = f.string(0)?.unwrap_or_default();
    let nullable = f.u8(1, 0)? != 0;
    let type_type = f.u8(2, 0)?;
    let ty = f.table(3)?;
    let n_children = f.vector(5)?.map(|(_, l)| l).unwrap_or(0);
    let mut children = Vec::with_capacity(n_children);
    for k in 0..n_children {
        children.push(field(&f.vector_table(5, k)?)?);
    }
    let child = |k: usize| -> Result<Box<Field>> {
        children
            .get(k)
            .cloned()
            .map(Box::new)
            .ok_or_else(|| bad("missing child field"))
    };
    let int = |i: usize, d: i32| -> Result<i32> {
        match &ty {
            Some(t) => t.i32(i, d),
            None => Ok(d),
        }
    };
    let short = |i: usize, d: i16| -> Result<i16> {
        match &ty {
            Some(t) => t.i16(i, d),
            None => Ok(d),
        }
    };
    let flag = |i: usize| -> Result<bool> {
        match &ty {
            Some(t) => Ok(t.u8(i, 0)? != 0),
            None => Ok(false),
        }
    };
    let mut t = match type_type {
        1 => ArrowType::Null,
        2 => {
            let bits = int(0, 0)?;
            if !matches!(bits, 8 | 16 | 32 | 64) {
                return Err(bad("integer width"));
            }
            ArrowType::Int {
                bits: bits as u8,
                signed: flag(1)?,
            }
        }
        3 => ArrowType::Float(match short(0, 0)? {
            0 => 16,
            1 => 32,
            _ => 64,
        }),
        4 => ArrowType::Binary,
        5 => ArrowType::Utf8,
        6 => ArrowType::Bool,
        7 => ArrowType::Decimal {
            precision: int(0, 0)?,
            scale: int(1, 0)?,
            bits: int(2, 128)?,
        },
        8 => {
            if short(0, 1)? == 0 {
                ArrowType::Date32
            } else {
                ArrowType::Date64
            }
        }
        9 => ArrowType::Time {
            bits: if int(1, 32)? == 64 { 64 } else { 32 },
            unit: short(0, 1)?,
        },
        10 => ArrowType::Timestamp {
            unit: short(0, 0)?,
            tz: match &ty {
                Some(t) => t.string(1)?.filter(|z| !z.is_empty()),
                None => None,
            },
        },
        11 => ArrowType::Interval(short(0, 0)?),
        12 => ArrowType::List(child(0)?),
        13 => ArrowType::Struct(children.clone()),
        14 => {
            let dense = short(0, 0)? == 1;
            let ids = match &ty {
                Some(t) => match t.vector(1)? {
                    Some((start, len)) => (0..len)
                        .map(|k| rd_i32(t.buf, start + 4 * k))
                        .collect::<Result<Vec<_>>>()?,
                    None => (0..children.len() as i32).collect(),
                },
                None => (0..children.len() as i32).collect(),
            };
            ArrowType::Union {
                dense,
                ids,
                fields: children.clone(),
            }
        }
        15 => ArrowType::FixedSizeBinary(int(0, 0)?),
        16 => ArrowType::FixedSizeList(child(0)?, int(0, 0)?),
        17 => ArrowType::Map(child(0)?, flag(0)?),
        18 => ArrowType::Duration(short(0, 1)?),
        19 => ArrowType::LargeBinary,
        20 => ArrowType::LargeUtf8,
        21 => ArrowType::LargeList(child(0)?),
        22 => ArrowType::RunEndEncoded(child(0)?, child(1)?),
        23 => ArrowType::BinaryView,
        24 => ArrowType::Utf8View,
        25 => ArrowType::ListView(child(0)?),
        26 => ArrowType::LargeListView(child(0)?),
        other => return Err(bad(&format!("unknown type {other}"))),
    };
    if let Some(d) = f.table(4)? {
        // DictionaryEncoding: id, indexType (Int), isOrdered.
        let id = d.i64(0, 0)?;
        let index = match d.table(1)? {
            Some(it) => ArrowType::Int {
                bits: it.i32(0, 32)? as u8,
                signed: it.u8(1, 0)? != 0,
            },
            None => ArrowType::Int {
                bits: 32,
                signed: true,
            },
        };
        t = ArrowType::Dictionary {
            id,
            index: Box::new(index),
            value: Box::new(t),
        };
    }
    Ok(Field {
        name,
        nullable,
        ty: t,
    })
}

/// Reads one column of type `ty` from the batch's nodes and buffers (pre-order).
struct BatchReader<'a> {
    meta: &'a [u8],
    body: &'a [u8],
    nodes: (usize, usize),
    bufs: (usize, usize),
    variadic: Vec<i64>,
    node: usize,
    buf: usize,
    /// Body compression codec: none, 0 LZ4 frame, 1 ZSTD.
    codec: Option<i8>,
    dicts: &'a std::collections::BTreeMap<i64, Column>,
}

fn validity_of(bitmap: &[u8], null_count: i64, len: usize) -> Vec<bool> {
    (0..len)
        .map(|r| {
            null_count == 0
                || bitmap.is_empty()
                || bitmap.get(r / 8).is_some_and(|b| b & (1 << (r % 8)) != 0)
        })
        .collect()
}

fn word<const N: usize>(data: &[u8], r: usize) -> Result<[u8; N]> {
    let s = data
        .get(r * N..(r + 1) * N)
        .ok_or_else(|| bad("value out of the data buffer"))?;
    let mut a = [0u8; N];
    a.copy_from_slice(s);
    Ok(a)
}

impl<'a> BatchReader<'a> {
    fn next_node(&mut self) -> Result<(usize, i64)> {
        if self.node >= self.nodes.1 {
            return Err(bad("node count"));
        }
        let at = self.nodes.0 + 16 * self.node;
        self.node += 1;
        let len = usize::try_from(rd_i64(self.meta, at)?).map_err(|_| bad("node length"))?;
        Ok((len, rd_i64(self.meta, at + 8)?))
    }

    fn next_buf(&mut self) -> Result<std::borrow::Cow<'a, [u8]>> {
        if self.buf >= self.bufs.1 {
            return Err(bad("buffer count"));
        }
        let at = self.bufs.0 + 16 * self.buf;
        self.buf += 1;
        let off = usize::try_from(rd_i64(self.meta, at)?).map_err(|_| bad("buffer offset"))?;
        let l = usize::try_from(rd_i64(self.meta, at + 8)?).map_err(|_| bad("buffer length"))?;
        let end = off.checked_add(l).ok_or_else(|| bad("buffer length"))?;
        let raw = self
            .body
            .get(off..end)
            .ok_or_else(|| bad("buffer out of the body"))?;
        let Some(codec) = self.codec else {
            return Ok(std::borrow::Cow::Borrowed(raw));
        };
        if raw.is_empty() {
            return Ok(std::borrow::Cow::Borrowed(raw));
        }
        // The uncompressed length (-1: the buffer is not compressed), then the data.
        let n = rd_i64(raw, 0)?;
        let rest = &raw[8..];
        if n == -1 {
            return Ok(std::borrow::Cow::Borrowed(rest));
        }
        let out = match codec {
            0 => {
                use std::io::Read;
                let mut d = lz4_flex::frame::FrameDecoder::new(rest);
                let mut v = Vec::new();
                d.read_to_end(&mut v)
                    .map_err(|e| crate::errors::go(format!("arrow/ipc: lz4: {e}")))?;
                v
            }
            _ => {
                use std::io::Read;
                let mut d = ruzstd::decoding::StreamingDecoder::new(rest)
                    .map_err(|e| crate::errors::go(format!("arrow/ipc: zstd: {e}")))?;
                let mut v = Vec::new();
                d.read_to_end(&mut v)
                    .map_err(|e| crate::errors::go(format!("arrow/ipc: zstd: {e}")))?;
                v
            }
        };
        if out.len() as i64 != n {
            return Err(bad("decompressed buffer length"));
        }
        Ok(std::borrow::Cow::Owned(out))
    }

    fn offsets(&mut self, len: usize, large: bool) -> Result<Vec<usize>> {
        let b = self.next_buf()?;
        let mut v = Vec::with_capacity(len + 1);
        for r in 0..=len {
            let o = if large {
                i64::from_le_bytes(word::<8>(&b, r)?)
            } else {
                i64::from(i32::from_le_bytes(word::<4>(&b, r)?))
            };
            if len == 0 && b.is_empty() {
                v.push(0);
                continue;
            }
            v.push(usize::try_from(o).map_err(|_| bad("offsets"))?);
        }
        Ok(v)
    }

    fn column(&mut self, ty: &ArrowType, length: usize) -> Result<Column> {
        if let ArrowType::Dictionary { id, index, value } = ty {
            // The indices, resolved against the dictionary batch's values.
            let idx = self.column(index, length)?;
            let dict = self
                .dicts
                .get(id)
                .ok_or_else(|| bad("dictionary batch missing"))?;
            return Ok(take(&idx, dict, value));
        }
        let (len, null_count) = self.next_node()?;
        if len != length {
            return Err(bad("column length differs from the batch length"));
        }
        let col = |valid: Vec<bool>, data: Data| Column {
            ty: ty.clone(),
            valid,
            data,
        };
        Ok(match ty {
            ArrowType::Null => col(vec![false; len], Data::None),
            ArrowType::Union { dense, fields, .. } => {
                let types = self.next_buf()?;
                if *dense {
                    let _ = self.next_buf()?;
                }
                let mut c = Vec::with_capacity(fields.len());
                for f in fields {
                    let n = if *dense {
                        // Children of a dense union have their own lengths.
                        let save = self.node;
                        let (cl, _) = self.next_node()?;
                        self.node = save;
                        cl
                    } else {
                        len
                    };
                    c.push(self.column(&f.ty, n)?);
                }
                let _ = types;
                col(vec![true; len], Data::Children(c))
            }
            ArrowType::RunEndEncoded(r, v) => {
                let save = self.node;
                let (rl, _) = self.next_node()?;
                self.node = save;
                let runs = self.column(&r.ty, rl)?;
                let save = self.node;
                let (vl, _) = self.next_node()?;
                self.node = save;
                let values = self.column(&v.ty, vl)?;
                col(vec![true; len], Data::Children(vec![runs, values]))
            }
            _ => {
                let bitmap = self.next_buf()?;
                let valid = validity_of(&bitmap, null_count, len);
                let data = match ty {
                    ArrowType::Bool => {
                        let b = self.next_buf()?;
                        let mut v = Vec::with_capacity(len);
                        for r in 0..len {
                            let byte = b
                                .get(r / 8)
                                .ok_or_else(|| bad("bool out of the data buffer"))?;
                            v.push(byte & (1 << (r % 8)) != 0);
                        }
                        Data::Bools(v)
                    }
                    ArrowType::Int { bits, signed } => {
                        let b = self.next_buf()?;
                        if *signed {
                            let mut v = Vec::with_capacity(len);
                            for r in 0..len {
                                v.push(match bits {
                                    8 => i64::from(word::<1>(&b, r)?[0] as i8),
                                    16 => i64::from(i16::from_le_bytes(word::<2>(&b, r)?)),
                                    32 => i64::from(i32::from_le_bytes(word::<4>(&b, r)?)),
                                    _ => i64::from_le_bytes(word::<8>(&b, r)?),
                                });
                            }
                            Data::Ints(v)
                        } else {
                            let mut v = Vec::with_capacity(len);
                            for r in 0..len {
                                v.push(match bits {
                                    8 => u64::from(word::<1>(&b, r)?[0]),
                                    16 => u64::from(u16::from_le_bytes(word::<2>(&b, r)?)),
                                    32 => u64::from(u32::from_le_bytes(word::<4>(&b, r)?)),
                                    _ => u64::from_le_bytes(word::<8>(&b, r)?),
                                });
                            }
                            Data::UInts(v)
                        }
                    }
                    ArrowType::Float(bits) => {
                        let b = self.next_buf()?;
                        let mut v = Vec::with_capacity(len);
                        for r in 0..len {
                            v.push(match bits {
                                16 => 0.0,
                                32 => f64::from(f32::from_le_bytes(word::<4>(&b, r)?)),
                                _ => f64::from_le_bytes(word::<8>(&b, r)?),
                            });
                        }
                        Data::Floats(v)
                    }
                    ArrowType::Date32 | ArrowType::Time { bits: 32, .. } => {
                        let b = self.next_buf()?;
                        let mut v = Vec::with_capacity(len);
                        for r in 0..len {
                            v.push(i64::from(i32::from_le_bytes(word::<4>(&b, r)?)));
                        }
                        Data::Ints(v)
                    }
                    ArrowType::Date64
                    | ArrowType::Time { .. }
                    | ArrowType::Timestamp { .. }
                    | ArrowType::Duration(_) => {
                        let b = self.next_buf()?;
                        let mut v = Vec::with_capacity(len);
                        for r in 0..len {
                            v.push(i64::from_le_bytes(word::<8>(&b, r)?));
                        }
                        Data::Ints(v)
                    }
                    ArrowType::Decimal { bits, .. } => {
                        let b = self.next_buf()?;
                        let w = (*bits as usize / 8).max(1);
                        let mut v = Vec::with_capacity(len);
                        for r in 0..len {
                            let s = b
                                .get(r * w..(r + 1) * w)
                                .ok_or_else(|| bad("value out of the data buffer"))?;
                            // The low 128 bits, sign-extended (only decimal128 is read).
                            let mut a = [if s.last().is_some_and(|x| x & 0x80 != 0) {
                                0xff
                            } else {
                                0
                            }; 16];
                            for (k, x) in s.iter().take(16).enumerate() {
                                a[k] = *x;
                            }
                            v.push(i128::from_le_bytes(a));
                        }
                        Data::Decimals(v)
                    }
                    ArrowType::FixedSizeBinary(_) | ArrowType::Interval(_) => {
                        let w = match ty {
                            ArrowType::FixedSizeBinary(w) => (*w).max(0) as usize,
                            ArrowType::Interval(0) => 4,
                            ArrowType::Interval(1) => 8,
                            _ => 16,
                        };
                        let b = self.next_buf()?;
                        let mut v = Vec::with_capacity(len);
                        for r in 0..len {
                            v.push(
                                b.get(r * w..(r + 1) * w)
                                    .ok_or_else(|| bad("value out of the data buffer"))?
                                    .to_vec(),
                            );
                        }
                        Data::Bytes(v)
                    }
                    ArrowType::Utf8
                    | ArrowType::Binary
                    | ArrowType::LargeUtf8
                    | ArrowType::LargeBinary => {
                        let large = matches!(ty, ArrowType::LargeUtf8 | ArrowType::LargeBinary);
                        let offs = self.offsets(len, large)?;
                        let values = self.next_buf()?;
                        let mut v = Vec::with_capacity(len);
                        for r in 0..len {
                            let (a, b) = (offs[r], offs[r + 1]);
                            if b < a {
                                return Err(bad("offsets"));
                            }
                            v.push(
                                values
                                    .get(a..b)
                                    .ok_or_else(|| bad("string out of the data buffer"))?
                                    .to_vec(),
                            );
                        }
                        Data::Bytes(v)
                    }
                    ArrowType::Utf8View | ArrowType::BinaryView => {
                        let views = self.next_buf()?;
                        let n = self.variadic.first().copied().unwrap_or(0);
                        if !self.variadic.is_empty() {
                            self.variadic.remove(0);
                        }
                        let mut bufs = Vec::new();
                        for _ in 0..n {
                            bufs.push(self.next_buf()?.into_owned());
                        }
                        let mut v = Vec::with_capacity(len);
                        for r in 0..len {
                            let w = word::<16>(&views, r)?;
                            let l = i32::from_le_bytes([w[0], w[1], w[2], w[3]]).max(0) as usize;
                            if l <= 12 {
                                v.push(w[4..4 + l].to_vec());
                            } else {
                                let bi = i32::from_le_bytes([w[8], w[9], w[10], w[11]]) as usize;
                                let off = i32::from_le_bytes([w[12], w[13], w[14], w[15]]) as usize;
                                v.push(
                                    bufs.get(bi)
                                        .and_then(|b| b.get(off..off + l))
                                        .ok_or_else(|| bad("view out of the data buffers"))?
                                        .to_vec(),
                                );
                            }
                        }
                        Data::Bytes(v)
                    }
                    ArrowType::List(f) | ArrowType::LargeList(f) | ArrowType::Map(f, _) => {
                        let large = matches!(ty, ArrowType::LargeList(_));
                        let offs = self.offsets(len, large)?;
                        let child_len = offs.last().copied().unwrap_or(0);
                        let save = self.node;
                        let (cl, _) = self.next_node()?;
                        self.node = save;
                        let _ = child_len;
                        let child = self.column(&f.ty, cl)?;
                        let spans = (0..len).map(|r| (offs[r], offs[r + 1])).collect();
                        Data::List(spans, Box::new(child))
                    }
                    ArrowType::ListView(f) | ArrowType::LargeListView(f) => {
                        let large = matches!(ty, ArrowType::LargeListView(_));
                        let offs = self.offsets(len.saturating_sub(1), large)?;
                        let sizes = self.offsets(len.saturating_sub(1), large)?;
                        let save = self.node;
                        let (cl, _) = self.next_node()?;
                        self.node = save;
                        let child = self.column(&f.ty, cl)?;
                        let spans = (0..len)
                            .map(|r| {
                                let a = offs.get(r).copied().unwrap_or(0);
                                (a, a + sizes.get(r).copied().unwrap_or(0))
                            })
                            .collect();
                        Data::List(spans, Box::new(child))
                    }
                    ArrowType::FixedSizeList(f, n) => {
                        let n = (*n).max(0) as usize;
                        let child = self.column(&f.ty, len * n)?;
                        let spans = (0..len).map(|r| (r * n, (r + 1) * n)).collect();
                        Data::List(spans, Box::new(child))
                    }
                    ArrowType::Struct(fs) => {
                        let mut c = Vec::with_capacity(fs.len());
                        for f in fs {
                            c.push(self.column(&f.ty, length)?);
                        }
                        Data::Children(c)
                    }
                    _ => Data::None,
                };
                col(valid, data)
            }
        })
    }
}

/// A dictionary-encoded column decoded (`take` of the dictionary's values by index).
fn take(idx: &Column, dict: &Column, value_ty: &ArrowType) -> Column {
    let n = idx.len();
    let index = |r: usize| -> usize {
        match &idx.data {
            Data::Ints(v) => v.get(r).copied().unwrap_or(0).max(0) as usize,
            Data::UInts(v) => v.get(r).copied().unwrap_or(0) as usize,
            _ => 0,
        }
    };
    let valid: Vec<bool> = (0..n)
        .map(|r| idx.valid.get(r).copied().unwrap_or(false) && !dict.is_null(index(r)))
        .collect();
    let data = match &dict.data {
        Data::Ints(v) => Data::Ints(
            (0..n)
                .map(|r| v.get(index(r)).copied().unwrap_or(0))
                .collect(),
        ),
        Data::UInts(v) => Data::UInts(
            (0..n)
                .map(|r| v.get(index(r)).copied().unwrap_or(0))
                .collect(),
        ),
        Data::Floats(v) => Data::Floats(
            (0..n)
                .map(|r| v.get(index(r)).copied().unwrap_or(0.0))
                .collect(),
        ),
        Data::Bools(v) => Data::Bools(
            (0..n)
                .map(|r| v.get(index(r)).copied().unwrap_or(false))
                .collect(),
        ),
        Data::Bytes(v) => Data::Bytes(
            (0..n)
                .map(|r| v.get(index(r)).cloned().unwrap_or_default())
                .collect(),
        ),
        Data::Decimals(v) => Data::Decimals(
            (0..n)
                .map(|r| v.get(index(r)).copied().unwrap_or(0))
                .collect(),
        ),
        _ => Data::None,
    };
    Column {
        ty: ArrowType::Dictionary {
            id: 0,
            index: Box::new(idx.ty.clone()),
            value: Box::new(value_ty.clone()),
        },
        valid,
        data,
    }
}

/// A stream as arrow-go's `ipc.Reader` reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Stream {
    pub fields: Vec<Field>,
    pub batches: Vec<Batch>,
    /// `Reader.Err()` after the last batch (the stream ended inside a message), Go's text.
    pub err: Option<String>,
}

/// `io.ReadFull` of `n` bytes at `pos` of `data`, the bytes the reader got before
/// `body_err` (`None`: the body ended cleanly, `io.EOF`). `Err(text)`: Go's error text and
/// whether it is `io.EOF`.
fn read_full<'a>(
    data: &'a [u8],
    pos: &mut usize,
    n: usize,
    body_err: Option<&str>,
) -> std::result::Result<&'a [u8], (String, bool)> {
    let avail = data.len() - *pos;
    if avail >= n {
        let s = &data[*pos..*pos + n];
        *pos += n;
        return Ok(s);
    }
    *pos = data.len();
    Err(match body_err {
        Some(e) => (e.to_string(), false),
        None if avail == 0 => ("EOF".to_string(), true),
        None => ("unexpected EOF".to_string(), false),
    })
}

/// One `messageReader.Message()`: `Ok(None)` at the end-of-stream marker,
/// `Err(Ok((text, is_eof)))` for Go's read errors, `Err(Err(_))` for malformed messages
/// (where arrow-go fails too).
type MessageResult<'a> = std::result::Result<
    Option<(Table<'a>, &'a [u8], &'a [u8])>,
    std::result::Result<(String, bool), crate::errors::Error>,
>;

fn message<'a>(data: &'a [u8], pos: &mut usize, body_err: Option<&str>) -> MessageResult<'a> {
    let go = |what: &str, (e, eof): (String, bool)| -> MessageResult<'a> {
        Err(Ok((format!("arrow/ipc: could not read {what}: {e}"), eof)))
    };
    let cid = match read_full(data, pos, 4, body_err) {
        Ok(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        Err(e) => return go("continuation indicator", e),
    };
    let len = match cid {
        0 => return Ok(None),
        0xFFFF_FFFF => match read_full(data, pos, 4, body_err) {
            Ok(b) => {
                let l = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if l == 0 {
                    return Ok(None);
                }
                l
            }
            Err(e) => return go("message length", e),
        },
        c => c as i32,
    };
    if len < 0 {
        return Err(Err(bad("negative metadata length (arrow-go panics)")));
    }
    let meta = match read_full(data, pos, len as usize, body_err) {
        Ok(m) => m,
        Err(e) => return go("message metadata", e),
    };
    let msg = Table::root(meta).map_err(Err)?;
    let body_len = msg.i64(3, 0).map_err(Err)?;
    let body_len = usize::try_from(body_len).map_err(|_| Err(bad("negative body length")))?;
    let body = match read_full(data, pos, body_len, body_err) {
        Ok(b) => b,
        Err(e) => return go("message body", e),
    };
    Ok(Some((msg, meta, body)))
}

/// arrow-go's `ipc.NewReader` + `Reader.Next` over a stream whose bytes are `data`, then
/// `body_err` (`None`: a clean end). `Ok(Err(text))`: `NewReader`'s error (reading the
/// schema), Go's text.
pub fn read_stream(
    data: &[u8],
    body_err: Option<&str>,
) -> Result<std::result::Result<Stream, String>> {
    let mut pos = 0usize;
    // readSchema
    let fields = match message(data, &mut pos, body_err) {
        Ok(Some((msg, _, _))) => {
            if msg.u8(1, 0)? != 1 {
                return Err(bad("first message is not a schema"));
            }
            let header = msg.table(2)?.ok_or_else(|| bad("message without header"))?;
            if header.i16(0, 0)? != 0 {
                return Err(bad("big-endian data"));
            }
            let n = header.vector(1)?.map(|(_, l)| l).unwrap_or(0);
            let mut f = Vec::with_capacity(n);
            for k in 0..n {
                f.push(field(&header.vector_table(1, k)?)?);
            }
            f
        }
        Ok(None) => {
            return Ok(Err(
                "arrow/ipc: could not read message schema: EOF".to_string()
            ));
        }
        Err(Ok((e, _))) => {
            return Ok(Err(format!(
                "arrow/ipc: could not read message schema: {e}"
            )));
        }
        Err(Err(u)) => return Err(u),
    };
    let mut batches: Vec<Batch> = Vec::new();
    let mut dicts: std::collections::BTreeMap<i64, Column> = std::collections::BTreeMap::new();
    let mut err = None;
    loop {
        let (msg, meta, body) = match message(data, &mut pos, body_err) {
            Ok(Some(m)) => m,
            Ok(None) => break,
            // Reader.next: an error that is io.EOF ends the stream cleanly.
            Err(Ok((_, true))) => break,
            Err(Ok((e, false))) => {
                err = Some(e);
                break;
            }
            Err(Err(u)) => return Err(u),
        };
        let header = msg.table(2)?.ok_or_else(|| bad("message without header"))?;
        match msg.u8(1, 0)? {
            3 => {
                let batch = record_batch(&header, meta, body, &fields, &dicts)?;
                batches.push(batch);
            }
            2 => {
                // DictionaryBatch: id, data (a record batch of one column), isDelta.
                let id = header.i64(0, 0)?;
                let rb = header
                    .table(1)?
                    .ok_or_else(|| bad("dictionary without data"))?;
                let value_ty =
                    find_dict_type(&fields, id).ok_or_else(|| bad("unknown dictionary id"))?;
                let vf = Field {
                    name: String::new(),
                    nullable: true,
                    ty: value_ty,
                };
                let mut cols = record_batch(&rb, meta, body, std::slice::from_ref(&vf), &dicts)?;
                let col = cols.pop().ok_or_else(|| bad("empty dictionary"))?;
                let delta = header.u8(2, 0)? != 0;
                match dicts.get_mut(&id) {
                    Some(old) if delta => append(old, col),
                    _ => {
                        dicts.insert(id, col);
                    }
                }
            }
            other => return Err(bad(&format!("message type {other}"))),
        }
    }
    Ok(Ok(Stream {
        fields,
        batches,
        err,
    }))
}

/// The value type of dictionary `id` among the schema's fields.
fn find_dict_type(fields: &[Field], id: i64) -> Option<ArrowType> {
    fn walk(t: &ArrowType, id: i64) -> Option<ArrowType> {
        match t {
            ArrowType::Dictionary { id: i, value, .. } if *i == id => Some((**value).clone()),
            ArrowType::Dictionary { value, .. } => walk(value, id),
            ArrowType::List(f)
            | ArrowType::LargeList(f)
            | ArrowType::FixedSizeList(f, _)
            | ArrowType::ListView(f)
            | ArrowType::LargeListView(f)
            | ArrowType::Map(f, _) => walk(&f.ty, id),
            ArrowType::Struct(fs) | ArrowType::Union { fields: fs, .. } => {
                fs.iter().find_map(|f| walk(&f.ty, id))
            }
            ArrowType::RunEndEncoded(a, b) => walk(&a.ty, id).or_else(|| walk(&b.ty, id)),
            _ => None,
        }
    }
    fields.iter().find_map(|f| walk(&f.ty, id))
}

/// A delta dictionary batch appended to the dictionary.
fn append(old: &mut Column, new: Column) {
    old.valid.extend(new.valid);
    match (&mut old.data, new.data) {
        (Data::Ints(a), Data::Ints(b)) => a.extend(b),
        (Data::UInts(a), Data::UInts(b)) => a.extend(b),
        (Data::Floats(a), Data::Floats(b)) => a.extend(b),
        (Data::Bools(a), Data::Bools(b)) => a.extend(b),
        (Data::Bytes(a), Data::Bytes(b)) => a.extend(b),
        (Data::Decimals(a), Data::Decimals(b)) => a.extend(b),
        _ => {}
    }
}

/// One `RecordBatch` message: the columns of `fields`.
fn record_batch(
    header: &Table<'_>,
    meta: &[u8],
    body: &[u8],
    fields: &[Field],
    dicts: &std::collections::BTreeMap<i64, Column>,
) -> Result<Batch> {
    let codec = match header.table(3)? {
        Some(c) => Some(c.u8(0, 0)? as i8),
        None => None,
    };
    let variadic = match header.vector(4)? {
        Some((start, len)) => (0..len)
            .map(|k| rd_i64(header.buf, start + 8 * k))
            .collect::<Result<Vec<_>>>()?,
        None => Vec::new(),
    };
    let length = usize::try_from(header.i64(0, 0)?).map_err(|_| bad("length"))?;
    let mut r = BatchReader {
        meta,
        body,
        nodes: header.vector(1)?.unwrap_or((0, 0)),
        bufs: header.vector(2)?.unwrap_or((0, 0)),
        variadic,
        node: 0,
        buf: 0,
        codec,
        dicts,
    };
    let mut batch = Vec::with_capacity(fields.len());
    for f in fields {
        batch.push(r.column(&f.ty, length)?);
    }
    if r.node != r.nodes.1 || r.buf != r.bufs.1 {
        return Err(bad("node/buffer count"));
    }
    Ok(batch)
}
