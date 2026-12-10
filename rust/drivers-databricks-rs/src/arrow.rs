//! Arrow IPC stream reading (the parts of `github.com/apache/arrow/go/v12/arrow/ipc` the
//! databricks-sql-go Arrow row scanner uses) and the Go driver-value conversion of
//! `internal/rows/arrowbased/columnValues.go`. Flatbuffers are read by hand.
//!
//! Supported column types: Null, Bool, Int8..64 (signed), Float32/64, Utf8, Binary,
//! Decimal128, Date32, Timestamp, List, Struct, Map. Values whose Go conversion is not
//! reproduced (dates, timestamps, floats in string contexts) become [`Value::Unsupported`]
//! and only fail when a row holding them is scanned. Dictionary-encoded, compressed or
//! malformed streams are `Unsupported`.

use schema_rs::{Error, Result};

use crate::gojson::marshal_string;

fn unsupported<T>(msg: &str) -> Result<T> {
    Err(Error::Unsupported(format!("Arrow IPC: {msg}")))
}

// ---------------------------------------------------------------------------------------
// Flatbuffers

#[derive(Clone, Copy)]
struct Table<'a> {
    buf: &'a [u8],
    pos: usize,
}

fn rd_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn rd_i32(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn rd_u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn rd_i64(b: &[u8], at: usize) -> Option<i64> {
    Some(i64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

impl<'a> Table<'a> {
    fn root(buf: &'a [u8]) -> Option<Table<'a>> {
        let off = usize::try_from(rd_u32(buf, 0)?).ok()?;
        Some(Table { buf, pos: off })
    }

    /// Position of field `i`, or None when absent.
    fn field(&self, i: usize) -> Option<usize> {
        let soff = rd_i32(self.buf, self.pos)?;
        let vt = usize::try_from(i64::try_from(self.pos).ok()? - i64::from(soff)).ok()?;
        let vt_size = usize::from(rd_u16(self.buf, vt)?);
        let slot = 4 + 2 * i;
        if slot + 2 > vt_size {
            return None;
        }
        let off = usize::from(rd_u16(self.buf, vt + slot)?);
        if off == 0 {
            return None;
        }
        Some(self.pos + off)
    }

    fn u8_or(&self, i: usize, d: u8) -> u8 {
        self.field(i)
            .and_then(|p| self.buf.get(p).copied())
            .unwrap_or(d)
    }
    fn bool_or(&self, i: usize, d: bool) -> bool {
        self.field(i)
            .and_then(|p| self.buf.get(p).copied())
            .map(|b| b != 0)
            .unwrap_or(d)
    }
    fn i16_or(&self, i: usize, d: i16) -> i16 {
        self.field(i)
            .and_then(|p| rd_u16(self.buf, p))
            .map(|v| i16::from_le_bytes(v.to_le_bytes()))
            .unwrap_or(d)
    }
    fn i32_or(&self, i: usize, d: i32) -> i32 {
        self.field(i).and_then(|p| rd_i32(self.buf, p)).unwrap_or(d)
    }
    fn i64_or(&self, i: usize, d: i64) -> i64 {
        self.field(i).and_then(|p| rd_i64(self.buf, p)).unwrap_or(d)
    }

    fn deref(&self, p: usize) -> Option<usize> {
        Some(p + usize::try_from(rd_u32(self.buf, p)?).ok()?)
    }

    fn table(&self, i: usize) -> Option<Table<'a>> {
        let p = self.deref(self.field(i)?)?;
        Some(Table {
            buf: self.buf,
            pos: p,
        })
    }

    fn string(&self, i: usize) -> Option<Vec<u8>> {
        let p = self.deref(self.field(i)?)?;
        let n = usize::try_from(rd_u32(self.buf, p)?).ok()?;
        Some(self.buf.get(p + 4..p + 4 + n)?.to_vec())
    }

    /// A vector: (element start, length).
    fn vector(&self, i: usize) -> Option<(usize, usize)> {
        let p = self.deref(self.field(i)?)?;
        let n = usize::try_from(rd_u32(self.buf, p)?).ok()?;
        Some((p + 4, n))
    }

    fn table_vector(&self, i: usize) -> Option<Vec<Table<'a>>> {
        let Some((start, n)) = self.vector(i) else {
            return Some(Vec::new());
        };
        let mut out = Vec::with_capacity(n.min(4096));
        for k in 0..n {
            let ep = start + 4 * k;
            let p = self.deref(ep)?;
            out.push(Table {
                buf: self.buf,
                pos: p,
            });
        }
        Some(out)
    }
}

// ---------------------------------------------------------------------------------------
// Schema

/// An Arrow data type (the subset handled).
#[derive(Debug, Clone, PartialEq)]
pub enum DataType {
    Null,
    Bool,
    Int {
        bits: i32,
        signed: bool,
    },
    Float {
        precision: i16,
    },
    Utf8,
    Binary,
    Decimal {
        precision: i32,
        scale: i32,
        bits: i32,
    },
    Date {
        unit: i16,
    },
    Timestamp,
    List(Box<Field>),
    Struct(Vec<Field>),
    Map(Box<Field>),
    Other(u8),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub name: String,
    pub nullable: bool,
    pub dtype: DataType,
    pub dictionary: bool,
}

fn read_field(t: Table<'_>, depth: usize) -> Option<Field> {
    if depth > 64 {
        return None;
    }
    let name = t.string(0).unwrap_or_default();
    let name = String::from_utf8(name).ok()?;
    let nullable = t.bool_or(1, false);
    let tt = t.u8_or(2, 0);
    let dictionary = t.field(4).is_some();
    let children: Vec<Field> = t
        .table_vector(5)?
        .into_iter()
        .map(|c| read_field(c, depth + 1))
        .collect::<Option<Vec<_>>>()?;
    let ty = t.table(3);
    let dtype = match tt {
        1 => DataType::Null,
        2 => {
            let ty = ty?;
            DataType::Int {
                bits: ty.i32_or(0, 0),
                signed: ty.bool_or(1, false),
            }
        }
        3 => DataType::Float {
            precision: ty.map(|t| t.i16_or(0, 0)).unwrap_or(0),
        },
        4 => DataType::Binary,
        5 => DataType::Utf8,
        6 => DataType::Bool,
        7 => {
            let ty = ty?;
            DataType::Decimal {
                precision: ty.i32_or(0, 0),
                scale: ty.i32_or(1, 0),
                bits: ty.i32_or(2, 128),
            }
        }
        8 => DataType::Date {
            unit: ty.map(|t| t.i16_or(0, 1)).unwrap_or(1),
        },
        10 => DataType::Timestamp,
        12 => DataType::List(Box::new(children.first()?.clone())),
        13 => DataType::Struct(children.clone()),
        17 => DataType::Map(Box::new(children.first()?.clone())),
        other => DataType::Other(other),
    };
    Some(Field {
        name,
        nullable,
        dtype,
        dictionary,
    })
}

/// One IPC message: its header table type, metadata flatbuffer and body.
struct Msg<'a> {
    header_type: u8,
    meta: &'a [u8],
    header_pos: usize,
    body: &'a [u8],
}

/// Read the next message of an IPC stream. `Ok(None)` at end of stream (EOS marker or no
/// more bytes).
fn next_message<'a>(b: &'a [u8], pos: &mut usize) -> Result<Option<Msg<'a>>> {
    if *pos >= b.len() {
        return Ok(None);
    }
    let Some(mut len) = rd_u32(b, *pos) else {
        return unsupported("truncated message length");
    };
    *pos += 4;
    if len == 0xFFFF_FFFF {
        let Some(l) = rd_u32(b, *pos) else {
            return unsupported("truncated message length");
        };
        len = l;
        *pos += 4;
    }
    if len == 0 {
        return Ok(None);
    }
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    let Some(meta) = b.get(*pos..pos.saturating_add(len)) else {
        return unsupported("truncated message metadata");
    };
    *pos += len;
    let Some(msg) = Table::root(meta) else {
        return unsupported("bad message flatbuffer");
    };
    let version = msg.i16_or(0, 0);
    if !(3..=4).contains(&version) {
        // MetadataVersion V4 = 3, V5 = 4 (what arrow-go v12 reads).
        return unsupported("message metadata version");
    }
    let header_type = msg.u8_or(1, 0);
    let Some(header) = msg.table(2) else {
        return unsupported("message without header");
    };
    let body_len = msg.i64_or(3, 0);
    let body_len = usize::try_from(body_len).unwrap_or(usize::MAX);
    let Some(body) = b.get(*pos..pos.saturating_add(body_len)) else {
        return unsupported("truncated message body");
    };
    *pos += body_len;
    Ok(Some(Msg {
        header_type,
        meta,
        header_pos: header.pos,
        body,
    }))
}

/// `ipc.NewReader(bytes).Schema()`: the schema of an IPC stream.
pub fn read_schema(b: &[u8]) -> Result<(Vec<Field>, usize)> {
    let mut pos = 0;
    let Some(m) = next_message(b, &mut pos)? else {
        return unsupported("stream without schema");
    };
    if m.header_type != 1 {
        return unsupported("first message is not a schema");
    }
    let t = Table {
        buf: m.meta,
        pos: m.header_pos,
    };
    let Some(fields) = t.table_vector(1) else {
        return unsupported("bad schema fields");
    };
    let mut out = Vec::new();
    for f in fields {
        let Some(f) = read_field(f, 0) else {
            return unsupported("bad schema field");
        };
        out.push(f);
    }
    Ok((out, pos))
}

// ---------------------------------------------------------------------------------------
// Record batches

/// A decoded column.
#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    pub len: usize,
    /// None: no nulls (Go only loads the bitmap when the node's null count is not 0).
    pub validity: Option<Vec<bool>>,
    pub data: ColData,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ColData {
    Null,
    Bool(Vec<bool>),
    Int(Vec<i64>),
    F32(Vec<f32>),
    F64(Vec<f64>),
    Utf8(Vec<Vec<u8>>),
    Binary(Vec<Vec<u8>>),
    Decimal {
        values: Vec<i128>,
        scale: i32,
    },
    /// Date32 days.
    Date(Vec<i32>),
    /// Timestamp values (databricks-sql-go reads every unit as microseconds).
    Timestamp(Vec<i64>),
    List {
        offsets: Vec<i32>,
        child: Box<Column>,
    },
    Struct {
        names: Vec<String>,
        children: Vec<Column>,
    },
    Map {
        offsets: Vec<i32>,
        keys: Box<Column>,
        items: Box<Column>,
    },
}

impl Column {
    /// arrow-go `IsNull(i)`.
    pub fn is_null(&self, i: usize) -> bool {
        if matches!(self.data, ColData::Null) {
            return true;
        }
        match &self.validity {
            None => false,
            Some(v) => !v.get(i).copied().unwrap_or(false),
        }
    }
}

struct BatchCtx<'a> {
    body: &'a [u8],
    nodes: Vec<(i64, i64)>,
    buffers: Vec<(i64, i64)>,
    inode: usize,
    ibuf: usize,
}

impl<'a> BatchCtx<'a> {
    fn node(&mut self) -> Result<(usize, i64)> {
        let Some(&(len, nulls)) = self.nodes.get(self.inode) else {
            return unsupported("missing field node");
        };
        self.inode += 1;
        let Ok(len) = usize::try_from(len) else {
            return unsupported("negative length");
        };
        Ok((len, nulls))
    }

    fn buffer(&mut self) -> Result<&'a [u8]> {
        let Some(&(off, len)) = self.buffers.get(self.ibuf) else {
            return unsupported("missing buffer");
        };
        self.ibuf += 1;
        let (Ok(off), Ok(len)) = (usize::try_from(off), usize::try_from(len)) else {
            return unsupported("negative buffer");
        };
        match self.body.get(off..off.saturating_add(len)) {
            Some(b) => Ok(b),
            None => unsupported("buffer outside the body"),
        }
    }

    fn validity(&mut self, len: usize, nulls: i64) -> Result<Option<Vec<bool>>> {
        let b = self.buffer()?;
        if nulls == 0 {
            return Ok(None);
        }
        let mut v = Vec::with_capacity(len);
        for i in 0..len {
            let Some(byte) = b.get(i / 8) else {
                return unsupported("short validity bitmap");
            };
            v.push(byte & (1 << (i % 8)) != 0);
        }
        Ok(Some(v))
    }

    fn offsets(&mut self, len: usize) -> Result<Vec<i32>> {
        let b = self.buffer()?;
        if len == 0 && b.is_empty() {
            return Ok(vec![0]);
        }
        let mut v = Vec::with_capacity(len + 1);
        for i in 0..=len {
            let Some(x) = rd_i32(b, i * 4) else {
                return unsupported("short offsets buffer");
            };
            v.push(x);
        }
        if v.windows(2).any(|w| w[0] > w[1]) || v.first().is_some_and(|&x| x < 0) {
            return unsupported("decreasing offsets");
        }
        Ok(v)
    }

    fn fixed<const N: usize>(&mut self, len: usize) -> Result<Vec<[u8; N]>> {
        let b = self.buffer()?;
        let mut v = Vec::with_capacity(len);
        for i in 0..len {
            let Some(s) = b.get(i * N..i * N + N) else {
                return unsupported("short values buffer");
            };
            let mut a = [0u8; N];
            a.copy_from_slice(s);
            v.push(a);
        }
        Ok(v)
    }

    fn column(&mut self, f: &Field, depth: usize) -> Result<Column> {
        if depth > 64 {
            return unsupported("nesting too deep");
        }
        if f.dictionary {
            return unsupported("dictionary-encoded field");
        }
        let (len, nulls) = self.node()?;
        let data;
        let validity;
        match &f.dtype {
            DataType::Null => {
                validity = None;
                data = ColData::Null;
            }
            DataType::Bool => {
                validity = self.validity(len, nulls)?;
                let b = self.buffer()?;
                let mut v = Vec::with_capacity(len);
                for i in 0..len {
                    let Some(byte) = b.get(i / 8) else {
                        return unsupported("short bool buffer");
                    };
                    v.push(byte & (1 << (i % 8)) != 0);
                }
                data = ColData::Bool(v);
            }
            DataType::Int { bits, signed } => {
                validity = self.validity(len, nulls)?;
                if !signed {
                    return unsupported("unsigned integer column (Go: unhandled type)");
                }
                let v: Vec<i64> = match bits {
                    8 => self
                        .fixed::<1>(len)?
                        .into_iter()
                        .map(|a| i64::from(i8::from_le_bytes(a)))
                        .collect(),
                    16 => self
                        .fixed::<2>(len)?
                        .into_iter()
                        .map(|a| i64::from(i16::from_le_bytes(a)))
                        .collect(),
                    32 => self
                        .fixed::<4>(len)?
                        .into_iter()
                        .map(|a| i64::from(i32::from_le_bytes(a)))
                        .collect(),
                    64 => self
                        .fixed::<8>(len)?
                        .into_iter()
                        .map(i64::from_le_bytes)
                        .collect(),
                    _ => return unsupported("integer bit width"),
                };
                data = ColData::Int(v);
            }
            DataType::Float { precision } => {
                validity = self.validity(len, nulls)?;
                data = match precision {
                    1 => ColData::F32(
                        self.fixed::<4>(len)?
                            .into_iter()
                            .map(f32::from_le_bytes)
                            .collect(),
                    ),
                    2 => ColData::F64(
                        self.fixed::<8>(len)?
                            .into_iter()
                            .map(f64::from_le_bytes)
                            .collect(),
                    ),
                    _ => return unsupported("half-precision float (Go: unhandled type)"),
                };
            }
            DataType::Utf8 | DataType::Binary => {
                validity = self.validity(len, nulls)?;
                let offs = self.offsets(len)?;
                let b = self.buffer()?;
                let mut v = Vec::with_capacity(len);
                for w in offs.windows(2) {
                    let (s, e) = (
                        usize::try_from(w[0]).unwrap_or(0),
                        usize::try_from(w[1]).unwrap_or(0),
                    );
                    let Some(x) = b.get(s..e) else {
                        return unsupported("string data outside its buffer");
                    };
                    v.push(x.to_vec());
                }
                data = if f.dtype == DataType::Utf8 {
                    ColData::Utf8(v)
                } else {
                    ColData::Binary(v)
                };
            }
            DataType::Decimal { scale, bits, .. } => {
                validity = self.validity(len, nulls)?;
                if *bits != 128 {
                    return unsupported("decimal bit width (Go: unhandled type)");
                }
                let v = self
                    .fixed::<16>(len)?
                    .into_iter()
                    .map(i128::from_le_bytes)
                    .collect();
                data = ColData::Decimal {
                    values: v,
                    scale: *scale,
                };
            }
            DataType::Date { unit } => {
                validity = self.validity(len, nulls)?;
                if *unit != 0 {
                    return unsupported("Date64 column (Go: unhandled type)");
                }
                data = ColData::Date(
                    self.fixed::<4>(len)?
                        .into_iter()
                        .map(i32::from_le_bytes)
                        .collect(),
                );
            }
            DataType::Timestamp => {
                validity = self.validity(len, nulls)?;
                data = ColData::Timestamp(
                    self.fixed::<8>(len)?
                        .into_iter()
                        .map(i64::from_le_bytes)
                        .collect(),
                );
            }
            DataType::List(child) => {
                validity = self.validity(len, nulls)?;
                let offsets = self.offsets(len)?;
                let c = self.column(child, depth + 1)?;
                if offsets
                    .last()
                    .is_some_and(|&e| usize::try_from(e).unwrap_or(usize::MAX) > c.len)
                {
                    return unsupported("list offsets beyond the child");
                }
                data = ColData::List {
                    offsets,
                    child: Box::new(c),
                };
            }
            DataType::Struct(children) => {
                validity = self.validity(len, nulls)?;
                let mut cols = Vec::new();
                let mut names = Vec::new();
                for c in children {
                    let col = self.column(c, depth + 1)?;
                    if col.len < len {
                        return unsupported("struct child shorter than the struct");
                    }
                    names.push(c.name.clone());
                    cols.push(col);
                }
                data = ColData::Struct {
                    names,
                    children: cols,
                };
            }
            DataType::Map(entries) => {
                validity = self.validity(len, nulls)?;
                let offsets = self.offsets(len)?;
                let DataType::Struct(kv) = &entries.dtype else {
                    return unsupported("map entries are not a struct");
                };
                if kv.len() != 2 || entries.dictionary {
                    return unsupported("map entries shape");
                }
                let (n, _enulls) = self.node()?;
                // The entries struct's own validity buffer.
                self.buffer()?;
                let keys = self.column(&kv[0], depth + 1)?;
                let items = self.column(&kv[1], depth + 1)?;
                if offsets
                    .last()
                    .is_some_and(|&e| usize::try_from(e).unwrap_or(usize::MAX) > n)
                    || keys.len < n
                    || items.len < n
                {
                    return unsupported("map offsets beyond the entries");
                }
                data = ColData::Map {
                    offsets,
                    keys: Box::new(keys),
                    items: Box::new(items),
                };
            }
            DataType::Other(t) => {
                return unsupported(&format!("arrow type {t} (Go: unhandled type)"));
            }
        }
        if let Some(v) = &validity
            && v.len() < len
        {
            return unsupported("short validity");
        }
        Ok(Column {
            len,
            validity,
            data,
        })
    }
}

/// A decoded record batch.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub num_rows: usize,
    pub columns: Vec<Column>,
}

/// `getArrowRecords`: every record batch of an IPC stream (schema message first).
pub fn read_records(stream: &[u8]) -> Result<(Vec<Field>, Vec<Record>)> {
    let (fields, mut pos) = read_schema(stream)?;
    let mut out = Vec::new();
    while let Some(m) = next_message(stream, &mut pos)? {
        match m.header_type {
            3 => {}
            2 => return unsupported("dictionary batch"),
            _ => return unsupported("unexpected message type in a stream"),
        }
        let t = Table {
            buf: m.meta,
            pos: m.header_pos,
        };
        let length = t.i64_or(0, 0);
        let nodes = struct_vec(&t, 1)?;
        let mut buffers = struct_vec(&t, 2)?;
        let owned;
        let body: &[u8] = match t.table(3) {
            None => m.body,
            Some(c) => {
                // BodyCompression{codec, method}: LZ4_FRAME (0), per BUFFER (0).
                if c.u8_or(0, 0) != 0 {
                    return unsupported("ZSTD-compressed record batch body");
                }
                if c.u8_or(1, 0) != 0 {
                    return unsupported("record batch body compression method");
                }
                let (b, list) = decompress_buffers(m.body, &buffers)?;
                owned = b;
                buffers = list;
                &owned
            }
        };
        let mut ctx = BatchCtx {
            body,
            nodes,
            buffers,
            inode: 0,
            ibuf: 0,
        };
        let mut cols = Vec::new();
        for f in &fields {
            cols.push(ctx.column(f, 0)?);
        }
        let Ok(num_rows) = usize::try_from(length) else {
            return unsupported("negative record length");
        };
        if cols.iter().any(|c| c.len < num_rows) {
            return unsupported("column shorter than its record");
        }
        out.push(Record {
            num_rows,
            columns: cols,
        });
    }
    Ok((fields, out))
}

/// arrow-go v12 `ipcSource.buffer` with a codec: every non-empty buffer is an `int64`
/// uncompressed length (-1: stored as is) and an LZ4 frame. Returns a new body holding the
/// plain buffers (8-byte aligned) and their (offset, length) list.
/// A decompressed body and its buffer list.
type PlainBody = (Vec<u8>, Vec<(i64, i64)>);

fn decompress_buffers(body: &[u8], bufs: &[(i64, i64)]) -> Result<PlainBody> {
    let mut out = Vec::new();
    let mut list = Vec::with_capacity(bufs.len());
    for &(off, len) in bufs {
        while out.len() % 8 != 0 {
            out.push(0);
        }
        let start = out.len() as i64;
        if len == 0 {
            list.push((start, 0));
            continue;
        }
        let (Ok(o), Ok(l)) = (usize::try_from(off), usize::try_from(len)) else {
            return unsupported("negative buffer");
        };
        let Some(raw) = body.get(o..o.saturating_add(l)) else {
            return unsupported("buffer outside the body");
        };
        let Some((head, rest)) = raw.split_first_chunk::<8>() else {
            return unsupported("compressed buffer without its length prefix (Go panics)");
        };
        let size = i64::from_le_bytes(*head);
        if size == -1 {
            out.extend_from_slice(rest);
        } else {
            let Ok(size) = usize::try_from(size) else {
                return unsupported("negative uncompressed buffer length");
            };
            let mut dec = lz4_flex::frame::FrameDecoder::new(rest);
            let mut plain = vec![0u8; size];
            if std::io::Read::read_exact(&mut dec, &mut plain).is_err() {
                return unsupported("a malformed LZ4 frame (Go panics in arrow/ipc)");
            }
            out.extend_from_slice(&plain);
        }
        list.push((start, out.len() as i64 - start));
    }
    Ok((out, list))
}

fn struct_vec(t: &Table<'_>, i: usize) -> Result<Vec<(i64, i64)>> {
    let Some((start, n)) = t.vector(i) else {
        return Ok(Vec::new());
    };
    let mut v = Vec::with_capacity(n.min(1 << 16));
    for k in 0..n {
        let (Some(a), Some(b)) = (
            rd_i64(t.buf, start + 16 * k),
            rd_i64(t.buf, start + 16 * k + 8),
        ) else {
            return unsupported("truncated struct vector");
        };
        v.push((a, b));
    }
    Ok(v)
}

// ---------------------------------------------------------------------------------------
// Go driver values

/// A Go `driver.Value` as the Databricks row scanners produce it.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Nil,
    Str(String),
    Bytes(Vec<u8>),
    Int(i64),
    Bool(bool),
    Float64(f64),
    Float32(f32),
    /// A `time.Time` in UTC (Unix nanoseconds).
    Time(i128),
    /// A value whose conversion by `database/sql` is not reproduced.
    Unsupported(String),
}

/// `makeFieldValueContainer` + `Value(i)` for a top-level column. `is_timestamp_db` is the
/// Thrift type of the column (TIMESTAMP strings are parsed into times by Go).
pub fn column_value(c: &Column, i: usize, is_timestamp_db: bool) -> Value {
    if c.is_null(i) {
        return Value::Nil;
    }
    match &c.data {
        ColData::Null => Value::Nil,
        ColData::Bool(v) => v.get(i).map_or(Value::Nil, |b| Value::Bool(*b)),
        ColData::Int(v) => v.get(i).map_or(Value::Nil, |x| Value::Int(*x)),
        ColData::F32(v) => v.get(i).map_or(Value::Nil, |x| Value::Float32(*x)),
        ColData::F64(v) => v.get(i).map_or(Value::Nil, |x| Value::Float64(*x)),
        // UseArrowNativeDecimal is false: the decimal128 holder's float64.
        ColData::Decimal { values, scale } => match values.get(i) {
            None => Value::Nil,
            Some(x) => match crate::govalue::decimal_to_f64(*x, *scale) {
                Some(f) => Value::Float64(f),
                None => Value::Unsupported("a decimal scale outside [-38, 38]".into()),
            },
        },
        ColData::Utf8(v) => {
            if is_timestamp_db {
                // timestampStringValueContainer: HandleDateTime(.., "TIMESTAMP", .., UTC).
                return match v.get(i).map(|b| std::str::from_utf8(b)) {
                    None => Value::Nil,
                    Some(Ok(s)) => match crate::govalue::parse_datetime_utc(s, true) {
                        Some(t) => Value::Time(t),
                        None => Value::Unsupported(
                            "a TIMESTAMP string Go cannot parse (it logs and returns a zero time)"
                                .into(),
                        ),
                    },
                    Some(Err(_)) => Value::Unsupported("a string that is not valid UTF-8".into()),
                };
            }
            match v.get(i) {
                None => Value::Nil,
                Some(b) => match String::from_utf8(b.clone()) {
                    Ok(s) => Value::Str(s),
                    Err(_) => Value::Unsupported("a string that is not valid UTF-8".into()),
                },
            }
        }
        ColData::Binary(v) => v.get(i).map_or(Value::Nil, |b| Value::Bytes(b.clone())),
        // Date32.ToTime().In(UTC); a timestamp through the microsecond toTimestampFn.
        ColData::Date(v) => v.get(i).map_or(Value::Nil, |d| {
            Value::Time(i128::from(*d) * 86_400 * 1_000_000_000)
        }),
        ColData::Timestamp(v) => v
            .get(i)
            .map_or(Value::Nil, |t| Value::Time(i128::from(*t) * 1_000)),
        ColData::List { .. } | ColData::Struct { .. } | ColData::Map { .. } => {
            match complex_value(c, i) {
                Ok(s) => Value::Str(s),
                Err(e) => Value::Unsupported(e),
            }
        }
    }
}

fn is_complex(c: &Column) -> bool {
    matches!(
        c.data,
        ColData::List { .. } | ColData::Struct { .. } | ColData::Map { .. }
    )
}

fn span(offsets: &[i32], i: usize) -> std::result::Result<(usize, usize), String> {
    match (offsets.get(i), offsets.get(i + 1)) {
        (Some(&s), Some(&e)) => Ok((
            usize::try_from(s).map_err(|_| "offset")?,
            usize::try_from(e).map_err(|_| "offset")?,
        )),
        _ => Err("offset out of range".into()),
    }
}

/// `listValueContainer` / `mapValueContainer` / `structValueContainer` `Value(i)`.
fn complex_value(c: &Column, i: usize) -> std::result::Result<String, String> {
    match &c.data {
        ColData::List { offsets, child } => {
            if i >= c.len {
                return Err("list index".into());
            }
            let (s, e) = span(offsets, i)?;
            let mut r = String::from("[");
            for k in s..e {
                if child.is_null(k) {
                    r.push_str("null");
                } else if is_complex(child) {
                    r.push_str(&complex_value(child, k)?);
                } else {
                    r.push_str(&scalar_json(child, k)?);
                }
                if k + 1 < e {
                    r.push(',');
                }
            }
            r.push(']');
            Ok(r)
        }
        ColData::Map {
            offsets,
            keys,
            items,
        } => {
            if i >= c.len {
                return Err("map index".into());
            }
            let (s, e) = span(offsets, i)?;
            let mut r = String::from("{");
            for k in s..e {
                if is_complex(keys) || keys.is_null(k) {
                    return Err("map with a complex or null key".into());
                }
                let key = scalar_json(keys, k)?;
                let val = if items.is_null(k) {
                    "null".to_string()
                } else if is_complex(items) {
                    complex_value(items, k)?
                } else {
                    scalar_json(items, k)?
                };
                if !key.starts_with('"') {
                    r.push('"');
                    r.push_str(&key);
                    r.push_str("\":");
                } else {
                    r.push_str(&key);
                    r.push(':');
                }
                r.push_str(&val);
                if k + 1 < e {
                    r.push(',');
                }
            }
            r.push('}');
            Ok(r)
        }
        ColData::Struct { names, children } => {
            if i >= c.len {
                return Err("struct index".into());
            }
            let mut r = String::from("{");
            for (j, (name, child)) in names.iter().zip(children).enumerate() {
                r.push_str(&marshal_string(name));
                r.push(':');
                if child.is_null(i) {
                    r.push_str("null");
                } else if is_complex(child) {
                    r.push_str(&complex_value(child, i)?);
                } else {
                    r.push_str(&scalar_json(child, i)?);
                }
                if j + 1 < children.len() {
                    r.push(',');
                }
            }
            r.push('}');
            Ok(r)
        }
        _ => Err("not a complex column".into()),
    }
}

/// `marshalScalar` (jsonfmt.Append) for the scalar types reproduced.
fn scalar_json(c: &Column, i: usize) -> std::result::Result<String, String> {
    match &c.data {
        ColData::Null => Ok("null".into()),
        ColData::Bool(v) => Ok(v.get(i).copied().unwrap_or(false).to_string()),
        ColData::Int(v) => Ok(v.get(i).copied().unwrap_or(0).to_string()),
        ColData::Utf8(v) => {
            let b = v.get(i).ok_or("index")?;
            let s = String::from_utf8(b.clone()).map_err(|_| "invalid UTF-8 string in a list")?;
            Ok(marshal_string(&s))
        }
        ColData::F32(v) => {
            let f = f64::from(*v.get(i).ok_or("index")?);
            if !f.is_finite() {
                return Err("a non-finite nested float (json.Marshal error)".into());
            }
            Ok(crate::govalue::format_float_json(f, true))
        }
        ColData::F64(v) => {
            let f = *v.get(i).ok_or("index")?;
            if !f.is_finite() {
                return Err("a non-finite nested float (json.Marshal error)".into());
            }
            Ok(crate::govalue::format_float_json(f, false))
        }
        ColData::Decimal { values, scale } => Ok(crate::govalue::decimal_exact(
            *values.get(i).ok_or("index")?,
            *scale,
        )),
        // json.Marshal([]byte): standard base64 in quotes.
        ColData::Binary(v) => Ok(format!(
            "\"{}\"",
            crate::goutil::base64_std(v.get(i).ok_or("index")?)
        )),
        // marshalScalar: a time.Time as "<t.String()>" (UTC).
        ColData::Date(v) => Ok(format!(
            "\"{}\"",
            crate::govalue::format_time_string_utc(
                i128::from(*v.get(i).ok_or("index")?) * 86_400 * 1_000_000_000
            )
        )),
        ColData::Timestamp(v) => Ok(format!(
            "\"{}\"",
            crate::govalue::format_time_string_utc(i128::from(*v.get(i).ok_or("index")?) * 1_000)
        )),
        _ => Err("a nested value type whose JSON form is not reproduced".into()),
    }
}
