//! A minimal Arrow IPC stream reader (the result format gosnowflake reads by default):
//! the schema and record batches of the column types Snowflake sends (`Utf8` for `TEXT`,
//! `VARIANT`, `OBJECT`, `ARRAY`; `Int8`..`Int64` and `Decimal128` for `FIXED`; `Float64`,
//! `Bool`, `Binary`, `Date32`; structs of these for timestamps and `DECFLOAT`). Anything
//! else (other Arrow types, dictionaries, body compression, big-endian data) answers
//! `Unsupported`.

use crate::errors::{Result, unsupported};

fn bad(why: &str) -> crate::errors::Error {
    unsupported(format!("Arrow IPC stream: {why}"))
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

/// The Arrow type of a schema field (the ones this reader decodes).
#[derive(Debug, Clone, PartialEq)]
pub enum ArrowType {
    /// `Int` of `bits` bits (signed: Snowflake sends only signed integers).
    Int(u8),
    /// `FloatingPoint` (`DOUBLE` only).
    Float64,
    Bool,
    Utf8,
    Binary,
    /// `Date` with unit `DAY`.
    Date32,
    /// `Decimal` (128 bits) with its scale.
    Decimal128(i32),
    Struct(Vec<ArrowType>),
}

impl ArrowType {
    /// `arrow.DataType.String()` (`None` for decimals and structs: their texts need the
    /// precision and field names, which this reader does not keep).
    pub fn go_string(&self) -> Option<String> {
        Some(match self {
            ArrowType::Int(b) => format!("int{b}"),
            ArrowType::Float64 => "float64".into(),
            ArrowType::Bool => "bool".into(),
            ArrowType::Utf8 => "utf8".into(),
            ArrowType::Binary => "binary".into(),
            ArrowType::Date32 => "date32".into(),
            ArrowType::Decimal128(_) | ArrowType::Struct(_) => return None,
        })
    }
}

/// A decoded column of a record batch.
#[derive(Debug, Clone, PartialEq)]
pub enum Column {
    Int(u8, Vec<Option<i64>>),
    Float64(Vec<Option<f64>>),
    Bool(Vec<Option<bool>>),
    Utf8(Vec<Option<Vec<u8>>>),
    Binary(Vec<Option<Vec<u8>>>),
    Date32(Vec<Option<i32>>),
    Decimal128(i32, Vec<Option<i128>>),
    /// Validity of each row, and the child columns.
    Struct(Vec<bool>, Vec<Column>),
}

impl Column {
    pub fn len(&self) -> usize {
        match self {
            Column::Int(_, v) => v.len(),
            Column::Float64(v) => v.len(),
            Column::Bool(v) => v.len(),
            Column::Utf8(v) | Column::Binary(v) => v.len(),
            Column::Date32(v) => v.len(),
            Column::Decimal128(_, v) => v.len(),
            Column::Struct(v, _) => v.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `arrow.Array.IsNull(i)`.
    pub fn is_null(&self, i: usize) -> bool {
        match self {
            Column::Int(_, v) => v.get(i).is_some_and(Option::is_none),
            Column::Float64(v) => v.get(i).is_some_and(Option::is_none),
            Column::Bool(v) => v.get(i).is_some_and(Option::is_none),
            Column::Utf8(v) | Column::Binary(v) => v.get(i).is_some_and(Option::is_none),
            Column::Date32(v) => v.get(i).is_some_and(Option::is_none),
            Column::Decimal128(_, v) => v.get(i).is_some_and(Option::is_none),
            Column::Struct(v, _) => v.get(i).is_some_and(|ok| !ok),
        }
    }

    pub fn arrow_type(&self) -> ArrowType {
        match self {
            Column::Int(b, _) => ArrowType::Int(*b),
            Column::Float64(_) => ArrowType::Float64,
            Column::Bool(_) => ArrowType::Bool,
            Column::Utf8(_) => ArrowType::Utf8,
            Column::Binary(_) => ArrowType::Binary,
            Column::Date32(_) => ArrowType::Date32,
            Column::Decimal128(s, _) => ArrowType::Decimal128(*s),
            Column::Struct(_, c) => ArrowType::Struct(c.iter().map(Column::arrow_type).collect()),
        }
    }
}

/// One record batch: its columns.
pub type Batch = Vec<Column>;

/// The schema field `f` (a `Field` table) as an [`ArrowType`].
fn field_type(f: &Table<'_>) -> Result<ArrowType> {
    if f.table(4)?.is_some() {
        return Err(bad("dictionary-encoded column"));
    }
    let type_type = f.u8(2, 0)?;
    let ty = f.table(3)?;
    let children = f.vector(5)?.map(|(_, l)| l).unwrap_or(0);
    if type_type != 13 && children > 0 {
        return Err(bad("children on a non-struct column"));
    }
    Ok(match type_type {
        2 => {
            let t = ty.ok_or_else(|| bad("Int without its table"))?;
            let bits = t.i32(0, 0)?;
            if t.u8(1, 0)? == 0 {
                return Err(bad("an unsigned integer column"));
            }
            match bits {
                8 | 16 | 32 | 64 => ArrowType::Int(bits as u8),
                _ => return Err(bad("integer width")),
            }
        }
        3 => {
            let t = ty.ok_or_else(|| bad("FloatingPoint without its table"))?;
            if t.i16(0, 0)? != 2 {
                return Err(bad("a floating-point column other than float64"));
            }
            ArrowType::Float64
        }
        4 => ArrowType::Binary,
        5 => ArrowType::Utf8,
        6 => ArrowType::Bool,
        7 => {
            let t = ty.ok_or_else(|| bad("Decimal without its table"))?;
            if t.i32(2, 128)? != 128 {
                return Err(bad("a decimal column other than decimal128"));
            }
            ArrowType::Decimal128(t.i32(1, 0)?)
        }
        8 => {
            // DateUnit: DAY = 0, MILLISECOND = 1 (the default).
            let unit = match ty {
                Some(t) => t.i16(0, 1)?,
                None => 1,
            };
            if unit != 0 {
                return Err(bad("a date64 column"));
            }
            ArrowType::Date32
        }
        13 => {
            let mut c = Vec::with_capacity(children);
            for k in 0..children {
                c.push(field_type(&f.vector_table(5, k)?)?);
            }
            ArrowType::Struct(c)
        }
        other => return Err(bad(&format!("column type {other}"))),
    })
}

/// Reads one column of type `ty` from the batch's nodes and buffers (pre-order).
struct BatchReader<'a> {
    meta: &'a [u8],
    body: &'a [u8],
    nodes: (usize, usize),
    bufs: (usize, usize),
    node: usize,
    buf: usize,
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

    fn next_buf(&mut self) -> Result<&'a [u8]> {
        if self.buf >= self.bufs.1 {
            return Err(bad("buffer count"));
        }
        let at = self.bufs.0 + 16 * self.buf;
        self.buf += 1;
        let off = usize::try_from(rd_i64(self.meta, at)?).map_err(|_| bad("buffer offset"))?;
        let l = usize::try_from(rd_i64(self.meta, at + 8)?).map_err(|_| bad("buffer length"))?;
        let end = off.checked_add(l).ok_or_else(|| bad("buffer length"))?;
        self.body
            .get(off..end)
            .ok_or_else(|| bad("buffer out of the body"))
    }

    fn column(&mut self, ty: &ArrowType, length: usize) -> Result<Column> {
        let (len, null_count) = self.next_node()?;
        if len != length {
            return Err(bad("column length differs from the batch length"));
        }
        let validity = self.next_buf()?;
        let valid = |r: usize| -> bool {
            null_count == 0
                || validity.is_empty()
                || validity.get(r / 8).is_some_and(|b| b & (1 << (r % 8)) != 0)
        };
        let fixed = |data: &[u8], width: usize, r: usize| -> Result<Vec<u8>> {
            data.get(r * width..(r + 1) * width)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| bad("value out of the data buffer"))
        };
        Ok(match ty {
            ArrowType::Int(bits) => {
                let data = self.next_buf()?;
                let w = usize::from(*bits / 8);
                let mut v = Vec::with_capacity(len);
                for r in 0..len {
                    v.push(if valid(r) {
                        let b = fixed(data, w, r)?;
                        Some(match w {
                            1 => i64::from(b[0] as i8),
                            2 => i64::from(i16::from_le_bytes([b[0], b[1]])),
                            4 => i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])),
                            _ => i64::from_le_bytes(b.try_into().map_err(|_| bad("int64"))?),
                        })
                    } else {
                        None
                    });
                }
                Column::Int(*bits, v)
            }
            ArrowType::Float64 => {
                let data = self.next_buf()?;
                let mut v = Vec::with_capacity(len);
                for r in 0..len {
                    v.push(if valid(r) {
                        let b = fixed(data, 8, r)?;
                        Some(f64::from_le_bytes(
                            b.try_into().map_err(|_| bad("float64"))?,
                        ))
                    } else {
                        None
                    });
                }
                Column::Float64(v)
            }
            ArrowType::Date32 => {
                let data = self.next_buf()?;
                let mut v = Vec::with_capacity(len);
                for r in 0..len {
                    v.push(if valid(r) {
                        let b = fixed(data, 4, r)?;
                        Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    } else {
                        None
                    });
                }
                Column::Date32(v)
            }
            ArrowType::Decimal128(scale) => {
                let data = self.next_buf()?;
                let mut v = Vec::with_capacity(len);
                for r in 0..len {
                    v.push(if valid(r) {
                        let b = fixed(data, 16, r)?;
                        Some(i128::from_le_bytes(
                            b.try_into().map_err(|_| bad("decimal128"))?,
                        ))
                    } else {
                        None
                    });
                }
                Column::Decimal128(*scale, v)
            }
            ArrowType::Bool => {
                let data = self.next_buf()?;
                let mut v = Vec::with_capacity(len);
                for r in 0..len {
                    v.push(if valid(r) {
                        let byte = data
                            .get(r / 8)
                            .ok_or_else(|| bad("bool out of the data buffer"))?;
                        Some(byte & (1 << (r % 8)) != 0)
                    } else {
                        None
                    });
                }
                Column::Bool(v)
            }
            ArrowType::Utf8 | ArrowType::Binary => {
                let offsets = self.next_buf()?;
                let values = self.next_buf()?;
                let mut v = Vec::with_capacity(len);
                for r in 0..len {
                    v.push(if valid(r) {
                        let a = rd_i32(offsets, 4 * r)?;
                        let b = rd_i32(offsets, 4 * r + 4)?;
                        if a < 0 || b < a {
                            return Err(bad("offsets"));
                        }
                        Some(
                            values
                                .get(a as usize..b as usize)
                                .ok_or_else(|| bad("string out of the data buffer"))?
                                .to_vec(),
                        )
                    } else {
                        None
                    });
                }
                if *ty == ArrowType::Utf8 {
                    Column::Utf8(v)
                } else {
                    Column::Binary(v)
                }
            }
            ArrowType::Struct(children) => {
                let v: Vec<bool> = (0..len).map(valid).collect();
                let mut c = Vec::with_capacity(children.len());
                for t in children {
                    c.push(self.column(t, length)?);
                }
                Column::Struct(v, c)
            }
        })
    }
}

/// A stream as arrow-go's `ipc.Reader` reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Stream {
    pub fields: Vec<ArrowType>,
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
/// `Err(Ok((text, is_eof)))` for Go's read errors, `Err(Err(_))` for what this port
/// declines.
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
                f.push(field_type(&header.vector_table(1, k)?)?);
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
                if header.table(3)?.is_some() {
                    return Err(bad("compressed record batch"));
                }
                let length = usize::try_from(header.i64(0, 0)?).map_err(|_| bad("length"))?;
                let mut r = BatchReader {
                    meta,
                    body,
                    nodes: header.vector(1)?.ok_or_else(|| bad("no nodes"))?,
                    bufs: header.vector(2)?.ok_or_else(|| bad("no buffers"))?,
                    node: 0,
                    buf: 0,
                };
                let mut batch = Vec::with_capacity(fields.len());
                for t in &fields {
                    batch.push(r.column(t, length)?);
                }
                if r.node != r.nodes.1 || r.buf != r.bufs.1 {
                    return Err(bad("node/buffer count"));
                }
                batches.push(batch);
            }
            2 => return Err(bad("dictionary batch")),
            other => return Err(bad(&format!("message type {other}"))),
        }
    }
    Ok(Ok(Stream {
        fields,
        batches,
        err,
    }))
}
