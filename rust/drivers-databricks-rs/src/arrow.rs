//! Arrow IPC stream reading (the parts of `github.com/apache/arrow/go/v12/arrow/ipc` the
//! databricks-sql-go Arrow row scanner uses) and the Go driver-value conversion of
//! `internal/rows/arrowbased/columnValues.go`. Flatbuffers are read by hand.
//!
//! Column types the Go row scanner handles: Null, Bool, Int8..64 (signed), Float32/64,
//! Utf8, Binary, Decimal128, Date32, Timestamp, List, Struct, Map. Any other type (unsigned
//! integers, float16, decimal256, date64, dictionary-encoded fields, ...) makes Go's
//! scanner fail with `arrow row scanner unhandled type <type>` ([`check_handled`]).
//! LZ4_FRAME and ZSTD compressed bodies are decompressed as arrow-go does. Malformed
//! streams are errors (`arrow/ipc: ...`); where arrow-go panics the panic is recorded.

use schema_rs::{Error, Result};

use crate::gojson::marshal_string;

/// Runs `f` on a thread with a 1 GiB stack (reserved, not committed), as deep as Go's
/// goroutine stacks grow, for the recursive readers of nested types.
pub fn with_big_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        match std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn_scoped(s, f)
        {
            Ok(h) => match h.join() {
                Ok(v) => v,
                Err(p) => std::panic::resume_unwind(p),
            },
            Err(_) => unreachable_spawn(),
        }
    })
}

fn unreachable_spawn<T>() -> T {
    // Spawning only fails when the OS refuses a thread: Go would fail to start one too.
    panic!("runtime: failed to create new OS thread")
}

/// A malformed IPC stream (Go's arrow/ipc reader fails too; its exact texts are internal).
fn malformed<T>(msg: &str) -> Result<T> {
    Err(Error::Go(format!(
        "databricks: driver error: {}: arrow/ipc: {msg}",
        "databricks: unable to read arrow batch"
    )))
}

/// Deepest schema nesting this reader parses. arrow-go reads deeper schemas (its limit is
/// the 1 GB goroutine stack, past 1,000,000 levels), but it loads no record batch nested
/// more than [`MAX_NESTING`] levels, so a deeper schema only matters as "not too deep for
/// Go" (no batch) or "nested type limit reached" (a batch): [`read_records`].
const MAX_DEPTH: usize = 100_000;

/// arrow-go v12 `kMaxNestingDepth`: `arrayLoaderContext.loadChild` panics with
/// `arrow/ipc: nested type limit reached` below 64 child levels (the reader recovers it).
const MAX_NESTING: usize = 64;

thread_local! {
    /// Set by [`read_field`] when a schema is nested deeper than [`MAX_DEPTH`].
    static TOO_DEEP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A panic inside arrow-go's `Reader.next` / `NewReader`: recovered by the reader as
/// `arrow/ipc: unknown error while reading: <panic value>` (an error, not a crash).
fn recovered<T>(panic_value: &str) -> Result<T> {
    malformed(&format!("unknown error while reading: {panic_value}"))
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
    /// `ntz`: an empty Arrow time zone (TIMESTAMP_NTZ: a wall clock, not shifted).
    Timestamp {
        ntz: bool,
    },
    List(Box<Field>),
    Struct(Vec<Field>),
    Map(Box<Field>),
    /// Any other `Type` union member: (type id, first parameter, second parameter).
    Other(u8, i64, i64),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub name: String,
    pub nullable: bool,
    pub dtype: DataType,
    pub dictionary: bool,
    /// `DictionaryEncoding`: (index bit width, signed, ordered).
    pub dict_index: Option<(i32, bool, bool)>,
}

fn read_field(t: Table<'_>, depth: usize) -> Option<Field> {
    if depth > MAX_DEPTH {
        TOO_DEEP.with(|d| d.set(true));
        return None;
    }
    // A Go string: bytes that are not UTF-8 are kept (ADR-018 escapes).
    let name = go_string(&t.string(0).unwrap_or_default());
    let nullable = t.bool_or(1, false);
    let tt = t.u8_or(2, 0);
    let dictionary = t.field(4).is_some();
    let dict_index = t.table(4).map(|d| {
        let ordered = d.bool_or(2, false);
        match d.table(1) {
            Some(it) => (it.i32_or(0, 0), it.bool_or(1, false), ordered),
            None => (32, true, ordered),
        }
    });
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
        10 => DataType::Timestamp {
            ntz: ty.and_then(|t| t.string(1)).is_none_or(|z| z.is_empty()),
        },
        9 => DataType::Other(
            9,
            ty.map(|t| i64::from(t.i16_or(0, 1))).unwrap_or(1),
            ty.map(|t| i64::from(t.i32_or(1, 32))).unwrap_or(32),
        ),
        11 => DataType::Other(11, ty.map(|t| i64::from(t.i16_or(0, 0))).unwrap_or(0), 0),
        15 => DataType::Other(15, ty.map(|t| i64::from(t.i32_or(0, 0))).unwrap_or(0), 0),
        16 => DataType::Other(16, ty.map(|t| i64::from(t.i32_or(0, 0))).unwrap_or(0), 0),
        18 => DataType::Other(18, ty.map(|t| i64::from(t.i16_or(0, 1))).unwrap_or(1), 0),
        12 => DataType::List(Box::new(children.first()?.clone())),
        13 => DataType::Struct(children.clone()),
        17 => DataType::Map(Box::new(children.first()?.clone())),
        other => DataType::Other(other, 0, 0),
    };
    Some(Field {
        name,
        nullable,
        dtype,
        dictionary,
        dict_index,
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
        return malformed("truncated message length");
    };
    *pos += 4;
    if len == 0xFFFF_FFFF {
        let Some(l) = rd_u32(b, *pos) else {
            return malformed("truncated message length");
        };
        len = l;
        *pos += 4;
    }
    if len == 0 {
        return Ok(None);
    }
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    let Some(meta) = b.get(*pos..pos.saturating_add(len)) else {
        return malformed("truncated message metadata");
    };
    *pos += len;
    let Some(msg) = Table::root(meta) else {
        return malformed("bad message flatbuffer");
    };
    let version = msg.i16_or(0, 0);
    if !(3..=4).contains(&version) {
        // MetadataVersion V4 = 3, V5 = 4 (what arrow-go v12 reads).
        return malformed("message metadata version");
    }
    let header_type = msg.u8_or(1, 0);
    let Some(header) = msg.table(2) else {
        return malformed("message without header");
    };
    let body_len = msg.i64_or(3, 0);
    let body_len = usize::try_from(body_len).unwrap_or(usize::MAX);
    let Some(body) = b.get(*pos..pos.saturating_add(body_len)) else {
        return malformed("truncated message body");
    };
    *pos += body_len;
    Ok(Some(Msg {
        header_type,
        meta,
        header_pos: header.pos,
        body,
    }))
}

/// Internal marker of [`read_schema`] for a schema nested deeper than [`MAX_DEPTH`].
const TOO_DEEP_MARK: &str = "\u{0}arrow schema nested too deep";

/// `ipc.NewReader(bytes).Schema()` as `NewArrowRowScanner` reads the server's Arrow schema
/// when it makes the row scanner: Ok when arrow-go reads it (a schema nested deeper than
/// this reader parses included), Go's error otherwise.
pub fn check_schema(b: &[u8]) -> Result<()> {
    with_big_stack(|| match read_schema(b) {
        Ok(_) => Ok(()),
        Err(Error::Go(m)) if m == TOO_DEEP_MARK => Ok(()),
        Err(e) => Err(e),
    })
}

/// `ipc.NewReader(bytes).Schema()`: the schema of an IPC stream.
pub fn read_schema(b: &[u8]) -> Result<(Vec<Field>, usize)> {
    let mut pos = 0;
    let Some(m) = next_message(b, &mut pos)? else {
        return malformed("stream without schema");
    };
    if m.header_type != 1 {
        return malformed("first message is not a schema");
    }
    let t = Table {
        buf: m.meta,
        pos: m.header_pos,
    };
    let Some(fields) = t.table_vector(1) else {
        return malformed("bad schema fields");
    };
    let mut out = Vec::new();
    for f in fields {
        let Some(f) = read_field(f, 0) else {
            if TOO_DEEP.with(|d| d.replace(false)) {
                return Err(Error::Go(TOO_DEEP_MARK.into()));
            }
            return malformed("bad schema field");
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
    Timestamp {
        values: Vec<i64>,
        ntz: bool,
    },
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
            return malformed("missing field node");
        };
        self.inode += 1;
        let Ok(len) = usize::try_from(len) else {
            return malformed("negative length");
        };
        Ok((len, nulls))
    }

    fn buffer(&mut self) -> Result<&'a [u8]> {
        let Some(&(off, len)) = self.buffers.get(self.ibuf) else {
            return malformed("missing buffer");
        };
        self.ibuf += 1;
        let (Ok(off), Ok(len)) = (usize::try_from(off), usize::try_from(len)) else {
            return malformed("negative buffer");
        };
        match self.body.get(off..off.saturating_add(len)) {
            Some(b) => Ok(b),
            None => malformed("buffer outside the body"),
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
                return malformed("short validity bitmap");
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
                return malformed("short offsets buffer");
            };
            v.push(x);
        }
        if v.windows(2).any(|w| w[0] > w[1]) || v.first().is_some_and(|&x| x < 0) {
            return malformed("decreasing offsets");
        }
        Ok(v)
    }

    fn fixed<const N: usize>(&mut self, len: usize) -> Result<Vec<[u8; N]>> {
        let b = self.buffer()?;
        let mut v = Vec::with_capacity(len);
        for i in 0..len {
            let Some(s) = b.get(i * N..i * N + N) else {
                return malformed("short values buffer");
            };
            let mut a = [0u8; N];
            a.copy_from_slice(s);
            v.push(a);
        }
        Ok(v)
    }

    fn column(&mut self, f: &Field, depth: usize) -> Result<Column> {
        if depth > MAX_NESTING {
            // loadChild with ctx.max == 0.
            return recovered("arrow/ipc: nested type limit reached");
        }
        if f.dictionary {
            return Err(unhandled(f));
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
                        return malformed("short bool buffer");
                    };
                    v.push(byte & (1 << (i % 8)) != 0);
                }
                data = ColData::Bool(v);
            }
            DataType::Int { bits, signed } => {
                validity = self.validity(len, nulls)?;
                if !signed {
                    return Err(unhandled(f));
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
                    _ => return malformed("integer bit width"),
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
                    _ => return Err(unhandled(f)),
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
                        return malformed("string data outside its buffer");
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
                    return Err(unhandled(f));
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
                    return Err(unhandled(f));
                }
                data = ColData::Date(
                    self.fixed::<4>(len)?
                        .into_iter()
                        .map(i32::from_le_bytes)
                        .collect(),
                );
            }
            DataType::Timestamp { ntz } => {
                validity = self.validity(len, nulls)?;
                data = ColData::Timestamp {
                    values: self
                        .fixed::<8>(len)?
                        .into_iter()
                        .map(i64::from_le_bytes)
                        .collect(),
                    ntz: *ntz,
                };
            }
            DataType::List(child) => {
                validity = self.validity(len, nulls)?;
                let offsets = self.offsets(len)?;
                let c = self.column(child, depth + 1)?;
                if offsets
                    .last()
                    .is_some_and(|&e| usize::try_from(e).unwrap_or(usize::MAX) > c.len)
                {
                    return malformed("list offsets beyond the child");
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
                        return malformed("struct child shorter than the struct");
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
                    return malformed("map entries are not a struct");
                };
                if kv.len() != 2 || entries.dictionary {
                    return malformed("map entries shape");
                }
                // loadMap -> loadChild(entries struct) -> loadStruct -> loadChild(key/item):
                // the entries struct is one nesting level of its own.
                if depth + 1 > MAX_NESTING {
                    return recovered("arrow/ipc: nested type limit reached");
                }
                let (n, _enulls) = self.node()?;
                // The entries struct's own validity buffer.
                self.buffer()?;
                let keys = self.column(&kv[0], depth + 2)?;
                let items = self.column(&kv[1], depth + 2)?;
                if offsets
                    .last()
                    .is_some_and(|&e| usize::try_from(e).unwrap_or(usize::MAX) > n)
                    || keys.len < n
                    || items.len < n
                {
                    return malformed("map offsets beyond the entries");
                }
                data = ColData::Map {
                    offsets,
                    keys: Box::new(keys),
                    items: Box::new(items),
                };
            }
            DataType::Other(..) => return Err(unhandled(f)),
        }
        if let Some(v) = &validity
            && v.len() < len
        {
            return malformed("short validity");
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
    let (fields, pos) = match read_schema(stream) {
        Ok(x) => x,
        Err(Error::Go(m)) if m == TOO_DEEP_MARK => {
            // arrow-go reads the schema; a record batch then fails in loadChild (nested
            // far more than 64 levels), and a stream without one holds no records.
            let mut pos = 0;
            next_message(stream, &mut pos)?;
            while let Some(m) = next_message(stream, &mut pos)? {
                if m.header_type == 3 {
                    return recovered("arrow/ipc: nested type limit reached");
                }
            }
            return Ok((Vec::new(), Vec::new()));
        }
        Err(e) => return Err(e),
    };
    // Go's scanner makes its value containers from the schema: a type it does not handle
    // fails there, before any value is read.
    check_handled(&fields)?;
    let out = read_batches(&fields, stream, pos)?;
    Ok((fields, out))
}

/// The record batches of an IPC stream whose schema is `fields` (the messages from `pos`).
pub fn read_batches(fields: &[Field], stream: &[u8], mut pos: usize) -> Result<Vec<Record>> {
    let mut out = Vec::new();
    while let Some(m) = next_message(stream, &mut pos)? {
        match m.header_type {
            3 => {}
            // Dictionary batches only belong to dictionary-encoded fields, refused above.
            2 => continue,
            _ => return malformed("unexpected message type in a stream"),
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
                // BodyCompression{codec, method}: LZ4_FRAME (0) or ZSTD (1), per BUFFER (0).
                let codec = c.u8_or(0, 0);
                if codec > 1 {
                    return malformed("unknown body compression codec");
                }
                if c.u8_or(1, 0) != 0 {
                    return malformed("record batch body compression method");
                }
                let (b, list) = decompress_buffers(m.body, &buffers, codec)?;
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
        for f in fields {
            cols.push(ctx.column(f, 0)?);
        }
        let Ok(num_rows) = usize::try_from(length) else {
            return malformed("negative record length");
        };
        if cols.iter().any(|c| c.len < num_rows) {
            return malformed("column shorter than its record");
        }
        out.push(Record {
            num_rows,
            columns: cols,
        });
    }
    Ok(out)
}

/// arrow-go v12 `ipcSource.buffer` with a codec: every non-empty buffer is an `int64`
/// uncompressed length (-1: stored as is) and an LZ4 frame. Returns a new body holding the
/// plain buffers (8-byte aligned) and their (offset, length) list.
/// A decompressed body and its buffer list.
type PlainBody = (Vec<u8>, Vec<(i64, i64)>);

fn decompress_buffers(body: &[u8], bufs: &[(i64, i64)], codec: u8) -> Result<PlainBody> {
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
            return malformed("negative buffer");
        };
        let Some(raw) = body.get(o..o.saturating_add(l)) else {
            return malformed("buffer outside the body");
        };
        let Some((head, rest)) = raw.split_first_chunk::<8>() else {
            // binary.Read of the uint64 length from a shorter section: io.ErrUnexpectedEOF,
            // a panic that Reader.next recovers.
            return recovered("unexpected EOF");
        };
        let size = i64::from_le_bytes(*head);
        if size == -1 {
            out.extend_from_slice(rest);
        } else {
            let Ok(size) = usize::try_from(size) else {
                return malformed("negative uncompressed buffer length");
            };
            let mut plain = vec![0u8; size];
            // io.ReadFull(codec, raw): an error is a panic in arrow-go's ipcSource.buffer.
            let r = if codec == 0 {
                let mut dec = lz4_flex::frame::FrameDecoder::new(rest);
                std::io::Read::read_exact(&mut dec, &mut plain).map_err(|e| lz4_error_text(&e))
            } else {
                zstd_read_exact(rest, &mut plain)
            };
            if let Err(t) = r {
                // panic(err) in ipcSource.buffer, recovered by Reader.next.
                return recovered(&t);
            }
            out.extend_from_slice(&plain);
        }
        list.push((start, out.len() as i64 - start));
    }
    Ok((out, list))
}

/// The text of a failed `io.ReadFull` over pierrec/lz4's frame reader.
fn lz4_error_text(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        "unexpected EOF".into()
    } else {
        format!("lz4: {e}")
    }
}

/// `io.ReadFull` over klauspost/compress's zstd decoder.
fn zstd_read_exact(src: &[u8], out: &mut [u8]) -> std::result::Result<(), String> {
    let mut dec = ruzstd::decoding::StreamingDecoder::new(src).map_err(|e| format!("zstd: {e}"))?;
    match std::io::Read::read_exact(&mut dec, out) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err("unexpected EOF".into()),
        Err(e) => Err(format!("zstd: {e}")),
    }
}

/// arrow-go's `DataType.String()` of a field's type (dictionary-encoded fields included).
pub fn type_name(f: &Field) -> String {
    let base = dtype_name(&f.dtype);
    match f.dict_index {
        Some((bits, signed, ordered)) if f.dictionary => format!(
            "dictionary<values={base}, indices={}{bits}, ordered={ordered}>",
            if signed { "int" } else { "uint" }
        ),
        _ => base,
    }
}

fn dtype_name(d: &DataType) -> String {
    match d {
        DataType::Null => "null".into(),
        DataType::Bool => "bool".into(),
        DataType::Int { bits, signed } => format!("{}{bits}", if *signed { "int" } else { "uint" }),
        DataType::Float { precision } => match precision {
            0 => "float16".into(),
            1 => "float32".into(),
            _ => "float64".into(),
        },
        DataType::Utf8 => "utf8".into(),
        DataType::Binary => "binary".into(),
        DataType::Decimal {
            precision,
            scale,
            bits,
        } => match bits {
            128 => format!("decimal({precision}, {scale})"),
            b => format!("decimal{b}({precision}, {scale})"),
        },
        DataType::Date { unit } => if *unit == 0 { "date32" } else { "date64" }.into(),
        DataType::Timestamp { .. } => "timestamp".into(),
        DataType::List(c) => format!("list<{}: {}>", c.name, type_name(c)),
        DataType::Struct(cs) => format!(
            "struct<{}>",
            cs.iter()
                .map(|c| format!("{}: {}", c.name, type_name(c)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        DataType::Map(e) => match &e.dtype {
            DataType::Struct(kv) if kv.len() == 2 => {
                format!("map<{}, {}>", type_name(&kv[0]), type_name(&kv[1]))
            }
            _ => "map".into(),
        },
        DataType::Other(t, a, b) => {
            let unit = |u: i64| match u {
                0 => "s",
                1 => "ms",
                2 => "us",
                _ => "ns",
            };
            match t {
                9 => format!("time{b}[{}]", unit(*a)),
                11 => match a {
                    0 => "month_interval".into(),
                    1 => "day_time_interval".into(),
                    _ => "month_day_nano_interval".into(),
                },
                14 => "union".into(),
                15 => format!("fixed_size_binary[{a}]"),
                16 => format!("fixed_size_list[{a}]"),
                18 => format!("duration[{}]", unit(*a)),
                19 => "large_binary".into(),
                20 => "large_utf8".into(),
                21 => "large_list".into(),
                22 => "run_end_encoded".into(),
                23 => "binary_view".into(),
                24 => "string_view".into(),
                25 => "list_view".into(),
                26 => "large_list_view".into(),
                n => format!("arrow type {n}"),
            }
        }
    }
}

/// Go's `errArrowRowsUnhandledArrowType` from `makeColumnValuesContainers`.
fn unhandled(f: &Field) -> Error {
    Error::Go(format!(
        "databricks: driver error: databricks: failed creating column value container: databricks: arrow row scanner unhandled type {}",
        type_name(f)
    ))
}

fn handled(f: &Field) -> bool {
    if f.dictionary {
        return false;
    }
    match &f.dtype {
        DataType::Int { bits, signed } => *signed && matches!(bits, 8 | 16 | 32 | 64),
        DataType::Float { precision } => *precision != 0,
        DataType::Decimal { bits, .. } => *bits == 128,
        DataType::Date { unit } => *unit == 0,
        DataType::List(c) => handled(c),
        DataType::Struct(cs) => cs.iter().all(handled),
        DataType::Map(e) => match &e.dtype {
            DataType::Struct(kv) => kv.iter().all(handled),
            _ => false,
        },
        DataType::Other(..) => false,
        _ => true,
    }
}

/// `makeColumnValuesContainers`: every field's type must be one the scanner handles
/// (checked depth first, as Go recurses into list, map and struct children).
pub fn check_handled(fields: &[Field]) -> Result<()> {
    fn first_unhandled(f: &Field) -> Option<&Field> {
        if f.dictionary {
            return Some(f);
        }
        match &f.dtype {
            DataType::List(c) => first_unhandled(c),
            // Go makes the item container before the key container.
            DataType::Map(e) => match &e.dtype {
                DataType::Struct(kv) if kv.len() == 2 => {
                    first_unhandled(&kv[1]).or_else(|| first_unhandled(&kv[0]))
                }
                _ => Some(f),
            },
            DataType::Struct(cs) => cs.iter().find_map(first_unhandled),
            _ if handled(f) => None,
            _ => Some(f),
        }
    }
    for f in fields {
        if let Some(u) = first_unhandled(f) {
            crate::zlog::log(
                crate::zlog::ERROR,
                &[],
                &format!(
                    "databricks: arrow row scanner unhandled type {}",
                    type_name(u)
                ),
            );
            return Err(unhandled(u));
        }
    }
    Ok(())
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
            return malformed("truncated struct vector");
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
    /// A `time.Time`.
    Time(crate::govalue::GoTime),
    /// Reading the value fails in Go with this error.
    Error(String),
}

/// How a column's values are read: its Thrift type, the native-decimal option and the
/// session location (`timezone`, UTC by default).
#[derive(Debug, Clone)]
pub struct ValueCtx<'a> {
    pub db_type: i32,
    pub native_decimal: bool,
    pub loc: &'a crate::govalue::Loc,
    pub column: &'a str,
}

/// `makeFieldValueContainer` + `Value(i)` for a top-level column (`ScanRow`).
pub fn column_value(c: &Column, i: usize, cx: &ValueCtx<'_>) -> Value {
    use crate::govalue::GoTime;
    if c.is_null(i) {
        return Value::Nil;
    }
    match &c.data {
        ColData::Null => Value::Nil,
        ColData::Bool(v) => v.get(i).map_or(Value::Nil, |b| Value::Bool(*b)),
        ColData::Int(v) => v.get(i).map_or(Value::Nil, |x| Value::Int(*x)),
        ColData::F32(v) => v.get(i).map_or(Value::Nil, |x| Value::Float32(*x)),
        ColData::F64(v) => v.get(i).map_or(Value::Nil, |x| Value::Float64(*x)),
        ColData::Decimal { values, scale } => match values.get(i) {
            None => Value::Nil,
            // A top-level DECIMAL with useArrowNativeDecimal: the exact string.
            Some(x) if cx.db_type == 15 && cx.native_decimal => {
                Value::Str(crate::govalue::decimal_exact(*x, *scale))
            }
            // Otherwise the decimal128 holder's float64.
            Some(x) => Value::Float64(crate::govalue::decimal_to_f64(*x, *scale).unwrap_or(0.0)),
        },
        ColData::Utf8(v) => {
            let Some(b) = v.get(i) else {
                return Value::Nil;
            };
            let s = go_string(b);
            if cx.db_type == 8 {
                // timestampStringValueContainer: HandleDateTime(.., "TIMESTAMP", .., location);
                // a parse error is logged and the zero time.Time is the value.
                return match crate::govalue::parse_datetime(&s, true, cx.column, cx.loc) {
                    Ok(t) => Value::Time(t),
                    Err(e) => {
                        crate::zlog::log_ctx(
                            crate::zlog::ERROR,
                            &[("error", crate::zlog::Fv::Str(e))],
                            "databrics: arrow row scanner failed to parse date/time",
                        );
                        Value::Time(GoTime::zero())
                    }
                };
            }
            Value::Str(s)
        }
        ColData::Binary(v) => v.get(i).map_or(Value::Nil, |b| Value::Bytes(b.clone())),
        // Date32.ToTime().In(location); a timestamp through the microsecond toTimestampFn,
        // shifted into the location unless it is a TIMESTAMP_NTZ wall clock.
        ColData::Date(v) => v.get(i).map_or(Value::Nil, |d| {
            Value::Time(GoTime::from_unix_nanos(
                i128::from(*d) * 86_400 * 1_000_000_000,
                cx.loc,
            ))
        }),
        ColData::Timestamp { values, ntz } => values.get(i).map_or(Value::Nil, |t| {
            let loc = if *ntz {
                crate::govalue::utc()
            } else {
                cx.loc.clone()
            };
            Value::Time(GoTime::from_unix_nanos(i128::from(*t) * 1_000, &loc))
        }),
        ColData::List { .. } | ColData::Struct { .. } | ColData::Map { .. } => {
            match complex_value(c, i, cx.loc) {
                Ok(s) => Value::Str(s),
                Err(e) => Value::Error(e),
            }
        }
    }
}

/// A Go string of database bytes: text that is not UTF-8 is carried as Go's bytes
/// (ADR-018 escapes).
pub fn go_string(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => schema_rs::gostr::from_go_bytes(b).into_owned(),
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
fn complex_value(
    c: &Column,
    i: usize,
    loc: &crate::govalue::Loc,
) -> std::result::Result<String, String> {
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
                    r.push_str(&complex_value(child, k, loc)?);
                } else {
                    r.push_str(&scalar_json(child, k, loc)?);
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
                // keys.Value(k) then marshalScalar: a complex key is its JSON text as a JSON
                // string; a null key is the slot's zero value (Go does not check it).
                let key = if is_complex(keys) {
                    marshal_string(&complex_value(keys, k, loc)?)
                } else {
                    scalar_json(keys, k, loc)?
                };
                let val = if items.is_null(k) {
                    "null".to_string()
                } else if is_complex(items) {
                    complex_value(items, k, loc)?
                } else {
                    scalar_json(items, k, loc)?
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
                r.push_str(&marshal_go_bytes(&schema_rs::gostr::unescape(name)));
                r.push(':');
                if child.is_null(i) {
                    r.push_str("null");
                } else if is_complex(child) {
                    r.push_str(&complex_value(child, i, loc)?);
                } else {
                    r.push_str(&scalar_json(child, i, loc)?);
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
fn scalar_json(
    c: &Column,
    i: usize,
    loc: &crate::govalue::Loc,
) -> std::result::Result<String, String> {
    match &c.data {
        ColData::Null => Ok("null".into()),
        ColData::Bool(v) => Ok(v.get(i).copied().unwrap_or(false).to_string()),
        ColData::Int(v) => Ok(v.get(i).copied().unwrap_or(0).to_string()),
        // json.Marshal of a Go string: each invalid byte becomes U+FFFD.
        ColData::Utf8(v) => Ok(marshal_go_bytes(v.get(i).ok_or("index")?)),
        ColData::F32(v) => {
            let f = f64::from(*v.get(i).ok_or("index")?);
            if !f.is_finite() {
                return Err(unsupported_float(f));
            }
            Ok(crate::govalue::format_float_json(f, true))
        }
        ColData::F64(v) => {
            let f = *v.get(i).ok_or("index")?;
            if !f.is_finite() {
                return Err(unsupported_float(f));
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
            crate::govalue::GoTime::from_unix_nanos(
                i128::from(*v.get(i).ok_or("index")?) * 86_400 * 1_000_000_000,
                loc
            )
            .string()
        )),
        ColData::Timestamp { values, ntz } => {
            let l = if *ntz {
                crate::govalue::utc()
            } else {
                loc.clone()
            };
            Ok(format!(
                "\"{}\"",
                crate::govalue::GoTime::from_unix_nanos(
                    i128::from(*values.get(i).ok_or("index")?) * 1_000,
                    &l
                )
                .string()
            ))
        }
        // Complex values are rendered by complex_value.
        _ => Err("json: unsupported type".into()),
    }
}

/// `json.Marshal` of a NaN or infinite float.
fn unsupported_float(f: f64) -> String {
    let v = if f.is_nan() {
        "NaN"
    } else if f > 0.0 {
        "+Inf"
    } else {
        "-Inf"
    };
    format!("json: unsupported value: {v}")
}

/// `json.Marshal` (and sql-go's `jsonfmt`) of a Go string's bytes: each byte
/// `utf8.DecodeRune` rejects is written as the escape `\ufffd`.
fn marshal_go_bytes(b: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(b) {
        return marshal_string(s);
    }
    let mut out = String::with_capacity(b.len() + 8);
    out.push('"');
    let mut i = 0;
    while i < b.len() {
        let (c, n) = gojsonc::decode_rune(&b[i..]);
        if c == '\u{FFFD}' && n <= 1 {
            out.push_str("\\ufffd");
            i += 1;
        } else {
            let q = marshal_string(c.encode_utf8(&mut [0u8; 4]));
            out.push_str(&q[1..q.len() - 1]);
            i += n;
        }
    }
    out.push('"');
    out
}
