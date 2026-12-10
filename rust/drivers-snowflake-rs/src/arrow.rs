//! A minimal Arrow IPC stream reader (the result format gosnowflake reads by default):
//! the schema and record batches of `Utf8` columns, which is what Snowflake sends for
//! `TEXT` results. Anything else (other column types, dictionaries, body compression,
//! big-endian data) answers `Unsupported`.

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

/// One decoded column value of a record batch.
pub type Cell = Option<String>;

/// The rows of an Arrow IPC stream (row-major), and the number of schema fields.
pub fn read_stream(data: &[u8]) -> Result<(usize, Vec<Vec<Cell>>)> {
    let mut pos = 0usize;
    let mut nfields: Option<usize> = None;
    let mut rows: Vec<Vec<Cell>> = Vec::new();
    loop {
        if pos >= data.len() {
            break;
        }
        let mut len = rd_i32(data, pos)?;
        pos += 4;
        if len == -1 {
            len = rd_i32(data, pos)?;
            pos += 4;
        }
        if len == 0 {
            break;
        }
        if len < 0 {
            return Err(bad("negative metadata length"));
        }
        let meta = data
            .get(pos..pos + len as usize)
            .ok_or_else(|| bad("truncated message"))?;
        pos += len as usize;
        let msg = Table::root(meta)?;
        let header_type = msg.u8(1, 0)?;
        let body_len = msg.i64(3, 0)?;
        if body_len < 0 {
            return Err(bad("negative body length"));
        }
        let body = data
            .get(pos..pos + body_len as usize)
            .ok_or_else(|| bad("truncated body"))?;
        pos += body_len as usize;
        let header = msg.table(2)?.ok_or_else(|| bad("message without header"))?;
        match header_type {
            1 => {
                if nfields.is_some() {
                    return Err(bad("second schema"));
                }
                if header.i16(0, 0)? != 0 {
                    return Err(bad("big-endian data"));
                }
                let n = header.vector(1)?.map(|(_, l)| l).unwrap_or(0);
                for k in 0..n {
                    let f = header.vector_table(1, k)?;
                    if f.table(4)?.is_some() {
                        return Err(bad("dictionary-encoded column"));
                    }
                    if f.vector(5)?.is_some_and(|(_, l)| l > 0) {
                        return Err(bad("nested column"));
                    }
                    if f.u8(2, 0)? != 5 {
                        return Err(bad("a column that is not Utf8"));
                    }
                }
                nfields = Some(n);
            }
            3 => {
                let n = nfields.ok_or_else(|| bad("record batch before schema"))?;
                if header.table(3)?.is_some() {
                    return Err(bad("compressed record batch"));
                }
                let length = usize::try_from(header.i64(0, 0)?).map_err(|_| bad("length"))?;
                let (nodes, nnodes) = header.vector(1)?.ok_or_else(|| bad("no nodes"))?;
                let (bufs, nbufs) = header.vector(2)?.ok_or_else(|| bad("no buffers"))?;
                if nnodes != n || nbufs != 3 * n {
                    return Err(bad("node/buffer count"));
                }
                let start = rows.len();
                rows.extend((0..length).map(|_| Vec::with_capacity(n)));
                for c in 0..n {
                    let node_len = rd_i64(meta, nodes + 16 * c)?;
                    let null_count = rd_i64(meta, nodes + 16 * c + 8)?;
                    if node_len != length as i64 {
                        return Err(bad("column length differs from the batch length"));
                    }
                    let buf = |b: usize| -> Result<&[u8]> {
                        let off = rd_i64(meta, bufs + 16 * b)?;
                        let l = rd_i64(meta, bufs + 16 * b + 8)?;
                        let (off, l) = (
                            usize::try_from(off).map_err(|_| bad("buffer offset"))?,
                            usize::try_from(l).map_err(|_| bad("buffer length"))?,
                        );
                        body.get(off..off + l)
                            .ok_or_else(|| bad("buffer out of the body"))
                    };
                    let validity = buf(3 * c)?;
                    let offsets = buf(3 * c + 1)?;
                    let values = buf(3 * c + 2)?;
                    for r in 0..length {
                        let valid = null_count == 0
                            || validity.is_empty()
                            || validity.get(r / 8).is_some_and(|b| b & (1 << (r % 8)) != 0);
                        let cell = if valid {
                            let a = rd_i32(offsets, 4 * r)?;
                            let b = rd_i32(offsets, 4 * r + 4)?;
                            if a < 0 || b < a {
                                return Err(bad("offsets"));
                            }
                            let s = values
                                .get(a as usize..b as usize)
                                .ok_or_else(|| bad("string out of the data buffer"))?;
                            // Go's array.String.Value does not validate UTF-8.
                            Some(String::from_utf8(s.to_vec()).map_err(|_| bad("non-UTF-8 text"))?)
                        } else {
                            None
                        };
                        if let Some(row) = rows.get_mut(start + r) {
                            row.push(cell);
                        }
                    }
                }
            }
            2 => return Err(bad("dictionary batch")),
            other => return Err(bad(&format!("message type {other}"))),
        }
    }
    let n = nfields.ok_or_else(|| bad("no schema"))?;
    Ok((n, rows))
}
