//! The scan of `sqlite_schema` that `sqlite3InitOne` runs when SQLite loads a schema
//! (`SELECT*FROM "main".sqlite_master ORDER BY rowid`), with SQLite's corruption checks at the
//! points SQLite makes them, so that a corrupt file fails exactly where SQLite fails:
//!
//! * the B-tree cursor (`moveToRoot`, `moveToChild`, `moveToLeftmost`, `sqlite3BtreeNext`,
//!   `getAndInitPage`, `btreeInitPage`, `decodeFlags`): page numbers out of range, unknown
//!   page types, too many cells, empty or index pages below a table page, more than 19
//!   levels;
//! * the cell (`findCell`, `btreeParseCellPtr`, `fetchPayload`) and the record as `OP_Column`
//!   reads columns 0..4 one at a time (header size, the header/body size checks, serial types
//!   10 and 11 as NULL, NaN as NULL), the local part and the overflow chain
//!   (`sqlite3VdbeMemFromBtree`, `accessPayload`, `getOverflowPage` with its pointer-map
//!   guess in auto-vacuum databases).
//!
//! Every error is SQLite's `database disk image is malformed` (also for a cell that would make
//! SQLite read past the end of its page buffer).

use std::collections::HashMap;
use std::rc::Rc;

use crate::Error;
use crate::file::{MasterRow, Pager, Value};

/// `SQLITE_CORRUPT`'s message.
pub const MALFORMED: &str = "database disk image is malformed";

fn corrupt() -> Error {
    Error::Sqlite(MALFORMED.into())
}

fn past_page() -> Error {
    // A cell that runs past its page: SQLite's cell checks report it as corrupt.
    Error::Sqlite("database disk image is malformed".into())
}

/// The scan's result: the rows read before the first error, and that error.
pub struct SchemaScan {
    pub rows: Vec<MasterRow>,
    pub error: Option<Error>,
}

/// `btreeInitPage`'s view of a page.
#[derive(Clone)]
struct MemPage {
    data: Rc<Vec<u8>>,
    hdr: usize,
    leaf: bool,
    int_key: bool,
    n_cell: usize,
    child_ptr: usize,
}

struct Scanner<'a> {
    pager: &'a mut Pager,
    pages: HashMap<u32, MemPage>,
    page_size: usize,
    usable: usize,
    /// Rows visited (bounded: a corrupt tree can make SQLite visit pages many times over).
    work: u64,
}

fn be16(b: &[u8], at: usize) -> Result<usize, Error> {
    let x = b.get(at..at + 2).ok_or_else(past_page)?;
    Ok(usize::from(u16::from_be_bytes([
        x.first().copied().unwrap_or(0),
        x.get(1).copied().unwrap_or(0),
    ])))
}

fn be32(b: &[u8], at: usize) -> Result<u32, Error> {
    let x = b.get(at..at + 4).ok_or_else(past_page)?;
    let mut v = 0u32;
    for &c in x {
        v = (v << 8) | u32::from(c);
    }
    Ok(v)
}

fn byte(b: &[u8], at: usize) -> Result<u8, Error> {
    b.get(at).copied().ok_or_else(past_page)
}

/// `sqlite3GetVarint`: (value, bytes).
fn get_varint(b: &[u8], at: usize) -> Result<(u64, usize), Error> {
    let mut v: u64 = 0;
    for i in 0..8 {
        let c = byte(b, at + i)?;
        v = (v << 7) | u64::from(c & 0x7f);
        if c & 0x80 == 0 {
            return Ok((v, i + 1));
        }
    }
    let c = byte(b, at + 8)?;
    Ok(((v << 8) | u64::from(c), 9))
}

/// `sqlite3GetVarint32` (the caller handled a first byte below 0x80).
fn get_varint32(b: &[u8], at: usize) -> Result<(u32, usize), Error> {
    let (v, n) = get_varint(b, at)?;
    Ok((u32::try_from(v).unwrap_or(u32::MAX), n))
}

/// `sqlite3VdbeSerialTypeLen`.
fn serial_len(t: u32) -> u64 {
    match t {
        0 | 8..=11 => 0,
        1..=4 => u64::from(t),
        5 => 6,
        6 | 7 => 8,
        t => u64::from((t - 12) / 2),
    }
}

impl Scanner<'_> {
    fn n_page(&self) -> u32 {
        self.pager.n_pages
    }

    /// `getAndInitPage`.
    fn get_and_init(&mut self, pgno: u32) -> Result<MemPage, Error> {
        if pgno > self.n_page() || pgno == 0 {
            return Err(corrupt());
        }
        if let Some(p) = self.pages.get(&pgno) {
            return Ok(p.clone());
        }
        let data = self.pager.page(pgno).map_err(|_| corrupt())?;
        let hdr = if pgno == 1 { 100 } else { 0 };
        let flag = byte(&data, hdr)?;
        // decodeFlags
        let (leaf, int_key) = match flag {
            13 => (true, true),
            10 => (true, false),
            5 => (false, true),
            2 => (false, false),
            _ => return Err(corrupt()),
        };
        let n_cell = be16(&data, hdr + 3)?;
        if n_cell > (self.page_size - 8) / 6 {
            return Err(corrupt());
        }
        let p = MemPage {
            data,
            hdr,
            leaf,
            int_key,
            n_cell,
            child_ptr: if leaf { 0 } else { 4 },
        };
        self.pages.insert(pgno, p.clone());
        Ok(p)
    }

    /// `findCell`: the (masked) offset of cell `ix`.
    fn find_cell(&self, p: &MemPage, ix: usize) -> Result<usize, Error> {
        let at = p.hdr + 8 + p.child_ptr + 2 * ix;
        Ok(be16(&p.data, at)? & (self.page_size - 1))
    }

    /// `moveToChild`.
    fn move_to_child(&mut self, stack: &mut Vec<(MemPage, usize)>, pgno: u32) -> Result<(), Error> {
        if stack.len() > 19 {
            return Err(corrupt());
        }
        let p = self.get_and_init(pgno)?;
        if p.n_cell < 1 || !p.int_key {
            return Err(corrupt());
        }
        stack.push((p, 0));
        Ok(())
    }

    /// `moveToLeftmost`.
    fn move_to_leftmost(&mut self, stack: &mut Vec<(MemPage, usize)>) -> Result<(), Error> {
        loop {
            let Some((p, ix)) = stack.last() else {
                return Ok(());
            };
            if p.leaf {
                return Ok(());
            }
            let cell = self.find_cell(p, *ix)?;
            let child = be32(&p.data, cell)?;
            self.move_to_child(stack, child)?;
        }
    }

    /// `sqlite3BtreeNext`: false when the cursor ran off the end.
    fn next(&mut self, stack: &mut Vec<(MemPage, usize)>) -> Result<bool, Error> {
        loop {
            let Some((p, ix)) = stack.last_mut() else {
                return Ok(false);
            };
            *ix += 1;
            if *ix < p.n_cell {
                if p.leaf {
                    return Ok(true);
                }
                self.move_to_leftmost(stack)?;
                return Ok(true);
            }
            // btreeNext
            if !p.leaf {
                let right = be32(&p.data, p.hdr + 8)?;
                self.move_to_child(stack, right)?;
                self.move_to_leftmost(stack)?;
                return Ok(true);
            }
            loop {
                if stack.len() <= 1 {
                    return Ok(false);
                }
                stack.pop();
                let Some((p, ix)) = stack.last() else {
                    return Ok(false);
                };
                if *ix < p.n_cell {
                    break;
                }
            }
            // An intKey (table) parent: sqlite3BtreeNext again (the loop).
        }
    }

    /// `getOverflowPage` (only the next page number is needed).
    fn overflow_next(&mut self, ovfl: u32) -> Result<u32, Error> {
        if self.pager.auto_vacuum {
            // The pointer map may name the next page without reading this one.
            let per_map = self.usable / 5 + 1;
            let pending = (0x4000_0000 / self.page_size) as u32 + 1;
            let ptrmap_pageno = |pgno: u32| -> u32 {
                if pgno < 2 {
                    return 0;
                }
                let i = (pgno as usize - 2) / per_map;
                let mut ret = (i * per_map + 2) as u32;
                if ret == pending {
                    ret += 1;
                }
                ret
            };
            let mut guess = ovfl.saturating_add(1);
            while ptrmap_pageno(guess) == guess || guess == pending {
                guess += 1;
            }
            if guess <= self.n_page() {
                let map = ptrmap_pageno(guess);
                let data = self.pager.page(map).map_err(|_| corrupt())?;
                let off = 5 * (guess as i64 - map as i64 - 1);
                if off < 0 {
                    return Err(corrupt());
                }
                let off = off as usize;
                let e_type = byte(&data, off)?;
                let pgno = be32(&data, off + 1)?;
                if !(1..=5).contains(&e_type) {
                    return Err(corrupt());
                }
                if e_type == 4 && pgno == ovfl {
                    return Ok(guess);
                }
            }
        }
        let data = self.pager.page(ovfl).map_err(|_| corrupt())?;
        be32(&data, 0)
    }

    /// `accessPayload` (read) of the cell whose payload starts at `pay` on `page`.
    fn access_payload(
        &mut self,
        page: &[u8],
        pay: usize,
        n_local: usize,
        mut offset: u64,
        amt: u64,
    ) -> Result<Vec<u8>, Error> {
        if pay > self.usable - n_local {
            return Err(corrupt());
        }
        let mut out = Vec::new();
        let mut amt = amt;
        if offset < n_local as u64 {
            let a = amt.min(n_local as u64 - offset) as usize;
            let s = pay + offset as usize;
            out.extend_from_slice(page.get(s..s + a).ok_or_else(past_page)?);
            amt -= a as u64;
            offset = 0;
        } else {
            offset -= n_local as u64;
        }
        if amt > 0 {
            let ovfl_size = (self.usable - 4) as u64;
            let mut next = be32(page, pay + n_local)?;
            while next != 0 {
                if next > self.n_page() {
                    return Err(corrupt());
                }
                if offset >= ovfl_size {
                    next = self.overflow_next(next)?;
                    offset -= ovfl_size;
                } else {
                    let a = amt.min(ovfl_size - offset) as usize;
                    let data = self.pager.page(next).map_err(|_| corrupt())?;
                    next = be32(&data, 0)?;
                    let s = offset as usize + 4;
                    out.extend_from_slice(data.get(s..s + a).ok_or_else(past_page)?);
                    amt -= a as u64;
                    if amt == 0 {
                        return Ok(out);
                    }
                    offset = 0;
                }
            }
            if amt > 0 {
                return Err(corrupt());
            }
        }
        Ok(out)
    }

    /// The row under the cursor, as `OP_Column` 0..4 read it.
    fn row(&mut self, p: &MemPage, ix: usize) -> Result<MasterRow, Error> {
        let data = p.data.clone();
        let d: &[u8] = &data;
        let c = self.find_cell(p, ix)?;
        // btreeParseCellPtr (table leaf)
        let mut it = c;
        let mut n_payload = u64::from(byte(d, it)?);
        if n_payload >= 0x80 {
            let end = it + 8;
            n_payload &= 0x7f;
            loop {
                it += 1;
                let b = byte(d, it)?;
                n_payload = (n_payload << 7) | u64::from(b & 0x7f);
                if !(b >= 0x80 && it < end) {
                    break;
                }
            }
            n_payload &= 0xffff_ffff;
        }
        it += 1;
        let (key, n) = get_varint(d, it)?;
        it += n;
        let pay = it;
        let max_local = self.usable - 35;
        let min_local = (self.usable - 12) * 32 / 255 - 23;
        let n_local = if n_payload <= max_local as u64 {
            n_payload as usize
        } else {
            let surplus =
                min_local as u64 + (n_payload - min_local as u64) % (self.usable as u64 - 4);
            if surplus <= max_local as u64 {
                surplus as usize
            } else {
                min_local
            }
        };
        // fetchPayload
        let sz_row_local = n_local.min(self.page_size.saturating_sub(pay));
        let payload_size = n_payload;
        let max_record = (self.page_size as u64) * u64::from(self.n_page());
        // OP_Column
        let first = byte(d, pay)?;
        let (hdr_size, mut i_hdr_offset) = if first < 0x80 {
            (u32::from(first), 1usize)
        } else {
            let (v, n) = get_varint32(d, pay)?;
            (v, n)
        };
        let mut a_row: Option<usize> = Some(pay);
        let mut sz_row = sz_row_local;
        if (sz_row as u64) < u64::from(hdr_size) {
            a_row = None;
            sz_row = 0;
            if hdr_size > 98307 || u64::from(hdr_size) > payload_size {
                return Err(corrupt());
            }
        }
        let mut a_type: Vec<u32> = Vec::new();
        let mut a_offset: Vec<u32> = vec![hdr_size];
        let mut n_hdr_parsed = 0usize;
        let mut vals: Vec<Value> = Vec::with_capacity(5);
        let mut raw: (Vec<u16>, Vec<u16>) = (Vec::new(), Vec::new());
        for p2 in 0..5usize {
            let t: u32;
            if n_hdr_parsed <= p2 {
                if (i_hdr_offset as u64) < u64::from(hdr_size) {
                    // The header: in the page, or read through the overflow chain.
                    let hdr_buf: Vec<u8>;
                    let (z, base): (&[u8], usize) = match a_row {
                        Some(a) => (d, a),
                        None => {
                            let mut h =
                                self.access_payload(d, pay, n_local, 0, u64::from(hdr_size))?;
                            h.push(0);
                            hdr_buf = h;
                            (&hdr_buf, 0)
                        }
                    };
                    let end_hdr = hdr_size as usize;
                    let mut i = n_hdr_parsed;
                    let mut off64 = u64::from(*a_offset.get(i).unwrap_or(&0));
                    let mut zh = i_hdr_offset;
                    loop {
                        let b = byte(z, base + zh)?;
                        let ty = if b < 0x80 {
                            zh += 1;
                            u32::from(b)
                        } else {
                            let (v, n) = get_varint32(z, base + zh)?;
                            zh += n;
                            v
                        };
                        off64 += serial_len(ty);
                        if a_type.len() <= i {
                            a_type.resize(i + 1, 0);
                        }
                        if let Some(x) = a_type.get_mut(i) {
                            *x = ty;
                        }
                        i += 1;
                        if a_offset.len() <= i {
                            a_offset.resize(i + 1, 0);
                        }
                        if let Some(x) = a_offset.get_mut(i) {
                            *x = (off64 & 0xffff_ffff) as u32;
                        }
                        if !(i <= p2 && zh < end_hdr) {
                            break;
                        }
                    }
                    if (zh >= end_hdr && (zh > end_hdr || off64 != payload_size))
                        || off64 > payload_size
                    {
                        if hdr_size == 0 {
                            i = 0;
                            zh = end_hdr;
                        } else {
                            return Err(corrupt());
                        }
                    }
                    n_hdr_parsed = i;
                    i_hdr_offset = zh;
                    t = a_type.get(p2).copied().unwrap_or(0);
                } else {
                    t = 0;
                }
                if n_hdr_parsed <= p2 {
                    vals.push(Value::Null);
                    continue;
                }
            } else {
                t = a_type.get(p2).copied().unwrap_or(0);
            }
            let start = u64::from(*a_offset.get(p2).unwrap_or(&0));
            let end = u64::from(*a_offset.get(p2 + 1).unwrap_or(&0));
            let len = serial_len(t);
            let bytes: Vec<u8> = if sz_row as u64 >= end {
                let s = pay + start as usize;
                d.get(s..s + len as usize).ok_or_else(past_page)?.to_vec()
            } else if len == 0 {
                Vec::new()
            } else {
                // sqlite3VdbeMemFromBtree
                if max_record < start + len {
                    return Err(corrupt());
                }
                if start + len <= sz_row_local as u64 {
                    let s = pay + start as usize;
                    d.get(s..s + len as usize).ok_or_else(past_page)?.to_vec()
                } else {
                    self.access_payload(d, pay, n_local, start, len)?
                }
            };
            if (p2 == 1 || p2 == 2) && self.pager.encoding != 1 && t >= 13 && t % 2 == 1 {
                // A UTF-16 database compares a bound name with the stored code units.
                let units = crate::text::utf16_units(&bytes, self.pager.encoding == 3);
                if p2 == 1 {
                    raw.0 = units;
                } else {
                    raw.1 = units;
                }
            }
            vals.push(self.pager.serial_value(t, &bytes)?);
        }
        let mut v = vals.into_iter();
        let mut next = || v.next().unwrap_or(Value::Null);
        Ok(MasterRow {
            rowid: key as i64,
            typ: next(),
            name: next(),
            tbl_name: next(),
            rootpage: next(),
            sql: next(),
            utf16: (self.pager.encoding != 1).then(|| Box::new(raw)),
        })
    }

    fn scan(&mut self, rows: &mut Vec<MasterRow>) -> Result<(), Error> {
        // sqlite3BtreeFirst: moveToRoot, then moveToLeftmost.
        let root = self.get_and_init(1)?;
        if !root.int_key {
            return Err(corrupt());
        }
        let mut stack: Vec<(MemPage, usize)> = Vec::new();
        if root.n_cell > 0 {
            stack.push((root, 0));
        } else if !root.leaf {
            let sub = be32(&root.data, root.hdr + 8)?;
            stack.push((root, 0));
            self.move_to_child(&mut stack, sub)?;
        } else {
            return Ok(());
        }
        self.move_to_leftmost(&mut stack)?;
        loop {
            // A cycle in the B-tree descends deeper each time and is reported by the depth
            // check of `move_to_child` (BTCURSOR_MAX_DEPTH); a large schema is read whole.
            self.work += 1;
            let Some((p, ix)) = stack.last() else {
                return Ok(());
            };
            let (p, ix) = (p.clone(), *ix);
            rows.push(self.row(&p, ix)?);
            if !self.next(&mut stack)? {
                return Ok(());
            }
        }
    }
}

/// A B-tree cell as SQLite's cursor reads it for a row whose every column is fetched:
/// `btreeParseCellPtr` (table leaf) or `btreeParseCellPtrIndex` (`index`; `c` is past an
/// interior cell's child pointer) at the (already masked, `findCell`) offset `c`, the payload
/// size kept to 32 bits, the local part `fetchPayload` tolerates up to the end of the page,
/// and the rest through `accessPayload` (its local-size check, the overflow chain with the
/// pointer-map guess, no bound on revisited overflow pages). Returns (rowid or 0, payload).
pub(crate) fn cell_payload(
    pager: &mut Pager,
    d: &[u8],
    c: usize,
    index: bool,
) -> Result<(i64, Vec<u8>), Error> {
    let mut s = Scanner {
        page_size: pager.page_size,
        usable: pager.usable,
        pager,
        pages: HashMap::new(),
        work: 0,
    };
    let mut it = c;
    let mut n_payload = u64::from(byte(d, it)?);
    if n_payload >= 0x80 {
        let end = it + 8;
        n_payload &= 0x7f;
        loop {
            it += 1;
            let b = byte(d, it)?;
            n_payload = (n_payload << 7) | u64::from(b & 0x7f);
            if !(b >= 0x80 && it < end) {
                break;
            }
        }
        n_payload &= 0xffff_ffff;
    }
    it += 1;
    let key = if index {
        0
    } else {
        let (key, n) = get_varint(d, it)?;
        it += n;
        key
    };
    let pay = it;
    let max_local = if index {
        (s.usable - 12) * 64 / 255 - 23
    } else {
        s.usable - 35
    };
    let min_local = (s.usable - 12) * 32 / 255 - 23;
    let n_local = if n_payload <= max_local as u64 {
        n_payload as usize
    } else {
        let surplus = min_local as u64 + (n_payload - min_local as u64) % (s.usable as u64 - 4);
        if surplus <= max_local as u64 {
            surplus as usize
        } else {
            min_local
        }
    };
    let sz_row_local = n_local.min(s.page_size.saturating_sub(pay));
    if n_payload <= sz_row_local as u64 {
        let out = d.get(pay..pay + n_payload as usize).ok_or_else(past_page)?;
        return Ok((key as i64, out.to_vec()));
    }
    if n_payload > 1_000_000_000 {
        return Err(corrupt());
    }
    let out = s.access_payload(d, pay, n_local, 0, n_payload)?;
    Ok((key as i64, out))
}

/// `sqlite3InitOne`'s read of the schema table.
pub fn schema_scan(pager: &mut Pager) -> SchemaScan {
    let mut rows = Vec::new();
    if pager.n_pages == 0 {
        return SchemaScan { rows, error: None };
    }
    let mut s = Scanner {
        page_size: pager.page_size,
        usable: pager.usable,
        pager,
        pages: HashMap::new(),
        work: 0,
    };
    let error = s.scan(&mut rows).err();
    SchemaScan { rows, error }
}
