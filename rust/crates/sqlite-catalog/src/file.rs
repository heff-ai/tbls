//! Read-only access to the SQLite 3 file format: the database header (page size, reserved
//! bytes, text encoding, database size), committed frames of a `-wal` file (the recovery
//! `walIndexRecover` does), table and index B-trees with overflow chains, and records.
//!
//! Every inconsistency is reported as `Error::Unsupported` ("database disk image is
//! malformed" in SQLite), never as a panic: all offsets are checked, page cycles and depth are
//! bounded, and arithmetic is checked.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::rc::Rc;

use crate::Error;

/// One SQLite value (a record field).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

/// One row of `sqlite_schema`.
#[derive(Debug, Clone, PartialEq)]
pub struct MasterRow {
    pub rowid: i64,
    pub typ: Value,
    pub name: Value,
    pub tbl_name: Value,
    pub rootpage: Value,
    pub sql: Value,
}

fn malformed(what: impl std::fmt::Display) -> Error {
    Error::Unsupported(format!("database disk image is malformed: {what}"))
}

fn be16(b: &[u8], at: usize) -> Option<u32> {
    let x = b.get(at..at + 2)?;
    Some(u32::from(u16::from_be_bytes([*x.first()?, *x.get(1)?])))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let x = b.get(at..at + 4)?;
    Some(u32::from_be_bytes([
        *x.first()?,
        *x.get(1)?,
        *x.get(2)?,
        *x.get(3)?,
    ]))
}

/// SQLite varint at `b[at..]`: (value, length).
pub fn varint(b: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    for i in 0..8 {
        let c = *b.get(at + i)?;
        v = (v << 7) | u64::from(c & 0x7f);
        if c & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    let c = *b.get(at + 8)?;
    Some(((v << 8) | u64::from(c), 9))
}

/// Where bytes come from: a file read on demand, or an in-memory image.
enum Source {
    File(File, u64),
    Mem(Vec<u8>),
}

impl Source {
    fn len(&self) -> u64 {
        match self {
            Source::File(_, n) => *n,
            Source::Mem(v) => v.len() as u64,
        }
    }

    /// Read `buf.len()` bytes at `off`; bytes past the end read as zero (SQLite's short read).
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<(), Error> {
        buf.fill(0);
        match self {
            Source::Mem(v) => {
                let Ok(start) = usize::try_from(off) else {
                    return Ok(());
                };
                if let Some(src) = v.get(start..) {
                    let n = src.len().min(buf.len());
                    if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
                        d.copy_from_slice(s);
                    }
                }
                Ok(())
            }
            Source::File(f, len) => {
                if off >= *len {
                    return Ok(());
                }
                f.seek(SeekFrom::Start(off))
                    .map_err(|e| Error::Unsupported(format!("disk I/O error: {e}")))?;
                let mut got = 0;
                while got < buf.len() {
                    let Some(rest) = buf.get_mut(got..) else {
                        break;
                    };
                    match f.read(rest) {
                        Ok(0) => break,
                        Ok(n) => got += n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(Error::Unsupported(format!("disk I/O error: {e}"))),
                    }
                }
                Ok(())
            }
        }
    }
}

/// Committed WAL frames: page number -> offset of the newest committed image in the WAL.
struct Wal {
    data: Vec<u8>,
    frames: HashMap<u32, usize>,
    /// Database size in pages after the last commit (`hdr.nPage`).
    n_page: u32,
}

/// `walChecksumBytes`.
fn wal_checksum(big_endian: bool, data: &[u8], s: (u32, u32)) -> (u32, u32) {
    let (mut s0, mut s1) = s;
    for c in data.chunks_exact(8) {
        let word = |k: usize| -> u32 {
            let b = [
                c.get(k).copied().unwrap_or(0),
                c.get(k + 1).copied().unwrap_or(0),
                c.get(k + 2).copied().unwrap_or(0),
                c.get(k + 3).copied().unwrap_or(0),
            ];
            if big_endian {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        };
        s0 = s0.wrapping_add(word(0)).wrapping_add(s1);
        s1 = s1.wrapping_add(word(4)).wrapping_add(s0);
    }
    (s0, s1)
}

/// `walIndexRecover`: the frames up to the last valid commit frame.
fn wal_recover(data: Vec<u8>) -> Result<Option<Wal>, Error> {
    let Some(h) = data.get(..32) else {
        return Ok(None);
    };
    let (Some(magic), Some(version), Some(sz_page)) = (be32(h, 0), be32(h, 4), be32(h, 8)) else {
        return Ok(None);
    };
    if magic & 0xFFFF_FFFE != 0x377f_0682
        || sz_page & sz_page.wrapping_sub(1) != 0
        || !(512..=65536).contains(&sz_page)
    {
        return Ok(None);
    }
    let big = magic & 1 == 1;
    let hdr = h.get(..24).unwrap_or_default();
    let mut sum = wal_checksum(big, hdr, (0, 0));
    if Some(sum.0) != be32(h, 24) || Some(sum.1) != be32(h, 28) {
        return Ok(None);
    }
    if version != 3_007_000 {
        return Err(Error::Unsupported(
            "unable to open database file: unknown WAL version".into(),
        ));
    }
    let salt = h.get(16..24).map(<[u8]>::to_vec).unwrap_or_default();
    let ps = sz_page as usize;
    let frame_len = 24 + ps;
    let mut frames: HashMap<u32, usize> = HashMap::new();
    let mut pending: Vec<(u32, usize)> = Vec::new();
    let mut n_page = 0u32;
    let mut off = 32usize;
    while let Some(frame) = data.get(off..off + frame_len) {
        let (Some(pgno), Some(commit)) = (be32(frame, 0), be32(frame, 4)) else {
            break;
        };
        if frame.get(8..16) != Some(salt.as_slice()) || pgno == 0 {
            break;
        }
        sum = wal_checksum(big, frame.get(..8).unwrap_or_default(), sum);
        sum = wal_checksum(big, frame.get(24..).unwrap_or_default(), sum);
        if Some(sum.0) != be32(frame, 16) || Some(sum.1) != be32(frame, 20) {
            break;
        }
        pending.push((pgno, off + 24));
        if commit != 0 {
            for (p, o) in pending.drain(..) {
                frames.insert(p, o);
            }
            n_page = commit;
        }
        off += frame_len;
    }
    if frames.is_empty() {
        return Ok(None);
    }
    Ok(Some(Wal {
        data,
        frames,
        n_page,
    }))
}

/// A database image opened for reading the schema.
pub struct Pager {
    src: Source,
    wal: Option<Wal>,
    pub page_size: usize,
    pub usable: usize,
    /// 1 UTF-8, 2 UTF-16le, 3 UTF-16be.
    pub encoding: u32,
    /// Database size in pages (0: empty database).
    pub n_pages: u32,
    cache: HashMap<u32, Rc<Vec<u8>>>,
    /// The header bytes 24..28 and the WAL length when the snapshot was taken.
    pub fingerprint: (Vec<u8>, u64),
}

impl Pager {
    /// Open `path` read-only, with its committed `-wal` frames. A hot rollback journal is
    /// `Unsupported` (SQLite would roll it back first).
    pub fn open(path: &Path) -> Result<Pager, Error> {
        let f = File::open(path)
            .map_err(|e| Error::Unsupported(format!("unable to open database file: {e}")))?;
        let len = f
            .metadata()
            .map_err(|e| Error::Unsupported(format!("unable to open database file: {e}")))?
            .len();
        let side = |suffix: &str| {
            let mut p = path.as_os_str().to_os_string();
            p.push(suffix);
            std::path::PathBuf::from(p)
        };
        if let Ok(mut j) = File::open(side("-journal")) {
            let mut first = [0u8; 1];
            if len > 0 && j.read(&mut first).unwrap_or(0) == 1 && first[0] != 0 {
                return Err(Error::Unsupported(
                    "a rollback journal is present (hot journal or a writer is active)".into(),
                ));
            }
        }
        let mut wal_data = Vec::new();
        if let Ok(mut w) = File::open(side("-wal")) {
            w.read_to_end(&mut wal_data)
                .map_err(|e| Error::Unsupported(format!("disk I/O error: {e}")))?;
        }
        Pager::new(Source::File(f, len), wal_data)
    }

    /// An in-memory database image (and WAL image).
    pub fn from_bytes(db: Vec<u8>, wal: Option<Vec<u8>>) -> Result<Pager, Error> {
        Pager::new(Source::Mem(db), wal.unwrap_or_default())
    }

    fn new(src: Source, wal_data: Vec<u8>) -> Result<Pager, Error> {
        let file_len = src.len();
        let wal_len = wal_data.len() as u64;
        let mut p = Pager {
            src,
            wal: None,
            page_size: 4096,
            usable: 4096,
            encoding: 1,
            n_pages: 0,
            cache: HashMap::new(),
            fingerprint: (Vec::new(), wal_len),
        };
        if file_len == 0 {
            // An empty database (SQLite deletes a WAL that belongs to an empty file).
            return Ok(p);
        }
        if !wal_data.is_empty() {
            p.wal = wal_recover(wal_data)?;
        }
        // Page 1 as the pager sees it: from the WAL when a committed frame holds it.
        let mut h = vec![0u8; 100];
        match p
            .wal
            .as_ref()
            .and_then(|w| w.frames.get(&1).copied().map(|o| (w, o)))
        {
            Some((w, o)) => {
                let src = w
                    .data
                    .get(o..o + 100)
                    .ok_or_else(|| malformed("WAL frame"))?;
                h.copy_from_slice(src);
            }
            None => p.src.read_at(0, &mut h)?,
        }
        if h.get(..16) != Some(b"SQLite format 3\0".as_slice()) {
            return Err(Error::Unsupported("file is not a database".into()));
        }
        let get = |k: usize| h.get(k).copied().unwrap_or(0);
        if get(19) > 2 || h.get(21..24) != Some([64u8, 32, 32].as_slice()) {
            return Err(Error::Unsupported("file is not a database".into()));
        }
        let page_size = (u32::from(get(16)) << 8) | (u32::from(get(17)) << 16);
        if page_size & page_size.wrapping_sub(1) != 0 || page_size > 65536 || page_size <= 256 {
            return Err(Error::Unsupported("file is not a database".into()));
        }
        let usable = page_size - u32::from(get(20));
        if usable < 480 {
            return Err(Error::Unsupported("file is not a database".into()));
        }
        p.page_size = page_size as usize;
        p.usable = usable as usize;
        // pagerPagecount: the WAL's database size, else the file size.
        let n_page_file: u64 = match &p.wal {
            Some(w) if w.n_page > 0 => u64::from(w.n_page),
            _ => file_len.div_ceil(u64::from(page_size)),
        };
        let n_header = be32(&h, 28).unwrap_or(0);
        let n_page = if n_header == 0 || h.get(24..28) != h.get(92..96) {
            n_page_file
        } else {
            u64::from(n_header)
        };
        if n_page > n_page_file {
            return Err(malformed("database size in the header exceeds the file"));
        }
        p.n_pages = u32::try_from(n_page).map_err(|_| malformed("too many pages"))?;
        if let Some(w) = &p.wal
            && p.page_size != w.data.get(8..12).and_then(|b| be32(b, 0)).unwrap_or(0) as usize
        {
            return Err(Error::Unsupported(
                "WAL page size differs from the database page size".into(),
            ));
        }
        // sqlite3InitOne: schema format and text encoding.
        let file_format = be32(&h, 44).unwrap_or(0);
        if file_format > 4 {
            return Err(Error::Unsupported("unsupported file format".into()));
        }
        let enc = be32(&h, 56).unwrap_or(0) & 3;
        p.encoding = if enc == 0 { 1 } else { enc };
        let mut fh = vec![0u8; 28];
        p.src.read_at(0, &mut fh)?;
        p.fingerprint.0 = fh.get(24..28).map(<[u8]>::to_vec).unwrap_or_default();
        Ok(p)
    }

    /// Re-read what identifies the snapshot (for detecting a concurrent writer).
    pub fn current_fingerprint(path: &Path) -> (Vec<u8>, u64) {
        let mut head = vec![0u8; 28];
        if let Ok(mut f) = File::open(path) {
            let _ = f.read(&mut head);
        }
        let mut p = path.as_os_str().to_os_string();
        p.push("-wal");
        let wal_len = std::fs::metadata(std::path::PathBuf::from(p))
            .map(|m| m.len())
            .unwrap_or(0);
        (
            head.get(24..28).map(<[u8]>::to_vec).unwrap_or_default(),
            wal_len,
        )
    }

    /// Page `n` (1-based).
    pub fn page(&mut self, n: u32) -> Result<Rc<Vec<u8>>, Error> {
        if n == 0 || n > self.n_pages {
            return Err(malformed(format!("page {n} out of range")));
        }
        if let Some(p) = self.cache.get(&n) {
            return Ok(p.clone());
        }
        if self.cache.len() > 100_000 {
            self.cache.clear();
        }
        let mut buf = vec![0u8; self.page_size];
        let from_wal = self
            .wal
            .as_ref()
            .and_then(|w| w.frames.get(&n).map(|o| (w, *o)));
        match from_wal {
            Some((w, o)) => {
                let src = w
                    .data
                    .get(o..o + self.page_size)
                    .ok_or_else(|| malformed("WAL frame"))?;
                buf.copy_from_slice(src);
            }
            None => {
                let off = u64::from(n - 1) * self.page_size as u64;
                self.src.read_at(off, &mut buf)?;
            }
        }
        let rc = Rc::new(buf);
        self.cache.insert(n, rc.clone());
        Ok(rc)
    }

    /// The payload of a cell: local bytes plus the overflow chain.
    fn payload(
        &mut self,
        page: &[u8],
        at: usize,
        len: usize,
        index: bool,
    ) -> Result<Vec<u8>, Error> {
        let u = self.usable;
        let max_local = if index {
            (u - 12) * 64 / 255 - 23
        } else {
            u - 35
        };
        let min_local = (u - 12) * 32 / 255 - 23;
        if len <= max_local {
            return page
                .get(at..at + len)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| malformed("cell payload out of page"));
        }
        let surplus = min_local + (len - min_local) % (u - 4);
        let local = if surplus <= max_local {
            surplus
        } else {
            min_local
        };
        let mut out = page
            .get(at..at + local)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| malformed("cell payload out of page"))?;
        let mut next = be32(page, at + local).ok_or_else(|| malformed("overflow pointer"))?;
        let mut hops = 0u32;
        while out.len() < len {
            hops += 1;
            if next == 0 || hops > self.n_pages {
                return Err(malformed("overflow chain"));
            }
            let ov = self.page(next)?;
            next = be32(&ov, 0).ok_or_else(|| malformed("overflow page"))?;
            let take = (len - out.len()).min(u - 4);
            out.extend_from_slice(
                ov.get(4..4 + take)
                    .ok_or_else(|| malformed("overflow page"))?,
            );
        }
        Ok(out)
    }

    /// Every (rowid, record payload) of the table B-tree rooted at `root`, in rowid order.
    pub fn table_rows(&mut self, root: u32) -> Result<Vec<(i64, Vec<u8>)>, Error> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        self.walk(root, false, 0, &mut seen, &mut |rowid, payload| {
            out.push((rowid, payload))
        })?;
        Ok(out)
    }

    /// Every record of the index B-tree rooted at `root`, in key order.
    pub fn index_rows(&mut self, root: u32) -> Result<Vec<Vec<u8>>, Error> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        self.walk(root, true, 0, &mut seen, &mut |_, payload| {
            out.push(payload)
        })?;
        Ok(out)
    }

    fn walk(
        &mut self,
        pgno: u32,
        index: bool,
        depth: u32,
        seen: &mut HashSet<u32>,
        emit: &mut dyn FnMut(i64, Vec<u8>),
    ) -> Result<(), Error> {
        if depth >= 20 || !seen.insert(pgno) {
            return Err(malformed("B-tree cycle or depth"));
        }
        let page = self.page(pgno)?;
        let h = if pgno == 1 { 100 } else { 0 };
        let kind = *page.get(h).ok_or_else(|| malformed("page header"))?;
        let ncell = be16(&page, h + 3).ok_or_else(|| malformed("page header"))? as usize;
        let (leaf, hdr) = match (kind, index) {
            (0x0d, false) | (0x0a, true) => (true, 8),
            (0x05, false) | (0x02, true) => (false, 12),
            _ => return Err(malformed(format!("page {pgno} has type {kind:#x}"))),
        };
        let cell_area = h + hdr + 2 * ncell;
        if ncell > (self.page_size - 8) / 6 || cell_area > self.usable {
            return Err(malformed("too many cells"));
        }
        if depth > 0 && ncell == 0 {
            // getAndInitPage: a child page must hold at least one cell.
            return Err(malformed(format!("empty child page {pgno}")));
        }
        let content_start = be16(&page, h + 5).ok_or_else(|| malformed("page header"))? as usize;
        let content_start = if content_start == 0 {
            65536
        } else {
            content_start
        };
        if ncell > 0 && content_start < cell_area {
            return Err(malformed("cell content area"));
        }
        for i in 0..ncell {
            let cp =
                be16(&page, h + hdr + 2 * i).ok_or_else(|| malformed("cell pointer"))? as usize;
            if cp < cell_area || cp >= self.usable {
                return Err(malformed("cell pointer"));
            }
            let mut at = cp;
            if !leaf {
                let child = be32(&page, at).ok_or_else(|| malformed("child pointer"))?;
                at += 4;
                if !index {
                    // Table interior cell: child pointer and integer key only.
                    varint(&page, at).ok_or_else(|| malformed("cell"))?;
                    self.walk(child, index, depth + 1, seen, emit)?;
                    continue;
                }
                self.walk(child, index, depth + 1, seen, emit)?;
            }
            let (plen, n) = varint(&page, at).ok_or_else(|| malformed("cell"))?;
            at += n;
            let mut rowid = 0i64;
            if !index {
                let (r, n) = varint(&page, at).ok_or_else(|| malformed("cell"))?;
                rowid = r as i64;
                at += n;
            }
            let plen = usize::try_from(plen).map_err(|_| malformed("payload size"))?;
            if plen > 1_000_000_000 {
                return Err(malformed("payload size"));
            }
            let payload = self.payload(&page, at, plen, index)?;
            emit(rowid, payload);
        }
        if !leaf {
            let right = be32(&page, h + 8).ok_or_else(|| malformed("right child"))?;
            self.walk(right, index, depth + 1, seen, emit)?;
        }
        Ok(())
    }

    /// Decode a record into values (text converted from the database encoding). When the
    /// record has no more than `needed` fields, its body must end exactly at the end of the
    /// payload (OP_Column's check).
    pub fn record_n(&self, p: &[u8], needed: usize) -> Result<Vec<Value>, Error> {
        let v = self.record(p)?;
        if v.len() <= needed && self.record_len(p)? != p.len() {
            return Err(malformed("record size"));
        }
        Ok(v)
    }

    fn record_len(&self, p: &[u8]) -> Result<usize, Error> {
        let (hlen, mut i) = varint(p, 0).ok_or_else(|| malformed("record header"))?;
        let mut d = usize::try_from(hlen).map_err(|_| malformed("record header"))?;
        while i < usize::try_from(hlen).unwrap_or(0) {
            let (t, n) = varint(p, i).ok_or_else(|| malformed("record header"))?;
            i += n;
            d += match t {
                0 | 8 | 9 | 10 | 11 => 0,
                1..=4 => usize::try_from(t).unwrap_or(0),
                5 => 6,
                6 | 7 => 8,
                t => usize::try_from((t - 12) / 2).map_err(|_| malformed("record"))?,
            };
        }
        Ok(d)
    }

    /// Decode a record into values (text converted from the database encoding).
    pub fn record(&self, p: &[u8]) -> Result<Vec<Value>, Error> {
        let (hlen, mut i) = varint(p, 0).ok_or_else(|| malformed("record header"))?;
        let hlen = usize::try_from(hlen).map_err(|_| malformed("record header"))?;
        if hlen > p.len() || hlen > 98307 || hlen < i {
            return Err(malformed("record header"));
        }
        let mut types = Vec::new();
        while i < hlen {
            let (t, n) = varint(p, i).ok_or_else(|| malformed("record header"))?;
            types.push(t);
            i += n;
        }
        if i != hlen {
            return Err(malformed("record header"));
        }
        let mut d = hlen;
        let mut out = Vec::with_capacity(types.len());
        for t in types {
            let int = |n: usize| -> Result<i64, Error> {
                let b = p.get(d..d + n).ok_or_else(|| malformed("record body"))?;
                let mut v: i64 = if b.first().is_some_and(|c| c & 0x80 != 0) {
                    -1
                } else {
                    0
                };
                for &c in b {
                    v = (v << 8) | i64::from(c);
                }
                Ok(v)
            };
            let (v, n) = match t {
                0 => (Value::Null, 0),
                1 => (Value::Integer(int(1)?), 1),
                2 => (Value::Integer(int(2)?), 2),
                3 => (Value::Integer(int(3)?), 3),
                4 => (Value::Integer(int(4)?), 4),
                5 => (Value::Integer(int(6)?), 6),
                6 => (Value::Integer(int(8)?), 8),
                7 => {
                    let bits = int(8)? as u64;
                    let f = f64::from_bits(bits);
                    (
                        if f.is_nan() {
                            Value::Null
                        } else {
                            Value::Real(f)
                        },
                        8,
                    )
                }
                8 => (Value::Integer(0), 0),
                9 => (Value::Integer(1), 0),
                10 | 11 => return Err(malformed("reserved serial type")),
                t => {
                    let n = usize::try_from((t - 12) / 2).map_err(|_| malformed("record body"))?;
                    let b = p.get(d..d + n).ok_or_else(|| malformed("record body"))?;
                    if t % 2 == 0 {
                        (Value::Blob(b.to_vec()), n)
                    } else {
                        (Value::Text(self.text(b)?), n)
                    }
                }
            };
            d += n;
            out.push(v);
        }
        if d > p.len() {
            return Err(malformed("record body"));
        }
        Ok(out)
    }

    fn text(&self, b: &[u8]) -> Result<String, Error> {
        let invalid =
            || Error::Unsupported("text that is not valid in the database encoding".into());
        match self.encoding {
            2 | 3 => {
                if !b.len().is_multiple_of(2) {
                    return Err(invalid());
                }
                let units: Vec<u16> = b
                    .chunks_exact(2)
                    .map(|c| {
                        let pair = [
                            c.first().copied().unwrap_or(0),
                            c.get(1).copied().unwrap_or(0),
                        ];
                        if self.encoding == 2 {
                            u16::from_le_bytes(pair)
                        } else {
                            u16::from_be_bytes(pair)
                        }
                    })
                    .collect();
                String::from_utf16(&units).map_err(|_| invalid())
            }
            _ => String::from_utf8(b.to_vec()).map_err(|_| invalid()),
        }
    }

    /// The rows of `sqlite_schema` (page 1) in rowid order.
    pub fn master(&mut self) -> Result<Vec<MasterRow>, Error> {
        if self.n_pages == 0 {
            return Ok(Vec::new());
        }
        let rows = self.table_rows(1)?;
        let mut out = Vec::with_capacity(rows.len());
        for (rowid, payload) in rows {
            let mut v = self.record_n(&payload, 5)?.into_iter();
            let mut next = || v.next().unwrap_or(Value::Null);
            out.push(MasterRow {
                rowid,
                typ: next(),
                name: next(),
                tbl_name: next(),
                rootpage: next(),
                sql: next(),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        assert_eq!(varint(&[0x7f], 0), Some((0x7f, 1)));
        assert_eq!(varint(&[0x81, 0x00], 0), Some((0x80, 2)));
        assert_eq!(varint(&[0xff; 9], 0), Some((u64::MAX, 9)));
        assert_eq!(varint(&[0x81], 0), None);
    }

    #[test]
    fn empty_and_garbage() {
        let p = Pager::from_bytes(Vec::new(), None);
        assert!(p.is_ok_and(|p| p.n_pages == 0));
        assert!(matches!(
            Pager::from_bytes(b"hello".to_vec(), None),
            Err(Error::Unsupported(_))
        ));
    }
}
