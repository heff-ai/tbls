//! The rows of an `fts5vocab` table (fts5_vocab.c of SQLite 3.54.1) over the index of an fts5
//! table: `sqlite3Fts5IndexQuery(FTS5INDEX_QUERY_SCAN)` reads every segment of the structure
//! record (level 0 first, the newest segment of a level first) from the term `"0"` on
//! (`fts5SegIterSeekInit` + `fts5LeafSeek`, forward `fts5SegIterNext` /
//! `fts5SegIterNext_None`), the multi-iterator keeps the entry of the newest segment for each
//! (term, rowid) and skips entries without positions (`FTS5INDEX_QUERY_SKIPEMPTY`) and rowids
//! in that segment's tombstone hash (`fts5MultiIterIsDeleted`), and `sqlite3Fts5IterNextScan`
//! stops at the first term outside the main index. `fts5VocabNextMethod` /
//! `fts5VocabInstanceNext` then count the position lists.

use super::value::V;

pub const DETAIL_FULL: u8 = 0;
pub const DETAIL_NONE: u8 = 1;
pub const DETAIL_COLUMNS: u8 = 2;

/// `FTS5_DATA_PADDING`.
const PAD: usize = 20;
/// `FTS5_STRUCTURE_ROWID`.
const STRUCTURE_ROWID: i64 = 10;
/// `FTS5_MAX_SEGMENT`.
const MAX_SEGMENT: i64 = 2000;
/// `FTS5_MAX_PGNO`.
const MAX_PGNO: i64 = 0x7FFF_FF00;
/// `FTS5_MAIN_PREFIX`.
const MAIN_PREFIX: u8 = b'0';

/// Why the scan failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    /// `FTS5_CORRUPT` / `SQLITE_CORRUPT_VTAB`.
    Corrupt,
    /// A statement of the module failed to prepare (`SQLITE_ERROR` without a message).
    Logic,
    /// `FTS5_CORRUPT_ROWID`: a `%_data` blob that is missing or too short.
    CorruptRowid(i64),
    /// `FTS5_CORRUPT_ITER`: a segment iterator found damage (leaf page, segment id).
    CorruptIter(i64, i64),
}

type R<T> = Result<T, Fail>;

/// What the scan reads from the database.
pub trait Store {
    /// `fts5DataRead`: the `block` of row `rowid` of `%_data`.
    fn data(&self, rowid: i64) -> R<Vec<u8>>;
    /// `SELECT pgno FROM %_idx WHERE segid=? AND term<=? ORDER BY term DESC LIMIT 1` with
    /// term `"0"` (`sqlite3_column_int`).
    fn idx_page(&self, segid: i64) -> R<Option<i64>>;
    /// `SELECT segid, term, (pgno>>1), (pgno&1) FROM %_idx WHERE segid=? ORDER BY 1, 2`:
    /// (term, leaf, has-dlidx) in term order.
    fn idx_rows(&self, _segid: i64) -> R<Vec<(Vec<u8>, i64, bool)>> {
        Err(Fail::Logic)
    }
}

/// The vocab table type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Col,
    Row,
    Instance,
}

fn byte(b: &[u8], at: usize) -> u8 {
    b.get(at).copied().unwrap_or(0)
}

/// `sqlite3Fts5GetVarint` (SQLite's varint).
fn varint(b: &[u8], at: usize) -> (u64, usize) {
    let mut v: u64 = 0;
    for k in 0..8 {
        let c = byte(b, at + k);
        v = (v << 7) | u64::from(c & 0x7f);
        if c & 0x80 == 0 {
            return (v, k + 1);
        }
    }
    v = (v << 8) | u64::from(byte(b, at + 8));
    (v, 9)
}

/// `sqlite3Fts5GetVarint32` / `fts5FastGetVarint32`.
fn varint32(b: &[u8], at: usize) -> (usize, usize) {
    let (v, n) = varint(b, at);
    let v = if n <= 3 {
        v as u32
    } else {
        (v as u32) & 0x7FFF_FFFF
    };
    (v as usize, n)
}

fn get_u16(b: &[u8], at: usize) -> usize {
    (usize::from(byte(b, at)) << 8) | usize::from(byte(b, at + 1))
}

/// `fts5_dri(segid, 0, 0, pgno)`.
fn segment_rowid(segid: i64, pgno: i64) -> i64 {
    (segid << 37).wrapping_add(pgno)
}

/// One segment of the structure record.
#[derive(Debug, Clone)]
struct Segment {
    segid: i64,
    pgno_first: i64,
    pgno_last: i64,
    n_pg_tombstone: i64,
}

/// `fts5StructureDecode`: the segments in multi-iterator order.
fn structure(d: &[u8]) -> R<Vec<Segment>> {
    let n_data = d.len();
    let mut p: Vec<u8> = d.to_vec();
    p.extend_from_slice(&[0; PAD]);
    let mut i = 4;
    let v2 = p.get(4..8) == Some(&[0xff, 0x00, 0x00, 0x01][..]);
    if v2 {
        i += 4;
    }
    let (n_level, k) = varint32(&p, i);
    i += k;
    let (n_segment, k) = varint32(&p, i);
    i += k;
    let (n_level, mut n_segment) = (n_level as i64, n_segment as i64);
    if n_level > MAX_SEGMENT || n_segment > MAX_SEGMENT {
        return Err(Fail::Corrupt);
    }
    let (_, k) = varint(&p, i);
    i += k;
    let mut levels: Vec<Vec<Segment>> = Vec::new();
    let mut prev_merge = 0;
    for lvl in 0..n_level {
        if i >= n_data {
            return Err(Fail::Corrupt);
        }
        let (n_merge, k) = varint32(&p, i);
        i += k;
        let (n_total, k) = varint32(&p, i);
        i += k;
        if n_total < n_merge {
            return Err(Fail::Corrupt);
        }
        n_segment -= n_total as i64;
        let mut segs = Vec::new();
        for _ in 0..n_total {
            if i >= n_data {
                return Err(Fail::Corrupt);
            }
            let (segid, k) = varint32(&p, i);
            i += k;
            let (first, k) = varint32(&p, i);
            i += k;
            let (last, k) = varint32(&p, i);
            i += k;
            let mut n_tomb = 0;
            if v2 {
                for f in 0..5 {
                    let (v, k) = if f == 2 {
                        let (v, k) = varint32(&p, i);
                        (v as u64, k)
                    } else {
                        varint(&p, i)
                    };
                    if f == 2 {
                        n_tomb = v as i64;
                    }
                    i += k;
                }
            }
            let (first, last) = (first as i64, last as i64);
            if last < first || last > MAX_PGNO {
                return Err(Fail::Corrupt);
            }
            segs.push(Segment {
                segid: segid as i64,
                pgno_first: first,
                pgno_last: last,
                n_pg_tombstone: n_tomb,
            });
        }
        if lvl > 0 && prev_merge > 0 && n_total == 0 {
            return Err(Fail::Corrupt);
        }
        if lvl == n_level - 1 && n_merge > 0 {
            return Err(Fail::Corrupt);
        }
        prev_merge = n_merge;
        levels.push(segs);
    }
    if n_segment != 0 {
        return Err(Fail::Corrupt);
    }
    // fts5MultiIterNew: level 0 first, within a level the last segment first.
    Ok(levels
        .into_iter()
        .flat_map(|l| l.into_iter().rev())
        .collect())
}

/// A leaf page (`fts5LeafRead`): `nn` bytes then `PAD` zero bytes.
struct Leaf {
    p: Vec<u8>,
    nn: usize,
    sz: usize,
}

impl Leaf {
    fn termless(&self) -> bool {
        self.sz >= self.nn
    }
    fn first_rowid_off(&self) -> usize {
        get_u16(&self.p, 0)
    }
    fn first_term_off(&self) -> usize {
        varint32(&self.p, self.sz).0
    }
}

fn leaf_read(st: &dyn Store, rowid: i64) -> R<Leaf> {
    let mut p = st.data(rowid)?;
    let nn = p.len();
    let sz = if nn >= 4 { get_u16(&p, 2) } else { 0 };
    if sz < 4 || sz > nn {
        return Err(Fail::CorruptRowid(rowid));
    }
    p.extend_from_slice(&[0; PAD]);
    Ok(Leaf { p, nn, sz })
}

/// One entry of a segment.
struct Entry {
    term: Vec<u8>,
    rowid: i64,
    n_pos: usize,
    /// The position list (not read for detail=none).
    data: Vec<u8>,
}

/// `Fts5SegIter` (forward, no hash).
struct SegIter<'a> {
    st: &'a dyn Store,
    /// Read every index (the integrity check), not only the main one.
    every: bool,
    detail: u8,
    seg: Segment,
    leaf: Option<Leaf>,
    leaf_pgno: i64,
    leaf_off: usize,
    pgidx_off: usize,
    end_of_doclist: usize,
    term: Vec<u8>,
    rowid: i64,
    n_pos: usize,
}

impl SegIter<'_> {
    fn leaf(&self) -> R<&Leaf> {
        self.leaf.as_ref().ok_or(Fail::Corrupt)
    }

    /// `fts5SegIterNextPage`.
    fn next_page(&mut self) -> R<()> {
        self.leaf = None;
        self.leaf_pgno += 1;
        if self.leaf_pgno <= self.seg.pgno_last {
            self.leaf = Some(leaf_read(
                self.st,
                segment_rowid(self.seg.segid, self.leaf_pgno),
            )?);
        }
        if let Some(l) = &self.leaf {
            self.pgidx_off = l.sz;
            if l.termless() {
                self.end_of_doclist = l.nn + 1;
            } else {
                let (v, k) = varint32(&l.p, self.pgidx_off);
                self.pgidx_off += k;
                self.end_of_doclist = v;
            }
        }
        Ok(())
    }

    /// `fts5SegIterLoadNPos`.
    fn load_npos(&mut self) -> R<()> {
        let detail = self.detail;
        let (eod, l) = (self.end_of_doclist, self.leaf()?);
        let mut off = self.leaf_off;
        let n_pos;
        if detail == DETAIL_NONE {
            let eod = eod.min(l.sz);
            let mut np = 1;
            if off < eod && byte(&l.p, off) == 0 {
                off += 1;
                if off < eod && byte(&l.p, off) == 0 {
                    np = 1;
                    off += 1;
                } else {
                    np = 0;
                }
            }
            n_pos = np;
        } else {
            let (sz, k) = varint32(&l.p, off);
            off += k;
            n_pos = sz >> 1;
        }
        self.n_pos = n_pos;
        self.leaf_off = off;
        Ok(())
    }

    /// `fts5SegIterLoadRowid`.
    fn load_rowid(&mut self) -> R<()> {
        let mut off = self.leaf_off;
        while off >= self.leaf()?.sz {
            self.next_page()?;
            if self.leaf.is_none() {
                return Err(Fail::Corrupt);
            }
            off = 4;
        }
        let (v, k) = varint(&self.leaf()?.p, off);
        self.rowid = v as i64;
        self.leaf_off = off + k;
        Ok(())
    }

    /// `fts5SegIterLoadTerm`.
    fn load_term(&mut self, n_keep: usize) -> R<()> {
        let l = self.leaf()?;
        let mut off = self.leaf_off;
        let (n_new, k) = varint32(&l.p, off);
        off += k;
        if off + n_new > l.sz || n_keep > self.term.len() || n_new == 0 {
            return Err(Fail::Corrupt);
        }
        let add = l.p.get(off..off + n_new).ok_or(Fail::Corrupt)?.to_vec();
        let (nn, pgidx) = (l.nn, self.pgidx_off);
        let extra = if pgidx >= nn {
            None
        } else {
            Some(varint32(&l.p, pgidx))
        };
        self.term.truncate(n_keep);
        self.term.extend_from_slice(&add);
        off += n_new;
        self.leaf_off = off;
        match extra {
            None => self.end_of_doclist = nn + 1,
            Some((v, k)) => {
                self.pgidx_off += k;
                self.end_of_doclist += v;
            }
        }
        self.load_rowid()
    }

    /// `fts5SegIterSeekInit` for the term `"0"` with `bGe` (`fts5LeafSeek`).
    fn seek_init(&mut self) -> R<()> {
        let mut pg = 1;
        if let Some(v) = self.st.idx_page(self.seg.segid)? {
            pg = (v as i32 >> 1) as i64;
        }
        if pg < self.seg.pgno_first {
            pg = self.seg.pgno_first;
        }
        self.leaf_pgno = pg - 1;
        self.next_page()?;
        if self.leaf.is_some() {
            self.leaf_seek()?;
        }
        Ok(())
    }

    fn leaf_seek(&mut self) -> R<()> {
        const TERM: &[u8] = b"0";
        let n_term = TERM.len();
        let (mut n, sz) = {
            let l = self.leaf()?;
            (l.nn, l.sz)
        };
        let mut a = self.leaf()?.p.clone();
        let (mut term_off, k) = varint32(&a, sz);
        let mut pgidx = sz + k;
        let mut off = term_off;
        if off > n {
            return Err(Fail::Corrupt);
        }
        let (mut n_match, mut n_keep) = (0usize, 0usize);
        let mut n_new;
        let mut end_of_page = false;
        let success = loop {
            let (v, k) = varint32(&a, off);
            n_new = v;
            off += k;
            if n_keep < n_match {
                break false;
            }
            if off + n_new > n {
                return Err(Fail::Corrupt);
            }
            if n_keep == n_match {
                let n_cmp = n_new.min(n_term - n_match);
                let mut i = 0;
                while i < n_cmp && byte(&a, off + i) == byte(TERM, n_match + i) {
                    i += 1;
                }
                n_match += i;
                if n_term == n_match {
                    break i == n_new;
                } else if i < n_new && byte(&a, off + i) > byte(TERM, n_match) {
                    break false;
                }
            }
            if pgidx >= n {
                end_of_page = true;
                break false;
            }
            let (d, k) = varint32(&a, pgidx);
            pgidx += k;
            term_off += d;
            off = term_off;
            if off >= n {
                return Err(Fail::Corrupt);
            }
            let (v, k) = varint32(&a, off);
            n_keep = v;
            off += k;
        };
        if !success && end_of_page {
            loop {
                self.next_page()?;
                let Some(l) = &self.leaf else { return Ok(()) };
                if !l.termless() {
                    let (o, k) = varint32(&l.p, l.sz);
                    pgidx = l.sz + k;
                    if o < 4 || o >= l.sz {
                        return Err(Fail::Corrupt);
                    }
                    n_keep = 0;
                    term_off = o;
                    n = l.nn;
                    let (v, k) = varint32(&l.p, o);
                    n_new = v;
                    off = o + k;
                    a = l.p.clone();
                    break;
                }
            }
        }
        if off + n_new > n || n_new < 1 {
            return Err(Fail::Corrupt);
        }
        self.leaf_off = off + n_new;
        let mut term: Vec<u8> = TERM.get(..n_keep.min(n_term)).unwrap_or_default().to_vec();
        term.resize(n_keep, 0);
        term.extend_from_slice(a.get(off..off + n_new).ok_or(Fail::Corrupt)?);
        self.term = term;
        if pgidx >= n {
            self.end_of_doclist = self.leaf()?.nn + 1;
        } else {
            let (v, k) = varint32(&a, pgidx);
            pgidx += k;
            self.end_of_doclist = term_off + v;
        }
        self.pgidx_off = pgidx;
        self.load_rowid()?;
        self.load_npos()
    }

    /// `fts5SegIterNext`.
    fn next_full(&mut self) -> R<()> {
        let (n, first_term) = {
            let l = self.leaf()?;
            (l.sz, l.first_term_off())
        };
        let mut off = self.leaf_off + self.n_pos;
        let mut new_term = false;
        let mut n_keep = 0;
        if off < n {
            let eod = self.end_of_doclist;
            let l = self.leaf()?;
            let mut delta = None;
            if off >= eod {
                new_term = true;
                if off != first_term {
                    let (v, k) = varint32(&l.p, off);
                    n_keep = v;
                    off += k;
                }
            } else {
                let (d, k) = varint(&l.p, off);
                off += k;
                delta = Some(d);
            }
            if let Some(d) = delta {
                self.rowid = (self.rowid as u64).wrapping_add(d) as i64;
            }
            self.leaf_off = off;
        } else {
            off = 0;
            while off == 0 {
                self.next_page()?;
                let Some(l) = &self.leaf else { break };
                let (fr, sz, nn) = (l.first_rowid_off(), l.sz, l.nn);
                let first = (fr != 0 && fr < sz).then(|| varint(&l.p, fr));
                let pg = (nn > sz).then(|| varint32(&l.p, sz));
                off = fr;
                if let Some((v, k)) = first {
                    self.rowid = v as i64;
                    off = fr + k;
                    self.leaf_off = off;
                    if let Some((e, k)) = pg {
                        self.pgidx_off = sz + k;
                        self.end_of_doclist = e;
                    }
                } else if let Some((v, k)) = pg {
                    self.pgidx_off = sz + k;
                    off = v;
                    self.leaf_off = v;
                    self.end_of_doclist = v;
                    new_term = true;
                }
                if off > sz {
                    return Err(Fail::Corrupt);
                }
            }
        }
        if self.leaf.is_some() {
            if new_term {
                self.load_term(n_keep)?;
                self.load_npos()?;
            } else {
                let l = self.leaf()?;
                let (sz, k) = varint32(&l.p, self.leaf_off);
                self.leaf_off += k;
                self.n_pos = sz >> 1;
            }
        }
        Ok(())
    }

    /// `fts5SegIterNext_None`.
    fn next_none(&mut self) -> R<()> {
        let mut off = self.leaf_off;
        while off >= self.leaf()?.sz {
            self.next_page()?;
            if self.leaf.is_none() {
                return Ok(());
            }
            self.rowid = 0;
            off = 4;
        }
        let (eod, first_term) = (self.end_of_doclist, self.leaf()?.first_term_off());
        if off < eod {
            let (d, k) = varint(&self.leaf()?.p, off);
            off += k;
            self.leaf_off = off;
            self.rowid = (self.rowid as u64).wrapping_add(d) as i64;
        } else {
            let mut n_keep = 0;
            if off != first_term {
                let (v, k) = varint32(&self.leaf()?.p, off);
                n_keep = v;
                off += k;
            }
            self.leaf_off = off;
            self.load_term(n_keep)?;
        }
        self.load_npos()
    }

    /// The current entry's position list (`fts5IterSetOutputs_Nocolset`,
    /// `fts5ChunkIterate`).
    fn poslist(&self) -> R<Vec<u8>> {
        let l = self.leaf()?;
        let off = self.leaf_off;
        if off + self.n_pos <= l.sz {
            return Ok(l.p.get(off..off + self.n_pos).unwrap_or_default().to_vec());
        }
        let mut out = Vec::with_capacity(self.n_pos);
        let mut rem = self.n_pos as i64;
        let n = (rem as usize).min(l.sz.saturating_sub(off));
        out.extend_from_slice(l.p.get(off..off + n).unwrap_or_default());
        rem -= n as i64;
        let mut pgno = self.leaf_pgno;
        while rem > 0 {
            pgno += 1;
            let d = leaf_read(self.st, segment_rowid(self.seg.segid, pgno))?;
            let n = (rem as usize).min(d.sz - 4);
            out.extend_from_slice(d.p.get(4..4 + n).unwrap_or_default());
            rem -= n as i64;
        }
        Ok(out)
    }

    /// Every entry up to and including the first one outside the main index.
    fn entries(mut self) -> R<Vec<Entry>> {
        let r = self.entries_inner();
        match r {
            Err(Fail::Corrupt) if self.every => {
                Err(Fail::CorruptIter(self.leaf_pgno, self.seg.segid))
            }
            r => r,
        }
    }

    fn entries_inner(&mut self) -> R<Vec<Entry>> {
        let mut out = Vec::new();
        self.seek_init()?;
        while self.leaf.is_some() {
            let main = self.every || self.term.first() == Some(&MAIN_PREFIX);
            let data = if main && self.detail != DETAIL_NONE && self.n_pos > 0 {
                self.poslist()?
            } else {
                Vec::new()
            };
            out.push(Entry {
                term: self.term.clone(),
                rowid: self.rowid,
                n_pos: self.n_pos,
                data,
            });
            if !main {
                break;
            }
            if self.detail == DETAIL_NONE {
                self.next_none()?;
            } else {
                self.next_full()?;
            }
        }
        Ok(out)
    }
}

/// `fts5IndexTombstoneQuery`.
fn tombstone_query(pg: &[u8], n_hash_table: u64, rowid: u64) -> bool {
    let nn = pg.len();
    let key = if byte(pg, 0) == 4 { 4 } else { 8 };
    let n_slot = if nn > 16 { ((nn - 8) / key) as u64 } else { 1 };
    if rowid == 0 {
        return byte(pg, 1) != 0;
    }
    let mut slot = (rowid / n_hash_table) % n_slot;
    let mut collide = n_slot;
    let read = |s: u64| -> u64 {
        let at = 8 + (s as usize) * key;
        (0..key).fold(0u64, |v, k| (v << 8) | u64::from(byte(pg, at + k)))
    };
    loop {
        let v = read(slot);
        if v == 0 {
            return false;
        }
        if v == rowid {
            return true;
        }
        if collide == 0 {
            return false;
        }
        collide -= 1;
        slot = (slot + 1) % n_slot;
    }
}

/// One entry of the merged scan: term without its index byte, rowid, position list.
type Hit = (Vec<u8>, i64, Vec<u8>);

/// The merged scan.
fn scan(st: &dyn Store, detail: u8) -> R<Vec<Hit>> {
    scan_all(st, detail, false)
}

/// The merged scan; `all`: every index (prefix indexes too), terms with their index byte.
fn scan_all(st: &dyn Store, detail: u8, every: bool) -> R<Vec<Hit>> {
    let segs = structure(&st.data(STRUCTURE_ROWID)?)?;
    let mut all: Vec<(usize, Entry)> = Vec::new();
    for (k, s) in segs.iter().enumerate() {
        let it = SegIter {
            st,
            every,
            detail,
            seg: s.clone(),
            leaf: None,
            leaf_pgno: 0,
            leaf_off: 0,
            pgidx_off: 0,
            end_of_doclist: 0,
            term: Vec::new(),
            rowid: 0,
            n_pos: 0,
        };
        all.extend(it.entries()?.into_iter().map(|e| (k, e)));
    }
    all.sort_by(|(sa, a), (sb, b)| {
        a.term
            .cmp(&b.term)
            .then(a.rowid.cmp(&b.rowid))
            .then(sa.cmp(sb))
    });
    let mut tomb: std::collections::HashMap<(usize, u64), Vec<u8>> = Default::default();
    let mut out = Vec::new();
    let mut prev: Option<(&[u8], i64)> = None;
    for (k, e) in &all {
        if prev == Some((e.term.as_slice(), e.rowid)) {
            continue;
        }
        prev = Some((e.term.as_slice(), e.rowid));
        if !every && e.term.first() != Some(&MAIN_PREFIX) {
            break;
        }
        if e.n_pos == 0 {
            continue;
        }
        if let Some(s) = segs.get(*k)
            && s.n_pg_tombstone > 0
        {
            let n = s.n_pg_tombstone as u64;
            let pg = (e.rowid as u64) % n;
            if let std::collections::hash_map::Entry::Vacant(slot) = tomb.entry((*k, pg)) {
                slot.insert(st.data(segment_rowid(s.segid + (1 << 16), pg as i64))?);
            }
            if tomb
                .get(&(*k, pg))
                .is_some_and(|p| tombstone_query(p, n, e.rowid as u64))
            {
                continue;
            }
        }
        out.push((
            if every {
                e.term.clone()
            } else {
                e.term.get(1..).unwrap_or_default().to_vec()
            },
            e.rowid,
            e.data.clone(),
        ));
    }
    Ok(out)
}

/// `sqlite3Fts5PoslistNext64`: false at the end (or a corrupt record).
fn poslist_next(a: &[u8], i: &mut usize, pos: &mut i64) -> bool {
    if *i >= a.len() {
        *pos = -1;
        return false;
    }
    let (v, k) = varint32(a, *i);
    let mut at = *i + k;
    if v <= 1 {
        if v == 0 {
            *i = at;
            return true;
        }
        let (c, k) = varint32(a, at);
        at += k;
        let base = (c as i64) << 32;
        let (o, k) = varint32(a, at);
        at += k;
        if o < 2 {
            *pos = -1;
            return false;
        }
        *pos = base + ((o as i64 - 2) & 0x7FFF_FFFF);
    } else {
        let cur = *pos;
        *pos = (cur & (0x7FFF_FFFF_i64 << 32)) + ((cur + (v as i64 - 2)) & 0x7FFF_FFFF);
    }
    *i = at;
    true
}

/// `fts5VocabColumnMethod` returns the counts of `col` and `row` tables only when positive
/// (`if( iVal>0 ) sqlite3_result_int64(...)`), NULL otherwise.
fn positive(v: i64) -> V {
    if v > 0 { V::Int(v) } else { V::Null }
}

/// The vocab rows (rowid, values) of a full scan.
pub fn rows(st: &dyn Store, detail: u8, cols: &[String], kind: Kind) -> R<Vec<(i64, Vec<V>)>> {
    let entries = scan(st, detail)?;
    let n_col = cols.len();
    let name = |i: i64| -> V {
        usize::try_from(i)
            .ok()
            .and_then(|i| cols.get(i))
            .map(|c| V::text(c.as_bytes()))
            .unwrap_or(V::Null)
    };
    let mut out = Vec::new();
    if kind == Kind::Instance {
        let mut rowid: i64 = 0;
        for (term, doc, data) in &entries {
            if detail == DETAIL_NONE {
                out.push((
                    rowid,
                    vec![V::Text(term.clone()), V::Int(*doc), V::Null, V::Null],
                ));
                rowid += 1;
                continue;
            }
            let (mut i, mut pos) = (0usize, 0i64);
            while poslist_next(data, &mut i, &mut pos) {
                rowid += 1;
                let (col, off) = if detail == DETAIL_FULL {
                    (name((pos >> 32) & 0x7FFF_FFFF), V::Int(pos & 0x7FFF_FFFF))
                } else {
                    (name(pos), V::Null)
                };
                out.push((rowid, vec![V::Text(term.clone()), V::Int(*doc), col, off]));
            }
        }
        return Ok(out);
    }
    let mut rowid: i64 = 0;
    let mut k = 0;
    while let Some((term, _, _)) = entries.get(k) {
        let mut cnt = vec![0i64; n_col.max(1)];
        let mut doc = vec![0i64; n_col.max(1)];
        while let Some((t, _, data)) = entries.get(k)
            && t == term
        {
            match kind {
                Kind::Row => {
                    if detail == DETAIL_FULL {
                        let mut p = 0;
                        while p < data.len() {
                            let (v, n) = varint32(data, p);
                            p += n;
                            if v == 1 {
                                let (_, n) = varint32(data, p);
                                p += n;
                            } else if let Some(c) = cnt.get_mut(0) {
                                *c += 1;
                            }
                        }
                    }
                    if let Some(d) = doc.get_mut(0) {
                        *d += 1;
                    }
                }
                _ => {
                    if detail == DETAIL_FULL {
                        let mut last: i64 = -1;
                        let (mut i, mut pos) = (0usize, 0i64);
                        while poslist_next(data, &mut i, &mut pos) {
                            let c = (pos >> 32) & 0x7FFF_FFFF;
                            if c != last {
                                if c >= n_col as i64 {
                                    return Err(Fail::Corrupt);
                                }
                                if let Some(d) = doc.get_mut(c as usize) {
                                    *d += 1;
                                }
                                last = c;
                            }
                            if let Some(x) = cnt.get_mut(c as usize) {
                                *x += 1;
                            }
                        }
                    } else if detail == DETAIL_COLUMNS {
                        let (mut i, mut pos) = (0usize, 0i64);
                        while poslist_next(data, &mut i, &mut pos) {
                            if pos >= n_col as i64 || pos < 0 {
                                return Err(Fail::Corrupt);
                            }
                            if let Some(d) = doc.get_mut(pos as usize) {
                                *d += 1;
                            }
                        }
                    } else if let Some(d) = doc.get_mut(0) {
                        *d += 1;
                    }
                }
            }
            k += 1;
        }
        match kind {
            Kind::Row => {
                rowid += 1;
                out.push((
                    rowid,
                    vec![
                        V::Text(term.clone()),
                        positive(doc.first().copied().unwrap_or(0)),
                        positive(cnt.first().copied().unwrap_or(0)),
                    ],
                ));
            }
            _ => {
                if !doc.iter().take(n_col).any(|&d| d != 0) {
                    return Err(Fail::Corrupt);
                }
                for c in 0..n_col {
                    let d = doc.get(c).copied().unwrap_or(0);
                    if d == 0 {
                        continue;
                    }
                    rowid += 1;
                    let col = if detail == DETAIL_NONE {
                        V::Null
                    } else {
                        name(c as i64)
                    };
                    out.push((
                        rowid,
                        vec![
                            V::Text(term.clone()),
                            col,
                            positive(d),
                            positive(cnt.get(c).copied().unwrap_or(0)),
                        ],
                    ));
                }
            }
        }
    }
    Ok(out)
}

/// `sqlite3Fts5IndexEntryCksum`.
pub fn entry_cksum(rowid: i64, col: i64, pos: i64, idx: i64, term: &[u8]) -> u64 {
    let mut ret = rowid as u64;
    ret = ret.wrapping_add(ret << 3).wrapping_add(col as u64);
    ret = ret.wrapping_add(ret << 3).wrapping_add(pos as u64);
    if idx >= 0 {
        ret = ret
            .wrapping_add(ret << 3)
            .wrapping_add(u64::from(MAIN_PREFIX) + idx as u64);
    }
    for &c in term {
        // pTerm[i] is a (signed) char.
        ret = ret
            .wrapping_add(ret << 3)
            .wrapping_add(i64::from(c as i8) as u64);
    }
    ret
}

/// `fts5IntegrityCheckPgidx`.
fn check_pgidx(l: &Leaf) -> R<()> {
    let mut ii = l.sz;
    let mut term_off = 0usize;
    let (mut buf1, mut buf2): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
    while ii < l.nn {
        let (incr, k) = varint32(&l.p, ii);
        ii += k;
        term_off += incr;
        let mut off = term_off;
        if off >= l.sz {
            return Err(Fail::Corrupt);
        } else if term_off == incr {
            let (n, k) = varint32(&l.p, off);
            off += k;
            if off + n > l.sz {
                return Err(Fail::Corrupt);
            }
            buf1 = l.p.get(off..off + n).unwrap_or_default().to_vec();
        } else {
            let (keep, k) = varint32(&l.p, off);
            off += k;
            let (n, k) = varint32(&l.p, off);
            off += k;
            if keep > buf1.len() || off + n > l.sz {
                return Err(Fail::Corrupt);
            }
            buf1.truncate(keep);
            buf1.extend_from_slice(l.p.get(off..off + n).unwrap_or_default());
            if buf1 <= buf2 {
                return Err(Fail::Corrupt);
            }
        }
        buf2.clone_from(&buf1);
    }
    Ok(())
}

/// `fts5IndexIntegrityCheckSegment` (the `%_idx` rows against the leaves and the leaves
/// between them; the doclist-index pages are read through the multi-iterator's checks).
fn check_segment(st: &dyn Store, s: &Segment) -> R<()> {
    if s.pgno_first == 0 {
        return Ok(());
    }
    let mut prev_idx_leaf = s.pgno_first - 1;
    let mut prev_dlidx_leaf = s.pgno_last;
    for (term, leaf_no, dlidx) in st.idx_rows(s.segid)? {
        if leaf_no < s.pgno_first {
            continue;
        }
        let row = segment_rowid(s.segid, leaf_no);
        let l = leaf_read(st, row)?;
        if l.nn <= l.sz {
            if !(term.is_empty() && l.nn == l.sz && l.nn == 4) {
                return Err(Fail::CorruptRowid(row));
            }
        } else {
            let off = l.first_term_off();
            let rowid_off = l.first_rowid_off();
            if rowid_off >= off || off >= l.sz {
                return Err(Fail::CorruptRowid(row));
            }
            let (n, k) = varint32(&l.p, off);
            let off = off + k;
            if off + n > l.sz {
                return Err(Fail::CorruptRowid(row));
            }
            let leaf_term = l.p.get(off..off + n).unwrap_or_default();
            if leaf_term < term.as_slice() {
                return Err(Fail::CorruptRowid(row));
            }
            check_pgidx(&l).map_err(|_| Fail::CorruptRowid(row))?;
        }
        // fts5IndexIntegrityCheckEmpty
        for i in prev_idx_leaf + 1..leaf_no {
            let erow = segment_rowid(s.segid, i);
            let e = leaf_read(st, erow)?;
            if !e.termless() || (i > prev_dlidx_leaf && e.first_rowid_off() != 0) {
                return Err(Fail::CorruptRowid(erow));
            }
        }
        prev_dlidx_leaf = if dlidx { leaf_no } else { s.pgno_last };
        prev_idx_leaf = leaf_no;
    }
    Ok(())
}

/// `sqlite3Fts5IndexIntegrityCheck`: the structure, each segment's pages, and the checksum
/// of every entry of every index (main and prefix indexes).
pub fn index_cksum(st: &dyn Store, detail: u8) -> R<u64> {
    // fts5StructureRead: a structure record that does not decode is plain FTS5_CORRUPT.
    let segs = structure(&st.data(STRUCTURE_ROWID)?)?;
    for s in &segs {
        check_segment(st, s)?;
    }
    let mut ck: u64 = 0;
    for (term, rowid, poslist) in scan_all(st, detail, true)? {
        if detail == DETAIL_NONE {
            ck ^= entry_cksum(rowid, 0, 0, -1, &term);
            continue;
        }
        let mut pl = poslist.clone();
        pl.extend_from_slice(&[0, 0, 0, 0]);
        let mut i = 0usize;
        let mut pos: i64 = 0;
        while i < poslist.len() {
            if !poslist_next(&pl, &mut i, &mut pos) {
                break;
            }
            ck ^= entry_cksum(rowid, pos >> 32, pos & 0x7FFF_FFFF, -1, &term);
        }
    }
    Ok(ck)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poslist_columns_and_offsets() {
        // col 0 offsets 1, 3; column marker 1 -> col 2, offset 0.
        let pl = [3u8, 4, 1, 2, 2];
        let (mut i, mut pos) = (0usize, 0i64);
        let mut got = Vec::new();
        while poslist_next(&pl, &mut i, &mut pos) {
            got.push(((pos >> 32) & 0x7FFF_FFFF, pos & 0x7FFF_FFFF));
        }
        assert_eq!(got, vec![(0, 1), (0, 3), (2, 0)]);
    }

    #[test]
    fn tombstone_slots() {
        // 4-byte keys, 2 slots, rowid 5 in slot (5 / 1) % 2 = 1.
        let mut pg = vec![4u8, 0, 0, 0, 0, 0, 0, 0];
        pg.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5]);
        pg.extend_from_slice(&[0; 2]);
        assert!(tombstone_query(&pg, 1, 5));
        assert!(!tombstone_query(&pg, 1, 7));
    }
}
