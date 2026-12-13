//! The page writes SQLite 3.54.1 performs for the statements go-sqlite3 runs when it opens a
//! connection and the user asked for a change (ADR-029 point 3): `PRAGMA auto_vacuum = 1|2`
//! (`sqlite3BtreeUpdateMeta` of `BTREE_INCR_VACUUM`, on an empty database `newDatabase`) and
//! `PRAGMA journal_mode` into or out of WAL (`sqlite3BtreeSetVersion`), each committed with
//! what `sqlite3BtreeCommitPhaseOne` adds: the auto-vacuum of a full auto-vacuum database's
//! free pages (`autoVacuumCommit`: `incrVacuumStep`, `allocateBtreePage`, `relocatePage`,
//! the pointer map) and the pager's change counter (`pager_write_changecounter`).
//!
//! This module only computes pages: the caller reads pages for it (from the database file,
//! the committed WAL frames or a rolled-back image), takes SQLite's locks and writes the
//! result (journal, database file) the way the pager does.

use std::collections::{HashMap, HashSet};

use crate::Error;

/// `SQLITE_VERSION_NUMBER` of the SQLite whose writes are reproduced (3.54.1).
pub const SQLITE_VERSION_NUMBER: u32 = 3_054_001;

/// `SQLITE_DEFAULT_PAGE_SIZE` of the go-sqlite3 build (the page size of a new database).
pub const DEFAULT_PAGE_SIZE: u32 = 4096;

const PTRMAP_ROOTPAGE: u8 = 1;
const PTRMAP_FREEPAGE: u8 = 2;
const PTRMAP_OVERFLOW1: u8 = 3;
const PTRMAP_OVERFLOW2: u8 = 4;
const PTRMAP_BTREE: u8 = 5;

/// `BTREE_INCR_VACUUM`, the meta value `PRAGMA auto_vacuum` sets.
pub const BTREE_INCR_VACUUM: usize = 7;
/// `BTREE_LARGEST_ROOT_PAGE` (non-zero: an auto-vacuum database).
pub const BTREE_LARGEST_ROOT_PAGE: usize = 4;

fn corrupt() -> Error {
    Error::Sqlite("database disk image is malformed".into())
}

fn get4(b: &[u8], at: usize) -> Result<u32, Error> {
    match b.get(at..at + 4) {
        Some(&[a, b2, c, d]) => Ok(u32::from_be_bytes([a, b2, c, d])),
        _ => Err(corrupt()),
    }
}

fn get2(b: &[u8], at: usize) -> Result<usize, Error> {
    match b.get(at..at + 2) {
        Some(&[a, b2]) => Ok(usize::from(u16::from_be_bytes([a, b2]))),
        _ => Err(corrupt()),
    }
}

fn put4(b: &mut [u8], at: usize, v: u32) -> Result<(), Error> {
    b.get_mut(at..at + 4)
        .ok_or_else(corrupt)?
        .copy_from_slice(&v.to_be_bytes());
    Ok(())
}

/// `getVarint` (9-byte form included); `(value, length)`.
fn varint(b: &[u8], at: usize) -> Result<(u64, usize), Error> {
    let mut v: u64 = 0;
    for i in 0..8 {
        let c = *b.get(at + i).ok_or_else(corrupt)?;
        v = (v << 7) | u64::from(c & 0x7f);
        if c & 0x80 == 0 {
            return Ok((v, i + 1));
        }
    }
    let c = *b.get(at + 8).ok_or_else(corrupt)?;
    Ok(((v << 8) | u64::from(c), 9))
}

/// One committed transaction: the pages to write (ascending), the database size after it,
/// and the original content of the pages the rollback journal records (in journal order).
#[derive(Debug, Clone, Default)]
pub struct Commit {
    /// Dirty pages within the new database size, ascending.
    pub pages: Vec<(u32, Vec<u8>)>,
    /// Database size in pages after the commit.
    pub n_page: u32,
    /// Database size in pages when the transaction started (the journal's `dbOrigSize`).
    pub n_orig: u32,
    /// The database file shrinks to `n_page` pages (auto-vacuum).
    pub truncate: bool,
    /// Rollback-journal records: page number and original content, in the order SQLite
    /// journals them (only pages that existed when the transaction started).
    pub journal: Vec<(u32, Vec<u8>)>,
    /// The page size.
    pub page_size: u32,
}

/// A write transaction on one database (`BtShared` + pager cache, as far as these writes go).
pub struct Txn<'r> {
    read: &'r mut dyn FnMut(u32) -> Result<Vec<u8>, Error>,
    page_size: u32,
    usable: u32,
    n_orig: u32,
    n_page: u32,
    cache: HashMap<u32, Vec<u8>>,
    dirty: HashSet<u32>,
    in_journal: HashSet<u32>,
    journal: Vec<(u32, Vec<u8>)>,
    /// `pPager->dbFileVers` (the change counter page 1 held when it was read).
    file_vers: u32,
    auto_vacuum: bool,
    incr_vacuum: bool,
    wal: bool,
    do_truncate: bool,
}

impl<'r> Txn<'r> {
    /// Start a transaction on a database of `n_page` pages (`btreePagecount`) of `page_size`
    /// bytes with `reserve` reserved bytes per page; `read(n)` returns page `n` as the
    /// transaction sees it. `wal`: the pager is in WAL mode (no rollback journal, the change
    /// counter only moves when page 1 is written). For an empty database (`n_page == 0`),
    /// `page_size` is the page size `newDatabase` uses.
    pub fn new(
        read: &'r mut dyn FnMut(u32) -> Result<Vec<u8>, Error>,
        page_size: u32,
        reserve: u32,
        n_page: u32,
        wal: bool,
    ) -> Result<Txn<'r>, Error> {
        let mut t = Txn {
            read,
            page_size,
            usable: page_size.saturating_sub(reserve),
            n_orig: n_page,
            n_page,
            cache: HashMap::new(),
            dirty: HashSet::new(),
            in_journal: HashSet::new(),
            journal: Vec::new(),
            file_vers: 0,
            auto_vacuum: false,
            incr_vacuum: false,
            wal,
            do_truncate: false,
        };
        if n_page > 0 {
            // lockBtree: the auto-vacuum flags and dbFileVers from page 1.
            let p1 = t.page(1)?.to_vec();
            t.auto_vacuum = get4(&p1, 36 + 4 * 4)? != 0;
            t.incr_vacuum = get4(&p1, 36 + 7 * 4)? != 0;
            t.file_vers = get4(&p1, 24)?;
        }
        Ok(t)
    }

    /// `sqlite3BtreeSetAutoVacuum` on an empty database (the flags `newDatabase` writes).
    pub fn set_auto_vacuum_flags(&mut self, auto_vacuum: bool, incr_vacuum: bool) {
        self.auto_vacuum = auto_vacuum;
        self.incr_vacuum = incr_vacuum;
    }

    pub fn n_page(&self) -> u32 {
        self.n_page
    }

    fn page(&mut self, n: u32) -> Result<&mut Vec<u8>, Error> {
        if !self.cache.contains_key(&n) {
            let mut p = (self.read)(n)?;
            p.resize(self.page_size as usize, 0);
            self.cache.insert(n, p);
        }
        self.cache.get_mut(&n).ok_or_else(corrupt)
    }

    /// `sqlite3PagerWrite`: journal the original content once (rollback mode, pages that
    /// existed when the transaction started), then mark the page dirty.
    fn write(&mut self, n: u32) -> Result<&mut Vec<u8>, Error> {
        if !self.wal && n <= self.n_orig && !self.in_journal.contains(&n) {
            let orig = self.page(n)?.clone();
            self.journal.push((n, orig));
            self.in_journal.insert(n);
        }
        self.dirty.insert(n);
        self.page(n)
    }

    /// `btreeGetUnusedPage(..., PAGER_GET_NOCONTENT)` + `sqlite3PagerWrite`: a page taken off
    /// the free list is not read and not journaled (its content is about to be replaced).
    fn write_no_content(&mut self, n: u32) {
        self.in_journal.insert(n);
        self.dirty.insert(n);
        self.cache.insert(n, vec![0; self.page_size as usize]);
    }

    /// `sqlite3BtreeGetMeta`.
    pub fn meta(&mut self, idx: usize) -> Result<u32, Error> {
        let p1 = self.page(1)?;
        get4(p1, 36 + 4 * idx)
    }

    /// `sqlite3BtreeUpdateMeta`.
    pub fn update_meta(&mut self, idx: usize, v: u32) -> Result<(), Error> {
        let p1 = self.write(1)?;
        put4(p1, 36 + 4 * idx, v)?;
        if idx == BTREE_INCR_VACUUM {
            self.incr_vacuum = v != 0;
        }
        Ok(())
    }

    /// `sqlite3BtreeBeginTrans(p, wrflag>0)`: `newDatabase` for an empty database, then the
    /// in-header database size brought up to date.
    pub fn begin_write(&mut self) -> Result<(), Error> {
        if self.n_page == 0 {
            self.new_database()?;
        }
        let n = self.n_page;
        let p1 = self.page(1)?;
        if get4(p1, 28)? != n {
            let p1 = self.write(1)?;
            put4(p1, 28, n)?;
        }
        Ok(())
    }

    /// `newDatabase`.
    fn new_database(&mut self) -> Result<(), Error> {
        let (ps, usable) = (self.page_size, self.usable);
        let (av, iv) = (self.auto_vacuum, self.incr_vacuum);
        let d = self.write(1)?;
        d.fill(0);
        d.get_mut(..16)
            .ok_or_else(corrupt)?
            .copy_from_slice(b"SQLite format 3\0");
        let head = [
            ((ps >> 8) & 0xff) as u8,
            ((ps >> 16) & 0xff) as u8,
            1,
            1,
            (ps - usable) as u8,
            64,
            32,
            32,
        ];
        d.get_mut(16..24)
            .ok_or_else(corrupt)?
            .copy_from_slice(&head);
        // zeroPage(PTF_INTKEY|PTF_LEAF|PTF_LEAFDATA) at offset 100: a table leaf, no cells,
        // cell content area at the end of the usable space (0 for 65536).
        let content = if usable >= 65536 { 0 } else { usable };
        let hdr = [
            0x0d,
            0,
            0,
            0,
            0,
            ((content >> 8) & 0xff) as u8,
            (content & 0xff) as u8,
            0,
        ];
        d.get_mut(100..108)
            .ok_or_else(corrupt)?
            .copy_from_slice(&hdr);
        put4(d, 36 + 4 * 4, u32::from(av))?;
        put4(d, 36 + 7 * 4, u32::from(iv))?;
        put4(d, 28, 1)?;
        self.n_page = 1;
        Ok(())
    }

    /// `sqlite3BtreeSetVersion`: bytes 18/19 (1 rollback journal, 2 WAL). False when they
    /// already hold the version (no write transaction).
    pub fn set_version(&mut self, v: u8) -> Result<bool, Error> {
        if self.n_page > 0 {
            let p1 = self.page(1)?;
            if p1.get(18) == Some(&v) && p1.get(19) == Some(&v) {
                return Ok(false);
            }
        }
        self.begin_write()?;
        let p1 = self.write(1)?;
        let b = p1.get_mut(18..20).ok_or_else(corrupt)?;
        b.copy_from_slice(&[v, v]);
        Ok(true)
    }

    fn pending_byte_page(&self) -> u32 {
        0x4000_0000 / self.page_size + 1
    }

    /// `ptrmapPageno`.
    fn ptrmap_pageno(&self, pgno: u32) -> u32 {
        if pgno < 2 {
            return 0;
        }
        let per = self.usable / 5 + 1;
        let mut ret = (pgno - 2) / per * per + 2;
        if ret == self.pending_byte_page() {
            ret += 1;
        }
        ret
    }

    fn ptrmap_is_page(&self, pgno: u32) -> bool {
        self.ptrmap_pageno(pgno) == pgno
    }

    /// `ptrmapGet`.
    fn ptrmap_get(&mut self, key: u32) -> Result<(u8, u32), Error> {
        let i = self.ptrmap_pageno(key);
        let off = 5i64 * (i64::from(key) - i64::from(i) - 1);
        if off < 0 || off > i64::from(self.usable) - 5 {
            return Err(corrupt());
        }
        let off = off as usize;
        let p = self.page(i)?;
        let t = *p.get(off).ok_or_else(corrupt)?;
        let parent = get4(p, off + 1)?;
        if !(1..=5).contains(&t) {
            return Err(corrupt());
        }
        Ok((t, parent))
    }

    /// `ptrmapPut`.
    fn ptrmap_put(&mut self, key: u32, t: u8, parent: u32) -> Result<(), Error> {
        if key == 0 {
            return Err(corrupt());
        }
        let i = self.ptrmap_pageno(key);
        let off = 5i64 * (i64::from(key) - i64::from(i) - 1);
        if off < 0 {
            return Err(corrupt());
        }
        let off = off as usize;
        let p = self.page(i)?;
        if p.get(off) != Some(&t) || get4(p, off + 1)? != parent {
            let p = self.write(i)?;
            *p.get_mut(off).ok_or_else(corrupt)? = t;
            put4(p, off + 1, parent)?;
        }
        Ok(())
    }

    /// `finalDbSize`.
    fn final_db_size(&self, n_orig: u32, n_free: u32) -> u32 {
        let n_entry = self.usable / 5;
        let n_ptrmap = n_free
            .wrapping_sub(n_orig)
            .wrapping_add(self.ptrmap_pageno(n_orig))
            .wrapping_add(n_entry)
            / n_entry;
        let mut n_fin = n_orig.wrapping_sub(n_free).wrapping_sub(n_ptrmap);
        let pending = self.pending_byte_page();
        if n_orig > pending && n_fin < pending {
            n_fin = n_fin.wrapping_sub(1);
        }
        while n_fin > 0 && (self.ptrmap_is_page(n_fin) || n_fin == pending) {
            n_fin -= 1;
        }
        n_fin
    }

    /// `allocateBtreePage(pBt, .., 0, BTALLOC_ANY)` as `incrVacuumStep` calls it during
    /// commit: the first leaf of the first trunk, or the trunk itself when it has none.
    /// `held`: pages the caller holds a reference to (`btreeGetUnusedPage` refuses them).
    fn allocate_any(&mut self, held: u32) -> Result<u32, Error> {
        let mx = self.n_page;
        let n = get4(self.page(1)?, 36)?;
        if n >= mx {
            return Err(corrupt());
        }
        if n == 0 {
            // A new page past the end: always beyond dbSize, which the caller reports as
            // corruption.
            return Ok(mx + 1);
        }
        let p1 = self.write(1)?;
        put4(p1, 36, n - 1)?;
        let trunk = get4(p1, 32)?;
        if trunk > mx || trunk == 0 || trunk == 1 || trunk == held {
            return Err(corrupt());
        }
        let k = get4(self.page(trunk)?, 4)?;
        if k == 0 {
            let next = get4(self.write(trunk)?, 0)?;
            put4(self.write(1)?, 32, next)?;
            return Ok(trunk);
        }
        if k > self.usable / 4 - 2 {
            return Err(corrupt());
        }
        let ipage = get4(self.page(trunk)?, 8)?;
        if ipage > mx || ipage < 2 {
            return Err(corrupt());
        }
        let t = self.write(trunk)?;
        if k > 1 {
            let last = get4(t, 4 + k as usize * 4)?;
            put4(t, 8, last)?;
        }
        put4(t, 4, k - 1)?;
        if ipage == held || ipage == 1 {
            return Err(corrupt());
        }
        self.write_no_content(ipage);
        Ok(ipage)
    }

    /// The cells of a b-tree page (`btreeInitPage` + `findCell`): page type flags, the
    /// header offset and each cell's offset.
    fn cells(&self, pgno: u32, d: &[u8]) -> Result<(u8, usize, Vec<usize>), Error> {
        let h = if pgno == 1 { 100 } else { 0 };
        let flags = *d.get(h).ok_or_else(corrupt)?;
        if !matches!(flags, 0x02 | 0x05 | 0x0a | 0x0d) {
            return Err(corrupt());
        }
        let leaf = flags & 0x08 != 0;
        let n = get2(d, h + 3)?;
        let ptrs = h + if leaf { 8 } else { 12 };
        let mut v = Vec::with_capacity(n);
        let mask = self.page_size as usize - 1;
        for i in 0..n {
            v.push(mask & get2(d, ptrs + 2 * i)?);
        }
        Ok((flags, h, v))
    }

    /// `btreeParseCellPtr*`: (payload size, local payload size, cell size).
    fn parse_cell(&self, flags: u8, d: &[u8], at: usize) -> Result<(u64, u64, usize), Error> {
        let u = u64::from(self.usable);
        match flags {
            0x05 => {
                let (_, n) = varint(d, at + 4)?;
                Ok((0, 0, 4 + n))
            }
            _ => {
                let mut p = at;
                if flags & 0x08 == 0 {
                    p += 4;
                }
                let (n_payload, l1) = varint(d, p)?;
                let n_payload = n_payload & 0xffff_ffff;
                p += l1;
                let (max_local, min_local) = if flags == 0x0d {
                    (u - 35, (u - 12) * 32 / 255 - 23)
                } else {
                    ((u - 12) * 64 / 255 - 23, (u - 12) * 32 / 255 - 23)
                };
                if flags == 0x0d {
                    let (_, l2) = varint(d, p)?;
                    p += l2;
                }
                let hdr = p - at;
                if n_payload <= max_local {
                    let size = (hdr as u64 + n_payload).max(4) as usize;
                    return Ok((n_payload, n_payload, size));
                }
                let surplus = min_local + (n_payload - min_local) % (u - 4);
                let local = if surplus <= max_local {
                    surplus
                } else {
                    min_local
                };
                Ok((n_payload, local, hdr + local as usize + 4))
            }
        }
    }

    /// `setChildPtrmaps`.
    fn set_child_ptrmaps(&mut self, pgno: u32) -> Result<(), Error> {
        let d = self.page(pgno)?.clone();
        let (flags, h, cells) = self.cells(pgno, &d)?;
        let leaf = flags & 0x08 != 0;
        for at in cells {
            // ptrmapPutOvflPtr
            let (n_payload, local, size) = self.parse_cell(flags, &d, at)?;
            if local < n_payload {
                if at + size > self.usable as usize {
                    return Err(corrupt());
                }
                let ovfl = get4(&d, at + size - 4)?;
                self.ptrmap_put(ovfl, PTRMAP_OVERFLOW1, pgno)?;
            }
            if !leaf {
                let child = get4(&d, at)?;
                self.ptrmap_put(child, PTRMAP_BTREE, pgno)?;
            }
        }
        if !leaf {
            let child = get4(&d, h + 8)?;
            self.ptrmap_put(child, PTRMAP_BTREE, pgno)?;
        }
        Ok(())
    }

    /// `modifyPagePointer`.
    fn modify_page_pointer(&mut self, pgno: u32, from: u32, to: u32, t: u8) -> Result<(), Error> {
        if t == PTRMAP_OVERFLOW2 {
            let p = self.write(pgno)?;
            if get4(p, 0)? != from {
                return Err(corrupt());
            }
            return put4(p, 0, to);
        }
        let d = self.page(pgno)?.clone();
        let (flags, h, cells) = self.cells(pgno, &d)?;
        let usable = self.usable as usize;
        for at in cells {
            if t == PTRMAP_OVERFLOW1 {
                let (n_payload, local, size) = self.parse_cell(flags, &d, at)?;
                if local < n_payload {
                    if at + size > usable {
                        return Err(corrupt());
                    }
                    if get4(&d, at + size - 4)? == from {
                        return put4(self.write(pgno)?, at + size - 4, to);
                    }
                }
            } else {
                if at + 4 > usable {
                    return Err(corrupt());
                }
                if get4(&d, at)? == from {
                    return put4(self.write(pgno)?, at, to);
                }
            }
        }
        if t != PTRMAP_BTREE || flags & 0x08 != 0 || get4(&d, h + 8)? != from {
            return Err(corrupt());
        }
        put4(self.write(pgno)?, h + 8, to)
    }

    /// `relocatePage` (with `sqlite3PagerMovepage` at commit).
    fn relocate(&mut self, from: u32, t: u8, ptr_page: u32, to: u32) -> Result<(), Error> {
        if from < 3 {
            return Err(corrupt());
        }
        let data = self.page(from)?.clone();
        self.cache.remove(&from);
        self.dirty.remove(&from);
        self.cache.insert(to, data);
        self.dirty.insert(to);
        if t == PTRMAP_BTREE || t == PTRMAP_ROOTPAGE {
            self.set_child_ptrmaps(to)?;
        } else {
            let next = get4(self.page(to)?, 0)?;
            if next != 0 {
                self.ptrmap_put(next, PTRMAP_OVERFLOW2, to)?;
            }
        }
        if t != PTRMAP_ROOTPAGE {
            self.modify_page_pointer(ptr_page, from, to, t)?;
            self.ptrmap_put(to, t, ptr_page)?;
        }
        Ok(())
    }

    /// `incrVacuumStep(pBt, nFin, iLastPg, bCommit=1)`; false for `SQLITE_DONE`.
    fn incr_vacuum_step(&mut self, n_fin: u32, last: u32) -> Result<bool, Error> {
        if self.ptrmap_is_page(last) || last == self.pending_byte_page() {
            return Ok(true);
        }
        if get4(self.page(1)?, 36)? == 0 {
            return Ok(false);
        }
        let (t, ptr_page) = self.ptrmap_get(last)?;
        if t == PTRMAP_ROOTPAGE {
            return Err(corrupt());
        }
        if t == PTRMAP_FREEPAGE {
            return Ok(true);
        }
        // btreeGetPage(iLastPg): read before the free pages are taken.
        self.page(last)?;
        let free = loop {
            let db_size = self.n_page;
            let f = self.allocate_any(last)?;
            if f > db_size {
                return Err(corrupt());
            }
            if f <= n_fin {
                break f;
            }
        };
        self.relocate(last, t, ptr_page, free)?;
        Ok(true)
    }

    /// `autoVacuumCommit` (full auto-vacuum: every free page goes).
    fn auto_vacuum_commit(&mut self) -> Result<(), Error> {
        if self.incr_vacuum {
            return Ok(());
        }
        let n_orig = self.n_page;
        if self.ptrmap_is_page(n_orig) || n_orig == self.pending_byte_page() {
            return Err(corrupt());
        }
        let n_free = get4(self.page(1)?, 36)?;
        let n_fin = self.final_db_size(n_orig, n_free);
        if n_fin > n_orig {
            return Err(corrupt());
        }
        let mut i = n_orig;
        while i > n_fin {
            if !self.incr_vacuum_step(n_fin, i)? {
                break;
            }
            i -= 1;
        }
        if n_free > 0 {
            let p1 = self.write(1)?;
            put4(p1, 32, 0)?;
            put4(p1, 36, 0)?;
            put4(p1, 28, n_fin)?;
            self.do_truncate = true;
            self.n_page = n_fin;
        }
        Ok(())
    }

    /// `sqlite3BtreeCommitPhaseOne` + the pager's commit: the auto-vacuum, the truncation and
    /// the change counter. Nothing is written when no page is dirty.
    pub fn commit(mut self) -> Result<Commit, Error> {
        if self.dirty.is_empty() {
            return Ok(Commit {
                n_page: self.n_page,
                n_orig: self.n_orig,
                page_size: self.page_size,
                ..Commit::default()
            });
        }
        if self.auto_vacuum {
            self.auto_vacuum_commit()?;
        }
        // pager_incr_changecounter (rollback journal: always; WAL: with page 1 in the frames).
        if self.n_page > 0 && (!self.wal || self.dirty.contains(&1)) {
            let c = self.file_vers.wrapping_add(1);
            let p1 = self.write(1)?;
            put4(p1, 24, c)?;
            put4(p1, 92, c)?;
            put4(p1, 96, SQLITE_VERSION_NUMBER)?;
        }
        let n = self.n_page;
        let mut pages: Vec<(u32, Vec<u8>)> = self
            .dirty
            .iter()
            .filter(|&&p| p <= n)
            .filter_map(|&p| self.cache.get(&p).map(|d| (p, d.clone())))
            .collect();
        pages.sort_by_key(|(p, _)| *p);
        Ok(Commit {
            pages,
            n_page: n,
            n_orig: self.n_orig,
            truncate: self.do_truncate,
            journal: std::mem::take(&mut self.journal),
            page_size: self.page_size,
        })
    }
}

/// `pager_cksum`: the journal record checksum of `data` with the journal's nonce.
pub fn journal_checksum(nonce: u32, data: &[u8]) -> u32 {
    let mut c = nonce;
    let mut i = data.len() as i64 - 200;
    while i > 0 {
        c = c.wrapping_add(u32::from(data.get(i as usize).copied().unwrap_or(0)));
        i -= 200;
    }
    c
}

/// The rollback journal SQLite writes for `commit` (`writeJournalHdr` with the sector size
/// 512 of a power-safe-overwrite unix file, then one record per journaled page), in its
/// synced form (magic and record count filled in). `nonce` is the checksum initializer
/// (random in SQLite; the caller passes a fixed value: deterministic output, class G).
pub fn journal_image(commit: &Commit, nonce: u32) -> Vec<u8> {
    const SECTOR: usize = 512;
    let ps = commit.page_size as usize;
    let hdr_len = SECTOR;
    let mut v = vec![0u8; hdr_len];
    let mut head = Vec::with_capacity(28);
    head.extend_from_slice(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
    head.extend_from_slice(&(commit.journal.len() as u32).to_be_bytes());
    head.extend_from_slice(&nonce.to_be_bytes());
    head.extend_from_slice(&commit.n_orig.to_be_bytes());
    head.extend_from_slice(&(SECTOR as u32).to_be_bytes());
    head.extend_from_slice(&commit.page_size.to_be_bytes());
    // writeJournalHdr writes min(page size, sector size) bytes per step over the header area.
    let step = ps.min(SECTOR);
    let mut at = 0;
    while at < hdr_len {
        if let Some(dst) = v.get_mut(at..at + head.len()) {
            dst.copy_from_slice(&head);
        }
        at += step;
    }
    for (pgno, data) in &commit.journal {
        v.extend_from_slice(&pgno.to_be_bytes());
        v.extend_from_slice(data);
        v.extend_from_slice(&journal_checksum(nonce, data).to_be_bytes());
    }
    v
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn new_database_page_one_as_sqlite() {
        let mut read = |_n: u32| -> Result<Vec<u8>, Error> { Ok(Vec::new()) };
        let mut t = Txn::new(&mut read, 4096, 0, 0, false).unwrap();
        t.set_auto_vacuum_flags(true, true);
        t.begin_write().unwrap();
        t.update_meta(BTREE_INCR_VACUUM, 1).unwrap();
        let c = t.commit().unwrap();
        assert_eq!(c.n_page, 1);
        let p = &c.pages[0].1;
        assert_eq!(&p[..16], b"SQLite format 3\0");
        assert_eq!(&p[16..24], &[0x10, 0, 1, 1, 0, 64, 32, 32]);
        assert_eq!(get4(p, 24).unwrap(), 1);
        assert_eq!(get4(p, 28).unwrap(), 1);
        assert_eq!(get4(p, 52).unwrap(), 1);
        assert_eq!(get4(p, 64).unwrap(), 1);
        assert_eq!(get4(p, 92).unwrap(), 1);
        assert_eq!(get4(p, 96).unwrap(), SQLITE_VERSION_NUMBER);
        assert_eq!(&p[100..108], &[0x0d, 0, 0, 0, 0, 0x10, 0, 0]);
        // Nothing journaled for a page that did not exist.
        assert!(c.journal.is_empty());
    }

    #[test]
    fn journal_checksum_samples_every_200th_byte() {
        let mut d = vec![0u8; 1024];
        d[824] = 3;
        d[624] = 4;
        d[24] = 5;
        d[0] = 100; // never sampled
        assert_eq!(journal_checksum(7, &d), 7 + 3 + 4 + 5);
    }
}
