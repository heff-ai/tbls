//! `sqlite3BtreeIntegrityCheck` (btree.c of SQLite 3.54.1): the B-tree part of `PRAGMA
//! integrity_check` / `quick_check` (`OP_IntegrityCk`). Every page of each tree is checked
//! the way `checkTreePage` checks it (page header, cell bounds, overflow chains, rowid order,
//! child depth, coverage of the page by cells and freeblocks), then the freelist and, for a
//! complete check, that every page is used exactly once (pointer-map pages of auto-vacuum
//! databases excepted). The messages and their order are SQLite's; the number of entries
//! of each tree is returned for the "wrong # of entries in index" checks.

use crate::Error;
use crate::file::Pager;

/// `PENDING_BYTE` (0x40000000).
const PENDING_BYTE: u64 = 0x4000_0000;
/// `BTCURSOR_MAX_DEPTH`.
const MAX_DEPTH: u32 = 20;

/// `PTRMAP_*` types.
const PTRMAP_ROOTPAGE: u8 = 1;
const PTRMAP_FREEPAGE: u8 = 2;
const PTRMAP_OVERFLOW1: u8 = 3;
const PTRMAP_OVERFLOW2: u8 = 4;
const PTRMAP_BTREE: u8 = 5;

/// The result of the B-tree check.
pub struct BtreeReport {
    /// The messages joined with newlines (None without errors).
    pub text: Option<String>,
    /// `nErr`.
    pub n_err: i64,
    /// Entries of each tree of `roots` (`aCnt`).
    pub counts: Vec<i64>,
}

struct Ck<'p> {
    pager: &'p mut Pager,
    n_pages: u32,
    usable: u32,
    page_size: u32,
    auto_vacuum: bool,
    refs: Vec<bool>,
    mx_err: i64,
    n_err: i64,
    msgs: String,
    /// `zPfx` with `v0`, `v1`, `v2` substituted when a message is added.
    pfx: Pfx,
    v0: u32,
    v1: u32,
    v2: u32,
    n_above: u32,
    n_row: i64,
    max_local: u32,
    min_local: u32,
    max_leaf: u32,
    min_leaf: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum Pfx {
    None,
    Freelist,
    Page,
    Cell,
    RightChild,
}

fn be16(b: &[u8], at: usize) -> u32 {
    match b.get(at..at + 2).and_then(|s| <[u8; 2]>::try_from(s).ok()) {
        Some([x, y]) => (u32::from(x) << 8) | u32::from(y),
        None => 0,
    }
}

fn be32(b: &[u8], at: usize) -> u32 {
    match b.get(at..at + 4).and_then(|s| <[u8; 4]>::try_from(s).ok()) {
        Some(a) => u32::from_be_bytes(a),
        None => 0,
    }
}

fn byte(b: &[u8], at: usize) -> u8 {
    b.get(at).copied().unwrap_or(0)
}

/// `getVarint`: (value, bytes).
fn varint(b: &[u8], at: usize) -> (u64, usize) {
    let mut v: u64 = 0;
    for i in 0..8 {
        let c = byte(b, at + i);
        v = (v << 7) | u64::from(c & 0x7f);
        if c < 0x80 {
            return (v, i + 1);
        }
    }
    let c = byte(b, at + 8);
    ((v << 8) | u64::from(c), 9)
}

/// `btreeParseCellPtr`'s 32-bit payload size varint (at most 9 bytes, then truncated).
fn varint32_payload(b: &[u8], at: usize) -> (u32, usize) {
    let first = byte(b, at);
    if first < 0x80 {
        return (u32::from(first), 1);
    }
    let mut n: u64 = u64::from(first & 0x7f);
    let mut i = 0usize;
    loop {
        i += 1;
        let c = byte(b, at + i);
        n = (n << 7) | u64::from(c & 0x7f);
        if c < 0x80 || i >= 8 {
            break;
        }
    }
    ((n & 0xffff_ffff) as u32, i + 1)
}

/// What `xParseCell` reports.
struct CellInfo {
    key: i64,
    payload: u32,
    local: u32,
    size: u32,
    /// Offset of the payload within the cell.
    payload_at: usize,
}

impl Ck<'_> {
    fn append(&mut self, msg: String) {
        if self.mx_err == 0 {
            return;
        }
        self.mx_err -= 1;
        self.n_err += 1;
        if !self.msgs.is_empty() {
            self.msgs.push('\n');
        }
        match self.pfx {
            Pfx::None => {}
            Pfx::Freelist => self.msgs.push_str("Freelist: "),
            Pfx::Page => self
                .msgs
                .push_str(&format!("Tree {} page {}: ", self.v0, self.v1)),
            Pfx::Cell => self.msgs.push_str(&format!(
                "Tree {} page {} cell {}: ",
                self.v0, self.v1, self.v2
            )),
            Pfx::RightChild => self
                .msgs
                .push_str(&format!("Tree {} page {} right child: ", self.v0, self.v1)),
        }
        self.msgs.push_str(&msg);
    }

    fn referenced(&self, pg: u32) -> bool {
        self.refs.get(pg as usize).copied().unwrap_or(false)
    }

    fn set_ref(&mut self, pg: u32) {
        if let Some(r) = self.refs.get_mut(pg as usize) {
            *r = true;
        }
    }

    /// `checkRef`.
    fn check_ref(&mut self, pg: u32) -> bool {
        if pg > self.n_pages || pg == 0 {
            self.append(format!("invalid page number {pg}"));
            return true;
        }
        if self.referenced(pg) {
            self.append(format!("2nd reference to page {pg}"));
            return true;
        }
        self.set_ref(pg);
        false
    }

    fn pending_page(&self) -> u32 {
        (PENDING_BYTE / u64::from(self.page_size)) as u32 + 1
    }

    /// `PTRMAP_PAGENO`.
    fn ptrmap_pageno(&self, pg: u32) -> u32 {
        if pg < 2 {
            return 0;
        }
        let per = self.usable / 5 + 1;
        let i = (pg - 2) / per;
        let mut r = i * per + 2;
        if r == self.pending_page() {
            r += 1;
        }
        r
    }

    /// `checkPtrmap`.
    fn check_ptrmap(&mut self, child: u32, etype: u8, parent: u32) {
        let pm = self.ptrmap_pageno(child);
        let got = (|| -> Option<(u8, u32)> {
            if pm == 0 || pm > self.n_pages {
                // Reading a page past the end gives zeros (an invalid type).
                return None;
            }
            let off = 5i64 * (i64::from(child) - i64::from(pm) - 1);
            if off < 0 {
                return None;
            }
            let page = self.pager.page(pm).ok()?;
            let off = usize::try_from(off).ok()?;
            let t = byte(&page, off);
            let p = be32(&page, off + 1);
            if !(1..=5).contains(&t) {
                return None;
            }
            Some((t, p))
        })();
        match got {
            None => self.append(format!("Failed to read ptrmap key={child}")),
            Some((t, p)) => {
                if t != etype || p != parent {
                    self.append(format!(
                        "Bad ptr map entry key={child} expected=({etype},{parent}) got=({t},{p})"
                    ));
                }
            }
        }
    }

    /// `checkList`.
    fn check_list(&mut self, free_list: bool, mut pg: u32, n: u32) {
        let expected = n;
        let mut n = n;
        let start = self.n_err;
        while pg != 0 && self.mx_err != 0 {
            if self.check_ref(pg) {
                break;
            }
            n = n.wrapping_sub(1);
            let Ok(data) = self.pager.page(pg) else {
                self.append(format!("failed to get page {pg}"));
                break;
            };
            if free_list {
                let cnt = be32(&data, 4);
                if self.auto_vacuum {
                    self.check_ptrmap(pg, PTRMAP_FREEPAGE, 0);
                }
                if cnt > self.usable / 4 - 2 {
                    self.append(format!("freelist leaf count too big on page {pg}"));
                    n = n.wrapping_sub(1);
                } else {
                    for i in 0..cnt {
                        let free = be32(&data, 8 + i as usize * 4);
                        if self.auto_vacuum {
                            self.check_ptrmap(free, PTRMAP_FREEPAGE, 0);
                        }
                        self.check_ref(free);
                    }
                    n = n.wrapping_sub(cnt);
                }
            } else if self.auto_vacuum && n > 0 {
                let next = be32(&data, 0);
                self.check_ptrmap(next, PTRMAP_OVERFLOW2, pg);
            }
            pg = be32(&data, 0);
        }
        if n != 0 && start == self.n_err {
            self.append(format!(
                "{} is {} but should be {}",
                if free_list {
                    "size"
                } else {
                    "overflow list length"
                },
                expected.wrapping_sub(n),
                expected
            ));
        }
    }

    /// `btreeParseCellPtr` / `btreeParseCellPtrIndex` / `btreeParseCellPtrNoPayload`.
    fn parse_cell(&self, data: &[u8], pc: usize, int_key: bool, leaf: bool) -> CellInfo {
        let (max_local, min_local) = if int_key {
            (self.max_leaf, self.min_leaf)
        } else {
            (self.max_local, self.min_local)
        };
        let child = if leaf { 0 } else { 4 };
        if int_key && !leaf {
            // Table interior cell: child pointer and key only.
            let (k, n) = varint(data, pc + 4);
            return CellInfo {
                key: k as i64,
                payload: 0,
                local: 0,
                size: 4 + n as u32,
                payload_at: pc + 4 + n,
            };
        }
        let (payload, n1) = varint32_payload(data, pc + child);
        let mut at = pc + child + n1;
        let mut key = i64::from(payload);
        if int_key {
            let (k, n2) = varint(data, at);
            key = k as i64;
            at += n2;
        }
        let hdr = (at - pc) as u32;
        let (local, size) = if payload <= max_local {
            let mut size = hdr + payload;
            if size < 4 {
                size = 4;
            }
            (payload, size)
        } else {
            let surplus = min_local + (payload - min_local) % (self.usable - 4);
            let local = if surplus <= max_local {
                surplus
            } else {
                min_local
            };
            (local, hdr + local + 4)
        };
        CellInfo {
            key,
            payload,
            local,
            size,
            payload_at: at,
        }
    }

    /// `checkTreePage`: the depth of the subtree (-1 + 1 = 0 for a missing page).
    fn check_tree_page(&mut self, pg: u32, min_key: &mut i64, mut max_key: i64) -> i32 {
        if self.mx_err == 0 || pg == 0 {
            return 0;
        }
        if self.check_ref(pg) {
            return 0;
        }
        let saved = (self.pfx, self.v1, self.v2);
        self.pfx = Pfx::Page;
        self.v1 = pg;
        self.n_above += 1;
        let depth = self.check_page_body(pg, min_key, &mut max_key);
        self.pfx = saved.0;
        self.v1 = saved.1;
        self.v2 = saved.2;
        self.n_above -= 1;
        depth + 1
    }

    fn check_page_body(&mut self, pg: u32, min_key: &mut i64, max_key: &mut i64) -> i32 {
        let mut depth: i32 = -1;
        let data = match self.pager.page(pg) {
            Ok(d) => d,
            Err(_) => {
                self.append("unable to get the page. error code=11".into());
                return depth;
            }
        };
        if self.n_above > MAX_DEPTH {
            self.append(format!("btree depth exceeds {MAX_DEPTH}"));
            return depth;
        }
        let hdr = if pg == 1 { 100usize } else { 0 };
        let usable = self.usable;
        // btreeInitPage / decodeFlags.
        let flags = byte(&data, hdr);
        let (leaf, int_key) = match flags {
            0x0d => (true, true),
            0x0a => (true, false),
            0x05 => (false, true),
            0x02 => (false, false),
            _ => {
                self.append("btreeInitPage() returns error code 11".into());
                return depth;
            }
        };
        let child_ptr = if leaf { 0usize } else { 4 };
        let n_cell = be16(&data, hdr + 3) as usize;
        if n_cell as u32 > (self.page_size - 8) / 6 {
            self.append("btreeInitPage() returns error code 11".into());
            return depth;
        }
        // btreeComputeFreeSpace.
        {
            let top = match be16(&data, hdr + 5) {
                0 => 65536,
                t => t,
            } as i64;
            let first = (hdr + 8 + child_ptr + 2 * n_cell) as i64;
            let last = i64::from(usable) - 4;
            let mut pc = i64::from(be16(&data, hdr + 1));
            let mut nfree = i64::from(byte(&data, hdr + 7)) + top;
            let mut bad = false;
            if pc > 0 {
                if pc < top {
                    bad = true;
                } else {
                    let (mut next, mut size) = (0i64, 0i64);
                    loop {
                        if pc > last {
                            bad = true;
                            break;
                        }
                        let p = pc as usize;
                        next = i64::from(be16(&data, p));
                        size = i64::from(be16(&data, p + 2));
                        if size < 4 {
                            bad = true;
                            break;
                        }
                        nfree += size;
                        if next < pc + size + 4 {
                            break;
                        }
                        pc = next;
                    }
                    if !bad && (next > 0 || pc + size > i64::from(usable)) {
                        bad = true;
                    }
                }
            }
            if !bad && (nfree > i64::from(usable) || nfree < first) {
                bad = true;
            }
            if bad {
                self.append("free space corruption".into());
                return depth;
            }
        }
        self.pfx = Pfx::Cell;
        let content = match be16(&data, hdr + 5) {
            0 => 65536,
            t => t,
        };
        if leaf || !int_key {
            self.n_row += n_cell as i64;
        }
        let cell_start = hdr + 12 - 4 * usize::from(leaf);
        let mut cover = true;
        let mut key_can_be_equal = true;
        let mut heap: Vec<u32> = Vec::new();
        // (zPfx stays "right child" for the cells of an auto-vacuum interior page.)
        if !leaf {
            let right = be32(&data, hdr + 8);
            if self.auto_vacuum {
                self.pfx = Pfx::RightChild;
                self.check_ptrmap(right, PTRMAP_BTREE, pg);
            }
            let mut mk = *max_key;
            depth = self.check_tree_page(right, &mut mk, *max_key);
            *max_key = mk;
            key_can_be_equal = false;
        }
        let mut i = n_cell as i64 - 1;
        while i >= 0 && self.mx_err != 0 {
            self.v2 = i as u32;
            let pc = be16(&data, cell_start + 2 * i as usize);
            i -= 1;
            if pc < content || pc > usable - 4 {
                self.append(format!(
                    "Offset {pc} out of range {content}..{}",
                    usable - 4
                ));
                cover = false;
                continue;
            }
            let info = self.parse_cell(&data, pc as usize, int_key, leaf);
            if pc + info.size > usable {
                self.append("Extends off end of page".into());
                cover = false;
                continue;
            }
            if info.payload > 0 && byte(&data, info.payload_at) < 2 {
                self.append("Bad cell header size".into());
                cover = false;
                continue;
            }
            if int_key {
                let bad = if key_can_be_equal {
                    info.key > *max_key
                } else {
                    info.key >= *max_key
                };
                if bad {
                    self.append(format!("Rowid {} out of order", info.key));
                }
                *max_key = info.key;
                key_can_be_equal = false;
            }
            if info.payload > info.local {
                let n_page = (info.payload - info.local + usable - 5) / (usable - 4);
                let ovfl = be32(&data, pc as usize + info.size as usize - 4);
                if self.auto_vacuum {
                    self.check_ptrmap(ovfl, PTRMAP_OVERFLOW1, pg);
                }
                self.check_list(false, ovfl, n_page);
            }
            if !leaf {
                let child = be32(&data, pc as usize);
                if self.auto_vacuum {
                    self.check_ptrmap(child, PTRMAP_BTREE, pg);
                }
                let mut mk = *max_key;
                let d2 = self.check_tree_page(child, &mut mk, *max_key);
                *max_key = mk;
                key_can_be_equal = false;
                if d2 != depth {
                    self.append("Child page depth differs".into());
                    depth = d2;
                }
            } else {
                heap.push((pc << 16) | (pc + info.size - 1));
            }
        }
        *min_key = *max_key;
        self.pfx = Pfx::None;
        if cover && self.mx_err > 0 {
            if !leaf {
                heap.clear();
                for k in (0..n_cell).rev() {
                    let pc = be16(&data, cell_start + 2 * k);
                    let size = self.parse_cell(&data, pc as usize, int_key, leaf).size;
                    heap.push((pc << 16) | (pc + size - 1));
                }
            }
            let mut fb = be16(&data, hdr + 1);
            while fb > 0 {
                let size = be16(&data, fb as usize + 2);
                heap.push((fb << 16) | (fb + size - 1));
                fb = be16(&data, fb as usize);
            }
            heap.sort_unstable();
            let mut n_frag: i64 = 0;
            let mut prev: u32 = content - 1;
            let mut all = true;
            for &x in &heap {
                if (prev & 0xffff) >= (x >> 16) {
                    self.append(format!("Multiple uses for byte {} of page {pg}", x >> 16));
                    all = false;
                    break;
                }
                n_frag += i64::from(x >> 16) - i64::from(prev & 0xffff) - 1;
                prev = x;
            }
            n_frag += i64::from(usable) - i64::from(prev & 0xffff) - 1;
            let reported = byte(&data, hdr + 7);
            if all && n_frag != i64::from(reported) {
                self.append(format!(
                    "Fragmentation of {} bytes reported as {reported} on page {pg}",
                    n_frag as u32
                ));
            }
        }
        depth
    }
}

/// `sqlite3BtreeIntegrityCheck(roots, mxErr)`: `roots` as the pragma builds them (a first 0
/// makes it a partial check).
pub fn btree_check(pager: &mut Pager, roots: &[u32], mx_err: i64) -> Result<BtreeReport, Error> {
    let n_pages = pager.n_pages;
    let usable = u32::try_from(pager.usable).unwrap_or(0);
    let page_size = u32::try_from(pager.page_size).unwrap_or(0);
    let mut counts = vec![0i64; roots.len()];
    if n_pages == 0 || usable < 480 {
        return Ok(BtreeReport {
            text: None,
            n_err: 0,
            counts,
        });
    }
    let page1 = pager.page(1)?;
    let partial = roots.first() == Some(&0);
    let ck_freelist = !partial || roots.get(1) == Some(&1);
    let mut ck = Ck {
        auto_vacuum: be32(&page1, 52) != 0,
        pager,
        n_pages,
        usable,
        page_size,
        refs: vec![false; n_pages as usize + 1],
        mx_err,
        n_err: 0,
        msgs: String::new(),
        pfx: Pfx::None,
        v0: 0,
        v1: 0,
        v2: 0,
        n_above: 0,
        n_row: 0,
        max_local: (usable - 12) * 64 / 255 - 23,
        min_local: (usable - 12) * 32 / 255 - 23,
        max_leaf: usable - 35,
        min_leaf: (usable - 12) * 32 / 255 - 23,
    };
    let pending = ck.pending_page();
    if pending <= n_pages {
        ck.set_ref(pending);
    }
    if ck_freelist {
        ck.pfx = Pfx::Freelist;
        ck.check_list(true, be32(&page1, 32), be32(&page1, 36));
        ck.pfx = Pfx::None;
    }
    if !partial {
        if ck.auto_vacuum {
            let mx = roots.iter().copied().max().unwrap_or(0);
            let in_hdr = be32(&page1, 52);
            if mx != in_hdr {
                ck.append(format!(
                    "max rootpage ({mx}) disagrees with header ({in_hdr})"
                ));
            }
        } else if be32(&page1, 64) != 0 {
            ck.append("incremental_vacuum enabled with a max rootpage of zero".into());
        }
    }
    for (i, &root) in roots.iter().enumerate() {
        if ck.mx_err == 0 {
            break;
        }
        ck.n_row = 0;
        if root != 0 {
            if ck.auto_vacuum && root > 1 && !partial {
                ck.check_ptrmap(root, PTRMAP_ROOTPAGE, 0);
            }
            ck.v0 = root;
            let mut not_used = 0i64;
            ck.check_tree_page(root, &mut not_used, i64::MAX);
        }
        if let Some(c) = counts.get_mut(i) {
            *c = ck.n_row;
        }
    }
    if !partial {
        let mut pg = 1u32;
        while pg <= n_pages && ck.mx_err != 0 {
            let is_map = ck.ptrmap_pageno(pg) == pg && ck.auto_vacuum;
            if !ck.referenced(pg) && !is_map {
                ck.append(format!("Page {pg}: never used"));
            }
            if ck.referenced(pg) && is_map {
                ck.append(format!("Page {pg}: pointer map referenced"));
            }
            pg += 1;
        }
    }
    let n_err = ck.n_err;
    Ok(BtreeReport {
        text: (n_err > 0).then(|| std::mem::take(&mut ck.msgs)),
        n_err,
        counts,
    })
}

// ---------------------------------------------------------------------------------------
// PRAGMA integrity_check / quick_check (pragma.c, PragTyp_INTEGRITY_CHECK).

use std::cmp::Ordering;
use std::sync::Arc;

use crate::ast::{Expr, Item, Select, SrcItem};
use crate::eval::value::{Coll, V, apply_affinity, mem_compare};
use crate::file::Value;
use crate::parser::{Parser, Stmt};
use crate::schema::{AFF_BLOB, AFF_NUMERIC, AFF_TEXT, IDX_PK, Index, TabKind, Table};
use crate::token::tk;
use crate::{PagerRows, sqlhash};

/// `SQLITE_INTEGRITY_CHECK_ERROR_MAX`.
const ERROR_MAX: i64 = 100;

/// The result rows and the error budget (`reg[1]`): a row is emitted, then the statement
/// halts when the budget is used up (`integrityCheckResultRow`).
struct Out {
    rows: Vec<Vec<Value>>,
    left: i64,
    halted: bool,
}

impl Out {
    fn emit(&mut self, msg: String) -> bool {
        if self.halted {
            return false;
        }
        self.rows.push(vec![Value::Text(msg)]);
        if self.left > 0 {
            self.left -= 1;
            true
        } else {
            self.halted = true;
            false
        }
    }
}

/// `HasRowid` (views and virtual tables count: their tnum is 0).
fn has_rowid(t: &Table) -> bool {
    !t.without_rowid
}

/// The key of an index entry or of a table row's expected entry under the index's KeyInfo.
fn key_cmp(a: &[V], b: &[V], colls: &[Coll], descs: &[bool], n: usize) -> Ordering {
    for i in 0..n {
        let (Some(x), Some(y)) = (a.get(i), b.get(i)) else {
            // A shorter record compares as equal on the fields it has (default_rc 0).
            return Ordering::Equal;
        };
        let mut o = mem_compare(x, y, colls.get(i).copied().unwrap_or(Coll::Binary));
        if descs.get(i).copied().unwrap_or(false) {
            o = o.reverse();
        }
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// What the per-row checks of one index need.
struct IdxPlan<'t> {
    idx: &'t Index,
    /// The index's columns: table column numbers, -1 the rowid, -2 an expression (the
    /// expression's value comes from `exprs`).
    cols: Vec<i32>,
    colls: Vec<Coll>,
    descs: Vec<bool>,
    n_key: usize,
    /// Positions in the evaluated row of each expression column, in order.
    expr_slots: Vec<usize>,
    /// Position of the partial-index WHERE truth in the evaluated row.
    where_slot: Option<usize>,
    /// The entries (only for indexes on expressions: `OP_IFindKey`'s near matches).
    entries: Vec<Vec<V>>,
    cursor: IdxCursor,
    unique: bool,
    /// Key columns that are NOT NULL table columns (skip the NULL test for UNIQUE).
    key_notnull: Vec<bool>,
}

impl PagerRows<'_> {
    /// The CREATE statement text of a schema object.
    fn master_sql(&self, kind: &str, name: &str) -> Result<Option<String>, Error> {
        let rows = {
            let mut pager = self.pager.borrow_mut();
            let mut out = Vec::new();
            for (_, rec) in pager.table_rows(1)? {
                out.push(pager.record(&rec)?);
            }
            out
        };
        for r in rows {
            let is = |i: usize, s: &str| matches!(r.get(i), Some(Value::Text(t)) if t.eq_ignore_ascii_case(s));
            if is(0, kind)
                && is(1, name)
                && let Some(Value::Text(sql)) = r.get(4)
            {
                return Ok(Some(sql.clone()));
            }
        }
        Ok(None)
    }

    /// `SELECT <exprs> FROM main.<t>` with the evaluator, in the table's storage order.
    fn eval_over(&self, t: &Table, exprs: Vec<Expr>) -> Result<Vec<Vec<Value>>, Error> {
        let sel = Select {
            op: tk::SELECT,
            elist: exprs
                .into_iter()
                .map(|e| Item {
                    expr: e,
                    ..Item::default()
                })
                .collect(),
            src: vec![SrcItem {
                name: Some(t.name.clone()),
                db: Some("main".into()),
                ..SrcItem::default()
            }],
            ..Select::default()
        };
        let v = Table::new(
            "\u{0}integrity check".into(),
            TabKind::View {
                select: Box::new(sel),
                cols: None,
            },
        );
        match self.query_table(&v, &[])? {
            Some(q) => Ok(q.rows),
            None => Err(Error::Sqlite(format!(
                "integrity check of {} failed",
                t.name
            ))),
        }
    }

    /// `PRAGMA [main.]integrity_check[=table]` / `quick_check` as the pragma virtual table
    /// runs it (its argument is always a table name: `pragmaVtabFilter` quotes it).
    pub(crate) fn integrity_check(
        &self,
        quick: bool,
        arg: Option<&str>,
    ) -> Result<Vec<Vec<Value>>, Error> {
        let master = Arc::new(crate::schema::schema_table());
        let obj: Option<String> = match arg {
            None => None,
            Some(a) => {
                let l = a.to_ascii_lowercase();
                if let Some(t) = self.schema.find_table(a) {
                    Some(t.name.to_ascii_lowercase())
                } else if l == "sqlite_master" || l == "sqlite_schema" {
                    Some("sqlite_master".into())
                } else if l == "sqlite_temp_master" || l == "sqlite_temp_schema" {
                    // The temp schema's table: nothing of main is checked.
                    Some("\u{0}temp".into())
                } else if crate::vtab::eponymous(a).is_some() {
                    Some("\u{0}eponymous".into())
                } else {
                    return Err(Error::Sqlite(format!("no such table: {a}")));
                }
            }
        };
        let mut out = Out {
            rows: Vec::new(),
            left: ERROR_MAX - 1,
            halted: false,
        };
        // The schema's tables in hash order (`sqliteHashFirst(&pSchema->tblHash)`).
        let mut keys: Vec<&str> = vec!["sqlite_master"];
        keys.extend(self.schema.tables.iter().map(|t| t.name.as_str()));
        let tables: Vec<Arc<Table>> = sqlhash::order(&keys)
            .into_iter()
            .filter_map(|k| {
                if k == "sqlite_master" {
                    Some(master.clone())
                } else {
                    self.schema.find_table(k).cloned()
                }
            })
            .filter(|t| {
                obj.as_ref()
                    .is_none_or(|o| *o == t.name.to_ascii_lowercase())
            })
            .collect();
        // Root pages: a rowid table's b-tree, then its indexes.
        let mut roots: Vec<u32> = Vec::new();
        for t in &tables {
            if has_rowid(t) {
                roots.push(t.tnum);
            }
            roots.extend(t.indexes.iter().map(|i| i.tnum));
        }
        if roots.is_empty() {
            out.emit("ok".into());
            return Ok(out.rows);
        }
        if obj.is_some() {
            roots.insert(0, 0);
        }
        let rep = {
            let mut pager = self.pager.borrow_mut();
            btree_check(&mut pager, &roots, out.left + 1)?
        };
        if rep.n_err > 0 {
            out.left -= rep.n_err - 1;
            let text = rep.text.unwrap_or_default();
            if !out.emit(format!("*** in database main ***\n{text}")) {
                return Ok(out.rows);
            }
        }
        // The number of entries of each index against its table.
        let mut cnt = usize::from(obj.is_some());
        for t in &tables {
            let i_tab = if has_rowid(t) {
                cnt += 1;
                cnt - 1
            } else {
                cnt + t
                    .indexes
                    .iter()
                    .position(|i| i.idx_type == IDX_PK)
                    .unwrap_or(0)
            };
            for idx in &t.indexes {
                if !idx.partial
                    && rep.counts.get(cnt) != rep.counts.get(i_tab)
                    && !out.emit(format!("wrong # of entries in index {}", idx.name))
                {
                    return Ok(out.rows);
                }
                cnt += 1;
            }
        }
        // Each row of each ordinary table.
        for t in &tables {
            if !matches!(t.kind, TabKind::Ordinary) {
                continue;
            }
            if !self.check_table_rows(t, quick, &mut out)? {
                return Ok(out.rows);
            }
        }
        // The xIntegrity method of each virtual table.
        for t in &tables {
            let TabKind::Virtual { module, .. } = &t.kind else {
                continue;
            };
            let connected = matches!(
                self.vtabs.borrow().get(&t.name.to_ascii_lowercase()),
                Some(Ok(_))
            );
            let lower = module.to_ascii_lowercase();
            let known = matches!(
                lower.as_str(),
                "fts3"
                    | "fts4"
                    | "fts4aux"
                    | "fts5"
                    | "fts5vocab"
                    | "rtree"
                    | "rtree_i32"
                    | "fts3tokenize"
            );
            if !connected && !known {
                continue;
            }
            // sqlite3ViewGetColumnNames: a constructor that fails (also one already running:
            // an fts5 %_config view checking its own table) fails the statement.
            self.connect(t)?;
            if matches!(lower.as_str(), "rtree" | "rtree_i32") {
                let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
                let r = crate::eval::Source::query_sql(
                    self,
                    &format!("SELECT rtreecheck('main', {})", q(&t.name)),
                )?;
                if let Some(Value::Text(rep)) = r.first().and_then(|r| r.first())
                    && rep != "ok"
                    && !out.emit(format!("In RTree main.{}:\n{rep}", t.name))
                {
                    return Ok(out.rows);
                }
            }
            // fts3/fts4/fts5 xIntegrity: the full-text index against the content table.
            if matches!(lower.as_str(), "fts3" | "fts4" | "fts5") {
                struct Q<'a, T: crate::eval::Source + ?Sized>(&'a T);
                impl<T: crate::eval::Source + ?Sized> crate::ftsck::Db for Q<'_, T> {
                    fn rows(&self, sql: &str) -> Result<Vec<Vec<Value>>, Error> {
                        self.0.query_sql(sql)
                    }
                }
                let TabKind::Virtual { args, .. } = &t.kind else {
                    continue;
                };
                if let Some(rep) = crate::ftsck::check(&Q(self), &t.name, module, args)?
                    && !out.emit(rep)
                {
                    return Ok(out.rows);
                }
            }
        }
        if out.rows.is_empty() {
            out.emit("ok".into());
        }
        Ok(out.rows)
    }

    /// The per-row part of the check for one ordinary table (false: the statement halted).
    fn check_table_rows(&self, t: &Table, quick: bool, out: &mut Out) -> Result<bool, Error> {
        // Nothing to test per row (no NOT NULL or typed column, no CHECK, no index to look
        // up): the rows are not decoded at all.
        let typed = t.cols.iter().enumerate().any(|(j, c)| {
            i32::try_from(j).ok() != Some(t.ipkey)
                && (c.notnull != 0
                    || if t.strict {
                        c.ectype > 1
                    } else {
                        c.affinity > AFF_BLOB
                    })
        });
        let read_only = self.pager.borrow().read_only;
        let has_check = !read_only
            && t.tnum != 1
            && self
                .master_sql("table", &t.name)?
                .and_then(|sql| {
                    let mut p = Parser::new(&sql).ok()?;
                    p.parse_schema_stmt().ok()?;
                    Some(!p.checks.is_empty())
                })
                .unwrap_or(false);
        let indexed = !quick
            && t.indexes
                .iter()
                .any(|i| i.idx_type != IDX_PK || !t.without_rowid);
        if !typed && !has_check && !indexed && !t.without_rowid {
            return Ok(true);
        }
        let rows = crate::eval::Source::table_rows(self, t)?;
        // The stored fields of each record (what OP_IsType reads), in storage order.
        let raw: Vec<Vec<Value>> = {
            let mut pager = self.pager.borrow_mut();
            let mut out = Vec::new();
            if t.without_rowid {
                for rec in pager.index_rows(t.tnum)? {
                    out.push(pager.record(&rec)?);
                }
            } else {
                for (_, rec) in pager.table_rows(t.tnum)? {
                    out.push(pager.record(&rec)?);
                }
            }
            out
        };
        let pk = if t.without_rowid { t.pk_index() } else { None };
        // Storage position of each column (`sqlite3TableColumnToStorage` /
        // `sqlite3TableColumnToIndex` of the PRIMARY KEY), None for VIRTUAL columns.
        let storage: Vec<Option<usize>> = match pk {
            None => {
                let mut k = 0usize;
                t.cols
                    .iter()
                    .map(|c| {
                        if c.generated == 2 {
                            None
                        } else {
                            k += 1;
                            Some(k - 1)
                        }
                    })
                    .collect()
            }
            Some(p) => {
                let mut order: Vec<usize> = p.cols.iter().map(|&c| c.max(0) as usize).collect();
                for (i, c) in t.cols.iter().enumerate() {
                    if !order.contains(&i) && c.generated != 2 {
                        order.push(i);
                    }
                }
                (0..t.cols.len())
                    .map(|j| order.iter().position(|&o| o == j))
                    .collect()
            }
        };
        // mxCol: the right-most stored column, fetched at the top of each row.
        let mx_col: i64 = match pk {
            None => {
                let mut m = t.cols.iter().filter(|c| c.generated != 2).count() as i64 - 1;
                if m == i64::from(t.ipkey) {
                    m -= 1;
                }
                m
            }
            Some(_) => storage.iter().flatten().count() as i64 - 1,
        };
        // CHECK constraints (not loaded on a read-only connection).
        let mut check_vals: Option<Vec<Vec<Value>>> = None;
        let table_sql = if t.tnum == 1 {
            None
        } else {
            self.master_sql("table", &t.name)?
        };
        if !read_only && let Some(sql) = &table_sql {
            let mut p = Parser::new(sql).map_err(Error::Sqlite)?;
            if p.parse_schema_stmt().is_ok() && !p.checks.is_empty() {
                let exprs = p
                    .checks
                    .iter()
                    .map(|c| {
                        let mut n = Expr::new(tk::NOT, "");
                        n.left = Some(Box::new(c.clone()));
                        n
                    })
                    .collect();
                check_vals = Some(self.eval_over(t, exprs)?);
            }
        }
        // Index plans (rowid tables and the secondary indexes of WITHOUT ROWID tables).
        let mut plans: Vec<IdxPlan> = Vec::new();
        let mut extra: Vec<Expr> = Vec::new();
        if !quick {
            for idx in &t.indexes {
                if pk.is_some_and(|p| p.tnum == idx.tnum && p.name == idx.name) {
                    continue;
                }
                plans.push(self.idx_plan(t, idx, pk, &mut extra)?);
            }
        }
        let extra_vals = if extra.is_empty() {
            None
        } else {
            Some(self.eval_over(t, extra)?)
        };
        let pk_plan: Option<(Vec<usize>, Vec<Coll>, Vec<bool>)> = pk.map(|p| {
            (
                p.cols.iter().map(|&c| c.max(0) as usize).collect(),
                p.colls.iter().map(|c| Coll::from_name(Some(c))).collect(),
                p.descs.clone(),
            )
        });
        // The type of each column's DEFAULT (OP_IsType's P4 for fields past the record).
        let mut dflt_types: Vec<Option<u8>> = vec![None; t.cols.len()];
        let mut prev_pk: Option<Vec<V>> = None;
        for (n, (rowid, vals)) in rows.iter().enumerate() {
            let row_no = n + 1;
            let col = |c: usize| vals.get(c).map(V::from_value).unwrap_or(V::Null);
            let fields = raw.get(n).map(Vec::as_slice).unwrap_or_default();
            // The cursor's row-header cache: valid through `hdr` fields; a result row
            // (OP_ResultRow) invalidates it, and the next OP_Column re-parses the header
            // only up to the column it reads.
            let mut hdr = ((mx_col + 1).max(0) as usize).min(fields.len());
            let mut cache_valid = true;
            macro_rules! emit {
                ($m:expr) => {{
                    if !out.emit($m) {
                        return Ok(false);
                    }
                    cache_valid = false;
                }};
            }
            let load = |p3: usize, hdr: &mut usize, valid: &mut bool| {
                if !*valid {
                    *hdr = (p3 + 1).min(fields.len());
                    *valid = true;
                } else if p3 >= *hdr {
                    *hdr = (p3 + 1).min(fields.len());
                }
            };
            // WITHOUT ROWID: keys in ascending PRIMARY KEY order.
            if !quick && let Some((cols, colls, descs)) = &pk_plan {
                let cur: Vec<V> = cols.iter().map(|&c| col(c)).collect();
                if let Some(prev) = &prev_pk
                    && key_cmp(&cur, prev, colls, descs, cols.len()) != Ordering::Greater
                {
                    emit!(format!("row not in PRIMARY KEY order for {}", t.name));
                }
                for k in 0..cols.len() {
                    load(k, &mut hdr, &mut cache_valid);
                }
                prev_pk = Some(cur);
            }
            // Datatypes.
            for (j, c) in t.cols.iter().enumerate() {
                if i32::try_from(j).ok() == Some(t.ipkey) {
                    continue;
                }
                let type_check = if t.strict {
                    c.ectype > 1
                } else {
                    c.affinity > AFF_BLOB
                };
                if c.notnull == 0 && !type_check {
                    continue;
                }
                // The type bit (0x01 INTEGER, 0x02 REAL, 0x04 TEXT, 0x08 BLOB, 0x10 NULL).
                let bit_of = |v: &V| -> u8 {
                    match v {
                        V::Int(_) => 0x01,
                        V::Real(_) => 0x02,
                        V::Text(_) => 0x04,
                        V::Blob(_) => 0x08,
                        V::Null => 0x10,
                    }
                };
                let p3 = storage.get(j).copied().flatten();
                let is_type = |hdr: usize, dflt: &mut Vec<Option<u8>>| -> Result<u8, Error> {
                    match p3 {
                        None => Ok(bit_of(&col(j))),
                        Some(p) if p < hdr => Ok(fields
                            .get(p)
                            .map(|f| bit_of(&V::from_value(f)))
                            .unwrap_or(0x10)),
                        Some(_) => {
                            if let Some(b) = dflt.get(j).copied().flatten() {
                                return Ok(b);
                            }
                            let b = match &c.dflt {
                                None => 0x10,
                                Some(d) => {
                                    let r = crate::eval::Source::query_sql(
                                        self,
                                        &format!("SELECT {d}"),
                                    )?;
                                    let v = r
                                        .first()
                                        .and_then(|r| r.first())
                                        .map(V::from_value)
                                        .unwrap_or(V::Null);
                                    bit_of(&apply_affinity(v, c.affinity))
                                }
                            };
                            if let Some(slot) = dflt.get_mut(j) {
                                *slot = Some(b);
                            }
                            Ok(b)
                        }
                    }
                };
                let mut msg: Option<String> = None;
                let mut done = false;
                if c.notnull != 0 {
                    let tb = is_type(hdr, &mut dflt_types)?;
                    let mask = if p3.is_none() { 0x0f } else { 0x0d };
                    if tb & mask == 0 {
                        // REAL or NULL: the value itself decides (OP_Column, then NotNull).
                        let is_null = if let Some(p) = p3 {
                            load(p, &mut hdr, &mut cache_valid);
                            matches!(col(j), V::Null)
                        } else {
                            tb == 0x10
                        };
                        if is_null {
                            msg = Some(format!("NULL value in {}.{}", t.name, c.name));
                            done = true;
                        }
                    }
                }
                if !done && type_check {
                    let tb = is_type(hdr, &mut dflt_types)?;
                    if t.strict {
                        let mask = match c.ectype {
                            2 => 0x18,
                            3 | 4 => 0x11,
                            5 => 0x13,
                            6 => 0x14,
                            _ => 0x1f,
                        };
                        if tb & mask == 0 {
                            let names = ["ANY", "BLOB", "INT", "INTEGER", "REAL", "TEXT"];
                            msg = Some(format!(
                                "non-{} value in {}.{}",
                                names.get(usize::from(c.ectype) - 1).unwrap_or(&"ANY"),
                                t.name,
                                c.name
                            ));
                        }
                    } else if c.affinity == AFF_TEXT {
                        if tb & 0x1c == 0 {
                            msg = Some(format!("NUMERIC value in {}.{}", t.name, c.name));
                        }
                    } else if c.affinity >= AFF_NUMERIC && tb & 0x1b == 0 {
                        // A TEXT value: load it and see whether it converts to a number.
                        if let Some(p) = p3 {
                            load(p, &mut hdr, &mut cache_valid);
                        }
                        let conv = apply_affinity(col(j), AFF_NUMERIC);
                        if bit_of(&conv) & 0x1c == 0 {
                            msg = Some(format!("TEXT value in {}.{}", t.name, c.name));
                        }
                    }
                }
                if let Some(m) = msg {
                    emit!(m);
                }
            }
            // CHECK constraints: one of them false.
            if let Some(cv) = &check_vals
                && let Some(r) = cv.get(n)
                && r.iter().any(|x| V::from_value(x).truth() == Some(true))
                && !out.emit(format!("CHECK constraint failed in {}", t.name))
            {
                return Ok(false);
            }
            // Index entries.
            let ev = extra_vals.as_ref().and_then(|x| x.get(n));
            for p in plans.iter_mut() {
                if let Some(w) = p.where_slot {
                    let tv = ev
                        .and_then(|r| r.get(w))
                        .map(V::from_value)
                        .unwrap_or(V::Null);
                    if tv.truth() != Some(true) {
                        continue;
                    }
                }
                let mut key: Vec<V> = Vec::with_capacity(p.cols.len());
                let mut e = 0usize;
                for &c in &p.cols {
                    key.push(match c {
                        -1 => V::Int(*rowid),
                        -2 => {
                            let slot = p.expr_slots.get(e).copied();
                            e += 1;
                            slot.and_then(|s| ev.and_then(|r| r.get(s)))
                                .map(V::from_value)
                                .unwrap_or(V::Null)
                        }
                        c => col(c as usize),
                    });
                }
                let ki = KeyInfo {
                    colls: &p.colls,
                    descs: &p.descs,
                };
                let res = self.imoveto(&mut p.cursor, &key, &ki)?;
                let msg = if res != 0 {
                    if imprecise_match(&p.entries, &key, &p.cols, &p.colls) {
                        Some(format!(
                            "index {} stores an imprecise floating-point value for row {row_no}",
                            p.idx.name
                        ))
                    } else {
                        Some(format!("row {row_no} missing from index {}", p.idx.name))
                    }
                } else {
                    let ent = self.ientry(&p.cursor)?.unwrap_or_default();
                    let nf = p.cols.len();
                    if has_rowid(t) && ent.len() > nf && ent.last() != Some(&V::Int(*rowid)) {
                        Some(format!(
                            "rowid not at end-of-record for row {row_no} of index {}",
                            p.idx.name
                        ))
                    } else if (0..p.n_key).any(|k| {
                        p.colls.get(k) != Some(&Coll::Binary)
                            && match (ent.get(k), key.get(k)) {
                                (Some(a), Some(b)) => {
                                    !matches!(a, V::Null)
                                        && !matches!(b, V::Null)
                                        && mem_compare(a, b, Coll::Binary) != Ordering::Equal
                                }
                                _ => false,
                            }
                    }) {
                        Some(format!(
                            "row {row_no} values differ from index {}",
                            p.idx.name
                        ))
                    } else if p.unique
                        && !(0..p.n_key).any(|k| {
                            !p.key_notnull.get(k).copied().unwrap_or(false)
                                && matches!(key.get(k), Some(V::Null))
                        })
                        && self.inext(&mut p.cursor)?
                        && self.ientry(&p.cursor)?.is_some_and(|nx| {
                            key_cmp(&nx, &key, &p.colls, &p.descs, p.n_key) != Ordering::Greater
                        })
                    {
                        Some(format!("non-unique entry in index {}", p.idx.name))
                    } else {
                        None
                    }
                };
                if let Some(m) = msg
                    && !out.emit(m)
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// The columns, KeyInfo and entries of one index, with its expressions and partial WHERE
    /// added to `extra` (evaluated over the table).
    fn idx_plan<'t>(
        &self,
        t: &Table,
        idx: &'t Index,
        pk: Option<&Index>,
        extra: &mut Vec<Expr>,
    ) -> Result<IdxPlan<'t>, Error> {
        let mut cols: Vec<i32> = idx.cols.clone();
        let mut colls: Vec<Coll> = idx.colls.iter().map(|c| Coll::from_name(Some(c))).collect();
        let mut descs: Vec<bool> = idx.descs.clone();
        let n_key = cols.len();
        let mut expr_slots = Vec::new();
        let mut where_slot = None;
        if (cols.contains(&-2) || idx.partial)
            && let Some(sql) = self.master_sql("index", &idx.name)?
            && let Ok(Stmt::Index { items, partial, .. }) =
                Parser::new(&sql).and_then(|mut p| p.parse_schema_stmt())
        {
            for (k, it) in items.iter().enumerate() {
                if cols.get(k) == Some(&-2) {
                    expr_slots.push(extra.len());
                    let mut e = it.expr.clone();
                    // The COLLATE of an index term names the column's collation.
                    while e.op == tk::COLLATE_E {
                        match e.left.take() {
                            Some(l) => e = *l,
                            None => break,
                        }
                    }
                    extra.push(e);
                }
            }
            if let Some(w) = partial {
                where_slot = Some(extra.len());
                extra.push(w);
            }
        }
        // The rowid, or the PRIMARY KEY columns not already in the key.
        match pk {
            None => {
                cols.push(-1);
                colls.push(Coll::Binary);
                descs.push(false);
            }
            Some(p) => {
                for (k, &c) in p.cols.iter().enumerate() {
                    let coll = p.colls.get(k).cloned().unwrap_or_default();
                    let dup = (0..n_key).any(|j| {
                        idx.cols.get(j) == Some(&c)
                            && idx
                                .colls
                                .get(j)
                                .is_some_and(|x| x.eq_ignore_ascii_case(&coll))
                    });
                    if !dup {
                        cols.push(c);
                        colls.push(Coll::from_name(Some(&coll)));
                        descs.push(p.descs.get(k).copied().unwrap_or(false));
                    }
                }
            }
        }
        let entries = if cols.contains(&-2) {
            let mut pager = self.pager.borrow_mut();
            let mut out = Vec::new();
            for rec in pager.index_rows(idx.tnum)? {
                out.push(pager.record(&rec)?.iter().map(V::from_value).collect());
            }
            out
        } else {
            Vec::new()
        };
        let key_notnull = idx
            .cols
            .iter()
            .map(|&c| {
                usize::try_from(c)
                    .ok()
                    .and_then(|c| t.cols.get(c))
                    .is_some_and(|c| c.notnull != 0)
            })
            .collect();
        Ok(IdxPlan {
            idx,
            cols,
            colls,
            descs,
            n_key,
            expr_slots,
            where_slot,
            entries,
            cursor: IdxCursor {
                root: idx.tnum,
                path: Vec::new(),
                valid: false,
            },
            unique: idx.on_error != 0,
            key_notnull,
        })
    }
}

/// `sqlite3VdbeFindIndexKey` (OP_IFindKey): an entry whose fields equal the key exactly,
/// except expression columns holding reals within 2 ULPs.
fn imprecise_match(entries: &[Vec<V>], key: &[V], cols: &[i32], colls: &[Coll]) -> bool {
    if !cols.contains(&-2) {
        return false;
    }
    let ulps = |a: f64, b: f64| -> bool {
        if a.is_sign_negative() != b.is_sign_negative() {
            return a == b;
        }
        let (x, y) = (a.to_bits() as i64, b.to_bits() as i64);
        (x - y).abs() <= 2
    };
    entries.iter().any(|e| {
        key.iter().enumerate().all(|(i, k)| {
            let Some(x) = e.get(i) else { return false };
            if cols.get(i) == Some(&-2)
                && let (V::Real(a), V::Real(b)) = (x, k)
            {
                return ulps(*a, *b);
            }
            mem_compare(x, k, colls.get(i).copied().unwrap_or(Coll::Binary)) == Ordering::Equal
        })
    })
}

/// A read cursor on an index b-tree as the VDBE's index cursor moves it during the check
/// (`sqlite3BtreeIndexMoveto` with its two shortcuts, `sqlite3BtreeNext`), so that lookups
/// over damaged or mis-ordered indexes find (or miss) the entries SQLite finds.
struct IdxCursor {
    root: u32,
    /// (page, cell index) from the root down to the current page.
    path: Vec<(u32, usize)>,
    valid: bool,
}

/// One parsed b-tree page of an index.
struct IPage {
    data: std::rc::Rc<Vec<u8>>,
    hdr: usize,
    leaf: bool,
    n_cell: usize,
}

struct KeyInfo<'a> {
    colls: &'a [Coll],
    descs: &'a [bool],
}

impl PagerRows<'_> {
    fn ipage(&self, pg: u32) -> Result<IPage, Error> {
        let data = self.pager.borrow_mut().page(pg)?;
        let hdr = if pg == 1 { 100 } else { 0 };
        let leaf = match byte(&data, hdr) {
            0x0a => true,
            0x02 => false,
            _ => return Err(Error::Sqlite(crate::scan::MALFORMED.into())),
        };
        let n_cell = be16(&data, hdr + 3) as usize;
        Ok(IPage {
            data,
            hdr,
            leaf,
            n_cell,
        })
    }

    /// The record of cell `idx` (payload read across overflow pages).
    fn icell(&self, p: &IPage, idx: usize) -> Result<Vec<V>, Error> {
        let (usable, page_size) = {
            let pg = self.pager.borrow();
            (pg.usable as u32, pg.page_size as u32)
        };
        let child = if p.leaf { 0 } else { 4 };
        let off = (be16(&p.data, p.hdr + 8 + child + 2 * idx) & (page_size - 1)) as usize + child;
        let (len, n) = varint32_payload(&p.data, off);
        let max_local = (usable - 12) * 64 / 255 - 23;
        let min_local = (usable - 12) * 32 / 255 - 23;
        let local = if len <= max_local {
            len
        } else {
            let s = min_local + (len - min_local) % (usable - 4);
            if s <= max_local { s } else { min_local }
        };
        let start = off + n;
        let mut payload: Vec<u8> = p
            .data
            .get(start..start + local as usize)
            .ok_or_else(|| Error::Sqlite(crate::scan::MALFORMED.into()))?
            .to_vec();
        if len > local {
            let mut next = be32(&p.data, start + local as usize);
            let mut guard = 0;
            while payload.len() < len as usize && next != 0 && guard < 100_000 {
                let ov = self.pager.borrow_mut().page(next)?;
                let take = (len as usize - payload.len()).min(usable as usize - 4);
                payload.extend_from_slice(
                    ov.get(4..4 + take)
                        .ok_or_else(|| Error::Sqlite(crate::scan::MALFORMED.into()))?,
                );
                next = be32(&ov, 0);
                guard += 1;
            }
        }
        Ok(self
            .pager
            .borrow()
            .record(&payload)?
            .iter()
            .map(V::from_value)
            .collect())
    }

    /// `sqlite3VdbeRecordCompare(cell, key)` over the key's fields.
    fn icmp(&self, p: &IPage, idx: usize, key: &[V], ki: &KeyInfo) -> Result<Ordering, Error> {
        let cell = self.icell(p, idx)?;
        Ok(key_cmp(&cell, key, ki.colls, ki.descs, key.len()))
    }

    fn cursor_page(&self, c: &IdxCursor) -> Result<Option<IPage>, Error> {
        match c.path.last() {
            Some(&(pg, _)) => Ok(Some(self.ipage(pg)?)),
            None => Ok(None),
        }
    }

    /// `sqlite3BtreeIndexMoveto`: the comparison of the entry the cursor ends on with `key`
    /// (0: found), or -1 for an empty index.
    fn imoveto(&self, c: &mut IdxCursor, key: &[V], ki: &KeyInfo) -> Result<i32, Error> {
        let sign = |o: Ordering| match o {
            Ordering::Less => -1,
            Ordering::Equal => 0,
            Ordering::Greater => 1,
        };
        let mut bypass = false;
        if c.valid
            && let Some(p) = self.cursor_page(c)?
            && p.leaf
        {
            let on_last = {
                let mut ok = true;
                for &(pg, ix) in c.path.iter().take(c.path.len() - 1) {
                    if ix < self.ipage(pg)?.n_cell {
                        ok = false;
                    }
                }
                ok
            };
            if on_last {
                let ix = c.path.last().map(|x| x.1).unwrap_or(0);
                if ix + 1 == p.n_cell {
                    let r = sign(self.icmp(&p, ix, key, ki)?);
                    if r <= 0 {
                        return Ok(r);
                    }
                }
                if c.path.len() > 1 && sign(self.icmp(&p, 0, key, ki)?) <= 0 {
                    bypass = true;
                }
            }
        }
        if !bypass {
            let root = self.ipage(c.root)?;
            if root.n_cell == 0 {
                c.valid = false;
                c.path = vec![(c.root, 0)];
                return Ok(-1);
            }
            c.path = vec![(c.root, 0)];
        }
        c.valid = true;
        loop {
            let Some(&(pg, _)) = c.path.last() else {
                return Ok(-1);
            };
            let p = self.ipage(pg)?;
            if p.n_cell == 0 {
                return Err(Error::Sqlite(crate::scan::MALFORMED.into()));
            }
            let (mut lwr, mut upr) = (0i64, p.n_cell as i64 - 1);
            let mut idx = upr >> 1;
            let mut cr;
            loop {
                cr = sign(self.icmp(&p, idx as usize, key, ki)?);
                if cr < 0 {
                    lwr = idx + 1;
                } else if cr > 0 {
                    upr = idx - 1;
                } else {
                    if let Some(last) = c.path.last_mut() {
                        last.1 = idx as usize;
                    }
                    return Ok(0);
                }
                if lwr > upr {
                    break;
                }
                idx = (lwr + upr) >> 1;
            }
            if p.leaf {
                if let Some(last) = c.path.last_mut() {
                    last.1 = idx as usize;
                }
                return Ok(cr);
            }
            let child = if lwr as usize >= p.n_cell {
                be32(&p.data, p.hdr + 8)
            } else {
                let off = (be16(&p.data, p.hdr + 12 + 2 * lwr as usize)
                    & (self.pager.borrow().page_size as u32 - 1))
                    as usize;
                be32(&p.data, off)
            };
            if let Some(last) = c.path.last_mut() {
                last.1 = lwr as usize;
            }
            if c.path.len() >= MAX_DEPTH as usize - 1 {
                return Err(Error::Sqlite(crate::scan::MALFORMED.into()));
            }
            let cp = self.ipage(child)?;
            if cp.n_cell < 1 {
                return Err(Error::Sqlite(crate::scan::MALFORMED.into()));
            }
            c.path.push((child, 0));
        }
    }

    /// The entry under the cursor.
    fn ientry(&self, c: &IdxCursor) -> Result<Option<Vec<V>>, Error> {
        if !c.valid {
            return Ok(None);
        }
        let Some(&(pg, ix)) = c.path.last() else {
            return Ok(None);
        };
        let p = self.ipage(pg)?;
        if ix >= p.n_cell {
            return Ok(None);
        }
        Ok(Some(self.icell(&p, ix)?))
    }

    /// `moveToLeftmost` from the current position.
    fn ileftmost(&self, c: &mut IdxCursor) -> Result<(), Error> {
        loop {
            let Some(&(pg, ix)) = c.path.last() else {
                return Ok(());
            };
            let p = self.ipage(pg)?;
            if p.leaf {
                return Ok(());
            }
            let child = if ix >= p.n_cell {
                be32(&p.data, p.hdr + 8)
            } else {
                let off = (be16(&p.data, p.hdr + 12 + 2 * ix)
                    & (self.pager.borrow().page_size as u32 - 1))
                    as usize;
                be32(&p.data, off)
            };
            c.path.push((child, 0));
        }
    }

    /// `sqlite3BtreeNext` on an index cursor (false at the end).
    fn inext(&self, c: &mut IdxCursor) -> Result<bool, Error> {
        if !c.valid {
            return Ok(false);
        }
        let Some(last) = c.path.last_mut() else {
            return Ok(false);
        };
        last.1 += 1;
        let (pg, ix) = *last;
        let p = self.ipage(pg)?;
        if ix >= p.n_cell {
            if !p.leaf {
                c.path.push((be32(&p.data, p.hdr + 8), 0));
                self.ileftmost(c)?;
                return Ok(true);
            }
            loop {
                if c.path.len() <= 1 {
                    c.valid = false;
                    return Ok(false);
                }
                c.path.pop();
                let Some(&(pg, ix)) = c.path.last() else {
                    return Ok(false);
                };
                if ix < self.ipage(pg)?.n_cell {
                    return Ok(true);
                }
            }
        }
        if p.leaf {
            return Ok(true);
        }
        self.ileftmost(c)?;
        Ok(true)
    }
}
