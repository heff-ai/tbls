//! The rows of an `fts4aux` table (fts3_aux.c of SQLite 3.54.1): a full scan of the FTS3/FTS4
//! index of one language id, merged across segments the way `sqlite3Fts3SegReaderStep` does
//! with `FTS3_SEGMENT_REQUIRE_POS | FTS3_SEGMENT_IGNORE_EMPTY | FTS3_SEGMENT_SCAN` (the
//! newest segment's entry for a docid wins, empty position lists are deleted documents), then
//! counted by `fts3auxNextMethod`'s state machine. fts4aux connects with `nIndex = 1` and
//! `bDescIdx = 0` whatever the fts table declares, so this does the same.

use std::cmp::Ordering;

/// `FTS3_NODE_PADDING`: zero bytes after every node buffer.
const PAD: usize = 20;

/// `FTS3_SEGDIR_MAXLEVEL`.
pub const MAXLEVEL: i64 = 1024;

/// `SQLITE_CORRUPT_VTAB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Corrupt;

/// One `%_segdir` row as `sqlite3Fts3AllSegdirs` returns it (in `level DESC, idx ASC` order).
pub struct Segdir {
    pub start_block: i64,
    pub leaves_end_block: i64,
    /// `sqlite3_column_blob(pStmt, 4)`; None for NULL.
    pub root: Option<Vec<u8>>,
}

/// One term of the merged index: its bytes and `aStat[]` (index 0 is the `*` row, index
/// `c + 1` column `c`) as (documents, occurrences).
pub type Term = (Vec<u8>, Vec<(i64, i64)>);

/// One term of the merged index with its doclist.
pub type Doclist = (Vec<u8>, Vec<u8>);

fn byte(b: &[u8], at: usize) -> u8 {
    b.get(at).copied().unwrap_or(0)
}

/// `fts3GetVarint32` / `sqlite3Fts3GetVarint32`.
fn get_varint32(b: &[u8], at: usize) -> (i64, usize) {
    let mut a: u32 = 0;
    for k in 0..4 {
        let c = u32::from(byte(b, at + k));
        a |= (c & 0x7f) << (7 * k);
        if c & 0x80 == 0 {
            return (i64::from(a), k + 1);
        }
    }
    a &= 0x0fff_ffff;
    let v = a | ((u32::from(byte(b, at + 4)) & 0x07) << 28);
    (i64::from(v), 5)
}

/// `sqlite3Fts3GetVarintU`.
fn get_varint(b: &[u8], at: usize) -> (u64, usize) {
    let mut v: u64 = 0;
    let mut k = 0;
    loop {
        let c = u64::from(byte(b, at + k));
        let shift = 7 * k;
        if shift <= 63 {
            v = v.wrapping_add((c & 0x7f) << shift);
        }
        k += 1;
        if c & 0x80 == 0 || k == 10 {
            return (v, k);
        }
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// `Fts3SegReader` for a segment read from disk.
struct Seg {
    /// `iIdx`: the segment's age (later segments are newer).
    idx: i64,
    /// `aNode` (with `PAD` zero bytes after `n_node`); None at EOF.
    node: Option<Vec<u8>>,
    n_node: usize,
    cur_block: i64,
    leaf_end_block: i64,
    term: Vec<u8>,
    /// `aDoclist` (offset into `node`) and `nDoclist`.
    doclist: Option<usize>,
    n_doclist: usize,
    /// `pOffsetList`; None when the doclist is finished.
    offset_list: Option<usize>,
    docid: i64,
}

impl Seg {
    fn node(&self) -> &[u8] {
        self.node.as_deref().unwrap_or_default()
    }

    /// `fts3SegReaderNext` (bIncr = 0).
    fn next(&mut self, block: &dyn Fn(i64) -> Result<Vec<u8>, Corrupt>) -> Result<(), Corrupt> {
        let at = match (&self.node, self.doclist) {
            (None, _) => None,
            (Some(_), None) => Some(0),
            (Some(_), Some(d)) => Some(d + self.n_doclist),
        };
        let mut p = match at {
            Some(p) if p < self.n_node => p,
            _ => {
                self.node = None;
                if self.cur_block >= self.leaf_end_block {
                    return Ok(());
                }
                self.cur_block += 1;
                let mut b = block(self.cur_block)?;
                self.n_node = b.len();
                b.extend_from_slice(&[0; PAD]);
                self.node = Some(b);
                0
            }
        };
        let node = self.node();
        let (n_prefix, k) = get_varint32(node, p);
        p += k;
        let (n_suffix, k) = get_varint32(node, p);
        p += k;
        let left = self.n_node as i64 - p as i64;
        if n_suffix <= 0 || left < n_suffix || n_prefix > self.term.len() as i64 {
            return Err(Corrupt);
        }
        let (n_prefix, n_suffix) = (n_prefix as usize, n_suffix as usize);
        let suffix = node.get(p..p + n_suffix).ok_or(Corrupt)?.to_vec();
        p += n_suffix;
        let (n_doclist, k) = get_varint32(node, p);
        p += k;
        let left = self.n_node as i64 - p as i64;
        let last = byte(node, (p + n_doclist as usize).wrapping_sub(1));
        self.term.truncate(n_prefix);
        self.term.extend_from_slice(&suffix);
        self.doclist = Some(p);
        self.n_doclist = n_doclist as usize;
        self.offset_list = None;
        if n_doclist > left || (n_doclist > 0 && last != 0) || n_doclist == 0 {
            return Err(Corrupt);
        }
        Ok(())
    }

    /// `fts3SegReaderFirstDocid`.
    fn first_docid(&mut self) {
        let d = self.doclist.unwrap_or(0);
        let (v, n) = get_varint(self.node(), d);
        self.docid = v as i64;
        self.offset_list = Some(d + n);
    }

    /// `fts3SegReaderNextDocid`: the current position list (start, length), then the next
    /// docid.
    fn next_docid(&mut self) -> (usize, usize) {
        let start = self.offset_list.unwrap_or(0);
        let node = self.node.as_deref().unwrap_or_default();
        let mut p = start;
        let mut c = 0u8;
        loop {
            let b = byte(node, p);
            if b | c == 0 {
                break;
            }
            c = b & 0x80;
            p += 1;
        }
        p += 1;
        let list = (start, p - start - 1);
        let end = self.doclist.unwrap_or(0) + self.n_doclist;
        while p < end && byte(node, p) == 0 {
            p += 1;
        }
        if p >= end {
            self.offset_list = None;
        } else {
            let (d, n) = get_varint(node, p);
            self.offset_list = Some(p + n);
            self.docid = (self.docid as u64).wrapping_add(d) as i64;
        }
        list
    }
}

fn sign(o: Ordering) -> i64 {
    match o {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

/// `fts3SegReaderCmp`.
fn cmp_term(l: &Seg, r: &Seg) -> i64 {
    let mut rc = if l.node.is_some() && r.node.is_some() {
        let n = l.term.len().min(r.term.len());
        let c = sign(l.term.get(..n).cmp(&r.term.get(..n)));
        if c == 0 {
            l.term.len() as i64 - r.term.len() as i64
        } else {
            c
        }
    } else {
        i64::from(l.node.is_none()) - i64::from(r.node.is_none())
    };
    if rc == 0 {
        rc = r.idx - l.idx;
    }
    rc
}

/// `fts3SegReaderDoclistCmp`.
fn cmp_doc(l: &Seg, r: &Seg) -> i64 {
    let rc = i64::from(l.offset_list.is_none()) - i64::from(r.offset_list.is_none());
    if rc != 0 {
        return rc;
    }
    if l.docid == r.docid {
        r.idx - l.idx
    } else if l.docid > r.docid {
        1
    } else {
        -1
    }
}

/// `fts3SegReaderSort`: the first `n_suspect` entries may be out of place.
fn sort(a: &mut [Seg], n_suspect: usize, cmp: fn(&Seg, &Seg) -> i64) {
    let n = a.len();
    if n == 0 {
        return;
    }
    let ns = if n_suspect >= n { n - 1 } else { n_suspect };
    for i in (0..ns).rev() {
        let mut j = i;
        while j + 1 < n {
            let (Some(x), Some(y)) = (a.get(j), a.get(j + 1)) else {
                break;
            };
            if cmp(x, y) < 0 {
                break;
            }
            a.swap(j, j + 1);
            j += 1;
        }
    }
}

/// `fts3auxNextMethod`'s counting of one merged doclist.
fn count(doclist: &[u8]) -> Result<Vec<(i64, i64)>, Corrupt> {
    let mut stat: Vec<(i64, i64)> = vec![(0, 0); 2];
    let mut i = 0;
    let mut state = 0;
    let mut col: usize = 0;
    let mut bad = false;
    while i < doclist.len() {
        let (v, n) = get_varint(doclist, i);
        let v = v as i64;
        i += n;
        if state == 1 {
            if v > 1
                && let Some(s) = stat.get_mut(1)
            {
                s.0 += 1;
            }
            state = 2;
        }
        match state {
            0 => {
                if let Some(s) = stat.get_mut(0) {
                    s.0 += 1;
                }
                state = 1;
                col = 0;
            }
            2 => {
                if v == 0 {
                    state = 0;
                } else if v == 1 {
                    state = 3;
                } else {
                    if let Some(s) = stat.get_mut(col + 1) {
                        s.1 += 1;
                    }
                    if let Some(s) = stat.get_mut(0) {
                        s.1 += 1;
                    }
                }
            }
            _ => {
                let c = v as i32;
                if !(1..=32767).contains(&c) {
                    bad = true;
                    continue;
                }
                col = c as usize;
                if stat.len() < col + 2 {
                    stat.resize(col + 2, (0, 0));
                }
                if let Some(s) = stat.get_mut(col + 1) {
                    s.0 += 1;
                }
                state = 2;
            }
        }
    }
    if bad { Err(Corrupt) } else { Ok(stat) }
}

/// Every term of the index made of `segdirs` (oldest first, as `%_segdir` is read), with its
/// counts; `block` reads one `%_segments` blob (`sqlite3Fts3ReadBlock`).
pub fn scan(
    segdirs: Vec<Segdir>,
    block: &dyn Fn(i64) -> Result<Vec<u8>, Corrupt>,
) -> Result<Vec<Term>, Corrupt> {
    scan_doclists(segdirs, block)?
        .into_iter()
        .map(|(t, dl)| Ok((t, count(&dl)?)))
        .collect()
}

/// Every term of the index with its merged doclist (docid deltas, position lists), as
/// `sqlite3Fts3SegReaderStep` returns them with `FTS3_SEGMENT_REQUIRE_POS |
/// FTS3_SEGMENT_IGNORE_EMPTY | FTS3_SEGMENT_SCAN`.
pub fn scan_doclists(
    segdirs: Vec<Segdir>,
    block: &dyn Fn(i64) -> Result<Vec<u8>, Corrupt>,
) -> Result<Vec<Doclist>, Corrupt> {
    let mut segs: Vec<Seg> = Vec::new();
    for (k, s) in segdirs.into_iter().enumerate() {
        // sqlite3Fts3SegReaderNew(nSegment + 1, ...)
        let mut seg = Seg {
            idx: k as i64 + 1,
            node: None,
            n_node: 0,
            cur_block: 0,
            leaf_end_block: s.leaves_end_block,
            term: Vec::new(),
            doclist: None,
            n_doclist: 0,
            offset_list: None,
            docid: 0,
        };
        if s.start_block == 0 {
            if s.leaves_end_block != 0 {
                return Err(Corrupt);
            }
            let mut b = s.root.unwrap_or_default();
            seg.n_node = b.len();
            b.extend_from_slice(&[0; PAD]);
            seg.node = Some(b);
        } else {
            seg.cur_block = s.start_block - 1;
        }
        segs.push(seg);
    }
    let mut out = Vec::new();
    if segs.is_empty() {
        return Ok(out);
    }
    // fts3SegReaderStart (no term).
    for s in segs.iter_mut() {
        s.next(block)?;
    }
    let n = segs.len();
    sort(&mut segs, n, cmp_term);
    // sqlite3Fts3SegReaderStep.
    let mut n_advance = 0;
    loop {
        for s in segs.iter_mut().take(n_advance) {
            s.next(block)?;
        }
        sort(&mut segs, n_advance, cmp_term);
        let Some(first) = segs.first() else { break };
        if first.node.is_none() {
            break;
        }
        let term = first.term.clone();
        let mut n_merge = 1;
        while segs
            .get(n_merge)
            .is_some_and(|s| s.node.is_some() && s.term == term)
        {
            n_merge += 1;
        }
        let merge = segs.get_mut(..n_merge).ok_or(Corrupt)?;
        for s in merge.iter_mut() {
            s.first_docid();
        }
        sort(merge, n_merge, cmp_doc);
        let mut buf: Vec<u8> = Vec::new();
        let mut prev: i64 = 0;
        while let Some(head) = merge.first_mut()
            && head.offset_list.is_some()
        {
            let docid = head.docid;
            let (ls, ln) = head.next_docid();
            let list = head.node().get(ls..ls + ln).unwrap_or_default().to_vec();
            let mut j = 1;
            while let Some(s) = merge.get_mut(j)
                && s.offset_list.is_some()
                && s.docid == docid
            {
                s.next_docid();
                j += 1;
            }
            if !list.is_empty() {
                if !buf.is_empty() && prev >= docid {
                    return Err(Corrupt);
                }
                put_varint(&mut buf, (docid as u64).wrapping_sub(prev as u64));
                prev = docid;
                buf.extend_from_slice(&list);
                buf.push(0);
            }
            sort(merge, j, cmp_doc);
        }
        if !buf.is_empty() {
            out.push((term, buf));
        }
        n_advance = n_merge;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Doc<'a> = (i64, &'a [i64]);

    /// A leaf node holding `terms` (each with a doclist of (docid, positions in column 0)).
    fn leaf(terms: &[(&str, &[Doc])]) -> Vec<u8> {
        let mut b = vec![0u8];
        let mut prev: Vec<u8> = Vec::new();
        for (k, (t, docs)) in terms.iter().enumerate() {
            let t = t.as_bytes();
            let common = prev.iter().zip(t).take_while(|(a, b)| a == b).count();
            if k > 0 {
                put_varint(&mut b, common as u64);
            }
            put_varint(&mut b, (t.len() - common) as u64);
            b.extend_from_slice(t.get(common..).unwrap_or_default());
            let mut dl = Vec::new();
            let mut last = 0;
            for (d, pos) in docs.iter() {
                put_varint(&mut dl, (*d - last) as u64);
                last = *d;
                let mut lp = 0;
                for p in pos.iter() {
                    put_varint(&mut dl, (*p - lp + 2) as u64);
                    lp = *p;
                }
                dl.push(0);
            }
            put_varint(&mut b, dl.len() as u64);
            b.extend_from_slice(&dl);
            prev = t.to_vec();
        }
        b
    }

    #[test]
    fn merges_segments_newest_wins() {
        let old = leaf(&[("a", &[(1, &[0, 3]), (2, &[1])]), ("b", &[(1, &[2])])]);
        // The newer segment deletes doc 2 of "a" (empty position list) and adds "c".
        let new = leaf(&[("a", &[(2, &[])]), ("c", &[(3, &[0])])]);
        let segdirs = vec![
            Segdir {
                start_block: 0,
                leaves_end_block: 0,
                root: Some(old),
            },
            Segdir {
                start_block: 0,
                leaves_end_block: 0,
                root: Some(new),
            },
        ];
        let got = scan(segdirs, &|_| Err(Corrupt));
        assert_eq!(
            got,
            Ok(vec![
                (b"a".to_vec(), vec![(1, 2), (1, 2)]),
                (b"b".to_vec(), vec![(1, 1), (1, 1)]),
                (b"c".to_vec(), vec![(1, 1), (1, 1)]),
            ])
        );
    }

    #[test]
    fn missing_block_is_corrupt() {
        let segdirs = vec![Segdir {
            start_block: 5,
            leaves_end_block: 5,
            root: Some(vec![1, 0]),
        }];
        assert_eq!(scan(segdirs, &|_| Err(Corrupt)), Err(Corrupt));
    }
}
