//! `norm.NFKC.Bytes` of golang.org/x/text v0.44.0 (unicode/norm: `Form.Bytes`, `quickSpan`,
//! `decomposeSegment`, `appendQuick`, the `reorderBuffer` and `streamSafe`), the
//! normalization excl's sheet-name key uses.
//!
//! The algorithm is Go's, step by step, because its output is not plain NFKC: Go inserts
//! U+034F (CGJ) where its segment-wise stream-safe count passes 30 non-starters, and where
//! that happens depends on how Go splits the text between its quick-span and reorder-buffer
//! passes. The per-rune properties Go reads from its Unicode 17.0.0 tables are derived from
//! `unicode-normalization` (newer tables), with every rune Go leaves unassigned treated as
//! Go treats it (inert); `tests/fold.rs` checks them rune by rune against a dump of Go's
//! (`tests/fixtures/go_nfkc_props.tsv`, `go_nfkc_pairs.tsv`) and the output against Go's for
//! thousands of names.
//!
//! The input is text: bytes that are not UTF-8 reach Go's `norm` as inert one-byte runes,
//! and the caller passes them as U+FFFD (also inert), which is what `strings.ToLower` makes
//! of them afterwards.

use unicode_normalization::IsNormalized;
use unicode_normalization::char::{canonical_combining_class, compose, decompose_compatible};

/// `maxNonStarters`.
const MAX_NON_STARTERS: u8 = 30;
/// `GraphemeJoiner`.
const CGJ: char = '\u{34F}';

const HANGUL_BASE: u32 = 0xAC00;
const HANGUL_END: u32 = HANGUL_BASE + 19 * 21 * 28;
const JAMO_L_BASE: u32 = 0x1100;
const JAMO_L_END: u32 = 0x1113;
const JAMO_V_BASE: u32 = 0x1161;
const JAMO_V_END: u32 = 0x1176;
const JAMO_T_BASE: u32 = 0x11A7;
const JAMO_T_END: u32 = 0x11C3;
const JAMO_T_COUNT: u32 = 28;
const JAMO_V_COUNT: u32 = 21;
const JAMO_VT_COUNT: u32 = 21 * 28;

/// Go's `Properties` of a rune in the NFKC tables, with real combining classes (Go stores
/// an order-preserving index of them).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Props {
    /// Leading combining class (of the decomposition's first rune if it has one).
    pub ccc: u8,
    /// Trailing combining class.
    pub tccc: u8,
    /// Leading non-starters (combining class not 0, or combines backward).
    pub n_lead: u8,
    /// Quick-check flags as Go packs them, without "combines forward" (unused by `Bytes`):
    /// 0x10 NFKC_QC No, 0x18 Maybe, 0x04 has a decomposition, 0x03 trailing non-starters.
    pub flags: u8,
}

impl Props {
    fn is_yes_c(self) -> bool {
        self.flags & 0x10 == 0
    }

    fn combines_backward(self) -> bool {
        self.flags & 0x08 != 0
    }

    fn has_decomposition(self) -> bool {
        self.flags & 0x04 != 0
    }

    fn n_trail(self) -> u8 {
        self.flags & 0x03
    }

    fn boundary_before(self) -> bool {
        self.ccc == 0 && !self.combines_backward()
    }
}

fn is_hangul(c: char) -> bool {
    (HANGUL_BASE..HANGUL_END).contains(&u32::from(c))
}

/// NFKC_QC of a rune Go assigns.
fn quick_check(c: char) -> IsNormalized {
    unicode_normalization::is_nfkc_quick(std::iter::once(c))
}

/// Whether a rune without a decomposition counts as a non-starter: combining class not 0,
/// or it combines backward (`maketables` `computeNonStarterCounts`).
fn non_starter(c: char) -> bool {
    !crate::fold::go_unassigned(c)
        && (canonical_combining_class(c) != 0 || quick_check(c) == IsNormalized::Maybe)
}

/// The full compatibility decomposition Go stores for `c`, or `None`.
pub fn decomposition(c: char) -> Option<Vec<char>> {
    if crate::fold::go_unassigned(c) || is_hangul(c) {
        return None;
    }
    let mut d = Vec::new();
    decompose_compatible(c, |r| d.push(r));
    if d.len() == 1 && d[0] == c {
        None
    } else {
        Some(d)
    }
}

/// Go's NFKC `Properties` of `c` (`compInfo` of its trie value).
pub fn props(c: char) -> Props {
    if crate::fold::go_unassigned(c) {
        return Props::default();
    }
    if is_hangul(c) {
        // Decomposed algorithmically; one or two trailing jamo count as non-starters.
        let t = if (u32::from(c) - HANGUL_BASE).is_multiple_of(JAMO_T_COUNT) {
            1
        } else {
            2
        };
        return Props {
            flags: 0x04 | t,
            ..Props::default()
        };
    }
    let qc = match quick_check(c) {
        IsNormalized::Yes => 0,
        IsNormalized::No => 0x10,
        IsNormalized::Maybe => 0x18,
    };
    match decomposition(c) {
        None => {
            let ccc = canonical_combining_class(c);
            let ns = u8::from(ccc != 0 || qc == 0x18);
            Props {
                ccc,
                tccc: ccc,
                n_lead: ns,
                flags: qc | ns,
            }
        }
        Some(d) => {
            let count = |it: &mut dyn Iterator<Item = &char>| {
                u8::try_from(it.take_while(|&&r| non_starter(r)).count()).unwrap_or(u8::MAX)
            };
            let n_lead = count(&mut d.iter());
            let n_trail = count(&mut d.iter().rev());
            Props {
                ccc: d.first().map_or(0, |&r| canonical_combining_class(r)),
                tccc: d.last().map_or(0, |&r| canonical_combining_class(r)),
                n_lead,
                flags: qc | 0x04 | (n_trail & 0x03),
            }
        }
    }
}

/// Go's `combine`: the primary composite of `a` and `b` (Hangul is composed separately).
pub fn combine(a: char, b: char) -> Option<char> {
    let (ua, ub) = (u32::from(a), u32::from(b));
    if (JAMO_L_BASE..JAMO_L_END).contains(&ua) && (JAMO_V_BASE..JAMO_V_END).contains(&ub) {
        return None;
    }
    if is_hangul(a) && ub > JAMO_T_BASE && ub < JAMO_T_END {
        return None;
    }
    if crate::fold::go_unassigned(a) || crate::fold::go_unassigned(b) {
        return None;
    }
    compose(a, b).filter(|&c| !crate::fold::go_unassigned(c))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ss {
    Success,
    Starter,
    Overflow,
}

/// `streamSafe.next`.
fn ss_next(ss: &mut u8, p: Props) -> Ss {
    let n = p.n_lead;
    *ss = ss.saturating_add(n);
    if *ss > MAX_NON_STARTERS {
        *ss = 0;
        return Ss::Overflow;
    }
    if n == 0 {
        *ss = p.n_trail();
        return Ss::Starter;
    }
    Ss::Success
}

struct ReorderBuffer<'a> {
    src: &'a [char],
    runes: Vec<(char, Props)>,
    ss: u8,
    out: Vec<char>,
}

impl ReorderBuffer<'_> {
    /// `insertOrdered`.
    fn insert_ordered(&mut self, r: char, info: Props) {
        let mut n = self.runes.len();
        if info.ccc > 0 {
            while n > 0 && self.runes[n - 1].1.ccc > info.ccc {
                n -= 1;
            }
        }
        self.runes.insert(n, (r, info));
    }

    /// `insertFlush` (it never fails here: the buffer grows).
    fn insert_flush(&mut self, i: usize, info: Props) {
        let r = self.src[i];
        if is_hangul(r) {
            self.decompose_hangul(r);
            return;
        }
        if info.has_decomposition()
            && let Some(d) = decomposition(r)
        {
            self.insert_decomposed(&d);
            return;
        }
        self.insert_ordered(r, info);
    }

    /// `insertDecomposed`: a new segment start inside the decomposition flushes first.
    fn insert_decomposed(&mut self, d: &[char]) {
        for &r in d {
            let info = props(r);
            if info.boundary_before() && !self.runes.is_empty() {
                self.do_flush();
            }
            self.insert_ordered(r, info);
        }
    }

    /// `insertCGJ`.
    fn insert_cgj(&mut self) {
        self.insert_ordered(CGJ, Props::default());
    }

    /// `decomposeHangul`: the jamo are appended with empty properties.
    fn decompose_hangul(&mut self, r: char) {
        let mut x = u32::from(r) - HANGUL_BASE;
        let t = x % JAMO_T_COUNT;
        x /= JAMO_T_COUNT;
        self.append_rune(JAMO_L_BASE + x / JAMO_V_COUNT);
        self.append_rune(JAMO_V_BASE + x % JAMO_V_COUNT);
        if t != 0 {
            self.append_rune(JAMO_T_BASE + t);
        }
    }

    fn append_rune(&mut self, r: u32) {
        self.runes
            .push((char::from_u32(r).unwrap_or('\u{FFFD}'), Props::default()));
    }

    /// `assignRune`: the rune at `pos` is replaced and its properties cleared.
    fn assign_rune(&mut self, pos: usize, r: char) {
        self.runes[pos] = (r, Props::default());
    }

    /// `doFlush` with `appendFlush`.
    fn do_flush(&mut self) {
        self.compose();
        self.out.extend(self.runes.drain(..).map(|(r, _)| r));
    }

    /// `compose` (UAX #15 X5 with Corrigendum #5).
    fn compose(&mut self) {
        let bn = self.runes.len();
        if bn == 0 {
            return;
        }
        let mut k = 1;
        let mut s = 0;
        for i in 1..bn {
            if u32::from(self.runes[i].0) >> 8 == 0x11 {
                // isJamoVT: redo from here in Hangul mode.
                self.combine_hangul(s, i, k);
                return;
            }
            let ii = self.runes[i].1;
            let ccc_b = self.runes[k - 1].1.ccc;
            let ccc_c = ii.ccc;
            let mut blocked = false;
            if ccc_b == 0 {
                s = k - 1;
            } else {
                blocked = s != k - 1 && ccc_b >= ccc_c;
            }
            if ii.combines_backward()
                && !blocked
                && let Some(c) = combine(self.runes[s].0, self.runes[i].0)
            {
                self.assign_rune(s, c);
                continue;
            }
            self.runes[k] = self.runes[i];
            k += 1;
        }
        self.runes.truncate(k);
    }

    /// `combineHangul`.
    fn combine_hangul(&mut self, mut s: usize, mut i: usize, mut k: usize) {
        let bn = self.runes.len();
        while i < bn {
            let ccc_b = self.runes[k - 1].1.ccc;
            let ccc_c = self.runes[i].1.ccc;
            if ccc_b == 0 {
                s = k - 1;
            }
            if s != k - 1 && ccc_b >= ccc_c {
                self.runes[k] = self.runes[i];
                k += 1;
            } else {
                let l = u32::from(self.runes[s].0);
                let v = u32::from(self.runes[i].0);
                if (JAMO_L_BASE..JAMO_L_END).contains(&l) && (JAMO_V_BASE..JAMO_V_END).contains(&v)
                {
                    let lv = HANGUL_BASE
                        + (l - JAMO_L_BASE) * JAMO_VT_COUNT
                        + (v - JAMO_V_BASE) * JAMO_T_COUNT;
                    self.assign_rune(s, char::from_u32(lv).unwrap_or('\u{FFFD}'));
                } else if (HANGUL_BASE..HANGUL_END).contains(&l)
                    && v > JAMO_T_BASE
                    && v < JAMO_T_END
                    && (l - HANGUL_BASE).is_multiple_of(JAMO_T_COUNT)
                {
                    let lvt = l + v - JAMO_T_BASE;
                    self.assign_rune(s, char::from_u32(lvt).unwrap_or('\u{FFFD}'));
                } else {
                    let combined = if self.runes[i].1.combines_backward() {
                        combine(self.runes[s].0, self.runes[i].0)
                    } else {
                        None
                    };
                    if let Some(c) = combined {
                        self.assign_rune(s, c);
                    } else {
                        self.runes[k] = self.runes[i];
                        k += 1;
                    }
                }
            }
            i += 1;
        }
        self.runes.truncate(k);
    }

    /// `decomposeSegment` (at EOF).
    fn decompose_segment(&mut self, mut sp: usize) -> usize {
        let mut info = props(self.src[sp]);
        match ss_next(&mut self.ss, info) {
            Ss::Starter if !self.runes.is_empty() => {
                self.do_flush();
                return sp;
            }
            Ss::Overflow => {
                self.insert_cgj();
                self.do_flush();
                return sp;
            }
            _ => {}
        }
        self.insert_flush(sp, info);
        loop {
            sp += 1;
            if sp >= self.src.len() {
                break;
            }
            info = props(self.src[sp]);
            match ss_next(&mut self.ss, info) {
                Ss::Starter => break,
                Ss::Overflow => {
                    self.insert_cgj();
                    break;
                }
                Ss::Success => {}
            }
            self.insert_flush(sp, info);
        }
        self.do_flush();
        sp
    }

    /// `appendQuick`.
    fn append_quick(&mut self, i: usize) -> usize {
        if i == self.src.len() {
            return i;
        }
        let (end, _) = quick_span(self.src, i);
        self.out.extend_from_slice(&self.src[i..end]);
        end
    }
}

/// `formInfo.quickSpan` for NFKC at EOF: how much of `src[i..]` is already normalized.
fn quick_span(src: &[char], mut i: usize) -> (usize, bool) {
    let n = src.len();
    let mut last_cc = 0u8;
    let mut ss = 0u8;
    let mut last_seg_start = i;
    while i < n {
        if src[i].is_ascii() {
            while i < n && src[i].is_ascii() {
                i += 1;
            }
            last_seg_start = i - 1;
            last_cc = 0;
            ss = 0;
            continue;
        }
        let info = props(src[i]);
        match ss_next(&mut ss, info) {
            Ss::Starter => last_seg_start = i,
            Ss::Overflow => return (last_seg_start, false),
            Ss::Success => {
                if last_cc > info.ccc {
                    return (last_seg_start, false);
                }
            }
        }
        if !info.is_yes_c() {
            break;
        }
        last_cc = info.ccc;
        i += 1;
    }
    if i == n {
        (n, true)
    } else {
        (last_seg_start, false)
    }
}

/// `norm.NFKC.String(s)`.
pub fn nfkc(s: &str) -> String {
    let src: Vec<char> = s.chars().collect();
    let (n, ok) = quick_span(&src, 0);
    if ok {
        return s.to_string();
    }
    let mut rb = ReorderBuffer {
        src: &src,
        runes: Vec::with_capacity(32),
        ss: 0,
        out: src[..n].to_vec(),
    };
    let mut p = n;
    while p < src.len() {
        p = rb.decompose_segment(p);
        p = rb.append_quick(p);
    }
    rb.out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        assert_eq!(nfkc("abc"), "abc");
        assert_eq!(nfkc("e\u{301}"), "\u{e9}");
        assert_eq!(nfkc("\u{FB01}"), "fi");
        assert_eq!(nfkc("\u{1100}\u{1161}\u{11A8}"), "\u{AC01}");
        assert_eq!(nfkc("\u{3200}"), "(\u{1100})");
        // 31 non-starters: CGJ after the 30th.
        let mut s = String::from("a");
        s.extend(std::iter::repeat_n('\u{301}', 31));
        let out = nfkc(&s);
        assert_eq!(out.chars().filter(|&c| c == CGJ).count(), 1);
    }
}
