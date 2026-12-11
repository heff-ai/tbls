//! Port of `github.com/pmezard/go-difflib` (v1.0.1-0.20181226105442-5d4384ee4fb2): the
//! `SequenceMatcher` (autojunk on, no junk function), `SplitLines` and the unified diff
//! writer, as `tbls diff` uses them (`GetUnifiedDiffString` with `Context: 3`).
//!
//! Lines are byte strings: Go strings may hold any bytes (a document file on disk need not
//! be UTF-8), and difflib compares them byte for byte.

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Match {
    a: usize,
    b: usize,
    size: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpCode {
    tag: u8,
    i1: usize,
    i2: usize,
    j1: usize,
    j2: usize,
}

struct SequenceMatcher<'a> {
    a: &'a [&'a [u8]],
    b: &'a [&'a [u8]],
    b2j: HashMap<&'a [u8], Vec<usize>>,
}

impl<'a> SequenceMatcher<'a> {
    /// Go `NewMatcher(a, b)` (`autoJunk: true`, `IsJunk: nil`).
    fn new(a: &'a [&'a [u8]], b: &'a [&'a [u8]]) -> Self {
        let mut b2j: HashMap<&'a [u8], Vec<usize>> = HashMap::new();
        for (i, s) in b.iter().enumerate() {
            b2j.entry(*s).or_default().push(i);
        }
        // bJunk is always empty (no IsJunk). Popular elements are removed when n >= 200.
        let n = b.len();
        if n >= 200 {
            let ntest = n / 100 + 1;
            let popular: Vec<&[u8]> = b2j
                .iter()
                .filter(|(_, idx)| idx.len() > ntest)
                .map(|(s, _)| *s)
                .collect();
            for s in popular {
                b2j.remove(s);
            }
        }
        SequenceMatcher { a, b, b2j }
    }

    fn find_longest_match(&self, alo: usize, ahi: usize, blo: usize, bhi: usize) -> Match {
        let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0usize);
        let mut j2len: HashMap<usize, usize> = HashMap::new();
        for i in alo..ahi {
            let mut newj2len: HashMap<usize, usize> = HashMap::new();
            if let Some(idx) = self.b2j.get(self.a[i]) {
                for &j in idx {
                    if j < blo {
                        continue;
                    }
                    if j >= bhi {
                        break;
                    }
                    let prev = if j == 0 {
                        0
                    } else {
                        j2len.get(&(j - 1)).copied().unwrap_or(0)
                    };
                    let k = prev + 1;
                    newj2len.insert(j, k);
                    if k > bestsize {
                        besti = i + 1 - k;
                        bestj = j + 1 - k;
                        bestsize = k;
                    }
                }
            }
            j2len = newj2len;
        }
        // isBJunk is always false: only the non-junk extensions can apply.
        while besti > alo && bestj > blo && self.a[besti - 1] == self.b[bestj - 1] {
            besti -= 1;
            bestj -= 1;
            bestsize += 1;
        }
        while besti + bestsize < ahi
            && bestj + bestsize < bhi
            && self.a[besti + bestsize] == self.b[bestj + bestsize]
        {
            bestsize += 1;
        }
        Match {
            a: besti,
            b: bestj,
            size: bestsize,
        }
    }

    fn matching_blocks(&self) -> Vec<Match> {
        let mut matched = Vec::new();
        // Go recurses (left part, match, right part); an explicit stack keeps that order.
        enum Job {
            Range(usize, usize, usize, usize),
            Emit(Match),
        }
        let mut stack = vec![Job::Range(0, self.a.len(), 0, self.b.len())];
        while let Some(job) = stack.pop() {
            match job {
                Job::Emit(m) => matched.push(m),
                Job::Range(alo, ahi, blo, bhi) => {
                    let m = self.find_longest_match(alo, ahi, blo, bhi);
                    let (i, j, k) = (m.a, m.b, m.size);
                    if k > 0 {
                        // pushed in reverse order of execution
                        if i + k < ahi && j + k < bhi {
                            stack.push(Job::Range(i + k, ahi, j + k, bhi));
                        }
                        stack.push(Job::Emit(m));
                        if alo < i && blo < j {
                            stack.push(Job::Range(alo, i, blo, j));
                        }
                    }
                }
            }
        }
        let mut non_adjacent = Vec::new();
        let (mut i1, mut j1, mut k1) = (0, 0, 0);
        for m in matched {
            if i1 + k1 == m.a && j1 + k1 == m.b {
                k1 += m.size;
            } else {
                if k1 > 0 {
                    non_adjacent.push(Match {
                        a: i1,
                        b: j1,
                        size: k1,
                    });
                }
                (i1, j1, k1) = (m.a, m.b, m.size);
            }
        }
        if k1 > 0 {
            non_adjacent.push(Match {
                a: i1,
                b: j1,
                size: k1,
            });
        }
        non_adjacent.push(Match {
            a: self.a.len(),
            b: self.b.len(),
            size: 0,
        });
        non_adjacent
    }

    fn op_codes(&self) -> Vec<OpCode> {
        let (mut i, mut j) = (0, 0);
        let mut codes = Vec::new();
        for m in self.matching_blocks() {
            let (ai, bj, size) = (m.a, m.b, m.size);
            let tag = if i < ai && j < bj {
                b'r'
            } else if i < ai {
                b'd'
            } else if j < bj {
                b'i'
            } else {
                0
            };
            if tag > 0 {
                codes.push(OpCode {
                    tag,
                    i1: i,
                    i2: ai,
                    j1: j,
                    j2: bj,
                });
            }
            (i, j) = (ai + size, bj + size);
            if size > 0 {
                codes.push(OpCode {
                    tag: b'e',
                    i1: ai,
                    i2: i,
                    j1: bj,
                    j2: j,
                });
            }
        }
        codes
    }

    fn grouped_op_codes(&self, n: usize) -> Vec<Vec<OpCode>> {
        let mut codes = self.op_codes();
        if codes.is_empty() {
            codes = vec![OpCode {
                tag: b'e',
                i1: 0,
                i2: 1,
                j1: 0,
                j2: 1,
            }];
        }
        if let Some(c) = codes.first_mut()
            && c.tag == b'e'
        {
            c.i1 = c.i1.max(c.i2.saturating_sub(n));
            c.j1 = c.j1.max(c.j2.saturating_sub(n));
        }
        if let Some(c) = codes.last_mut()
            && c.tag == b'e'
        {
            c.i2 = c.i2.min(c.i1 + n);
            c.j2 = c.j2.min(c.j1 + n);
        }
        let nn = n + n;
        let mut groups = Vec::new();
        let mut group: Vec<OpCode> = Vec::new();
        for c in codes {
            let (mut i1, i2, mut j1, j2) = (c.i1, c.i2, c.j1, c.j2);
            if c.tag == b'e' && i2 - i1 > nn {
                group.push(OpCode {
                    tag: c.tag,
                    i1,
                    i2: i2.min(i1 + n),
                    j1,
                    j2: j2.min(j1 + n),
                });
                groups.push(std::mem::take(&mut group));
                i1 = i1.max(i2.saturating_sub(n));
                j1 = j1.max(j2.saturating_sub(n));
            }
            group.push(OpCode {
                tag: c.tag,
                i1,
                i2,
                j1,
                j2,
            });
        }
        if !group.is_empty() && !(group.len() == 1 && group[0].tag == b'e') {
            groups.push(group);
        }
        groups
    }
}

/// Go `difflib.SplitLines`: split after each `\n`, then add `\n` to the last piece.
pub fn split_lines(s: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut start = 0;
    for (i, &b) in s.iter().enumerate() {
        if b == b'\n' {
            lines.push(s[start..=i].to_vec());
            start = i + 1;
        }
    }
    let mut last = s[start..].to_vec();
    last.push(b'\n');
    lines.push(last);
    lines
}

/// Go `formatRangeUnified`.
fn format_range_unified(start: usize, stop: usize) -> String {
    let beginning = start + 1;
    let length = stop - start;
    if length == 1 {
        return beginning.to_string();
    }
    let beginning = if length == 0 { start } else { beginning };
    format!("{beginning},{length}")
}

/// Go `difflib.GetUnifiedDiffString(UnifiedDiff{A, B, FromFile, ToFile, Context})` with
/// `A = SplitLines(a)` and `B = SplitLines(b)`.
pub fn unified_diff(a: &[u8], b: &[u8], from_file: &str, to_file: &str, context: usize) -> Vec<u8> {
    unified_diff_bytes(a, b, from_file.as_bytes(), to_file.as_bytes(), context)
}

/// [`unified_diff`] with labels that are Go strings of any bytes.
pub fn unified_diff_bytes(
    a: &[u8],
    b: &[u8],
    from_file: &[u8],
    to_file: &[u8],
    context: usize,
) -> Vec<u8> {
    let a_lines = split_lines(a);
    let b_lines = split_lines(b);
    let a_refs: Vec<&[u8]> = a_lines.iter().map(Vec::as_slice).collect();
    let b_refs: Vec<&[u8]> = b_lines.iter().map(Vec::as_slice).collect();
    let m = SequenceMatcher::new(&a_refs, &b_refs);
    let mut out: Vec<u8> = Vec::new();
    let mut started = false;
    for g in m.grouped_op_codes(context) {
        if !started {
            started = true;
            if !from_file.is_empty() || !to_file.is_empty() {
                out.extend_from_slice(b"--- ");
                out.extend_from_slice(from_file);
                out.extend_from_slice(b"\n+++ ");
                out.extend_from_slice(to_file);
                out.push(b'\n');
            }
        }
        let (Some(first), Some(last)) = (g.first(), g.last()) else {
            continue;
        };
        let range1 = format_range_unified(first.i1, last.i2);
        let range2 = format_range_unified(first.j1, last.j2);
        out.extend_from_slice(format!("@@ -{range1} +{range2} @@\n").as_bytes());
        for c in &g {
            if c.tag == b'e' {
                for line in &a_refs[c.i1..c.i2] {
                    out.push(b' ');
                    out.extend_from_slice(line);
                }
                continue;
            }
            if c.tag == b'r' || c.tag == b'd' {
                for line in &a_refs[c.i1..c.i2] {
                    out.push(b'-');
                    out.extend_from_slice(line);
                }
            }
            if c.tag == b'r' || c.tag == b'i' {
                for line in &b_refs[c.j1..c.j2] {
                    out.push(b'+');
                    out.extend_from_slice(line);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split() {
        assert_eq!(split_lines(b""), vec![b"\n".to_vec()]);
        assert_eq!(
            split_lines(b"a\nb\n"),
            vec![b"a\n".to_vec(), b"b\n".to_vec(), b"\n".to_vec()]
        );
    }

    #[test]
    fn simple_diff() {
        let d = unified_diff(b"a\nb\nc\n", b"a\nx\nc\n", "f", "t", 3);
        assert_eq!(
            String::from_utf8(d).unwrap(),
            "--- f\n+++ t\n@@ -1,4 +1,4 @@\n a\n-b\n+x\n c\n \n"
        );
        assert!(unified_diff(b"a\n", b"a\n", "f", "t", 3).is_empty());
    }
}
