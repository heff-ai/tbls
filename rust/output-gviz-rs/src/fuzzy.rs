//! Port of `github.com/sahilm/fuzzy` v0.1.0 `Find` (the matcher `k1LoW/ffff` uses to pick
//! a system font by keyword), including Go's `sort.Stable` with the package's
//! `Less` (`a.Score >= b.Score`, which is not a strict order: equal scores come out in an
//! order that depends on the insertion sort and merge steps of `sort.Stable`).

const FIRST_CHAR_MATCH_BONUS: i64 = 10;
const MATCH_FOLLOWING_SEPARATOR_BONUS: i64 = 20;
const CAMEL_CASE_MATCH_BONUS: i64 = 20;
const ADJACENT_MATCH_BONUS: i64 = 5;
const UNMATCHED_LEADING_CHAR_PENALTY: i64 = -5;
const MAX_UNMATCHED_LEADING_CHAR_PENALTY: i64 = -15;

const SEPARATORS: [char; 6] = ['/', '-', '_', ' ', '.', '\\'];

/// One match: the index of the string in `data` and its score.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub index: usize,
    pub score: i64,
}

/// Go `utf8.DecodeRuneInString`: the rune at the start of `s` and its byte length
/// (`(0, 0)` for an empty string). A `&str` is valid UTF-8, so no `RuneError` case.
fn decode(s: &str) -> (char, usize) {
    match s.chars().next() {
        Some(c) => (c, c.len_utf8()),
        None => ('\0', 0),
    }
}

/// Go `unicode.SimpleFold`-based `equalFold` of the package, approximated with Rust's case
/// mappings for non-ASCII runes (same result for every rune with a one-to-one case pair).
fn equal_fold(tr: char, sr: char) -> bool {
    if tr == sr {
        return true;
    }
    let (tr, sr) = if tr < sr { (sr, tr) } else { (tr, sr) };
    if (tr as u32) < 0x80 {
        return sr.is_ascii_uppercase() && (tr as u32) == (sr as u32) + 32;
    }
    let single = |mut it: std::iter::Peekable<std::vec::IntoIter<char>>| -> Option<char> {
        let c = it.next()?;
        if it.peek().is_some() { None } else { Some(c) }
    };
    let lower = |c: char| single(c.to_lowercase().collect::<Vec<_>>().into_iter().peekable());
    let upper = |c: char| single(c.to_uppercase().collect::<Vec<_>>().into_iter().peekable());
    lower(tr).is_some_and(|l| Some(l) == lower(sr))
        || upper(tr).is_some_and(|u| Some(u) == upper(sr))
}

fn is_separator(c: char) -> bool {
    SEPARATORS.contains(&c)
}

/// Go `unicode.IsLower` / `IsUpper` (category Ll / Lu), approximated with Rust's
/// `is_lowercase` / `is_uppercase` for non-ASCII.
fn is_lower(c: char) -> bool {
    c != '\0' && c.is_lowercase()
}

fn is_upper(c: char) -> bool {
    c.is_uppercase()
}

/// Go `fuzzy.Find(pattern, data)`: the matching strings, best first.
pub fn find(pattern: &str, data: &[String]) -> Vec<Match> {
    if pattern.is_empty() {
        return Vec::new();
    }
    let runes: Vec<char> = pattern.chars().collect();
    let mut matches: Vec<Match> = Vec::new();
    for (i, s) in data.iter().enumerate() {
        let mut matched: Vec<usize> = Vec::new();
        let mut total: i64 = 0;
        let mut pattern_index = 0usize;
        let mut best_score: i64 = -1;
        let mut matched_index: i64 = -1;
        let mut curr_adjacent_match_bonus: i64 = 0;
        let mut last = '\0';
        let mut last_index = 0usize;
        let (mut nextc, mut next_size) = decode(s);
        let bytes = s.len();
        let mut j = 0usize;
        while j < bytes {
            let (candidate, candidate_size) = (nextc, next_size);
            let Some(&want) = runes.get(pattern_index) else {
                // Go indexes past the pattern and panics; the loop cannot get here because
                // the last rune is only committed at the end of the string.
                break;
            };
            if equal_fold(candidate, want) {
                let mut score: i64 = 0;
                if j == 0 {
                    score += FIRST_CHAR_MATCH_BONUS;
                }
                if is_lower(last) && is_upper(candidate) {
                    score += CAMEL_CASE_MATCH_BONUS;
                }
                if j != 0 && is_separator(last) {
                    score += MATCH_FOLLOWING_SEPARATOR_BONUS;
                }
                if let Some(&last_match) = matched.last() {
                    let bonus = if last_match == last_index {
                        curr_adjacent_match_bonus * 2 + ADJACENT_MATCH_BONUS
                    } else {
                        0
                    };
                    score += bonus;
                    curr_adjacent_match_bonus += bonus;
                }
                if score > best_score {
                    best_score = score;
                    matched_index = j as i64;
                }
            }
            let nextp = runes.get(pattern_index + 1).copied().unwrap_or('\0');
            if j + candidate_size < bytes {
                let (c, n) = decode(&s[j + candidate_size..]);
                nextc = c;
                next_size = n;
            } else {
                nextc = '\0';
                next_size = 0;
            }
            if (equal_fold(nextp, nextc) || nextc == '\0') && matched_index > -1 {
                if matched.is_empty() {
                    let penalty = matched_index * UNMATCHED_LEADING_CHAR_PENALTY;
                    best_score += penalty.max(MAX_UNMATCHED_LEADING_CHAR_PENALTY);
                }
                total += best_score;
                matched.push(matched_index as usize);
                best_score = -1;
                pattern_index += 1;
            }
            last_index = j;
            last = candidate;
            if candidate_size == 0 {
                break;
            }
            j += candidate_size;
        }
        total += matched.len() as i64 - bytes as i64;
        if matched.len() == runes.len() {
            matches.push(Match {
                index: i,
                score: total,
            });
        }
    }
    stable_sort(&mut matches);
    matches
}

/// `Matches.Less`: `a[i].Score >= a[j].Score`.
fn less(a: &[Match], i: usize, j: usize) -> bool {
    a[i].score >= a[j].score
}

/// Go `sort.Stable` (go1.21+ `stable` in `zsortinterface.go`).
fn stable_sort(data: &mut [Match]) {
    let n = data.len();
    let mut block_size = 20usize;
    let (mut a, mut b) = (0usize, block_size);
    while b <= n {
        insertion_sort(data, a, b);
        a = b;
        b += block_size;
    }
    insertion_sort(data, a, n);
    while block_size < n {
        a = 0;
        b = 2 * block_size;
        while b <= n {
            sym_merge(data, a, a + block_size, b);
            a = b;
            b += 2 * block_size;
        }
        let m = a + block_size;
        if m < n {
            sym_merge(data, a, m, n);
        }
        block_size *= 2;
    }
}

fn insertion_sort(data: &mut [Match], a: usize, b: usize) {
    for i in a + 1..b {
        let mut j = i;
        while j > a && less(data, j, j - 1) {
            data.swap(j, j - 1);
            j -= 1;
        }
    }
}

fn sym_merge(data: &mut [Match], a: usize, m: usize, b: usize) {
    if m - a == 1 {
        let (mut i, mut j) = (m, b);
        while i < j {
            let h = (i + j) / 2;
            if less(data, h, a) {
                i = h + 1;
            } else {
                j = h;
            }
        }
        for k in a..i - 1 {
            data.swap(k, k + 1);
        }
        return;
    }
    if b - m == 1 {
        let (mut i, mut j) = (a, m);
        while i < j {
            let h = (i + j) / 2;
            if !less(data, m, h) {
                i = h + 1;
            } else {
                j = h;
            }
        }
        let mut k = m;
        while k > i {
            data.swap(k, k - 1);
            k -= 1;
        }
        return;
    }
    let mid = (a + b) / 2;
    let n = mid + m;
    let (mut start, mut r) = if m > mid { (n - b, mid) } else { (a, m) };
    let p = n - 1;
    while start < r {
        let c = (start + r) / 2;
        if !less(data, p - c, c) {
            start = c + 1;
        } else {
            r = c;
        }
    }
    let end = n - start;
    if start < m && m < end {
        rotate(data, start, m, end);
    }
    if a < start && start < mid {
        sym_merge(data, a, start, mid);
    }
    if mid < end && end < b {
        sym_merge(data, mid, end, b);
    }
}

fn swap_range(data: &mut [Match], a: usize, b: usize, n: usize) {
    for i in 0..n {
        data.swap(a + i, b + i);
    }
}

fn rotate(data: &mut [Match], a: usize, m: usize, b: usize) {
    let mut i = m - a;
    let mut j = b - m;
    while i != j {
        if i > j {
            swap_range(data, m - i, m, j);
            i -= j;
        } else {
            swap_range(data, m - i, m + j - i, i);
            j -= i;
        }
    }
    swap_range(data, m - i, m, i);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn finds_in_order() {
        let data = strs(&[
            "mplus-1p-light.ttf",
            "Arial Bold",
            "NotoSansCJK-Regular.ttc",
        ]);
        let m = find("mplus", &data);
        assert_eq!(m.first().map(|m| m.index), Some(0));
        assert!(find("zzz", &data).is_empty());
        assert!(find("", &data).is_empty());
    }

    #[test]
    fn equal_scores_follow_go_stable_with_ge_less() {
        // Less is `>=`, so insertion sort reverses runs of equal scores.
        let mut v: Vec<Match> = (0..5).map(|i| Match { index: i, score: 1 }).collect();
        stable_sort(&mut v);
        let order: Vec<usize> = v.iter().map(|m| m.index).collect();
        assert_eq!(order, vec![4, 3, 2, 1, 0]);
    }
}
