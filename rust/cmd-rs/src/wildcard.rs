//! `github.com/IGLOU-EU/go-wildcard/v2` `Match` over Go strings' bytes, for `tbls ls` patterns
//! that are not UTF-8 (an escaped run). The same algorithm as `schema_rs::go_wildcard_match`
//! (which takes `&str`); the test checks the two agree.

/// `wildcard.Match(pattern, s)` of Go strings (bytes).
pub fn match_bytes(p: &[u8], s: &[u8]) -> bool {
    if p.is_empty() {
        return s.is_empty();
    }
    if p == b"*" || s == p {
        return true;
    }
    // isize: `checkPattern` may move the string index below zero (never read again).
    let plen = p.len() as isize;
    let slen = s.len() as isize;
    let (mut pi, mut si, mut last_star, mut last_q): (isize, isize, isize, isize) = (0, 0, 0, 0);
    let mut q_byte: u8 = 0;
    let mut star: isize = -1;
    let mut q: isize = -1;
    let at = |b: &[u8], i: isize| -> u8 { b.get(i as usize).copied().unwrap_or(0) };
    loop {
        if si >= slen {
            break;
        }
        if pi >= plen {
            if star != -1 {
                pi = star + 1;
                last_star += 1;
                si = last_star;
                continue;
            }
            return false;
        }
        match at(p, pi) {
            b'.' => {}
            b'?' => {
                q = pi;
                last_q = si;
                q_byte = at(s, si);
            }
            b'*' => {
                star = pi;
                last_star = si;
                pi += 1;
                continue;
            }
            c => {
                if c != at(s, si) {
                    if q != -1 {
                        pi = q + 1;
                        si = last_q;
                        q = -1;
                        continue;
                    }
                    if star != -1 {
                        pi = star + 1;
                        last_star += 1;
                        si = last_star;
                        continue;
                    }
                    return false;
                }
                if q != -1 && q_byte != at(s, si) {
                    q = -1;
                }
            }
        }
        pi += 1;
        si += 1;
    }
    while pi < plen {
        match at(p, pi) {
            b'*' => pi += 1,
            b'?' => {
                if si >= slen {
                    si -= 1;
                }
                pi += 1;
            }
            _ => break,
        }
    }
    pi == plen
}

#[cfg(test)]
mod tests {
    #[test]
    fn agrees_with_schema_rs() {
        let words = [
            "", "*", "?", ".", "a", "é", "?a", "a?a", "*a", "a*b", "..", "user?", "u*s.",
        ];
        for p in words {
            for s in words {
                assert_eq!(
                    super::match_bytes(p.as_bytes(), s.as_bytes()),
                    schema_rs::go_wildcard_match(p, s),
                    "{p:?} {s:?}"
                );
            }
        }
        // A byte that is not UTF-8 matches the same byte inside a UTF-8 name.
        assert!(super::match_bytes(b".\xa9", "\u{e9}".as_bytes()));
        assert!(!super::match_bytes(b"\xff", "\u{e9}".as_bytes()));
    }
}
