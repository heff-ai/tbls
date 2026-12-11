//! Byte-exact port of `github.com/IGLOU-EU/go-wildcard/v2` v2.1.1 `Match`
//! (see `rust/research/github.com-IGLOU-EU-go-wildcard-v2.md`).
//!
//! `*` matches zero or more bytes, `.` exactly one byte, `?` zero or one byte with the
//! library's limited backtracking (`Match("?a", "a") == false`). Byte-wise, case-sensitive,
//! no escaping. Do not replace with a regex or a glob crate.

/// Port of `wildcard.Match(pattern, s)`.
pub fn go_wildcard_match(pattern: &str, s: &str) -> bool {
    if pattern.is_empty() {
        return s.is_empty();
    }
    if pattern == "*" || s == pattern {
        return true;
    }
    // Go's bytes (text that is not UTF-8 carried as escapes, see `crate::gostr`).
    let (p, s) = (crate::gostr::go_bytes(pattern), crate::gostr::go_bytes(s));
    let (p, s): (&[u8], &[u8]) = (&p, &s);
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
    use super::go_wildcard_match as m;

    #[test]
    fn research_table() {
        let rows: &[(&str, &str, bool)] = &[
            ("public.users", "publicXusers", true),
            ("user?", "user", true),
            ("user?", "users", true),
            ("?a", "a", false),
            ("a?a", "aa", false),
            ("??a", "a", false),
            ("??a", "ba", false),
            ("?ab", "aab", true),
            ("?a", "aa", true),
            ("*", "a/b", true),
            ("a/*", "a/b/c", true),
            ("\\*", "\\*", true),
            ("\\*", "*", false),
            ("[ab]", "[ab]", true),
            ("[ab]", "a", false),
            ("{a,b}", "{a,b}", true),
            ("..", "é", true),
            (".", "é", false),
            ("?", "é", false),
            ("USERS", "users", false),
            ("", "", true),
            ("", "a", false),
            ("*", "", true),
            ("?", "", true),
            ("??", "", true),
            (".", "", false),
        ];
        for (p, s, want) in rows {
            assert_eq!(m(p, s), *want, "Match({p:?}, {s:?})");
        }
    }
}
