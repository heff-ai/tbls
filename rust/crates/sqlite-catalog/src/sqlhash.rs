//! The iteration order of SQLite's `Hash` (hash.c of 3.54.1): `strHash`, buckets created
//! once five or more elements exist (`count*3` buckets, at most 64), and `insertElement`
//! putting a new element before the first element of its bucket (or at the head). Used for
//! the orders SQLite lists hash contents in: `PRAGMA module_list` and the tables of
//! `PRAGMA foreign_key_check`.

fn str_hash(s: &str) -> u32 {
    let mut h: u32 = 0;
    for &c in s.as_bytes() {
        h = h.wrapping_add(u32::from(c & 0xdf));
        h = h.wrapping_mul(0x9e37_79b1);
    }
    h
}

/// The order in which SQLite iterates a hash table filled with `keys` in this order (keys
/// already present, compared case-insensitively, keep their place).
pub fn order<'a>(keys: &[&'a str]) -> Vec<&'a str> {
    let mut list: Vec<&'a str> = Vec::new();
    // (count, chain head) per bucket.
    let mut ht: Vec<(u32, Option<&'a str>)> = Vec::new();
    fn insert<'a>(
        list: &mut Vec<&'a str>,
        bucket: Option<&mut (u32, Option<&'a str>)>,
        k: &'a str,
    ) {
        let mut head = None;
        if let Some(b) = bucket {
            head = if b.0 > 0 { b.1 } else { None };
            b.0 += 1;
            b.1 = Some(k);
        }
        let at = head
            .and_then(|h| list.iter().position(|x| *x == h))
            .unwrap_or(0);
        list.insert(at, k);
    }
    for &k in keys {
        if list.iter().any(|x| x.eq_ignore_ascii_case(k)) {
            continue;
        }
        let count = list.len() + 1;
        if count >= 5 && count > 2 * ht.len() {
            let mut ns = count * 3;
            if ns * 16 > 1024 {
                ns = 1024 / 16;
            }
            if ns != ht.len() {
                ht = vec![(0, None); ns];
                let old = std::mem::take(&mut list);
                for e in old {
                    let b = (str_hash(e) as usize) % ns;
                    insert(&mut list, ht.get_mut(b), e);
                }
            }
        }
        let n = ht.len();
        let b = if n > 0 {
            Some((str_hash(k) as usize) % n)
        } else {
            None
        };
        insert(&mut list, b.and_then(|b| ht.get_mut(b)), k);
    }
    list
}

#[cfg(test)]
mod tests {
    #[test]
    fn module_list_of_the_go_build() {
        // Observed with the Go build: `SELECT group_concat(name) FROM pragma_module_list`.
        let keys = [
            "fts4aux",
            "fts3",
            "fts4",
            "fts3tokenize",
            "fts5",
            "fts5vocab",
            "rtree",
            "rtree_i32",
            "pragma_module_list",
        ];
        assert_eq!(
            super::order(&keys).join(","),
            "pragma_module_list,rtree_i32,fts5vocab,fts4aux,fts3,fts5,fts4,rtree,fts3tokenize"
        );
    }
}
