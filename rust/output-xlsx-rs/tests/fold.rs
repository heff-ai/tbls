//! excl's sheet-name key (`strings.ToLower(NFKC(name))`) against dumps from Go
//! (golang.org/x/text v0.44.0, `tests/fixtures/generator/fold_main.go.txt`):
//! `go_fold.tsv` holds every scalar value whose key is not itself or whose combining class
//! is not 0; `go_fold_strings.jsonl` holds `[name, Go's key]` for 3,220 names mixing
//! combining marks, Hangul, composing starters, characters Go leaves unassigned and runs of
//! more than 30 non-starters.

use output_xlsx_rs::fold;
use std::collections::HashMap;

#[test]
fn sheet_name_key_matches_go() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/go_fold.tsv");
    let text = std::fs::read_to_string(path).expect("go_fold.tsv");
    let mut go: HashMap<u32, (Option<String>, u8)> = HashMap::new();
    for line in text.lines() {
        let mut f = line.split('\t');
        let (Some(c), Some(k), Some(ccc)) = (f.next(), f.next(), f.next()) else {
            panic!("bad line {line:?}");
        };
        let c = u32::from_str_radix(c, 16).expect("hex");
        let k = if k == "=" {
            None
        } else {
            Some(
                k.split(' ')
                    .map(|h| {
                        char::from_u32(u32::from_str_radix(h, 16).expect("hex")).expect("char")
                    })
                    .collect::<String>(),
            )
        };
        go.insert(c, (k, ccc.parse().expect("ccc")));
    }
    let mut differ = Vec::new();
    for cp in 0..=0x10FFFFu32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        let s = c.to_string();
        let (go_key, go_ccc) = match go.get(&cp) {
            Some((k, ccc)) => (k.clone().unwrap_or_else(|| s.clone()), *ccc),
            None => (s.clone(), 0),
        };
        if fold::key(&s) != go_key || fold::go_ccc(c) != go_ccc {
            differ.push(format!("{cp:04X}"));
        }
    }
    assert!(differ.is_empty(), "differ from Go: {}", differ.join(" "));
}

#[test]
fn names_fold_like_go() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/go_fold_strings.jsonl"
    );
    let text = std::fs::read_to_string(path).expect("go_fold_strings.jsonl");
    let mut n = 0;
    let mut bad = Vec::new();
    for line in text.lines() {
        let v: (String, String) = serde_json::from_str(line).expect("line");
        n += 1;
        if fold::key(&v.0) != v.1 {
            bad.push(format!("{:?}: go {:?}, rust {:?}", v.0, v.1, fold::key(&v.0)));
        }
    }
    assert!(n > 3_000, "{n}");
    assert!(bad.is_empty(), "{} of {n} differ:\n{}", bad.len(), bad.join("\n"));
}

/// Characters assigned only after Unicode 17 (Go's tables) are inert for Go: no case
/// mapping, class 0, and nothing composes with them, even where Unicode 18 says otherwise.
#[test]
fn go_unassigned_characters_are_inert() {
    for &(lo, hi) in fold::GO_UNASSIGNED {
        assert!(lo <= hi);
    }
    assert!(
        fold::GO_UNASSIGNED.windows(2).all(|w| w[0].1 < w[1].0),
        "sorted, disjoint"
    );
    assert!(fold::go_unassigned('\u{558}'));
    assert!(fold::go_unassigned('\u{1DFCD}'));
    assert!(!fold::go_unassigned('a'));
    assert!(!fold::go_unassigned('\u{D7A3}'));
    assert_eq!(fold::key("A\u{558}B"), "a\u{558}b");
    assert_eq!(fold::key("e\u{1DFCD}\u{301}"), "e\u{1DFCD}\u{301}");
}
