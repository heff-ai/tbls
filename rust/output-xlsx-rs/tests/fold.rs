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
    // OUTPUT_XLSX_FOLD_STRINGS: a larger corpus written the same way (generator/README).
    let path = std::env::var("OUTPUT_XLSX_FOLD_STRINGS").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/go_fold_strings.jsonl"
        )
        .to_string()
    });
    let text = std::fs::read_to_string(&path).expect("go_fold_strings.jsonl");
    let mut n = 0;
    let mut bad = Vec::new();
    for line in text.lines() {
        let v: (String, String) = serde_json::from_str(line).expect("line");
        n += 1;
        if fold::key(&v.0) != v.1 {
            bad.push(format!(
                "{:?}: go {:?}, rust {:?}",
                v.0,
                v.1,
                fold::key(&v.0)
            ));
        }
    }
    assert!(n > 3_000, "{n}");
    assert!(
        bad.is_empty(),
        "{} of {n} differ:\n{}",
        bad.len(),
        bad.join("\n")
    );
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

fn hex_runes(s: &str) -> Vec<char> {
    s.split(' ')
        .map(|h| char::from_u32(u32::from_str_radix(h, 16).expect("hex")).expect("char"))
        .collect()
}

/// Go's NFKC `Properties` (flags without "combines forward", lead/trail combining class,
/// leading non-starters, decomposition) for every rune that has any, Hangul syllables
/// apart (`fold props`): the port derives the same from its own tables.
#[test]
fn nfkc_properties_match_go() {
    use output_xlsx_rs::gonorm;
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/go_nfkc_props.tsv"
    );
    let text = std::fs::read_to_string(path).expect("go_nfkc_props.tsv");
    let mut go: HashMap<u32, (gonorm::Props, Option<Vec<char>>)> = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let cp = u32::from_str_radix(f[0], 16).expect("hex");
        let p = gonorm::Props {
            flags: u8::from_str_radix(f[1], 16).expect("flags"),
            ccc: f[2].parse().expect("ccc"),
            tccc: f[3].parse().expect("tccc"),
            n_lead: f[4].parse().expect("nlead"),
        };
        let d = (f[5] != "-").then(|| hex_runes(f[5]));
        go.insert(cp, (p, d));
    }
    assert!(go.len() > 6_000);
    let mut differ = Vec::new();
    for cp in 0..=0x10FFFFu32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        if (0xAC00..=0xD7A3).contains(&cp) {
            let t = u8::from((cp - 0xAC00) % 28 != 0);
            assert_eq!(gonorm::props(c).flags, 0x05 + t, "{cp:04X}");
            continue;
        }
        let (want, want_d) = go.get(&cp).cloned().unwrap_or_default();
        let (got, got_d) = (gonorm::props(c), gonorm::decomposition(c));
        if got != want || got_d != want_d {
            differ.push(format!(
                "{cp:04X}: go {want:?} {want_d:?}, rust {got:?} {got_d:?}"
            ));
        }
    }
    assert!(
        differ.is_empty(),
        "{} differ:\n{}",
        differ.len(),
        differ
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Go's composition map (`fold pairs`) equals the pairs the port composes.
#[test]
fn composition_pairs_match_go() {
    use output_xlsx_rs::gonorm;
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/go_nfkc_pairs.tsv"
    );
    let text = std::fs::read_to_string(path).expect("go_nfkc_pairs.tsv");
    let mut go = std::collections::BTreeSet::new();
    for line in text.lines() {
        let r = hex_runes(&line.replace('\t', " "));
        assert_eq!(gonorm::combine(r[0], r[1]), Some(r[2]), "{line}");
        go.insert((r[0], r[1]));
    }
    // No pair beyond Go's: the second rune of a pair combines backward (NFKC_QC Maybe).
    let seconds: Vec<char> = (0..=0x10FFFFu32)
        .filter_map(char::from_u32)
        .filter(|&c| gonorm::props(c).flags & 0x08 != 0)
        .collect();
    let mut extra = Vec::new();
    for a in (0..=0x10FFFFu32).filter_map(char::from_u32) {
        if fold::go_unassigned(a) {
            continue;
        }
        for &b in &seconds {
            if gonorm::combine(a, b).is_some() && !go.contains(&(a, b)) {
                extra.push(format!("{:04X}+{:04X}", u32::from(a), u32::from(b)));
            }
        }
    }
    assert!(extra.is_empty(), "pairs Go lacks: {}", extra.join(" "));
}
