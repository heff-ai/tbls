//! excl's sheet-name key (`strings.ToLower(NFKC(name))`) against a dump from Go
//! (golang.org/x/text v0.44.0, `tests/fixtures/go_fold.tsv`: every scalar value whose key
//! is not itself or whose combining class is not 0). Every disagreement must be listed in
//! `fold::DISAGREE`, where a sheet name is refused instead of guessed.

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
        let rust_key = fold::key(&s);
        let rust_ccc = unicode_normalization::char::canonical_combining_class(c);
        let (go_key, go_ccc) = match go.get(&cp) {
            Some((k, ccc)) => (k.clone().unwrap_or_else(|| s.clone()), *ccc),
            None => (s.clone(), 0),
        };
        if rust_key != go_key || rust_ccc != go_ccc {
            differ.push(cp);
        }
    }
    let unlisted: Vec<String> = differ
        .iter()
        .filter(|&&cp| !fold::uncertain(&char::from_u32(cp).map(String::from).unwrap_or_default()))
        .map(|cp| format!("{cp:04X}"))
        .collect();
    eprintln!("{} scalar values differ from Go", differ.len());
    assert!(
        unlisted.is_empty(),
        "not in DISAGREE: {}",
        unlisted.join(" ")
    );
    // The list must not grow stale either: every listed range holds a disagreement.
    for &(lo, hi) in fold::DISAGREE {
        assert!(
            differ.iter().any(|&cp| (lo..=hi).contains(&cp)),
            "{lo:04X}..{hi:04X} agrees"
        );
    }
}
