//! The go-difflib port against unified diffs recorded from Go
//! (`tests/fixtures/generator/difflibq_main.go.txt`): 600 generated text pairs, a third of
//! them 150-450 lines long with frequent lines (SequenceMatcher's autojunk path), with and
//! without file names, including empty sides.

mod common;

use common::*;
use output_md_rs::difflib::unified_diff;
use serde_json::Value;

#[test]
fn unified_diffs_match_go() {
    let v: Value = serde_json::from_slice(&read("difflib.json")).expect("json");
    let mut n = 0;
    let mut non_empty = 0;
    for c in v.as_array().expect("array") {
        let s = |k: &str| c[k].as_str().expect(k).to_string();
        let d = unified_diff(
            s("A").as_bytes(),
            s("B").as_bytes(),
            &s("From"),
            &s("To"),
            3,
        );
        assert_eq!(
            (&sha256_hex(&d)[..16], d.len() as u64),
            (
                c["sha"].as_str().expect("sha"),
                c["len"].as_u64().expect("len")
            ),
            "case {n}"
        );
        if !d.is_empty() {
            non_empty += 1;
        }
        n += 1;
    }
    assert_eq!(n, 600);
    assert!(non_empty > 400);
}
