//! go-runewidth `StringWidth` (both East Asian modes) and `FillRight`, and Go's
//! `fmt.Sprintf("%.1f", x)` (the Percents column), against values the Go probe recorded
//! (`tests/fixtures/generator/rwq_main.go.txt`): 30,000+ generated strings mixing
//! controls, wide, ambiguous, combining, Hangul jamo, emoji (ZWJ, modifiers, flags, tags,
//! keycaps) and random scalar values.

mod common;

use common::*;
use output_md_rs::runewidth::{fill_right, string_width};
use serde_json::Value;

#[test]
fn string_width_matches_go() {
    let v: Value = serde_json::from_slice(&read("runewidth.json")).expect("json");
    let mut n = 0;
    let mut bad = Vec::new();
    for w in v.as_array().expect("array") {
        let s = w["s"].as_str().expect("s");
        let got = (
            string_width(s, false) as u64,
            string_width(s, true) as u64,
            fill_right(s, 9, true),
        );
        let want = (
            w["w"].as_u64().expect("w"),
            w["wea"].as_u64().expect("wea"),
            w["fill"].as_str().expect("fill").to_string(),
        );
        if got != want {
            bad.push(format!("{s:?}: {got:?} vs Go {want:?}"));
        }
        n += 1;
    }
    for b in bad.iter().take(30) {
        eprintln!("MISMATCH {b}");
    }
    assert!(bad.is_empty(), "{} mismatches of {n}", bad.len());
    assert!(n > 30_000);
}

#[test]
fn percents_format_matches_go() {
    let v: Value = serde_json::from_slice(&read("floats.json")).expect("json");
    let mut n = 0;
    for f in v.as_array().expect("array") {
        let x = f64::from_bits(f["bits"].as_u64().expect("bits"));
        assert_eq!(format!("{x:.1}"), f["s"].as_str().expect("s"), "{x:e}");
        n += 1;
    }
    assert!(n > 6_000);
}
