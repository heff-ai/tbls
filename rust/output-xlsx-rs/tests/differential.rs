//! Replays the Go workbooks recorded by the probe (see tests/fixtures/README.md):
//! `tbls out -t xlsx` (`OutputSchema`) and `OutputTable` over real and synthetic schemas
//! and configs. Every part must equal Go's after numbering the relationship ids (random in
//! Go too), and every zip record field but sizes and offsets must equal Go's; otherwise the
//! Rust answer must be `Unsupported`.

mod common;

use common::{CaseResult, Tally, fixtures_dir, run_case};
use std::collections::BTreeMap;

#[test]
fn differential_against_go() {
    let dir = fixtures_dir();
    let cases = common::read_jsonl(&dir.join("cases.jsonl"));
    let expected = common::read_jsonl(&dir.join("expected.jsonl"));
    assert_eq!(cases.len(), expected.len());
    let mut tally = Tally::default();
    let mut mismatches: Vec<String> = Vec::new();
    let mut unsupported: BTreeMap<String, usize> = BTreeMap::new();
    for (c, e) in cases.iter().zip(expected.iter()) {
        assert_eq!(c["id"], e["id"]);
        match run_case(&dir, c, e, &mut tally) {
            CaseResult::Ok => {}
            CaseResult::Mismatch(m) => mismatches.push(m),
            CaseResult::Unsupported(r) => *unsupported.entry(r).or_default() += 1,
        }
    }
    eprintln!("{tally:#?}");
    for (r, n) in &unsupported {
        eprintln!(
            "unsupported x{n}: {}",
            r.chars().take(160).collect::<String>()
        );
    }
    for m in mismatches.iter().take(10) {
        eprintln!("MISMATCH {}", m.chars().take(3000).collect::<String>());
    }
    assert!(mismatches.is_empty(), "{} mismatches", mismatches.len());
    if std::env::var("OUTPUT_XLSX_FIXTURES").is_err() {
        assert!(tally.workbooks > 7_000, "too few comparisons: {tally:?}");
    }
}
