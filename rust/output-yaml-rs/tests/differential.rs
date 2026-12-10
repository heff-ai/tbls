//! Replays the Go outputs recorded by the probe (see tests/fixtures/README.md):
//! `tbls out -t yaml` (`output_schema`), `OutputTable` and `tbls out -t config`
//! (`output_config`) over real and synthetic schemas, combined with every testdata config.
//! A Rust answer must be byte-identical to Go (output or error text) or `Unsupported`.

mod common;

use common::{CaseResult, Tally, fixtures_dir, run_case};
use std::collections::BTreeMap;

#[test]
fn differential_against_go() {
    let dir = fixtures_dir();
    let cases = common::read_jsonl(&dir.join("cases.jsonl"));
    let expected = common::read_jsonl(&dir.join("expected.jsonl"));
    let blobs = common::read_blobs(&dir.join("blobs.jsonl"));
    assert_eq!(cases.len(), expected.len());
    let mut tally = Tally::default();
    let mut mismatches: Vec<String> = Vec::new();
    let mut unsupported: BTreeMap<String, usize> = BTreeMap::new();
    for (c, e) in cases.iter().zip(expected.iter()) {
        match run_case(&dir, c, e, &blobs, &mut tally) {
            CaseResult::Ok => {}
            CaseResult::Mismatch(m) => mismatches.push(m),
            CaseResult::Unsupported(r) => {
                *unsupported.entry(r).or_default() += 1;
            }
        }
    }
    eprintln!("{tally:#?}");
    for (r, n) in &unsupported {
        eprintln!("unsupported x{n}: {r}");
    }
    for m in mismatches.iter().take(20) {
        eprintln!("MISMATCH {m}");
    }
    assert!(mismatches.is_empty(), "{} mismatches", mismatches.len());
    if std::env::var("OUTPUT_YAML_FIXTURES").is_err() {
        assert!(tally.compared > 20_000, "too few comparisons: {tally:?}");
    }
}
