//! `datasource.AnalyzeJSONStringOrFile` against the probe (`json_expected.jsonl`): JSON
//! strings and files (every `testdata/*.json` and `sample/*/schema.json`, copied under
//! `tests/fixtures/fs/json`), missing files, directories and broken JSON.

mod common;

use common::*;
use datasource_rs::{Error, analyze_json_string_or_file};
use serde_json::json;

#[test]
fn analyze_json_string_or_file_matches_go() {
    std::env::set_current_dir(fs_dir()).expect("chdir");
    let (mut checks, mut mismatches, mut unsupported) = (0, Vec::new(), Vec::new());
    for rec in read_jsonl("json_expected.jsonl") {
        let s = rec["in"].as_str().expect("in");
        checks += 1;
        let got = match analyze_json_string_or_file(s) {
            Ok(sch) => json!({ "in": s, "schema": String::from_utf8_lossy(&sch.marshal_json()) }),
            Err(Error::Go(m)) => json!({ "in": s, "err": m }),
            Err(Error::Unsupported(r)) => {
                unsupported.push(format!("{s:?}: {r}"));
                continue;
            }
        };
        if let Some(d) = diff("json", &rec, &got) {
            mismatches.push(format!("{s:?}: {d}"));
        }
    }
    for m in &mismatches {
        eprintln!("MISMATCH {m}");
    }
    for u in &unsupported {
        eprintln!("UNSUPPORTED {u}");
    }
    eprintln!(
        "json: {checks} checks, {} mismatches, {} unsupported",
        mismatches.len(),
        unsupported.len()
    );
    assert!(mismatches.is_empty());
}
