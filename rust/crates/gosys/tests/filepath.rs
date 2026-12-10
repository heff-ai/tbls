//! Go 1.27.3's path/filepath (Unix: the real package; Windows: a build-tag-free copy of its
//! sources) against `gosys::filepath`, over `tests/golden/filepath.jsonl` (Go's test-table
//! literals and random paths) or, when `GOSYS_FILEPATH_CORPUS` names one, a larger corpus
//! from `probes/filepath_probe.sh`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use gosys::filepath::{Rules, Unix, Windows};
use serde_json::{Value, json};

fn answer(r: Rules, op: &str, input: &[String]) -> Value {
    let one = input[0].as_str();
    match op {
        "clean" => json!(r.clean(one)),
        "split" => {
            let (d, f) = r.split(one);
            json!([d, f])
        }
        "dir" => json!(r.dir(one)),
        "base" => json!(r.base(one)),
        "ext" => json!(r.ext(one)),
        "isabs" => json!(r.is_abs(one)),
        "volume" => json!(r.volume_name(one)),
        "splitlist" => json!(r.split_list(one)),
        "join" => {
            let v: Vec<&str> = input.iter().map(String::as_str).collect();
            json!(r.join(&v))
        }
        other => panic!("unknown op {other}"),
    }
}

#[test]
fn filepath_matches_go() {
    let path = std::env::var("GOSYS_FILEPATH_CORPUS").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/filepath.jsonl").into()
    });
    let text = std::fs::read_to_string(&path).expect("corpus");
    let (mut n, mut bad) = (0usize, Vec::new());
    for line in text.lines() {
        let v: Value = serde_json::from_str(line).expect("json");
        let op = v["op"].as_str().unwrap();
        let input: Vec<String> = v["in"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect();
        for (rules, key) in [(Unix, "unix"), (Windows, "win")] {
            n += 1;
            let got = answer(rules, op, &input);
            // Go encodes `null` for an empty SplitList result.
            let want = match &v[key] {
                Value::Null => json!([]),
                w => w.clone(),
            };
            if got != want {
                bad.push(format!("{key} {op} {input:?}: rust {got} go {want}"));
            }
        }
    }
    eprintln!("{n} filepath answers compared, {} mismatches", bad.len());
    assert!(
        bad.is_empty(),
        "{}",
        bad.iter().take(30).cloned().collect::<Vec<_>>().join("\n")
    );
}
