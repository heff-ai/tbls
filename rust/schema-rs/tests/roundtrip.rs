//! Primary proof: Go `json.NewDecoder(..).Decode(&schema.Schema{})` + `Repair` + the
//! `output/json` encoder (indented and inline) against `Schema::load_json` +
//! `Schema::to_json_output`, byte for byte, plus the pointer graph after `Repair`
//! (column relations, referenced tables, viewpoint schemas).

mod common;
use common::*;
use schema_rs::*;
use serde_json::Value;
use std::fs;

#[test]
fn roundtrip_fixtures_match_go() {
    let dir = fixtures().join("roundtrip");
    let unsupported: Vec<String> = fs::read_to_string(dir.join("unsupported.txt"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let mut names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let n = e.unwrap().file_name().into_string().unwrap();
            n.strip_suffix(".input.json").map(str::to_string)
        })
        .collect();
    names.sort();
    let (mut checks, mut mismatches, mut unsup) = (0, Vec::new(), 0);
    for name in &names {
        let input = fs::read(dir.join(format!("{name}.input.json"))).unwrap();
        let meta: Value =
            serde_json::from_slice(&fs::read(dir.join(format!("{name}.meta.json"))).unwrap())
                .unwrap();
        let got = Schema::load_json(&input);
        checks += 1;
        if unsupported.contains(name) {
            unsup += 1;
            if !matches!(got, Err(Error::Unsupported(_))) {
                mismatches.push(format!("{name}: expected Unsupported, got {got:?}"));
            }
            continue;
        }
        let want_err = meta["decode_err"].as_str().or(meta["repair_err"].as_str());
        match (want_err, got) {
            (Some(w), Err(Error::Go(g))) if w == g => {}
            (Some(w), other) => mismatches.push(format!("{name}: go error {w:?}, rust {other:?}")),
            (None, Err(e)) => mismatches.push(format!("{name}: go ok, rust error {e:?}")),
            (None, Ok(s)) => {
                for (suffix, inline) in [("indent", false), ("compact", true)] {
                    checks += 1;
                    let want = fs::read(dir.join(format!("{name}.{suffix}.golden"))).unwrap();
                    let got = s.to_json_output(inline);
                    if got != want {
                        mismatches.push(format!("{name}.{suffix}: {}", first_diff(&got, &want)));
                    }
                }
                checks += 1;
                if dump(&s) != meta["graph"] {
                    mismatches.push(format!("{name}: graph differs"));
                }
                let vps: Vec<Value> = s
                    .viewpoints
                    .iter()
                    .map(|v| v.schema.as_deref().map_or(Value::Null, dump))
                    .collect();
                checks += 1;
                if Value::Array(vps) != meta["viewpoint_schemas"] {
                    mismatches.push(format!("{name}: viewpoint schemas differ"));
                }
            }
        }
    }
    eprintln!(
        "roundtrip: {} inputs, {checks} checks, {} mismatches, {unsup} expected Unsupported",
        names.len(),
        mismatches.len()
    );
    assert!(mismatches.is_empty(), "{:#?}", mismatches);
    assert!(names.len() >= 100);
}
