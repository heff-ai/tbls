//! Differential test against the Go `output/md` package: every case of
//! `tests/fixtures/cases.jsonl` (schema JSON x testdata config x option variant, generated
//! by the probe in `tests/fixtures/generator/gen_main.go.txt`) is replayed through
//! config-rs (`Load` + `ModifySchema`) and this crate; each Markdown output (README,
//! every table, every viewpoint) must have the SHA-256 and length Go recorded, with the
//! same error.
//!
//! `OUTPUT_MD_RS_DUMP=<dir>` writes the Rust output of every mismatch there, for diffing
//! against the probe's `full` mode (`go run ./gen full`).

mod common;

use common::*;
use output_md_rs::{Error, Md};
use schema_rs::Schema;
use serde_json::Value;
use std::io::BufRead;

#[derive(Default)]
struct Tally {
    cases: usize,
    modify_cases: usize,
    outputs: usize,
    go_panics: usize,
    upstream_unsupported: usize,
    unsupported: Vec<String>,
    mismatches: Vec<String>,
}

#[test]
fn outputs_match_go() {
    let variants = variants();
    let f = std::fs::File::open(fixture("cases.jsonl")).expect("cases.jsonl");
    let dump = std::env::var("OUTPUT_MD_RS_DUMP").ok();
    let mut t = Tally::default();
    for line in std::io::BufReader::new(f).lines() {
        let line = line.expect("line");
        let c: Value = serde_json::from_str(&line).expect("json");
        t.cases += 1;
        let id = c["id"].as_str().unwrap_or_default().to_string();
        let modify_err = c["modify_err"].as_str();
        if modify_err.is_some_and(|e| e.starts_with("PANIC")) {
            t.go_panics += 1;
            continue;
        }
        let mut cfg = match load_config(c["config"].as_str().expect("config")) {
            Ok(cfg) => cfg,
            Err(Error::Unsupported(_)) => {
                t.upstream_unsupported += 1;
                continue;
            }
            Err(Error::Go(e)) => {
                if modify_err.and_then(|m| m.strip_prefix("load: ")) != Some(e.as_str()) {
                    t.mismatches
                        .push(format!("{id}: load error {e:?} vs {modify_err:?}"));
                }
                continue;
            }
        };
        let vi = c["variant"].as_u64().expect("variant") as usize;
        let (dict, ea) = apply_variant(&mut cfg, &variants[vi]);
        let mut s = match Schema::load_json(&read(c["schema"].as_str().expect("schema"))) {
            Ok(s) => s,
            Err(Error::Unsupported(_)) => {
                t.upstream_unsupported += 1;
                continue;
            }
            Err(Error::Go(e)) => {
                if modify_err.and_then(|m| m.strip_prefix("analyze: ")) != Some(e.as_str()) {
                    t.mismatches
                        .push(format!("{id}: load_json {e} vs {modify_err:?}"));
                }
                continue;
            }
        };
        match (cfg.modify_schema(&mut s), modify_err) {
            (Ok(()), None) => {}
            (Err(Error::Go(e)), Some(want)) if e == want => {
                t.modify_cases += 1;
                continue;
            }
            (Err(Error::Unsupported(_)), _) => {
                t.upstream_unsupported += 1;
                continue;
            }
            (got, want) => {
                t.mismatches
                    .push(format!("{id}: modify_schema {got:?} vs Go {want:?}"));
                continue;
            }
        }
        for (k, v) in dict {
            cfg.merged_dict.store(k, v);
        }
        // The Go probe ran in testdata/ (user templates are read relative to it).
        let md = Md::with_east_asian(&cfg, ea).with_cwd(Some(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata"),
        ));
        for o in c["o"].as_array().into_iter().flatten() {
            t.outputs += 1;
            let key = o[0].as_str().expect("key");
            let parts: Vec<&str> = key.split('/').collect();
            let idx = || -> usize { parts[1].parse().expect("index") };
            let mut out = Vec::new();
            let res = match parts[0] {
                "schema" => md.output_schema(&mut out, &s),
                "table" => md.output_table(&mut out, &s, s.tables[idx()]),
                "viewpoint" => md.output_viewpoint(&mut out, idx(), &s.viewpoints[idx()]),
                k => panic!("kind {k}"),
            };
            let want_err = o[3].as_str();
            let got_err = match &res {
                Err(Error::Unsupported(r)) => {
                    if want_err.is_some_and(|e| e.starts_with("PANIC")) {
                        continue;
                    }
                    t.unsupported.push(format!("{id} {key}: {r}"));
                    continue;
                }
                Err(Error::Go(e)) => Some(e.as_str()),
                Ok(()) => None,
            };
            let sha = &sha256_hex(&out)[..16];
            let len = out.len() as u64;
            if Some(sha) != o[1].as_str() || Some(len) != o[2].as_u64() || got_err != want_err {
                t.mismatches.push(format!(
                    "{id} {key}: len {len} vs {}, err {got_err:?} vs {want_err:?}",
                    o[2]
                ));
                if let Some(d) = &dump {
                    let dir = std::path::Path::new(d).join(id.replace('/', "_").replace('|', "__"));
                    let _ = std::fs::create_dir_all(&dir);
                    let _ = std::fs::write(dir.join(key.replace('/', "_")), &out);
                }
            }
        }
    }
    eprintln!(
        "cases {} (Go ModifySchema errors reproduced {}, Go panics {}, upstream unsupported {}), outputs {}, unsupported {}, mismatches {}",
        t.cases,
        t.modify_cases,
        t.go_panics,
        t.upstream_unsupported,
        t.outputs,
        t.unsupported.len(),
        t.mismatches.len()
    );
    for u in t
        .unsupported
        .iter()
        .filter(|u| !u.contains("custom "))
        .take(20)
    {
        eprintln!("UNSUPPORTED {u}");
    }
    for m in t.mismatches.iter().take(40) {
        eprintln!("MISMATCH {m}");
    }
    assert!(t.mismatches.is_empty(), "{} mismatches", t.mismatches.len());
    // The only outputs this crate declines are those of user templates.
    assert!(
        t.unsupported.iter().all(|u| u.contains("custom ")),
        "unexpected Unsupported"
    );
    assert!(t.outputs > 50_000);
}
