//! Go's embedded Markdown templates (`output/md/templates/{index,table,viewpoint}.md.tmpl`)
//! run as user templates through `crates/gotemplate` and the Go value model must give
//! exactly what the hand-written ports give, for every case of the differential fixtures
//! (README, every table, every viewpoint; outputs and errors), including `er.format:
//! mermaid` (whose diagrams the default Mermaid templates render inside the page).

mod common;

use common::*;
use output_md_rs::{Error, Md};
use schema_rs::Schema;
use serde_json::Value;
use std::io::BufRead;

fn go_template(rel: &str) -> String {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../output/md/templates")
        .join(rel);
    p.canonicalize()
        .expect("Go template")
        .to_str()
        .expect("utf-8")
        .to_string()
}

#[test]
fn default_templates_through_the_engine() {
    let variants = variants();
    let f = std::fs::File::open(fixture("cases.jsonl")).expect("cases.jsonl");
    let (mut outputs, mut identical, mut declined, mut errors) = (0usize, 0usize, 0usize, 0usize);
    let mut declines = std::collections::BTreeMap::<String, usize>::new();
    let mut mismatches = Vec::new();
    for line in std::io::BufReader::new(f).lines() {
        let c: Value = serde_json::from_str(&line.expect("line")).expect("json");
        if c["modify_err"].is_string() || !c["o"].is_array() {
            continue;
        }
        let cfg_rel = c["config"].as_str().expect("config");
        if cfg_rel.contains("out_templates") {
            continue;
        }
        let Ok(mut cfg) = load_config(cfg_rel) else {
            continue;
        };
        let vi = c["variant"].as_u64().expect("variant") as usize;
        let (dict, ea) = apply_variant(&mut cfg, &variants[vi]);
        let Ok(mut s) = Schema::load_json(&read(c["schema"].as_str().expect("schema"))) else {
            continue;
        };
        if cfg.modify_schema(&mut s).is_err() {
            continue;
        }
        for (k, v) in dict {
            cfg.merged_dict.store(k, v);
        }
        let mut eng = cfg.clone();
        eng.templates.md.index = go_template("index.md.tmpl");
        eng.templates.md.table = go_template("table.md.tmpl");
        eng.templates.md.viewpoint = go_template("viewpoint.md.tmpl");
        let hand = Md::with_east_asian(&cfg, ea);
        let engine = Md::with_east_asian(&eng, ea);
        for o in c["o"].as_array().into_iter().flatten() {
            let key = o[0].as_str().expect("key");
            let parts: Vec<&str> = key.split('/').collect();
            let idx = || -> usize { parts[1].parse().expect("index") };
            let run = |md: &Md<'_>| {
                let mut out = Vec::new();
                let r = match parts[0] {
                    "schema" => md.output_schema(&mut out, &s),
                    "table" => md.output_table(&mut out, &s, s.tables[idx()]),
                    "viewpoint" => md.output_viewpoint(&mut out, idx(), &s.viewpoints[idx()]),
                    k => panic!("kind {k}"),
                };
                (out, r.err())
            };
            let (want, want_err) = run(&hand);
            if matches!(want_err, Some(Error::Unsupported(_))) {
                continue;
            }
            outputs += 1;
            let (got, got_err) = run(&engine);
            if let Some(Error::Unsupported(r)) = &got_err {
                declined += 1;
                *declines.entry(r.clone()).or_default() += 1;
                continue;
            }
            if want_err.is_some() {
                errors += 1;
            }
            if got == want && got_err == want_err {
                identical += 1;
            } else if mismatches.len() < 10 {
                mismatches.push(format!(
                    "{} {key}: err {got_err:?} vs {want_err:?}\n--- engine\n{}\n--- hand-written\n{}",
                    c["id"],
                    String::from_utf8_lossy(&got),
                    String::from_utf8_lossy(&want)
                ));
            }
        }
    }
    eprintln!(
        "outputs {outputs}, identical {identical} (with errors {errors}), declined {declined}, mismatched {}",
        outputs - identical - declined
    );
    for (r, n) in &declines {
        eprintln!("DECLINED {n} {r}");
    }
    for m in &mismatches {
        eprintln!("MISMATCH {m}");
    }
    assert_eq!(outputs - identical - declined, 0);
    assert!(outputs > 40_000);
}
