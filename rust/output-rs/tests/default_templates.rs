//! Go's embedded default templates (`output/{dot,plantuml,mermaid}/templates/*.tmpl`)
//! run as user templates through `crates/gotemplate` and the Go value model must give
//! exactly what the hand-written ports of the same templates give, for every schema,
//! config and option variant of the differential fixtures (outputs and error texts).

mod common;

use common::*;
use output_rs::Error;
use schema_rs::Schema;
use serde_json::Value;
use std::io::BufRead;

fn go_template(rel: &str) -> String {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../output")
        .join(rel);
    p.canonicalize()
        .expect("Go template")
        .to_str()
        .expect("utf-8")
        .to_string()
}

#[test]
fn default_templates_through_the_engine() {
    let f = std::fs::File::open(fixture("cases.jsonl")).expect("cases.jsonl");
    let (mut outputs, mut identical, mut declined, mut errors) = (0usize, 0usize, 0usize, 0usize);
    let mut mismatches = Vec::new();
    let mut declines = std::collections::BTreeMap::<String, usize>::new();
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
        apply_variant(&mut cfg, &c["variant"]);
        let Ok(mut s) = Schema::load_json(&read(c["schema"].as_str().expect("schema"))) else {
            continue;
        };
        if cfg.modify_schema(&mut s).is_err() {
            continue;
        }
        let mut eng = cfg.clone();
        eng.templates.dot.schema = go_template("dot/templates/schema.dot.tmpl");
        eng.templates.dot.table = go_template("dot/templates/table.dot.tmpl");
        eng.templates.puml.schema = go_template("plantuml/templates/schema.puml.tmpl");
        eng.templates.puml.table = go_template("plantuml/templates/table.puml.tmpl");
        eng.templates.mermaid.schema = go_template("mermaid/templates/schema.mermaid.tmpl");
        eng.templates.mermaid.table = go_template("mermaid/templates/table.mermaid.tmpl");
        for o in c["o"].as_array().into_iter().flatten() {
            let key = o[0].as_str().expect("key");
            outputs += 1;
            let want = render_key(&cfg, &s, key);
            let got = render_key(&eng, &s, key);
            if let Some(Error::Unsupported(r)) = &got.err {
                declined += 1;
                *declines.entry(r.clone()).or_default() += 1;
                continue;
            }
            if want.err.is_some() {
                errors += 1;
            }
            if got.out == want.out && got.err == want.err {
                identical += 1;
            } else if mismatches.len() < 20 {
                mismatches.push(format!(
                    "{} {key}: err {:?} vs {:?}\n--- engine\n{}\n--- hand-written\n{}",
                    c["id"],
                    got.err,
                    want.err,
                    String::from_utf8_lossy(&got.out),
                    String::from_utf8_lossy(&want.out)
                ));
            }
        }
    }
    eprintln!(
        "outputs {outputs}, identical {identical} (with template errors {errors}), declined {declined}, mismatched {}",
        outputs - identical - declined
    );
    for (r, n) in &declines {
        eprintln!("DECLINED {n} {r}");
    }
    for m in &mismatches {
        eprintln!("MISMATCH {m}");
    }
    assert_eq!(outputs - identical - declined, 0);
    assert!(outputs > 70_000 && errors > 0);
}
