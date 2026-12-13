//! Differential corpus of user templates over tbls' template data: random templates
//! (generator: `tests/fixtures/generator/usertmpl_*.go.txt`) rendered by Go's `output/md`,
//! `output/dot`, `output/plantuml` and `output/mermaid` with `templates:` pointing at them,
//! over 14 schemas, against this crate and output-rs (on `crates/gotemplate`): the same
//! output (partial output before an error included) and the same error text. A Go panic
//! (`template.Must` on a parse error) must be `Unsupported` carrying Go's crash (D7).
//!
//! Go 1.26+ randomizes heap addresses, so a printed pointer differs in every Go run, and a
//! `dict.Dict` prints its `sync.Map` internals with a random seed (class G). The port prints
//! the fixed placeholder `0xc000010000` (`c000010000` for `%x`) instead; the generator records
//! the hash and length of Go's output (`n`, `nl`) and Go's error (`ne`) with those parts
//! replaced by the same placeholder, and such a case must match them.

mod common;

use common::*;
use config_rs::ShowColumnTypes;
use output_md_rs::{Error, Md};
use output_rs::{Dot, Mermaid, Output, PlantUml};
use schema_rs::Schema;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn fnv64(b: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for &x in b {
        h ^= u64::from(x);
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

fn schema_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../output-rs/tests/fixtures/schemas")
        .join(format!("{name}.json"))
}

#[test]
fn user_templates_match_go() {
    let templates: Value =
        serde_json::from_slice(&read("user-templates/tbls_templates.json")).expect("templates");
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("user-templates");
    std::fs::create_dir_all(&dir).expect("dir");
    let mut paths = Vec::new();
    for (i, t) in templates.as_array().expect("array").iter().enumerate() {
        let p = dir.join(format!("t{i}.tmpl"));
        std::fs::write(&p, t["t"].as_str().expect("t")).expect("write");
        paths.push(p.to_str().expect("utf-8").to_string());
    }
    let mut schemas: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut modify_errors = 0;
    let (mut cases, mut identical, mut declined, mut panics) = (0, 0, 0, 0);
    let mut addresses = 0;
    let mut declines: BTreeMap<String, usize> = BTreeMap::new();
    let mut mismatches = Vec::new();
    for line in String::from_utf8(read("user-templates/tbls_corpus.jsonl"))
        .expect("utf-8")
        .lines()
    {
        let r: Value = serde_json::from_str(line).expect("json");
        cases += 1;
        let kind = r["k"].as_str().expect("k");
        let ti = r["t"].as_u64().expect("t") as usize;
        let sname = r["s"].as_str().expect("s");
        let mut c = load_config("configs/empty.yml").expect("config");
        // Go runs ModifySchema with the config it renders with (it merges the driver's
        // dictionary into MergedDict).
        let raw = schemas
            .entry(sname.to_string())
            .or_insert_with(|| std::fs::read(schema_path(sname)).expect("schema"));
        let mut s = Schema::load_json(raw).expect("load");
        if let Err(e) = c.modify_schema(&mut s) {
            // Go's probe panicked on the same ModifySchema error.
            assert_eq!(
                r["p"].as_str(),
                Some(e.to_string().as_str()),
                "ModifySchema"
            );
            modify_errors += 1;
            continue;
        }
        let s = &s;
        // What the JSON data source leaves non-nil when empty (`"tables": []`): the front
        // door's loader tells output-rs the same (`note_non_nil_slices`).
        let doc: Value = serde_json::from_slice(raw).expect("schema json");
        output_rs::tmpl::note_non_nil_slices(
            s,
            output_rs::tmpl::NonNil {
                tables: doc["tables"].is_array(),
                relations: doc["relations"].is_array(),
                column_relations: false,
            },
        );
        let path = paths[ti].clone();
        let parts: Vec<&str> = kind.split('/').collect();
        let mut out = Vec::new();
        let res = match (parts[0], parts[1]) {
            ("md", "index") => {
                c.templates.md.index = path;
                Md::with_east_asian(&c, false).output_schema(&mut out, s)
            }
            ("md", "table") => {
                c.templates.md.table = path;
                Md::with_east_asian(&c, false).output_table(&mut out, s, s.tables[0])
            }
            ("md", "viewpoint") => {
                c.templates.md.viewpoint = path;
                Md::with_east_asian(&c, false).output_viewpoint(&mut out, 0, &s.viewpoints[0])
            }
            ("dot", "schema") => {
                c.templates.dot.schema = path;
                Dot::new(&c).output_schema(&mut out, s)
            }
            ("dot", "table") => {
                c.templates.dot.table = path;
                Dot::new(&c).output_table(&mut out, s, s.tables[0])
            }
            ("dot", "viewpoint") => {
                c.templates.dot.schema = path;
                Dot::new(&c).output_viewpoint_of(&mut out, s, &s.viewpoints[0])
            }
            (f, k) => {
                c.er.show_column_types = Some(ShowColumnTypes {
                    related: true,
                    primary: false,
                });
                let o: Box<dyn Output> = if f == "plantuml" {
                    c.templates.puml.schema = path.clone();
                    c.templates.puml.table = path;
                    Box::new(PlantUml::new(&c))
                } else {
                    c.templates.mermaid.schema = path.clone();
                    c.templates.mermaid.table = path;
                    Box::new(Mermaid::new(&c))
                };
                if k == "schema" {
                    o.output_schema(&mut out, s)
                } else {
                    o.output_table(&mut out, s, s.tables[0])
                }
            }
        };
        let go_panicked = r["p"].as_str().is_some_and(|p| !p.is_empty());
        if let Err(Error::Unsupported(u)) = &res {
            if go_panicked {
                panics += 1;
            } else {
                declined += 1;
                *declines.entry(u.clone()).or_default() += 1;
            }
            continue;
        }
        let got_err = res.err().map(|e| e.to_string());
        let want_err = r["e"].as_str().map(String::from);
        let same_out = match r["h"].as_str() {
            Some(h) => h == fnv64(&out),
            None => r["o"].as_str().unwrap_or_default().as_bytes() == out.as_slice(),
        } && r["l"].as_u64() == Some(out.len() as u64);
        // Go printed a pointer or a `sync.Map`: compare with Go's normalized output/error.
        let norm_out = match r["n"].as_str() {
            Some(n) => n == fnv64(&out) && r["nl"].as_u64() == Some(out.len() as u64),
            None => same_out,
        };
        let norm_err = r["ne"]
            .as_str()
            .map(String::from)
            .or_else(|| want_err.clone());
        let normalized = r.get("n").is_some() || r.get("ne").is_some();
        if !go_panicked && same_out && got_err == want_err {
            identical += 1;
        } else if !go_panicked && normalized && norm_out && got_err == norm_err {
            addresses += 1;
        } else if mismatches.len() < 100000 {
            mismatches.push(format!(
                "{kind} t{ti} {sname}: template {:?}\n  go:   o={:?} e={want_err:?} panic={:?}\n  rust: o={:?} e={got_err:?}",
                templates[ti]["t"].as_str().unwrap_or_default(),
                r["o"].as_str().map(|s| s.chars().take(300).collect::<String>()),
                r["p"],
                String::from_utf8_lossy(&out).chars().take(300).collect::<String>()
            ));
        }
    }
    let mismatched = cases - identical - addresses - declined - panics - modify_errors;
    eprintln!(
        "cases {cases}: identical {identical}, identical up to Go's random addresses {addresses}, Go panics (D7) {panics}, Unsupported without a Go panic {declined}, schema ModifySchema errors {modify_errors}, mismatched {mismatched}"
    );
    for (u, n) in &declines {
        eprintln!("UNSUPPORTED {n} {u}");
    }
    for m in &mismatches {
        eprintln!("MISMATCH {m}");
    }
    assert_eq!(mismatched, 0);
    assert_eq!(declined, 0);
}
