//! The tbls methods a user template calls (output-rs `tmpl_methods.rs`): marshaling,
//! `ToJSONObject`, `Clone`, `FindRelation`, `Filter`, and the methods that change the schema
//! in place (`Sort`, `Repair`, `sql.Null*.Scan`, `Unmarshal{JSON,YAML}`,
//! `NormalizeTableNames` of a schema slice, `Viewpoints.Merge`), with the change seen by the
//! later pages of the same run (the order of the table pages after `Sort`).
//!
//! Expected: Go's `tbls doc` with the template as `templates.md.index` over
//! `fixtures/template-methods/schema*.json` (`json://`), recorded by
//! `fixtures/generator/template_methods.py.txt`: README.md, stdout (the error text after the
//! pages printed) and the exit code. Go prints heap addresses for pointers; the port prints a
//! fixed one (both are normalized here).

mod common;

use common::*;
use output_md_rs::{Error, GoEnv, doc as tbls_doc};
use schema_rs::Schema;
use serde_json::Value;

fn addresses(s: &str) -> String {
    let mut out = String::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(b"0x") {
            let n = b[i + 2..]
                .iter()
                .take_while(|c| c.is_ascii_hexdigit())
                .count();
            if n >= 8 {
                out.push_str("0xADDR");
                i += 2 + n;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

#[test]
fn template_methods_match_go() {
    let fx = fixture("template-methods");
    let expected: Value =
        serde_json::from_slice(&read("template-methods/expected.json")).expect("expected");
    let base = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("template-methods");
    let mut checked = 0;
    for (name, want) in expected.as_object().expect("object") {
        let raw = std::fs::read(fx.join(want["schema"].as_str().expect("schema"))).expect("read");
        let mut s = Schema::load_json(&raw).expect("load");
        let mut c = load_config("configs/empty.yml").expect("config");
        c.modify_schema(&mut s).expect("modify");
        let doc = base.join(name.trim_end_matches(".tmpl"));
        let _ = std::fs::remove_dir_all(&doc);
        c.doc_path = doc.to_str().expect("utf-8").to_string();
        c.templates.md.index = fx
            .join("templates")
            .join(name)
            .to_str()
            .expect("utf-8")
            .to_string();
        let env = GoEnv {
            cwd: None,
            east_asian: false,
            escaped: false,
        };
        let mut stdout = Vec::new();
        c.er.skip = true;
        let r = tbls_doc(&s, &c, false, false, None, &env, &mut stdout);
        let mut text = String::from_utf8(stdout).expect("utf-8");
        let rc = match r {
            Ok(()) => 0,
            Err(Error::Go(m)) => {
                text.push_str(&m);
                text.push('\n');
                1
            }
            Err(Error::Unsupported(u)) => panic!("{name}: unsupported {u}"),
        };
        let text = text.replace(&c.doc_path, "DOC");
        assert_eq!(rc, want["rc"].as_i64().expect("rc"), "{name}: exit");
        assert_eq!(
            addresses(&text),
            addresses(want["stdout"].as_str().expect("stdout")),
            "{name}: stdout"
        );
        let readme = std::fs::read_to_string(doc.join("README.md")).ok();
        assert_eq!(
            readme.as_deref().map(addresses),
            want["readme"].as_str().map(addresses),
            "{name}: README.md"
        );
        checked += 1;
    }
    assert_eq!(checked, 15);
}
