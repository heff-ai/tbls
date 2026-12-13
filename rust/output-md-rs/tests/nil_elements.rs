//! Nil `[]*T` elements (JSON `null`, `schema_rs::NilElements`) as Go's Markdown output meets
//! them (Go probe: `tbls out -t md` / `tbls doc` over the JSON below, 2026-12-11): a nil
//! enum, table label, column label, trigger or viewpoint group is dereferenced by Go code
//! (a crash, D7: `panic: runtime error: invalid memory address or nil pointer
//! dereference`, exit 2); a nil schema label reaches the `label_join` template function,
//! whose panic text/template turns into an execution error after the output so far.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use config_rs::Config;
use output_md_rs::Md;
use schema_rs::{Error, Schema};

const BASE: &str = r#"{"name":"x","tables":[{"name":"t","type":"TABLE","columns":[{"name":"id","type":"int","nullable":false}]}],"relations":[],"driver":{"name":"sqlite"}}"#;

fn schema(patch: impl FnOnce(&mut serde_json::Value)) -> Schema {
    let mut v: serde_json::Value = serde_json::from_str(BASE).unwrap();
    patch(&mut v);
    Schema::load_json(&serde_json::to_vec(&v).unwrap()).expect("load")
}

fn crashed(r: Result<Vec<u8>, Error>) {
    match r {
        Err(Error::Unsupported(_)) => {
            let c = godiag::crash::take().expect("crash recorded");
            assert_eq!(
                c.first_line(),
                "panic: runtime error: invalid memory address or nil pointer dereference"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn nil_elements_are_go_s_crashes_and_errors() {
    let c = Config::default();
    let md = Md::new(&c);
    let readme = |s: &Schema| {
        let mut b = Vec::new();
        md.output_schema(&mut b, s).map(|()| b)
    };
    crashed(readme(&schema(|v| v["enums"] = serde_json::json!([null]))));
    crashed(readme(&schema(|v| {
        v["tables"][0]["labels"] = serde_json::json!([null]);
    })));
    // Column labels and triggers: the table page.
    for patch in [
        |v: &mut serde_json::Value| {
            v["tables"][0]["columns"][0]["labels"] = serde_json::json!([null])
        },
        |v: &mut serde_json::Value| v["tables"][0]["triggers"] = serde_json::json!([null]),
    ] {
        let s = schema(patch);
        let t = s.tables[0];
        let mut b = Vec::new();
        crashed(md.output_table(&mut b, &s, t).map(|()| b));
    }
    // Schema labels: the template error after "# x\n\n## Labels\n\n".
    let s = schema(|v| v["labels"] = serde_json::json!([null]));
    let mut b = Vec::new();
    match md.output_schema(&mut b, &s) {
        Err(Error::Go(m)) => assert_eq!(
            m,
            "template: index:12:20: executing \"index\" at <label_join>: error calling label_join: runtime error: invalid memory address or nil pointer dereference"
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(String::from_utf8(b).unwrap(), "# x\n\n## Labels\n\n");
    assert!(godiag::crash::take().is_none());
}
