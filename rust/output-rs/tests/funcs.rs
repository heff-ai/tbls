//! Differential test of `output.Funcs` and text/template's `html` against the Go probe
//! (`tests/fixtures/funcs.json`: every name, type, comment and def of the fixture schemas
//! plus edge strings, every label set, every cardinality).

mod common;

use common::*;
use output_rs::funcs;
use schema_rs::{Cardinality, Dict, Label, Labels, to_cardinality};
use serde_json::Value;

type StrFn = fn(&str) -> String;

#[test]
fn funcs_match_go() {
    let v: Value = serde_json::from_slice(&read("funcs.json")).expect("funcs.json");
    let mut d = Dict::new();
    for (k, val) in v["dict"].as_object().expect("dict") {
        d.store(k.clone(), val.as_str().expect("str"));
    }
    let fs: [(&str, StrFn); 10] = [
        ("nl2br", funcs::nl2br),
        ("nl2br_slash", funcs::nl2br_slash),
        ("nl2mdnl", funcs::nl2mdnl),
        ("nl2space", funcs::nl2space),
        ("escape_nl", funcs::escape_nl),
        ("escape_double_quote", funcs::escape_double_quote),
        (
            "show_only_first_paragraph",
            funcs::show_only_first_paragraph,
        ),
        ("escape", funcs::escape),
        ("escape_mermaid", funcs::escape_mermaid),
        ("html", funcs::html),
    ];
    let mut n = 0;
    for row in v["strings"].as_array().expect("strings") {
        let input = row["in"].as_str().expect("in");
        for (name, f) in fs {
            assert_eq!(
                Some(f(input).as_str()),
                row[name].as_str(),
                "{name}({input:?})"
            );
            n += 1;
        }
        assert_eq!(
            Some(funcs::lookup(&d, input).as_str()),
            row["lookup"].as_str(),
            "lookup({input:?})"
        );
        n += 1;
    }
    for row in v["labels"].as_array().expect("labels") {
        let names: Vec<String> =
            serde_json::from_str(row["labels"].as_str().expect("labels")).expect("names");
        let labels = Labels(
            names
                .into_iter()
                .map(|name| Label {
                    name,
                    is_virtual: false,
                })
                .collect(),
        );
        assert_eq!(
            Some(funcs::label_join(&labels).as_str()),
            row["label_join"].as_str()
        );
        n += 1;
    }
    for row in v["cardinalities"].as_array().expect("cardinalities") {
        let c: Cardinality = to_cardinality(row["c"].as_str().expect("c")).expect("card");
        assert_eq!(Some(funcs::lcardi(c)), row["lcardi"].as_str());
        assert_eq!(Some(funcs::rcardi(c)), row["rcardi"].as_str());
        n += 2;
    }
    eprintln!("funcs checks: {n}");
    assert!(n > 9000);
}
