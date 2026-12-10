//! The flag parser against spf13/pflag: tests/pflag_corpus.jsonl holds argument lists and
//! what a cobra command with tbls' flag shapes parsed from them (Go probe output). Where the
//! Rust parser answers, it must answer the same; where it declines, the original answers.

use cmd_rs::flags::{Kind, Spec, parse};
use serde_json::{Value, json};

const SPECS: &[Spec] = &[
    Spec::new("config", Some('c'), Kind::String),
    Spec::new("dsn", None, Kind::String),
    Spec::new("when", None, Kind::String),
    Spec::new("force", Some('f'), Kind::Bool),
    Spec::new("adjust-table", Some('j'), Kind::Bool),
    Spec::new("table", None, Kind::StringSlice),
    Spec::new("distance", None, Kind::Int),
];

#[test]
fn matches_pflag_wherever_it_answers() {
    let corpus = include_str!("pflag_corpus.jsonl");
    let (mut answered, mut declined, mut go_ok) = (0, 0, 0);
    for line in corpus.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let args: Vec<String> = serde_json::from_value(case["args"].clone()).unwrap();
        let go = &case["go"];
        if go.get("ok").is_some() {
            go_ok += 1;
        }
        let Some(p) = parse(SPECS, &args) else {
            declined += 1;
            continue;
        };
        answered += 1;
        let mut given: Vec<&str> = [
            "config",
            "dsn",
            "when",
            "force",
            "adjust-table",
            "table",
            "distance",
        ]
        .into_iter()
        .filter(|n| p.given(n))
        .collect();
        given.sort_unstable();
        let rust = json!({"ok": {
            "args": p.args, "given": given, "config": p.string("config"), "dsn": p.string("dsn"),
            "when": p.string("when"), "force": p.bool("force"), "adjust": p.bool("adjust-table"),
            "table": p.slice("table"), "distance": p.int("distance"),
        }});
        assert_eq!(&rust, go, "args {args:?}");
    }
    eprintln!("{answered} answered, {declined} declined, Go parsed {go_ok}");
    assert!(answered > corpus.lines().count() / 3);
}
