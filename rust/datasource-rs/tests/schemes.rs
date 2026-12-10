//! The dburl scheme table after tbls' `internal/dburlscheme` init, against
//! `dburl.Protocols` / `dburl.ShortAlias` (`schemes_expected.jsonl`).

mod common;

use common::*;
use datasource_rs::dburl;
use serde_json::json;

#[test]
fn scheme_table_matches_go() {
    let want = read_jsonl("schemes_expected.jsonl");
    let names: Vec<&str> = want.iter().filter_map(|r| r["name"].as_str()).collect();
    assert_eq!(dburl::scheme_names(), names);
    for rec in &want {
        let name = rec["name"].as_str().expect("name");
        let got = json!({
            "name": name,
            "protocols": dburl::protocols(name).expect("registered"),
            "short": dburl::short_alias(name),
        });
        assert_eq!(&got, rec, "{name}");
    }
}
