//! Go `net/url` escaping and query parsing, against the probe (`esc_expected.jsonl`).

mod common;

use common::*;
use datasource_rs::Error;
use datasource_rs::neturl::{self, parse_query, values_encode};
use serde_json::{Map, Value, json};

#[test]
fn escaping_matches_go() {
    let (mut checks, mut mismatches, mut unsupported) = (0, Vec::new(), 0);
    for rec in read_jsonl("esc_expected.jsonl") {
        let s = rec["in"].as_str().expect("in");
        let mut m = Map::new();
        m.insert("in".into(), json!(s));
        m.insert("query_escape".into(), json!(neturl::query_escape(s)));
        m.insert("path_escape".into(), json!(neturl::path_escape(s)));
        let mut skip = false;
        for (name, r) in [
            ("query_unescape", neturl::query_unescape_go(s)),
            ("path_unescape", neturl::path_unescape_go(s)),
        ] {
            match r {
                Ok(v) => {
                    m.insert(name.into(), json!(v));
                }
                Err(Error::Go(e)) => {
                    m.insert(format!("{name}_err"), json!(e));
                }
                Err(Error::Unsupported(_)) => skip = true,
            }
        }
        match parse_query(s) {
            Ok((q, err)) => {
                m.insert("parse_query".into(), values_json(&q));
                m.insert("parse_query_encode".into(), json!(values_encode(&q)));
                if let Some(e) = err {
                    m.insert("parse_query_err".into(), json!(e));
                }
            }
            Err(_) => skip = true,
        }
        checks += 1;
        if skip {
            unsupported += 1;
            continue;
        }
        if let Some(d) = diff("esc", &rec, &Value::Object(m)) {
            mismatches.push(format!("{s:?}: {d}"));
        }
    }
    for m in &mismatches {
        eprintln!("MISMATCH {m}");
    }
    eprintln!(
        "esc: {checks} checks, {} mismatches, {unsupported} unsupported",
        mismatches.len()
    );
    assert!(mismatches.is_empty());
    // Formerly the inputs decoding to invalid UTF-8 (%FF, x=%e9) were unsupported: the
    // bytes are kept now (`gobytes`), as Go keeps them.
    assert_eq!(unsupported, 0);
}
