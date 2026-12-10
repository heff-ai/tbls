//! HTTP/2 in `http::Client` (ALPN `h2`, as Go's `DefaultTransport`) against Go 1.27.3's
//! `net/http` server, with and without HTTP/2 (probe `probes/h2server.go.txt`).
//!
//! `fixtures/h2_cases.json` (`probes/h2cases.py`) runs against `h2server`'s `h2tls`
//! (negotiates h2) and `h1tls` (HTTP/2 disabled) listeners; `fixtures/h2_expected.jsonl` is
//! what Go's client (`probes/httpclient.go.txt`) printed for them, recorded twice identical.
//! The server is Go's, so this test is live: start `h2server tests/fixtures/certs` and pass
//! its port JSON in `GOHTTP_H2_PORTS` (`cargo test --test h2_client -- --ignored`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod runner;

use std::collections::BTreeMap;

use runner::{Ctx, run_http};
use serde_json::Value;

#[test]
#[ignore = "needs the Go h2server probe running (GOHTTP_H2_PORTS)"]
fn h2_client_matches_go() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let ports: BTreeMap<String, u16> =
        serde_json::from_str(&std::env::var("GOHTTP_H2_PORTS").unwrap()).unwrap();
    let ctx = Ctx {
        ports,
        certs: format!("{dir}/tests/fixtures/certs"),
    };
    // GOHTTP_H2_CASES / GOHTTP_H2_EXPECTED: other case and oracle files (ad-hoc runs).
    let file = |var: &str, default: &str| {
        std::env::var(var).unwrap_or_else(|_| format!("{dir}/tests/fixtures/{default}"))
    };
    let cases: Vec<Value> = serde_json::from_str(
        &std::fs::read_to_string(file("GOHTTP_H2_CASES", "h2_cases.json")).unwrap(),
    )
    .unwrap();
    let expected: BTreeMap<String, String> =
        std::fs::read_to_string(file("GOHTTP_H2_EXPECTED", "h2_expected.jsonl"))
            .unwrap()
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                (
                    v["name"].as_str().unwrap().to_string(),
                    v["out"].as_str().unwrap().to_string(),
                )
            })
            .collect();
    let only = std::env::var("GOHTTP_CASE").ok();
    let (mut same, mut declined, mut diffs) = (0, Vec::new(), Vec::new());
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        if only
            .as_deref()
            .is_some_and(|o| !o.split(',').any(|x| x == name))
        {
            continue;
        }
        match run_http(&ctx, c) {
            Ok(out) => {
                let out = ctx.norm(&out);
                if out == expected[name] {
                    same += 1;
                } else {
                    diffs.push(format!(
                        "--- {name}\n go: {:?}\n rs: {out:?}",
                        expected[name]
                    ));
                }
            }
            Err(u) => declined.push(format!("{name}: {u}")),
        }
    }
    eprintln!(
        "h2 client cases: {same} identical, {} declined, {} different",
        declined.len(),
        diffs.len()
    );
    for d in declined.iter().chain(diffs.iter()) {
        eprintln!("{d}");
    }
    assert!(diffs.is_empty());
}
