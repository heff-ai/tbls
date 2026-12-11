//! Differential proof of the HTTP client, proxy handling and TLS client against Go 1.27.3.
//!
//! `fixtures/http_cases.json` lists the cases; `fixtures/http_expected.jsonl` is what Go's
//! `net/http` / `crypto/tls` printed for them (probe `probes/gohttp/cmd/httpclient`, run
//! against `examples/testserver.rs`, which serves the same scripted servers this test starts
//! in-process on 127.0.0.1). Results are normalized the same way on both sides (ports by
//! listener name, ephemeral ports, the current time in expiry errors). Every case must give
//! Go's output, or decline (`Unsupported`); a different output fails the test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod runner;
mod support;

use std::collections::BTreeMap;

use runner::{Ctx, run_http, run_tls};
use serde_json::Value;

#[test]
fn http_and_tls_match_go() {
    // Recorded against Go on the development machine (its resolver, CA files, zoneinfo):
    // skipped where `TBLS_RUST_CI` is set (the GitHub workflow `rust-port.yml`).
    if std::env::var_os("TBLS_RUST_CI").is_some() {
        eprintln!("skipped: machine-recorded differential (TBLS_RUST_CI)");
        return;
    }
    let dir = env!("CARGO_MANIFEST_DIR");
    let certs = format!("{dir}/tests/fixtures/certs");
    let servers = support::start(&certs);
    let ctx = Ctx {
        ports: servers.ports.clone(),
        certs,
    };
    // GOHTTP_CASES / GOHTTP_EXPECTED: other case and oracle files (ad-hoc adversarial runs).
    let file = |var: &str, default: &str| {
        std::env::var(var).unwrap_or_else(|_| format!("{dir}/tests/fixtures/{default}"))
    };
    let cases: Vec<Value> = serde_json::from_str(
        &std::fs::read_to_string(file("GOHTTP_CASES", "http_cases.json")).unwrap(),
    )
    .unwrap();
    let expected: BTreeMap<String, String> =
        std::fs::read_to_string(file("GOHTTP_EXPECTED", "http_expected.jsonl"))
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
    // Cases whose Go output races (any listed text is one Go prints).
    let alts: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{dir}/tests/fixtures/http_go_alternatives.json"))
            .unwrap(),
    )
    .unwrap();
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
        let r = if c["kind"] == "tls" {
            run_tls(&ctx, c)
        } else {
            run_http(&ctx, c)
        };
        match r {
            Ok(out) => {
                let out = ctx.norm(&out);
                if let Ok(d) = std::env::var("GOHTTP_DUMP") {
                    use std::io::Write as _;
                    let mut f = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(d)
                        .unwrap();
                    let line = serde_json::json!({"name": name, "out": out, "ports": ctx.ports});
                    writeln!(f, "{line}").unwrap();
                }
                let want = &expected[name];
                let alt = alts["cases"][name]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(out.as_str())));
                if &out == want || alt {
                    same += 1;
                } else {
                    diffs.push(format!("--- {name}\n go: {want:?}\n rs: {out:?}"));
                }
            }
            Err(u) => declined.push(format!("{name}: {u}")),
        }
    }
    eprintln!(
        "http/tls cases: {same} identical, {} declined, {} different",
        declined.len(),
        diffs.len()
    );
    for d in &declined {
        eprintln!("declined {d}");
    }
    for d in &diffs {
        eprintln!("{d}");
    }
    assert!(diffs.is_empty());
}
