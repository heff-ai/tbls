//! Expressions and environment values that are not UTF-8 (Go strings are bytes: Unix argv
//! and environment values), through [`tbls_expr::is_allowed_to_execute_bytes`], against
//! Go's `cmdutil.IsAllowedToExecute` (fixture `tests/fixtures/bytes_cases.json`, recorded
//! by a probe that passes the bytes through `syscall.Setenv` and reads each expression
//! from base64; every value is hex: `T`/`F`, or `E` + the hex of Go's error text).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use tbls_expr::{BytesOutcome, Options, is_allowed_to_execute_bytes};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn bytes_match_go() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/bytes_cases.json"
    ))
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let env: BTreeMap<Vec<u8>, Vec<u8>> = v["env"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, x)| (unhex(k), unhex(x.as_str().unwrap())))
        .collect();
    let opts = Options {
        clock: None,
        tz: Some(None),
    };
    let mut bad = Vec::new();
    for c in v["cases"].as_array().unwrap() {
        let when = unhex(c[0].as_str().unwrap());
        let want = c[1].as_str().unwrap();
        let got = match is_allowed_to_execute_bytes(&when, &env, &opts) {
            BytesOutcome::Bool(true) => "T".to_string(),
            BytesOutcome::Bool(false) => "F".to_string(),
            BytesOutcome::Error(e) => {
                format!(
                    "E{}",
                    e.iter().map(|b| format!("{b:02x}")).collect::<String>()
                )
            }
            BytesOutcome::Crash(r) => format!("crash {r}"),
        };
        if got != want {
            bad.push(format!(
                "{:?}\n  go:   {}\n  rust: {}",
                String::from_utf8_lossy(&when),
                if let Some(h) = want.strip_prefix('E') {
                    format!("{:?}", String::from_utf8_lossy(&unhex(h)))
                } else {
                    want.to_string()
                },
                if let Some(h) = got.strip_prefix('E') {
                    format!("{:?}", String::from_utf8_lossy(&unhex(h)))
                } else {
                    got.clone()
                }
            ));
        }
    }
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}
