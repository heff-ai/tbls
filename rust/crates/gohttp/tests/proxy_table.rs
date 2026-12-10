//! Differential proof of `proxy::Config` (`httpproxy.Config.ProxyFunc`, which
//! `http.ProxyFromEnvironment` uses) against Go: `fixtures/proxy_table.jsonl` was recorded by
//! the Go probe `probes/gohttp/cmd/proxytable` (random configurations and request URLs).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use gohttp::Error;
use gohttp::proxy::Config;

#[test]
fn proxy_func_matches_go() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let data = std::fs::read_to_string(format!("{dir}/tests/fixtures/proxy_table.jsonl")).unwrap();
    let (mut same, mut declined, mut diffs) = (0, 0, Vec::new());
    for line in data.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let cfg = Config {
            http_proxy: v["http"].as_str().unwrap().into(),
            https_proxy: v["https"].as_str().unwrap().into(),
            no_proxy: v["no"].as_str().unwrap().into(),
            cgi: v["cgi"].as_bool().unwrap(),
        };
        let u = gohttp::url::parse(v["url"].as_str().unwrap()).unwrap();
        let got = match cfg.proxy_func().proxy_for_url(&u) {
            Ok(None) => "DIRECT".to_string(),
            Ok(Some(p)) => format!("PROXY {}", p.string()),
            Err(Error::Go(e)) => format!("ERR {e}"),
            Err(Error::Unsupported(_)) => {
                declined += 1;
                continue;
            }
        };
        if got == v["want"].as_str().unwrap() {
            same += 1;
        } else {
            diffs.push(format!("{line}\n   rust: {got}"));
        }
    }
    eprintln!(
        "proxy table: {same} identical, {declined} declined, {} different",
        diffs.len()
    );
    for d in diffs.iter().take(20) {
        eprintln!("{d}");
    }
    assert!(diffs.is_empty());
}
