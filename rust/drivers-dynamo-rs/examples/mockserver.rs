//! Runs a case's scripted endpoints (`tests/support`) for the Go oracle probe: prints
//! `ready` once listening, serves until stdin closes, then prints the request log as JSON.
//!
//!     cargo run --example mockserver -- tests/fixtures/aws/cases/<case>.json

#[path = "../tests/support/mod.rs"]
mod support;

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: mockserver <case.json>");
        std::process::exit(2);
    };
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let case: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let certs = format!("{}/tests/fixtures/certs", env!("CARGO_MANIFEST_DIR"));
    let servers = support::start(&case, &certs);
    println!("ready");
    let mut sink = String::new();
    let _ = std::io::stdin().read_line(&mut sink);
    let log = servers.log.lock().map(|l| l.clone()).unwrap_or_default();
    println!("{}", serde_json::to_string(&log).unwrap_or_default());
}
