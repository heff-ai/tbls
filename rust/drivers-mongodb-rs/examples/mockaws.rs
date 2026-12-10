//! Runs a MONGODB-AWS case's scripted AWS endpoints (`tests/support/aws.rs`) for the Go
//! oracle probe: prints `ready` once listening, serves until stdin closes, then prints the
//! request log as JSON.
//!
//!     cargo run --example mockaws -- tests/fixtures/aws/cases.json <case name>

#[path = "../tests/support/aws.rs"]
mod aws;

fn main() {
    let (Some(path), Some(name)) = (std::env::args().nth(1), std::env::args().nth(2)) else {
        eprintln!("usage: mockaws <cases.json> <case name>");
        std::process::exit(2);
    };
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let cases: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let Some(case) = cases
        .as_array()
        .and_then(|a| a.iter().find(|c| c["name"].as_str() == Some(name.as_str())))
    else {
        eprintln!("no case {name}");
        std::process::exit(2);
    };
    let certs = format!("{}/tests/fixtures/aws/certs", env!("CARGO_MANIFEST_DIR"));
    let servers = aws::start(case, &certs);
    println!("ready");
    let mut sink = String::new();
    let _ = std::io::stdin().read_line(&mut sink);
    let log = servers.log.lock().map(|l| l.clone()).unwrap_or_default();
    println!("{}", serde_json::to_string(&log).unwrap_or_default());
}
