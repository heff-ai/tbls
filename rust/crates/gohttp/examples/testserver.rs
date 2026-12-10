//! Runs the scripted test servers of `tests/support` and prints their ports as JSON, for the
//! Go oracle probe (`probes/gohttp/cmd/httpclient`). Serves until stdin closes.

#[path = "../tests/support/mod.rs"]
mod support;

fn main() {
    let dir = format!("{}/tests/fixtures/certs", env!("CARGO_MANIFEST_DIR"));
    let s = support::start(&dir);
    let entries: Vec<String> = s
        .ports
        .iter()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect();
    println!("{{{}}}", entries.join(","));
    let mut sink = String::new();
    let _ = std::io::stdin().read_line(&mut sink);
}
