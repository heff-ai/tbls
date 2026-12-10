//! The scripted Snowflake endpoint of the tests, for the Go probe:
//! `cargo run --example mock -- <scenario.json> <port-file> <log-file> [port]` (runs until
//! killed; port 0 or none: any free port).

#[path = "../tests/common/mock.rs"]
mod mock;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: mock <scenario.json> <port-file> <log-file>");
        std::process::exit(2);
    }
    let scenario: serde_json::Value =
        match std::fs::read(&args[1]).map(|b| serde_json::from_slice(&b)) {
            Ok(Ok(v)) => v,
            _ => {
                eprintln!("cannot read {}", args[1]);
                std::process::exit(2);
            }
        };
    let port = args.get(4).and_then(|p| p.parse().ok()).unwrap_or(0);
    let m = mock::Mock::start_logging(scenario, port, Some(args[3].clone().into()));
    if std::fs::write(&args[2], m.port.to_string()).is_err() {
        std::process::exit(2);
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
