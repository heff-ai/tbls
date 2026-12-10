//! Run the test mock server for a differential probe.
//!
//!     cargo run --example mockserver -- <scenario.json> <log.json>
//!
//! Prints the listening address, then rewrites <log.json> (normalized requests) whenever a
//! request arrives. Stop it with a signal.

#[path = "../tests/mock/mod.rs"]
mod mock;

use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let scenario: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&args[1]).expect("scenario")).expect("json");
    let m = mock::Mock::start(scenario.clone(), 0);
    {
        let mut st = m.state.lock().expect("lock");
        st.self_url = scenario
            .get("self_url")
            .and_then(|v| v.as_str())
            .unwrap_or("https://dbc-mock.cloud.databricks.com")
            .to_string();
    }
    println!("{}", m.addr);
    std::io::stdout().flush().ok();
    let mut n = usize::MAX;
    loop {
        std::thread::sleep(std::time::Duration::from_millis(20));
        let log = m.log();
        if log.len() != n {
            n = log.len();
            let j: Vec<serde_json::Value> = log.iter().map(|l| l.to_json()).collect();
            let tmp = format!("{}.tmp", args[2]);
            std::fs::write(&tmp, serde_json::to_string_pretty(&j).expect("ser")).ok();
            std::fs::rename(&tmp, &args[2]).ok();
        }
    }
}
