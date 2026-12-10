//! Run a scripted MongoDB scenario of `tests/support/mock.rs` until killed, writing the
//! recorded application requests to a file (rewritten every 50 ms), for the Go probe:
//!
//!     cargo run --example mockmongo -- <scenario> <log file>

#[path = "../tests/support/mock.rs"]
mod mock;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (Some(name), Some(log)) = (args.get(1), args.get(2)) else {
        eprintln!("usage: mockmongo <scenario> <log file>");
        std::process::exit(2);
    };
    let Some(servers) = mock::scenario(name) else {
        eprintln!("unknown scenario {name}; known: {:?}", mock::SCENARIOS);
        std::process::exit(2);
    };
    let m = mock::start(servers);
    let aws_log = format!("{log}.aws");
    loop {
        // Written to a temporary file and renamed: the runner may kill this process at any
        // moment and must never read a half-written log.
        let tmp = format!("{log}.tmp");
        if std::fs::write(&tmp, m.log()).is_ok() {
            let _ = std::fs::rename(&tmp, log);
        }
        let aws = m.aws.lock().map(|a| a.clone()).unwrap_or_default();
        let lines: Vec<String> = aws
            .iter()
            .map(|(p, n)| {
                let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                format!("{} {}", hex(p), hex(n))
            })
            .collect();
        let tmp = format!("{aws_log}.tmp");
        if std::fs::write(&tmp, lines.join("\n")).is_ok() {
            let _ = std::fs::rename(&tmp, &aws_log);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
