//! The Rust side of `tests/fixtures/generator/saslprep.go.txt`: one JSON string per stdin line,
//! one `[input, output, error]` array per stdout line (`UNSUPPORTED: ...` when declined).

use std::io::{BufRead, Write};

use drivers_mongodb_rs::saslprep::{Failure, prepare};

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for line in stdin.lock().lines() {
        let line = line.expect("stdin");
        let s: String = serde_json::from_str(&line).expect("a JSON string");
        let (o, e) = match prepare(&s) {
            Ok(o) => (o, String::new()),
            Err(Failure::Go(e)) => (String::new(), e),
            Err(Failure::Unsupported(u)) => (String::new(), format!("UNSUPPORTED: {u}")),
        };
        writeln!(out, "{}", serde_json::to_string(&[s, o, e]).expect("json")).expect("stdout");
    }
}
