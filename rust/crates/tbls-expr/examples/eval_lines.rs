//! Differential-testing helper: reads an env JSON object from the file named
//! by the first argument, then one JSON string (a `--when` expression) per
//! stdin line, and prints one JSON object per line with the outcome.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use tbls_expr::{Outcome, is_allowed_to_execute};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: eval_lines ENV.json")?;
    let env: BTreeMap<String, String> = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let when: String = serde_json::from_str(&line?)?;
        let v = match is_allowed_to_execute(&when, &env) {
            Outcome::Bool(b) => serde_json::json!({ "ok": b }),
            Outcome::Error(e) => serde_json::json!({ "err": e }),
            Outcome::Unsupported(u) => serde_json::json!({ "unsupported": u }),
        };
        writeln!(out, "{v}")?;
    }
    Ok(())
}
