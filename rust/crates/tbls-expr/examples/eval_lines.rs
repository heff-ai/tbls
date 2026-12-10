//! Differential-testing helper: reads an env JSON object from the file named
//! by the first argument, then one JSON string (a `--when` expression) per
//! stdin line, and prints one JSON object per line with the outcome.
//! Options: `--tz NAME` (Local as Go loads it for TZ=NAME; `--tz -` for TZ
//! unset) and `--now SEC.NANOS` (fixed clock without monotonic reading).

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::sync::OnceLock;
use tbls_expr::{ClockReading, Options, Outcome, is_allowed_to_execute_with};

static NOW: OnceLock<(i64, i32)> = OnceLock::new();

fn fixed() -> ClockReading {
    let (sec, nsec) = NOW.get().copied().unwrap_or((0, 0));
    ClockReading {
        sec,
        nsec,
        mono: None,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let path = args
        .get(1)
        .ok_or("usage: eval_lines ENV.json [--tz NAME] [--now UNIX.NANOS]")?;
    let env: BTreeMap<String, String> = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let mut opts = Options::default();
    let mut i = 2;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--tz" => {
                opts.tz = Some(if args[i + 1] == "-" {
                    None
                } else {
                    Some(args[i + 1].clone())
                });
            }
            "--now" => {
                let (s, n) = args[i + 1].split_once('.').ok_or("--now SEC.NANOS")?;
                let _ = NOW.set((s.parse()?, n.parse()?));
                opts.clock = Some(fixed);
            }
            _ => return Err("unknown option".into()),
        }
        i += 2;
    }
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for line in stdin.lock().lines() {
        let when: String = serde_json::from_str(&line?)?;
        let v = match is_allowed_to_execute_with(&when, &env, &opts) {
            Outcome::Bool(b) => serde_json::json!({ "ok": b }),
            Outcome::Error(e) => serde_json::json!({ "err": e }),
            Outcome::Unsupported(u) => serde_json::json!({ "unsupported": u }),
        };
        writeln!(out, "{v}")?;
    }
    Ok(())
}
