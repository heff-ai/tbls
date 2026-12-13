//! Test harness: answers `cobra-rs-probe <tbls args...>` with cobra-rs as the front door would,
//! printing a `Run` outcome as `RUN <json>` (the shape of the Go probe in the tests) and a
//! stop ([`Outcome::Internal`], or an argument that is not UTF-8, which this probe does not
//! take) as `INTERNAL: <reason>` on stderr with exit code 100.

use std::io::Write;
use std::process::ExitCode;

use cobra_rs::{Done, Env, JsonOnlyLoader, Outcome, Value};

fn print(done: &Done) -> ExitCode {
    let err = || {
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(&done.stderr).and_then(|()| err.flush());
    };
    let out = || {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(&done.stdout).and_then(|()| out.flush());
    };
    if done.stdout_first {
        out();
        err();
    } else {
        err();
        out();
    }
    ExitCode::from(done.code)
}

fn main() -> ExitCode {
    let mut argv: Vec<String> = Vec::new();
    for a in std::env::args_os() {
        match a.into_string() {
            Ok(s) => argv.push(s),
            Err(_) => {
                eprintln!("INTERNAL: non-UTF-8 argument");
                return ExitCode::from(100);
            }
        }
    }
    if let Some(first) = argv.first_mut() {
        *first = "tbls".to_string();
    }
    match cobra_rs::answer(&argv, &Env::from_process(), &mut JsonOnlyLoader) {
        Outcome::Done(d) => print(&d),
        Outcome::External(ext) => {
            let d = ext.run();
            print(&d)
        }
        Outcome::Run(run) => {
            let mut flags = serde_json::Map::new();
            for (name, value, changed) in run.parsed.flags() {
                let v = match value {
                    Value::String(s) => serde_json::json!(s),
                    Value::Bool(b) => serde_json::json!(b),
                    Value::StringSlice(v) => serde_json::json!(v),
                    Value::Int(i) => serde_json::json!(i),
                };
                flags.insert(
                    name.to_string(),
                    serde_json::json!({"changed": changed, "value": v}),
                );
            }
            let j = serde_json::json!({
                "args": run.parsed.args,
                "command": run.command,
                "flags": flags,
            });
            println!("RUN {j}");
            ExitCode::SUCCESS
        }
        Outcome::Internal(r) => {
            eprintln!("INTERNAL: {r}");
            ExitCode::from(100)
        }
    }
}
