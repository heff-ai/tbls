//! Glue from the front door to `cmdutil-rs`: the `--when` condition every command checks first
//! (`cmdutil.IsAllowedToExecute`, `cmd/<command>.go` RunE). A condition that is false ends the
//! command with exit 0 and no output; one that fails prints the error as `printError` does
//! (`cmd/root.go`, on stdout) and exits 1. Everything else (no `--when`, a true condition, a
//! command line the flag parser does not model) runs the original.

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use clap::ArgMatches;
use cmdutil_rs::port::{Outcome, when_outcome};

pub fn run(command: &str, _matches: &ArgMatches) -> ExitCode {
    answer(command).unwrap_or_else(fallback)
}

fn answer(command: &str) -> Option<ExitCode> {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.into_string().ok())
        .collect::<Option<_>>()?;
    // Only `tbls <command> ...`: words before the command are the root's to parse.
    if argv.get(1).map(String::as_str) != Some(command) {
        return None;
    }
    let parsed = cmd_rs::flags::parse(cmd_rs::specs::of(command)?, &argv[2..])?;
    // cobra runs `Args` validators before RunE: `diff` takes at most two.
    if command == "diff" && parsed.args.len() > 2 {
        return None;
    }
    let when = parsed.string("when");
    if when.is_empty() {
        return None;
    }
    match when_outcome(&when) {
        Outcome::Bool(false) => Some(ExitCode::SUCCESS),
        Outcome::Error(message) if !debug() => {
            let mut stdout = std::io::stdout().lock();
            let _ = writeln!(stdout, "{message}").and_then(|()| stdout.flush());
            Some(ExitCode::FAILURE)
        }
        // A true condition runs the command itself, which is not ported yet; `DEBUG` adds Go
        // stack traces to errors; an unported construct is the original's to evaluate.
        _ => None,
    }
}

/// `printError` adds Go stack traces when `DEBUG` parses as true (`strconv.ParseBool`).
fn debug() -> bool {
    std::env::var("DEBUG")
        .is_ok_and(|v| matches!(v.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"))
}

fn fallback() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().collect();
    crate::original::run(&argv[1..])
}
