//! Glue from the front door to `cmd-rs`: parse the arguments, call `cmd_rs`, print what the
//! original prints and return its exit code. A case the port does not cover yet goes back with
//! `crate::original::run(&argv[1..])`.

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use clap::ArgMatches;
use cmd_rs::answer::{Answer, Done};

pub fn run(command: &str, _matches: &ArgMatches) -> ExitCode {
    match answer(command) {
        Some(Ok(done)) => print(&done),
        _ => fallback(),
    }
}

fn answer(command: &str) -> Option<Answer> {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.into_string().ok())
        .collect::<Option<_>>()?;
    // Only `tbls <command> ...`: words before the command are the root's to parse.
    if argv.get(1).map(String::as_str) != Some(command) {
        return None;
    }
    let rest = &argv[2..];
    match command {
        // cobra's `version` takes no flags of its own; extra words, `-h` and unknown flags
        // are the original's (help text, flag errors).
        "version" if rest.is_empty() => {
            let mut out = String::new();
            cmd_rs::port::version(&mut out);
            Some(Ok(Done::ok(out.into_bytes())))
        }
        "out" => Some(cmd_rs::commands::out(&cmd_rs::flags::parse(
            cmd_rs::specs::OUT,
            rest,
        )?)),
        "ls" => Some(cmd_rs::commands::ls(&cmd_rs::flags::parse(
            cmd_rs::specs::LS,
            rest,
        )?)),
        "doc" => Some(cmd_rs::commands::doc(&cmd_rs::flags::parse(
            cmd_rs::specs::DOC,
            rest,
        )?)),
        "lint" => Some(cmd_rs::commands::lint(&cmd_rs::flags::parse(
            cmd_rs::specs::LINT,
            rest,
        )?)),
        "diff" => Some(cmd_rs::commands::diff(&cmd_rs::flags::parse(
            cmd_rs::specs::DIFF,
            rest,
        )?)),
        _ => None,
    }
}

fn print(done: &Done) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    if stdout
        .write_all(&done.stdout)
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::from(done.code)
}

fn fallback() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().collect();
    crate::original::run(&argv[1..])
}
