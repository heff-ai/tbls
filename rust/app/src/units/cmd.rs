//! Glue from the front door to `cmd-rs`: parse the arguments, call `cmd_rs::port`,
//! print what the original prints and return its exit code. A case the port does not
//! cover yet goes back with `crate::original::run(&argv[1..])`.

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use clap::ArgMatches;

pub fn run(command: &str, matches: &ArgMatches) -> ExitCode {
    let args: Vec<&OsString> = matches
        .get_many::<OsString>("args")
        .into_iter()
        .flatten()
        .collect();
    match command {
        // cobra's `version` takes no flags of its own; extra words, `-h` and unknown flags
        // are the original's (help text, flag errors).
        "version" if args.is_empty() => {
            let mut out = String::new();
            cmd_rs::port::version(&mut out);
            print(&out)
        }
        _ => fallback(),
    }
}

fn print(out: &str) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn fallback() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().collect();
    crate::original::run(&argv[1..])
}
