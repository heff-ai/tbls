//! Glue from the front door to the Rust port. Every command line goes through `cobra_rs::answer`,
//! which reproduces cobra/pflag (routing, root usage, help, flag and argument errors,
//! completion scripts, `version`, external `tbls-<name>` subcommands) and hands the commands that
//! run (`doc out ls lint diff coverage`) to `cmd_rs::commands`. A case the port does not cover
//! goes back to the original with `crate::original::run(&argv[1..])`.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::ArgMatches;
use cmd_rs::answer::Fail;
use cobra_rs::Outcome;

pub fn run(_command: &str, _matches: &ArgMatches) -> ExitCode {
    // What Go's runtime and `os` package set up before main: fd 1/2's blocking mode, SIGPIPE
    // (a write to a broken fd 1 or 2 kills) and SIGXFSZ (dropped: writes fail with EFBIG).
    gostdio::init();
    let Some(argv) = std::env::args_os()
        .map(|a| a.into_string().ok())
        .collect::<Option<Vec<String>>>()
    else {
        return fallback();
    };
    // What Go's package init functions write to stderr comes before everything else.
    if cmd_rs::golog::init().is_err() {
        return fallback();
    }
    let env = cobra_rs::Env::from_process();
    let mut loader = |c: &mut config_rs::Config| {
        cmd_rs::source::schema_from_json_or_dsn(c).map_err(|f| match f {
            Fail::Go(m) => schema_rs::Error::Go(m),
            Fail::Decline(r) => schema_rs::Error::Unsupported(r),
        })
    };
    match cobra_rs::answer(&argv, &env, &mut loader) {
        Outcome::Done(done) => print(&done),
        Outcome::External(ext) => {
            cmd_rs::golog::flush();
            let done = ext.run();
            print(&done)
        }
        Outcome::Run(r) => {
            let p = cmd_rs::flags::Parsed::from_cobra(&r.parsed);
            let answer = match r.command {
                "doc" => cmd_rs::commands::doc(&p),
                "out" => cmd_rs::commands::out(&p),
                "ls" => cmd_rs::commands::ls(&p),
                "lint" => cmd_rs::commands::lint(&p),
                "diff" => cmd_rs::commands::diff(&p),
                "coverage" => cmd_rs::commands::coverage(&p),
                _ => return fallback(),
            };
            match answer {
                Ok(done) => {
                    cmd_rs::golog::flush();
                    ExitCode::from(stdout(&done.stdout, done.code, done.stdout_checked))
                }
                Err(_) => fallback(),
            }
        }
        Outcome::Decline(_) => fallback(),
    }
}

/// What cobra and tbls print, in Go's order: stderr (usage after an error, warnings) before
/// stdout, except where `stdout_first` says otherwise (`__complete`). Go ignores these write
/// errors (`fmt.Fprint`, cobra's `Print*`) unless `stdout_checked`; EPIPE on fd 1 or 2 kills
/// the process with SIGPIPE (`gostdio`).
fn print(done: &cobra_rs::Done) -> ExitCode {
    cmd_rs::golog::flush();
    let code = if done.stdout_first {
        let code = stdout(&done.stdout, done.code, done.stdout_checked);
        stderr(&done.stderr);
        code
    } else {
        stderr(&done.stderr);
        stdout(&done.stdout, done.code, done.stdout_checked)
    };
    ExitCode::from(code)
}

fn stderr(bytes: &[u8]) {
    if !bytes.is_empty() {
        gostdio::print(gostdio::Stream::Stderr, bytes);
    }
}

/// Writes the command's stdout and returns its exit code. With `checked`, Go returns the write
/// error from `RunE` (`errors.WithStack`) and `printError` prints it with `fmt.Println`, on the
/// same stdout (a partial write stays), so the exit code becomes 1.
fn stdout(bytes: &[u8], code: u8, checked: bool) -> u8 {
    if bytes.is_empty() && !checked {
        return code;
    }
    match gostdio::write(gostdio::Stream::Stdout, bytes) {
        Ok(()) => code,
        Err(e) if checked => {
            gostdio::print(gostdio::Stream::Stdout, format!("{e}\n").as_bytes());
            1
        }
        Err(_) => code,
    }
}

fn fallback() -> ExitCode {
    cmd_rs::golog::discard();
    let argv: Vec<OsString> = std::env::args_os().collect();
    crate::original::run(&argv[1..])
}
