//! Glue from the front door to the Rust port. Every command line goes through `cobra_rs::answer`,
//! which reproduces cobra/pflag (routing, root usage, help, flag and argument errors,
//! completion scripts, `version`, external `tbls-<name>` subcommands) and hands the commands that
//! run (`doc out ls lint diff coverage`) to `cmd_rs::commands`. A case the port does not cover
//! goes back to the original with `crate::original::run(&argv[1..])`.

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use clap::ArgMatches;
use cmd_rs::answer::Fail;
use cobra_rs::Outcome;

pub fn run(_command: &str, _matches: &ArgMatches) -> ExitCode {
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
        Outcome::Done(done) => print(&done.stderr, &done.stdout, done.code),
        Outcome::External(ext) => {
            cmd_rs::golog::flush();
            let done = ext.run();
            print(&done.stderr, &done.stdout, done.code)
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
                Ok(done) => print(&[], &done.stdout, done.code),
                Err(_) => fallback(),
            }
        }
        Outcome::Decline(_) => fallback(),
    }
}

/// cobra writes its stderr (usage after an error, warnings) before what goes to stdout.
fn print(stderr: &[u8], stdout: &[u8], code: u8) -> ExitCode {
    cmd_rs::golog::flush();
    if !stderr.is_empty() {
        let mut e = std::io::stderr().lock();
        if e.write_all(stderr).and_then(|()| e.flush()).is_err() {
            return ExitCode::FAILURE;
        }
    }
    let mut o = std::io::stdout().lock();
    if o.write_all(stdout).and_then(|()| o.flush()).is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(code)
}

fn fallback() -> ExitCode {
    cmd_rs::golog::discard();
    let argv: Vec<OsString> = std::env::args_os().collect();
    crate::original::run(&argv[1..])
}
