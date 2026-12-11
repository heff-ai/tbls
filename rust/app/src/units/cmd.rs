//! Glue from the front door to the Rust port. Every command line goes through `cobra_rs::answer`,
//! which reproduces cobra/pflag (routing, root usage, help, flag and argument errors,
//! completion scripts, `version`, external `tbls-<name>` subcommands) and hands the commands that
//! run (`doc out ls lint diff coverage`) to `cmd_rs::commands`. A case the port does not cover
//! goes back to the original with `crate::original::run(&argv[1..])`. Arguments are the OS's
//! (Go keeps argv as bytes): `cobra_rs::answer_os` runs words that are not UTF-8 as an escaped
//! run (`config_rs::argbytes`), and the commands decline what they cannot use as bytes.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::ArgMatches;
use cmd_rs::answer::Fail;
use cobra_rs::Outcome;

pub fn run(_command: &str, _matches: &ArgMatches) -> ExitCode {
    // What Go's runtime and `os` package set up before main: fd 1/2's blocking mode, SIGPIPE
    // (a write to a broken fd 1 or 2 kills) and SIGXFSZ (dropped: writes fail with EFBIG).
    gostdio::init();
    // DEBUG=1: a Rust panic (a port bug) prints a redacted backtrace (ADR-025).
    godiag::debug::install_panic_hook();
    let argv: Vec<OsString> = std::env::args_os().collect();
    // What Go's package init functions write to stderr comes before everything else.
    if cmd_rs::golog::init().is_err() {
        return fallback();
    }
    let env = cobra_rs::Env::from_process();
    // cobra_rs::SchemaLoader's contract for an escaped run: escapes in a Go message stand for
    // argument bytes, so a message that holds a real U+10FF80..U+10FFFF (a file's or a
    // database's text) declines.
    let mut loader = |c: &mut config_rs::Config| {
        let escaped = c.escaped();
        cmd_rs::source::schema_from_json_or_dsn(c).map_err(|f| match f {
            Fail::Go(m) if escaped && config_rs::argbytes::has_escapes(&m) => {
                schema_rs::Error::Unsupported("a message holding U+10FF80..U+10FFFF".into())
            }
            Fail::Go(m) => schema_rs::Error::Go(m),
            Fail::GoBytes(b) => {
                let text = if escaped {
                    config_rs::argbytes::escape(&b)
                } else {
                    String::from_utf8(b).ok()
                };
                match text {
                    Some(m) => schema_rs::Error::Go(m),
                    None => schema_rs::Error::Unsupported("a message that is not UTF-8".into()),
                }
            }
            Fail::Decline(r) => schema_rs::Error::Unsupported(r),
        })
    };
    let outcome = cobra_rs::answer_os(&argv, &env, &mut loader);
    // ADR-024: where Go panics, the port recorded the crash and stopped; Go's first line is
    // printed instead of anything cobra would have printed.
    if !matches!(outcome, Outcome::Run(_))
        && let Some(c) = godiag::crash::take()
    {
        return crash(&[], &c);
    }
    match outcome {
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
                // A crash part way: what Go printed before it, then the crash (exit 2).
                Ok(done) if done.code == godiag::crash::EXIT_CODE => match godiag::crash::take() {
                    Some(c) => crash(&done.stdout, &c),
                    None => finish(&done),
                },
                Ok(done) => finish(&done),
                Err(_) => match godiag::crash::take() {
                    Some(c) => crash(&[], &c),
                    None => fallback(),
                },
            }
        }
        Outcome::Decline(_) => fallback(),
    }
}

/// A finished command: stdout (checked where Go checks it), then the `DEBUG` diagnostic on
/// stderr (ADR-025).
fn finish(done: &cmd_rs::answer::Done) -> ExitCode {
    cmd_rs::golog::flush();
    let code = stdout(&done.stdout, done.code, done.stdout_checked);
    stderr(&done.stderr);
    ExitCode::from(code)
}

/// Go's death by panic (ADR-024): what it printed on stdout before, then the first line of
/// the panic on stderr (no goroutine dump), exit 2.
fn crash(before: &[u8], c: &godiag::crash::Crash) -> ExitCode {
    cmd_rs::golog::flush();
    stdout(before, 0, false);
    stderr(&c.stderr());
    ExitCode::from(godiag::crash::EXIT_CODE)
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
