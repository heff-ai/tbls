mod cli;
mod original;
mod units;

use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    original::report_fallbacks();
    let argv: Vec<OsString> = std::env::args_os().collect();
    if std::env::var_os("RUST_ANYTHING_MODE").is_none_or(|mode| mode != "old") {
        match cli::command().try_get_matches_from(&argv) {
            Ok(matches) => {
                let (command, sub) = matches.subcommand().unwrap_or((cli::ROOT, &matches));
                if let Some(code) = units::dispatch(command, sub) {
                    return code;
                }
            }
            // The clap pre-parser only routes, and rejects shapes pflag accepts (`--format=json`,
            // `-o=x`, `--force=true`). The cmd unit parses the whole argv with cobra-rs, which
            // reproduces pflag, so route those to it rather than to the original.
            Err(_) => {
                if let Ok(root) = cli::command().try_get_matches_from([cli::ROOT])
                    && let Some(code) = units::dispatch(cli::ROOT, &root)
                {
                    return code;
                }
            }
        }
    }
    original::run(&argv[1..])
}
