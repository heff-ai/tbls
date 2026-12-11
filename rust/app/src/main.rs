mod cli;
mod original;
mod units;

use std::ffi::OsString;
use std::process::ExitCode;

/// Go's goroutines grow their stacks up to 1 GB, so Go code that recurses (YAML nesting,
/// template recursion, deep schemas) only fails at that limit. A Rust frame of the ports
/// takes up to about ten times the stack of its Go frame, so the command runs on a thread
/// with the largest of these stacks the OS grants (reserved lazily: only what is used is
/// committed), and recursion Go completes completes here; the ports check the thread's real
/// stack bounds (`gostack`) and report Go's stack overflow at its end. Same sizes as
/// `gostack::LARGE_STACKS`.
#[cfg(target_pointer_width = "64")]
const COMMAND_STACKS: &[usize] = &[
    16 << 30,
    8 << 30,
    4 << 30,
    2 << 30,
    1 << 30,
    256 << 20,
    64 << 20,
];
#[cfg(not(target_pointer_width = "64"))]
const COMMAND_STACKS: &[usize] = &[256 << 20, 64 << 20];

fn main() -> ExitCode {
    for &size in COMMAND_STACKS {
        let started = std::thread::Builder::new()
            .name("main".into())
            .stack_size(size)
            .spawn(run);
        if let Ok(handle) = started {
            return match handle.join() {
                Ok(code) => code,
                Err(p) => std::panic::resume_unwind(p),
            };
        }
    }
    // No thread could be started (address space limits): run on the main thread.
    run()
}

fn run() -> ExitCode {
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
