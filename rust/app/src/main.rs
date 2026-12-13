mod original;
mod units;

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

/// Every command line goes to the cmd unit: cobra-rs routes the whole argv (subcommands,
/// pflag parsing, help, completion, external `tbls-<name>` subcommands and every error cobra
/// prints), so no pre-parser is needed. There is no original to fall back to.
fn run() -> ExitCode {
    original::report_fallbacks();
    units::dispatch()
}
