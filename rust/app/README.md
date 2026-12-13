# tbls (Rust)

The standalone tbls binary: the whole CLI in Rust, with no Go original behind it. It was the
`rust-anything` front door until the app lift (2026-12-13); the Go fallback, the
`RUST_ANYTHING_MODE` / `RUST_ANYTHING_UNIT_CMD` kill switches and the `clap` pre-parser are
gone.

## How a command line runs

`main.rs` starts one thread with a large stack (Go's goroutines grow to 1 GB) and calls
`units::dispatch()`, which hands the OS's argv to `units/cmd.rs`:

1. `cobra_rs::answer_os` reproduces cobra/pflag: routing, flag parsing and errors, help and
   usage, `version`, `completion`, `__complete`, and external `tbls-<name>` subcommands.
2. `doc`, `out`, `ls`, `lint`, `diff` and `coverage` run in `cmd-rs` (`cmd_rs::commands`) over
   the data sources (`datasource-rs` and the `drivers-*-rs` crates) and outputs
   (`output-*-rs`).
3. What is printed and the exit code are Go's (stdout/stderr order, `printError`, SIGPIPE on a
   broken pipe, `DEBUG=1` diagnostics).

A command the port cannot answer has no fallback: a recorded Go crash prints Go's first panic
line (exit 2, ADR-024); anything else is a port bug and prints `tbls: internal error:
<reason>` on stderr, exit 1. `tests/no_fallback.rs` fails the build's tests if a route back
to Go, a kill switch or a decline constructor reappears.

The only programs it ever starts are the approved extensibility features (ADR-011): external
subcommands `tbls-<name>` and external drivers `tbls-driver-<name>` found on `PATH`, plus the
external credential helpers ADR-020 lists (only when configured).

## Build

```sh
cargo build --release              # target/release/tbls (symbols stripped)
cargo build --release --target x86_64-pc-windows-gnu   # MinGW toolchain installed here
cargo clippy --target x86_64-apple-darwin -- -D warnings  # macOS: check only, no SDK here
cargo test                         # includes tests/no_fallback.rs
```

Sizes (2026-12-13): Linux x86_64 37.6 MB, windows-gnu 42.5 MB (Go's release builds: about
100 MB). Pure Rust: no C library is compiled; the only OS bindings are the approved ones
(libc, nix, windows-sys, Security.framework / CoreFoundation on macOS).

## Verify

```sh
cp rust/app-cases/files/testdata/testdb.sqlite3 testdata/testdb.sqlite3
rust-anything app replay . --build rust/app/target/release/tbls   # every case must match
python3 rust/scripts/wine_compare.py <go tbls.exe> <rust tbls.exe> <scratch dir>  # windows
```

The replay needs the database containers of `compose.yml` (see `rust/HANDOFF.md`, "Before
running anything"). It does not need Go: the recorded cases hold Go's answers.
