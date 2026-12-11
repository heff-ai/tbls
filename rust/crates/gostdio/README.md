# gostdio

Go 1.27.3's writes to `os.Stdout` and `os.Stderr`, as tbls makes them, for the Rust front door
(`rust/app`), `cobra-rs` and `cmd-rs`, which build their output in memory and write it at the
end.

| Go | Here |
|---|---|
| `(*os.File).Write` on fd 1/2: `poll.FD.Write` retries `EINTR`, continues after a partial write, 1 GiB chunks | [`write`] |
| `EAGAIN`: waits when the descriptor was non-blocking at start (`os.NewFile` → `kindNonBlock`, pollable); a blocking one returns the error | `nonblocking_at_start` recorded by [`init`] |
| `os.epipecheck`: `EPIPE` on fd 1 or 2 → `sigpipe()` → `dieFromSignal(SIGPIPE)`, also when SIGPIPE was ignored by the parent | `die_of_signal(SIGPIPE)` |
| `*PathError` text `write /dev/stdout: <errno>` (`io.ErrUnexpectedEOF` for a zero-byte write) | `WriteError::text` (errno texts from `gosys`) |
| `fmt.Fprint*`, cobra's `Print*`, tablewriter: the error is dropped | [`print`] |
| runtime `SIGPIPE` handler: kernel SIGPIPE for other descriptors is dropped | `init`: a handler that dies when fd 1 or 2 is a broken pipe (a write through `std::io` elsewhere), returns otherwise |
| runtime `SIGXFSZ` handler (`_SigNotify`, dropped): writes past `RLIMIT_FSIZE` fail with `EFBIG`; exec resets it to the default | `init`: a no-op handler (a handler, not `SIG_IGN`, so children get the default as Go's do) |
| `EPIPE` on a file Go opened itself (`out -o /dev/stderr`, `completion -o /dev/stdout`, `BASH_COMP_DEBUG_FILE=/dev/stdout`, `tbls doc`'s files) is the write's error even when the path reopens a broken fd 1 or 2 | [`file_writes`]: a thread-local scope the `SIGPIPE` handler honours (the kernel raises it on the writing thread) |
| Go prints as it goes (`tbls doc`'s paths between file writes; init-time log lines) | [`probe`] / [`Deferred`]: at Go's write point, die of SIGPIPE when the write would meet `EPIPE` now (a pipe or FIFO without reader, a socket whose peer is gone) |

Any other outcome of a Go write at that point (success, `ENOSPC`, `EBADF`, `EFBIG`) is ignored
by Go or gives the same bytes when written later, and a reader that closes the pipe while the
program runs makes Go's own outcome depend on timing; the buffered order is one of Go's
possible schedules.

What the callers do with it (`rust/app/src/units/cmd.rs`, `cobra-rs` `Done::stdout_first` /
`stdout_checked`, `cmd-rs` `Done::stdout_checked`):

| Path | Go on a failing stdout | Port |
|---|---|---|
| `version`, help, usage, `ls`, `coverage` (table), `lint`, `diff`, `doc` paths, `out -t yaml/config`, `__complete`, printed errors | write error ignored, exit code unchanged | `print` |
| `completion bash/zsh/fish/powershell`, `out -t json/md/dot/plantuml/mermaid/xlsx/svg/png/jpg`, `coverage -t json` | the write error is `RunE`'s error: `printError` prints `write /dev/stdout: <errno>` on the same stdout, exit 1 | `stdout_checked` |
| `__complete` | completions on stdout, then `Completion ended with directive` on stderr | `stdout_first` |
| everything else | stderr (cobra errors, warnings) before stdout | default order |
| external `tbls-<name>` | the TBLS_SCHEMA warning on stderr before the subcommand starts (EPIPE kills before it runs) | `print` in `External::run` |
| the Go original (front-door fallback) died of a signal | | the front door dies of the same signal |
| loggers that write while the command runs (`awscore`'s `SDK ... WARN`) | `log.Logger` on `os.Stderr`: one write per line, error dropped | `print` |

Files written past `RLIMIT_FSIZE` (`completion -o`, the TBLS_SCHEMA temp file) fail with Go's
`write <path>: file too large` (cobra-rs).

## Proof

`rust/scripts/stdio_harness.py` runs 88 command lines (root, help, usage, flag errors,
`version`, `completion` x4 and `-o`, `__complete`, `ls`, `ls -l`, `coverage` text/json, `out`
in every format to stdout and with `-o`, `doc`, `lint` pass/fail, `diff` with and without
differences, errors, external subcommands with and without TBLS_SCHEMA and its warning,
init-time log lines (`DATABRICKS_LOG_LEVEL`), and drivers logging to stderr while they run
against fake servers: aws-sdk-go-v2's checksum WARN, go-sql-driver's `unexpected EOF`; `-o
/dev/stderr` / `-o /dev/stdout` and `BASH_COMP_DEBUG_FILE` naming fd 1 or 2 or a file) with
stdout and/or stderr on `/dev/full`, a closed pipe (SIGPIPE inherited default and ignored),
`/dev/null` opened read-only (EBADF), a closed descriptor, a 4 KiB pipe whose reader takes 0 or
100 bytes and closes it, a regular file under `RLIMIT_FSIZE` 0/100/5000 bytes (partial writes,
EFBIG; every file the command writes is limited too), a non-blocking pipe whose reader starts
late (EAGAIN), both streams on one pipe, and the two streams broken in different ways
(`/dev/full`, EPIPE, EBADF, closed, mixed); it compares exit code or signal, every byte that
reached a working stream, the files written and what is left in `TMPDIR`.

Latest full run (2026-12-11, Linux, after the verifier's `file_writes` fix): 3,116
comparisons, 3,073 identical, 36 declined (`doc` x4 and `out -t xlsx` to stdout and `-o`, each
under `RLIMIT_FSIZE`), 2 mismatched, 5 KNOWN (`mysql-log` with stderr on `/dev/full` or
`RLIMIT_FSIZE` 0, below), 316 skipped (an early-closing reader the output does not overflow: the
outcome depends on timing in Go too). The 2 mismatches were the harness's (`ext-dsn` under
`RLIMIT_FSIZE` 100 cut the message inside the run's random scratch directory name, now
normalised) and the re-run of the `ext*` cases is 140/140 identical; `ext-big` on the
non-blocking pipe is skipped (the subcommand's own EAGAIN failures depend on timing, Go's
runs alone vary). Before the fix, `out -o /dev/stderr` (every checked format) and
`BASH_COMP_DEBUG_FILE=/dev/stdout` with that descriptor a broken pipe died of SIGPIPE where Go
prints `write /dev/stderr: broken pipe` and exits 1.

Crates that write to stderr themselves must not use `eprintln!`/`eprint!`: they panic (exit
101) when the write fails, where Go drops the error. `std::io::stderr().write_all` with the
error ignored matches Go except on a stderr that was non-blocking at start and is full (Go
waits, `std::io` drops the line); `gostdio::print` is exact. Open (crates owned elsewhere,
2026-12-11): `drivers-mysql-rs` `src/proto.rs` (`eprintln!`, the harness's `mysql-log` case,
listed as KNOWN), `drivers-databricks-rs` `src/env.rs` `log` (`eprintln!`); `std::io` in
`goslog` (`sink.rs`, `prelude.rs`), `drivers-snowflake-rs` `src/log.rs`,
`drivers-postgres-rs` `src/pq/conn.rs` (the `.pgpass` warning).

Transient errors (a write that fails and a later one that succeeds, e.g. `EAGAIN` on a
descriptor made non-blocking by another process after tbls started) lose different bytes: Go
writes each `Fprint` separately, the port writes each stream once. Persistent errors are exact.

## Platforms

Linux is proved. darwin type-checks (`fstat`/`poll` on the same rules; a pipe without reader
may report `POLLHUP` there, which counts as broken). Windows writes through `std::io` (Go has
no SIGPIPE there); not verified on a windows machine.
