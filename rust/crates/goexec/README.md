# goexec

Go 1.27.3 `os/exec` as tbls' `datasource.AnalyzeWithExtDriver` uses it to run an external
database driver `tbls-driver-<scheme>` (README "External database driver"; approved
extensibility, ADR-011 exception 2). Used by `cmd-rs/src/extdriver.rs` (run + decode) and
`datasource-rs` (the `PATH` lookup's executable check).

What the child sees, as with Go:

| | Go | here |
|---|---|---|
| lookup | `safeexec.LookPath`: `PATH` entries (empty = `.`), `findExecutable` = stat, not a directory, `faccessat(X_OK, AT_EACCESS)` (ENOSYS/EPERM: mode bits) | `find_executable` (same calls); a match without `/` fails with Go's `ErrDot` text in `datasource-rs` |
| argv | `[bin]` | `[bin]` |
| environment | `os.Environ()` (startup `envp`, later duplicates of a name dropped by `copyenv`, `os.Setenv` in place / appended), `+ TBLS_DSN=<url>`, `dedupEnv` (last wins, NUL rejected) | same order and bytes; startup `envp` from `/proc/self/environ` (Linux; entries without `=` kept), `std::env::vars_os` elsewhere; `os.Setenv` calls are the overlay `cmd-rs/src/source.rs` keeps |
| stdin | `/dev/null` | `/dev/null` |
| stdout | `os.Pipe` into a `bytes.Buffer`: Linux `pipe2(O_CLOEXEC)` (`pipe2: <errno>`); darwin `pipe` then `fcntl(FD_CLOEXEC)` on both ends under `syscall.ForkLock` (`pipe: <errno>`) | the same calls and texts per OS (`src/sys.rs` `os_pipe`; a crate-local fork lock is held for reading around `pipe` + `FD_CLOEXEC` and for writing around the spawn), read to EOF, then `waitpid` |
| stderr | `os.Stderr` (fd 2, close-on-exec cleared) | fd 2 (`dup2(2, 2)`) |
| signals | mask = tbls' startup mask; Go-handled signals reset to `SIG_DFL`; `SIGHUP`/`SIGINT` and the `_SigDefault` job-control signals inherited | `posix_spawn` with `SETSIGMASK` (current = startup mask) and `SETSIGDEF` (the Go-handled set from `runtime/sigtab_linux_generic.go` / `signal_darwin.go`, real-time signals included) |
| errors | `open /dev/null: ..`, `pipe2: ..`, `exec: environment variable contains NUL`, `fork/exec <bin>: <errno>`, `exit status N`, `signal: <name>[ (core dumped)]` | same texts (`gosys` errno/signal tables) |

`run_inherit` is `exec.Command(bin, args...)` with `Env = envs` and `Stdin`/`Stdout`/`Stderr`
set to `os.Stdin`/`os.Stdout`/`os.Stderr`, as tbls' root command runs an external subcommand
`tbls-<name>` (`cmd/root.go`; used by `cobra-rs/src/external.rs` on Unix): argv
`[bin, args...]` as bytes, the environment in Go's order (`go_environ` of the startup
environment plus `TBLS_DSN`, `TBLS_CONFIG_PATH`, `TBLS_SCHEMA`, then `dedupEnv`), fds 0-2
passed through (`dup2(i, i)` clears close-on-exec), the same signal mask and defaults, and
the wait status for `(*os.ProcessState).String()`; a start failure is the errno for
`fork/exec <bin>: <errno text>`. `std::process::Command` sorted the subcommand's environment
(found by `cobra-rs/tests/probes/argv_bytes_adv.py`, 2026-12-11); tested in `tests/run.rs`.

Proof: `cmd-rs/tests/probes/extdriver_e2e.py` runs scripted drivers (a probe reporting argv0,
stdin, environ bytes, signal masks, open fds and cwd; valid schemas through every command;
bad JSON; exit codes; signals; missing, non-executable, directory, no-shebang and
bad-interpreter drivers; relative `PATH` entries; huge output; stderr noise; duplicate and
`=`-less environment entries via `launch.go.txt`) through Go `./tbls` and the Rust front door.

Platforms: Linux is proved by the probe above; darwin (x86_64, aarch64) type-checks and lints
clean (`cargo clippy --all-targets --target {x86_64,aarch64}-apple-darwin -- -D warnings`) but
was never run on a Mac. Live checks needed there: the probe's cases through Go `./tbls` and the
front door (child fds, signal mask and dispositions with darwin's `sigtable`, `posix_spawn`
errors as `fork/exec` texts, `WCOREDUMP`), with a driver started while the pipe is open.
`libc`/`nix` and the two `unsafe` calls are recorded in ADR-011 (exception 2).

windows (2026-12-11, wave 9 B2): `run_capture_stdout` (external drivers) and `run_inherit`
(external subcommands) run through the same `CreateProcessW` runner as `run_spec`
(`src/win.rs`: Go's command line from `syscall.EscapeArg`, `Cmd.Env` after `dedupEnv`, stdin
`NUL` or inherited, stdout pipe or inherited), a start failure as `fork/exec <bin>: <FormatMessageW
text>`, the exit status as `exit status N` (`0x...` from 0x10000); `find_executable` is Go's
windows `chkStat` (exists, not a directory). The callers still decline on windows
(`datasource-rs` external drivers, `cobra-rs` subcommands other than `.exe`/`.com` under an
absolute `PATH` entry): their owners can now drop those declines.

Wave 11 (no Go fallback): every failure is Go's text. posix_spawn file actions, attributes,
the signal mask and descriptor moves failing (resource errors Go meets in `syscall.forkExec`)
are `fork/exec <path>: <errno>`; a NUL in the path or an argument is `fork/exec <path>:
invalid argument`, in the environment `exec: environment variable contains NUL`; `waitpid`/
`waitid` errors are `wait: <errno>`; a failed read of the driver's stdout is `read |0:
<errno>`; windows converts path, arguments and environment with U+FFFD for bytes that are not
UTF-8 (Go's `UTF16FromString`) instead of stopping. A wait status is exited or signaled
(no `WUNTRACED`); a bare command name is a caller bug (`debug_assert!`). Only
`cfg(not(any(unix, windows)))` keeps `Unsupported` (no tbls target). `DEBUG=1` declines before the driver runs (Go's error would carry stack traces), so
the fallback does not run the driver twice.

`unsafe` is confined to `src/sys.rs`: `sigaddset` for real-time signals (nix's `Signal` has no
variants for them) and `waitpid` with the raw status (nix rejects real-time termination
signals).

## The general runner (ADR-020, 2026-12-11)

`run_spec(&Spec)` is `exec.CommandContext(ctx, name, args...)` + `Start` + `Wait` for the
authentication integrations Go runs (AWS `credential_process`, `gh auth token`, the
`databricks` and `az` CLIs, the browser opener): `Spec.path` is the resolved path
(`command_path(name, PATH)`: a name that is its own base name goes through `look_path`, Go's
`exec.LookPath` with the `ErrDot` error for matches in relative `PATH` entries, any other name
is used as given), `argv` includes argv[0] (the name as given), the environment is `Cmd.Env`
before `dedupEnv`, stdin `/dev/null` or fd 0, stdout and stderr a pipe or fd 1 / fd 2 (Go's
order of setup: stdin, stdout pipe, stderr pipe), the same signal mask and defaults as above,
and an optional deadline after which the child is sent SIGKILL (`Cmd.Cancel`); `Wait` reaps the
child (`waitid(WNOWAIT)` first, so the kill never hits a reused pid), then reads the pipes to
EOF as Go does without `WaitDelay` (a grandchild holding stdout keeps it waiting).
`Finished::wait_error()` is `Cmd.Wait`'s error text. `safeexec_look_path` is
`github.com/cli/safeexec`'s lookup (ErrDot accepted). Windows: `look_path` follows safeexec
(`PATHEXT`, no current directory; os/exec also tries the current directory with `ErrDot`) and
`run_spec` uses `CreateProcessW` through `std::process` with the arguments joined by
`windows_escape_arg` (Go's `syscall.EscapeArg`) and passed raw; neither was run on Windows.
Tests: `tests/run.rs` `run_spec_argv0_stderr_timeout_lookpath`; end to end in the probes of
`crates/awscore`, `datasource-github-rs`, `drivers-databricks-rs` and `drivers-snowflake-rs`.
