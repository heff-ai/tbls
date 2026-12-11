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

Not reproduced (declines, nothing started): platforms without Go tables in `gosys`, Windows
(`datasource-rs` declines external drivers there), a wait status that is neither exited nor
signaled. `DEBUG=1` declines before the driver runs (Go's error would carry stack traces), so
the fallback does not run the driver twice.

`unsafe` is confined to `src/sys.rs`: `sigaddset` for real-time signals (nix's `Signal` has no
variants for them) and `waitpid` with the raw status (nix rejects real-time termination
signals).
