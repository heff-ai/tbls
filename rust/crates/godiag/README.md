# godiag

What the Rust tbls prints where the Go original prints Go-runtime-only diagnostics. Pure Rust
(`regex` only), no `unsafe`, no `panic!`/`unwrap` on any path.

## `crash`: Go panics as ordinary error paths (ADR-024, D7)

Where Go panics (index out of range, nil dereference, `template.Must`, `strings.Repeat` with a
negative count, a slice bound that wrapped, ...) or dies of a stack overflow, the site calls
`godiag::crash::{panic, index_out_of_range, slice_bounds, nil_dereference, stack_overflow}`,
which records the crash (the first one of the process wins, as in Go) and returns a reason,
and then returns its crate's ordinary "stop" error (`Unsupported(reason)`, passed up
unchanged by every layer). The front door (`rust/app/src/units/cmd.rs`) asks `crash::take()`
and prints what Go printed on stdout before the panic, then `Crash::stderr()`:

- `panic: <value>` (Go's `printpanicval`: newlines in the value indented by a tab;
  `Recovered` gives Go's ` [recovered]` form),
- for a stack overflow Go's first line and its `fatal error: stack overflow` line,

and exits 2. Not printed, deliberately: the goroutine dump and Go's `[signal SIGSEGV ...]` /
`runtime: sp=...` lines (addresses that differ between runs, Go file names).

## `debug`: `DEBUG=1` diagnostics (ADR-025, D5)

`enabled()` reads `DEBUG` as tbls' `printError` does (`strconv.ParseBool`, non-empty).
`raised(msg)` records an error where it is raised, with a `std::backtrace::Backtrace`
captured by `force_capture` (only while `DEBUG` is on; at most 64 records). `report(msg)`
returns the stderr diagnostic printed after the error line: the error chain (the recorded
messages the final message ends with, outermost first) and the backtrace of the innermost
recorded raise site (or of the print site when none was recorded), trimmed of the capture
machinery and the runtime's start-up frames. `install_panic_hook()` makes a Rust panic (a
port bug) print a redacted message and backtrace under `DEBUG`.

Raise sites are recorded in `config-rs` (`go_err`), `cmd-rs` (errors entering the command
layer, `printError` of `out`/`doc`, external drivers) and `cobra-rs` (`printError`, external
subcommands); errors of other crates carry the backtrace of the point where they enter
`cmd-rs`. Frames have function names in release builds (Cargo's default keeps the symbol
table) and file:line in debug builds.

## `redact`: no credentials in diagnostics

`redact(text)` (used for every line of `debug`'s output) removes URL passwords and userinfo
(the userinfo ends at the last `@` of the authority, as in Go's `url.Parse`, so an unescaped
`@` in a password is hidden; an unescaped `/`, `?` or `#` in a password, which Go reports as
`invalid port ":<prefix>" after host`, is hidden together with that echoed prefix),
go-sql-driver `user:pass@`, secret `key=value`/`key: value`/JSON pairs, credential headers,
`Bearer`/`Basic` credentials, PEM private keys, JWTs, well-known token formats and the values
of secret-looking environment variables. The rules and their tests are in `src/redact.rs`.

## Proof

- Unit tests (`cargo test`): crash formatting, first-crash-wins, redaction rules (passwords,
  userinfo, key/value pairs, JSON, headers, PEM keys, JWTs, tokens, environment values,
  idempotence), the error chain and backtrace trimming.
- Front door vs `./tbls`: `rust/cmd-rs/tests/probes/crash_order.py` (crash, map-order and
  DEBUG cases), `rust/config-rs/tests/probes/panic_corpus.py` (820 goccy/go-yaml panics).
