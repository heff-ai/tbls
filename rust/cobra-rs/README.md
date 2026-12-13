# cobra-rs

What spf13/cobra v1.10.2 and spf13/pflag v1.0.9 do for tbls' command tree (`cmd/*.go`):
routing (`Find`, `stripFlags`), pflag parsing and its error texts, help and usage, argument
checks, `version`, `completion` (and `-o FILE`), the `__complete` protocol, the root command
(`--when`, `-c`, `--dsn`, unknown commands and flags) and external `tbls-<name>`
subcommands. `answer`/`answer_os` cover a whole command line; `Outcome::Run` hands `doc out
ls lint diff coverage` to `cmd-rs`. `Outcome::Decline` is left only as the stop of a recorded
Go crash (`godiag::crash`: an empty argv, a `--when` panic) or of another crate's loader; the
front door prints the crash (exit 2) or, until app lift, hands anything else to the original.

## Arguments that are not UTF-8 (`answer_os`)

Go keeps `os.Args` and the environment as bytes. The front door passes the OS's arguments to
`cobra_rs::answer_os(&[OsString], ...)`:

- every argument UTF-8 (and `TBLS_DSN`/`TBLS_DOC_PATH` UTF-8): `answer`, as before;
- otherwise, on Unix, an **escaped run**: words are parsed as Go strings (bytes) and the
  values handed on are `String`s in which each byte Go's `utf8.DecodeRune` rejects is the
  character U+10FF00+byte (`config_rs::argbytes`; lossless, ASCII untouched, so
  `filepath.Clean`/`Join`/`Abs`, `PickOption` and `strings.Split` on ASCII separators give
  Go's answer on the escaped text). Since wave 11 the mapping is collision-free (a real
  U+10FF80..U+10FFFF is carried as its four bytes' escapes), and a run is also escaped when an
  argument, `TBLS_DSN`, `TBLS_DOC_PATH` or the working directory holds such a character or is
  not UTF-8, so every Go string of the run shares one convention. On windows the arguments
  are the UTF-8 of the UTF-16 words (an unpaired surrogate is U+FFFD, as Go's
  `UTF16ToString`).

Answered as Go's bytes in an escaped run (proved by `tests/probes/argv_bytes.py`):

- pflag (`pflag::parse_bytes`, on bytes for every run): `unknown flag: --<bytes>`,
  `unknown shorthand flag: 'Ã' in -<bytes>` (pflag quotes `string(byte)`'s first byte),
  `bad flag syntax`, `flag needs an argument`, `invalid argument "<%q>" ...` with
  `strconv.Quote` of the bytes (`\xff` per invalid byte, Go's `DecodeRune` widths: an
  overlong or a surrogate is one `\x` per byte), `strconv.ParseBool`/`ParseInt` and
  `encoding/csv` errors (`--table`) over bytes; help (`-h` wins over any argument),
  `accepts at most N arg(s)`, `completion <bytes>` (`invalid argument "\xfe" for "tbls
  completion"`), `version`, `help <bytes>`.
- `completion <shell> -o <bytes>`: the file at Go's bytes, `open`/`write` `*PathError` texts.
- root: `Error: unknown command "<bytes>"`, `Error: unknown flag: '<bytes>'` + help;
  `tbls-<bytes>` looked up on `PATH`'s bytes (`safeexec.LookPath`, `filepath.Join` on bytes),
  run with argv bytes; `-c`/`--dsn` picked as bytes, `TBLS_DSN`/`TBLS_CONFIG_PATH` set to
  `cfg.DSN.URL`/`cfg.Path`'s bytes; `TBLS_SCHEMA` created under `TMPDIR`'s bytes; the
  schema-load warning keeps the path bytes; `exec: "<%q>"`/`fork/exec <bytes>` texts.
- `--when` of bytes (wave 11): evaluated on Go's bytes (`tbls_expr::is_allowed_to_execute_bytes`
  with `os.Environ()` as bytes).
- `__complete` of bytes (wave 11): prefixes compared on Go's bytes, `-<byte>=`/`--<bytes>`
  flag names cut on bytes, pflag errors with the words' bytes, external `tbls-<name>
  __complete` run through goexec with byte arguments; the `tbls-*` list is read at `PATH`'s
  bytes (a `PATH` that is not UTF-8 no longer stops) and the child runs on every platform
  (`goexec::run_spec`, no longer Linux only).

`Outcome::Run` carries `Parsed { escaped: true, .. }`; cmd-rs uses every value as Go's bytes
(see `cmd-rs/README.md`).

### Wave 11 (2026-12-11): no Go fallback

Also closed: a program named `cobra.test` (cobra ignores the arguments: the root runs with
none), an empty argv (Linux 5.18+ passes `[""]`; elsewhere Go panics in `filepath.Base(
os.Args[0])`: `panic: runtime error: index out of range [0] with length 0`, exit 2), external
subcommands on windows (goexec's `CreateProcessW` runner with Go's `EscapeArg` command line; a
bare name found in the current directory is `exec.ErrDot` as on Unix), `TBLS_SCHEMA` create
errors (`open <dir>/TBLS_SCHEMA<n>: <errno>` / `createtemp ...: file already exists`, Go's
texts), `completion -o` and `BASH_COMP_DEBUG_FILE` write errors of any errno. `JsonOnlyLoader`
(tests and `cobra-rs-probe` only, not linked into tbls) reads byte paths and still refuses
driver data sources. Proof: `tests/probes/argv_bytes.py` (1,526 cases: 1,470 identical, 0
declined, 56 known: the `*-dsn-sq-*` families, whose invalid-DSN error text datasource-rs prints
with escape characters inside Go's `%#v` dump, see `KNOWN` in the harness),
`tests/complete_cases.rs` (`PATH` that is not UTF-8), `complete::tests::escaped_words`.

### Proof (`tests/probes/argv_bytes.py`, 2026-12-11)

`python3 tests/probes/argv_bytes.py <scratch dir>` runs ./tbls and the front door from the same
fresh directory with bytes argv and environment: 190 command lines (every command: flag
errors, help, argument counts, `-c`, `--dsn`/DSN `json://`/`sq://`/words, `-o`, `-t`, patterns,
`--table` CSV, `--when`, `version`, `help`, `completion [-o]`, `__complete`, external
subcommands, `TBLS_DSN`, `TBLS_DOC_PATH`, `TBLS_CONFIG_PATH`, `HOME`, `PATH`, `TMPDIR`) for
each of 8 invalid sequences (0xFF, a lone continuation byte, 0xFE, an overlong `/`, a
surrogate in UTF-8, a truncated 4-byte sequence, a value past U+10FFFF, Latin-1), plus PATH
directories that are not UTF-8 and the escape range itself. Compared: stdout, stderr, exit
code, every file in the working directory and `TMPDIR`, and what `tbls-<name>` received (argv,
`TBLS_DSN`, `TBLS_CONFIG_PATH`, `HOME`, `TBLS_SCHEMA`).

| cases | identical | declined | mismatched |
|---:|---:|---:|---:|
| 1526 | 1301 | 225 | 0 |

The declines (28 families x 8 sequences, plus an argument holding U+10FFFF): `__complete`,
`--when`, DSNs other than `json://` (`sq://<bytes>`, bare words, URLs), `--table`/`--include`/
`--exclude`/`--label`, `doc --base-url`, `coverage --format`, `diff` with such a DSN or doc
path, `out -t config` with such a DSN or doc path. Normalized as accepted elsewhere: Go's
`go-graphviz` wazero cache in `TMPDIR` (ADR-009) and xlsx containers/relationship ids
(ADR-015); the ER format is Mermaid (SVG differences are ADR-009's). The workbook copy
Go leaks into `TMPDIR` (`tbls.xlsx<random>`) is not compared: the port removes it at once
(privacy deviation, ADR-028 addendum; harness updated by the P1 verifier, 2026-12-13).

### Adversarial re-check (`tests/probes/argv_bytes_adv.py`, 2026-12-11)

`MASK_SVG=1 python3 tests/probes/argv_bytes_adv.py <scratch dir>` adds 157 command lines x 8
sequences on the same machinery (see its docstring): `--`, `-c=`, clusters, repeated flags,
`json://` with `..`/`./`/absolute/twice/bad JSON, schemas holding a real U+10FF80..U+10FFFF
(ls/out/lint/coverage print it as UTF-8), ls patterns matching parts of UTF-8 names,
`doc --rm-dist`/existing/`-f`/on a file/SVG/PNG (image contents masked, ADR-009), every `out`
format to a file, config `${VAR}`, lint failures, a non-UTF-8 working directory or `$PWD`,
`TMPDIR` for xlsx/doc/subcommands, environment names and values that are not UTF-8, argv[0]
that is not UTF-8, `TBLS_DOC_PATH` with a `schema.json`. It found two mismatches, both fixed:
`$PWD` that is not UTF-8 but names the working directory (Go prints it; `gosys::filepath::
getwd` used `getcwd`; now declines), and the environment order a `tbls-<name>` subcommand
receives (`std::process::Command` sorts it; now started with `goexec::run_inherit` in Go's
`os.Environ()` order on Unix).

| harness | cases | identical | declined | mismatched |
|---|---:|---:|---:|---:|
| `argv_bytes.py` (re-run) | 1526 | 1301 | 225 | 0 |
| `argv_bytes_adv.py` | 1257 | 1121 | 136 | 0 |

The adversarial declines: a non-UTF-8 working directory or `$PWD`, config `${VAR}` holding
bytes that are not UTF-8, `doc` of a schema holding U+10FF80..U+10FFFF, `--dsn -<bytes>`,
`__complete` under a non-UTF-8 argv[0].

## Wave 9 (2026-12-11): `DEBUG=1`

`printError` under `DEBUG` no longer declines (ADR-025): the error line on stdout as without
`DEBUG`, then the Rust diagnostic (`godiag::debug::diagnostic`: error chain and backtrace,
credentials redacted) on stderr (`Done::stdout_first`). External subcommands run under
`DEBUG` too; their failure (`exit status N`) gets the same diagnostic.

## Wave 9 (2026-12-11): `GODEBUG` is ignored (D6, ADR-027)

External `tbls-<name>` subcommands no longer decline when `GODEBUG` is set, and `__complete`
no longer reads `execerrdot`: the port behaves as Go with `GODEBUG` unset (a subcommand found
in a relative `PATH` entry gives no completions, Go's default `exec.ErrDot`). The variable is
still passed to the subcommand unchanged. Proof: `tests/complete_cases.rs` compares each of the
126 `GODEBUG` cases with Go's answer for its twin case without `GODEBUG` (`go_unset` in
`tests/fixtures/complete_cases.json`; 51 twins recorded with the release `netgo` build by
`tests/complete/record.py record`; 12 of the 126 are deliberate deviations where Go under
`execerrdot=0` runs the relative subcommand), 0 declined.
