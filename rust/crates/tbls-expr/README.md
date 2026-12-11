# tbls-expr

Pure-Rust reimplementation of how tbls evaluates `--when`
(`cmdutil.IsAllowedToExecute`) with `github.com/expr-lang/expr` v1.17.8,
built with Go 1.27. No dependencies (the `regex` crate is no longer used).

## What is reproduced

The whole pipeline, ported module by module from the Go sources:

| Go                                   | Rust                         |
|--------------------------------------|------------------------------|
| `parser/lexer`, `parser`             | `lexer.rs`, `parser.rs` (predicates, `#`, `#index`, `#acc`, `.field`, pipes, bytes literals) |
| `checker`, `checker/nature`          | `checker.rs`, `nature.rs`, `types.rs` (both `PatchAndCheck` passes: the pass before the `EnvPatcher` leaves natures on the tree, which the second pass reuses for call nodes) |
| `optimizer` (all passes)             | `optimizer.rs`               |
| `compiler`, `vm`, `vm/runtime`       | `compiler.rs`, `vm.rs`, `value.rs`, `methods.rs` (typed calls `OpCallTyped` included) |
| `builtin` (every builtin)           | `builtins.rs`, `funcs.rs`    |
| `time` (Format/Parse, zones, TZif, `Local`, Duration) | `gotime.rs`; the tzdata Go embeds with `timetzdata` is in `data/zoneinfo.zip` |
| `encoding/json` (v1 API on json/v2, GOEXPERIMENT=jsonv2 is the Go 1.27 default) | `gojson.rs` |
| `regexp`, `regexp/syntax` (RE2)      | `regex_go.rs` (exact parser, limits and errors; Pike VM), `regex_tables.rs` (Go's Unicode 17 categories, scripts, aliases, SimpleFold) |
| `sort.Sort` (pdqsort)                | `gosort.rs`                  |
| `strconv`, `fmt` `%v`, `math.Pow`    | `gofmt.rs`, `value.rs`, `gomath.rs` |

`now()` uses the real clock with a monotonic reading, like Go's
`time.Now()`; `Options::clock` injects a fixed clock and `Options::tz` a
`TZ` value (Go's `initLocal`), see `tests/clock.rs`.

## Where `Unsupported` remains, and why

Only where Go's own answer is not reproducible:

- printing a func value or a pointer inside a container with `%v`
  (`string(now().Year)`, `string(timezone("Europe/Berlin"))`): Go prints a
  memory address;
- `%v` of a map whose keys have different dynamic types: Go's `fmtsort`
  orders them by the addresses of their type descriptors in the binary;
- a Go panic during compile or optimization that crashes the process or
  ends in a stack trace instead of an `error` (marked `go_compile_panic` in
  the corpora);
- `repeat` results above 8 GiB (Go may run out of memory);
- error messages that would contain invalid UTF-8 (`Outcome::Error` holds a
  `String`).

Platform-dependent behaviour follows the platform Rust runs on, like Go:
out-of-range float-to-int conversions (amd64: `math.MinInt64`, arm64:
saturating, NaN to 0) and `**` with a fractional exponent, which uses Go's
amd64 assembly `Exp`/`Log` (FMA or not, by CPU feature, as Go decides); on
other architectures Go's `Exp`/`Log` differ, so that case is `Unsupported`
there. Map iteration order (`keys`, `values`, `toPairs`) is random in Go;
Rust returns one of the orders Go can produce.

## Tests

- `tests/corpus.jsonl` (15,831 cases, the original corpus) and
  `tests/corpus2/*.jsonl` (115,179 cases: predicates 21,442, builtins
  17,613, numbers 28,105, regex 20,551, funcvalues 9,980, time 7,539, bytes
  5,406, pipes 3,441, misc 1,102), every expected value produced by Go
  (see `tests/corpus2/README.md`). 0 mismatches.
- `tests/clock.rs`: injected clock, real clock, `TZ` handling.
- `examples/eval_lines.rs` evaluates JSON lines for differential runs
  (`--tz`, `--now SEC.NANOS`).
- `probes/zoneinfo_probe.py <scratch>` (2026-12-11): `tbls coverage --when` with `timezone`,
  `date` and `now` through Go `./tbls` and the front door, over `ZONEINFO` as a directory, a
  file, a symlink loop, an unreadable file, good / corrupt / missing zips and a directory
  named `*.zip`, and `TZ` names, paths, POSIX rules and bad files for `Local`: 213 identical,
  0 declined, 0 different. It found two differences now fixed in `gotime.rs`: a malformed zone
  file under `ZONEINFO` reports `unknown time zone X` as Go (whose `firstErr = err` there
  assigns the outer nil error), and a `*.zip` that opens but cannot be read (a directory) is
  `corrupt zip file X`, not the errno. A non-UTF-8 `ZONEINFO` is still read lossily (open
  point: Go uses the bytes).
