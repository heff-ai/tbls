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

## No fallback to Go (wave 11, P2)

No path returns a "let Go do it" answer any more. `Outcome::Unsupported` only carries a Go
process crash recorded with `godiag::crash` (D7); none of the current paths raises one. What
used to decline:

- printing addresses with `%v` (G): a func value (every one is a method value) prints
  `0x4f8300`, the address of `reflect.methodValueCall` in the reference build; a pointer
  inside a container and `Location.cacheZone` print the fixed heap placeholder
  `0xc000010000` (Go's differs between runs);
- `%v` of maps whose keys have different dynamic types: ordered by the type-descriptor order
  of the reference binary (`*time.Location`, `[2]interface {}`, `string`, `uint8`, `int64`,
  `int`, `float64`, `bool`, `time.Month`, `time.Weekday`, `time.Duration`, `time.Time`),
  identical in the probe build; `time.Time` keys by `wall`/`ext` then zone name;
- `matches` with a pattern the optimizer folds to an invalid constant: Go's compiler panic is
  recovered by `expr.Compile` into an error ending in `debug.Stack()`; the error's first
  line is Go's, the stack is a fixed placeholder (`goroutine 1 [running]:` + one line);
- texts and values that are not UTF-8 (`"\xff"`, `$ENV` values, zone names): carried
  internally as escapes (`gobytes.rs`) and given back as Go's bytes by
  `is_allowed_to_execute_bytes` (`is_allowed_to_execute` replaces them with U+FFFD);
  non-UTF-8 expressions and environments are accepted by `is_allowed_to_execute_bytes`
  (Go's lexer: an invalid byte is `RuneError`; raw strings keep the bytes);
- `ZONEINFO` and `timezone(...)`/`date(..., tz)` names that are not UTF-8: opened with
  Go's bytes (Unix), lossily converted on Windows as Go's UTF-16 conversion does;
- `get(time, "")` (nil, as Go's FieldByNameFunc ambiguity), unexported time fields
  (`reflect.Value.Interface` error), `%s` of composite values in `fromPairs` errors,
  regexp error texts used as a format string (Go's `Sprintf` with no arguments, all verbs);
- `**` with a fractional exponent on non-amd64 (G): the amd64 `Exp`/`Log` algorithm on every
  architecture (deterministic; Go arm64 may differ in the last bit);
- `repeat` beyond the memory budget: always `memory budget exceeded` (Go may die of
  out-of-memory on small machines first: G);
- parentheses nested without limit (Go has none): the evaluation thread's stack grows with
  the input (`STACK_PER_BYTE`);
- internal invariants of the port (unknown opcodes, constants of the wrong kind, ...): a
  plain error `tbls-expr: internal error: ...` (exit 1), never a fallback.

## Tests

- `tests/corpus.jsonl` (15,831 cases, the original corpus) and
  `tests/corpus2/*.jsonl` (115,179 cases: predicates 21,442, builtins
  17,613, numbers 28,105, regex 20,551, funcvalues 9,980, time 7,539, bytes
  5,406, pipes 3,441, misc 1,102), every expected value produced by Go
  (see `tests/corpus2/README.md`). 0 mismatches.
- `tests/clock.rs`: injected clock, real clock, `TZ` handling.
- `tests/bytes.rs` (wave 11): 34 expressions and environments that are not UTF-8 through
  `is_allowed_to_execute_bytes`, against Go (`tests/fixtures/bytes_cases.json`); `gotime`
  unit test `non_utf8_zoneinfo_and_name`.
- `examples/eval_lines.rs` evaluates JSON lines for differential runs
  (`--tz`, `--now SEC.NANOS`).
- `probes/zoneinfo_probe.py <scratch>` (2026-12-11): `tbls coverage --when` with `timezone`,
  `date` and `now` through Go `./tbls` and the front door, over `ZONEINFO` as a directory, a
  file, a symlink loop, an unreadable file, good / corrupt / missing zips and a directory
  named `*.zip`, and `TZ` names, paths, POSIX rules and bad files for `Local`: 213 identical,
  0 declined, 0 different. It found two differences now fixed in `gotime.rs`: a malformed zone
  file under `ZONEINFO` reports `unknown time zone X` as Go (whose `firstErr = err` there
  assigns the outer nil error), and a `*.zip` that opens but cannot be read (a directory) is
  `corrupt zip file X`, not the errno. A non-UTF-8 `ZONEINFO` is read with Go's bytes (wave 11).
