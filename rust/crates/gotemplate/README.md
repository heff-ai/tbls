# gotemplate

Pure-Rust port of Go 1.27.3 `text/template` and `text/template/parse`, used by tbls'
user templates (README "Personalized Templates": `templates.{md,dot,puml,mermaid}.*` in
the config; wired in `output-rs` (`src/tmpl.rs`) and `output-md-rs`). No dependencies but
`crates/gojson` (Go's `strconv.Quote`/`IsPrint` tables); no `unsafe`, no C, no FFI.

## What is ported

- `parse/lex.go`: the lexer (delimiters, `{{-`/`-}}` trimming, comments, numbers, char
  constants, raw/quoted strings, `break`/`continue` keywords), with Go's `unicode.IsLetter`
  and `unicode.IsDigit` tables (`src/unicode_tables.rs`, generated from the toolchain by
  `tests/probes/unigen.go.txt`).
- `parse/parse.go`, `parse/node.go`: the parser (`define`, `block`, `template`, `if`/`else
  if`, `with`/`else with`, `range` with one or two variables and `break`/`continue`,
  pipelines, declarations and assignments, parenthesized pipelines and field chains,
  `IsEmptyTree` redefinition rules) with the exact error texts and line numbers, and the
  `String()` of every node (execution error contexts).
- `exec.go`: execution (variables, `$`, field/method/map access, `missingkey` option,
  function and method calls with Go's argument conversion (`evalArg`, `validateType`),
  `and`/`or` short-circuit, `call`, printing through `printableValue`, `{{template}}`
  dot and variable scoping, range over slices, maps (sorted keys), integers, nil),
  errors `template: NAME:LINE:COL: executing "NAME" at <NODE>: MSG` and partial output.
- `funcs.go`: every builtin (`and`, `or`, `not`, `len`, `index`, `slice`, `call`, `print`,
  `printf`, `println`, `html`, `js`, `urlquery`, `eq`, `ne`, `lt`, `le`, `gt`, `ge`) with
  Go's comparison rules and error texts (including the `reflect` panics `safeCall`
  reports, e.g. `reflect: slice index out of range`).
- `fmt` (`print.go`, `format.go`): `Sprint`, `Sprintln`, `Sprintf` with all verbs, flags,
  width/precision (`*`, `[n]` argument indexes), `%!verb(TYPE=VALUE)`, `%!(EXTRA ...)`,
  `%!(MISSING)`, `%!(BADINDEX)`, structs (`%v`, `%+v`, `%#v`), maps (sorted), slices,
  pointers at depth 0 (`&{...}`), `Stringer`/`error` methods; `strconv` float formatting
  (`%e %f %g %b %x` with Go's shortest and fixed-precision rules).
- A model of `reflect` (`src/value.rs`): typed values with Go type names, kinds, struct
  fields (exported or not), method sets of `T` and `*T`, addressability, nil, interfaces,
  lazy struct and pointer data (so a cyclic object graph is walked on demand), method
  implementations by the data itself (`StructData::call_method`).

## No fallback to Go (wave 11, P2 and P2R)

Closed in wave 11: complex and imaginary constants (`1i`, `1+2i`, `fmt.Sscan` rules, printing
`(0+1i)`, `eq`, complex parameters), hexadecimal float constants (`0x1p4`, Go's `atofHex`
rounding), float32 parameters (rounded as `SetFloat` does), printing an address (a non-nil
pointer below the top level, a func, `%p`/`%d`/`%x` of a pointer, map or slice: fixed
placeholders `0xc000010000` for data and `0x4f8300` for funcs, Go's differ between runs),
range over a func that is not an iterator (Go's `range can't iterate over` error), and
`{{break}}`/`{{continue}}` reaching the top at run time (rejected by the parser: an internal
error, never a fallback).

Closed by the P2 verifier: float32/complex64 printing (Go's 32-bit shortest digits, `%b`/`%x`
with 23 mantissa bits), `[]byte` formatting (`fmtBytes`: `%s %q %x %X %v %d %#v`, `[]byte(nil)`,
`[]uint8{...}` inside composites), `printf` precisions up to fmt's 1e6 limit (`%.999999f`),
comparing interfaces that hold the same uncomparable type (Go's `runtime error: comparing
uncomparable type T` through `error calling eq`), map keys of any kind (`fmtsort.compare`:
structs, complex; pointers keep the map's order and interfaces of different dynamic types sort
by type name, deterministically, where Go uses addresses), `catchPanic` of a `String`/`Error`
method (`%!v(PANIC=String method: ...)`), the zero value of a struct (when the type lists
`field_types`), a parse or execution error in a template whose name holds `%` (Go splices
the name into its format string and garbles it; both fail, this port prints the name as
written), Go's `exceeded maximum template depth (100000)`, and nesting: parsing runs on the
caller's thread when it has room for an estimate sized by the text, else on a thread of that
size (or the largest `gostack::LARGE_STACKS` size the OS grants); execution checks the real
stack position.

Closed in P2R (the engine no longer declines anything): execution and parsing recurse on the
thread's stack and check its real bounds (`crates/gostack`); the front door runs commands on a
thread of up to 16 GiB (Rust frames take up to ~10x Go's; Go runs 100,000 nested
`{{if}}{{with}}` pairs in 1 GB, `closed_sites::go_depth_fits_the_command_thread`), so `{{template}}` recursion reaches Go's `exceeded maximum template depth
(100000)` and other nesting is limited only by that stack, past which Go's `fatal error:
stack overflow` is reported (godiag crash, exit 2). Strings are Go's bytes (`src/gobytes.rs`:
bytes that are not UTF-8 are `schema_rs::gostr` escapes): `"\xff"` constants, slicing inside a
UTF-8 sequence, `len`/`index`/`lt`, `printf` widths, precisions, `%q`/`%x`, `html`/`js`/
`urlquery`, lexer errors (`U+FFFD`); `Template::parse_go_bytes` takes template text that is not
UTF-8 and `execute_bytes` gives Go's bytes (`tests/bytes.rs`, 20 cases = Go). A slice whose
nil-ness the data does not record (`maybe_nil`) is nil and one whose capacity it does not
record has the capacity Go's `append` leaves (`value::go_append_cap`: `growslice` with size
classes), with zero elements past the data (`append_capacity_is_gos`,
`unrecorded_capacity_and_nil_ness_follow_append_from_nil`). Internal errors (never a
fallback): the zero value of a struct type described without `field_types` (no tbls map or
parameter has one), a caller's `String` method returning nothing. `Error::Unsupported` now
carries only a recorded Go crash or a caller's own `CallErr::Unsupported`, passed on.

Not modeled (no tbls value has them): channels, arrays, unsafe pointers, embedded struct
fields (promoted fields/methods), `fmt.Formatter`/`GoStringer`, `html/template`.

## Proof (`cargo test`, no Go needed)

- `tests/corpus.rs`: 40,326 cases of Go 1.27.3 `text/template` (probe
  `tests/probes/corpus_*.go.txt`): 303 hand-written templates (every action, builtin, verb,
  lexer and parser error) x 8 data roots, 8,000 random templates, 1,500 mutations of them
  (parse errors) and 20,000 random `printf` calls (random formats, flags, widths,
  precisions and float literals), over typed data dumped by the probe
  (`tests/fixtures/data.json`: maps, structs with unexported fields, pointers, nil,
  interfaces, funcs, named types with value and pointer `String` methods, `error` values):
  40,123 identical (output and error), 202 declined (address printing, complex and hex
  float constants), 0 mismatched.
- `tests/corpus.rs` `adversarial`: an independent verifier's 2,840 cases (probe
  `tests/probes/adversarial.go.txt`, 362 templates x 8 roots, records over 20,000 bytes left
  out): Unicode identifiers and non-ASCII spaces, CRLF and line numbers, number syntax,
  range over integers, `break`/`continue`, `define`/`block` redefinition and recursion,
  comparison corner cases, `printf` flags/widths/argument indexes, method and builtin
  errors, trimming, syntax errors, large inputs: 0 mismatched (declined: `{{template}}`
  recursion past 300, `0x_`, `%.1000001f`, address printing).
- In `output-rs`/`output-md-rs` (the tbls value model on this engine): Go's own default
  templates run as user templates give exactly the hand-written ports' output on 75,699
  dot/plantuml/mermaid and 54,131 Markdown outputs; the user-template fixtures of the
  differential corpora (`out_templates_test_tbls.yml`, testdata/templates) match Go; a
  random corpus of 21,887 user templates over tbls data (`output-md-rs/tests/user_templates.rs`)
  has 0 mismatches.
- `tests/e2e/e2e.py`: Go `./tbls` vs the Rust front door on 83 command lines (`out` in every
  format, `--table`, `--viewpoint`, `doc`, `doc --force`, `doc` then `diff`) with 7 configs
  of user templates (testdata templates, methods/functions/printf, viewpoint pages, an
  execution error after partial output, a missing template file, a directory as template,
  a parse error): 80 identical answered in Rust, 3 fall back (Go panics in
  `template.Must`), identical but for Go's goroutine addresses. Run it with
  `python3 tests/e2e/e2e.py BASE ./tbls rust/app/target/debug/tbls OUT` where `BASE` is a
  copy of `tests/e2e/base` with `@BASE@` replaced by its path and `db.sqlite3` a copy of
  `testdata/testdb.sqlite3`.

Regenerating the fixtures: copy `tests/probes/corpus_*.go.txt` to `*.go` in a Go 1.27.3
module whose `go.mod` has `replace github.com/k1LoW/tbls => <repo>` and run
`go run . tests/fixtures` (writes `data.json` and `corpus.jsonl`).
`tests/probes/typedump.go.txt` prints the field lists and method sets of the tbls types
that `output-rs/src/tmpl.rs` models; `unigen.go.txt` regenerates `src/unicode_tables.rs`.
