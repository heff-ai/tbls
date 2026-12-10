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

## What returns `Unsupported`

Parse: complex and imaginary constants (`1i`, `1+2i`), hexadecimal float constants
(`0x1p4`), string constants that unquote to invalid UTF-8 (`"\xff"`), nesting deeper than
2,000 levels, a parse error in a template whose name holds `%` (Go formats the name as a
verb).

Execution: `{{template}}` recursion deeper than 300 (Go allows 100,000 on a growable
stack), range over a func iterator, complex or float32 arguments and values, printing an
address (a non-nil pointer below the top level, a func, `%p` of a non-nil value), `%s`/`%q`
/`%x`/`%#v` of byte slices, map keys that are not bool/int/uint/float/string, comparing
interfaces holding uncomparable values, slicing a string inside a UTF-8 sequence, slicing
past the length of a slice whose capacity the data does not record, `eq`/`ne` against nil
or `%#v` of an empty slice whose nil-ness the data does not record, a method or function
the data declares but does not implement, an execution error in a template whose name holds
`%`.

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
