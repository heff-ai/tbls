# goyaml

A port of goccy/go-yaml v1.19.2 (the version in tbls' `go.mod`) as tbls uses it, shared by
`output-yaml-rs` (`tbls out -t yaml`, `-t config`) and `config-rs` (`.tbls.yml` loading).
Pure Rust, no dependencies besides `schema-rs` (for the shared `Error` type).

## Modules

- `token`, `scanner` (`lexer.Tokenize`), `parser` (`parser.ParseBytes(src, 0)`: comment
  tokens are dropped before grouping but stay linked in the token arena, as in Go; Go's
  document groups are slices of one array, so the implicit nulls a document gets are
  written over the `...` that ended it and over the next document's first tokens, which
  that document then parses: `DocArray` reproduces this; `parseMap`'s recursion once per
  entry is a loop, so wide maps parse), `ast`
  (nodes and `String()`), `printer` (`FormatError` / `PrintErrorToken`), `encoder`,
  `gostr` (`strconv.Quote` with Go's `IsPrint` tables, `ParseInt/ParseUint/ParseFloat`
  incl. hex floats and underscores, `fmt` `%v` of a float64, `time.Parse` acceptance).
  Moved here from `output-yaml-rs/src/goyaml/` (see its README for the encoder proof).
- `decode` (`decode.go`, `yaml.Unmarshal`): `nodeToValue` over every document (anchors,
  aliases with self-recursion, merge keys `<<` incl. sequences of maps, `!!str` `!!int`
  `!!float` `!!bool` `!!null` `!!binary` (Go's partial base64 decode) `!!timestamp`
  (`castToTime` and `time.Time.String()`), `%TAG` directives), the document filter of
  `Decoder.parse`, then `decodeValue` of the first document over a value of a Go type
  (`Ty`: string, bool, int, interface{}, pointer, slice, `map[string]T`, struct, and types
  implementing `BytesUnmarshaler`): `createDecodedNewValue` overlay and alias reuse
  (`anchorValueMap`, `castToAssignableValue`), `keyToNodeMap` (a non-string key makes Go skip
  the whole struct), `decodeSlice` / `decodeMap` (merged keys are not duplicate-checked,
  as in Go), int conversion with amd64 float-to-int semantics, `convertValue`, first error
  in struct field order with `TypeError.StructFieldName` rewritten at each struct level.
  Error texts are `internal/errors` (syntax, type, overflow, duplicate key, unexpected
  node type), `[line:col]` and the source excerpt.
- `format` (`internal/format.FormatNodeWithResolvedAlias`): the text a `BytesUnmarshaler`
  receives (origins from the token chain, aliases replaced by their anchor's text,
  indentation trimmed).

## What returns `Unsupported`

- Go panics (D7, recorded with `godiag::crash`, printed by the front door, exit 2): a
  `TagNode` used where a sequence is expected whose value is not a sequence, a flow sequence
  holding a block entry (`[- a]`), nil anchor/alias names, `strings.Repeat` with a negative
  count, alias recursion in the formatter (Go overflows its stack).
- Nesting deeper than the thread's stack: by default the parser nests 200 levels, the
  decoder 2,000 and the formatter 1,000 (what a 2 MiB thread holds; Go recurses on a stack
  that grows to 1 GB). A caller on a large-stack thread calls `goyaml::set_stack_budget(bytes)`
  at the top of that thread and nesting (and the number of documents in a stream) is then
  limited only by that stack (`parser::tests::deep_nesting_with_a_stack_budget`); the front
  door must do this (P1) before these declines are gone.
- Still open: `!!binary` that is not UTF-8 decoded into a string, and a block scalar whose
  re-indentation cuts a line inside a UTF-8 sequence (both need Go's bytes carried to the
  config and YAML outputs), and the scanner's `bad(...)` invariants (`src/scanner.rs`:
  buffer reslices, multi-line state, a scanner that makes no progress where Go loops
  forever), not yet proven unreachable.
- Internal errors (never a fallback): a comment token reaching `parseToken` (every entry
  point parses with mode 0, so comments are filtered before grouping; Go's decoder sets
  `ParseComments` only for the `CommentToMap` option, which tbls never passes).

Closed in wave 11 (P2): hexadecimal floats at the float64 overflow boundary (Go's `atofHex`
rounding decides), an alias that makes a pointer field point at an anchored value (Go takes
the anchor's address; the copy reads the same since nothing decodes into it again), the merge
map with two or more duplicate keys (the smallest key is reported: D8), `fmt.Sprint` of a
`!!timestamp` with a numeric offset (Go's `time.Parse` with `time.Local` from `TZ`, through
`tbls_expr::gotime`), and internal invariants (an internal error, never a fallback).

Through `config-rs/tests/corpus.rs` (43,658 configs, `config.Load` in Go vs Rust; the
first 39,920: 39,090 identical, 820 Go panics declined, 10 time-zone declines, 0
mismatches; the last 3,738 from a verification pass: 3,733 identical, 5 deep-nesting
declines, 0 mismatches) and the scratch runs
listed in the config-rs README (249,920 configs, 0 mismatches); `output-yaml-rs`'s gates
(25,108 encoder cases) are unchanged.

## Wave 9 (2026-12-11): Go panics are crashes (ADR-024)

Every "Go panics" decline of the parser, decoder, AST and formatter is now a recorded crash
(`godiag::crash`): nil dereferences (`panic: runtime error: invalid memory address or nil
pointer dereference`), `strings.Repeat` with a negative count (`panic: strings: negative
Repeat count`), and alias recursion in the formatter, detected exactly (an alias met again
inside its own expansion repeats forever: Go's `fatal error: stack overflow`). Still declined:
nesting deeper than the port recurses without a cycle, and the merge-map duplicate keys whose
order is Go's map order.
