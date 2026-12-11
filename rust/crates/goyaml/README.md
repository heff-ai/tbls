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

## No fallback to Go (wave 11, P2R)

Nothing in this crate declines to the Go original. `Error::Unsupported` carries only a Go
crash recorded with `godiag::crash` (the front door prints Go's first line and exits 2, D7):

- Go panics: a `TagNode` used where a sequence is expected whose value is not a sequence, a
  flow sequence holding a block entry (`[- a]`), nil anchor/alias names, `strings.Repeat`
  with a negative count, a `MarshalYAML` output without a document body (nil dereference),
  alias recursion in the formatter (Go overflows its stack).
- Nesting: the decoder fails like go-yaml past `maxDecodeDepth` (10000 `stepIn` levels,
  `getMapNode`/`getArrayNode` included) with `exceeded max depth`
  (`decode::tests::exceeded_max_depth_as_go`; `tbls doc -c` = `./tbls` at the boundaries).
  The parser and formatter have no limit in Go (a goroutine stack grows to 1 GB); they
  recurse on the thread's stack and check its real bounds (`crates/gostack`); the front door
  runs every command on a thread of up to 16 GiB (`gostack::LARGE_STACKS`), so nesting and
  the number of documents in a stream are limited only by that stack, past which Go's `fatal
  error: stack overflow` is reported (`parser::tests::deep_nesting_on_a_large_stack`,
  `deep_nesting_past_the_stack_is_gos_stack_overflow`).
- Go's bytes that are not UTF-8: `!!binary` decoded into a string and a block sequence whose
  re-indentation (`s[diffLength:]`) cuts a line inside a rune keep Go's bytes as
  `schema_rs::gostr` escapes (ADR-018); the config and YAML writers turn them back into bytes
  (`decode::tests::closed_declines`, `block_sequence_string_cut_inside_a_rune_keeps_gos_bytes`).
- Internal errors (exit 1, never a fallback; proofs in the code): the scanner's `bad(...)`
  invariants (`src/scanner.rs`, eight sites; "no progress" is where Go would loop forever), a
  comment token reaching `parseToken`, an integer token with a float value, an alias to a
  typed anchored struct used as `interface{}`, token chains that loop.

Closed in wave 11 (P2): hexadecimal floats at the float64 overflow boundary (Go's `atofHex`
rounding decides), an alias that makes a pointer field point at an anchored value (Go takes
the anchor's address; the copy reads the same since nothing decodes into it again), the merge
map with two or more duplicate keys (the smallest key is reported: D8), `fmt.Sprint` of a
`!!timestamp` with a numeric offset (Go's `time.Parse` with `time.Local` from `TZ`, through
`tbls_expr::gotime`).

Through `config-rs/tests/corpus.rs` (43,658 configs, `config.Load` in Go vs Rust; the
first 39,920: 39,090 identical, 820 Go panics, 10 time-zone cases since closed, 0
mismatches; the last 3,738 from a verification pass: 3,733 identical, 5 deep-nesting cases
(now Go's limits on the front door's 1 GiB thread), 0 mismatches) and the scratch runs
listed in the config-rs README (249,920 configs, 0 mismatches); `output-yaml-rs`'s gates
(25,108 encoder cases) are unchanged.

## Wave 9 (2026-12-11): Go panics are crashes (ADR-024)

Every "Go panics" decline of the parser, decoder, AST and formatter is now a recorded crash
(`godiag::crash`): nil dereferences (`panic: runtime error: invalid memory address or nil
pointer dereference`), `strings.Repeat` with a negative count (`panic: strings: negative
Repeat count`), and alias recursion in the formatter, detected exactly (an alias met again
inside its own expansion repeats forever: Go's `fatal error: stack overflow`). Nothing declines any
more (wave 11): nesting is limited as in Go (above), and merge-map duplicate keys take a
fixed order (D8).
