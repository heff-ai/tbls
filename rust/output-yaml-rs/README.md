# output-yaml-rs

Rust port of tbls `output/yaml` (`tbls out -t yaml`, with the `MarshalYAML` methods of
`schema/yaml.go`) and `output/config` (`tbls out -t config`, with `DSN`/`Format`
`MarshalYAML` of `config/yaml.go`), byte for byte with goccy/go-yaml v1.19.2 (ADR-003).
Hand-written crate (ADR-008) on `schema-rs` and `config-rs`.

## Why a YAML engine port

goccy/go-yaml does not just emit: for every `BytesMarshaler` (`Table`, `Column`,
`Relation`, `DSN`, `Format`) it calls `MarshalYAML`, **re-parses** the bytes and splices the
parsed AST into the outer document. Token positions and origins from that re-parse decide
indentation, blank lines and literal-block text in the output, and malformed re-parse input
(e.g. a comment with mixed `\n`/`\r\n`/`\r` line breaks) makes `tbls` print a goccy syntax
error with a source snippet. So the goccy/go-yaml port (now the shared crate
`rust/crates/goyaml`, also used by `config-rs` for decoding; re-exported here as
`output_yaml_rs::goyaml`) has, line for line:

- `token`: `IsNeedQuoted` (keywords incl. YAML 1.1 bools, `toNumber` with Go's
  `strconv.ParseUint/ParseInt/ParseFloat` acceptance, `time.Parse` for the five timestamp
  layouts), `LiteralBlockHeader`, `DetectLineBreakCharacter`, `token.New`;
- `gostr`: `strconv.Quote` (with Go's `IsPrint` tables, generated from go1.27.3), number and
  time parsing;
- `encoder`: `encodeValue` over a `GoValue` tree mirroring the Go value (field order,
  `omitempty`, nil slices/pointers, marshalers);
- `ast`: every node's `String()` and `AddColumn` (tokens live in one arena so shared tokens
  are shifted twice, as in Go);
- `scanner` + `parser`: the whole scanner and parser (block/flow collections, quoted and
  block scalars, anchors, aliases, tags, directives, `?` keys, document markers), including
  Go quirks (scanning resumes after an invalid token, stale runes read past a slice's
  length, byte-vs-rune column arithmetic);
- `printer`: `FormatError` / `PrintErrorToken` for `err.Error()`.

## API (`output_yaml_rs`)

- `output_schema(s: &schema_rs::Schema) -> Result<Vec<u8>>`: `(*yaml.YAML).OutputSchema`,
  the exact stdout of `tbls out -t yaml`.
- `output_table(s: &Schema, t: TableId) -> Result<Vec<u8>>`: `(*yaml.YAML).OutputTable`.
- `output_config(c: &config_rs::Config, s: &Schema) -> Result<Vec<u8>>`:
  `(*config.Config).OutputSchema` (fills the "comment required" comments on a copy, then
  encodes). Pass the config as the CLI holds it: after `Load` with the command-line options
  **and after `modify_schema`**, which normalizes the config's table lists in place.
- `fill_comments(c, s) -> Config`, `NO_TABLE_COMMENT`, `NO_COLUMN_COMMENT`.
- `Error` / `Result` are `schema_rs`'s: `Error::Go(msg)` is Go's `err.Error()` (tbls
  prints it plus a newline on stdout and exits 1); `Error::Unsupported` is a recorded Go
  crash (D7).

## No fallback to Go

Nothing in this crate declines: `Error::Unsupported` only carries a recorded Go crash
(`godiag`, D7: the front door prints Go's first line and exits 2): `out -t config` when
`format.hideColumnsWithoutValues` is non-empty or the DSN has `headers`/`tls` (Go's
`MarshalYAML` recurses until `fatal error: stack overflow`), nesting past the port's depth
bound where Go overflows its stack, and Go's panics in goccy (a nil token dereference,
`strings.Repeat` with a negative count, a buffer resliced past what was written).

`schema_yaml::{table,column,relation}_marshal_yaml` and `string_map_yaml` give the bytes of
the `MarshalYAML` methods (and `dict.Dict.MarchalYAML`) a user template calls (output-rs).

## Proof

`cargo test` (no Go needed):

- `tests/differential.rs`: 25,108 recorded cases, 24,970 byte comparisons, **0
  mismatches, 0 Unsupported** (22,960 `-t yaml` outputs of which 1,394 are goccy syntax
  errors, 369 `OutputTable`, 1,641 `-t config` of which 61 errors, 8 Go crashes answered
  Unsupported). Inputs: every `sample/*/schema.json`, every JSON schema in `rust/app-cases`,
  `testdata/*.json`, the `schema-rs` and `config-rs` fixture schemas, each of the 24
  `testdata/*.yml` configs with 6 schemas and 5 DSNs (ModifySchema applied), 400 synthetic
  configs, and a synthetic schema with ~330 hand-picked tricky strings in each of 41 slots
  plus 2,000 seeded random strings (see `tests/fixtures/README.md`).
- `tests/go_tests.rs`: the Go goldens `testdata/yaml_output_schema.golden` and
  `testdata/config_test.yml.golden`, and all 28 recorded CLI cases
  `rust/app-cases/out-<db>-{yaml,config}` (14 databases; 8 of the yaml ones are goccy
  syntax errors, reproduced with their snippets).
- Unit tests for quoting, numbers, timestamps, recursion limits.

Beyond the committed corpus, scratch runs of 78,000 more random cases (exotic indicator,
line-break and DSN strings) gave 0 mismatches and 0 Unsupported.

## Text that is not UTF-8 (ADR-018)

`out -t yaml`: strings inside a `MarshalYAML` value (tables, columns, relations) are re-parsed by
goccy/go-yaml in Go, so a plain scalar gets U+FFFD per invalid byte and a quoted one (Go's
`strconv.Quote` writes `\xNN`) the rune NN; the values are mapped so before encoding.
`out -t config`: the comment keys are Go's raw bytes, in Go's byte order (goccy sorts
`map[string]V` keys as Go strings; such a map is encoded as an ordered struct), and a key or
value that needs quoting is `strconv.Quote` of the bytes (`\xNN`, swapped in for the encoder's
quoting of the escapes after encoding). `out -t yaml`: a scalar outside a `MarshalYAML` value
that goccy quotes is `strconv.Quote` of the bytes (`\xNN`), one it does not quote keeps the
bytes (`lib::tests::bytes_outside_marshal_values_are_quoted_like_go`). Proof: `drivers-sqlite-rs/tests/probes/bytes_probe.py`,
`bytes_adversarial.py`, `bytes_fuzz.py`; `tests/go_bytes.rs`.

## Integration pass (wave 11, 2026-12-13)

- `output_schema` writes the scalars goccy leaves unquoted with Go's bytes when the schema
  holds them (`holds_go_bytes`), e.g. a SQLite schema name from `sq:/dir/a%FF.db`.
