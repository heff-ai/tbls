# gojson

Go 1.27.3 `encoding/json` syntax handling with Go's exact texts, shared by the crates that
reproduce Go's JSON errors: `schema-rs` (`json://` schemas), `gcpauth` (re-exported as
`gcpauth::gojson` / `gcpauth::goquote`, so `drivers-bq-rs`, `drivers-databricks-rs`,
`crates/awscore` and `drivers-dynamo-rs` use it too). No dependencies.

## Which encoding/json tbls has

The reference binary is built by Go 1.27.3 (`go.mod`: `go 1.27.3`, no toolchain line; `go
version -m tbls`: tags `timetzdata,sqlite_fts5,sqlite_json1,minicore_disabled`, no
GOEXPERIMENT). In that toolchain `internal/buildcfg` turns `JSONv2` on by default, so
`encoding/json` is the v1 API on `encoding/json/v2` (the binary holds
`encoding/json.transformSyntacticError` and `encoding/json/jsontext`, and no v1
`decodeState`). Its texts therefore differ from the v1 sources:

- every syntax error at the end of the input is `unexpected end of JSON input`
  (`json.Unmarshal`) or `unexpected EOF` (`json.Decoder.Decode`); an empty stream is `EOF`;
- jsontext's messages, rewritten by `transformSyntacticError`: `invalid character 'x' after
  object key:value pair`, `invalid character '}' in literal true (expecting 'e')`,
  `invalid escape sequence `\q` in string` (`strconv.Quote` when the text needs escaping),
  `exceeded max depth` past 10,000 levels;
- `json.Decoder` reads into a 64-byte buffer and doubles it while the first value is
  incomplete (also for a `bytes.Buffer`, which `json.NewDecoder` hides from jsontext): an
  invalid rune cut by the buffer end is quoted as `'\xe2'`, a `\u` escape cut by it is
  reported with the bytes before the cut;
- type errors (implemented by the callers) name the root type and the JSON pointer of the
  value: `json: cannot unmarshal number into Go struct field Schema.name of type string`.

## API

- `check_valid(data)`: `json.Unmarshal`'s syntax check (Go's text on error).
- `decoder_first_value(data)`: `json.NewDecoder(r).Decode`'s read of the first value: its
  byte range, or Go's text. The validator is iterative (10,000 levels never overflow).
- `parse_valid` / `parse`: the value tree (`Node`, `Kind`) with Go's `unquote`.
- `decode_rune`, `go_string_lossy`: Go's `utf8.DecodeRune` and lossy string conversion.
- `quote::{is_print, quote, quote_rune, quote_bytes, quote_char}`: `strconv.IsPrint` with
  Go's own tables (`src/isprint.rs`, converted from `strconv/isprint.go`), `strconv.Quote`,
  `QuoteRune`, `encoding/json`'s `quoteChar`. The `Option` results are always `Some`.

## Proof

- `tests/syntax.rs`: 2,989 inputs (truncations, substitutions, every byte value, bad
  escapes, invalid UTF-8, non-Latin-1 runes, runes and escapes cut at the 64/128/256-byte
  read boundaries, depth) through Go's `json.Unmarshal(&raw)` and `json.NewDecoder` over a
  `bytes.Reader` and a `bytes.Buffer`: 0 mismatches (probe `tests/fixtures/syntax.go.txt`,
  generator `syntax_gen.py.txt`, packer `syntax_pack.py.txt`).
- `tests/isprint.rs`: `strconv.IsPrint` for every rune (all 1,111 printability edges) and
  `strconv.QuoteRune` on both sides of every edge, against Go (`isprint.go.txt`).
- `tests/depth.rs`: 10,000 levels accepted, 10,001 `exceeded max depth`, no stack overflow.
- Through `schema-rs/tests/json_errors.rs` (12,455 `json://` mutations) and
  `drivers-bq-rs/tests/json_corpus.rs` (4,000 BigQuery bodies): 0 mismatches.

## No unsupported syntax errors (wave 11)

Every rune of a syntax error is quoted with Go's own `strconv.IsPrint` tables, so
`check_valid`/`decoder_first_value` always give Go's text. `UNSUPPORTED_SYNTAX` is kept only
so that callers comparing against it still compile; nothing returns it
(`tests/syntax.rs::never_unsupported_beyond_latin1`).

