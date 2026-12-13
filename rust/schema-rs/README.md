# schema-rs

Rust port of tbls `schema/` (`schema.go`, `json.go`, `filter.go`, `cardinality.go`,
and `dict/` (`dict.go`). Hand-written crate (ADR-008), proved differentially
against the Go package (ADR-003: byte for byte).

## Design: the pointer graph

Go's schema is a pointer graph (`Relation.Table *Table`, `Relation.Columns []*Column`,
`Column.ParentRelations []*Relation`, `Table.ReferencedTables []*Table`). Pointers stay
valid after the pointee leaves `Schema.Tables` (Markdown reads a filtered-out referenced
table) and decoding creates stub objects outside the lists. So each `Schema` owns an
arena of tables, columns and relations addressed by `TableId` / `ColumnId` /
`RelationId`; `Schema::tables` and `Schema::relations` are id lists like Go's slices of
pointers. `Sort` permutes ids, `Filter` drops ids, pointer identity is id equality.
Go `Clone` is a JSON round trip and is `Schema::clone_schema` (fresh arena); Rust's
derived `Clone` copies the arena.

## API

- Types: `Schema`, `Table`, `Column`, `Index`, `Constraint`, `Trigger`, `Relation`,
  `Function`, `Enum`, `Driver`, `DriverMeta`, `Label`, `Labels` (`merge`, `contains`),
  `Viewpoint`, `ViewpointGroup`, `Viewpoints` (`merge`), `TableViewpoint`, `Cardinality`
  (`as_str`, `Display`), `FilterOption`, `Dict`, `Error` (`Go(msg)` / `Unsupported(reason)`),
  constants `TYPE_FK`, `COLUMN_*`, `DEFAULT_HIDE_COLUMNS`, `HIDEABLE_COLUMNS`.
- Arena: `alloc_table/push_table`, `alloc_column/push_column`, `alloc_relation/push_relation`,
  `table(_mut)`, `column(_mut)`, `relation(_mut)`, `iter_tables`, `iter_relations`, `table_columns`.
- JSON: `Schema::load_json` (Decoder.Decode + Repair, as `datasource` does),
  `decode_json` (Decoder.Decode), `unmarshal_json` (json.Unmarshal), `marshal_json`
  (json.Marshal), `to_json_output(inline)` / `table_to_json_output(t, inline)` (output/json),
  `table_marshal_json`, `column_marshal_json`, `relation_marshal_json`, `go_json_string`.
- Methods: `repair`, `clone_schema`, `clone_without_viewpoints`, `sort`, `filter`,
  `separate_tables_that_are_included_or_not`, `separate_functions_that_are_included_or_not`,
  `normalize_table_name(s)`, `find_table_by_name`, `match_tables_by_name`, `find_relation`
  (`Option`), `find_viewpoint`, `has_table_with_labels`, `find_column_by_name`,
  `find_index_by_name`, `find_constraint_by_name`, `find_trigger_by_name`,
  `find_constrains_by_column_name`, `has_column_with_values`, `show_column`,
  `collect_tables_and_relations`; free functions `viewpoint_name`, `to_cardinality`,
  `go_wildcard_match`.
- Go bytes (ADR-018): `gostr` (`from_go_bytes`, `go_bytes`, `unescape`, `go_runes`,
  `go_lossy`, `go_rune_count`, `go_cmp`, `unescape_buffer`, `Scope`, `allow_go_bytes`),
  `Schema::holds_go_bytes` / `set_holds_go_bytes`. Text that is not UTF-8 is carried as escape
  characters U+10FF00 + byte (a real U+10FF80..U+10FFFF byte by byte); inside a `Scope` opened
  for a schema that holds such text, JSON writes U+FFFD per invalid byte (Go 1.27, unescaped),
  `sort` and the wildcard filters compare Go's bytes. Valid UTF-8 takes the same path as before.

## JSON decoding: Go 1.27.3 `encoding/json` is json/v2 underneath

tbls is built with Go 1.27.3, whose `encoding/json` is the v1 API implemented on
`encoding/json/v2` (GOEXPERIMENT=jsonv2 is on by default; the reference binary contains
`encoding/json.transformSyntacticError` and jsontext, no v1 `decodeState`). So the texts are
v2's, rewritten for v1: syntax errors from jsontext (via the shared `crates/gojson`: every
truncation is `unexpected EOF` from `Decoder.Decode` / `unexpected end of JSON input` from
`Unmarshal`, `invalid escape sequence `\q` in string`, runes cut by the decoder's 64, 128, ...
byte read buffer quoted as `'\xe2'`), and `*UnmarshalTypeError` with the root type name and
the JSON pointer of the value (`json: cannot unmarshal number into Go struct field
Schema.viewpoints.0.distance of type int`, `... into .columns.0 of type string` inside a
`Table.UnmarshalJSON`, `number 1.5` for a non-integral int). Decoding keeps v1's legacy
merge semantics for duplicate keys (see `src/json/decode.rs`).

## No fallback to Go (wave 11, P2 and P2R)

`Error::Unsupported` is produced here only for Go crashes recorded with `godiag::crash` (D7):
`null` elements of the slices Go's `Repair` walks (tables, columns, relations, functions,
viewpoints, indexes, constraints) are Go's nil-dereference crash once decoding succeeds, as
every Go command panics there; a negative distance (viewpoint or `er.distance`) from a
table that reaches a cycle of relations is Go's stack-overflow crash (without a reachable
cycle, e.g. a relation without parent columns, Go's recursion ends and so does this port's
walk; `CollectTablesAndRelations` otherwise has no depth limit); a viewpoint's
label filter that reads a nil label is Go's nil-dereference crash (`filter.rs`).

`null` elements of slices `Repair` does not walk (enums, schema/table/column labels,
triggers, viewpoint groups) are kept as in Go: the vectors hold a default element there and
[`Schema::nil_elements`] lists the positions (`Schema::holds_nil_elements`). The JSON output
prints them as `null` (`kept_nil_elements_print_as_null`, = `./tbls out -t json`); the other
outputs must consult `nil_elements()` (Go: YAML/config print `null`, Markdown crashes on nil
enums and labels, xlsx on nil triggers).

A key given twice merges into Go's backing arrays: the elements a slice holds past its length
are kept per JSON pointer (`Decoder::tails`) and decoded into when the struct is decoded
again (`duplicate_keys_merge_into_the_backing_array_tail`). The dead `yaml.rs` stubs are
deleted; `gojson` never reports an unsupported syntax text.

## Proof

`cargo test` runs, without Go:

- `tests/roundtrip.rs`: 107 unique inputs (every `rust/app-cases/*.stdout` schema JSON,
  every `sample/*/schema.json`, testdata JSON, 67 synthetic edge cases) decoded, repaired and
  re-encoded indented and inline, compared byte for byte with the Go probe, plus the pointer
  graph and every viewpoint schema; error messages compared exactly.
- `tests/json_errors.rs`: 12,455 mutations of `json://` schema files (truncations, byte
  substitutions, bad escapes, invalid UTF-8, wrong types at every path, case-folded and
  duplicate keys, unknown fields, trailing data, huge numbers, nesting to 10,001) against Go
  1.27.3 `Decoder.Decode` + `Repair` + `output/json`: 12,422 identical, 33 declined, 0
  mismatched (`tests/fixtures/jsonerr/README.md`).
- `tests/ops.rs`: 27,694 checks of Sort / Filter / Separate* / CollectTablesAndRelations /
  Find* / MatchTablesByName / ShowColumn / FindRelation / Clone / Repair / OutputTable.
- `tests/wildcard.rs`: 38,269 go-wildcard `Match` results.
- Unit tests: ports of `schema/*_test.go` and `dict/dict_test.go`.

Fixtures are generated by the Go probe kept in `tests/fixtures/generator/` (copied as
`.txt` so the Go module ignores them); see `tests/fixtures/README.md`.

## Integration pass (wave 11, 2026-12-13)

- `NonNilSlices` (`Schema::non_nil_slices` / `set_non_nil_slices`): which empty `Tables`,
  `Relations` and column relations are non-nil in Go (JSON `[]`, drivers' `[]*T{}`, `Filter`'s
  `excludeTableFromSchema`, kept for `Tables` through `Clone`). Test `non_nil_slices_like_go`.
- `NilElements::relation_tables` / `relation_parent_tables`: relations whose `Table` /
  `ParentTable` is a nil pointer (Databricks foreign keys of unanalyzed tables);
  `collect_tables_and_relations` raises Go's nil dereference (D7) where Go reads them. Test
  `collect_tables_and_relations_with_a_nil_table`.
