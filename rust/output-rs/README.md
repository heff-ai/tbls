# output-rs

Rust port of tbls `output/output.go` (the `Output` interface and `Funcs`, the template
functions) and of `output/dot`, `output/plantuml` and `output/mermaid` with their embedded
default templates. Hand-written crate (ADR-008), proved differentially against the Go
packages byte for byte (ADR-003). Built on `schema-rs` and `config-rs`.

## User templates (`src/tmpl.rs`)

`templates.{dot,puml,mermaid}.{schema,table}` are read with Go's `os.ReadFile` texts
(relative to the working directory, or `with_cwd`), parsed and executed by
`crates/gotemplate` with `output.Funcs(&MergedDict)`, over the values Go passes: the
`map[string]interface{}` of each output with `*schema.Schema`, `*schema.Table`,
`[]*schema.Table`, `[]*schema.Relation`, `*config.ShowColumnTypes`, ... modeled with Go's
type names, field order, method sets (`FindTableByName`, `FindColumnByName`,
`ShowColumn`, `Labels.Contains`, `Cardinality.String`, `sql.NullString.Value`,
`dict.Dict.Lookup`, ...) and pointer identity. `GoData` builds them for output-md-rs.
`lcardi`/`rcardi` compare their argument with the four `schema.Cardinality` constants
exactly, like Go's `switch` (an alias such as `"1"` or `"zero or one"` takes the default
branch); read errors use `gosys`'s errno texts of the running OS.

## API (`output_rs`)

```rust
pub trait Output {
    fn output_schema(&self, wr: &mut dyn Write, s: &Schema) -> Result<()>;            // Go OutputSchema
    fn output_table(&self, wr: &mut dyn Write, s: &Schema, t: TableId) -> Result<()>; // Go OutputTable
}
pub struct Dot<'a>;      Dot::new(&Config)      + Output + output_viewpoint(wr, &Viewpoint)
pub struct PlantUml<'a>; PlantUml::new(&Config) + Output
pub struct Mermaid<'a>;  Mermaid::new(&Config)  + Output
pub mod funcs;  // nl2br, nl2br_slash, nl2mdnl, nl2space, escape_nl, escape_double_quote,
                // show_only_first_paragraph, lookup(&Dict, _), label_join, escape (mdurl.Encode),
                // escape_mermaid, lcardi, rcardi, html (text/template builtin)
pub use schema_rs::{Error, Result};
```

`tbls out -t dot|plantuml|mermaid` is `X::new(&cfg).output_schema(&mut stdout, &s)` on the
schema after `Config::modify_schema` (with `--viewpoint`, on the viewpoint's schema). The
md output with `er.format: mermaid` embeds `Mermaid::output_schema` / `output_table`
(`"```mermaid\n{}```"`); gviz renders `Dot::output_schema` / `output_table` /
`output_viewpoint`.

Config read: `er.comment` (`showComment`), `er.hideDef` (`showDef`), `er.distance`
(`OutputTable`), `templates.{dot,puml,mermaid}.{schema,table}`. `er.showColumnTypes` and
`MergedDict` are passed to the Go templates but the default templates do not use them
(showColumnTypes acts through `Column.HideForER` / `Relation.HideForER` set by
`ModifySchema`; `lookup` is not called).

Errors: a template that fails while executing (`index $r.Columns 0` on a relation without
columns, dot only) writes the partial output first and then returns Go's exact message,
e.g. `template: NAME:41:33: executing "NAME" at <index $r.Columns 0>: error calling index:
reflect: slice index out of range`, like Go writing straight to stdout.

## What returns `Unsupported` (nothing is written)

- A user template (`templates:` in the config) that Go cannot parse (Go panics in
  `template.Must`), that is not UTF-8, or that reaches something the engine or the value
  model declines (see `crates/gotemplate/README.md`; in the tbls model: printing the
  address of a `*schema.X`, the `MarshalJSON`/`MarshalYAML`/`ToJSONObject`/`Clone`/
  `Sort`/`Repair`/`Filter`/`Separate*`/`FindRelation`/`Scan`/`Viewpoints.Merge`/`dict.Dict`
  write methods, `NormalizeTableNames` that would rewrite its argument, viewpoint table names
  Go normalizes in place, `eq nil`/`%#v` of an empty schema slice (nil or empty is not
  kept)), or a read error whose errno is outside the common set.
- `er.distance` unset (`None`) in `output_table` (Go dereferences a nil `*int`).
- `output_viewpoint` of a viewpoint without a schema (Go nil dereference).
- A template execution error whose template name holds `%` (Go formats the location as a
  format string).
- `CollectTablesAndRelations` deeper than schema-rs's bound (negative distance; Go
  overflows its stack).
- A failing writer.

## Proof (`cargo test`, no Go needed)

- `tests/differential.rs`: 4,086 Go cases (89 schemas x 24 configs x option variants),
  75,867 outputs compared (sha256 + length + error message), 0 mismatches, 0 Unsupported;
  the user templates of `out_templates_test_tbls.yml` (`testdata/templates/*`) included;
  the rest of the cases are Go `ModifySchema` errors reproduced by config-rs, Go panics in
  `ModifySchema` (28) and configs config-rs declines.
- `tests/default_templates.rs`: Go's embedded `templates/*.tmpl` run as user templates
  (through `crates/gotemplate` and the Go value model of `src/tmpl.rs`) give exactly the
  hand-written ports' bytes and errors on all 75,699 outputs of the differential cases.
- `tests/funcs.rs`: 9,340 checks of every `Funcs` function and `html` against Go.
- `tests/go_tests.rs`: ports of `dot_test.go`, `plantuml_test.go`, `mermaid_test.go` (all
  golden files, viewpoints included) and `output_test.go`.
- `tests/recorded.rs`: the recorded CLI outputs `out-<db>-{dot,plantuml,mermaid}` of all 14
  databases (42 files), `out-sqlite-dot-table-distance`, `out-viewpoints-mermaid-1`, and
  the 28 Mermaid blocks of `doc-mermaid` and `doc-sqlite-rm-dist`, byte for byte.

### Can the recorded diagrams be rendered from the recorded `out -t json` schema?

Not by running Go's own pipeline on it (probe `generator/jsonq_*.go.txt`):

- `json://` DSN (or the JSON loaded) + `ModifySchema` with the same config differs for 9
  of 14 databases: the config's `relations:` are added a second time (duplicate lines),
  and `detectPKFK` now sees the virtual relations (config `relations:` and
  `detectVirtualRelations`) that the live run only added after it, so their columns gain
  `FK` (`# ` in PlantUML, ` FK` in Mermaid).
- The doc path's `schema.json` branch (`getSchemaFromJSONorDSN`: Repair + FilterTables
  only) loses `PK`/`FK` (not serialized).
- `detect-relations`: Go cannot load its own JSON (`failed to repair relation: not found
  table 'testdb.users'`): the live schema has a relation to a table of another database
  that is not in `tables`.

It is enough with a replay that rebuilds what the JSON lacks: PK from indexes whose def
contains `PRIMARY`, FK from non-virtual parent relations only, then `showColumnTypes`
(`HideForER`). With that, Go's renderings equal the recorded outputs for the 13 databases
whose JSON loads (39 files); `tests/recorded.rs` does the same in Rust for all 14
(detect-relations with the external table put back into the arena, outside `tables`).
The replay is test scaffolding, not part of the crate: it misses a column whose FK
relation was turned virtual by an `override: true` config relation.

## Text that is not UTF-8 (ADR-018)

For a schema with `holds_go_bytes()`, `output_schema`/`output_table` open a
`schema_rs::gostr::Scope` and write Go's bytes: names and SQL raw, `escape` (`mdurl.Encode`)
percent-encodes each byte of 0x80 or more, `escape_mermaid` reads each invalid byte as one rune.
User templates over such a schema decline (`len`, `slice`, `printf` would need Go's bytes in
`crates/gotemplate`). Proof: `drivers-sqlite-rs/tests/probes/bytes_probe.py`.

## Wave 9 (2026-12-11): Go panics are crashes (ADR-024)

A user template Go cannot parse (`template.Must`) records `panic: <parse error>`; the nil
`er.distance` and viewpoint-schema guards record a nil dereference. For `out` the front door
prints what was written before (nothing for these sites) and the first line, exit 2.
