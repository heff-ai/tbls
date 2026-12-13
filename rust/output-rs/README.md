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
                         // + output_viewpoint_of(wr, &Schema, &Viewpoint) (knows the parent)
pub struct PlantUml<'a>; PlantUml::new(&Config) + Output
pub struct Mermaid<'a>;  Mermaid::new(&Config)  + Output
pub mod funcs;  // nl2br, nl2br_slash, nl2mdnl, nl2space, escape_nl, escape_double_quote,
                // show_only_first_paragraph, lookup(&Dict, _), label_join, escape (mdurl.Encode),
                // escape_mermaid, lcardi, rcardi, html (text/template builtin)
pub mod tmpl;   // GoData, Run, current, note_non_nil_slices(&Schema, NonNil),
                // note_viewpoint_schemas(&Schema), register_nil_groups(&Schema)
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

## No fallback to Go

Nothing in this crate declines. `Error::Unsupported` only carries a recorded Go crash
(`godiag`, D7: the front door prints Go's `panic:` line and exits 2): a user template Go
cannot parse (`template.Must` panics), `er.distance` unset in `output_table` (nil `*int`),
`output_viewpoint` of a viewpoint without a schema, a nil viewpoint group. Everything else
is Go's output or Go's error text:

- A template file that cannot be read: Go's `*PathError` text for any errno (gosys's text,
  or Rust's for an errno gosys does not name; both fail, exit 1). Bytes that are not UTF-8
  are Go's bytes (ADR-018).
- A failing writer: the errno text, as `text/template` returns the writer's error.
- A template name holding `%`: printed as written (Go reads it as a format verb; both fail).

### Nil versus empty slices

Go tells a nil slice from an empty one (`ne .Relations nil`, `eq .Tables .Tables` fails
with `non-comparable type []` only for a non-nil slice, `printf "%#v"` prints
`[]*schema.Table{}` or `(nil)`); the schema model does not record nil-ness, so the data
follows how Go built each slice (proof: `output-md-rs/tests/user_templates.rs`,
`tests/nil_slices.rs`, both checked against Go):

- `Tables` (`tables[1:]`) and `Relations` of the table templates (dot, PlantUML, Mermaid)
  come from `CollectTablesAndRelations` (`[]*T{}`): never nil. So are a viewpoint group's
  `Tables` (`SeparateTablesThatAreIncludedOrNot`) and the ungrouped `Tables` (`lo.Without`).
- A viewpoint's schema whose filter excluded a table (it holds fewer tables than the
  schema): `excludeTableFromSchema` rebuilt `Tables`, `Relations` and every column's
  `ChildRelations`/`ParentRelations` as `[]*T{}` (`note_viewpoint_schemas`; output-gviz-rs,
  `md::doc`/`output` and `output_viewpoint_of` call it, and a viewpoint reached through
  `.Viewpoints` knows its parent). Without an exclusion the clone's empty slices are nil.
- The top-level schema: nil-ness depends on the data source (Go's drivers build `Tables`
  and most build `Relations` with `[]*T{}`; JSON `"tables": []` is non-nil, a missing key
  nil). The caller that loaded the schema records it with `note_non_nil_slices`; an empty
  slice it did not record reads as nil.

These records, the group names Go normalized in place and the nil viewpoint groups are
kept by schema address for one output run (`tmpl::Run`) and forgotten when the outermost
run ends (a later schema can reuse the address).

### The tbls methods a template can call (`src/tmpl_methods.rs`)

Every method of the tbls types in the template data is answered, as Go's `text/template`
calls it (proof: `output-md-rs/tests/template_methods.rs`, 15 Go cases; front door vs
`./tbls` with `TBLS_RUST_NO_FALLBACK=1` over the same templates and an ER-template case):

- Read-only: `MarshalJSON` (Schema, Table, Column, Relation, `dict.Dict`), `MarshalYAML`
  (Table, Column, Relation; output-yaml-rs) and `dict.Dict.MarchalYAML`, `ToJSONObject`
  (the `schema.*JSON` structs; `(*Driver)`/`(*DriverMeta)` give nil for a nil receiver),
  `Clone`, `CloneWithoutViewpoints`, `FindRelation` (pointer identity; its error prints
  the port's fixed address where Go prints heap addresses), `Filter` (only a nil
  `*FilterOption` exists in a template: Go's nil dereference error), `Viewpoints.Merge`.
- In place: `Sort`, `Repair`, `sql.Null{String,Int32,Float64}.Scan` (Go 1.27's
  `convertAssign`; a failed scan clears `Valid` and keeps the value), `UnmarshalJSON` /
  `UnmarshalYAML` of Table, Column, Relation and `dict.Dict` (Go 1.27 `encoding/json` v1
  texts, goccy texts through `crates/goyaml`), `NormalizeTableNames` of a schema slice
  (a viewpoint's or group's tables or labels, index/constraint columns, enum values,
  search paths), `Viewpoints.Merge` writing the slot of a same-named viewpoint. The
  changed schema is a copy every later read sees (`tmpl::current`): the rest of the
  template, the later pages and images of the run (output-md-rs, output-gviz-rs read
  `current` before each page/image, as Go re-reads `s.Tables[i]`) and `schema.json`.
  `tmpl::Run` scopes the changes to one output run.
- Methods `text/template` refuses to call (no result: `dict.Dict.Delete/Store/Merge/
  MergeIfNotPresent/Range`; three results: `FindViewpoint`, `Separate*`,
  `CollectTablesAndRelations`) fail in gotemplate's `goodFunc` check, as in Go.

Not kept (deliberate, recorded in the feature-parity ledger): Go's `index`/`range` results
are addressable slots, so a variable bound before an in-place change sees the slot's new
element (or a field's new value); the port's variables keep the value they were bound to.
Expressions evaluated after the change see it in both.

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
User templates over such a schema run on Go's bytes (`crates/gotemplate` `parse_go_bytes` /
`execute_bytes`). Proof: `drivers-sqlite-rs/tests/probes/bytes_probe.py`.

## Wave 9 (2026-12-11): Go panics are crashes (ADR-024)

A user template Go cannot parse (`template.Must`) records `panic: <parse error>`; the nil
`er.distance` and viewpoint-schema guards record a nil dereference. For `out` the front door
prints what was written before (nothing for these sites) and the first line, exit 2.

## Integration pass (wave 11, 2026-12-13)

- `non_nil_slices` also reads the schema's own record (`Schema::non_nil_slices`, set by the
  data source), so a driver's empty `Relations` is `[]*schema.Relation{}` in templates.
