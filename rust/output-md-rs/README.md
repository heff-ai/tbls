# output-md-rs

Rust port of tbls `output/md` (`md.go` and its embedded templates `index.md.tmpl`,
`table.md.tmpl`, `viewpoint.md.tmpl`): the Markdown documents, the doc file writer
`Output`, the text `tbls diff` prints (`DiffSchemas`, `DiffSchemaAndDocs`), and the part
of `cmd/doc.go` that runs after `ModifySchema`. It also ports the two libraries that output
depends on: `github.com/mattn/go-runewidth` v0.0.31 (`StringWidth`, `FillRight`, the
East Asian mode from the environment, with the `uax29` v2.2.0 grapheme segmentation) and
`github.com/pmezard/go-difflib` (unified diff). Hand-written crate (ADR-008), proved
differentially against the Go package byte for byte (ADR-003). Built on `schema-rs`,
`config-rs` and `output-rs` (Mermaid ER diagram, template functions). No `unsafe`, no
C, no new third-party dependency.

## API (`output_md_rs`)

```rust
pub struct Md<'a>;                       // Go md.Md
impl<'a> Md<'a> {
    pub fn new(c: &'a Config) -> Self;   // go-runewidth East Asian mode from the process env
    pub fn with_east_asian(c: &'a Config, east_asian: bool) -> Self;
    pub fn output_schema(&self, wr: &mut dyn Write, s: &Schema) -> Result<()>;               // README.md
    pub fn output_table(&self, wr: &mut dyn Write, s: &Schema, t: TableId) -> Result<()>;    // <table>.md
    pub fn output_viewpoint(&self, wr: &mut dyn Write, i: usize, v: &Viewpoint) -> Result<()>; // viewpoint-N.md
    pub fn render_schema(&self, s: &Schema) -> Result<String>;            // same, as a String
    pub fn render_table(&self, s: &Schema, t: TableId) -> Result<String>;
    pub fn render_viewpoint(&self, i: usize, v: &Viewpoint) -> Result<String>;
}
pub struct GoEnv { pub cwd: Option<String>, pub east_asian: bool }   // GoEnv::process()
pub fn output(s: &Schema, c: &Config, force: bool, env: &GoEnv, stdout: &mut dyn Write) -> Result<()>;
pub fn doc(s: &Schema, c: &Config, force: bool, rm_dist: bool,
           er: Option<&mut dyn ErImageWriter>, env: &GoEnv, stdout: &mut dyn Write) -> Result<()>;
pub trait ErImageWriter {   // Go gviz.Output(s, c, force), supplied by the caller
    fn output(&mut self, s: &Schema, c: &Config, force: bool, stdout: &mut dyn Write) -> Result<()>;
}
pub fn diff_schemas(s: &Schema, s2: &Schema, c: &Config, c2: &Config, env: &GoEnv) -> Result<Vec<u8>>;
pub fn diff_schema_and_docs(doc_path: &str, s: &Schema, c: &Config, env: &GoEnv) -> Result<Vec<u8>>;
pub mod runewidth { string_width, fill_right, rune_width, east_asian_from, is_east_asian_locale, default_east_asian }
pub mod difflib { split_lines, unified_diff }
pub use schema_rs::{Error, Result};
```

CLI glue (all after `c.modify_schema(&mut s)`):

- `tbls doc`: `doc(&s, &c, force, rm_dist, er, &GoEnv::process(), &mut stdout)`. Pass an
  `ErImageWriter` when `c.need_to_generate_er_images()` (svg/png/jpg and not `--without-er`);
  without one `doc` returns an internal error before doing anything. It runs `--rm-dist`, the ER
  writer, `md.Output` (pages and printed paths), then `schema.json` unless
  `disableOutputSchema`, exactly like `cmd/doc.go`.
- `tbls out -t md`: set `c.er.skip = true`, then `Md::new(&c).output_schema(&mut stdout, &s)`
  (with `--viewpoint`: `c.er.skip = false; c.er.format = "mermaid"` and
  `output_viewpoint(&mut stdout, i, v)`), as `cmd/out.go` does.
- `tbls diff`: print `diff_schema_and_docs(doc_path, &s, &c, &env)?` or
  `diff_schemas(&s, &s2, &c, &c2, &env)?` raw, exit 1 when it is not empty.
- Errors are `Error::Go(msg)` with Go's exact `err.Error()`; `Error::Unsupported` is a
  recorded Go crash (D7), printed by the front door.

Notes: `output`/`doc` render the pages in memory (after `--rm-dist` and the ER images, in
Go's order) before writing them; a Go error met while rendering is replayed at the point Go
meets it (files created and paths printed before it, the failing page created
empty). The diff functions return bytes (a doc file on disk need not be UTF-8; go-difflib
compares bytes).

## No fallback to Go

Nothing in this crate declines. `Error::Unsupported` only carries a recorded Go crash
(`godiag`, D7: the front door prints Go's `panic:` line and exits 2): a user template Go
cannot parse (`template.Must`), `er.distance` unset in a Mermaid table page, a viewpoint
without a schema, nil elements Go dereferences (`adjustTable` on a short row, nil
enums/labels). Everything else is Go's behaviour or Go's error text:

- User templates (`templates.md.*`) run on `crates/gotemplate` with output-rs's Go value
  model, including every tbls method a template can call (marshaling, `ToJSONObject`,
  `Clone`, `Sort`, `Repair`, `Scan`, `Unmarshal*`, ...; see output-rs's README). A template
  that changes the schema in place changes it for the later pages, the ER images after it and
  `schema.json`, as in Go: pages are rendered in Go's order after `--rm-dist` and the ER
  images, each from `output_rs::tmpl::current(s)`.
- File-system errors are Go's `*PathError` texts (`write <path>: <errno>`, `RemoveAll`,
  `readdirent`, `MkdirAll` of a path with a NUL); an errno without a Go text gets gosys's or
  Rust's text (both fail on the same call, exit 1). A failing writer gives the errno text.
- `doc` without the `ErImageWriter` it needs is a caller bug: an internal error, never
  reached from `cmd-rs`.

## Go behavior kept (surprising)

- `doc` reports a failing `Close` of a page as Go does (`close <path>: <errno>`; README.md's
  deferred close replaces the result at the end), through `gosys::osfile::close` (Rust's
  `File` would drop the error). Proof: `rust/scripts/env_faults.py` (strace injects EIO into
  close(2); identical to the netgo build).

- If `README.md` cannot be created, `Output` returns `invalid argument`: its deferred
  `f.Close()` on the nil `*os.File` overwrites the real error.
- With `format.number`, referenced tables are numbered twice (`tablesData` numbers them,
  then `makeTableTemplateData` again: two `#` columns) and adjusted twice; the number
  column separator is `len(header)/10+1` dashes, not the column width.
- The column header separator (`----`) uses the display width of the dictionary-translated
  header even without `adjust`; the other tables' separators are fixed strings.
- The table page's Viewpoints links never get `baseUrl`; the viewpoint name in links and
  cells is not escaped; Name/Type/Default/ExtraDef/Comment cells are `|<>`-escaped but
  constraint, index, trigger, function and enum cells are not.
- Mermaid ER output is computed (and its errors returned) even with `er.skip`.
- `SplitLines("")` is `["\n"]`: a missing doc file diffs as one empty line.
- `DiffSchemaAndDocs` lists other `.md` files of the directory as removed, including a file
  named `.md` (shown as `<dsn> .`); an unreadable one (e.g. a directory named `x.md`) is an
  error.
- go-runewidth: controls (TAB, CR, LF, ESC) are width 0; VS16 does not widen; emoji/Hangul
  clusters are capped at 2; East Asian mode follows `RUNEWIDTH_EASTASIAN`, `LC_ALL`,
  `LC_CTYPE`, `LANG` (e.g. `ja_JP.UTF-8` turns it on and widens Greek/Cyrillic/`°`).
- `SeparateTablesThatAreIncludedOrNot` normalizes the viewpoint groups' table names in place
  while the pages are written (Go aliases `g.Tables`); `doc` writes `schema.json` with that.

## Proof (`cargo test`, no Go needed)

- `tests/differential.rs`: 15,717 Go cases (93 schemas x 24 `testdata/*.yml` x 14 option
  variants: adjust, number, hide columns, showOnlyFirstParagraph, mermaid with
  comment/showColumnTypes/distance, skip, baseUrl+png, a Japanese dictionary, East Asian
  widths, sort); 54,117 outputs (README, every table, every viewpoint) compared by SHA-256,
  length and error: 0 mismatches, 0 Unsupported (user templates of
  `out_templates_test_tbls.yml` included).
- `tests/default_templates.rs`: Go's embedded `index/table/viewpoint.md.tmpl` run as user
  templates give the hand-written ports' bytes on all 54,131 outputs of those cases.
- `tests/user_templates.rs`: 21,887 Go records of 1,794 random user templates over tbls'
  template data (md index/table/viewpoint, dot schema/table/viewpoint, plantuml and
  mermaid schema/table) x 14 schemas (generator `fixtures/generator/usertmpl_*.go.txt`):
  15,658 identical (output, partial output and error), 2,641 identical up to Go's random
  heap addresses (Go 1.26+ prints other addresses on every run, also in decimal with `%d`,
  and `dict.Dict`'s `sync.Map` internals; the generator records Go's output with those
  replaced by the port's fixed placeholder `0xc000010000`), 3,588 schema/config pairs Go
  rejects in `ModifySchema` (reproduced), 0 Unsupported, 0 mismatched.
- `tests/files.rs`: 4,328 Go records of `DiffSchemas` (2,008), `DiffSchemaAndDocs` (1,636,
  with extra/unreadable files and missing directories), `Output` (680: files, printed
  paths, `force`) and its error paths (4): 0 mismatches.
- `tests/recorded.rs`: the recorded CLI cases, byte for byte: all 613 `.md` files of the
  30 `doc-*` cases and the 23 `sample/*` directories; the full stdout, `.md` files and
  `schema.json` of the 30 `doc-*` runs through `doc` (with `--rm-dist`); 15 `out-*-md`
  outputs (incl. `--viewpoint`); 25 `diff-*` cases (empty diffs, `--sort`, `json://`,
  `TBLS_DSN`/`TBLS_DOC_PATH`, the missing doc path error).
- `tests/go_tests.rs`: ports of `md_test.go` (13 golden files of `TestOutput`,
  `TestDiffSchemaAndDocs`, `TestDiffSchemas`, `TestAdjustTableEastAsianWidth`; the user
  template test `TestOutputTemplate` compares its 6 golden files), `md_pipe_escape_test.go`,
  `md_table_comment_escape_test.go`.
- `tests/runewidth.rs`: 30,000+ strings x 2 modes of `StringWidth` and `FillRight`, and
  6,000+ `%.1f` floats. `tests/difflib.rs`: 600 unified diffs incl. the autojunk path.

Not covered by a recording: `diff-postgres18-vs-postgres` (no recorded schema of the
config-less postgres run; `DiffSchemas` is covered by the probe), and the occurrences /
percents of `doc-mongo` (not serialized in the JSON; restored from the recorded cells).
Fixtures and probes: see `tests/fixtures/README.md`.

## Doc paths that are not UTF-8

`GoEnv.escaped` (the front door's escaped run, `config_rs::argbytes`): `c.doc_path` may hold
escapes; every file-system call goes through `GoEnv::os_path`, which uses the bytes they stand
for, and `os.ReadDir` names come back escaped (sorted by their bytes). The paths printed and
the error texts keep the escapes; `cmd-rs` turns them into Go's bytes (escapes are
collision-free since wave 11: a real U+10FF80..U+10FFFF is carried byte by byte).

## Text that is not UTF-8 (ADR-018)

For a schema with `holds_go_bytes()`: pages, file names (`<table>.md`), printed paths, `diff`
texts and labels are Go's bytes; go-runewidth measures each invalid byte as one
`utf8.RuneError` (`--adjust-table`); directory entries compared by `diff` are escaped the same
way; the Mermaid ER block is carried through as bytes. Proof:
`drivers-sqlite-rs/tests/probes/bytes_probe.py`.

## Integration pass (wave 11, 2026-12-13)

- A column relation whose table is a nil pointer in Go (Databricks FK of an unanalyzed table)
  raises Go's nil dereference (D7) where `md.go` reads `r.Table.Name` / `r.ParentTable.Name`.
