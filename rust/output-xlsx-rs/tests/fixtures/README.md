# Fixtures

Recorded from the real Go packages (`output/xlsx` with github.com/loadoff/excl, `config`,
`schema`) by the probe in `generator/` (copied as `.txt` so no Go/Python tooling picks them up).

To regenerate: make a scratch Go module outside the repo whose `go.mod` is tbls' `go.mod`
with the module renamed and `replace github.com/k1LoW/tbls => /path/to/tbls`; put
`probe_main.go.txt` in `probe/main.go` and `fold_main.go.txt` in `fold/main.go`, build them
(`go build -o probe/probe ./probe`, `go build -o fold/fold ./fold`), put `gen.py.txt` and
`run.py.txt` in `gen/`, then `python3 gen/gen.py` (writes `inputs/`, `cases.jsonl`),
`python3 gen/run.py` (runs the probe with `TMPDIR` set to a scratch directory, writes
`expected.jsonl`) and `fold/fold > go_fold.tsv` (`fold_main.go.txt` also needs the copy of
x/text's `unicode/norm` described at its top, as `fold/gonorm`).

- `cases.jsonl`: one case per line: a schema (`schema`: file under `inputs/schemas`, or
  `template` + `value`: `inputs/templates/<slot>.json` with `"@@V@@"` replaced by the JSON
  string of `value`), an optional config (`inputs/configs`, loaded like `tbls out -c`, then
  `ModifySchema`), and `table` for `OutputTable`.
  Real schemas: `sample/*/schema.json`, the recorded `out -t json` outputs of
  `rust/app-cases` (as committed), `testdata/*.json`, the schema-rs and config-rs fixtures.
  Synthetic: every slot of the template schema with hand-picked values (sheet-name limits,
  quotes for the HYPERLINK formula, control characters, line breaks, Unicode case/NFKC
  collisions) and random strings; `xs-*` schemas for excl's sheet reopening (names equal
  after `strings.ToLower(NFKC())`, 31-character truncation, the "Tables of" sheet),
  empty tables, >100 rows, occurrences/percents, multi-relation children/parents;
  `xdict*` configs mapping every dictionary word (long values push the schema sheet name
  past 31 characters) with `hideColumnsWithoutValues`.
- `expected.jsonl`: per case `skip` (Go rejects the config or schema first), `panic` (Go
  panics inside `OutputSchema`), or for `schema` / `table`: `{"e": msg}` or `{"shape",
  "digest"[, "parts"]}`. `shape` is the FNV-1a 64 of every zip record field except sizes and
  offsets; `digest` is the FNV of the part listing `name<TAB>fnv<TAB>crc32|-` after the
  relationship ids (clock + random in Go) are numbered by first appearance in
  `xl/_rels/workbook.xml.rels`; `parts` is that listing for `real-*` and `xs-*` cases.
- `go_fold.tsv`: excl's sheet-name key per scalar value from Go (`fold/`), for `tests/fold.rs`.
- `go_nfkc_props.tsv` (`fold props`, without the Hangul syllables) and `go_nfkc_pairs.tsv`
  (`fold pairs`): Go's NFKC properties per rune (flags, lead/trail class, leading
  non-starters, decomposition) and composition map, which `src/gonorm.rs` derives.
- `go_fold_strings.jsonl`: `[name, Go's key]` for the names `fold_strings.py.txt` writes
  (`python3 fold_strings.py go_fold.tsv unassigned.tsv | fold/fold keys`, where
  `unassigned.tsv` is `fold unassigned`; the same ranges as `fold::GO_UNASSIGNED`). For a
  larger corpus set `SEED`/`N` in a copy of the script and run `OUTPUT_XLSX_FOLD_STRINGS=<file>
  cargo test --test fold`.
- `go_zip64.tsv`: Go 1.27 `archive/zip` Zip64 layouts from `zip64_main.go.txt` (a module of
  its own; `go run .` takes a few seconds and streams several GiB without storing them), for
  `tests/zip64.rs`.

`BIG=1 FIX=<scratch dir> python3 gen/gen.py` adds every real schema x every testdata config;
run it with `OUTPUT_XLSX_FIXTURES=<scratch dir> cargo test --test differential`
(`OUTPUT_XLSX_DUMP=<dir>` writes the Rust parts of a mismatching case there).
