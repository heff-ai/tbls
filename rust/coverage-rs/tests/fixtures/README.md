# coverage-rs fixtures

Recorded from the Go original; the Rust tests need no Go.

- `schemas/*.json`: crafted inputs (wide/ambiguous/combining/emoji/HTML/U+2028 table names,
  `table comment required.` / `column comment required.`, index/constraint/trigger comments,
  no tables, rounding edge cases). `docpath/schema.json` is `schemas/wide.json`, read through
  `configs/docpath_tbls.yml` (the `getSchemaFromJSONorDSN` schema-file branch).
- `configs/*.yml`: crafted configs (additional comments, name/desc, filters, sort, errors).
- `measure.jsonl`: a Go probe (module outside the repo, `replace github.com/k1LoW/tbls =>` the
  repo) loading each schema with `datasource.AnalyzeJSONStringOrFile`, running
  `coverage.Measure` (with the `json:"-"` Covered/Total) and the printing code of
  `cmd/coverage.go` with gommon/color disabled/enabled and go-runewidth East Asian width
  off/on, plus the `-t json` encoder output. Inputs: `rust/app-cases/out-*-json.stdout`,
  `sample/*/schema.json`, `schemas/*.json` (paths relative to the repo root).
- `grid.txt`: the same probe, `coverage.Measure` of one table with `total` items and
  `covered` comments for every 0 <= covered <= total <= 150: `total covered %g json`.
- `e2e.json`: the reference binary `./tbls coverage` run at the repo root with only `PATH` and
  `HOME` set (`RUNEWIDTH_EASTASIAN=1` where `ea`), stdout deduplicated into `outputs`, the
  repo root path replaced by `[CWD]`; stderr was empty in every case.
