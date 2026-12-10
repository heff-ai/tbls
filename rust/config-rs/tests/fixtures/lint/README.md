# lint fixtures

Expected outputs of `tbls lint` recorded from the Go original (tbls 1.97.1, go1.27.3,
labstack/gommon v0.5.0, IGLOU-EU/go-wildcard v2.1.1). `tests/lint.rs` replays them without Go.

| file | cases | what |
|------|-------|------|
| `app_cases.json` | 22 | the recorded CLI cases `rust/app-cases/lint-*` that reach the rules (stdout and exit status copied from the recording), each with the raw schema of its database and its config |
| `cases.json` | 3202 | (every testdata config + 1 empty) x (every schema) and generated lint configs per schema, run through `config.New` + `Load` + `datasource.Analyze(json://)` + `ModifySchema` + the rule loop of `cmd/lint.go`: stdout (plain; the tty colors for every 8th case) and exit status, or Go's error, or `unsupported` (unrelatedTable listing 2+ tables: random order in Go) |
| `bq.json` | 463 | `checkLabelStyleBigQuery` (through `LabelStyleBigQuery.Check`) |
| `schemas/raw_*.json` | 14 | `json.Marshal` of `datasource.Analyze(dsn)` for every database of the recorded cases (SQLite from `rust/app-cases/files/testdata/testdb.sqlite3`, which differs from the repo's current `testdata/testdb.sqlite3`). From `raw_detect_relations` the relation `external_refs -> testdb.users` is dropped: it points at a table of another database that is not in `Schema.Tables`, which JSON cannot carry (`Repair` fails). No lint config of those cases reads relations. |
| `schemas/synth_*.json` | 8 | synthetic edge cases (`generator/synth.py.txt`): `lint_test.go`'s `newTestSchema`, BigQuery labels, duplicate relations (incl. Go's `%v` key collision), postgres/redshift `current_schema` normalization, one/zero unrelated tables, wildcard characters and unicode in names |
| `configs/` | | copies of `testdata/*.yml`, `testdata/config/*` (`config__*`), `noconfig.yml` |

Other schemas come from `../schemas/` (the config-rs fixtures: `sample/*/schema.json`,
recorded `out-*-json` outputs, `testdata/test_schema.json`).

The Go side was also checked against the real binary: the 22 app cases match the recordings;
300 random `cases.json` outputs match `./tbls lint json://<schema> -c <config>` (stdout and exit
status); 15 colored outputs match `./tbls lint` run under a pty (`script`).

## Regenerating

`generator/` holds the probe (`probe_main.go.txt` = `cmd/probe/main.go` of a Go module outside
the repo with the repo's `go.mod` requirements and `replace github.com/k1LoW/tbls => <repo>`,
built with `-tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled"`), `run.py.txt` and
`synth.py.txt` (in `gen/`). `probe raw <dsn>` dumps a raw schema into `raw/` (databases of
`compose.yml` up); `python3 gen/run.py` rewrites these fixtures.
