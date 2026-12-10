# Fixtures

Expected outputs come from the real Go driver (`drivers/sqlite` `New` + `Analyze`, then
`output/json`, before any config is applied), run by the probe in `generator/`
(`main.go.txt`, `gen.py.txt`, `synth.py.txt`; `.txt` so the tbls Go module ignores them).

To regenerate: copy them to a scratch Go module outside the repo (`main.go`, `gen.py`,
`synth.py`) whose `go.mod` is tbls' `go.mod` with the module renamed and
`replace github.com/k1LoW/tbls => /path/to/tbls`, then

    go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o probe .
    python3 synth.py /path/to/tbls/rust/drivers-sqlite-rs   # only to redraw synth_*.sql
    python3 gen.py /path/to/tbls/rust/drivers-sqlite-rs

- `sql/<case>.sql`: the scripts. The probe builds each into a fresh database with
  go-sqlite3 (`db.Exec(script)`). The Rust test analyzes the same database, built by the
  sqlite-catalog fixture generator (go-sqlite3 too, page size 512) and committed as
  `rust/crates/sqlite-catalog/tests/fixtures/drivers/<case>.db`; rebuild those after
  changing a script (`rust/crates/sqlite-catalog/tests/fixtures/README.md`).
  - `testdata_*.sql`: copies of `testdata/ddl/sqlite.sql`, `test_schema.sql` and
    `createtable_too_many.sql` (the `testdata/ddl` scripts SQLite accepts).
  - `synth_NNN.sql`: 150 random schemas (`synth.py`, fixed seed).
  - everything else: hand-written edge cases.
- `expected/<case>.golden`: `output/json` indented; `.inline.golden`: inline (hand-written
  and testdata cases only); `.error`: Go's `err.Error()` when `Analyze` fails.
- `sequences.json`: lists of cases analyzed one after the other in ONE Go process; Go's
  package-level `shadowTables` leaks between them. Expected outputs are
  `expected/seq<i>-<j>-<case>.*`.
- `unsupported.txt`: cases the port must answer with `Error::Unsupported` (their `.error`
  file still holds what Go printed).
