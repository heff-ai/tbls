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

## fts5cfg (ADR-029 point 2)

`fts5cfg/`: databases whose fts5 `%_config` is a view or a virtual table. `mkcases.py.txt`
writes `cases.json` (expression packs and hand-written shapes); `gen.py.txt` builds each case
with Python's sqlite3 (page size 512) and records Go's answer (`./tbls out -t json` on a copy
named `x`: the error text or the FNV-1a hash of the JSON) in `expected.jsonl`:

    python3 mkcases.py.txt > cases.json
    python3 gen.py.txt /path/to/tbls/tbls cases.json

`deviations.txt` lists the approved ADR-031 point 3 deviations with Rust's answer (`version`
rows that disagree in an order only SQLite's query planner decides are read in plain scan
order); `tests/fts5cfg.rs` requires every other case to match Go. Cases added later without
rebuilding the others (`s3_*`, wave 11 S3: subtypes, scalar subqueries, UNION LIMIT 1,
`pragma_integrity_check`, PRIMARY KEY DESC) were built and recorded the same way and appended
to `cases.json` / `expected.jsonl`.

`w1_ic_*` (wave 11 W1): fts3/fts4/fts5 tables `t` with healthy and damaged indexes, read by
`pragma_integrity_check('t')` through the `f_config` view (the integrity message mapped to a
`version` number); built and recorded with `gen.py.txt` like the others.

`w1v_*` (W1 verifier): `porter` tables (fts3, fts4, fts5 `porter` over unicode61, ascii,
unicode61 with arguments and trigram) whose content was edited behind the index, to a
different stem, the same stem, the same copy-stemmer result, or another diacritic, and fts5
unicode61 tables edited with the token counts unchanged (`fts5: checksum mismatch`); built
like the others and appended to `cases.json` / `expected.jsonl`.

## writes (ADR-029 point 3)

`writes/`: input databases (`mkfx.py.txt`), `gen.py.txt` (records what Go's `./tbls` leaves in
every file for each DSN) and `writes.jsonl`, replayed by `tests/writes.rs`.

