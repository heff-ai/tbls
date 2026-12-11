# Open / DSN differential

What `sql.Open("sqlite3", dsn)` + `db.Ping()` + `drivers/sqlite` `Analyze` do with
go-sqlite3 v1.14.53 (SQLite 3.54.1, unix VFS), compared with `Sqlite::open` + `analyze`.

- `expected.jsonl`: one line per case that needs no shell setup and no other user:
  `{"dsn", "files", "go", "verdict"}`. `dsn` has `{d}` for the case directory; `files`
  are copied into it (`@corpus/file` from `rust/crates/sqlite-catalog/tests/fixtures`,
  `schema/x.db` from here, `src:dst` renames); `go` is `{"error": text}` or
  `{"json_fnv": FNV-1a 64 of output/json}`; `verdict` is `identical` or `declined` (this
  crate answers `Unsupported`). Replayed by `tests/open.rs`.
- `schema/*.sql`, `schema/*.db`: schemas with generated columns, STRICT and WITHOUT ROWID
  tables, fts3/fts4/fts5/rtree options (tokenizer arguments, `content=` without columns,
  `detail=` prefixes, trigram arguments) and views; the databases were built by
  go-sqlite3 from the scripts (`main.go.txt build`), invalid declarations through
  `writable_schema`.
- `generator/`: the harness and its inputs, as `.txt` so neither Go nor cargo sees them:
  `main.go.txt` (Go probe: `analyze`, `build`, `url`), `harness.py.txt` (runs both
  probes per case in fresh directories, compares answers and the files left behind;
  `nobody` cases need `setpriv` and a world-traversable base directory, e.g.
  `HARNESS_BASE=/tmp/x/run`), `gen_cases.py.txt` (the main corpus), `schema_gen.py.txt`,
  `schema_cases.json.txt`, `lock_cases.json.txt` (its `sh` lines name `holder.py.txt` /
  `walconn.py.txt` by absolute path: adjust), `export.py.txt` (writes `expected.jsonl`),
  `show.py.txt` (lists the non-identical rows of a run).

Adversarial re-check (2026-12-11), also in `generator/`: `adv_nosetup.json.txt` (exported
into `expected.jsonl`), `adv_cases.json.txt` (permissions as `nobody`, journals, WAL side
files, symlinks), `adv_lock_cases.json.txt` / `adv_lock_nolock.json.txt` (their `sh` lines
name `holder.py` by a `/path/to/generator/` placeholder: adjust), `adv_fuzz_gen.py.txt`
(seeded `-wal` / `-journal` mutations; files named `/W/...` in a case are read relative to
`harness.py`), `vtab_diff.py.txt` with `adv_vtab_fts34.json.txt` / `adv_vtab_more.json.txt`
(virtual-table declarations swapped in through `writable_schema`), `frontdoor.py.txt` with
`adv_frontdoor.json.txt` (front door vs `./tbls`), `quick_diff.py.txt` (ad-hoc DSNs). The
`schema/vtab_*.db` files were built by `main.go.txt build` from the `.sql` next to them.

`harness.py` reads its fixture files from `fx/` next to it: `plain.db` (a copy of
`@drivers/testdata_sqlite.db`), `wal_committed.db*`, `hot_journal.db*`,
`autovacuum_full.db` (from `@formats/`) and `schema/`; `@` names are read from the
sqlite-catalog fixtures directly.

Regenerate (scratch directory outside the repository; the Go probe module is tbls'
`go.mod` renamed, with `replace github.com/k1LoW/tbls => /path/to/tbls`):

    GOFLAGS=-mod=mod go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o probe .
    cargo build --example dsnprobe   # in rust/drivers-sqlite-rs
    python3 gen_cases.py cases.json
    HARNESS_BASE=/tmp/x/run python3 harness.py $PWD/probe /path/to/dsnprobe cases.json > out.jsonl
    python3 export.py $PWD/probe expected.jsonl out.jsonl:cases.json schema_out.jsonl:schema_cases.json

Results (2026-12-10) are in the crate README ("Proof").
