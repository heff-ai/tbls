# Fixtures

Expected outputs come from the real Go code: `datasource.Analyze(config.DSN{URL: dsn})`
(dburl with tbls' scheme registrations, lib/pq, `Ping`, `postgres.New` or `redshift.New`,
`Analyze`), then `output/json` indented and inline, before any config is applied. The probe is
`generator/main.go.txt`; `generator/gen.py.txt` drives it (`.txt` so the tbls Go module
ignores them).

To regenerate: copy them to a scratch Go module outside the repo (`main.go`, `gen.py`) whose
`go.mod` is tbls' `go.mod` with the module renamed and
`replace github.com/k1LoW/tbls => /path/to/tbls`, then

    go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o probe .
    (cd /path/to/tbls/rust/drivers-postgres-rs && cargo run --example fake_redshift -- 55499 &)
    python3 gen.py /path/to/tbls/rust/drivers-postgres-rs

with the compose databases up (`make db`). The generator creates each setup database (and
role) with `psql -c "<whole script>"` (one simple-protocol Query, `PGCLIENTENCODING=UTF8`), as
`tests/live.rs` does with this crate's own connection, runs the probe, and drops them again.

- `cases.json`: `servers` (name -> port), `setups` (database name, scripts, optional
  `create` options, `admin` / `cleanup` SQL run in database `postgres`), `cases` (`name`,
  `dsn`, `setup`, `unsupported`: the port must answer `Error::Unsupported`; Go's output is
  still recorded).
- `sql/*.sql`: `base.sql` (every version: schemas and identifiers with spaces, quotes and
  Unicode, comments with newlines and emoji, every column type family and default kind,
  domains, enums, every constraint kind incl. EXCLUDE and constraint triggers, expression /
  partial / multi-column / hash / GIN indexes, triggers, functions, aggregates, views of
  views, materialized views, inheritance, empty tables), `modern.sql` (15 and 18: partitions,
  identity and stored generated columns, procedures, window functions, NULLS NOT DISTINCT,
  INCLUDE, a foreign table), `pg18.sql` (temporal keys, named NOT NULL, NOT ENFORCED),
  and one script per edge case (see each file's comment).
- `fake_redshift_cases.json`: DSNs (`{port}` is replaced) for the scripted Redshift-like
  server of `../fake_redshift/server.rs`.
- `expected/<case>.golden` / `.inline.golden`, or `expected/<case>.error` (Go's
  `err.Error()`).
