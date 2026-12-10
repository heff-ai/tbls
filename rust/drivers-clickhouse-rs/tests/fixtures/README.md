# Fixtures

Expected outputs come from the real Go code: `datasource.Analyze(config.DSN{URL: dsn})`
(dburl.Open + Ping with clickhouse-go v2.51.0, `drivers/clickhouse` New + Analyze), then
`output/json`, before any config is applied. Server: the compose `clickhouse/clickhouse-server:24.4`
(24.4.4.113) on `localhost:9000` (native) / `8123` (HTTP, used only by `gen.py` to drop objects).

- `sql/<case>.sql`: a case. `-- dsn: <url>` lines are the URLs analyzed (index `i` in file
  order); the rest are statements, each ended by a line whose last character is `;`. Cases
  create only `tblsch*` databases and functions (never touch `testdb` and the other compose
  databases); `00_testdb` and `02_system` only read.
- `expected/<case>.<i>.golden` / `.inline.golden`: `output/json` indented / inline;
  `expected/<case>.<i>.error`: Go's `err.Error()`.
- `unsupported.txt`: `<case>.<i>` the port must answer with `Error::Unsupported` because the
  Go output is not determined (their expected file holds one Go output).
- `transcripts/<name>.server` / `.client`: the bytes ClickHouse and clickhouse-go exchanged
  for one Go probe analysis (`record.py`), with `<name>.env` holding the probe's local
  address, `$USER` and host name (they are part of every query packet).

- `http/<name>/<n>.req` / `<n>.resp`: one HTTP-protocol exchange of Go `./tbls out -t json
  --dsn ch+http://default@127.0.0.1:28123/<db>` (the proxy port; the replay test substitutes
  its own in the `Host` header), recorded by `generator/httprecord.py.txt` in front of a
  ClickHouse 24.4 HTTP port holding tbls' `testdb`.

## Regenerating

Copy `generator/main.go.txt` to `main.go` and `generator/gen.py.txt` to `gen.py` in a
scratch Go module outside the repo whose `go.mod` is tbls' `go.mod` with the module renamed,
plus `require github.com/k1LoW/tbls v0.0.0` and `replace github.com/k1LoW/tbls => /path/to/tbls`, then

    GOFLAGS=-mod=mod go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o probe .
    python3 gen.py /path/to/tbls/rust/drivers-clickhouse-rs [case ...]

`gen.py` drops every `tblsch*` database and function, runs the case with `probe exec`
(one clickhouse-go native connection), analyzes each URL 12 times, writes the first result,
reports the URLs whose output varied, and drops everything again.

Transcripts: `python3 record.py 19000 out/testdb` (a forwarding proxy to `localhost:9000`),
then `probe analyze clickhouse://default@127.0.0.1:19000/testdb`; the proxy writes
`out/testdb.0.server` and `.client`.

## Server behavior worth knowing

- `dependencies_table` lists the materialized views fed by a table (not plain views, not
  dictionaries), by name only (`dependencies_database` is ignored by Go). Its order for a
  table with several views changes when the views are re-created (seen:
  `['m5','m4','m2','m3','m1']` then `['m5','m4','m3','m2','m1']`), so no fixture has a table
  with two missing views.
- ClickHouse 24.4 checks the hello's default database after the addendum: the exception
  arrives in answer to the ping, then the server closes the connection.
- The driver's results come in one block each (ClickHouse merges sorted results; the 2,500
  column rows of `14_many` included); `tests/live.rs` checks a streamed multi-block result
  separately.
