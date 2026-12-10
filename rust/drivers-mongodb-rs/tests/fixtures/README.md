# Fixtures

Expected outputs come from the real Go code: `datasource.Analyze(config.DSN{URL: dsn})`
(`mongo.Connect` + `Ping` with mongo-go-driver v1.17.10, `drivers/mongodb` New + Analyze), then
`output/json`, before any config is applied. Server: the compose `mongo:4.4.18` on
`localhost:27017` (`mongoadmin`/`secret`, `authSource=admin`).

- `js/<case>.js`: a case. `// dsn: <url>` lines are the URLs analyzed (index `i` in file
  order); the file is run with the legacy `mongo` shell inside the container. Cases create only
  `tblsm_*` databases and users defined on `tblsm_auth`; `00_test` and `01_errors` only read
  (the compose `test` database, and `admin`).
- `expected/<case>.<i>.golden` / `.inline.golden`: `output/json` indented / inline;
  `.extra`: one JSON array per column `[table, column, occurrences, percents as IEEE-754 bits]`
  (fields `output/json` does not print); `.error`: Go's `err.Error()`.
- `unsupported.txt`: `<case>.<i>` the port must answer with `Error::Unsupported` (their
  `.error` file holds one Go output; the text contains a random session id, so Go's text
  changes on every run).

The live test re-creates each case's databases, so MongoDB assigns new collection UUIDs and
`listCollections` (catalog order, i.e. UUID order on 4.4) may list the collections in another
order than when Go ran. The test asks the server for today's order with the mongo shell and
puts the expected tables in that order (through schema-rs, after checking that schema-rs
writes the Go file back byte for byte) before the byte comparison.

## Regenerating

Copy `generator/main.go.txt` to `main.go` and `generator/gen.py.txt` to `gen.py` in a scratch
Go module outside the repo whose `go.mod` is tbls' `go.mod` with the module renamed, plus
`require github.com/k1LoW/tbls v0.0.0` and `replace github.com/k1LoW/tbls => /path/to/tbls`,
then

    GOFLAGS=-mod=mod go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o probe .
    python3 gen.py /path/to/tbls/rust/drivers-mongodb-rs [case ...]

`gen.py` drops every `tblsm_*` database (and the `tblsm_auth` users), runs the case, analyzes
each URL 5 times, writes the first result, reports the URLs whose output varied, and drops
everything again.
