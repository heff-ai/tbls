# Fixtures

Expected outputs come from the real Go code path: `datasource.Analyze(config.DSN{URL: url})`
(dburl, go-mssqldb v1.11.2, `drivers/mssql` `Analyze`), then `output/json`, before any
config is applied. The probe and the generator are in `generator/` (`main.go.txt`,
`gen.py.txt`; `.txt` so the tbls Go module ignores them).

- `cases.json`: `admin_url` (master on the compose SQL Server) and `cases`. A case has an
  optional `database` it creates (`create`: a custom `CREATE DATABASE` statement, e.g. with a
  collation), `server_setup` statements run on master first (logins), a `setup` script
  (`sql/<name>.sql`, sqlcmd syntax: a line `GO` ends a batch), `cleanup` statements run on
  master after the database is dropped, and `urls`: `[suffix, url]`, or
  `[suffix, url, "unsupported"]` when the port must answer `Error::Unsupported` (Go's output
  is still recorded), plus `"no-go"` when Go is not run at all (`azuresql://`, which tries
  Azure AD). Cases without `database` read `testdb`, `mssqltestdb`, `azuresqldb` and `master`
  as `make db` loads them, read only.
- `expected/<case><suffix>.golden` (indented), `.inline.golden`, or `.error` (Go's
  `err.Error()`).
- `sql/`: the edge-case databases. They exist only while their case runs and are dropped
  right after (by the generator and by the Rust test). Names start with `tbls_rs_`; the
  logins `tbls_rs_low`, `tbls_rs_low2` and `tbls_rs_ünï` are dropped too.

Server (compose.yml): SQL Server 2019 on 11433, `SA` / `MSSQLServer-Passw0rd`, loaded with
`make db`. The goldens hold `@@VERSION` (build number and date): an image update changes them.

## Regenerate

Copy `generator/main.go.txt` and `generator/gen.py.txt` to a scratch Go module outside the
repository (`main.go`, `gen.py`) whose `go.mod` is tbls' `go.mod` with the module renamed and
`replace github.com/k1LoW/tbls => /path/to/tbls`, then

    go build -o probe .
    python3 gen.py /path/to/tbls/rust/drivers-mssql-rs [case-name-prefix ...]

Running it twice gives identical files (checked; `ms_testdb-packet-512` was the only
difference: Go prints `... cannot read handshake packet: EOF` or, usually, `... invalid
packet size, it is longer than buffer size`; since wave 11 the expected file holds the
second, which the port always prints).
