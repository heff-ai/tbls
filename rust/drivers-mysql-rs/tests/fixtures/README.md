# Fixtures

Expected outputs come from the real Go code path: `datasource.Analyze(config.DSN{URL: url})`
(dburl, go-sql-driver/mysql v1.10.1, `drivers/mysql` or `drivers/mariadb` `Analyze`), then
`output/json`, before any config is applied. The probe and the generator are in
`generator/` (`main.go.txt`, `gen.py.txt`; `.txt` so the tbls Go module ignores them).

- `cases.json`: `cases` and `sequences`.
  - A case has an optional `setup` script (`sql/<name>.sql`, mysql-client syntax with
    `DELIMITER`), the databases (`drop`) and users (`drop_users`) it creates, and `urls`:
    `[suffix, url]`, or `[suffix, url, "unsupported"]` when the port must answer
    `Error::Unsupported` (Go's output is still recorded). Cases without `setup` read the
    databases `make db` loads (`testdb`, `relations`, `relations_singular`) and the system
    schemas, read only.
  - A sequence analyzes its URLs in ONE Go process: the package-level
    `supportGeneratedColumn` / `supportCheckConstraint` flags leak from one `Analyze` to the
    next (`seq_my56_then_my8-1` has no generation expressions and no CHECK constraints).
- `expected/<case><suffix>.golden` (indented), `.inline.golden`, or `.error` (Go's
  `err.Error()`); sequences: `expected/<sequence>-<i>.*`.
- `sql/`: the edge-case databases. They are created only while their case runs and dropped
  right after (by the generator and by the Rust test). Names start with `tbls_rs_`.

Servers (compose.yml): MySQL 5.6 on 33306, MySQL 8 (8.4) on 33308, MariaDB 10.5 on 33309,
user `root` / `mypass`, loaded with `make db`.

Note: the functions query of `drivers/mysql` is not restricted to the analyzed database
(only `sys`, `information_schema`, `mysql` and `performance_schema` are excluded), so every
expected output lists the routines of every database on its server (`testdb`'s on MySQL 8).
The outputs are valid only while the servers hold exactly the `make db` databases, and an
edge-case database with routines changes every other analysis on its server while it exists.

## Regenerate

Copy `generator/main.go.txt` and `generator/gen.py.txt` to a scratch Go module outside the
repository (`main.go`, `gen.py`) whose `go.mod` is tbls' `go.mod` with the module renamed and
`replace github.com/k1LoW/tbls => /path/to/tbls`, then

    go build -o probe .
    python3 gen.py /path/to/tbls/rust/drivers-mysql-rs [case-name-prefix ...]

Running it twice gives identical files (checked: the server orders of the queries without
`ORDER BY` are stable for the same database contents).
