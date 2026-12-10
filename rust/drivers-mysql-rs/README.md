# drivers-mysql-rs

Rust port of tbls `drivers/mysql` (`mysql.go`, with the `show_auto_increment` /
`hide_auto_increment` options) and `drivers/mariadb` (`mariadb.go`): reads a MySQL or
MariaDB database's schema into a `schema_rs::Schema` exactly as the Go driver does (tables,
views and their referenced tables through `ddl_rs::port::parse_referenced_tables`, columns
with generation expressions, indexes, PRIMARY KEY / UNIQUE / FOREIGN KEY / CHECK
constraints, triggers, relations including foreign keys to other databases, stored
procedures and functions, `driver.name` / `driver.database_version` / `driver.meta.dict`).

It talks to the server with its own pure-Rust MySQL protocol client (`proto`), written after
go-sql-driver/mysql v1.10.1 so the server sees the same session: no C, no FFI, no TLS stack.

```rust
use drivers_mysql_rs::{Mysql, Options};
// datasource_rs::analyze(&Dsn::new("my://root:mypass@localhost:33308/testdb?hide_auto_increment"))
// gives SqlTarget { kind: Mysql, schema_name: "testdb",
//                   driver_dsn: "root:mypass@tcp(localhost:33308)/testdb",
//                   hide_auto_increment: true, .. }
let opts = Options { show_auto_increment: false, hide_auto_increment: true };
let driver = Mysql::open("root:mypass@tcp(localhost:33308)/testdb", opts)?; // dburl.Open + Ping
let mut s = schema_rs::Schema::new();
s.name = "testdb".to_string();
driver.analyze(&mut s)?;
```

## Public API

- `Mysql::open(driver_dsn, Options)` / `Mysql::open_mariadb(driver_dsn, Options)`: what
  `datasource.Analyze` does for the `mysql` dburl driver (`dburl.Open` = go-sql-driver
  `ParseDSN` of the driver DSN, then `db.Ping()`), then `mysql.New` / `mariadb.New`.
  `Mysql::new(Conn, Options)`, `Mysql::new_mariadb(Conn, Options)`,
  `enable_maria_mode()`, `connection()`.
- `Mysql::analyze(&self, &mut Schema)` (Go `Analyze`, with the process-wide support flags),
  `Mysql::analyze_with_support(&self, &mut Schema, &mut Support)` (explicit flags),
  `Mysql::info()` (Go `Info`), `support()` (snapshot of the process-wide flags).
- `Options { show_auto_increment, hide_auto_increment }` (`mysql.ShowAutoIcrrement()`,
  `mysql.HideAutoIcrrement()`; both set: show wins, as in Go's `switch`).
- `dsn::parse_dsn`, `dsn::Config`, `proto::Conn` (`connect`, `ping`, `exec`).
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`; `Error::Unsupported(reason)` means: fall back to the Go original.

## Connection (go-sql-driver/mysql v1.10.1)

- Handshake v10 with go-sql-driver's capability flags (incl. `CLIENT_DEPRECATE_EOF`),
  collation id 45 (`utf8mb4_general_ci`), the database in the handshake, no TLS, then
  `COM_PING` (`db.Ping()`).
- Authentication: `mysql_native_password`; `caching_sha2_password` fast path, and the full
  path over plain TCP: request the server's RSA public key and send the password XORed with
  the scramble, RSA-OAEP(SHA-1) encrypted, as go-sql-driver does (RustCrypto `rsa`, `sha1`,
  `sha2`); `sha256_password` (same public-key request; MySQL 8.4 switches unknown users to
  it); the auth-switch request. Server errors print as `MySQLError.Error()`
  (`Error 1045 (28000): Access denied ...`, `Error 1049 (42000): Unknown database ...`).
- Queries with arguments go through `COM_STMT_PREPARE` / `COM_STMT_EXECUTE` (binary result
  sets) and `COM_STMT_CLOSE`, as `database/sql` does with go-sql-driver's default
  `interpolateParams=false`; queries without arguments (`SHOW CREATE TABLE`, `SELECT
  version();`, the functions query) use `COM_QUERY` (text result sets). Values convert to
  Go strings as `convertAssign` does (`[]byte`, `int64`, `uint64`).
- The SQL is `mysql.go`'s byte for byte (`queries.rs`; a unit test checks each string against
  `drivers/mysql/mysql.go`).
- One connection serves the whole analysis (Go's pool opens a second one while it iterates the
  tables); rows are read eagerly and processed in the same order, so errors surface at the
  same point.
- go-sql-driver requests MariaDB's `CACHE_METADATA` extended capability when the server has
  it (MariaDB 10.6+); this client does not (metadata is then always sent): no visible effect.

## Faithfulness notes (all kept from Go)

- `supportGeneratedColumn` / `supportCheckConstraint` are package variables that `Analyze`
  only ever sets to `false`: after a MySQL < 5.7.6 (MariaDB < 10.2) analysis, every later
  analysis in the process drops generation expressions (the `extra` is printed as
  `VIRTUAL GENERATED`); after MySQL < 8.0.16 (MariaDB < 10.2.1), it skips CHECK constraints.
  `analyze` keeps that with a process-wide `Support`; MySQL 5.7 never gets CHECK constraints.
- MySQL version parsing is aquasecurity/go-version's (`malformed version: ...` is a Go error);
  in maria mode only the part before the first `-` is parsed.
- The functions query reads every non-system database, not only the analyzed one.
- Index columns come from `GROUP_CONCAT` joined to `information_schema.columns`: functional
  key parts disappear (an index made only of them is dropped), and lists longer than
  `group_concat_max_len` are truncated.
- MariaDB CHECK constraints are joined on schema + name only: two tables with a CHECK of the
  same name each get both (duplicated) constraints.
- `SHOW CREATE TABLE` splices the table name unescaped: a name with a backtick is a server
  syntax error, returned as Go does.
- `parseFK` re-parses the relation def: a parent table with a space fails
  (`can not parse foreign key: ...`), a column named `a, b` fails
  (`not found column 'a' on table ...`), a parent named `"q"` loses its quotes and becomes an
  external table, a parent in another database becomes an external table with placeholder
  columns (a local table literally named `otherdb.t` is used instead).
- The relation def is taken before `ON UPDATE` / `ON DELETE` are appended to the constraint
  def; RESTRICT and NO ACTION are omitted.
- `reAI` / `reFK` use Go's ASCII `\d` / `\s`.

## Unsupported (falls back to Go)

- TLS is ported (2026-12-10, `src/tls.rs` on `crates/gohttp`): `tls=true|skip-verify|preferred`
  and registered names, tbls' `dsn.tls` (`register_dsn_tls`, wired through
  `datasource_rs::analyze_with_mysql_tls`), cleartext caching_sha2/sha256 passwords over TLS;
  proof: 64 cases against Go, 0 mismatches (`datasource-http-rs/README.md`). Still
  Unsupported: I/O errors after the handshake (go-sql-driver logs them and returns
  `invalid connection`, e.g. a client certificate the server rejects), `tls` names with `%`.
- Every other go-sql-driver DSN parameter except `parseTime` (`charset`, `collation`,
  `interpolateParams`, timeouts, `allowCleartextPasswords`, system variables, ...), networks
  other than `tcp` (unix sockets), a database name containing `%`.
- Dial errors gonet declines (Go's cgo resolver, ...; other dial errors print Go's
  `net.OpError` text through `crates/gonet`), I/O errors, malformed packets, packets out of
  sequence, LOCAL INFILE requests, multiple result sets.
- Auth plugins other than `mysql_native_password`, `caching_sha2_password` and
  `sha256_password` (`client_ed25519`, `mysql_clear_password`, old passwords, ...).
- Values that are not valid UTF-8 (MariaDB returns binary defaults as raw bytes), values Go
  would format (floats, `time.Time`), error messages that are not valid UTF-8.
- Two different pre-releases with equal version numbers in the go-version comparison.
- Rows referencing tables `information_schema.tables` did not list (Go dereferences nil).

## Proof

`tests/live.rs` (needs the compose databases, `make db`, and `TBLS_LIVE_DB=1`):

    TBLS_LIVE_DB=1 cargo test --test live            # TBLS_LIVE_CASE=<prefix> to filter

For every case of `tests/fixtures/cases.json` it creates the case's databases from
`tests/fixtures/sql`, runs the real DSN layer (`datasource_rs::analyze`) and this driver, and
compares `to_json_output(false/true)` byte for byte with what the Go probe printed, or the
exact Go error text, then drops the databases. Without `TBLS_LIVE_DB=1` the live tests are
skipped; the unit tests (DSN parsing, scrambles, packet helpers, version comparison, regexes,
query texts) and the fixture-index check always run. See `tests/fixtures/README.md`.

`cargo run --example analyze -- [--maria] [--show|--hide] <driver dsn> <schema name>` prints
the JSON (or the error) for one database.
