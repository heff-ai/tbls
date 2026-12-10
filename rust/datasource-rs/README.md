# datasource-rs

Rust port of tbls' DSN layer:

- `datasource/datasource.go`: the `Analyze` dispatch, `AnalyzeJSON` (`json://`),
  `AnalyzeJSONStringOrFile`, the lookup half of `AnalyzeWithExtDriver`, and the DSN
  preparation of `azuresql.go`, `mongo.go`, `aws.go`, `gcp.go` and `databricks.go` up
  to the point where they connect;
- `datasource/ssl.go`: `dsn.tls` validation and the postgres / SQL Server query rewrite
  (MySQL TLS registers a `crypto/tls` config with the Go driver: `Unsupported`);
- `internal/dburlscheme`: the scheme registrations tbls applies to dburl;
- `github.com/xo/dburl` v0.58.0: `Parse`, `URL.String`, `URL.Short`, `%#v` of a URL,
  `SchemeType` (file-system based), the scheme/alias table and the generators tbls
  reaches (GenPostgres via GenPq, GenFromURL, genMysql, GenOpaque, and tbls' own
  genSqlserver / genSnowflake / genClickhouse);
- Go `net/url` (go1.27.3): `Parse` with its exact error messages, `URL.String`,
  `EscapedPath`, `Hostname`, `Port`, `Query`, `ParseQuery`, `Values.Encode`, the escape
  functions and `Userinfo`.

No database driver is implemented. `analyze(&Dsn)` returns an `Analysis`: the loaded
schema for `json://`, or what to open (`SqlTarget` with `DriverKind`, the `database/sql`
driver name, the driver DSN and the schema name; or the parameters of Azure SQL,
MongoDB, DynamoDB, BigQuery, Spanner, Databricks, or the external driver binary).

Every error is `Error::Go(msg)` (exactly Go's `err.Error()`) or `Error::Unsupported`
(fall back to the Go original). See `tests/fixtures/README.md` for the proof.
