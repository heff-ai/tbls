# datasource-rs

Rust port of tbls' DSN layer:

- `datasource/datasource.go`: the `Analyze` dispatch, `AnalyzeJSON` (`json://`),
  `AnalyzeJSONStringOrFile`, the lookup half of `AnalyzeWithExtDriver`, and the DSN
  preparation of `azuresql.go`, `mongo.go`, `aws.go`, `gcp.go` and `databricks.go` up
  to the point where they connect;
- `datasource/ssl.go`: `dsn.tls` validation and the postgres / SQL Server query rewrite
  (MySQL TLS registers a `crypto/tls` config with the MySQL driver crate through
  `analyze_with_mysql_tls`);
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

Every error is `Error::Go(msg)` (exactly Go's `err.Error()`); `Error::Unsupported` is left
only for recorded Go crashes (D7, `godiag`), internal invariants and the one cross-crate
case below. See `tests/fixtures/README.md` for the proof.

## Wave 11 (2026-12-11): nothing falls back to Go

- `http(s)://` and `github://` without `dsn.tls` are `Analysis::HttpResource` /
  `Analysis::GitHubContent` (the caller runs them; cmd-rs does before calling `analyze`).
- Non-ASCII DSN keys and values: Go's `strings.ToUpper` / `ToLower` (simple case mappings,
  `src/gocase.rs`, Go 1.27.3's `unicode.CaseRanges`, Unicode 17): `dynamodb://r?aws_é=1` sets
  `AWS_É`; SQL Server keys and `encrypt` fold as in Go.
- `strconv.Quote` with Go's `IsPrint` tables (`gojson::quote`) everywhere (`%q`, `%#v`).
- Bracketed hosts: `netip.ParseAddr` with Go's texts (`invalid host: ParseAddr("1::2::3"):
  multiple :: in address (at ":3")`).
- `%#v` of a `*dburl.URL` with user info prints the fixed placeholder
  `(*url.Userinfo)(0xc000010000)` where Go prints a heap address (G).
- `json://` on a FIFO, character device or socket (`json://<(cmd)`, `/dev/stdin`): read like
  `json.Decoder` reads it, up to the end of the first value (no wait for the writer to close).
- Open/stat/read errors: every errno worded with gosys' table.
- External drivers on windows (`safeexec.LookPath` with `PATHEXT`), and a `PATH` that is not
  UTF-8 searched byte for byte (U+10FF80.. escapes as in `config_rs::argbytes`).
- `dburl.Parse` recursion is bounded (every chain ends within three steps; Go's fate past the
  guard would be its stack overflow, D7).

- Go strings that are not UTF-8 (`src/gobytes.rs`, ADR-018's escapes: byte b is U+10FF00+b,
  a real U+10FF80..U+10FFFF is carried byte by byte). Percent-decoding that yields such
  bytes (`pg://h/db?application_name=%FF`, `my://u:p%E9@h/db`) keeps them, as Go does
  (formerly declined); escaping, `Values.Encode` key order, `%q`/`%#v` (`"\xff"`) and
  `strings.ToUpper`/`ToLower` (U+FFFD per invalid byte) work on Go's bytes, so front-door
  DSNs with argument bytes print Go's `%#v` too. DSN corpus: 0 mismatches, the 135 `%FF`
  records no longer declined (`dsn_unsupported.txt`: 150 -> 15, the 15 being library calls
  without the MySQL TLS registration). Driver DSNs hand such bytes on as escapes: a driver
  must write `gobytes::unescape` bytes on the wire to send Go's exact bytes (reported:
  drivers-mysql-rs, drivers-postgres-rs and the other DSN drivers). The helpers other crates
  call keep their UTF-8 contract (`neturl::query_unescape` / `path_unescape` answer
  `Unsupported` for such bytes, which drivers-sqlite-rs turns into Go's bytes itself;
  `goquote::go_quote` quotes UTF-8); `query_unescape_go`, `path_unescape_go` and
  `go_quote_go` are the Go-byte forms.

Left as `Unsupported` (need other crates; reported): a SQLite file name holding such bytes
(`sq:/tmp/a%FF.db`: drivers-sqlite-rs would open or create the file named by the escapes'
UTF-8, not Go's; lifted once it opens `gobytes::unescape(name)`, P4, the stop cmd-rs has for
escaped runs), and a `tbls-driver-*` found in a `PATH`
directory whose name is not UTF-8. `look_path` finds it (Go's bytes, `gobytes` escapes);
running it needs cmd-rs's `extdriver` to start `gobytes::unescape(bin)` with
`goexec::run_spec` (byte paths) instead of `run_capture_stdout(&str)`. `analyze` /
`analyze_with_path` without the MySQL TLS registration (library callers only; the front door
always passes it) is an internal error, never Go.

## Wave 9 (2026-12-11): Go panics and map order

- bq/spanner DSNs without the path segments Go indexes record Go's crash (`index out of range
  [1] with length 1`, `[2] with length 2`); a `snowflake://` DSN without a schema path carries
  `SqlTarget::panic_after_ping` (Go panics after login; cmd-rs logs out, then crashes).
- `aws_*` parameters: the first in the URL is set; colliding SQL Server keys are walked in URL
  order (`neturl::query_key_order`), one of Go's random orders (ADR-026). DSN corpus: 0
  mismatches, 94 fewer declines (`tests/fixtures/dsn_unsupported.txt`).

## Integration pass (wave 11, 2026-12-13)

- `sq:` paths holding bytes that are not UTF-8 are handed to drivers-sqlite-rs as escapes
  (no stop); a `tbls-driver-*` match in a non-UTF-8 `PATH` directory is `Analysis::ExtDriver`
  with Go's bytes (cmd-rs runs it; ErrDot for a relative match as for UTF-8 paths). Tests
  `percent_decoded_bytes_in_driver_dsns`, `ext_driver_in_a_non_utf8_directory`.
- The MySQL `dsn.tls` registration missing (only library callers of `analyze`) is a Go-shaped
  internal error, never a fallback. `neturl::unescape_utf8`'s `Unsupported` is a signal its
  callers consume (drivers-sqlite-rs turns it into Go's bytes); snowflake now uses the
  byte-preserving `query_unescape_go`.

## Credentials masked in analyze errors (ADR-033, wave 12, 2026-12-13)

Deliberate deviation (rule: never print credentials). Go echoes the DSN it could not use:
`net/url`'s `parse "<url>": ...` and `invalid DSN: parse <url> -> &dburl.URL{...}`, whose
`DSN:` field repeats the password in the driver's syntax (`password=...`, `u:...@tcp(h)/`).
`analyze` (every entry point) prints these texts with the userinfo password and the values
of credential query parameters (names containing password, passwd, pwd, secret, token,
passcode, passphrase, signature, privatekey, apikey, accountkey, sharedkey,
credentialsjson, or equal to pass, key, sig, sas) replaced by `***` (`src/redact.rs`).
For `invalid DSN` the `%#v` is that of the URL parsed from the masked string, i.e. exactly
what Go prints for that string (`DSN:"host=h password=*** user=u"`); every other byte is
Go's. Exit code and stream are unchanged (exit 1, stdout, as Go's tbls prints them). The library functions
`neturl::parse` and `dburl::parse` keep Go's url.Error text (other crates compare them with
Go). Tests: `redact::tests::*`, `datasource::tests::analyze_errors_mask_credentials`, and
the DSN corpus (`tests/fixtures/dsn_adr033_expected.jsonl`, 169 inputs, from the Go probe).
