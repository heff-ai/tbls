# github.com/xo/dburl -> Rust

Research for the tbls Go->Rust port. Primary sources: the dburl source in the Go module cache
(`/root/go/pkg/mod/github.com/xo/dburl@v0.58.0`, abbreviated `dburl/`), the Go 1.27.3 standard
library (`$GOROOT/src/net/url/url.go`, abbreviated `net/url`), the tbls tree, and crate sources
downloaded from crates.io. Every "observed" output below was produced by a probe program that
copies `internal/dburlscheme/dburlscheme.go` verbatim on top of dburl v0.58.0, or by the tbls
binary built from this tree (`go build .`, go1.27.3).

## 1. Version and call sites

Pinned: `github.com/xo/dburl v0.58.0` (go.mod:43, go.sum:431-432). Module toolchain `go 1.27.3`
(go.mod:3). Database drivers behind it: lib/pq v1.12.3, go-sql-driver/mysql v1.10.1,
mattn/go-sqlite3 v1.14.53, microsoft/go-mssqldb v1.11.2, ClickHouse/clickhouse-go/v2 v2.51.0,
snowflakedb/gosnowflake/v2 (main.go:24-29, drivers/clickhouse/clickhouse.go:9).

Production call sites:

| File:line | Use |
|---|---|
| internal/dburlscheme/dburlscheme.go:17-19 | `Unregister("postgres")`, Generator = `GenPq`, `Register` (postgres opens lib/pq, driver name `postgres`) |
| internal/dburlscheme/dburlscheme.go:24-25, 66-74 | `registerLibPQ`: redshift -> `GenFromURL("postgres://localhost:5439/")`, cockroachdb -> `GenFromURL("postgres://localhost:26257/?sslmode=disable")`, driver forced to `postgres` |
| internal/dburlscheme/dburlscheme.go:33-38 | mysql, memsql, tidb, vitess: `Defaults = nil`, Generator = `GenMysql` |
| internal/dburlscheme/dburlscheme.go:43-46, 101-117 | clickhouse: `Transport = TransportAny`, own `genClickhouse` using `GenFromURL` (tcp -> `clickhouse://localhost:9000/`, http, https); else `ErrInvalidTransportProtocol` |
| internal/dburlscheme/dburlscheme.go:52-54, 119-139 | snowflake: own `genSnowflake` (`user[:pass]@host[:port]/db/schema[?query]`, `ErrMissingHost`, `ErrMissingUser`) |
| internal/dburlscheme/dburlscheme.go:59-61, 76-99 | sqlserver (+ aliases ms, mssql, azuresql): own `genSqlserver` (no `.database.windows.net` suffix) |
| datasource/datasource.go:31 | blank import of `internal/dburlscheme` (the init above) |
| datasource/datasource.go:57 | `dburl.Parse` in the `dsn.tls` precheck; error or driver not in `tlsSupportedDrivers` -> `dsn.tls is not supported for this datasource` |
| datasource/datasource.go:85-86 | literal prefix `azuresql://` bypasses dburl (AnalyzeAzureSQL) |
| datasource/datasource.go:89-93 | `dburl.Parse`; any error, or `u.Driver` not in `supportDriversWithDburl` (:36-44), falls to `AnalyzeWithExtDriver` |
| datasource/datasource.go:97-100 | `strings.Split(u.Short(), "/")`; `len < 2` -> `invalid DSN: parse %s -> %#v` |
| datasource/datasource.go:102-107 | `applyTLSConfig(u, ...)` then `urlstr = u.String()` |
| datasource/datasource.go:110-131 | mysql: `u.Query()`, delete `show_auto_increment`/`hide_auto_increment`, `u.RawQuery = values.Encode()`, `u.String()`; sqlserver/azuresql: `values.Add("database", TrimPrefix(u.Path,"/"))`, `u.String()` |
| datasource/datasource.go:133 | `dburl.Open(urlstr)` (parses the rewritten URL a second time) |
| datasource/datasource.go:146-177 | dispatch on `u.Driver`; `u.Scheme == "rs"/"redshift"` -> redshift driver (:149); `u.Scheme == "maria"/"mariadb"` -> mariadb driver (:156); schema name from `splitted[1]` (pg, mysql, mssql, clickhouse), `splitted[len-1]` (sqlite3), `splitted[2]` (snowflake) |
| datasource/datasource.go:301-310 | ext-driver fallback: `net/url.Parse(urlstr)` (Go error returned verbatim), `tbls-driver-<scheme>` lookup, else `unsupported driver '<scheme>'` |
| datasource/ssl.go:15, 22, 43-64 | `applyTLSConfig(*dburl.URL)`: `u.Driver` switch, `u.Query()`, writes `u.RawQuery = values.Encode()` |

Test-only call sites: datasource/ssl_test.go:50,76,116,152,167,186,202,214,223,232,241,252
(`dburl.Parse`); drivers/mysql/mysql_test.go:24, drivers/postgres/postgres_test.go:25,253,
drivers/sqlite/sqlite_test.go:29, drivers/mssql/mssql_test.go:29,
drivers/clickhouse/clickhouse_test.go:22, drivers/mariadb/mariadb_test.go:23 (`dburl.Open`).

`config.MaskedDSN` (config/config.go:604-617) uses plain `net/url`, not dburl.

## 2. Semantics tbls depends on

### 2.1 Parse pipeline (dburl/dburl.go:103-183)

1. `net/url.Parse(urlstr)`; a Go parse error is returned as is (dburl.go:105-108). Go lowercases
   the scheme (net/url url.go:455), so `PG://U:P@Host/DB` works; `OriginalScheme` keeps the
   original case and any `+transport` (`urlstr[:len(v.Scheme)]`, dburl.go:120).
2. Empty scheme (a bare path): `SchemeType(urlstr)` decides the scheme and re-parses as
   `typ + ":" + urlstr` (dburl.go:109-116); else `invalid database scheme`.
3. `+transport`: the text after the first `+` is `Transport` (default `"tcp"`), the scheme is cut
   before it (dburl.go:124-129).
4. Lookup in `schemeMap` (aliases included); miss -> `unknown database scheme` (dburl.go:131-134).
5. `file:` scheme: no `+` allowed (`invalid transport protocol`), empty path -> `missing path`,
   otherwise `SchemeType(path)` and re-parse as `typ://<opaque>` (dburl.go:135-153).
6. Scheme without Opaque support but URL has an opaque part (`pg:foo`) -> re-parse as
   `orig://<opaque>` (dburl.go:154-157).
7. Opaque scheme (sqlite3, file, csvq...) and no opaque part: `Opaque = Host + Path`,
   Host/Path cleared (dburl.go:158-160). So `sq://testdata/x.db` and `sq:testdata/x.db` are the
   same URL; `sq:///abs/x.db` gives Opaque `/abs/x.db`.
8. No explicit `+transport` and (`Host == "."` or `Host == ""` with a non-empty path) ->
   `Transport = "unix"` (dburl.go:161-165). `pg:///db` is a unix-socket URL.
9. `checkTransport` against the scheme's `Transport` bitmask (dburl.go:336-353). postgres allows
   only unix besides tcp; mysql tcp/udp/unix; sqlserver/snowflake: none, so `ms+tcp://` with an
   explicit `+` is rejected; clickhouse is `TransportAny` after tbls' override.
10. Scheme `Defaults` are merged into `RawQuery` only while the generator runs, then the original
    `RawQuery` is restored (dburl.go:172-175, withDefaults 189-220). After tbls' init only sqlite3
    still has a default: `_loc=auto` (scheme.go:147). Empty user value `?_loc=` is replaced by
    the default.
11. `Driver` = generator's second return value, else `scheme.Name` (dburl.go:174-181).

### 2.2 Scheme/alias table actually reachable by tbls

Aliases come from `Scheme.Aliases` plus an automatic 2-letter alias `Name[:2]` when no alias has
length 2 (scheme.go:827-839); `Unregister` + `Register` in tbls keeps the same aliases because the
returned `*Scheme` carries the populated alias list (scheme.go:859-868, 818-826). The `Short()`
prefix is the shortest alias, ties broken lexically (scheme.go:846-854, dburl.go:266).

Observed with tbls' init (probe over `BaseSchemes()`):

| Scheme | Accepted schemes | Driver | Short prefix | tbls dispatch |
|---|---|---|---|---|
| postgres | postgres pg pgsql postgresql | postgres (GenPq) | pg | postgres |
| pq | pq libpq | postgres (GenPq) | pq | postgres |
| redshift | redshift rs | postgres | rs | redshift driver (by `u.Scheme`) |
| cockroachdb | cockroachdb cr cdb crdb cockroach | postgres | cr | postgres |
| mysql | mysql my maria mariadb aurora percona | mysql | my | mariadb driver only for `maria`/`mariadb` |
| memsql | memsql me | mysql | me | mysql |
| tidb | tidb ti | mysql | ti | mysql |
| vitess | vitess vt | mysql | vt | mysql |
| sqlite3 | sqlite3 sqlite sq, `file:` and bare paths with sqlite header/ext | sqlite3 | sq | sqlite |
| sqlserver | sqlserver ms mssql azuresql | sqlserver, or azuresql when scheme contains `azuresql` or `fedauth` is set | ms | mssql |
| snowflake | snowflake sf | snowflake | sf | snowflake |
| clickhouse | clickhouse ch (+tcp/+http/+https) | clickhouse | ch | clickhouse |

Every other registered scheme parses fine but its Driver is not in `supportDriversWithDburl`, so
it goes to the ext-driver path: e.g. `pgx://` (driver pgx), `mq://` (sqlite), `crate://` (pgx),
`oracle://`, `duckdb:`. Scheme definitions: scheme.go:100-106 (file), 108-120 (mysql), 132-143
(postgres), 144-157 (sqlite3), 158-168 (sqlserver), 170-180 (cockroachdb), 192-202 (memsql),
203-213 (redshift), 214-224 (tidb), 225-236 (vitess), 263-274 (pq), 320-330 (clickhouse),
665-675 (snowflake).

### 2.3 DSN generators used by tbls

* **GenPq -> GenPostgres** (dsn.go:872-875, 886-917): lib/pq keyword/value string. Starts from
  `u.Query()`, then sets `host`, `port`, `dbname`, `user`, `password` (user/password only when
  userinfo exists); a repeated key is joined with `,`; each value is quoted by `quotePostgres`
  (dsn.go:1249-1254: quote with `'...'` and backslash-escape `\` and `'` when the value has a
  quote, backslash or Unicode space); keys sorted; empty values dropped; `k=v` joined by a space
  (genOptions dsn.go:1275-1308). `host == "."` -> `relative path not supported`. Unix transport:
  `resolveDir(path.Join(host, dbname))` stats the filesystem to split socket dir, `:port` and
  dbname (dburl.go:593-612).
  Observed: `pg://postgres:pgpass@localhost:55413/testdb?sslmode=disable` ->
  `dbname=testdb host=localhost password=pgpass port=55413 sslmode=disable user=postgres`;
  `pg://u:p%20x@h/d?application_name=a%20b` -> `application_name='a b' dbname=d host=h password='p x' user=u`;
  `pg://u:it%27s@h/d` -> `... password='it\'s' ...`;
  `pg://u:p@h/d?sslmode=disable&sslmode=require` -> `... sslmode=disable,require ...`;
  `postgres://u:p@[::1]:5432/db` -> `host=::1` (brackets stripped by `Hostname()`).
* **GenFromURL(defaults)** (dsn.go:117-169), used for redshift, cockroachdb and clickhouse: each of
  opaque/user/host/port/path/rawPath/fragment comes from the URL when non-empty, else from the
  defaults URL; query = defaults' query with each URL key `Set` to its values joined by a
  **space**, then `url.Values.Encode()` (sorted keys, `QueryEscape`, space -> `+`). Host is
  `Hostname()` + `":" + port` with **no IPv6 brackets**. A leading `truncate://` is stripped.
  Observed: `rs://u:p@host/db` -> `postgres://u:p@host:5439/db`;
  `redshift://u:p@host:5439/db?a=1&a=2` -> `postgres://u:p@host:5439/db?a=1+2`;
  `cr://root@localhost:26257/defaultdb` -> `postgres://root@localhost:26257/defaultdb?sslmode=disable`;
  `clickhouse://default@localhost:9000/testdb` -> unchanged; `clickhouse://u@[::1]/db` ->
  `clickhouse://u@::1:9000/db` (broken host); `ch+http://u@host/db` -> `http://u@host/db`;
  `ch+https://u@host:8443/db` -> `https://u@host:8443/db`; `ch+udp://...` -> `invalid transport protocol`.
* **GenMysql -> genMysql(u, "")** (dsn.go:602-604, 618-657): go-sql-driver DSN
  `[user[:pass]@]<transport>(<host>[:port])/<db>[?Encode(query)]`. Userinfo is **decoded and not
  re-escaped**; password only if set; host defaults to `localhost` for non-unix; no default port
  (tidb's default 4000 is gone because tbls swaps its generator to GenMysql). Unix transport:
  `resolveSocket` walks up the path with `Stat` to find the socket (dburl.go:581-590). Query is
  re-encoded with `Values.Encode` (sorted, `~` kept, `*` -> `%2A`, space -> `+`).
  Observed: `my://root:mypass@localhost:33308/testdb` -> `root:mypass@tcp(localhost:33308)/testdb`;
  `my://root:p%40ss@h/db` -> `root:p@ss@tcp(h)/db`; `my://` -> `tcp(localhost)/`;
  `my+unix://root@/var/run/mysqld/mysqld.sock/testdb` (no socket on disk) ->
  `root@unix(/var/run/mysqld/mysqld.sock/testdb)/`; `mysql://u:p@h/db?show_auto_increment&parseTime=true`
  -> `u:p@tcp(h)/db?parseTime=true&show_auto_increment=` (tbls deletes the two
  `*_auto_increment` keys before Open, datasource.go:112-124).
* **GenOpaque** (dsn.go:172-177) for sqlite3: `Opaque + "?" + Encode(query incl. defaults)`;
  empty opaque -> `missing path`. Observed: `sq:///home/user/tbls/testdata/testdb.sqlite3` ->
  `/home/user/tbls/testdata/testdb.sqlite3?_loc=auto`; `sqlite3:///tmp/x.db?mode=ro` ->
  `/tmp/x.db?_loc=auto&mode=ro`; `sq:x.db?_loc=UTC&mode=ro` -> `x.db?_loc=UTC&mode=ro`;
  `sq:/tmp/my db.sqlite` -> `/tmp/my db.sqlite?_loc=auto`; `sq:///a/../b.db` -> `/a/../b.db?_loc=auto`;
  `sq://u:p@host/x.db` -> `host/x.db?_loc=auto` (userinfo dropped);
  `sqlite3:file:x.db?mode=memory` -> `file:x.db?_loc=auto&mode=memory`.
  mattn/go-sqlite3 then parses everything after the first `?` with `url.ParseQuery`, applies
  `_loc` (`auto` = `time.Local`), and **strips the query from the filename unless the DSN starts
  with `file:`** (go-sqlite3@v1.14.53/sqlite3.go:1410-1445, 1762-1764); it opens with
  `SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE` (sqlite3.go:1775-1777), so a missing file is created.
* **genSqlserver** (tbls dburlscheme.go:76-99; dburl's own GenSqlserver dsn.go:1009-1034 differs
  only by the azure host suffix): `sqlserver://user:pass@host/<path minus last segment>?...&database=<last segment>`
  when the query has no `database`; host defaults to `localhost`; query re-encoded. Driver
  `azuresql` when the lowercased scheme contains `azuresql` or `fedauth` is non-empty.
  Observed: `ms://SA:pw@localhost:11433/testdb` -> `sqlserver://SA:pw@localhost:11433/?database=testdb`.
  But tbls always `Add`s `database` first (datasource.go:125-130), so in the real flow the path is
  kept: final DSN `sqlserver://SA:pw@localhost:11433/testdb?database=testdb`, and
  `ms://SA:p@localhost:11433/instance?database=mssqltestdb` -> `...:11433/instance?database=mssqltestdb&database=instance`
  (duplicate key; go-mssqldb decides which wins).
* **genSnowflake** (tbls dburlscheme.go:119-139): `user[:pass]@host[:port]/<path minus leading />[?Encode(query)]`;
  no host -> `missing host`; no userinfo -> `missing user`; empty password allowed.
  Observed: `sf://user:pass@acct/db/schema?warehouse=wh` -> `user:pass@acct/db/schema?warehouse=wh`.

### 2.4 `Short()` and schema names (dburl.go:262-292)

`Short()` = shortest alias (`ms` for azuresql, `my` for maria, `sq` for sqlite) + `+transport` when
not tcp + `:` + `username@` (password never) + Host + Path (unless `/`) + Opaque. tbls splits it on
`/`. Observed:

| URL | Short | tbls name / result |
|---|---|---|
| `pg://postgres:pgpass@localhost:55413/testdb?sslmode=disable` | `pg:postgres@localhost:55413/testdb` | `testdb` |
| `maria://root:mypass@localhost:33309/testdb` | `my:root@localhost:33309/testdb` | `testdb` |
| `ms://sa:p@host/inst/db` | `ms:sa@host/inst/db` | `inst` (splitted[1]) |
| `sq:///home/user/tbls/testdata/testdb.sqlite3` | `sq:/home/user/tbls/testdata/testdb.sqlite3` | `testdb.sqlite3` |
| `sq://./x.db` | `sq:./x.db` | `x.db` |
| `sq://x.db`, `sq:x.db`, `missing.db` | `sq:x.db` | **`invalid DSN`** (no `/`) |
| `pg://h/`, `my://root@h/`, `ms://sa:p@h`, `pg://` | no `/` | **`invalid DSN`** |
| `pg:///db` | `pg+unix:/db` | `db` |
| `sf://u:p@acct/db/schema` | `sf:u@acct/db/schema` | `schema` (splitted[2]); `sf://u:p@acct/db` would index out of range after a successful ping |

### 2.5 Bare paths and `file:` (dburl.go:381-410, 546-574; scheme.go:765-774, 979-1006)

`SchemeType(name)` on non-Windows first runs `resolveType`, which strips a trailing `?query` only
if the prefix exists, then walks up the path (dropping a `:port` suffix): the first existing
ancestor decides — directory -> `postgres`, socket -> `mysql`, regular file -> stop. Then if the file
opens: empty -> `sqlite3`; 64-byte header matches DuckDB magic `DUCK` at offset 8 -> `duckdb`;
`SQLite format 3\0` -> `sqlite3`; else `unknown file header`. If it does not open: extension regexp
`(?i)\.duckdb$` -> duckdb, `(?i)\.(db|sqlite|sqlite3)$` -> sqlite3, else `unknown file extension`.
Observed (cwd /home/user/tbls, `testdata/` exists): `testdata/testdb.sqlite3` -> sqlite3;
`testdata/missing.db` -> **postgres, host `testdata`, dbname `missing.db`** (tbls then reports
`dial tcp: lookup testdata ...: no such host`); `nope/missing.db` -> sqlite3 (by extension);
`file:x.txt` -> `unknown file extension`.

### 2.6 Errors and what the user sees

dburl error strings (dburl.go:421-447): `invalid database scheme`, `unknown database scheme`,
`unknown file header`, `unknown file extension`, `invalid transport protocol`,
`relative path not supported`, `missing host`, `missing path`, `missing user`,
`unresolved forward`, `missing driver`, `invalid query`. In tbls **none of them reaches the user
from datasource.Analyze**: a Parse error is swallowed and `AnalyzeWithExtDriver` runs
(datasource.go:89-93, 301-310), so the user sees either Go's `net/url` error (if `url.Parse` also
fails) or `unsupported driver '<lowercased scheme incl. +transport>'`. Observed with the built
binary (`tbls out <dsn>`):

| DSN | Output |
|---|---|
| `foo://x` | `unsupported driver 'foo'` |
| `ch+udp://u@h/db` | `unsupported driver 'ch+udp'` |
| `sf://acct/db` (missing user) | `unsupported driver 'sf'` |
| `BQ://p/d` (prefix checks are case-sensitive) | `unsupported driver 'bq'` |
| `notdb.txt`, `./notdb.db` (not SQLite) | `unsupported driver ''` |
| `my://root:pa%ss@h/db` | `parse "my://root:pa%ss@h/db": invalid URL escape "%ss"` |
| `pg://u@h:abc/d` | `parse "pg://u@h:abc/d": invalid port ":abc" after host` |
| `pg://u:secret@h/` | `invalid DSN: parse pg://u:secret@h/ -> &dburl.URL{URL:url.URL{Scheme:"pg", Opaque:"", User:(*url.Userinfo)(0x1d4f9f1495c0), Host:"h", Path:"/", Fragment:"", RawQuery:"", RawPath:"", RawFragment:"", ForceQuery:false, OmitHost:false}, OriginalScheme:"pg", Transport:"tcp", SchemeName:"postgres", Driver:"postgres", Dialect:"postgres", DSN:"host=h password=secret user=u", hostPortDB:[]string{"h", "", ""}}` |
| `sq:x.db?mode=ro` | `invalid DSN: parse sq:x.db?mode=ro -> &dburl.URL{...Opaque:"x.db", User:(*url.Userinfo)(nil)... RawQuery:"mode=ro"... DSN:"x.db?_loc=auto&mode=ro", hostPortDB:[]string(nil)}` |

The `invalid DSN` message is Go `%#v` of the dburl struct: it contains a **heap pointer that changes
every run** when userinfo is present, the **cleartext password inside `DSN`**, the unexported
`hostPortDB` (set by GenPostgres/genMysql, nil for GenOpaque/GenFromURL/tbls' own generators), and
the `url.URL` field list of the Go version that built it (`OmitHost` exists in Go >= 1.19).

### 2.7 `String()` and the second parse (dburl.go:247-259)

`u.String()` rebuilds with `OriginalScheme` (keeps case and `+transport`), and for opaque schemes
writes `scheme:opaque` (`sq://testdata/x.db` -> `sq:testdata/x.db`). tbls only calls it after
mutating `RawQuery` (TLS, mysql, sqlserver), then `dburl.Open` re-parses; so the query the driver
sees for mysql/sqlserver/TLS DSNs is always `Values.Encode()` output (sorted keys, Go escaping),
while for postgres without TLS it is the raw user query decoded by `u.Query()`.

### 2.8 Go `net/url` behaviors inherited (net/url url.go, go1.27.3)

* `ParseQuery` (url.go:952-1012): split on `&`; a pair containing `;` is **dropped** (error
  recorded, ignored by `URL.Query()`); a pair with a bad `%` escape is dropped; `+` -> space;
  pair without `=` -> empty value. Observed: `pg://u@h/d?a=1;b=2` -> DSN `dbname=d host=h user=u`.
* `Values.Encode` (url.go:1015): keys sorted, `QueryEscape` keeps only `A-Za-z0-9-_.~`.
* Port must be digits only, no range check (url.go:762): `pg://h:99999/d` parses
  (DSN `... port=99999`).
* Userinfo: invalid characters (space) -> `net/url: invalid userinfo` (url.go:527); `@` is split at
  the last `@` (`pg://u:p@ss@h/d` -> password `p@ss`); `/` or `#` in a raw password breaks the
  authority (`my://r:p/w@h/db` -> `invalid port ":p" after host`).
* `Path` and `User` values are stored decoded; spaces in paths are accepted.

## 3. Rust crates

There is **no Rust port of dburl** on crates.io (`/api/v1/crates/dburl` -> not found; searches for
"dsn", "database url", "connection string" return unrelated or driver-specific crates). No local
cargo registry exists in this environment; crates below were downloaded from crates.io.

| Crate | Version | Fit | Notes |
|---|---|---|---|
| `url` | 2.5.9 | **partial** | WHATWG parser. Good tokenizer for `scheme://user:pass@host:port/path?query#frag`, handles non-special schemes (`pg`, `my`, `sq`) and `cannot_be_a_base` (= Go Opaque). Differs from Go in the traps below. |
| `percent-encoding` | 2.3.2 | good (helper) | Needed to decode `username()`/`password()`/`path()` and to implement Go `QueryEscape`/`PathEscape` with a custom `AsciiSet`. |
| `form_urlencoded` | 1.2.3 | partial | Parses queries like Go (`+` -> space) but **does not drop `;` or bad-escape pairs**, and its serializer escapes a different set (form_urlencoded-1.2.3/src/lib.rs:132 keeps `*`, escapes `~`). Do not use it to reproduce `Values.Encode`. |
| `gostd_url` | 1.1.2 (2025-04-29) | **none** | Line-by-line port of Go net/url, but `Userinfo` has no accessors (no `impl Userinfo`; `String()` has the user code commented out, gostd_url-1.1.2/src/lib.rs:26-60), `parseQuery` aborts on the first bad escape instead of skipping (lib.rs:379-420), no `Query()` on `URL`, 10k downloads. |
| (drivers, for the DSN consumer side) `tokio-postgres` | 0.7.19 | partial | `Config::from_str` reads the same `k=v` / quoted syntax GenPostgres writes, but accepts only `sslmode` disable/prefer/require (tokio-postgres-0.7.19/src/config.rs:585-590) and **rejects unknown keys** (config.rs:717, `UnknownOption`); lib/pq forwards unknown keys as runtime parameters. `sslrootcert`/`verify-ca`/`verify-full` written by ssl.go:127-152 are not accepted. |

### Traps (Go dburl+net/url vs `url` 2.5.9), observed outputs

| Input | Go (tbls) | `url` 2.5.9 |
|---|---|---|
| `pg://u:p%20x@h/d` | password `p x` | `password()` = `p%20x` (still encoded) |
| `pg://u:p@ss@h/d` | password `p@ss` | `p%40ss` |
| `my://root:pa%ss@h/db` | error `invalid URL escape "%ss"` (shown to user) | parses, password `pa%ss` |
| `sq:/tmp/my db.sqlite` | path `/tmp/my db.sqlite` | `path()` = `/tmp/my%20db.sqlite` |
| `sq:///a/../b.db` | `/a/../b.db` | `/b.db` (dot segments normalized, original lost) |
| `pg://h:99999/d` | parses, `port=99999` | `invalid port number` |
| `pg://a b:p@h/d` | `net/url: invalid userinfo` | parses, user `a%20b` |
| `pg://u@h/d?a=1;b=2` | pair dropped | `query_pairs()` = `[("a","1;b=2")]` |
| `postgres://u:p@[::1]:5432/db` | `Hostname()` = `::1` | `host_str()` = `[::1]` |
| `pg://u@H%41/d` | error `invalid URL escape "%41"` (Go allows only non-ASCII `%XX` in hosts) | parses, `host_str()` = `H%41` |
| `pg://u@h:0055/d` | `port=0055` kept as written | `port()` = `55` |
| `sq:testdata/x.db` | `Opaque` = `testdata/x.db` | `cannot_be_a_base()`, `path()` = `testdata/x.db` |
| `sq:///abs/x.db`, `pg:///db` | `Host` = `""` | `host_str()` = `None` |
| `ms+unix://x` | scheme `ms`, transport `unix` | scheme `ms+unix` (split `+` yourself) |
| Encode `x=a~b*c d` | `x=a~b%2Ac+d` | form_urlencoded: `x=a%7Eb*c+d` |
| error text | Go strings, e.g. `parse "<url>": invalid port ":abc" after host` | `invalid port number`, etc. |

Semantic traps independent of the URL parser:

1. `_loc=auto` is appended to every sqlite DSN; passing `x.db?_loc=auto` to rusqlite as a filename
   creates a file literally named `x.db?_loc=auto` unless `SQLITE_OPEN_URI` and `file:` are used.
   Strip the query (mattn semantics) and map `_loc` to the timezone handling.
2. Bare paths resolve against the filesystem: `testdata/missing.db` becomes postgres when
   `testdata/` exists; a directory path becomes a postgres unix socket; a socket becomes mysql.
3. Relative sqlite paths with no `/` (`sq://x.db`, `x.db`) fail with `invalid DSN` because
   `Short()` has no `/`. Must be preserved for byte-identical errors.
4. `sq://host/x.db` folds Host into the path; userinfo is dropped.
5. sqlserver: tbls always appends `database=<first path segment ... whole path>`; with an existing
   `database` param the key is duplicated.
6. MySQL DSN carries decoded, unescaped credentials (`root:p@ss@tcp(h)/db`); Rust `mysql_async`
   takes a URL, so rebuild from components and re-escape instead of reusing the Go DSN string.
7. GenFromURL joins repeated keys with a space (`a=1+2`), GenPostgres joins with a comma
   (`sslmode=disable,require`).
8. ClickHouse `clickhouse://` defaults to the native port 9000 (clickhouse-go native protocol);
   `ch+http`/`ch+https` add no port. The `clickhouse` Rust crate is HTTP-only.
9. Schema/scheme comparisons in tbls use `u.Scheme` (lowercased alias without `+transport`):
   `rs`/`redshift` -> redshift driver, `maria`/`mariadb` -> mariadb driver; `aurora`/`percona` ->
   mysql driver; `cr`/`crdb`... -> postgres driver.
10. `azuresql://` (exact lowercase prefix) bypasses dburl; `AZURESQL://` or `ms://...?fedauth=...`
    goes through dburl with driver `azuresql`.
11. The `invalid DSN` error embeds a non-deterministic pointer and the password; any replay
    comparison must normalize `(*url.Userinfo)(0x...)`.

## 4. Port guidance

* Do not look for a dburl crate. Write a small `dsn` module: a Go-compatible URL splitter
  (either a hand port of the ~250 lines of `net/url.parse`/`parseAuthority`/`parseHost`/`unescape`
  with Go's exact error strings, or `url` 2.5.9 plus `percent-encoding` with explicit fixes for
  every row of the trap table). The hand port is recommended because Go's error strings reach the
  user (section 2.6) and `url` loses `..` segments and accepts inputs Go rejects.
* Implement Go `url.Values` as `BTreeMap<String, Vec<String>>` with Go `ParseQuery` (drop `;` and
  bad-escape pairs) and Go `Encode` (sorted keys, unreserved `A-Za-z0-9-_.~`, space `+`).
* Encode only the 12 reachable schemes of section 2.2 as a static alias table, with `Short()`
  prefixes; everything else returns "parsed but unsupported" so the ext-driver path runs, and
  dburl errors map to the same fallback.
* Keep the Parse steps in order: scheme-less path resolution (stat-based, sections 2.5),
  `+transport` split, opaque forcing, unix forcing, transport check, generator.
* Port only GenPostgres(+quotePostgres), GenFromURL, genMysql, GenOpaque(+`_loc=auto`) and tbls'
  own genSqlserver/genSnowflake/genClickhouse, but emit structured connection parameters for the
  Rust drivers; keep the Go DSN string builders only for golden tests and the `invalid DSN` message.
* Reproduce `Short()` exactly and the `strings.Split(Short, "/")` indexing (including the
  `len < 2` error and the snowflake `splitted[2]` case).
* Reproduce the `invalid DSN: parse %s -> %#v` text with a Go-syntax struct formatter
  (strconv.Quote rules, `[]string(nil)` vs `[]string{...}`, `hostPortDB` set only by
  GenPostgres/genMysql); emit a stable placeholder for the Userinfo pointer and record that as an
  accepted difference.
* Postgres: either build `tokio_postgres::Config` from components (preferred) or feed the
  key/value string, but then pre-filter keys tokio-postgres rejects and translate
  `sslmode=verify-ca/verify-full` + `sslrootcert/sslcert/sslkey` (ssl.go) to rustls/native-tls
  settings.
* SQLite: strip `?query` unless the DSN starts with `file:`, honour `_loc`, open
  read-write-create like mattn.
* Golden tests: every row in sections 2.3, 2.4, 2.5, 2.6 and the trap table, plus every DSN in
  the Makefile (`pg://...:55432/55413/55418`, `my://...:33306/33308`, `maria://...:33309`,
  `ms://...:11433/{testdb,azuresqldb?TrustServerCertificate=true}`,
  `clickhouse://default@localhost:9000/testdb`, `sq://$(PWD)/testdata/testdb.sqlite3`).
