# Fallback audit: every path where the Rust tbls still hands a command to the Go original

Date: 2026-12-10. Read-only audit; no code changed.

## 1. Scope and method

A command reaches the Go original (`rust/app/src/original.rs`) in three ways:

1. **Front-door routing** (`rust/app/src/main.rs`, `rust/app/src/cli.rs`, `rust/app/src/units/cmd.rs`):
   the clap pre-parser rejects argv, argv is not UTF-8, or a command other than the six wired
   ones is routed to `cmd::run` (section 4).
2. **`cobra_rs::Outcome::Decline`** (routing, help, completion, external subcommands).
3. **`cmd_rs::answer::Fail::Decline`**, which every crate's `Error::Unsupported(..)` (schema-rs,
   datasource-rs, config-rs, the drivers, the outputs), `tbls_expr::Outcome::Unsupported`,
   `gonet::Error::Unsupported` and `sqlite_catalog::Error::Unsupported` turn into.

Every creation site was enumerated with a script over `rust/**/src/**/*.rs` (crate `src/`
only, `#[cfg(test)] mod` blocks, `tests/`, `examples/`, `src/bin/` and `rust/app` excluded),
matching `Unsupported(`, `Decline(`, `decline(`, `Unsup(` and every helper that builds them
(`unsupported(..)`, `unsup(..)`, `io_unsupported`, `panic_unsupported`, `unsupported_param`,
`unsupported_reply`, `syntax_unsupported`, `path_error`, ...). Option-returning declines
(`None => decline/Unsupported`, e.g. errno tables, `go_quote`, `table::render`) are covered
because each `None` arm creates the decline on the same line. Each site was then assigned to a
group by its crate and decline text (section 8) and the high-impact ones were read in context.
The routing layer was probed with the built front door and `RUST_ANYTHING_FALLBACK_LOG`
(probe dir `/tmp/claude-0/s/471792556918/scratchpad/probes/routing/`).

Categories: F unported feature, T TLS, O driver option/auth, S database shape not modelled,
Y config YAML subset, X `--when` expression subset, E Go error text not reproduced,
N network/OS error text, P platform, R Go panics/crashes/random, D DEBUG/GODEBUG,
M malformed/hostile input (file or wire), I internal invariant, Z pass-through.

Other agents already working (not edited, owners noted): gohttp (TLS/HTTP), gcpauth,
drivers-bq-rs, drivers-spanner-rs, drivers-snowflake-rs, drivers-databricks-rs, MongoDB TLS/SRV,
production DynamoDB.

## 2. Top items to close (ranked by how many real users hit them)

1. **Front-door router sends `--flag=value` to Go** (rust/app/src/cli.rs; not in any recorded
   case). Every flag the clap pre-parser declares with `ArgAction::Count` rejects the `=value`
   form, so `tbls out --format=json`, `--dsn=...`, `--er-format=svg`, `--table=a`,
   `--distance=2`, `--when=...`, `-o=x`, `-c=x`, `doc --force=true` all run the Go binary.
   Probed: 13 of 21 `=value` argv shapes fell back (log in the probe dir); the same commands
   with `--flag value` were answered in Rust. Closure: let `units::cmd::run` take every argv
   (cobra-rs already reproduces pflag), or declare those flags as value-taking. rust/app is
   off-limits to workers, so this one is for the orchestrator. Common.
2. **PostgreSQL TLS** (`drivers-postgres-rs/src/pq/conn.rs:484` and 5 more): lib/pq's default
   sslmode sends SSLRequest; any server that answers `S` (RDS, Cloud SQL, Azure, Neon,
   Supabase, any server with `ssl=on`) declines. Every recorded case uses `?sslmode=disable`.
   Needs verified TLS (gohttp's rustls+RustCrypto config) wired into pq with lib/pq's
   sslmode/sslrootcert/sslcert/sslkey semantics. Common.
3. **Config YAML subset parser** (`config-rs/src/yaml/parse.rs`, 83 sites): CRLF line endings,
   tabs, BOM, anchors/aliases/merge keys, multi-line plain or quoted scalars, a second
   document, and every go-yaml decode error decline. A `.tbls.yml` checked out with
   `core.autocrlf=true` on Windows declines on every command. Closure: decode configs with
   the goccy/go-yaml v1.19.2 scanner/parser port that already exists in
   `output-yaml-rs/src/goyaml/` (same library and version as `config/config.go`). Common
   (CRLF) to plausible.
4. **External database drivers `tbls-driver-<name>`** (README "External database driver";
   approved extensibility, ADR-011 exc. 2): datasource-rs already returns
   `Analysis::ExtDriver` and has `decode_ext_driver_output` / `go_exit_status_message`, but
   `cmd-rs/src/source.rs:85` declines it. Small, unowned.
5. **`dsn.tls` / `dsn.headers` gate** (`cmd-rs/src/source.rs:26`): any config with
   `dsn.tls` (README SSL/TLS section, all four SQL drivers) or `dsn.headers` declines before
   datasource-rs' already-ported URL rewriting runs. Closure follows items 2, 7, 8 and the
   HTTP datasource.
6. **HTTP and GitHub datasources** (`datasource-rs/src/datasource.rs:189,192`): `https://...`
   and `github://owner/repo/path` (both in README) have no Rust implementation. Needs
   gohttp; wiring is unassigned.
7. **MySQL DSN parameters** (`drivers-mysql-rs/src/dsn.rs:123,138`): every go-sql-driver
   parameter except `parseTime` and `tls=false` declines, including the README's
   `tls=preferred|skip-verify|true`, `charset`, timeouts, and `unix(...)` sockets; MySQL has
   no TLS at all; `dsn.tls` for MySQL declines in datasource-rs. Common.
8. **SQL Server certificate verification and Azure SQL** (`drivers-mssql-rs/src/dsn.rs:359`,
   `tds.rs:777`, `mssql.rs:69,78`, `cmd-rs/src/source.rs:85`): `encrypt=true` with
   verification (Azure SQL's default) and `azuresql://` (README, Azure AD service principal
   and default chain) decline. Unowned; Azure AD needs gohttp.
9. **macOS/Windows** (sections 5 and 6): external subcommands and file errors decline off
   Linux, and, worse, the Linux errno tables are applied to macOS errno numbers (a refused
   connection would print `connect: no data available`, errno 61). tbls ships darwin and
   windows binaries (`.goreleaser/`). Common for macOS users; needs a platform decision.
10. **Name resolution through Go's cgo resolver** (`crates/gonet/src/dns.rs:608`): Ubuntu
    desktop's default `nsswitch.conf` (`... dns myhostname`) makes Go use getaddrinfo for
    `localhost`, so `pg://...@localhost/...` declines there; so does any host when
    resolv.conf has unknown options. Closure: `std::net::ToSocketAddrs` (getaddrinfo, no
    unsafe) plus Go's cgo error texts.
11. **Shell completion at run time** (`cobra-rs/src/cli.rs:125,217`): the installed
    completion scripts call `tbls __complete ...` on every Tab press; it is not ported.
12. **Custom templates** (`output-rs/src/exec.rs:102`, `output-md-rs/src/md.rs:54`;
    README "Personalized Templates"): closed 2026-12-10 by `crates/gotemplate` (Go
    `text/template` port) and the Go value model `output-rs/src/tmpl.rs`; what remains
    declined is listed in their READMEs (parse errors, where Go panics; address printing).
13. **ClickHouse DSN parameters, `secure=true` and `ch+http(s)://`**
    (`drivers-clickhouse-rs/src/dsn.rs:41`, `clickhouse.rs:116`): ClickHouse Cloud needs
    `secure=true` (TLS).
14. **MongoDB connection errors and replica sets** (`drivers-mongodb-rs/src/wire.rs:22`,
    `uri.rs:184`, `wire.rs:415`): a refused or unreachable server declines (Go prints a
    deterministic server-selection error after 30 s), and replica sets / several hosts decline.
    TLS/SRV is with the Mongo agent; topology and error texts are not.
15. **`tbls ls` with non-ASCII names or comments** (`cmd-rs/src/commands.rs:269`): any CJK or
    emoji cell declines; `output-md-rs` already has the go-runewidth port. Small.


## 3. Summary by category and likelihood

841 decline lines found in `rust/**/src` (tests excluded); 77 only forward a decline created elsewhere (category Z), leaving **764 creation sites**.

| Cat | Category | common | plausible | exotic | Go panics/crashes/random | never | total |
|---|---|---:|---:|---:|---:|---:|---:|
| M | Malformed or hostile input (file, wire protocol) |  |  | 154 |  |  | 154 |
| E | Go error text not reproduced (error path) | 1 | 26 | 91 |  |  | 118 |
| I | Internal invariant (unreachable in practice) |  |  |  |  | 97 | 97 |
| O | Driver connection option or auth method | 11 | 71 | 2 |  |  | 84 |
| Y | Config YAML grammar or interpolation subset | 1 | 58 | 24 |  |  | 83 |
| S | Server/database shape the reader does not model |  | 20 | 36 |  |  | 56 |
| N | Network/OS error text not reproduced | 5 | 36 | 2 |  |  | 43 |
| R | Go panics / crashes / random (nondeterministic) behavior |  | 4 | 10 | 26 |  | 40 |
| X | tbls-expr (--when) subset |  |  | 34 |  |  | 34 |
| F | Unported feature / data source | 20 | 8 |  |  |  | 28 |
| T | TLS / transport security | 15 | 1 |  |  |  | 16 |
| D | DEBUG / GODEBUG diagnostics |  | 5 | 3 |  |  | 8 |
| P | Platform (non-Linux) or OS environment | 3 |  |  |  |  | 3 |
| | **all** | **56** | **229** | **356** | **26** | **97** | **764** |

### By owner

| Owner | sites | common | plausible |
|---|---:|---:|---:|
| unowned | 576 | 13 | 206 |
| n/a (internal) | 97 | 0 | 0 |
| other agent | 62 | 15 | 22 |
| unowned, needs gohttp TLS/HTTP | 29 | 28 | 1 |

### By crate

| Crate | sites | common | plausible | exotic | Go-crash/random | never | other-agent |
|---|---:|---:|---:|---:|---:|---:|---:|
| config-rs | 108 | 2 | 59 | 38 | 6 | 3 | 0 |
| drivers-postgres-rs | 81 | 6 | 24 | 45 | 1 | 5 | 0 |
| drivers-clickhouse-rs | 70 | 5 | 32 | 30 | 0 | 3 | 0 |
| crates/sqlite-catalog | 69 | 0 | 18 | 36 | 0 | 15 | 0 |
| drivers-mongodb-rs | 68 | 6 | 19 | 34 | 0 | 9 | 19 |
| crates/tbls-expr | 62 | 0 | 0 | 34 | 0 | 28 | 0 |
| drivers-mssql-rs | 53 | 8 | 30 | 11 | 0 | 4 | 0 |
| drivers-mysql-rs | 45 | 6 | 9 | 21 | 2 | 7 | 0 |
| drivers-dynamo-rs | 41 | 14 | 3 | 22 | 0 | 2 | 39 |
| output-gviz-rs | 26 | 0 | 0 | 24 | 1 | 1 | 0 |
| crates/gonet | 25 | 1 | 14 | 4 | 0 | 6 | 0 |
| datasource-rs | 23 | 2 | 1 | 15 | 4 | 1 | 3 |
| drivers-sqlite-rs | 17 | 0 | 6 | 6 | 0 | 5 | 0 |
| cobra-rs | 14 | 3 | 2 | 7 | 0 | 2 | 0 |
| output-md-rs | 13 | 0 | 1 | 9 | 2 | 1 | 0 |
| output-yaml-rs | 12 | 0 | 0 | 7 | 5 | 0 | 0 |
| cmd-rs | 12 | 3 | 4 | 2 | 1 | 2 | 1 |
| schema-rs | 10 | 0 | 6 | 0 | 1 | 3 | 0 |
| output-xlsx-rs | 8 | 0 | 0 | 8 | 0 | 0 | 0 |
| output-rs | 7 | 0 | 1 | 3 | 3 | 0 | 0 |

## 4. Fallbacks outside the crates (front door)

| Site | Trigger | Likelihood | Closure |
|---|---|---|---|
| `app/src/main.rs:19` via `app/src/cli.rs` (clap pre-parser, `ArgAction::Count` flags) | `tbls out --format=json`, `--dsn=..`, `--er-format=svg`, `--table=a`, `--distance=2`, `--when=..`, `--force=true`, `-o=x`, `coverage -c=x`; probed 13/21 `=value` shapes fell back | common | route every argv to `units::cmd::run` (cobra-rs parses pflag exactly) or declare the flags with values; orchestrator only (rust/app is off-limits to workers) |
| `app/src/units/cmd.rs:20` | argv that is not UTF-8 (`tbls doc $'\xff'`) | exotic | done (wave 8 package U): `cobra_rs::answer_os` escaped runs (`config_rs::argbytes`); cobra answers, external subcommands, `-c`, `json://` paths, `out -o`/`-t`, `ls` patterns, `doc` doc path, `TBLS_DSN`/`TBLS_DOC_PATH` answered as bytes (`cobra-rs/tests/probes/argv_bytes.py`). Still declined: other DSNs that are not UTF-8 (`sq://<bytes>` needs `drivers-sqlite-rs` to open a byte path), `--when`, `__complete`, `--table/--include/--exclude/--label`, `--base-url`, `diff` DSN/doc path, `out -t config` with such a DSN/doc path, Windows |
| `app/src/units/cmd.rs:44` | a cobra command other than the six (none today: `version`, `completion`, `help` are `Outcome::Done`) | never | internal error at lift |
| `app/src/units/mod.rs:18` | `sent_to_original("CMD")` (rust-anything `disable` switch) | never in production | removed at lift |
| `rust/obligations-source.toml` | does not list `__complete`, `TBLS_*` env vars, `templates:` or `tbls-driver-*` | n/a | add them so the obligation registry tracks them |

## 5. Functionality with no Rust implementation at all (cross-check)

Checked against README.md (Support Datasource, SSL/TLS, External database driver,
Personalized Templates, ER diagram, Lint, Filter, Comments, Relations, Viewpoints), every flag
in `cmd/*.go` (all 19 are in cobra-rs), every YAML key in `config/config.go` and
`config/lint.go` (all 72 distinct keys are read by config-rs), the environment variables tbls reads
(`TBLS_DSN`, `TBLS_DOC_PATH`, `TBLS_CONFIG_PATH`, `TBLS_SCHEMA`, `DEBUG`, `AWS_*`,
`GOOGLE_*`), and every DSN scheme dburl/tbls register (`internal/dburlscheme`, README).

| Feature (source) | Rust state | Owner |
|---|---|---|
| BigQuery `bq://`, `bigquery://` | none (datasource-rs prepares the env only) | other agents (drivers-bq-rs, gcpauth) |
| Cloud Spanner `spanner://`, `span://` | none | other agents (drivers-spanner-rs, gcpauth) |
| Snowflake `snowflake://` | none (`DriverKind::Snowflake` declines) | other agent (drivers-snowflake-rs) |
| Databricks `databricks://` | none | other agent (drivers-databricks-rs) |
| DynamoDB on AWS (TLS endpoint, credential chain, profiles, SSO, IMDS) | local endpoint only | other agent (production DynamoDB) |
| MongoDB `mongodb+srv://`, `tls=true` | none | other agent (Mongo TLS/SRV) |
| MongoDB replica sets / several hosts / X.509, AWS, GSSAPI auth | none | unowned (coordinate with Mongo agent) |
| HTTP datasource `https://...` with `dsn.headers` (README) | none | HTTP client: gohttp agent; datasource wiring unowned |
| GitHub datasource `github://owner/repo/path` (README) | none | same as above |
| External drivers `tbls-driver-<scheme>` (README; approved, ADR-011 exc. 2) | datasource-rs resolves it; cmd-rs never runs it | unowned (small) |
| Azure SQL / Fabric `azuresql://` with Azure AD (`fedauth`, README) | none | unowned (needs gohttp + Azure AD token flows) |
| `dsn.tls` for PostgreSQL, MySQL/MariaDB, SQL Server (README SSL/TLS) | URL rewriting ported; drivers have no verified TLS; cmd-rs declines the whole config | unowned, needs gohttp TLS |
| PostgreSQL TLS (default sslmode) | none | unowned, needs gohttp TLS |
| MySQL TLS (`tls=true|skip-verify|preferred`) and every other DSN parameter | none | unowned |
| SQL Server encryption with certificate verification | skip-verify TLS only | unowned |
| ClickHouse `secure=true`, `ch+http://`, `ch+https://`, any DSN parameter | none | unowned |
| Custom templates `templates.{dot,puml,md}.{schema,table,index}` (README) | `crates/gotemplate` + `output-rs/src/tmpl.rs` (2026-12-10) | done (WP E) |
| Runtime shell completion (`tbls __complete`, used by the scripts `tbls completion` writes) | none | unowned |
| `DEBUG=1` error output (Go `%+v` stack traces) | none; not reproducible | user decision |
| macOS and Windows builds (released by `.goreleaser/`) | Linux behavior only (section 6) | user decision + unowned |
| `scripts/jsonschema` | out of scope (ADR-001) | - |

Everything else in the feature list has a Rust implementation: `doc` (incl. SVG/PNG/JPG ER,
`--rm-dist`, `--force`, `--adjust-table`, `--without-er`, `--base-url`), `out` (json, yaml,
config, md, dot, plantuml, mermaid, xlsx, svg, png, jpg), `ls`, `lint` (all rules),
`diff`, `coverage`, `completion` scripts, `version`, viewpoints, labels, relations/comments
overrides, `detectVirtualRelations`, `dict`, `requiredVersion`, `--when`, external
subcommands, SQLite/PostgreSQL/Redshift/CockroachDB/MySQL/MariaDB/TiDB/Vitess/MemSQL/SQL
Server/ClickHouse/MongoDB/DynamoDB-local/JSON datasources (within the options listed in
section 8).

## 6. Silent divergences found while auditing (not declines)

These do not fall back; they would print something Go does not.

- **Closed 2026-12-10 (package F, `crates/gosys`, ADR-022):** the two items below and the
  Windows `filepath.Abs` decline; see HANDOFF "Platforms".
- **errno tables are Linux-only but not gated**: `crates/gonet/src/errno.rs` (used by
  `dial.rs:100-169` for every connect error), `cobra-rs/src/gosys.rs` (used by
  `cli.rs:240`), `datasource-rs/src/datasource.rs:309`, `output-md-rs/src/gofs.rs:56` map raw
  errno numbers with Linux's table on every OS. On macOS `ECONNREFUSED` is 61, Linux's 61 is
  `ENODATA`, so a refused connection prints `connect: no data available` instead of
  `connect: connection refused`. (`output-gviz-rs/src/gostd.rs` and `cmd-rs` do gate on
  Linux and decline instead.) Six copies of the table exist; one shared crate with per-OS
  tables (`zerrors_{linux,darwin,windows}`) closes this and several E declines.
- **gonet resolver order on macOS**: `crates/gonet/src/conf.rs:673` models Go's Linux
  `conf.lookupOrder`; on darwin Go uses the system resolver (libc) by default, but with no
  `/etc/nsswitch.conf` the port picks the pure-Go `files,dns` order and prints pure-Go texts
  (`lookup x on 10.0.0.1:53: no such host`) where Go prints the cgo form.
- **Windows**: `config-rs/src/gopath.rs:80` declines `filepath.Abs` (every relative path),
  `cobra-rs/src/external.rs:74,305` stubs, and paths are handled with `/` only.

## 7. Decisions needed from the user, and work that can run in parallel

### 7.1 Decisions (Go itself crashes, is random, or the behavior cannot be reproduced)

For each, the proposed deterministic Rust behavior needs approval (and an ADR) before the
decline is replaced:

| Item | Go behavior | Proposed Rust behavior |
|---|---|---|
| `DEBUG=1` (`cmd-rs/src/answer.rs:36`, `commands.rs:146,344`, `cobra-rs/src/cli.rs:111`, `external.rs:168`) | prints the error with Go stack frames (`file.go:123`) | print the same message as without DEBUG (optionally followed by a Rust-side "stack traces are not available" line) |
| `GODEBUG` (`cobra-rs/src/external.rs:173`, `crates/gonet/src/dial.rs:405`) | Go runtime knobs | ignore it, except honor `netdns=go|cgo` resolver choice |
| Go panics: bq/spanner/snowflake DSN without path (`datasource-rs/src/datasource.rs:287,481,499`), viewpoint without schema (`cmd-rs/src/commands.rs:72`, `output-rs/src/dot.rs:294`, `output-md-rs/src/md.rs:645`), nil `er.distance` (`output-rs/src/exec.rs:93`), adjust on a short row (`output-md-rs/src/md.rs:79`), go-pluralize slicing (`config-rs/src/pluralize.rs:403-469`), MySQL constraint of an unlisted table (`drivers-mysql-rs/src/mysql.rs:351,418`), pq zero-length array (`drivers-postgres-rs/src/pq/array.rs:159`), freetype font crash (`output-gviz-rs/src/fonts.rs:462`), goccy/go-yaml nil derefs (`output-yaml-rs`, 5 sites), DynamoDB nil fields, negative `er.distance` stack overflow (`schema-rs/src/schema.rs:407`) | panic / stack overflow, exit 2 with a goroutine dump | a plain error message and exit 1 (message wording per site, e.g. `invalid DSN: dataset is required`) |
| Random map order: `lint.unrelatedTable` with 2+ tables (`config-rs/src/lint.rs:399`), relations/comments missing keys (`config-rs/src/modify.rs:340`), several `aws_*` DSN params (`datasource-rs/src/datasource.rs:532`), colliding SQL Server keys (`datasource-rs/src/datasource.rs:671`, `drivers-mssql-rs/src/dsn.rs:182,201`), ClickHouse dependencies (`drivers-clickhouse-rs/src/clickhouse.rs:412,423`) | output or error differs between runs | sorted / first-in-URL order |
| Other nondeterminism: resolv.conf `rotate` (`crates/gonet/src/dns.rs:614`), multiSubnetFailover dial errors and small packet size + TLS (`drivers-mssql-rs/src/tds.rs:686,828`), SQLite random view-column suffix (`crates/sqlite-catalog/src/resolve.rs:2220`), ClickHouse exception after first block (`native.rs:508`), Mongo/DynamoDB error texts echoing a random session/request id (`drivers-mongodb-rs/src/mongodb.rs:44`, `drivers-dynamo-rs/src/dynamo.rs:101`), dburl `%#v` heap pointer (`datasource-rs/src/dburl.rs:1093`) | random | deterministic order; print ids as received |
| SQLite hot journal (`crates/sqlite-catalog/src/file.rs:252`) | go-sqlite3 rolls the journal back (a write) | error ("database is locked"-style) without writing, or port the rollback |
| Platforms | Go builds for darwin and windows | decide whether the Rust tbls targets macOS/Windows at lift; if yes, per-OS errno/resolver/filepath behavior (section 6) |
| GSSAPI/SSPI/Kerberos auth (PostgreSQL `authentication request` codes 7/9, SQL Server SSPI, MongoDB GSSAPI) | system libraries via Go | needs system libraries (not pure Rust): decline with an error, or approve an exception |

Status 2026-12-11 (wave 9, package B1; the user approved D1-D16): `DEBUG` (ADR-025), the Go
panics of the crates in package B1 (ADR-024) and the random map orders (ADR-026) no longer
decline; see HANDOFF "Wave 9 package B1" for the sites still declined and why. The panic
rows above proposed exit 1 with a plain message; the approved behaviour keeps Go's first
`panic:` line and exit 2. The `doc` template-panic decline was removed by the verifier (ADR-024
addendum). Not in this table, found by the verifier: goccy/go-yaml nesting deeper than the
port's recursion guards (`crates/goyaml`, parser depth 200) declines although Go answers.

### 7.2 Independent work packages (disjoint crates; can run as parallel subagents now)

| WP | Crate(s) | Items | Size | Blocked on |
|---|---|---|---|---|
| A | rust/app (orchestrator only) | `--flag=value` routing, non-UTF-8 argv | S | - |
| B | cmd-rs | wire `Analysis::ExtDriver` (spawn `tbls-driver-<scheme>` with `TBLS_DSN`); `ls` widths via output-md-rs runewidth; narrow the `dsn.tls`/`headers` gate per driver | S | - |
| C | config-rs (+ read-only use of output-yaml-rs goyaml) | config decoding with the goccy/go-yaml port: CRLF, tabs, BOM, anchors, merge keys, multi-line scalars, go-yaml error texts, `${VAR:..}` interpolation | L | - |
| D | cobra-rs | `__complete` / `__completeNoDesc` protocol | M | - |
| E | new `crates/gotemplate` + output-rs/output-md-rs | Go `text/template` (parse, exec, errors) and tbls Funcs for custom templates | XL | - |
| F | new `crates/goerrno` (or gonet) + callers | one errno/signal table per OS; macOS silent bug; cgo resolver via `ToSocketAddrs` with Go cgo texts | M | platform decision for darwin/windows parts |
| G | drivers-postgres-rs | TLS (sslmode, root/cert/key, `sslrootcert=system`, direct negotiation), `.pgpass` warning text, SASLprep, multi-host / `target_session_attrs` / service files | M | gohttp verified-TLS config |
| H | drivers-mysql-rs (+ datasource-rs `apply_tls_config` mysql branch) | go-sql-driver params (tls, charset, collation, timeouts, unix sockets), `client_ed25519`, `mysql_clear_password` | M | gohttp TLS for `tls=` |
| I | drivers-mssql-rs | certificate verification, NTLM (`DOMAIN\user`), SQL Browser instance lookup, collation code pages for non-ASCII varchar, routing ENVCHANGE, remaining msdsn params | M | gohttp TLS; azuresql also gohttp HTTP |
| J | drivers-clickhouse-rs | DSN params, `secure=true` (TLS), several hosts, newer column types; `ch+http(s)://` | M | gohttp |
| K | crates/sqlite-catalog + drivers-sqlite-rs | Go/go-sqlite3 error texts (`file is not a database`, open errors), DSN params (`mode=ro`, `_fk`, `cache`), remaining fts/rtree/view-resolution paths | M | - |
| L | schema-rs | `encoding/json` SyntaxError/UnmarshalTypeError texts for `json://` | S | - |
| M | crates/tbls-expr | remaining expr-lang builtins (predicates, replace/join/indexOf/..., math, date), `\p{..}` classes, hex floats | M | - |
| N | drivers-mongodb-rs (coordinate with Mongo TLS/SRV agent) | server-selection error text for unreachable servers, replica-set discovery, more URI options, SASLprep | M | Mongo agent's URI/TLS changes |
| O | docs only | one ADR listing the 7.1 proposals for the user | S | - |
| P | all crates, at lift | turn the 97 internal-invariant declines (I) into internal errors | S | lift |


## 8. Decline groups (trigger, likelihood, owner, proposed closure)

Each site in section 9 points to one group `G<n>`. Likelihood: common = ordinary users meet it; plausible = a realistic configuration or error; exotic = unusual input; Go-crash = the Go original panics, overflows or answers at random there; never = unreachable defensive code.

| Group | Cat | Feature | Example trigger | Likelihood | Owner | Proposed closure | Sites |
|---|---|---|---|---|---|---|---:|
| G1 | I | defensive checks (all crates) | a bug in the port (poisoned lock, failed thread spawn, regex that cannot compile) | never (defensive) | n/a | after the lift: turn into an internal error (exit 1 with a message), no Go equivalent needed | 81 |
| G2 | D | GODEBUG-driven Go runtime behavior | GODEBUG=netdns=go+1 tbls doc pg://...; GODEBUG=execerrdot=0 tbls foo | exotic | unowned | USER DECISION: GODEBUG is a Go runtime knob; propose ignoring it (deterministic) or honoring the documented subset (netdns=go\|cgo) | 3 |
| G3 | D | error printing (printError with DEBUG=1) | DEBUG=1 tbls doc <bad dsn>  (any Go error while DEBUG parses true) | plausible | unowned | USER DECISION: Go prints %+v with Go source file:line frames, impossible to reproduce. Propose: print the plain error, then a deterministic Rust backtrace-free note (or the same text as without DEBUG) | 5 |
| G4 | P | external subcommands, filepath.Abs, errno texts | tbls foo (tbls-foo on PATH) on macOS; any relative docPath on Windows | common on macOS/Windows | unowned | port: add Go darwin/windows errno and filepath tables (zerrors_darwin, Windows filepath.Abs); probe with a cross-compiled Go binary | 2 |
| G5 | P | every network driver: name resolution | postgres://localhost/db on Ubuntu desktop (hosts: files mdns4_minimal [NOTFOUND=return] dns myhostname); any host on macOS | common (macOS; Ubuntu desktops: nsswitch myhostname + localhost; resolv.conf options) | unowned (gonet) | port: cgo order = getaddrinfo; std::net::ToSocketAddrs calls it without unsafe; map EAI codes to Go cgo texts (no such host, server misbehaving); needs Go probes for the texts | 1 |
| G6 | R | name resolution | resolv.conf "options rotate" with 2+ nameservers | exotic | unowned (gonet) | USER DECISION: Go races A/AAAA server offsets (nondeterministic); propose the deterministic sequential order | 1 |
| G7 | O | dial | pg://host:postgresql/db (service name port) | exotic | unowned (gonet) | port: /etc/services lookup like Go goLookupPort | 1 |
| G8 | O | dial | dial ":5432" | exotic | unowned (gonet) | port: Go dials the local system (127.0.0.1/::1) | 1 |
| G9 | I | dial | only tcp is requested by drivers | never | unowned | internal error | 1 |
| G10 | N | error text of a failed dial/lookup | dial error with an errno Go formats differently (e.g. EADDRNOTAVAIL, ENETUNREACH on IPv6-only) | plausible | unowned (gonet) | port: extend errno/OpError mapping; probe each errno with Go | 14 |
| G11 | F | dsn.tls (README SSL/TLS) and dsn.headers (HTTP datasource) | dsn: {url: pg://..., tls: {ca: ca.pem}}  /  dsn: {url: https://..., headers: {...}} | common | gohttp agent for TLS primitives; wiring unowned | port: datasource-rs already rewrites the URL (apply_postgres_tls / apply_sqlserver_tls); wire TLS into each driver (needs verified TLS from gohttp) and headers into the HTTP datasource | 1 |
| G12 | I | external subcommand schema loading | JsonOnlyLoader is only the probe/test loader | never (front door passes the full loader) | - | none (dead in rust/app); delete or keep for tests | 2 |
| G13 | F | snowflake:// (DriverKind::Snowflake) | tbls doc snowflake://user:pass@acct/db/schema | plausible | other agent (cloud drivers) | port: drivers-snowflake-rs (in progress elsewhere) | 1 |
| G14 | F | azuresql://, bq://, spanner://, databricks://, tbls-driver-<name> external drivers | tbls doc foodb://x with tbls-driver-foodb on PATH; tbls doc azuresql://host/db | common | cloud agents for bq/spanner/databricks; azuresql and external drivers UNOWNED | external drivers CLOSED 2026-12-10 (cmd-rs/src/extdriver.rs, crates/goexec); was: ExtDriver = spawn tbls-driver-<scheme> with TBLS_DSN (approved, ADR-011 exc.2; datasource-rs already has decode_ext_driver_output + go_exit_status_message); azuresql needs Azure AD token flows (pure-Rust HTTP from gohttp) | 1 |
| G15 | F | https:// and github:// datasources (README) | tbls doc https://example.com/schema.json; tbls doc github://k1LoW/tbls/sample/mysql/schema.json | common | gohttp agent (HTTP client); wiring unowned | port on gohttp: GET with dsn.headers, GitHub contents API with GITHUB_TOKEN/GH_TOKEN, then the JSON decoder | 2 |
| G16 | T | dsn.tls for MySQL/MariaDB | dsn: {url: my://..., tls: {ca: ca.pem}} | plausible | gohttp agent (TLS); mysql wiring unowned | port: MySQL TLS (SSLRequest + verified rustls) with the ca/cert/key/verify mapping | 1 |
| G17 | R | bq/spanner/snowflake DSN without path | tbls doc bq://project (no dataset) | go-panics | other agent (cloud drivers) | USER DECISION: Go panics (index out of range); propose a deterministic error such as "invalid DSN: dataset is required" | 3 |
| G18 | R | DSN params | dynamo://r?aws_access_key_id=a&aws_secret_access_key=b ; sqlserver with several colliding keys | exotic | unowned | USER DECISION: Go picks by random map order; propose a fixed order (first in URL) | 2 |
| G19 | R | json datasource | (internal call shape only) | go-panics | unowned | USER DECISION: Go panics; propose a deterministic error | 1 |
| G20 | E | external driver failure text | tbls-driver-foo killed by SIGUSR1 | exotic | unowned | port: full Go signal-name table | 2 |
| G21 | E | json:// from a FIFO / device | tbls doc json:///dev/stdin | exotic | unowned | port: stream decode as Go json.Decoder does | 1 |
| G22 | R | dburl error text | an error path that prints %#v of a dburl.URL with userinfo | exotic | unowned | USER DECISION: Go prints a heap address; propose printing the struct without the pointer | 1 |
| G23 | E | DSN parsing error texts | DSN with a non-ASCII query key or an invalid IPv6 literal | exotic | unowned | port: Go strconv.Quote/unicode.IsPrint tables (already in output-yaml-rs gostr.rs) and netip error texts | 9 |
| G24 | Y | config env interpolation (${VAR} in .tbls.yml) | docPath: ${DOC:0:3}  /  a value with an escaped quote after expansion | exotic | unowned | port: k1LoW/expand + go-yaml lexer exactly (reuse output-yaml-rs goyaml scanner) | 24 |
| G25 | Y | config file reading | .tbls.yml with CRLF line endings (git autocrlf on Windows), a tab, or a UTF-8 BOM | common | unowned | port: reuse output-yaml-rs goyaml (goccy/go-yaml v1.19.2 scanner/parser port) for decoding; its error texts too | 1 |
| G26 | Y | config file reading | anchors/aliases (&base/*base, <<: *base), multi-line plain or quoted comments, a 2nd document, flow maps across lines | plausible | unowned | port: decode with the goccy/go-yaml port in output-yaml-rs instead of the subset parser | 53 |
| G27 | Y | config errors / typing | a typo such as "er: skip" (type mismatch) -> go-yaml error text | plausible | unowned | port: go-yaml decoder error texts ([line:col] messages) and time.Parse for timestamp-like scalars | 5 |
| G28 | E | config / env reading | environment variable with invalid UTF-8; unreadable cwd | exotic | unowned | port: byte-string handling like Go | 6 |
| G29 | E | baseUrl / URL handling | baseUrl: http://[::1]:8080/docs | exotic | unowned | port: net/url + netip texts | 4 |
| G30 | R | lint unrelatedTable; relations/comments with missing keys | lint.unrelatedTable with 2+ unrelated tables -> Go lists them in random map order | plausible | unowned | USER DECISION: Go output is nondeterministic; propose sorted (schema) order | 1 |
| G31 | R | relations override error path | relations: entry whose parentTable is missing after columns were attached | go-panics | unowned | USER DECISION: Go leaves a half-built relation (later nil deref); propose a deterministic error | 1 |
| G32 | R | detectVirtualRelations (go-pluralize) | detectVirtualRelations: {enabled: true} with a column named "_id" or a non-ASCII table name | go-panics | unowned | USER DECISION: Go panics or splits a rune; propose rune-safe pluralization | 5 |
| G33 | E | detectVirtualRelations naming | table names with special-case letters (e.g. Turkish dotless i, ß) | exotic | unowned | port: Go unicode simple case tables | 2 |
| G34 | E | relations/comments error text | error naming a non-ASCII table | exotic | unowned | port: strconv.Quote with unicode.IsPrint (output-yaml-rs gostr.rs has it) | 1 |
| G35 | X | --when expression | --when "any(Env, ...)" / "join(..)" / "replace(..)" / "now()" | exotic | unowned | port: remaining expr-lang builtins (predicates, string, math, date) with Go-checked cases | 3 |
| G36 | X | --when matches operator (Go RE2 syntax) | --when "Env.BRANCH matches "\\p{Han}"" | exotic | unowned | port: Unicode class tables / Go RE2 parser texts | 11 |
| G37 | X | --when expression | --when "0x1p-2 > 0" / b"bytes" literal | exotic | unowned | port with Go-checked cases | 20 |
| G38 | E | SQLite error paths | tbls doc sqlite:///path/to/not-a-db.txt (Go prints the go-sqlite3 error) | plausible | unowned | port: return Go/go-sqlite3 error texts (probe each) instead of declining | 17 |
| G39 | S | SQLite while another process writes | tbls doc on a DB with a hot -journal (app crashed / writer active) | plausible | unowned | port: hot-journal rollback is a write in SQLite; Go would roll it back. USER DECISION if read-only behavior (error) is preferred | 1 |
| G40 | R | SQLite concurrent writer | DB written during tbls run | exotic | unowned | USER DECISION: retry the read (deterministic) vs error | 1 |
| G41 | R | SQLite view columns | view with 6+ result columns named the same | exotic | unowned | USER DECISION: SQLite picks a random suffix; propose deterministic suffix | 2 |
| G42 | S | SQLite FTS3/4/5 and R*Tree virtual tables | fts5 table with a custom tokenizer argument / detail=column | exotic | unowned | port the remaining xConnect paths from SQLite 3.54.1 | 17 |
| G43 | S | SQLite views/schema the reader does not model | view using pragma_* table functions, deeply nested subqueries, compound ORDER BY expression | exotic | unowned | port the remaining name-resolution rules (sqlite3 select.c/resolve.c) | 16 |
| G44 | I | view definitions (ddl.ParseReferencedTables) | ParseReferencedTables never fails on tbls inputs | never | - | internal error | 4 |
| G45 | O | SQLite DSN options | sqlite:///db.sqlite?mode=ro / sqlite:file:db?cache=shared | plausible | unowned | port: go-sqlite3 DSN params that do not change catalog reads (mode, cache, _fk, ...) ; ignore-or-port each | 3 |
| G46 | E | SQLite open errors | sqlite:///dir/ (a directory) or unreadable file | plausible | unowned | port go-sqlite3 error texts | 3 |
| G47 | E | SQLite names/values | table name containing a backtick | exotic | unowned | port the Go scan/quote behavior | 6 |
| G48 | T | PostgreSQL over TLS (lib/pq default sslmode tries SSL) | pg://user:pw@db.example.com/app (server with ssl=on: RDS, Cloud SQL, Neon, Supabase) | common | gohttp agent provides TLS; wiring into pq unowned | port: SSLRequest + rustls (RustCrypto) with lib/pq verify modes and sslrootcert/sslcert/sslkey | 6 |
| G49 | O | lib/pq connection options | pg://h1,h2/db?target_session_attrs=read-write ; ?service=prod | plausible | unowned | port lib/pq (pqutil) option handling | 8 |
| G50 | O | PostgreSQL authentication | password with non-ASCII characters (SASLprep), GSS/SSPI auth | plausible | unowned | port: SASLprep is in stringprep crate (pure Rust); GSSAPI/SSPI need system libs -> USER DECISION | 9 |
| G51 | O | ~/.pgpass | .pgpass with mode 0644 (lib/pq prints a warning) / HOME unset | plausible | unowned | port: print lib/pq warning text to stderr; os/user via /etc/passwd | 4 |
| G52 | N | connection error path | wrong password / database does not exist (FATAL) -> database/sql retries | exotic | unowned | port: reproduce database/sql retry (driver.ErrBadConn) then the final pq error text | 2 |
| G53 | N | PostgreSQL Unix sockets / I/O errors | pg:///db?host=/var/run/postgresql when the socket is missing | plausible | unowned | port Go net.OpError texts for unix sockets | 3 |
| G54 | I | driver routing | - | never | - | internal error | 2 |
| G55 | R | pq.Array scan | server returning a zero-length array dimension | go-panics | unowned | USER DECISION: Go panics; propose an error | 1 |
| G56 | S | PostgreSQL value decoding | catalog column of a type lib/pq decodes (timestamps, bytea) in a server variant | exotic | unowned | port lib/pq decoding for the reached oids | 3 |
| G57 | M | PostgreSQL wire protocol | malformed or non-PostgreSQL server reply (wrong port, proxy) | exotic | unowned | port: lib/pq error texts for protocol errors (or a deterministic error after USER DECISION) | 40 |
| G58 | O | MySQL DSN parameters (README: ?tls=..., charset, timeouts, unix sockets) | my://u:p@h:3306/db?tls=skip-verify ; ?charset=utf8mb4 ; unix(/tmp/mysql.sock) | common | unowned (tls part needs gohttp TLS) | port go-sql-driver params: tls (needs TLS), charset/collation, timeouts, unix net, interpolateParams... | 6 |
| G59 | O | MySQL authentication | MariaDB ed25519 / mysql_clear_password / sha256_password over RSA edge cases | plausible | unowned | port: client_ed25519 (pure-Rust ed25519), cleartext (needs TLS), old_password error text | 8 |
| G60 | R | MySQL constraints of hidden tables | constraint whose table is filtered out of information_schema.tables | go-panics | unowned | USER DECISION: Go panics; propose skipping the constraint or a clear error | 2 |
| G61 | E | MySQL server version comparison | server version string with pre-release suffix | exotic | unowned | port hashicorp/go-version comparison rules | 2 |
| G62 | N | MySQL connection errors | server closes the connection mid-handshake ([mysql] packets.go: unexpected EOF + driver: bad connection retries) | plausible | unowned | port go-sql-driver error texts and database/sql retries | 1 |
| G63 | M | MySQL wire protocol | non-MySQL server or multi-result reply | exotic | unowned | port error texts / deterministic error | 19 |
| G64 | T | SQL Server with encryption and verification (encrypt=true / Azure SQL) | sqlserver://u:p@host?encrypt=true (TrustServerCertificate=false) ; dsn.tls.ca | common | gohttp agent provides verified TLS; wiring unowned | port: certificate verification (system roots, certificate=, hostnameincertificate) | 8 |
| G65 | F | Azure SQL / Fabric (README azuresql://), fedauth | azuresql://client:secret@ws.datawarehouse.fabric.microsoft.com/db | plausible | UNOWNED (needs Azure AD token acquisition over HTTPS) | port: azidentity flows used by go-mssqldb/azuread (service principal secret, default chain) on gohttp | 4 |
| G66 | O | SQL Server connection options | sqlserver://DOMAIN\user:pw@host ; sqlserver://host/SQLEXPRESS (Browser lookup) ; ?log=63 | plausible | unowned | port go-mssqldb msdsn options; NTLM (pure-Rust md4/hmac) and SQL Browser (UDP 1434) are portable | 19 |
| G67 | S | SQL Server value decoding | varchar with non-ASCII text in a non-UTF-8 collation (e.g. Japanese_CI_AS comments) | plausible | unowned | port: collation code pages (pure-Rust encoding_rs) and the remaining TDS types | 4 |
| G68 | O | Azure SQL gateway redirect | Azure SQL with redirect connection policy | plausible | unowned | port routing ENVCHANGE reconnect | 1 |
| G69 | R | SQL Server connect | packet size < 4096 with TLS; multiSubnetFailover dials all failing | exotic | unowned | USER DECISION: Go nondeterministic; propose deterministic error | 1 |
| G70 | N | SQL Server connection errors | server resets connection during login | plausible | unowned | port Go error texts | 2 |
| G71 | E | SQL Server login | password with an emoji | exotic | unowned | port go-mssqldb rune-count quirk | 1 |
| G72 | M | TDS protocol | non-SQL Server reply | exotic | unowned | port error texts / deterministic error | 9 |
| G73 | T | MongoDB Atlas (mongodb+srv://, tls=true) | mongodb+srv://u:p@cluster0.x.mongodb.net/db | common | other agent (mongo TLS/SRV) | in progress elsewhere | 1 |
| G74 | O | MongoDB connection options / topologies | mongodb://h1,h2,h3/db?replicaSet=rs0&readPreference=secondary ; ?authSource=admin&tls=true ; authMechanism=MONGODB-X509 | plausible | other agent (mongo TLS/SRV) for options it touches; replica-set discovery unowned | port: topology discovery (replica sets), more URI options; X509/AWS/GSSAPI auth (USER DECISION for GSSAPI) | 18 |
| G75 | N | MongoDB connection errors | mongodb://localhost:27017/db with no server running -> Go prints a 30 s server-selection error with topology text | common | unowned (likely adjacent to mongo agent) | port: mongo-driver server selection error text (deterministic given the dial error); the session-id echo needs USER DECISION (random) | 5 |
| G76 | O | MongoDB SCRAM with non-ASCII password | password "pässword" | plausible | unowned | port: SASLprep via stringprep crate | 1 |
| G77 | M | MongoDB wire protocol / BSON | odd index spec or a non-MongoDB server | exotic | unowned | port error texts / deterministic error | 34 |
| G78 | F | DynamoDB on AWS (production endpoint, credential chain, profiles) | dynamodb://us-west-2 with ~/.aws/credentials or SSO | common | other agent (dynamo production) | in progress elsewhere | 14 |
| G79 | N | DynamoDB error paths | wrong endpoint / throttling / access denied (Go text has a random request id) | plausible | other agent (dynamo production) | USER DECISION for the random request id (propose printing it as received); retry text: port | 3 |
| G80 | M | DynamoDB responses | malformed endpoint reply | exotic | other agent (dynamo production) | port / deterministic error | 5 |
| G81 | M | DynamoDB HTTP layer | HTTP/1.x framing errors; endpoint URL with a path | exotic | other agent (dynamo production) / gohttp | replace with gohttp client | 17 |
| G82 | F | ClickHouse over HTTP (ch+http://, ch+https://) | ch+https://u:p@host:8443/db | plausible | unowned | port clickhouse-go HTTP protocol (on gohttp) | 1 |
| G83 | O | ClickHouse DSN options (secure=true for ClickHouse Cloud, compress, dial_timeout) | clickhouse://u:p@host:9440/db?secure=true | common | unowned (secure needs TLS from gohttp) | port clickhouse-go option parsing; secure -> TLS | 5 |
| G84 | R | ClickHouse dependencies / errors | table referenced from several materialized views; dependency on a table outside the schema | plausible | unowned | USER DECISION: Go order is random; propose sorted order | 3 |
| G85 | S | ClickHouse system table column types | newer ClickHouse server returning a type the reader does not decode (e.g. Dynamic, JSON, Variant in system tables) | plausible | unowned | port clickhouse-go column decoders as reached | 15 |
| G86 | I | query binding | tbls queries do not use quotes in bound queries | never | - | internal error | 1 |
| G87 | N | ClickHouse connection errors | server closes connection / exception mid-result | plausible | unowned | port clickhouse-go error texts | 13 |
| G88 | M | ClickHouse native protocol | non-ClickHouse server reply | exotic | unowned | port error texts / deterministic error | 30 |
| G89 | F | shell completion at runtime (cobra __complete, used by installed completion scripts) | pressing Tab after installing `tbls completion bash` (the script calls `tbls __complete doc ""`) | common | unowned | port cobra v1.x __complete protocol (commands, flags, ShellCompDirective) | 2 |
| G90 | R | argv edge | binary renamed cobra.test; empty argv | exotic | unowned | USER DECISION: propose treating like any name | 2 |
| G91 | E | completion --out / external subcommand temp file errors | tbls completion bash --out /full-disk/x | exotic | unowned | port Go errno texts | 4 |
| G92 | R | out --viewpoint | viewpoint whose filtered schema is nil | go-panics | unowned | USER DECISION: Go dereferences nil; propose an error | 1 |
| G93 | E | tbls ls / ls -l | tbls ls -l on tables with Japanese comments | common (CJK/emoji comments) | unowned | CLOSED 2026-12-10: cmd-rs/src/table.rs on output-md-rs runewidth (tests/probes/ls_corpus.py) | 1 |
| G94 | I | out -t | formats are validated first | never | - | internal error | 1 |
| G95 | I | diff | - | never (cobra rejects first) | - | internal error | 1 |
| G96 | E | out -o errors | tbls out -o /full-disk/x.json | exotic | unowned | port errno table | 2 |
| G97 | F | Personalized templates (README; templates.dot/puml/md in config) | templates: {md: {table: templates/table.md.tmpl}} | plausible | WP E | closed 2026-12-10: `crates/gotemplate` + `output-rs/src/tmpl.rs`; parse errors (Go panics) and address printing still decline | 0 |
| G98 | R | md/dot output edge | adjust on a short row; viewpoint without schema; er.distance nil | go-panics | unowned | USER DECISION: Go panics; propose an error | 5 |
| G99 | E | doc/out file errors | doc into a read-only or full directory (errno not in table) | exotic | unowned | port errno table / byte paths | 12 |
| G100 | I | doc | cmd-rs always passes the writer | never | - | internal error | 1 |
| G101 | R | er.font | a font that crashes Go freetype | go-panics | unowned | USER DECISION: propose an error | 1 |
| G102 | E | er.font (PNG/JPG text) | er.font: SomeFont.otf that fails to parse; a font with an unusual kern/cmap table | exotic | unowned | port Go freetype/sfnt parse errors and tables | 14 |
| G103 | E | PNG/JPG ER diagrams | huge schema rendered to PNG | exotic | unowned | USER DECISION if Go behavior is a crash; else port error | 5 |
| G104 | E | ER image writing | write errors (errno outside table, non-Linux) | exotic | unowned | port errno table | 5 |
| G105 | R | out -t yaml / -t config | pathological comment text | go-panics | unowned | USER DECISION: Go panics; propose a deterministic output | 5 |
| G106 | E | out -t yaml / -t config | comment with exotic characters / deep re-parse | exotic | unowned | port remaining goccy/go-yaml paths | 7 |
| G107 | E | out -t xlsx | sheet name with special Unicode; TMPDIR not writable; >4 GiB workbook | exotic | unowned | port / errno texts; NFKC table differences need Go Unicode version tables | 8 |
| G108 | I | schema yaml stubs | not called from any wired path | never (dead code) | - | delete the stubs | 3 |
| G109 | E | json:// datasource and TBLS_SCHEMA error paths | tbls doc json://broken.json (syntax error) or a field with the wrong type | plausible | unowned | port encoding/json SyntaxError/UnmarshalTypeError texts | 6 |
| G110 | R | viewpoints / ER distance | er.distance: -1 with relations | go-crash | unowned | USER DECISION: Go overflows its stack; propose an error or treating negative as unlimited | 1 |

## 9. Full list of sites

Path relative to `rust/`. Reason is the decline text (format placeholders kept). Pass-through lines (Z) are listed last per crate.

### cmd-rs (12 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `cmd-rs/src/answer.rs:36` | DEBUG stack traces | D | plausible | G3 |
| `cmd-rs/src/commands.rs:72` | viewpoint without a schema | R | Go panics/crashes/random | G92 |
| `cmd-rs/src/commands.rs:113` | format {other} not ported yet | I | never | G94 |
| `cmd-rs/src/commands.rs:141` | open {out_path}: {e} | E | exotic | G96 |
| `cmd-rs/src/commands.rs:146` | DEBUG stack traces | D | plausible | G3 |
| `cmd-rs/src/commands.rs:187` | open {out_path}: {e} | E | exotic | G96 |
| `cmd-rs/src/commands.rs:269` | a cell needs go-runewidth widths | E | common | G93 |
| `cmd-rs/src/commands.rs:344` | DEBUG stack traces | D | plausible | G3 |
| `cmd-rs/src/commands.rs:461` | more than two arguments | I | never | G95 |
| `cmd-rs/src/source.rs:26` | dsn.tls and dsn.headers are not ported | F | common | G11 |
| `cmd-rs/src/source.rs:58` | driver not ported yet | F | plausible | G13 |
| `cmd-rs/src/source.rs:85` | data source not ported yet | F | common | G14 |
| `cmd-rs/src/answer.rs:50` | schema_rs::Error::Unsupported(r) => Fail::Decline(r), | Z | - | G0 |
| `cmd-rs/src/answer.rs:59` | datasource_rs::Error::Unsupported(r) => Fail::Decline(r), | Z | - | G0 |
| `cmd-rs/src/answer.rs:71` | Err(Fail::Decline(reason.into())) | Z | - | G0 |
| `cmd-rs/src/commands.rs:24` | Outcome::Unsupported(r) => decline(r), | Z | - | G0 |
| `cmd-rs/src/commands.rs:120` | out | Z | - | G0 |
| `cmd-rs/src/commands.rs:345` | Err(schema_rs::Error::Unsupported(r)) => decline(r), | Z | - | G0 |

### cmdutil-rs (0 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `cmdutil-rs/src/port.rs:57` | Unsupported: {reason} | Z | - | G0 |

### cobra-rs (14 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `cobra-rs/src/cli.rs:111` | DEBUG asks printError for Go stack traces | D | plausible | G3 |
| `cobra-rs/src/cli.rs:119` | no program name in argv | R | exotic | G90 |
| `cobra-rs/src/cli.rs:122` | a binary named cobra.test ignores its arguments | R | exotic | G90 |
| `cobra-rs/src/cli.rs:125` | __complete is not ported | F | common | G89 |
| `cobra-rs/src/cli.rs:217` | help for __complete is not ported | F | common | G89 |
| `cobra-rs/src/cli.rs:241` | os.Create {path}: {e} | E | exotic | G91 |
| `cobra-rs/src/cli.rs:243` | write {path}: {e} | E | exotic | G91 |
| `cobra-rs/src/external.rs:168` | DEBUG: an error after the subcommand ran would need Go stack traces | D | plausible | G3 |
| `cobra-rs/src/external.rs:173` | GODEBUG may change os/exec | D | exotic | G2 |
| `cobra-rs/src/external.rs:176` | errno and signal texts are Linux's | P | common | G4 |
| `cobra-rs/src/external.rs:207` | writing TBLS_SCHEMA: {e} | E | exotic | G91 |
| `cobra-rs/src/external.rs:211` | writing TBLS_SCHEMA: {e} | E | exotic | G91 |
| `cobra-rs/src/lib.rs:91` | dsn.tls and dsn.headers | I | never | G12 |
| `cobra-rs/src/lib.rs:99` | only json:// data sources in cobra-rs' own loader | I | never | G12 |
| `cobra-rs/src/cli.rs:274` | WhenOutcome::Unsupported(r) => return Outcome::Decline(r), | Z | - | G0 |
| `cobra-rs/src/external.rs:182` | schema_rs::Error::Unsupported(r) => Outcome::Decline(r), | Z | - | G0 |
| `cobra-rs/src/external.rs:203` | Err(schema_rs::Error::Unsupported(r)) => return Err(Outcome::Decline(r)), | Z | - | G0 |
| `cobra-rs/src/lib.rs:112` | datasource_rs::Error::Unsupported(r) => schema_rs::Error::Unsupported(r), | Z | - | G0 |

### config-rs (108 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `config-rs/src/config.rs:284` | environment variable {key} is not UTF-8 | Y | plausible | G26 |
| `config-rs/src/config.rs:497` | config file that is not valid UTF-8 | E | exotic | G28 |
| `config-rs/src/gopath.rs:48` | . | E | exotic | G28 |
| `config-rs/src/gopath.rs:57` | getwd: {e} | E | exotic | G28 |
| `config-rs/src/gopath.rs:60` | current directory is not UTF-8 | E | exotic | G28 |
| `config-rs/src/gopath.rs:80` | filepath.Abs outside Unix | P | common | G4 |
| `config-rs/src/gopath.rs:96` | reading {path}: {e} | E | exotic | G28 |
| `config-rs/src/gourl.rs:81` | net/url error message quoting non-ASCII text (strconv.Quote) | E | exotic | G29 |
| `config-rs/src/gourl.rs:295` | IP-literal URL host (netip.ParseAddr) | E | exotic | G29 |
| `config-rs/src/gourl.rs:305` | http(s) URL host with several colons (urlstrictcolons GODEBUG) | D | exotic | G2 |
| `config-rs/src/gourl.rs:455` | URL.String of an opaque URL | E | exotic | G29 |
| `config-rs/src/gourl.rs:479` | URL.String of a URL without authority | E | exotic | G29 |
| `config-rs/src/gourl.rs:494` | URL.String result is not UTF-8 | E | exotic | G28 |
| `config-rs/src/lint.rs:399` | lint unrelatedTable: Go lists two or more unrelated tables in random map order | R | plausible | G30 |
| `config-rs/src/modify.rs:249` | failed to add relation after attaching it to a column: Go leaves a relation with a nil ParentTable behind | R | Go panics/crashes/random | G31 |
| `config-rs/src/modify.rs:309` | %q of non-ASCII text (strconv.Quote needs unicode.IsPrint) | E | exotic | G34 |
| `config-rs/src/modify.rs:340` | {prefix}: a key is not found among {} keys; Go's random map order decides which \ keys were applied before the | Y | plausible | G26 |
| `config-rs/src/modify.rs:472` | internal: matchFullTokens regex failed to compile | I | never | G1 |
| `config-rs/src/pluralize.rs:341` | internal: pluralize rules failed to compile | I | never | G1 |
| `config-rs/src/pluralize.rs:359` | lower-casing {c:?} (Go uses simple case mapping) | E | exotic | G33 |
| `config-rs/src/pluralize.rs:379` | upper-casing {c:?} (Go uses simple case mapping) | E | exotic | G33 |
| `config-rs/src/pluralize.rs:403` | go-pluralize would panic (token[:1] of \"\") | R | Go panics/crashes/random | G32 |
| `config-rs/src/pluralize.rs:406` | go-pluralize slices a multi-byte character (token[:1]) | R | Go panics/crashes/random | G32 |
| `config-rs/src/pluralize.rs:431` | go-pluralize would panic (submatch index) | R | Go panics/crashes/random | G32 |
| `config-rs/src/pluralize.rs:463` | go-pluralize would panic (word[index-1:index]) | R | Go panics/crashes/random | G32 |
| `config-rs/src/pluralize.rs:469` | go-pluralize slices a multi-byte character (word[index-1:index]) | R | Go panics/crashes/random | G32 |
| `config-rs/src/version.rs:30` | internal: version regex failed to compile | I | never | G1 |
| `config-rs/src/yaml/decode.rs:41` | YAML decode error (go-yaml message not reproduced): {what} | Y | plausible | G27 |
| `config-rs/src/yaml/decode.rs:56` | non-string key in a YAML mapping decoded as a struct | Y | plausible | G26 |
| `config-rs/src/yaml/decode.rs:78` | YAML .inf/.nan decoded as a string | Y | plausible | G27 |
| `config-rs/src/yaml/decode.rs:174` | YAML float out of the exactly reproduced int range | Y | plausible | G27 |
| `config-rs/src/yaml/decode.rs:198` | string {s:?} decoded as an int (go-yaml error or exotic ParseFloat form) | Y | plausible | G27 |
| `config-rs/src/yaml/expand.rs:32` | overlapping YAML tokens | Y | exotic | G24 |
| `config-rs/src/yaml/expand.rs:48` | an expanded variable with a line break inside a block scalar | Y | exotic | G24 |
| `config-rs/src/yaml/expand.rs:71` | non-hex digit in a YAML \\u escape | Y | exotic | G24 |
| `config-rs/src/yaml/expand.rs:104` | invalid UTF-16 surrogate escape (go-yaml lexer error) | Y | exotic | G24 |
| `config-rs/src/yaml/expand.rs:118` | YAML double-quoted escape \\{next} (go-yaml lexer error: expand yields an empty document) | Y | exotic | G24 |
| `config-rs/src/yaml/expand.rs:124` | YAML escape running into the closing quote (go-yaml lexer quirk) | Y | exotic | G24 |
| `config-rs/src/yaml/expand.rs:145` | a value that may be read as inline JSON by k1LoW/expand | Y | exotic | G24 |
| `config-rs/src/yaml/expand.rs:158` | Go strconv.Unquote yields invalid UTF-8 | Y | exotic | G24 |
| `config-rs/src/yaml/expand.rs:170` | k1LoW/expand quoting of a lone '\"' | Y | exotic | G24 |
| `config-rs/src/yaml/interpolate.rs:60` | interpolation over U+FFFD is not reproduced | Y | exotic | G24 |
| `config-rs/src/yaml/interpolate.rs:103` | ${VAR:offset} substring expansion | Y | exotic | G24 |
| `config-rs/src/yaml/interpolate.rs:108` | ${VAR?} on an unset variable (Go's ExpandYAML yields an empty document) | Y | exotic | G24 |
| `config-rs/src/yaml/interpolate.rs:126` | non-ASCII character in an interpolation identifier position | Y | exotic | G24 |
| `config-rs/src/yaml/interpolate.rs:217` | interpolation error: expected identifier | Y | exotic | G24 |
| `config-rs/src/yaml/interpolate.rs:222` | non-ASCII character after an identifier | Y | exotic | G24 |
| `config-rs/src/yaml/interpolate.rs:236` | interpolation error | Y | exotic | G24 |
| `config-rs/src/yaml/interpolate.rs:264` | interpolation error: expected an operator | Y | exotic | G24 |
| `config-rs/src/yaml/interpolate.rs:267` | interpolation error: brace expansion not closed | Y | exotic | G24 |
| `config-rs/src/yaml/parse.rs:86` | YAML with control or special character {c:?} (tabs, CR, BOM, NEL, LS/PS) | Y | common | G25 |
| `config-rs/src/yaml/parse.rs:138` | YAML directive | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:142` | content on the '---' line | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:151` | YAML document marker | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:157` | YAML content after the first node (second document or bad indentation) | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:163` | YAML document whose root is not a mapping | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:180` | YAML scalar on its own line | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:201` | space between a quoted key and ':' | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:216` | space before ':' in a key | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:219` | empty key | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:223` | YAML key starting with an indicator: {key:?} | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:228` | YAML merge key | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:251` | YAML line in a mapping that is not a 'key: value' entry | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:267` | YAML line indented deeper than its mapping | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:272` | YAML sequence item inside a mapping | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:296` | YAML compact nested sequence | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:312` | YAML line indented deeper than its sequence | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:326` | YAML multi-line scalar or line indented under a scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:368` | text after a YAML flow collection | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:376` | text after a quoted YAML scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:386` | YAML anchor, alias, tag or reserved indicator in a value | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:389` | YAML sequence on a key's line | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:404` | ':' followed by a space inside a plain scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:435` | block scalar indentation indicator | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:438` | text after a block scalar header | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:448` | empty block scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:452` | block scalar leading blank line longer than its indentation | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:462` | whitespace-only block scalar line | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:501` | more-indented line in a folded scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:555` | multi-line single-quoted YAML scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:577` | multi-line double-quoted YAML scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:587` | double-quoted YAML scalar ending in '\\' | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:618` | YAML double-quoted escape '\\{}' | Y | exotic | G24 |
| `config-rs/src/yaml/parse.rs:628` | short or malformed YAML hex escape | Y | exotic | G24 |
| `config-rs/src/yaml/parse.rs:629` | bad YAML hex escape | Y | exotic | G24 |
| `config-rs/src/yaml/parse.rs:635` | YAML escape of a lone surrogate | Y | exotic | G24 |
| `config-rs/src/yaml/parse.rs:639` | YAML escape of a lone surrogate | Y | exotic | G24 |
| `config-rs/src/yaml/parse.rs:644` | YAML escape of a surrogate | Y | exotic | G24 |
| `config-rs/src/yaml/parse.rs:693` | trailing comma in a YAML flow sequence | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:700` | unsupported YAML flow sequence | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:716` | YAML flow mapping key that is not a scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:719` | YAML flow mapping entry without ': ' | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:723` | YAML flow mapping ':' without a space | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:727` | empty value in a YAML flow mapping | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:737` | trailing comma in a YAML flow mapping | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:744` | unsupported YAML flow mapping | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:748` | YAML flow collection expected | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:755` | multi-line YAML flow collection | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:758` | YAML flow collection as a key | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:775` | YAML flow scalar starting with an indicator | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:784` | multi-line YAML flow collection | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:787` | '#' inside a YAML flow collection | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:790` | ':' inside a YAML flow scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:793` | ':' inside a YAML flow key | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:797` | empty YAML flow scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:800` | '-' YAML flow scalar | Y | plausible | G26 |
| `config-rs/src/yaml/parse.rs:803` | YAML merge key | Y | plausible | G26 |
| `config-rs/src/yaml/scalar.rs:292` | YAML scalar {v:?} may be a timestamp (time.Parse not reproduced) | Y | plausible | G27 |
| `config-rs/src/error.rs:13` | <prefix>: %w | Z | - | G0 |
| `config-rs/src/gourl.rs:125` | crate::error::Error::Unsupported(m) => ParseErr::Unsupported(m), | Z | - | G0 |
| `config-rs/src/gourl.rs:407` | parse {q}: {m} | Z | - | G0 |
| `config-rs/src/modify.rs:265` | .map_err(\|e\| if e.is_unsupported() { e } else { nil_parent() })?; | Z | - | G0 |
| `config-rs/src/modify.rs:329` | if e.is_unsupported() { | Z | - | G0 |

### crates/gonet (25 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `crates/gonet/src/dial.rs:131` | dial tcp {ra_text}: {e} | N | plausible | G10 |
| `crates/gonet/src/dial.rs:162` | dial udp {text}: {e} | N | plausible | G10 |
| `crates/gonet/src/dial.rs:170` | dial udp {text}: {e} | N | plausible | G10 |
| `crates/gonet/src/dial.rs:253` | dial thread died | I | never | G1 |
| `crates/gonet/src/dial.rs:259` | dial thread died | I | never | G1 |
| `crates/gonet/src/dial.rs:330` | network {network} | I | never | G9 |
| `crates/gonet/src/dial.rs:340` | named port (service lookup) | O | exotic | G7 |
| `crates/gonet/src/dial.rs:347` | dial to an empty host (local system) | O | exotic | G8 |
| `crates/gonet/src/dial.rs:405` | GODEBUG netdns debug output | D | exotic | G2 |
| `crates/gonet/src/dns.rs:149` | DNS server address {server:?} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:152` | DNS server port {server:?} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:158` | DNS server {server:?} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:204` | udp {}->{} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:205` | udp {}->{} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:218` | DNS write: {e} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:244` | DNS read: {e} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:285` | DNS read: {e} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:302` | tcp {}->{} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:303` | tcp {}->{} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:320` | DNS write: {e} | N | plausible | G10 |
| `crates/gonet/src/dns.rs:526` | tryOneName without servers | I | never | G1 |
| `crates/gonet/src/dns.rs:608` | the cgo resolver | P | common | G5 |
| `crates/gonet/src/dns.rs:614` | resolv.conf rotate (server offsets race between the A and AAAA queries) | R | exotic | G6 |
| `crates/gonet/src/dns.rs:647` | DNS query thread died | I | never | G1 |
| `crates/gonet/src/dns.rs:717` | DNS lookup thread died | I | never | G1 |
| `crates/gonet/src/dial.rs:358` | LookupError::Unsupported(s) => Error::Unsupported(s), | Z | - | G0 |
| `crates/gonet/src/dns.rs:64` | LookupError::Unsupported(s) => Error::Unsupported(s), | Z | - | G0 |
| `crates/gonet/src/dns.rs:227` | .map_err(\|e\| unsupported(e.to_string()))?; | Z | - | G0 |
| `crates/gonet/src/dns.rs:264` | .map_err(\|e\| unsupported(e.to_string()))?; | Z | - | G0 |
| `crates/gonet/src/dns.rs:312` | .map_err(\|e\| unsupported(e.to_string()))?; | Z | - | G0 |
| `crates/gonet/src/dns.rs:653` | Error::Go(s) \| Error::Unsupported(s) => LookupError::Unsupported(s), | Z | - | G0 |
| `crates/gonet/src/lib.rs:55` | unsupported: {s} | Z | - | G0 |
| `crates/gonet/src/lib.rs:66` | Error::Unsupported(s.into()) | Z | - | G0 |

### crates/sqlite-catalog (69 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `crates/sqlite-catalog/src/file.rs:39` | database disk image is malformed: {what} | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:106` | disk I/O error: {e} | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:116` | disk I/O error: {e} | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:177` | unable to open database file: unknown WAL version | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:239` | unable to open database file: {e} | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:242` | unable to open database file: {e} | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:252` | a rollback journal is present (hot journal or a writer is active) | S | plausible | G39 |
| `crates/sqlite-catalog/src/file.rs:260` | disk I/O error: {e} | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:307` | file is not a database | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:311` | file is not a database | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:315` | file is not a database | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:319` | file is not a database | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:341` | WAL page size differs from the database page size | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:348` | unsupported file format | E | plausible | G38 |
| `crates/sqlite-catalog/src/file.rs:658` | text that is not valid in the database encoding | E | plausible | G38 |
| `crates/sqlite-catalog/src/lib.rs:138` | WITHOUT ROWID table without PRIMARY KEY | S | exotic | G43 |
| `crates/sqlite-catalog/src/lib.rs:144` | PK column | I | never | G1 |
| `crates/sqlite-catalog/src/lib.rs:196` | the database changed while it was read | R | exotic | G40 |
| `crates/sqlite-catalog/src/lib.rs:334` | PRIMARY KEY column outside the key | S | exotic | G43 |
| `crates/sqlite-catalog/src/lib.rs:356` | virtual table not connected | I | never | G1 |
| `crates/sqlite-catalog/src/lib.rs:373` | view {}: {why} | S | exotic | G43 |
| `crates/sqlite-catalog/src/lib.rs:378` | view cache lock poisoned | I | never | G1 |
| `crates/sqlite-catalog/src/lib.rs:403` | eponymous virtual table {name} | S | exotic | G42 |
| `crates/sqlite-catalog/src/lib.rs:460` | PRIMARY KEY positions tie (sorter order) | R | exotic | G41 |
| `crates/sqlite-catalog/src/lib.rs:593` | statement not ported: {sql} | I | never | G1 |
| `crates/sqlite-catalog/src/lib.rs:596` | statement not ported: {sql} | I | never | G1 |
| `crates/sqlite-catalog/src/resolve.rs:309` | view {}: {why} | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:312` | not a view | I | never | G1 |
| `crates/sqlite-catalog/src/resolve.rs:320` | views nested too deeply for this port | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:387` | subqueries nested too deeply for this port | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:483` | expression nested too deeply for this port | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:571` | parenthesized join kept as a nested FROM term | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:621` | missing subquery | I | never | G1 |
| `crates/sqlite-catalog/src/resolve.rs:640` | FROM term without a name | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:662` | eponymous virtual table {name} | S | exotic | G42 |
| `crates/sqlite-catalog/src/resolve.rs:679` | arguments to a declared virtual table | S | exotic | G42 |
| `crates/sqlite-catalog/src/resolve.rs:688` | virtual table not connected | I | never | G1 |
| `crates/sqlite-catalog/src/resolve.rs:710` | view not computed | I | never | G1 |
| `crates/sqlite-catalog/src/resolve.rs:835` | recursive CTE without a non-recursive term | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:1465` | compound ORDER BY term that is not a column | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:1476` | compound ORDER BY term that is an expression | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:1570` | expression nested too deeply for this port | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:1643` | malformed column reference | E | plausible | G38 |
| `crates/sqlite-catalog/src/resolve.rs:1654` | parameter in a view | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:1655` | RAISE() in a view | S | exotic | G43 |
| `crates/sqlite-catalog/src/resolve.rs:1666` | malformed IS operand | E | plausible | G38 |
| `crates/sqlite-catalog/src/resolve.rs:1875` | lookup without a match | I | never | G1 |
| `crates/sqlite-catalog/src/resolve.rs:2182` | column without table | I | never | G1 |
| `crates/sqlite-catalog/src/resolve.rs:2185` | column table | I | never | G1 |
| `crates/sqlite-catalog/src/resolve.rs:2220` | more than five result columns with one name (SQLite picks a random suffix) | R | exotic | G41 |
| `crates/sqlite-catalog/src/schema.rs:786` | malformed database schema ({name}) - {why} | E | plausible | G38 |
| `crates/sqlite-catalog/src/vtab.rs:21` | virtual table module {module}: {why} | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:51` | tokenizer arguments | I | never | G1 |
| `crates/sqlite-catalog/src/vtab.rs:58` | eponymous module used as a declared table | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:73` | declaration does not parse: {decl} | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:193` | invalid UTF-8 | S | exotic | G43 |
| `crates/sqlite-catalog/src/vtab.rs:226` | unicode61 tokenizer arguments | I | never | G1 |
| `crates/sqlite-catalog/src/vtab.rs:322` | content= without columns reads the content table | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:554` | detail= value | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:590` | no columns | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:593` | trigram tokenizer arguments | I | never | G1 |
| `crates/sqlite-catalog/src/vtab.rs:598` | missing {cfg_name} | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:601` | {cfg_name} is not an ordinary table | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:607` | {cfg_name} lacks k or v | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:617` | non-integer version | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:622` | fts5 file format version {version} | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:770` | missing {n} | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:777` | unexpected {n} | S | exotic | G42 |
| `crates/sqlite-catalog/src/vtab.rs:799` | node 1 missing or undersized | S | exotic | G42 |
| `crates/sqlite-catalog/src/lib.rs:82` | unsupported: {m} | Z | - | G0 |
| `crates/sqlite-catalog/src/resolve.rs:47` | Err(Error::Unsupported(why.into())) | Z | - | G0 |
| `crates/sqlite-catalog/src/vtab.rs:79` | let t = build_table(&def, true, 0).map_err(\|e\| unsupported(module, e))?; | Z | - | G0 |

### crates/tbls-expr (62 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `crates/tbls-expr/src/checker.rs:93` | constant node in checker | I | never | G1 |
| `crates/tbls-expr/src/checker.rs:179` | call of a function value | X | exotic | G37 |
| `crates/tbls-expr/src/checker.rs:417` | regexp error message used as format string | X | exotic | G36 |
| `crates/tbls-expr/src/checker.rs:617` | builtin {name} | X | exotic | G35 |
| `crates/tbls-expr/src/eval.rs:162` | unknown unary operator | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:280` | non-pair in map | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:298` | pair outside map | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:321` | cannot fetch {iv} from {} | X | exotic | G37 |
| `crates/tbls-expr/src/eval.rs:331` | unreachable | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:347` | unreachable | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:367` | fetch from optimizer constant | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:383` | cannot slice {fv} | X | exotic | G37 |
| `crates/tbls-expr/src/eval.rs:427` | unreachable | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:484` | regexp compile panic in compiler | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:485` | regexp compile panic in compiler | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:503` | regexp pattern with invalid UTF-8 | X | exotic | G36 |
| `crates/tbls-expr/src/eval.rs:512` | unreachable | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:513` | unreachable | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:559` | unknown binary operator | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:609` | builtin arity | I | never | G1 |
| `crates/tbls-expr/src/eval.rs:633` | int of invalid UTF-8 | X | exotic | G37 |
| `crates/tbls-expr/src/eval.rs:652` | float of invalid UTF-8 | X | exotic | G37 |
| `crates/tbls-expr/src/eval.rs:659` | float() of hex float string | X | exotic | G37 |
| `crates/tbls-expr/src/eval.rs:672` | upper | X | exotic | G37 |
| `crates/tbls-expr/src/eval.rs:688` | trim of invalid UTF-8 | X | exotic | G37 |
| `crates/tbls-expr/src/eval.rs:695` | trim of invalid UTF-8 | X | exotic | G37 |
| `crates/tbls-expr/src/eval.rs:728` | builtin not supported | X | exotic | G35 |
| `crates/tbls-expr/src/eval.rs:784` | split of invalid UTF-8 | X | exotic | G37 |
| `crates/tbls-expr/src/gomath.rs:140` | fractional exponent | X | exotic | G37 |
| `crates/tbls-expr/src/lib.rs:54` | internal error | I | never | G1 |
| `crates/tbls-expr/src/lib.rs:57` | cannot start evaluation thread: {e} | I | never | G1 |
| `crates/tbls-expr/src/lib.rs:93` | optional chain outside chain | I | never | G1 |
| `crates/tbls-expr/src/lib.rs:95` | optional chain outside chain | I | never | G1 |
| `crates/tbls-expr/src/parser.rs:194` | bytes literal | X | exotic | G37 |
| `crates/tbls-expr/src/parser.rs:198` | internal: nil node without error | I | never | G1 |
| `crates/tbls-expr/src/parser.rs:205` | token value is not UTF-8 | X | exotic | G37 |
| `crates/tbls-expr/src/parser.rs:286` | nil first node in sequence | I | never | G1 |
| `crates/tbls-expr/src/parser.rs:296` | internal: nil sequence item | I | never | G1 |
| `crates/tbls-expr/src/parser.rs:308` | expression nesting too deep | X | exotic | G37 |
| `crates/tbls-expr/src/parser.rs:495` | internal: nil if branch | I | never | G1 |
| `crates/tbls-expr/src/parser.rs:646` | float literal | X | exotic | G37 |
| `crates/tbls-expr/src/parser.rs:724` | predicate builtin {name} | X | exotic | G35 |
| `crates/tbls-expr/src/parser.rs:882` | internal: nil member base | I | never | G1 |
| `crates/tbls-expr/src/regex_go.rs:65` | error parsing regexp: {code}: `{expr}` | X | exotic | G36 |
| `crates/tbls-expr/src/regex_go.rs:131` | octal | X | exotic | G36 |
| `crates/tbls-expr/src/regex_go.rs:163` | surrogate escape | X | exotic | G36 |
| `crates/tbls-expr/src/regex_go.rs:175` | hex | X | exotic | G36 |
| `crates/tbls-expr/src/regex_go.rs:246` | regexp too long | X | exotic | G36 |
| `crates/tbls-expr/src/regex_go.rs:260` | internal | I | never | G1 |
| `crates/tbls-expr/src/regex_go.rs:372` | regexp nesting | X | exotic | G36 |
| `crates/tbls-expr/src/regex_go.rs:385` | internal | I | never | G1 |
| `crates/tbls-expr/src/regex_go.rs:403` | internal | I | never | G1 |
| `crates/tbls-expr/src/regex_go.rs:474` | internal | I | never | G1 |
| `crates/tbls-expr/src/regex_go.rs:536` | unicode class | X | exotic | G36 |
| `crates/tbls-expr/src/regex_go.rs:573` | internal | I | never | G1 |
| `crates/tbls-expr/src/regex_go.rs:625` | unicode class | X | exotic | G36 |
| `crates/tbls-expr/src/regex_go.rs:687` | rust regex rejected translation: {e} | X | exotic | G36 |
| `crates/tbls-expr/src/value.rs:185` | non-UTF-8 string in message | X | exotic | G37 |
| `crates/tbls-expr/src/value.rs:206` | non-UTF-8 map key | X | exotic | G37 |
| `crates/tbls-expr/src/value.rs:225` | pointer inside container | X | exotic | G37 |
| `crates/tbls-expr/src/value.rs:246` | non-UTF-8 map key | X | exotic | G37 |
| `crates/tbls-expr/src/value.rs:461` | float to int conversion out of range | X | exotic | G37 |
| `crates/tbls-expr/src/checker.rs:71` | Err(Unsup(why.to_string())) | Z | - | G0 |
| `crates/tbls-expr/src/checker.rs:421` | regex_go::Checked::Unsupported(why) => return self.unsup(&why), | Z | - | G0 |
| `crates/tbls-expr/src/eval.rs:23` | Unsup(String), | Z | - | G0 |
| `crates/tbls-expr/src/eval.rs:32` | Err(Fault::Unsup(why.to_string())) | Z | - | G0 |
| `crates/tbls-expr/src/lib.rs:74` | Err(parser::Unsup(u)) => return Outcome::Unsupported(u), | Z | - | G0 |
| `crates/tbls-expr/src/lib.rs:80` | Err(parser::Unsup(u)) => return Outcome::Unsupported(u), | Z | - | G0 |
| `crates/tbls-expr/src/lib.rs:86` | Err(parser::Unsup(u)) => return Outcome::Unsupported(u), | Z | - | G0 |
| `crates/tbls-expr/src/optimizer.rs:20` | Err(FoldErr::Unsup(u)) => { | Z | - | G0 |
| `crates/tbls-expr/src/optimizer.rs:27` | return Err(Unsup(u)); | Z | - | G0 |
| `crates/tbls-expr/src/optimizer.rs:147` | Unsup(String), | Z | - | G0 |
| `crates/tbls-expr/src/optimizer.rs:237` | Err(Fail::Unsup(u)) \| Err(Fail::Panic(u)) => { | Z | - | G0 |
| `crates/tbls-expr/src/optimizer.rs:238` | return Err(FoldErr::Unsup(u)); | Z | - | G0 |
| `crates/tbls-expr/src/regex_go.rs:689` | Err(E::Unsup(m)) => Err(Checked::Unsupported(m)), | Z | - | G0 |
| `crates/tbls-expr/src/value.rs:49` | Unsup(String), | Z | - | G0 |
| `crates/tbls-expr/src/value.rs:55` | Err(Fail::Unsup(why.to_string())) | Z | - | G0 |

### datasource-rs (23 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `datasource-rs/src/datasource.rs:189` | AnalyzeHTTPResource needs the network | F | common | G15 |
| `datasource-rs/src/datasource.rs:192` | AnalyzeGitHubContent needs the network | F | common | G15 |
| `datasource-rs/src/datasource.rs:264` | re-parsed URL changed scheme | I | never | G1 |
| `datasource-rs/src/datasource.rs:287` | snowflake DSN without a schema path: Go panics (index out of range) after connecting | R | Go panics/crashes/random | G17 |
| `datasource-rs/src/datasource.rs:327` | {op} {path}: {e} | E | exotic | G23 |
| `datasource-rs/src/datasource.rs:343` | {path} is not a regular file (Go's json.Decoder reads it incrementally) | E | exotic | G21 |
| `datasource-rs/src/datasource.rs:357` | AnalyzeJSON without json:// panics (index out of range) | R | Go panics/crashes/random | G19 |
| `datasource-rs/src/datasource.rs:401` | signal {sig} name | E | exotic | G20 |
| `datasource-rs/src/datasource.rs:410` | exit status | E | exotic | G20 |
| `datasource-rs/src/datasource.rs:481` | bigquery DSN without a dataset path: Go panics (index out of range) | R | Go panics/crashes/random | G17 |
| `datasource-rs/src/datasource.rs:499` | spanner DSN without instance/database path: Go panics (index out of range) | R | Go panics/crashes/random | G17 |
| `datasource-rs/src/datasource.rs:524` | strings.ToUpper of a non-ASCII key | E | exotic | G23 |
| `datasource-rs/src/datasource.rs:532` | more than one aws_* parameter: Go sets only the first one in random map order | R | exotic | G18 |
| `datasource-rs/src/datasource.rs:647` | strings.ToLower of a non-ASCII key | E | exotic | G23 |
| `datasource-rs/src/datasource.rs:671` | several colliding SQL Server keys: Go's error names one in random map order | R | exotic | G18 |
| `datasource-rs/src/datasource.rs:750` | strings.ToLower of a non-ASCII encrypt value | E | exotic | G23 |
| `datasource-rs/src/datasource.rs:781` | dsn.tls for mysql registers a crypto/tls config with the Go driver | T | plausible | G16 |
| `datasource-rs/src/dburl.rs:514` | dburl.Parse recursion | E | exotic | G23 |
| `datasource-rs/src/dburl.rs:1093` | %#v of a dburl.URL with userinfo prints a heap pointer | R | exotic | G22 |
| `datasource-rs/src/goquote.rs:44` | utf-8 decoding | E | exotic | G23 |
| `datasource-rs/src/goquote.rs:49` | strconv.Quote of non-ASCII rune U+{c:04X} | E | exotic | G23 |
| `datasource-rs/src/neturl.rs:138` | percent-decoding produced invalid UTF-8 (Go keeps raw bytes) | E | exotic | G23 |
| `datasource-rs/src/neturl.rs:415` | netip.ParseAddr error message for an invalid IP literal | E | exotic | G23 |
| `datasource-rs/src/error.rs:22` | Error::Unsupported(reason.into()) | Z | - | G0 |
| `datasource-rs/src/error.rs:35` | unsupported: {r} | Z | - | G0 |
| `datasource-rs/src/error.rs:46` | schema_rs::Error::Unsupported(r) => Error::Unsupported(r), | Z | - | G0 |

### drivers-clickhouse-rs (70 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `drivers-clickhouse-rs/src/bind.rs:35` | binding a query with quotes, comments or query parameters is not ported | I | never | G86 |
| `drivers-clickhouse-rs/src/clickhouse.rs:116` | clickhouse-go's HTTP protocol (ch+http://) is not ported | F | plausible | G82 |
| `drivers-clickhouse-rs/src/clickhouse.rs:128` | {:?} / database/sql driver {:?} is not clickhouse | M | exotic | G88 |
| `drivers-clickhouse-rs/src/clickhouse.rs:139` | connection lock poisoned | I | never | G1 |
| `drivers-clickhouse-rs/src/clickhouse.rs:412` | dependencies {} are not tables of the schema; Go reports one of them depending on its map order | R | plausible | G84 |
| `drivers-clickhouse-rs/src/clickhouse.rs:423` | table {} is referenced from several tables; Go orders them at random | R | plausible | G84 |
| `drivers-clickhouse-rs/src/column.rs:81` | unbalanced type {s:?} | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:93` | unbalanced type {s:?} | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:108` | cannot parse type {t:?} | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:129` | type {t:?} without argument | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:146` | type {t:?} | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:150` | type {t:?} | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:161` | type {t:?} | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:169` | type {t:?} | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:177` | type {t:?} | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:182` | type {t:?} | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:185` | column type {t:?} is not ported | S | plausible | G85 |
| `drivers-clickhouse-rs/src/column.rs:196` | LowCardinality: invalid key serialization version value | M | exotic | G88 |
| `drivers-clickhouse-rs/src/column.rs:228` | short UUID | M | exotic | G88 |
| `drivers-clickhouse-rs/src/column.rs:236` | block too big | M | exotic | G88 |
| `drivers-clickhouse-rs/src/column.rs:276` | LowCardinality: invalid index serialization version value | M | exotic | G88 |
| `drivers-clickhouse-rs/src/column.rs:282` | LowCardinality: additional keys bit is missing | M | exotic | G88 |
| `drivers-clickhouse-rs/src/column.rs:287` | LowCardinality: dictionary too big | M | exotic | G88 |
| `drivers-clickhouse-rs/src/column.rs:294` | LowCardinality: too many keys | M | exotic | G88 |
| `drivers-clickhouse-rs/src/column.rs:298` | block too big | M | exotic | G88 |
| `drivers-clickhouse-rs/src/column.rs:332` | array offset too big | M | exotic | G88 |
| `drivers-clickhouse-rs/src/column.rs:334` | invalid array offsets | M | exotic | G88 |
| `drivers-clickhouse-rs/src/dsn.rs:36` | clickhouse DSN {dsn:?}: {e} | O | common | G83 |
| `drivers-clickhouse-rs/src/dsn.rs:41` | clickhouse-go DSN parameters are not ported (settings, secure, compress, ...) | O | common | G83 |
| `drivers-clickhouse-rs/src/dsn.rs:46` | a fragment in a clickhouse DSN | O | common | G83 |
| `drivers-clickhouse-rs/src/dsn.rs:49` | several clickhouse hosts | O | common | G83 |
| `drivers-clickhouse-rs/src/dsn.rs:75` | a clickhouse address without a port | O | common | G83 |
| `drivers-clickhouse-rs/src/native.rs:179` | empty exception | N | plausible | G87 |
| `drivers-clickhouse-rs/src/native.rs:190` | set read timeout: {e} | N | plausible | G87 |
| `drivers-clickhouse-rs/src/native.rs:194` | local address: {e} | N | plausible | G87 |
| `drivers-clickhouse-rs/src/native.rs:197` | clone stream: {e} | N | plausible | G87 |
| `drivers-clickhouse-rs/src/native.rs:228` | writing to the server: {e} | N | plausible | G87 |
| `drivers-clickhouse-rs/src/native.rs:269` | end of stream in the handshake | N | plausible | G87 |
| `drivers-clickhouse-rs/src/native.rs:278` | unsupported server revision | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:301` | exception answering the ping (Go races it with its health check): {e} | N | plausible | G87 |
| `drivers-clickhouse-rs/src/native.rs:406` | suspiciously big block | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:408` | block too big | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:415` | custom serialization for column {name}. not supported by clickhouse-go driver | S | plausible | G85 |
| `drivers-clickhouse-rs/src/native.rs:426` | column length differs from the block's rows | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:453` | unexpected packet {p} | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:471` | end of stream before the first block (io.EOF) | N | plausible | G87 |
| `drivers-clickhouse-rs/src/native.rs:503` | totals or extremes in a result | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:508` | server exception after the first block (Go's rows.Next drops a random number of rows): {e} | R | plausible | G84 |
| `drivers-clickhouse-rs/src/native.rs:547` | no column {idx} | I | never | G1 |
| `drivers-clickhouse-rs/src/native.rs:555` | short column | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:557` | column {name}: a value is not UTF-8 | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:560` | short column | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:563` | scanning {ty} column {name} into a string is not ported | S | plausible | G85 |
| `drivers-clickhouse-rs/src/native.rs:574` | short column | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:577` | column {name}: {n} is not a bool (sql/driver: couldn't convert) | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:582` | scanning {ty} column {name} into a bool is not ported | S | plausible | G85 |
| `drivers-clickhouse-rs/src/native.rs:593` | short column | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:597` | column {name}: a value is not UTF-8 | M | exotic | G88 |
| `drivers-clickhouse-rs/src/native.rs:602` | scanning {ty} column {name} into a []string is not ported | S | plausible | G85 |
| `drivers-clickhouse-rs/src/wire.rs:75` | reading from the server: {e} | N | plausible | G87 |
| `drivers-clickhouse-rs/src/wire.rs:91` | varint overflows a 64-bit integer | M | exotic | G88 |
| `drivers-clickhouse-rs/src/wire.rs:98` | varint overflows a 64-bit integer | M | exotic | G88 |
| `drivers-clickhouse-rs/src/wire.rs:104` | string too long | M | exotic | G88 |
| `drivers-clickhouse-rs/src/wire.rs:106` | string too long | M | exotic | G88 |
| `drivers-clickhouse-rs/src/wire.rs:110` | a string is not UTF-8 | M | exotic | G88 |
| `drivers-clickhouse-rs/src/wire.rs:118` | reading from the server: {e} | N | plausible | G87 |
| `drivers-clickhouse-rs/src/wire.rs:120` | reading from the server: unexpected EOF | N | plausible | G87 |
| `drivers-clickhouse-rs/src/wire.rs:127` | reading from the server: {e} | N | plausible | G87 |
| `drivers-clickhouse-rs/src/wire.rs:129` | reading from the server: unexpected EOF | N | plausible | G87 |
| `drivers-clickhouse-rs/src/wire.rs:138` | invalid bool {b} | M | exotic | G88 |
| `drivers-clickhouse-rs/src/clickhouse.rs:13` | Error::Unsupported(msg.into()) | Z | - | G0 |
| `drivers-clickhouse-rs/src/column.rs:55` | Error::Unsupported(msg.into()) | Z | - | G0 |
| `drivers-clickhouse-rs/src/dsn.rs:25` | Error::Unsupported(msg.into()) | Z | - | G0 |
| `drivers-clickhouse-rs/src/native.rs:66` | Error::Unsupported(msg.into()) | Z | - | G0 |
| `drivers-clickhouse-rs/src/native.rs:146` | gonet::Error::Unsupported(t) => unsupported(t), | Z | - | G0 |
| `drivers-clickhouse-rs/src/wire.rs:9` | Error::Unsupported(msg.into()) | Z | - | G0 |

### drivers-dynamo-rs (41 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `drivers-dynamo-rs/src/config.rs:179` | an empty region (Go falls back to AWS_REGION and the shared config) | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:184` | a region with unusual characters | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:188` | the environment variable {k} (not ported) | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:199` | the environment variable {k} (not ported) | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:212` | a named shared config profile (AWS_PROFILE) | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:226` | credentials not in the environment (shared files, SSO, web identity, ECS and IMDS are not ported) | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:238` | no AWS_ENDPOINT_URL: the default endpoint is https://dynamodb.<region>.amazonaws.com (TLS is not ported) | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:246` | an HTTP proxy from the environment (Go's net/http would use it) | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:260` | HOME is not set (Go asks the user database) | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:271` | a shared AWS config file that is not UTF-8 | M | exotic | G81 |
| `drivers-dynamo-rs/src/config.rs:326` | a shared config profile named like default in another case | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:334` | the shared config key {key:?} of the default profile (not ported) | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:341` | partial credentials in a shared file (Go errors) | F | common | G78 |
| `drivers-dynamo-rs/src/config.rs:359` | an unreadable AWS_CA_BUNDLE (Go fails) | F | common | G78 |
| `drivers-dynamo-rs/src/dynamo.rs:60` | encoding the {op} request: {e} | I | never | G1 |
| `drivers-dynamo-rs/src/dynamo.rs:63` | system clock before 1970 | I | never | G1 |
| `drivers-dynamo-rs/src/dynamo.rs:101` | DynamoDB {op} answered HTTP {} ({}); Go's error text holds the random request id | N | plausible | G79 |
| `drivers-dynamo-rs/src/dynamo.rs:110` | DynamoDB {op}: CRC32 mismatch | M | exotic | G80 |
| `drivers-dynamo-rs/src/dynamo.rs:115` | DynamoDB {op}: response is not a JSON object | M | exotic | G80 |
| `drivers-dynamo-rs/src/dynamo.rs:140` | DescribeTable without Table (Go dereferences nil) | M | exotic | G80 |
| `drivers-dynamo-rs/src/dynamo.rs:187` | DynamoDB response field {field} has an unexpected JSON type (the Go SDK fails to deserialize) | M | exotic | G80 |
| `drivers-dynamo-rs/src/dynamo.rs:204` | {field} missing (Go dereferences a nil pointer) | M | exotic | G80 |
| `drivers-dynamo-rs/src/http.rs:32` | https:// | F | common | G78 |
| `drivers-dynamo-rs/src/http.rs:44` | an endpoint URL with a path, query, user info or unusual host | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:56` | an endpoint port that is not a plain number | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:61` | an endpoint without a host | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:96` | HTTP request failed ({e}); Go retries and reports it with SDK-specific text | N | plausible | G79 |
| `drivers-dynamo-rs/src/http.rs:121` | the endpoint host resolves to no address | N | plausible | G79 |
| `drivers-dynamo-rs/src/http.rs:128` | a header with a line break | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:142` | truncated HTTP response | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:148` | an HTTP response line that is not UTF-8 | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:156` | malformed HTTP status line | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:159` | not an HTTP/1.x response | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:163` | malformed HTTP status code | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:172` | malformed HTTP header | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:188` | malformed chunk size | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:195` | HTTP response too large | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:201` | malformed chunk terminator | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:207` | malformed Content-Length | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:209` | HTTP response too large | M | exotic | G81 |
| `drivers-dynamo-rs/src/http.rs:218` | HTTP response too large | M | exotic | G81 |
| `drivers-dynamo-rs/src/config.rs:173` | Error::Unsupported(msg.into()) | Z | - | G0 |
| `drivers-dynamo-rs/src/dynamo.rs:39` | Error::Unsupported(msg.into()) | Z | - | G0 |
| `drivers-dynamo-rs/src/http.rs:24` | Error::Unsupported(msg.into()) | Z | - | G0 |

### drivers-mongodb-rs (68 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `drivers-mongodb-rs/src/bson.rs:81` | {what} is not valid UTF-8 | M | exotic | G77 |
| `drivers-mongodb-rs/src/bson.rs:85` | malformed BSON from the server: {what} | M | exotic | G77 |
| `drivers-mongodb-rs/src/bson.rs:276` | a NUL byte in a BSON key or regex | M | exotic | G77 |
| `drivers-mongodb-rs/src/bson.rs:287` | string too long for BSON | M | exotic | G77 |
| `drivers-mongodb-rs/src/bson.rs:311` | document too long for BSON | M | exotic | G77 |
| `drivers-mongodb-rs/src/bson.rs:349` | binary too long for BSON | M | exotic | G77 |
| `drivers-mongodb-rs/src/bson.rs:372` | code too long for BSON | M | exotic | G77 |
| `drivers-mongodb-rs/src/bson.rs:482` | code with scope in an index key document | M | exotic | G77 |
| `drivers-mongodb-rs/src/bson.rs:521` | Decimal128 formatting out of range | M | exotic | G77 |
| `drivers-mongodb-rs/src/mongodb.rs:44` | the server error echoes the command with its random session id: {e} | N | common | G75 |
| `drivers-mongodb-rs/src/mongodb.rs:74` | poisoned MongoDB connection | I | never | G1 |
| `drivers-mongodb-rs/src/mongodb.rs:139` | count reply without an integer n | M | exotic | G77 |
| `drivers-mongodb-rs/src/mongodb.rs:284` | a listCollections entry without a string name | M | exotic | G77 |
| `drivers-mongodb-rs/src/mongodb.rs:293` | a listCollections entry with a non-string type | M | exotic | G77 |
| `drivers-mongodb-rs/src/mongodb.rs:305` | a listCollections entry with an odd idIndex | M | exotic | G77 |
| `drivers-mongodb-rs/src/mongodb.rs:327` | an index specification whose {field} Go's BSON decoder would reject or treat specially | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:37` | SCRAM: {msg} | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:68` | SASLprep of a password that is not printable ASCII | O | plausible | G76 |
| `drivers-mongodb-rs/src/scram.rs:108` | server-first message is not UTF-8 | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:115` | malformed server-first message | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:120` | unexpected server-first attribute | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:125` | incomplete server-first message | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:128` | server nonce does not extend the client nonce | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:132` | bad salt encoding | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:135` | bad iteration count | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:137` | iteration count below the driver's minimum | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:158` | server-final message is not UTF-8 | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:161` | server-final message without a verifier | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:165` | bad server signature encoding | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:167` | server signature mismatch | M | exotic | G77 |
| `drivers-mongodb-rs/src/scram.rs:176` | HMAC key | I | never | G1 |
| `drivers-mongodb-rs/src/uri.rs:113` | an invalid URL escape in the connection string | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:130` | a connection string part that is not UTF-8 | M | exotic | G77 |
| `drivers-mongodb-rs/src/uri.rs:141` | mongodb+srv:// (DNS SRV/TXT lookups) | T | common | G73 |
| `drivers-mongodb-rs/src/uri.rs:169` | a user name without a password | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:184` | no host or several hosts (topology discovery) | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:222` | a non-ASCII connection string option key | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:230` | the connection string option {key:?} (only authSource, authMechanism and appName are ported) | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:243` | an empty authSource | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:250` | an auth mechanism other than SCRAM-SHA-1/256 | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:255` | an empty user name or password | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:273` | auth options without credentials | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:289` | an IPv6 host literal | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:295` | an unusual host | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:298` | a port that is not a plain number | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:302` | a port that is not a plain number | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:305` | a port out of range | O | plausible | G74 |
| `drivers-mongodb-rs/src/wire.rs:22` | network error talking to MongoDB ({e}); Go reports these with driver-specific topology text | O | plausible | G74 |
| `drivers-mongodb-rs/src/wire.rs:59` | no OS random source: {e} | I | never | G1 |
| `drivers-mongodb-rs/src/wire.rs:83` | the MongoDB host resolves to no address | N | common | G75 |
| `drivers-mongodb-rs/src/wire.rs:85` | the MongoDB host resolves to no address | N | common | G75 |
| `drivers-mongodb-rs/src/wire.rs:103` | ping failed ({e}); Go wraps it differently | N | common | G75 |
| `drivers-mongodb-rs/src/wire.rs:166` | handshake failed: {e} | N | common | G75 |
| `drivers-mongodb-rs/src/wire.rs:212` | conversationId | I | never | G1 |
| `drivers-mongodb-rs/src/wire.rs:221` | payload | I | never | G1 |
| `drivers-mongodb-rs/src/wire.rs:251` | command too large | M | exotic | G77 |
| `drivers-mongodb-rs/src/wire.rs:275` | unexpected MongoDB reply framing | M | exotic | G77 |
| `drivers-mongodb-rs/src/wire.rs:290` | unexpected OP_MSG flags | M | exotic | G77 |
| `drivers-mongodb-rs/src/wire.rs:296` | OP_MSG reply with document sequences | M | exotic | G77 |
| `drivers-mongodb-rs/src/wire.rs:302` | OP_MSG reply without a body section | M | exotic | G77 |
| `drivers-mongodb-rs/src/wire.rs:341` | cursor | I | never | G1 |
| `drivers-mongodb-rs/src/wire.rs:346` | cursor.id | I | never | G1 |
| `drivers-mongodb-rs/src/wire.rs:350` | cursor.ns | I | never | G1 |
| `drivers-mongodb-rs/src/wire.rs:359` | a cursor batch element | I | never | G1 |
| `drivers-mongodb-rs/src/wire.rs:366` | unexpected MongoDB reply: missing or odd {field} | M | exotic | G77 |
| `drivers-mongodb-rs/src/wire.rs:408` | a MongoDB server older than 3.6 | O | plausible | G74 |
| `drivers-mongodb-rs/src/wire.rs:415` | a replica set member that is not the primary (Go discovers the topology) | O | plausible | G74 |
| `drivers-mongodb-rs/src/wire.rs:420` | a server that is neither a primary, a standalone nor a mongos | O | plausible | G74 |
| `drivers-mongodb-rs/src/uri.rs:88` | Error::Unsupported(msg.into()) | Z | - | G0 |
| `drivers-mongodb-rs/src/wire.rs:353` | return Err(unsupported_reply(batch)); | Z | - | G0 |
| `drivers-mongodb-rs/src/wire.rs:467` | Error::Unsupported(m) => Error::Unsupported(m), | Z | - | G0 |
| `drivers-mongodb-rs/src/wire.rs:468` | Error::Go(m) => Error::Unsupported(m), | Z | - | G0 |

### drivers-mssql-rs (53 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `drivers-mssql-rs/src/dsn.rs:150` | sqlserver | M | exotic | G72 |
| `drivers-mssql-rs/src/dsn.rs:166` | URL path without a leading slash | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:182` | connection string keys that differ only in case (Go reports one at random) | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:201` | several duplicate keys (Go reports one at random) | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:215` | go-mssqldb connection parameter {name:?} | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:221` | go-mssqldb ADO / ODBC connection strings | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:229` | log | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:232` | timezone | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:238` | change password | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:243` | port | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:251` | packet size | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:255` | packet size | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:258` | packet size | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:293` | disableretry | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:303` | protocol | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:322` | hostnameincertificate | T | common | G64 |
| `drivers-mssql-rs/src/dsn.rs:330` | strict | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:359` | TLS with server certificate verification (TrustServerCertificate=false) | T | common | G64 |
| `drivers-mssql-rs/src/dsn.rs:364` | columnencryption | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:403` | authenticator | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:406` | integrated (NTLM) authentication for a DOMAIN\\user login | O | plausible | G66 |
| `drivers-mssql-rs/src/dsn.rs:411` | instance name without a port (SQL Server Browser lookup) | O | plausible | G66 |
| `drivers-mssql-rs/src/goscan.rs:35` | scan of missing column {i} | I | never | G1 |
| `drivers-mssql-rs/src/goscan.rs:67` | scan of {other:?} into a Go int | M | exotic | G72 |
| `drivers-mssql-rs/src/goscan.rs:78` | scan of {other:?} into a Go bool | M | exotic | G72 |
| `drivers-mssql-rs/src/goscan.rs:89` | scan of {other:?} into a Go sql.NullBool | M | exotic | G72 |
| `drivers-mssql-rs/src/goscan.rs:102` | scan of a {what} value into a Go string | M | exotic | G72 |
| `drivers-mssql-rs/src/goscan.rs:105` | NULL into a string | M | exotic | G72 |
| `drivers-mssql-rs/src/mssql.rs:69` | go-mssqldb driver {other:?} (Azure AD authentication) | F | plausible | G65 |
| `drivers-mssql-rs/src/mssql.rs:78` | azuresql:// (Azure AD authentication through go-mssqldb/azuread) | F | plausible | G65 |
| `drivers-mssql-rs/src/mssql.rs:87` | connection lock poisoned | I | never | G1 |
| `drivers-mssql-rs/src/mssql.rs:147` | ddl.ParseReferencedTables: {e} | I | never | G44 |
| `drivers-mssql-rs/src/mssql.rs:551` | regex: {e} | I | never | G1 |
| `drivers-mssql-rs/src/tds.rs:44` | unexpected TDS stream: {what} | M | exotic | G72 |
| `drivers-mssql-rs/src/tds.rs:48` | I/O error (Go prints a net.OpError): {e} | N | plausible | G70 |
| `drivers-mssql-rs/src/tds.rs:142` | packet read: {m} | M | exotic | G72 |
| `drivers-mssql-rs/src/tds.rs:317` | TDS column type 0x{other:02x} (text, ntext, image, sql_variant, ...) | S | plausible | G67 |
| `drivers-mssql-rs/src/tds.rs:347` | non-ASCII varchar (go-mssqldb decodes it with the collation's code page) | S | plausible | G67 |
| `drivers-mssql-rs/src/tds.rs:425` | encrypted column | S | plausible | G67 |
| `drivers-mssql-rs/src/tds.rs:543` | routing ENVCHANGE (redirected connection) | O | plausible | G68 |
| `drivers-mssql-rs/src/tds.rs:563` | RETURNVALUE token | S | plausible | G67 |
| `drivers-mssql-rs/src/tds.rs:564` | SSPI / FEDAUTHINFO token | F | plausible | G65 |
| `drivers-mssql-rs/src/tds.rs:659` | %!w(<nil>) | N | plausible | G70 |
| `drivers-mssql-rs/src/tds.rs:686` | parallel dials (multiSubnetFailover) failed differently: Go reports the last | R | exotic | G69 |
| `drivers-mssql-rs/src/tds.rs:777` | TLS with server certificate verification | T | common | G64 |
| `drivers-mssql-rs/src/tds.rs:798` | login response without LOGINACK | M | exotic | G72 |
| `drivers-mssql-rs/src/tds.rs:828` | TLS handshake with a packet size below 4096 (go-mssqldb fails nondeterministically) | T | common | G64 |
| `drivers-mssql-rs/src/tds.rs:836` | TLS: {e} | T | common | G64 |
| `drivers-mssql-rs/src/tds.rs:838` | TLS handshake (Go prints its own crypto/tls error): {e} | T | common | G64 |
| `drivers-mssql-rs/src/tds.rs:1088` | FEDAUTHREQUIRED in PRELOGIN | F | plausible | G65 |
| `drivers-mssql-rs/src/tds.rs:1121` | login strings outside the BMP (go-mssqldb writes rune counts) | E | exotic | G71 |
| `drivers-mssql-rs/src/tls.rs:28` | TLS setup: {e} | T | common | G64 |
| `drivers-mssql-rs/src/tls.rs:38` | TLS server name {host:?} | T | common | G64 |
| `drivers-mssql-rs/src/dsn.rs:60` | datasource_rs::goquote::go_quote(s).map_err(\|e\| Error::Unsupported(e.to_string())) | Z | - | G0 |
| `drivers-mssql-rs/src/dsn.rs:176` | let query = u.query().map_err(\|e\| Error::Unsupported(e.to_string()))?; | Z | - | G0 |
| `drivers-mssql-rs/src/dsn.rs:355` | return Err(unsupported_param(p)); | Z | - | G0 |
| `drivers-mssql-rs/src/tds.rs:633` | gonet::Error::Unsupported(t) => Error::Unsupported(t), | Z | - | G0 |

### drivers-mysql-rs (45 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `drivers-mysql-rs/src/auth.rs:56` | server public key is not a PUBLIC KEY PEM | O | plausible | G59 |
| `drivers-mysql-rs/src/auth.rs:60` | server public key PEM is not terminated | O | plausible | G59 |
| `drivers-mysql-rs/src/auth.rs:62` | server public key: {e} | O | plausible | G59 |
| `drivers-mysql-rs/src/auth.rs:72` | empty scramble for RSA password encryption | O | plausible | G59 |
| `drivers-mysql-rs/src/auth.rs:83` | RSA-OAEP encryption: {e} | O | plausible | G59 |
| `drivers-mysql-rs/src/dsn.rs:46` | go-sql-driver DSN without a slash: {dsn:?} | O | common | G58 |
| `drivers-mysql-rs/src/dsn.rs:74` | invalid go-sql-driver DSN address: {dsn:?} | O | common | G58 |
| `drivers-mysql-rs/src/dsn.rs:95` | database name with '%' (unescaped again by go-sql-driver): {dbname:?} | O | common | G58 |
| `drivers-mysql-rs/src/dsn.rs:115` | invalid parseTime value {value:?} | O | common | G58 |
| `drivers-mysql-rs/src/dsn.rs:123` | go-sql-driver DSN parameter {key:?} is not ported | O | common | G58 |
| `drivers-mysql-rs/src/dsn.rs:138` | go-sql-driver network {:?} is not ported | O | common | G58 |
| `drivers-mysql-rs/src/goscan.rs:20` | column name {name:?} needs strconv.Quote escaping | M | exotic | G63 |
| `drivers-mysql-rs/src/goscan.rs:55` | scan of missing column {i} | I | never | G1 |
| `drivers-mysql-rs/src/goscan.rs:85` | value is not valid UTF-8 | M | exotic | G63 |
| `drivers-mysql-rs/src/goscan.rs:88` | scan of a {what} into a Go string | M | exotic | G63 |
| `drivers-mysql-rs/src/goscan.rs:91` | NULL into a string | M | exotic | G63 |
| `drivers-mysql-rs/src/goversion.rs:31` | regex: {e} | I | never | G1 |
| `drivers-mysql-rs/src/goversion.rs:40` | go-version segment {s:?} of {v:?}: {e} | E | exotic | G61 |
| `drivers-mysql-rs/src/goversion.rs:99` | go-version pre-release comparison of {:?} and {:?} | E | exotic | G61 |
| `drivers-mysql-rs/src/mysql.rs:34` | regex: {e} | I | never | G1 |
| `drivers-mysql-rs/src/mysql.rs:67` | support flags lock poisoned | I | never | G1 |
| `drivers-mysql-rs/src/mysql.rs:127` | connection lock poisoned | I | never | G1 |
| `drivers-mysql-rs/src/mysql.rs:135` | support flags lock poisoned | I | never | G1 |
| `drivers-mysql-rs/src/mysql.rs:351` | constraint of table {table_name:?} not listed in information_schema.tables (Go panics) | R | Go panics/crashes/random | G60 |
| `drivers-mysql-rs/src/mysql.rs:418` | CHECK constraint of table {table_name:?} not listed in information_schema.tables (Go panics) | R | Go panics/crashes/random | G60 |
| `drivers-mysql-rs/src/mysql.rs:503` | ddl.ParseReferencedTables: {e} | I | never | G44 |
| `drivers-mysql-rs/src/proto.rs:123` | MySQL connection I/O error: {e} | N | plausible | G62 |
| `drivers-mysql-rs/src/proto.rs:127` | malformed MySQL packet | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:247` | MySQL error message is not valid UTF-8 | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:289` | address {:?} | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:342` | protocol version {proto} | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:351` | server does not speak protocol 4.1 | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:386` | MySQL auth plugin {other:?} is not ported | O | plausible | G59 |
| `drivers-mysql-rs/src/proto.rs:445` | old password authentication requested | O | plausible | G59 |
| `drivers-mysql-rs/src/proto.rs:501` | sha256_password: no PEM data | O | plausible | G59 |
| `drivers-mysql-rs/src/proto.rs:542` | MySQL packet out of sequence | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:547` | empty MySQL packet | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:602` | multiple result sets | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:607` | LOCAL INFILE request | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:627` | column name is not valid UTF-8 | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:680` | multiple result sets | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:718` | integer column parse | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:737` | integer column parse | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:827` | unknown field type {t} | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:915` | long data parameter | M | exotic | G63 |
| `drivers-mysql-rs/src/proto.rs:286` | address {:?} | Z | - | G0 |

### drivers-postgres-rs (81 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `drivers-postgres-rs/src/postgres.rs:24` | regex: {e} | I | never | G1 |
| `drivers-postgres-rs/src/postgres.rs:222` | database/sql driver {:?} is not lib/pq | I | never | G54 |
| `drivers-postgres-rs/src/postgres.rs:231` | {other:?} is not a postgres driver | I | never | G54 |
| `drivers-postgres-rs/src/postgres.rs:248` | connection lock poisoned | I | never | G1 |
| `drivers-postgres-rs/src/postgres.rs:495` | ddl.ParseReferencedTables: {e} | I | never | G44 |
| `drivers-postgres-rs/src/pq/array.rs:159` | pq: array dimension of length 0 (Go panics) | R | Go panics/crashes/random | G55 |
| `drivers-postgres-rs/src/pq/array.rs:171` | array element is not UTF-8 | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/config.rs:221` | environment variable ${k} is not UTF-8 | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/config.rs:277` | lib/pq service files are not ported | O | plausible | G49 |
| `drivers-postgres-rs/src/pq/config.rs:280` | lib/pq hostaddr is not ported | O | plausible | G49 |
| `drivers-postgres-rs/src/pq/config.rs:283` | lib/pq multiple hosts are not ported | O | plausible | G49 |
| `drivers-postgres-rs/src/pq/config.rs:328` | sslnegotiation=direct needs TLS (not ported) | T | common | G48 |
| `drivers-postgres-rs/src/pq/config.rs:342` | PostgreSQL protocol 3.2 is not ported | O | plausible | G49 |
| `drivers-postgres-rs/src/pq/config.rs:345` | target_session_attrs is not ported | O | plausible | G49 |
| `drivers-postgres-rs/src/pq/config.rs:348` | binary_parameters is not ported | O | plausible | G49 |
| `drivers-postgres-rs/src/pq/config.rs:351` | empty run-time parameter name | O | plausible | G49 |
| `drivers-postgres-rs/src/pq/config.rs:363` | uid of the process: {e} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/config.rs:366` | /etc/passwd: {e} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/config.rs:373` | uid {uid} is not in /etc/passwd | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:103` | FATAL server error (database/sql retries): {} | N | exotic | G52 |
| `drivers-postgres-rs/src/pq/conn.rs:112` | postgres connection I/O: {e} | N | plausible | G53 |
| `drivers-postgres-rs/src/pq/conn.rs:204` | home directory from os/user.Current is not ported | O | plausible | G51 |
| `drivers-postgres-rs/src/pq/conn.rs:226` | lib/pq prints a .pgpass permission warning (not ported) | O | plausible | G51 |
| `drivers-postgres-rs/src/pq/conn.rs:239` | .pgpass line longer than bufio.Scanner's limit | O | plausible | G51 |
| `drivers-postgres-rs/src/pq/conn.rs:243` | .pgpass is not UTF-8 | O | plausible | G51 |
| `drivers-postgres-rs/src/pq/conn.rs:289` | abstract UNIX sockets are not ported | N | plausible | G53 |
| `drivers-postgres-rs/src/pq/conn.rs:295` | dial unix {address}: {e} | N | plausible | G53 |
| `drivers-postgres-rs/src/pq/conn.rs:310` | NUL in a protocol string | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:318` | message too long | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:330` | short message | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:337` | short message | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:341` | short message | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:345` | unterminated string in message | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:352` | protocol text is not UTF-8 | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:357` | bad RowDescription | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:373` | bad DataRow | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:383` | bad DataRow | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:386` | short DataRow | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:406` | Ping failed: database/sql retries (driver.ErrBadConn) | N | exotic | G52 |
| `drivers-postgres-rs/src/pq/conn.rs:455` | TLS certificate settings need TLS (not ported) | T | common | G48 |
| `drivers-postgres-rs/src/pq/conn.rs:463` | ~/.postgresql/root.crt needs TLS (not ported) | T | common | G48 |
| `drivers-postgres-rs/src/pq/conn.rs:471` | client certificate needs TLS (not ported) | T | common | G48 |
| `drivers-postgres-rs/src/pq/conn.rs:473` | stat {cert}: {e} | T | common | G48 |
| `drivers-postgres-rs/src/pq/conn.rs:484` | the server accepts SSL: TLS is not ported (pure-Rust TLS not wired) | T | common | G48 |
| `drivers-postgres-rs/src/pq/conn.rs:502` | bad message length | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:561` | startup too long | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:580` | NegotiateProtocolVersion during startup is not ported | O | plausible | G49 |
| `drivers-postgres-rs/src/pq/conn.rs:585` | pq: unknown response for startup: {t:?} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:606` | short MD5 salt | O | plausible | G50 |
| `drivers-postgres-rs/src/pq/conn.rs:618` | authentication request {code} is not ported | O | plausible | G50 |
| `drivers-postgres-rs/src/pq/conn.rs:631` | SCRAM with a password SASLprep changes (lib/pq skips SASLprep) | O | plausible | G50 |
| `drivers-postgres-rs/src/pq/conn.rs:635` | SCRAM-SHA-256 | O | plausible | G50 |
| `drivers-postgres-rs/src/pq/conn.rs:639` | SCRAM message | O | plausible | G50 |
| `drivers-postgres-rs/src/pq/conn.rs:646` | unexpected SCRAM response | O | plausible | G50 |
| `drivers-postgres-rs/src/pq/conn.rs:649` | pq: SCRAM-SHA-256 error: {e} | O | plausible | G50 |
| `drivers-postgres-rs/src/pq/conn.rs:654` | unexpected SCRAM final response | O | plausible | G50 |
| `drivers-postgres-rs/src/pq/conn.rs:657` | pq: SCRAM-SHA-256 error: {e} | O | plausible | G50 |
| `drivers-postgres-rs/src/pq/conn.rs:666` | pq: unexpected message {:?}; expected ReadyForQuery | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:696` | pq: unexpected message in simple query execution | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:720` | pq: unexpected DataRow in simple query execution | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:737` | pq: unknown response for simple query: {:?} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:766` | pq: unexpected DataRow after error | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:770` | multiple result sets are not ported | S | exotic | G56 |
| `drivers-postgres-rs/src/pq/conn.rs:772` | pq: unexpected message after execute: {:?} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:805` | pq: unexpected Parse response {:?} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:819` | bad ParameterDescription | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:835` | pq: unexpected Describe statement response {:?} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:844` | a result column lib/pq reads in binary format | S | exotic | G56 |
| `drivers-postgres-rs/src/pq/conn.rs:859` | too many parameters | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:862` | parameter too long | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:886` | pq: unexpected Bind response {:?} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/conn.rs:908` | pq: unexpected message during extended query execution: {:?} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/mod.rs:19` | go quote: {e} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/scan.rs:30` | DataRow width differs from RowDescription | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/scan.rs:60` | column {i} has a type lib/pq decodes (oid {}) | S | exotic | G56 |
| `drivers-postgres-rs/src/pq/scan.rs:69` | value is not UTF-8 | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/scan.rs:93` | uint64 scan of {s:?} | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/scan.rs:101` | bool scan of a non-bool column | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/scan.rs:105` | bool scan of NULL | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/scan.rs:112` | array scan of a decoded type | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/scan.rs:120` | array scan of a decoded type | M | exotic | G57 |
| `drivers-postgres-rs/src/pq/config.rs:684` | postgres | Z | - | G0 |
| `drivers-postgres-rs/src/pq/config.rs:719` | datasource_rs::Error::Unsupported(m) => unsupported(m), | Z | - | G0 |
| `drivers-postgres-rs/src/pq/conn.rs:304` | Err(gonet::Error::Unsupported(t)) => Err(unsupported(t)), | Z | - | G0 |
| `drivers-postgres-rs/src/pq/mod.rs:23` | Error::Unsupported(reason.into()) | Z | - | G0 |

### drivers-sqlite-rs (17 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `drivers-sqlite-rs/src/goscan.rs:49` | invalid UTF-8 in a SQLite BLOB value | E | exotic | G47 |
| `drivers-sqlite-rs/src/goscan.rs:76` | column name {name:?} needs strconv.Quote escaping | E | exotic | G47 |
| `drivers-sqlite-rs/src/goscan.rs:115` | scan of missing column {i} | I | never | G1 |
| `drivers-sqlite-rs/src/goscan.rs:139` | scan of {other:?} into a Go int | E | exotic | G47 |
| `drivers-sqlite-rs/src/goscan.rs:150` | scan of the float {f} into a Go string (strconv.FormatFloat) | E | exotic | G47 |
| `drivers-sqlite-rs/src/goscan.rs:153` | NULL into a string | E | exotic | G47 |
| `drivers-sqlite-rs/src/sqlite.rs:37` | regex: {e} | I | never | G1 |
| `drivers-sqlite-rs/src/sqlite.rs:50` | shadow table list lock poisoned | I | never | G1 |
| `drivers-sqlite-rs/src/sqlite.rs:84` | go-sqlite3 DSN parameters are not ported: {dsn} | O | plausible | G45 |
| `drivers-sqlite-rs/src/sqlite.rs:89` | NUL in a SQLite DSN | O | plausible | G45 |
| `drivers-sqlite-rs/src/sqlite.rs:92` | SQLite URI DSNs are not ported: {dsn} | O | plausible | G45 |
| `drivers-sqlite-rs/src/sqlite.rs:103` | open {dsn}: not a regular file | E | plausible | G46 |
| `drivers-sqlite-rs/src/sqlite.rs:116` | open {dsn}: {e} | E | plausible | G46 |
| `drivers-sqlite-rs/src/sqlite.rs:118` | open {dsn}: {e} | E | plausible | G46 |
| `drivers-sqlite-rs/src/sqlite.rs:135` | shadow table list lock poisoned | I | never | G1 |
| `drivers-sqlite-rs/src/sqlite.rs:476` | ddl.ParseReferencedTables: {e} | I | never | G44 |
| `drivers-sqlite-rs/src/sqlite.rs:538` | SQLite name with a backtick or NUL spliced into a PRAGMA: {name:?} | E | exotic | G47 |
| `drivers-sqlite-rs/src/goscan.rs:37` | sqlite-catalog: {m} | Z | - | G0 |

### output-gviz-rs (26 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `output-gviz-rs/src/fonts.rs:88` | er.font {path}: sfnt.Parse error messages are not reproduced | E | exotic | G102 |
| `output-gviz-rs/src/fonts.rs:95` | er.font {path}: accepted by freetype's parser but not by fontdb | E | exotic | G102 |
| `output-gviz-rs/src/fonts.rs:411` | listFonts: cannot read {path} | E | exotic | G102 |
| `output-gviz-rs/src/fonts.rs:419` | listFonts: cannot read {path} | E | exotic | G102 |
| `output-gviz-rs/src/fonts.rs:462` | freetype: Go panics on this font (index out of range) | R | Go panics/crashes/random | G101 |
| `output-gviz-rs/src/fonts.rs:501` | kern version: {version} | E | exotic | G102 |
| `output-gviz-rs/src/fonts.rs:504` | kern nTables: 0 | E | exotic | G102 |
| `output-gviz-rs/src/fonts.rs:509` | kern coverage: 0x{coverage:04x} | E | exotic | G102 |
| `output-gviz-rs/src/fonts.rs:633` | {name} encoding | E | exotic | G102 |
| `output-gviz-rs/src/fonts.rs:647` | language: {language} | E | exotic | G102 |
| `output-gviz-rs/src/fonts.rs:670` | language: {language} | E | exotic | G102 |
| `output-gviz-rs/src/fonts.rs:681` | cmap format: {f} | E | exotic | G102 |
| `output-gviz-rs/src/gostd.rs:42` | {op} {path}: {e} | E | exotic | G104 |
| `output-gviz-rs/src/lib.rs:73` | go-graphviz format {:?} is not rendered by this port | E | exotic | G104 |
| `output-gviz-rs/src/lib.rs:80` | DOT that is not UTF-8 | E | exotic | G104 |
| `output-gviz-rs/src/lib.rs:113` | writing the image: {e} | E | exotic | G104 |
| `output-gviz-rs/src/lib.rs:209` | writing stdout: {e} | E | exotic | G104 |
| `output-gviz-rs/src/lib.rs:218` | image was not rendered | I | never | G1 |
| `output-gviz-rs/src/render.rs:47` | graphviz-pure: {e} | E | exotic | G103 |
| `output-gviz-rs/src/render.rs:217` | rasterizing the SVG: {e} | E | exotic | G103 |
| `output-gviz-rs/src/render.rs:244` | the drawing is too large to rasterize | E | exotic | G103 |
| `output-gviz-rs/src/render.rs:272` | encoding the PNG: {e} | E | exotic | G102 |
| `output-gviz-rs/src/render.rs:275` | encoding the PNG: {e} | E | exotic | G102 |
| `output-gviz-rs/src/render.rs:283` | a {w}x{h} JPEG is larger than the format allows | E | exotic | G103 |
| `output-gviz-rs/src/render.rs:298` | encoding the JPEG: {e} | E | exotic | G102 |
| `output-gviz-rs/src/textfit.rs:147` | rasterizing the SVG: {e} | E | exotic | G103 |
| `output-gviz-rs/src/lib.rs:191` | Err(e @ Error::Unsupported(_)) => return Err(e), | Z | - | G0 |

### output-md-rs (13 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `output-md-rs/src/doc.rs:75` | write {path}: {e} | E | exotic | G99 |
| `output-md-rs/src/doc.rs:155` | ER images ({}) need an ER image writer | I | never | G100 |
| `output-md-rs/src/doc.rs:181` | write {path}: {e} | E | exotic | G99 |
| `output-md-rs/src/gofs.rs:92` | {op} {path}: {e} | E | exotic | G99 |
| `output-md-rs/src/gofs.rs:130` | MkdirAll of a path with a NUL byte ({path:?}) | E | exotic | G99 |
| `output-md-rs/src/gofs.rs:180` | readdirent {path}: {e} | E | exotic | G99 |
| `output-md-rs/src/gofs.rs:184` | non-UTF-8 file name in {path} | E | exotic | G99 |
| `output-md-rs/src/gofs.rs:200` | RemoveAll {path}: {e} | E | exotic | G99 |
| `output-md-rs/src/md.rs:46` | write error: {e} | E | exotic | G99 |
| ~~`output-md-rs/src/md.rs:54`~~ | closed: user templates run on `crates/gotemplate` | F | plausible | G97 |
| `output-md-rs/src/md.rs:79` | adjustTable on a short row (Go panics) | R | Go panics/crashes/random | G98 |
| `output-md-rs/src/md.rs:294` | mermaid output is not UTF-8 | E | exotic | G99 |
| `output-md-rs/src/md.rs:645` | viewpoint without a schema (Go dereferences a nil *Schema and panics) | R | Go panics/crashes/random | G98 |
| `output-md-rs/src/doc.rs:38` | if let Err(Error::Unsupported(r)) = &body { | Z | - | G0 |
| `output-md-rs/src/doc.rs:39` | return Err(Error::Unsupported(r.clone())); | Z | - | G0 |

### output-rs (7 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `output-rs/src/dot.rs:264` | CollectTablesAndRelations returned no table | R | Go panics/crashes/random | G98 |
| `output-rs/src/dot.rs:294` | viewpoint without a schema (Go dereferences a nil *Schema and panics) | R | Go panics/crashes/random | G98 |
| `output-rs/src/exec.rs:24` | write error: {e} | E | exotic | G99 |
| `output-rs/src/exec.rs:28` | write error: {e} | E | exotic | G99 |
| `output-rs/src/exec.rs` | template error message for a template name holding '%' (IsPrint quoting now exact) | E | exotic | G99 |
| `output-rs/src/exec.rs:93` | er.distance is nil (Go dereferences a nil *int and panics) | R | Go panics/crashes/random | G98 |
| ~~`output-rs/src/exec.rs:102`~~ | closed: user templates run on `crates/gotemplate` | F | plausible | G97 |

### output-xlsx-rs (8 sites)

Closed 2026-12-11 (wave 9 package A3, ADR-028): sheet-name keys (Go's NFKC algorithm), Zip64,
the temporary-directory errors (Go texts) and the nil-file crash (ADR-024). Verifier pass
(2026-12-11): an errno without a Go text now gives the Rust text (both fail on the same call)
and a failed write of the copy fails the command (exit 1) instead of being ignored. Remaining:
a temporary-directory error message when its name is not UTF-8 (the bytes need `cmd-rs` to
carry a Go-bytes message, `Fail::GoBytes`).

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `output-xlsx-rs/src/excl.rs:229` | sheet name {name:?} holds a character whose NFKC/lowercase key differs between Go and Rust | E | exotic | G107 |
| `output-xlsx-rs/src/lib.rs:302` | xlsx: Go fails to {what} in {}: {e} | E | exotic | G107 |
| `output-xlsx-rs/src/lib.rs:318` | create excl's directory | E | exotic | G107 |
| `output-xlsx-rs/src/lib.rs:322` | xlsx: no free temporary name | E | exotic | G107 |
| `output-xlsx-rs/src/lib.rs:339` | write the workbook copy | E | exotic | G107 |
| `output-xlsx-rs/src/lib.rs:342` | create the workbook copy | E | exotic | G107 |
| `output-xlsx-rs/src/lib.rs:345` | xlsx: no free temporary name | E | exotic | G107 |
| `output-xlsx-rs/src/zip.rs:49` | xlsx archive needs Zip64 records | E | exotic | G107 |

### output-yaml-rs (12 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `output-yaml-rs/src/goyaml/ast.rs:91` | goccy/go-yaml dereferences a nil token here (Go panics) | R | Go panics/crashes/random | G105 |
| `output-yaml-rs/src/goyaml/ast.rs:97` | goccy/go-yaml calls strings.Repeat with a negative count (Go panics) | R | Go panics/crashes/random | G105 |
| `output-yaml-rs/src/goyaml/ast.rs:461` | goccy/go-yaml slices a line inside a rune | R | Go panics/crashes/random | G105 |
| `output-yaml-rs/src/goyaml/encoder.rs:153` | MarshalYAML output without a document body (Go dereferences nil) | R | Go panics/crashes/random | G105 |
| `output-yaml-rs/src/goyaml/parser.rs:140` | goccy/go-yaml parser dereferences a nil value here (Go panics) | R | Go panics/crashes/random | G105 |
| `output-yaml-rs/src/goyaml/parser.rs:763` | goccy/go-yaml re-parse nests deeper than this port recurses | E | exotic | G106 |
| `output-yaml-rs/src/goyaml/parser.rs:833` | goccy/go-yaml re-parse with a comment is not reproduced | E | exotic | G106 |
| `output-yaml-rs/src/goyaml/parser.rs:1641` | YAML | E | exotic | G106 |
| `output-yaml-rs/src/goyaml/parser.rs:1762` | goccy/go-yaml re-parse with a comment is not reproduced | E | exotic | G106 |
| `output-yaml-rs/src/goyaml/parser.rs:1771` | goccy/go-yaml re-parse with more document markers than this port recurses | E | exotic | G106 |
| `output-yaml-rs/src/goyaml/scanner.rs:200` | goccy/go-yaml scanner: {msg} | E | exotic | G106 |
| `output-yaml-rs/src/goyaml/token.rs:236` | goccy/go-yaml number detection for {value:?} is not reproduced (hex float at the overflow boundary) | E | exotic | G106 |
| `output-yaml-rs/src/goyaml/encoder.rs:158` | GoValue::Crash(why) => Err(Error::Unsupported(why.clone())), | Z | - | G0 |
| `output-yaml-rs/src/goyaml/parser.rs:1637` | return Err(panic_unsupported()); | Z | - | G0 |

### schema-rs (10 sites)

| Site | Reason | Cat | Likelihood | Group |
|---|---|---|---|---|
| `schema-rs/src/json/decode.rs:71` | JSON key {:?} given twice for field {} of {} | E | plausible | G109 |
| `schema-rs/src/json/decode.rs:106` | json: cannot unmarshal {} into Go value of type {} | E | plausible | G109 |
| `schema-rs/src/json/decode.rs:133` | json: cannot unmarshal number {n} into Go value of type int | E | plausible | G109 |
| `schema-rs/src/json/decode.rs:182` | null element in []*{ty} (Go keeps a nil pointer) | E | plausible | G109 |
| `schema-rs/src/json/mod.rs:14` | JSON nested deeper than this port reads | E | plausible | G109 |
| `schema-rs/src/json/mod.rs:16` | JSON syntax error (Go's *json.SyntaxError text is not reproduced) | E | plausible | G109 |
| `schema-rs/src/schema.rs:407` | CollectTablesAndRelations recursion deeper than {MAX_COLLECT_DEPTH} (Go overflows its stack on a negative dist | R | Go panics/crashes/random | G110 |
| `schema-rs/src/yaml.rs:12` | YAML output (goccy/go-yaml) is not ported byte-exact | I | never | G108 |
| `schema-rs/src/yaml.rs:19` | YAML output (goccy/go-yaml) is not ported byte-exact | I | never | G108 |
| `schema-rs/src/yaml.rs:26` | YAML input (goccy/go-yaml) is not ported | I | never | G108 |
| `schema-rs/src/error.rs:22` | <prefix>: %w | Z | - | G0 |
| `schema-rs/src/error.rs:43` | unsupported: {r} | Z | - | G0 |
| `schema-rs/src/json/mod.rs:41` | Err(e) => Err(syntax_unsupported(e)), | Z | - | G0 |
| `schema-rs/src/json/mod.rs:50` | Err(e) => Err(syntax_unsupported(e)), | Z | - | G0 |

## 10. Reproducing this audit

The enumeration and grouping scripts are in the session scratchpad
(`/tmp/claude-0/s/471792556918/scratchpad/audit/sites2.py`, `classify.py`, `report.py`); they may
be cleared. To redo the enumeration: walk `rust/*/src` and `rust/crates/*/src` (skip `rust/app`,
`target`, `vendor`, `tests`, `examples`, `src/bin`, and everything after a `#[cfg(test)] mod`),
and match `Unsupported(`, `Decline(`, `decline(`, `Unsup(` and the helpers named in section 1.
