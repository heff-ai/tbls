# Decline inventory: every remaining path from the Rust port back to the Go original

Date: 2026-12-11. Read-only inventory (no source file changed). Machine-readable list: [decline-inventory.json](decline-inventory.json) (one object per site: `crate, file, line, function, trigger, likelihood, class, closure`, plus `decision` for class A and the literal `decline_text`).

## 1. Provenance

- Classified tree: working tree at HEAD `d7c8db9b32a128295f362d4a992b2cddab076584`, copied at 2026-12-11T03:38 UTC (dirty then: `crates/godiag/src/redact.rs`, `crates/sqlite-catalog/src/{file,lib,schema}.rs`, `output-rs/{Cargo.toml,Cargo.lock,src/dot.rs,src/exec.rs,src/tmpl.rs}`, untracked `crates/awscore/probes/credproc_probe.py`). Line numbers refer to that copy; waves 9 and 10 are still editing (lines will drift).
- A first pass on HEAD `c667da1f82e64617d971d009960ff4b90a1a4d8f` (03:26 UTC, dirty: `crates/sqlite-catalog/src/{lib,resolve}.rs`, `tests/reference.rs`) was re-keyed onto the newer copy; section 8 lists what changed in between (29 sites gone, 44 new).
- Method: every `rust/*/src` and `rust/crates/*/src` file (no `target`, `vendor`, `tests`, `examples`, `src/bin`, `#[cfg(test)]` items) scanned for `Unsupported`, `Unsup(`, `Decline(`, `decline(` and every helper whose name contains unsupported/unsup/decline; enum definitions, `Display` arms, `is_unsupported()` checks and pure re-wrapping (`X::Unsupported(r) => Y::Unsupported(r)`) are excluded and counted at their origin; helpers with other names (`malformed`, `bad`, `corrupt`, `io_err`, `nil_panic`, ...) are one row each (the row says it is a helper). String-typed reasons that reach a decline (`cobra-rs` completion lookup, `cmd-rs::golog::init`, `gosys::oserror::path_error_any`, `create_temp`) and the front door were added by hand. Each row was classified by rules over its decline text plus about 150 per-site judgements (reachability checked for every X).
- Classes: **G** Go crash/runtime/nondeterminism/internal diagnostic only; **F** user-facing functionality not ported; **T** functionality works, exact Go text not reproduced; **P** macOS/Windows gap not in any running package; **A** handled by an approved decision (D1..D16) or by wave 9/10 work now; **X** unreachable.

## 2. How a command still reaches Go

| Site | Trigger | Class / closure |
|---|---|---|
| `app/src/main.rs:31` `original::run` | `RUST_ANYTHING_MODE=old`, or `units::dispatch` returning `None` (only with `RUST_ANYTHING_UNIT_CMD=original`) | X: rust-anything test switches; delete at lift |
| `app/src/units/cmd.rs:25` | `cmd_rs::golog::init()` fails: `DATABRICKS_LOG_LEVEL` set **and stdout a terminal** (zerolog ConsoleWriter), or an unreadable local zone. Fires for every command, not only `databricks://` | F uncommon: port ConsoleWriter output (P1) |
| `app/src/units/cmd.rs:76` | `Outcome::Run` for a command other than the six | X |
| `app/src/units/cmd.rs:87` | any `Fail::Decline` from `cmd_rs::commands` that is not a recorded D7 crash (godiag) | aggregation of every crate row below |
| `app/src/units/cmd.rs:91` | any `cobra_rs::Outcome::Decline` | aggregation |
| `app/src/original.rs` | the executor (`./tbls` or the installed original) | deleted at lift |

The clap pre-parser no longer falls back (rejected shapes such as `--format=json` are re-routed to cobra-rs). D7 crashes now travel as `Unsupported(godiag::crash::...)` and are answered by the front door (`panic:` line, exit 2), so they no longer reach Go once raised through godiag.

## 3. Counts

**1785 sites** in 35 crates (front door included).

| Class | common | uncommon | exotic | impossible-in-practice | total |
|---|---|---|---|---|---|
| G | 0 | 8 | 73 | 0 | 81 |
| F | 1 | 99 | 188 | 0 | 288 |
| T | 0 | 119 | 850 | 0 | 969 |
| P | 0 | 6 | 1 | 0 | 7 |
| A | 3 | 79 | 140 | 0 | 225 |
| X | 0 | 0 | 0 | 215 | 215 |
| all | 4 | 311 | 1252 | 215 | 1785 |

(3 aggregation rows of the front door have likelihood `-`.)

Class A by decision: D7 93, D4 31, D11 26, D8 22, D1 15, D3 15, D6 9, D10 9, app-lift 3, D2 1, D9 1.

T by kind: wire 467, parse 151, os 120, text 98, bytes 97, quote 36 (wire = malformed/hostile server or file data; parse = x509/asn1/json/url/time edge cases where Go's check differs; os = errno/I/O texts; bytes = non-UTF-8 in an error text; quote = `strconv.Quote`/`%q` Unicode tables; text = other wording).

### Per crate

| crate | G | F | T | P | A | X | total | package |
|---|---|---|---|---|---|---|---|---|
| app | 0 | 3 | 0 | 0 | 3 | 3 | 9 | P1 |
| cmd-rs | 0 | 13 | 4 | 0 | 1 | 3 | 21 | P1 |
| cobra-rs | 2 | 4 | 5 | 0 | 6 | 3 | 20 | P1 |
| config-rs | 0 | 11 | 4 | 0 | 5 | 7 | 27 | P1 |
| crates/awscore | 3 | 3 | 68 | 0 | 9 | 13 | 96 | P6 |
| crates/azidentity | 3 | 7 | 37 | 0 | 1 | 1 | 49 | P6 |
| crates/gcpauth | 2 | 21 | 32 | 0 | 1 | 4 | 60 | P6 |
| crates/goexec | 0 | 0 | 12 | 0 | 11 | 29 | 52 | P1 |
| crates/gohttp | 0 | 18 | 86 | 0 | 2 | 5 | 111 | P5 |
| crates/gojson | 0 | 0 | 2 | 0 | 0 | 0 | 2 | P2 |
| crates/gonet | 1 | 1 | 17 | 0 | 39 | 7 | 65 | P5 |
| crates/gosys | 0 | 0 | 9 | 0 | 0 | 0 | 9 | P1 |
| crates/gotemplate | 1 | 24 | 4 | 0 | 0 | 1 | 30 | P2 |
| crates/goyaml | 2 | 12 | 4 | 0 | 9 | 3 | 30 | P2 |
| crates/sqlite-catalog | 1 | 22 | 27 | 0 | 2 | 11 | 63 | P4 |
| crates/tbls-expr | 10 | 13 | 15 | 0 | 9 | 27 | 74 | P2 |
| datasource-github-rs | 4 | 4 | 11 | 0 | 3 | 1 | 23 | P12 |
| datasource-http-rs | 5 | 0 | 0 | 0 | 1 | 0 | 6 | P12 |
| datasource-rs | 2 | 4 | 5 | 0 | 8 | 5 | 24 | P12 |
| drivers-bq-rs | 1 | 3 | 14 | 0 | 12 | 3 | 33 | P12 |
| drivers-clickhouse-rs | 8 | 22 | 54 | 0 | 8 | 7 | 99 | P8 |
| drivers-databricks-rs | 8 | 22 | 106 | 0 | 26 | 17 | 179 | P11 |
| drivers-dynamo-rs | 0 | 0 | 0 | 0 | 2 | 1 | 3 | P9 |
| drivers-mongodb-rs | 11 | 11 | 99 | 3 | 4 | 12 | 140 | P9 |
| drivers-mssql-rs | 2 | 11 | 27 | 0 | 7 | 6 | 53 | P8 |
| drivers-mysql-rs | 3 | 3 | 42 | 1 | 7 | 11 | 67 | P7 |
| drivers-postgres-rs | 4 | 4 | 64 | 0 | 13 | 9 | 94 | P7 |
| drivers-snowflake-rs | 7 | 19 | 140 | 1 | 17 | 9 | 193 | P10 |
| drivers-spanner-rs | 1 | 2 | 29 | 0 | 1 | 3 | 36 | P12 |
| drivers-sqlite-rs | 0 | 8 | 22 | 2 | 9 | 6 | 47 | P4 |
| output-gviz-rs | 0 | 16 | 10 | 0 | 0 | 1 | 27 | P3 |
| output-md-rs | 0 | 0 | 9 | 0 | 2 | 1 | 12 | P3 |
| output-rs | 0 | 2 | 5 | 0 | 2 | 3 | 12 | P3 |
| output-xlsx-rs | 0 | 4 | 4 | 0 | 0 | 0 | 8 | P3 |
| schema-rs | 0 | 1 | 2 | 0 | 5 | 3 | 11 | P2 |
| **total** | 81 | 288 | 969 | 7 | 225 | 215 | 1785 | |

## 4. Open items real users hit (common/uncommon, classes G, F, T, P)

Ranked by reach. Everything else is exotic (hostile or malformed input, odd environments) or unreachable.

1. **go-gh config file** (`datasource-github-rs/src/auth.rs:216`, F, common): any `github://` run without `GITHUB_TOKEN`/`GH_TOKEN` on a machine where `gh` was ever set up (`hosts.yml` exists) declines before the `gh auth token` step that W10-D1b just ported. Port go-gh's `config.Read` (YAML, `GH_CONFIG_DIR`/XDG, per-host `oauth_token`, default host); no program runs. P12 (after wave 10 releases the auth module).
2. **`DATABRICKS_LOG_LEVEL` with stdout on a terminal** (`cmd-rs/src/golog.rs:22` -> front door `app/src/units/cmd.rs:25`, F, uncommon): declines **every** command, not only `databricks://`; plus info/debug/trace events of databricks-sql-go (`drivers-databricks-rs/src/lib.rs:138`). Port zerolog ConsoleWriter (P1) and the events (P11).
3. **User-configurable driver logging** (F, uncommon; ADR-019 keeps logging as a feature): ClickHouse `debug=true` (3 sites), Snowflake `tracing=info|debug|trace|warn` and easy logging (`clientConfigFile`, `SF_CLIENT_CONFIG_FILE`, default config file present: 4), MongoDB `MONGODB_LOG_*`/`MONGODB_LOG_PATH` (2), Spanner `GRPC_GO_LOG_SEVERITY_LEVEL=WARNING|INFO` (1), Azure `AZURE_SDK_GO_LOGGING=all` (1).
4. **SQLite file locked by another process** (`drivers-sqlite-rs/src/open.rs:860,892`, F) and **database changed while read** (`crates/sqlite-catalog/src/lib.rs:273`, G): an application writing to the database at the same time. Reproduce SQLite's lock protocol read-only (busy handler, `database is locked`) (P4).
5. **ClickHouse types and compression** (F, uncommon): column types not modelled (`column.rs`, 8 sites), scans into string/bool/uint32/[]string of other types (4), `compress=zstd` (ZSTD blocks) and brotli HTTP responses. Pure-Rust decoders exist (ruzstd, brotli-decompressor) (P8).
6. **SQL Server**: `fedauth=ActiveDirectoryInteractive/DeviceCode/AzCli/...` (`azuread.rs:346,352,358`) is inside the D1 approval but **not in wave 10's package list**; ADO/ODBC-style connection strings (`dsn.rs:335`), Always Encrypted (`columnencryption`), `text/ntext/image/sql_variant` result columns (`tds.rs:302`) (P8; the fedauth part with the D1 owners of `crates/azidentity`).
7. **Connection I/O and TLS error texts** (T, uncommon, 119 rows): a connection reset or timeout mid-session, a TLS verification failure whose x509 reason is not worded (`crates/gohttp/src/tls.rs:553,562`), SQL Server TLS handshake texts. Map every `io::Error` to Go's `*net.OpError`/`*PathError` text via gosys/gonet; closest faithful text where Go's depends on internals. Spread over P1, P3-P12.
8. **database/sql retries** (G, uncommon): PostgreSQL FATAL after connect / failed ping, MySQL bad idle or closed connection: Go retries on a fresh connection (bounded). Do the same bounded retry deterministically (P7).
9. **Cloud credentials** (F, uncommon): GCP workload identity federation from AWS (`gcpauth/src/external.rs:474`), non-RSA service-account keys, universe-domain impersonation; Azure PKCS#12 certificates, regional authorities, ADFS; AWS SDK 307/308 redirects (P6). BigQuery `*detect-project-id*` and API redirects, Spanner gRPC through `HTTPS_PROXY` (P12). Databricks DSN driver options, HTTP redirects, `skip_verify` profiles, ARM host resolution (P11).
10. **TLS 1.0/1.1 servers** (`crates/gohttp/src/tls.rs:841`, F, uncommon): rustls has no TLS < 1.2; old SQL Server / MySQL builds. Needs a decision (section 6).
11. **Non-ASCII DSN keys and values** (F, uncommon): Go's simple Unicode case mapping in dynamodb/sqlserver keys (`datasource-rs` 3), MongoDB option keys/read preference (3), Snowflake (3), go-pluralize (2). One shared `unicode.SimpleFold`/`ToUpper`/`ToLower` table crate (generated from Go) closes all of them.
12. **Platform** (P, 7 rows outside wave 9 B2's crate list): `drivers-sqlite-rs` open parameters/errors on macOS/Windows (2), MySQL unix sockets off Linux, Snowflake `tokenFilePath` off Unix, MongoDB unix sockets and handshake OS/arch names.

## 5. Class A: what waves 9 and 10 are closing, and the gaps

| Decision | Sites | Owner now | Note |
|---|---|---|---|
| D7 | 93 | wave 9 B1 | about a dozen already re-expressed as `godiag::crash` (no fallback once raised); 35 D7/D8 rows sit in crates B1 does not own (below) |
| D4 | 31 | wave 9 A2 | all in `crates/gonet` glibc/cgo path, switched off with netgo |
| D11 | 26 | wave 9 B2 | goexec Windows runner, gonet Windows/macOS dial and lookup, cobra-rs external, awscore long paths, postgres abstract sockets |
| D8 | 22 | wave 9 B1 | fixed order; 10 rows outside B1 crates |
| D1 | 15 | wave 10 W10-D1 | browser sign-in (Snowflake, Databricks U2M), keychain cache, databricks/az CLI, Google strategies, azidentity az/azd CLI, gh token residue |
| D3 | 15 | wave 9 A1 | SQLite done in part; other drivers per A1's "pass bytes" clause |
| D6 | 9 | wave 9 A2 | GODEBUG ignored |
| D10 | 9 | wave 9 A1 | journal files; 4 rows are `_journal_mode`/`_locking_mode` writes Go performs: confirm D10 covers them |
| app-lift | 3 | orchestrator | front-door aggregation and executor |
| D2 | 1 | wave 9 A1 (done in working tree) |  |
| D9 | 1 | wave 9 B1 |  |

Gaps inside approved decisions (no package owns them today):

- **D7/D8 rows in crates wave 9 B1 does not own**: crates/gcpauth D8 1, crates/tbls-expr D7 9, datasource-github-rs D7 2, datasource-http-rs D8 1, datasource-rs D7 3, datasource-rs D8 2, drivers-postgres-rs D7 6, drivers-postgres-rs D8 4, output-md-rs D7 2, schema-rs D7 5. Fold them into P2 (tbls-expr, schema-rs), P3 (output-md-rs), P7 (postgres), P6 (gcpauth), P12 (datasource-rs, -github-rs, -http-rs), using godiag::crash.
- **D1 scope not in wave 10's list**: SQL Server `fedauth` browser/device-code and az/azd CLI (`drivers-mssql-rs/src/azuread.rs:346,352`), GCP `external_account` executable credential source (`crates/gcpauth/src/external.rs:522`, requires `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1` as in Go).
- **D12**: no decline left for Kerberos/GSSAPI/SSPI (Go's errors are reproduced); the D12 audit is wave 10's W10-D12.

## 6. Decisions needed from the user

1. **TLS 1.0/1.1** (`crates/gohttp/src/tls.rs:841`): no maintained pure-Rust TLS 1.0/1.1 client exists (rustls refuses by design). Options: (a) implement TLS 1.0/1.1 records/PRF in gohttp over RustCrypto primitives (about 1.5k lines, security review); (b) deliberate deviation: print the Go-shaped handshake error (`tls: protocol version not supported`) and exit 1. Recommend (b) plus a documented ADR.
2. **Google-internal transports** (`GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS` DirectPath/ALTS, `EXPERIMENTAL_GOOGLE_API_USE_S2A`): only work inside Google Cloud with ALTS. Recommend: ignore the variable and use the public endpoint (what Go does when ALTS is unavailable), documented.
3. **Hostile-input texts (T-wire, 450+ rows)**: approve one rule for all drivers: malformed/hostile server or file data gets the Go driver's generic error for that layer (`malformed packet`, `pq: unexpected message`, `unexpected TDS stream`, `database disk image is malformed`, `http2: ...`) and the same exit code, proved by fuzz corpora instead of byte-exact texts. This is within the 2026-12-11 rule for T but worth stating once.

## 7. Closure plan: work packages (disjoint crate ownership)

Start after waves 9 and 10 have landed (they own several of these crates now). Each package: close every row of its crates in decline-inventory.json (G deterministic, F ported, T texts, P native, X -> an internal error variant that never execs Go), prove against `./tbls` per ADR-008, keep replay 545/545. Efforts are agent-days including the adversarial verifier.

| Package | Crates | G | F | T | P | A* | X | uncommon+ open | Effort | Main content |
|---|---|---|---|---|---|---|---|---|---|---|
| P1 Core CLI, config, process | app, cmd-rs, cobra-rs, config-rs, cmdutil-rs, crates/gosys, crates/goexec | 2 | 31 | 34 | 0 | 26 | 45 | 12 | M-L (4 agent-days) | bytes end to end instead of the U+10FF00 escape range (non-UTF-8 argv/env/DSN), zerolog ConsoleWriter, full errno tables, argc==0/cobra.test, front-door internal-error exit |
| P2 Expressions, templates, YAML, JSON schema | crates/tbls-expr, crates/gotemplate, crates/goyaml, crates/gojson, schema-rs | 13 | 50 | 27 | 0 | 23 | 34 | 1 | M (3) | gotemplate value model gaps (float32, complex, nil slices), expr fmt addresses -> fixed placeholders (G), goyaml hex floats/aliases/recursion depth, D7 residue (tbls-expr 9, schema-rs 5) |
| P3 Outputs | output-rs, output-md-rs, output-gviz-rs, output-xlsx-rs | 0 | 22 | 28 | 0 | 4 | 5 | 22 | M (3) | font tables (kern/cmap/encodings), graphviz-pure/resvg failures, xlsx Zip64/temp files, write-error texts, D7 residue (output-md 2) |
| P4 SQLite | crates/sqlite-catalog, drivers-sqlite-rs | 1 | 30 | 49 | 2 | 11 | 17 | 36 | L (5) | lock protocol, PRAGMAs/vtabs/WITHOUT ROWID PK, nesting limits, open params (vfs, WAL without locking, auto_vacuum), corrupt-file texts |
| P5 HTTP/TLS/DNS stack | crates/gohttp, crates/gonet | 1 | 19 | 103 | 0 | 41 | 12 | 17 | L (5) | x509 policy/name constraints, RSA-PSS, P-224, IDNA (idna crate), HTTPS proxy with h2, Trailer, 100-continue, http2/TLS texts; TLS<1.2 per decision |
| P6 Cloud credentials | crates/awscore, crates/azidentity, crates/gcpauth | 8 | 31 | 137 | 0 | 11 | 18 | 16 | L (5) | GCP AWS-sourced and X.509 external accounts, gdch, non-RSA keys, mTLS endpoints; Azure PKCS#12, ADFS, regional, MI sources; AWS login refresh, redirects; texts |
| P7 PostgreSQL + MySQL | drivers-postgres-rs, drivers-mysql-rs | 7 | 7 | 106 | 1 | 20 | 20 | 26 | M (3) | bounded database/sql retries, lib/pq binary/decoded types, go-version pre-release, wire texts, D7/D8 residue (postgres 10) |
| P8 SQL Server + ClickHouse | drivers-mssql-rs, drivers-clickhouse-rs | 10 | 33 | 81 | 0 | 15 | 13 | 40 | L (5) | ClickHouse types/scans/ZSTD/brotli/debug log/bind; SQL Server ADO/ODBC strings, ntext/sql_variant, Always Encrypted, fedauth browser/CLI (D1 extension) |
| P9 MongoDB + DynamoDB | drivers-mongodb-rs, drivers-dynamo-rs | 11 | 11 | 99 | 3 | 6 | 13 | 16 | M (3) | mongo-go-driver logging, deadline races (G), BSON/SCRAM/wire texts, unix sockets on macOS |
| P10 Snowflake | drivers-snowflake-rs | 7 | 19 | 140 | 1 | 17 | 9 | 18 | L (4) | easy logging, tracing, SPCS token, WIF role chaining/outbound token, chunk-retry concurrency (G), Arrow MAP/DECFLOAT, texts |
| P11 Databricks | drivers-databricks-rs | 8 | 22 | 106 | 0 | 26 | 17 | 11 | L (4-5) | DSN driver options, redirects, Arrow types, kernel backend, ARM host resolution, logging events, request-dump texts (G) |
| P12 BigQuery, Spanner, sources | drivers-bq-rs, drivers-spanner-rs, datasource-rs, datasource-http-rs, datasource-github-rs | 13 | 13 | 59 | 0 | 25 | 12 | 18 | M-L (4) | go-gh hosts.yml, GitHub App auth, rate-limit time.Local, Spanner gRPC proxy and log levels, BigQuery detect-project-id/redirects, D7/D8 residue (datasource-rs 5, github 2, http 1) |

A* = rows already owned by waves 9/10 in those crates; the package only re-checks them after those waves land (and takes the D7/D8 residue listed in section 5). Total about 48 agent-days; with 6 packages in parallel about 2 rounds. Order by user impact: P12 (gh config), P1 (Databricks log level, bytes), P4, P8, P11, P10, then the rest. Final step (orchestrator, `app lift`): delete `original.rs`, turn the three aggregation sites into an internal-error exit, rename every remaining `Unsupported` variant to `Internal`, and fail the build if any `Decline`/`Unsupported` constructor remains.

## 8. Drift

- Against [fallback-audit.md](fallback-audit.md) (2026-12-10, before waves 4-8): 764 sites in 20 crates then; 1785 rows in 35 crates now. The increase is new crates from waves 4-8 (gohttp, awscore, gcpauth, azidentity, goexec, gotemplate, goyaml, BigQuery, Spanner, Snowflake, Databricks, GitHub), which decline conservatively on edge cases; the front-door router fallback (`--flag=value`) and most of the old top items are closed.
- Between the two passes of this inventory (HEAD c667da1 03:26 UTC -> d7c8db9 03:38 UTC), 29 sites disappeared (DEBUG x7 -> D5 landed; 13 D7 sites re-expressed through `godiag::crash`; `lint.unrelatedTable` and missing-key map order -> D8; `credential_process` and `gh auth token` -> D1; 2 SQLite invalid-text sites) and 44 appeared (the same D7 sites in their new form, goexec Windows runner sites (D11), credential_process edge cases (W10-D1c residue, 6), a UTF-16 BLOB schema column (D3), SQLite file too large).

## 9. Appendix: rows by crate (all classes except exotic T, which are counted)

Format: `line function` class/likelihood: decline text -> closure. Full detail for every row, including the exotic T rows, is in the JSON.

### app

- `main.rs:31 main` X/impossible-in-practice: RUST_ANYTHING_MODE=old (or a unit switched to original) -> rust-anything test switch; delete the original fallback at app lift
- `original.rs:68 run` A(app-lift)/-: the fallback executor itself (execs ./tbls or the installed original) -> delete at app lift
- `units/cmd.rs:25 run` F/uncommon: cmd_rs::golog::init() failed (DATABRICKS_LOG_LEVEL on a terminal or unreadable local zone) -> see cmd-rs/src/golog.rs:22/27 rows; once golog::init cannot fail, make this an internal error
- `units/cmd.rs:35 run` F/exotic: a message holding U+10FF80..U+10FFFF -> escaped run: carry OS bytes (Vec<u8>/OsString) end to end instead of the U+10FF00 escape range; then this collision cannot happen
- `units/cmd.rs:46 run` F/exotic: a message that is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `units/cmd.rs:76 run` X/impossible-in-practice: Outcome::Run for a command other than the six -> cobra-rs returns Run only for doc/out/ls/lint/diff/coverage; internal error at lift
- `units/cmd.rs:87 run` A(app-lift)/-: aggregation: any Fail::Decline from cmd_rs::commands that is not a recorded D7 crash (every crate decline belo -> disappears when the declines it aggregates are closed; at lift replace with an internal-error exit (never exec Go)
- `units/cmd.rs:91 run` A(app-lift)/-: aggregation: cobra_rs::Outcome::Decline -> as above
- `units/mod.rs:18 sent_to_original` X/impossible-in-practice: RUST_ANYTHING_UNIT_CMD=original -> rust-anything disable switch; regenerated/removed at app lift

### cmd-rs

Exotic T rows: 4 (text 2, os 2).

- `commands.rs:22 when` F/exotic: --when that is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `commands.rs:38 escaped_guard` F/exotic: --{n} that is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `commands.rs:43 escaped_guard` F/exotic: argument {i} that is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `commands.rs:115 out_inner` A(D7)/exotic: return decline(godiag::crash::nil_dereference()); -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `commands.rs:137 out_inner` F/exotic: out -t config with a DSN or doc path that is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `commands.rs:167 out_inner` X/impossible-in-practice: format {other} not ported yet -> unreachable: OUT_FORMATS is checked first (Go text `unsupported format`); make it an internal error at lift
- `commands.rs:407 doc_inner` F/exotic: user templates in an escaped run -> escaped run: carry OS bytes (Vec<u8>/OsString) end to end instead of the U+10FF00 escape range; then this collision cannot happen
- `commands.rs:421 doc_inner` F/exotic: a schema holding U+10FF80..U+10FFFF in an escaped run -> escaped run: carry OS bytes (Vec<u8>/OsString) end to end instead of the U+10FF00 escape range; then this collision cannot happen
- `commands.rs:587 diff_inner` X/impossible-in-practice: more than two arguments -> unreachable if cobra-rs enforces diff Args (MaximumNArgs 2); verify and make internal error
- `commands.rs:594 diff_inner` F/exotic: diff with a DSN or doc path that is not UTF-8 (TBLS_DSN, TBLS_DOC_PATH) -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `golog.rs:22 init` F/uncommon: DATABRICKS_LOG_LEVEL with stdout on a terminal (zerolog ConsoleWriter) -> port zerolog ConsoleWriter output (colours, time format) for terminal stdout
- `golog.rs:27 init` F/exotic: DATABRICKS_LOG_LEVEL with a local time zone the port cannot read -> time.Local exactly as Go (TZ, /etc/localtime, embedded tzdata)
- `source.rs:170 analyze` X/impossible-in-practice: data source not ported yet -> unreachable: every Analysis variant is matched (Databricks taken earlier via Target::from_analysis); internal error at lift
- `source.rs:185 mssql_env_is_utf8` F/exotic: a SQL Server / Azure AD environment variable that is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `source.rs:224 analyze_escaped` F/exotic: dsn.tls with a DSN that is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `source.rs:227 analyze_escaped` F/exotic: a DSN that is not UTF-8 (only json:// paths are read as bytes) -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `source.rs:255 schema_from_escaped_doc_path` F/exotic: a doc path that reads as JSON text -> escaped run: carry OS bytes (Vec<u8>/OsString) end to end instead of the U+10FF00 escape range; then this collision cannot happen

### cobra-rs

Exotic T rows: 5 (os 5).

- `cli.rs:177 execute_words` G/exotic: no program name in argv -> argc==0: Go slices os.Args[1:] (panic) -> deterministic Rust: D7-style `panic:` line or treat as no args
- `cli.rs:180 execute_words` G/exotic: a binary named cobra.test ignores its arguments -> reproduce cobra's rule deterministically (program basename cobra.test => no args); trivial
- `cli.rs:185 execute_words` F/exotic: __complete with words that are not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `cli.rs:382 root_run` F/exotic: --when that is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `complete.rs:378 (external lookup)` F/exotic: PATH is not valid UTF-8 (completion of external tbls-<name>) -> carry PATH as bytes (as the external-subcommand path already does)
- `complete.rs:428 (external lookup)` A(D6)/exotic: GODEBUG execerrdot with a bisect pattern -> D6 (wave 9 A2): ignore GODEBUG
- `complete.rs:442 (external lookup)` A(D11)/uncommon: os/exec lookup is Linux's -> D11 (wave 9 B2): LookPath for macOS/Windows in completion
- `external.rs:299 prepare` A(D6)/uncommon: GODEBUG may change os/exec -> D6 (wave 9 A2): ignore GODEBUG (behave as unset)
- `external.rs:302 prepare` A(D11)/uncommon: Go's errno and signal texts on this platform are not reproduced -> D11 (wave 9 B2): native Windows/macOS exec + gosys texts
- `external.rs:313 prepare` A(D11)/uncommon: windows: running {b} (relative or not .exe/.com) is not reproduced -> D11 (wave 9 B2): native Windows/macOS exec + gosys texts
- `lib.rs:101 load` X/impossible-in-practice: a DSN or doc path that is not UTF-8 -> JsonOnlyLoader is used only by cobra-rs tests and the cobra-rs-probe bin; the front door passes cmd-rs' loader
- `lib.rs:112 load` X/impossible-in-practice: dsn.tls and dsn.headers -> JsonOnlyLoader is used only by cobra-rs tests and the cobra-rs-probe bin; the front door passes cmd-rs' loader
- `lib.rs:120 load` X/impossible-in-practice: only json:// data sources in cobra-rs' own loader -> JsonOnlyLoader is used only by cobra-rs tests and the cobra-rs-probe bin; the front door passes cmd-rs' loader
- `lib.rs:229 answer_os` A(D11)/exotic: arguments that are not UTF-8 off Unix -> D11: Windows argv is UTF-16; map unpaired surrogates as Go (WTF-8 -> Go bytes) natively
- `lib.rs:236 answer_os` F/exotic: an argument holds U+10FF80..U+10FFFF (the escape range) -> escaped run: carry OS bytes (Vec<u8>/OsString) end to end instead of the U+10FF00 escape range; then this collision cannot happen

### config-rs

Exotic T rows: 3 (quote 2, bytes 1).

- `config.rs:290 process_env_escaped` F/exotic: environment variable {key} holds U+10FF80..U+10FFFF -> escaped run: carry OS bytes (Vec<u8>/OsString) end to end instead of the U+10FF00 escape range; then this collision cannot happen
- `config.rs:300 process_env_escaped` F/exotic: environment variable {key} is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `config.rs:311 process_env` F/exotic: environment variable {key} is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `config.rs:533 load_config_file_with_env` F/exotic: escaped run: the config file holds U+10FF80..U+10FFFF -> escaped run: carry OS bytes (Vec<u8>/OsString) end to end instead of the U+10FF00 escape range; then this collision cannot happen
- `gopath.rs:48 read_file_at` T/uncommon: reading {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `gourl.rs:295 parse_host` F/exotic: IP-literal URL host (netip.ParseAddr) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `gourl.rs:305 parse_host` A(D6)/exotic: http(s) URL host with several colons (urlstrictcolons GODEBUG) -> D6 (wave 9 A2): ignore GODEBUG; behave as with GODEBUG unset
- `gourl.rs:455 to_go_string` X/impossible-in-practice: URL.String of an opaque URL -> unreachable: masked_dsn calls to_go_string only for a URL with user:password, which has an authority and is not opaque
- `gourl.rs:479 to_go_string` X/impossible-in-practice: URL.String of a URL without authority -> unreachable: masked_dsn calls to_go_string only for a URL with user:password, which has an authority and is not opaque
- `gourl.rs:494 to_go_string` F/exotic: URL.String result is not UTF-8 -> non-UTF-8 argv/env/DSN: carry the OS bytes through (config_rs::argbytes / OsString) as Go does
- `modify.rs:453 detect_cardinality` X/impossible-in-practice: internal: matchFullTokens regex failed to compile -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `pluralize.rs:341 client` X/impossible-in-practice: internal: pluralize rules failed to compile -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `pluralize.rs:359 go_to_lower` F/uncommon: lower-casing {c:?} (Go uses simple case mapping) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `pluralize.rs:379 go_to_upper` F/uncommon: upper-casing {c:?} (Go uses simple case mapping) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `pluralize.rs:405 restore_case` A(D7)/exotic: [:1] with length 0 -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `pluralize.rs:410 restore_case` F/exotic: go-pluralize slices a multi-byte character (token[:1]) -> carry bytes: reproduce Go's byte-level slicing (invalid UTF-8 result) instead of declining
- `pluralize.rs:437 interpolate` A(D7)/exotic: return Err(crate::Error::Unsupported(godiag::crash::index_out_of_range( -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `pluralize.rs:472 replace` A(D7)/exotic: go-pluralize would panic (word[index-1:index]) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `pluralize.rs:478 replace` F/exotic: go-pluralize slices a multi-byte character (word[index-1:index]) -> carry bytes: reproduce Go's byte-level slicing (invalid UTF-8 result) instead of declining
- `version.rs:30 re` X/impossible-in-practice: internal: version regex failed to compile -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `yaml/decode.rs:499 format_unmarshal` X/impossible-in-practice: internal: Format value -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `yaml/decode.rs:618 dict_unmarshal` X/impossible-in-practice: internal: Dict value -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `yaml/interpolate.rs:151 expand` A(D7)/exotic: [:{to}] -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `yaml/interpolate.rs:158 expand` F/exotic: ${VAR:offset:length} cutting a multi-byte character -> carry bytes: reproduce Go's byte-level slicing (invalid UTF-8 result) instead of declining

### crates/awscore

Exotic T rows: 64 (wire 28, parse 13, text 12, bytes 11).

- `awscfg.rs:548 path_error` T/uncommon: reading {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `awscfg.rs:579 open_ini` A(D7)/exotic: a shared config value that is a lone quote (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `awscfg.rs:724 set_from_ini_section` A(D8)/uncommon: a shared config section without a name (Go prints a map's values) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `client.rs:188 new` G/exotic: endpoint discovery enabled: Go runs DescribeEndpoints in a goroutine and applies the discovered endpoint to wh -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:503 attempt` G/exotic: a Date header Go cannot parse ({date}): Go logs a warning -> Go logs/request-dump diagnostics: print the error text without the dump (documented deviation) or port the dump deterministically
- `creds.rs:286 f` A(D7)/exotic: a null login token (Go dereferences nil) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `creds.rs:341 f` F/exotic: an expired login session token: the refresh (signin CreateOAuth2Token with a DPoP proof) is not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `endpointcreds.rs:109 new` X/impossible-in-practice: not a container credentials provider -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `endpointcreds.rs:241 attempt` T/uncommon: a container credentials body read error ({t}) -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `endpointcreds.rs:255 attempt` A(D7)/exotic: a null error document (Go dereferences nil) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `endpointcreds.rs:273 attempt` A(D7)/exotic: a null credentials document (Go dereferences nil) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `http.rs:107 send` F/uncommon: a 307/308 redirect (the SDK follows it) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `imds.rs:89 new` X/impossible-in-practice: not an IMDS provider -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `imds.rs:165 exchange` G/exotic: an IMDS response body slower than 2 s (Go's 5 s operation timeout may apply) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `imds.rs:226 body` T/uncommon: an IMDS body read error ({t}) -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `proto.rs:161 json_output` X/impossible-in-practice: unknown shape {shape_id} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sjson.rs:675 read_time` F/exotic: a {format} timestamp in a JSON response -> parse the other timestamp formats in JSON responses
- `sjson.rs:788 read_member_value` X/impossible-in-practice: unknown shape {} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sjson.rs:870 read_list` X/impossible-in-practice: a list shape without member -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `sjson.rs:922 read_map` X/impossible-in-practice: a map shape without value -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `sso.rs:138 load_cached_token` A(D8)/uncommon: several bad token fields (Go reports a random one) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `sso.rs:320 store_cached_token` T/uncommon: a failed write of the SSO token cache -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `sso.rs:332 store_cached_token` A(D11)/uncommon: os.Rename of a long path on windows (fixLongPath) -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `sso.rs:353 new` X/impossible-in-practice: not an SSO provider -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sso.rs:393 refresh` A(D11)/uncommon: os.Rename of a long path on windows (fixLongPath) -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `sso.rs:401 refresh` X/impossible-in-practice: the embedded schemas -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sso.rs:480 retrieve` X/impossible-in-practice: the embedded schemas -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sso.rs:510 retrieve` A(D7)/exotic: a GetRoleCredentials response without roleCredentials (Go dereferences nil) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sts.rs:111 call` X/impossible-in-practice: the embedded schemas -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sts.rs:125 call` X/impossible-in-practice: unknown shape {out_shape} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `xml.rs:422 read_member` X/impossible-in-practice: unknown shape {} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `xml.rs:441 read_member` X/impossible-in-practice: an XML {:?} member -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in

### crates/azidentity

Exotic T rows: 36 (wire 22, bytes 6, parse 5, text 2, quote 1).

- `cert.rs:23 parse_certificates` F/uncommon: PKCS#12 certificates (password given) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `cert.rs:38 parse_certificates` F/uncommon: PKCS#12 certificate data (no PEM blocks) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `cert.rs:171 client_assertion` X/impossible-in-practice: PS256 signing: {e} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `creds.rs:304 new_confidential` F/uncommon: AZURE_REGIONAL_AUTHORITY_NAME (regional authorities) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `creds.rs:426 get` A(D1)/uncommon: {name} runs an external program (ADR-020) -> D1/ADR-020: AzureCLI/AzureDeveloperCLI credentials in DefaultAzureCredential (wave 10 owns crates/azidentity; confirm it is in scope)
- `creds.rs:607 path_error` T/uncommon: {op} {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `mi.rs:106 get_token` G/exotic: an IMDS probe close to its 1 s timeout -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `mi.rs:111 get_token` G/exotic: a failed IMDS probe (Go's text depends on its 1 s deadline) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `msal.rs:293 new_authority` F/uncommon: ADFS / dSTS authorities -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `msal.rs:586 token_fields` F/exotic: expires_on in a date format -> parse expires_on in date format as MSAL
- `pipeline.rs:93 retry_after` F/exotic: {k}: {v} -> parse Retry-After HTTP dates as Go (http.ParseTime) and wait accordingly
- `pipeline.rs:104 retry_after` F/exotic: Retry-After as an HTTP date: {v} -> parse Retry-After HTTP dates as Go (http.ParseTime) and wait accordingly
- `pipeline.rs:179 send` G/exotic: an Azure AD request that took longer than 25 s -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it

### crates/gcpauth

Exotic T rows: 30 (wire 11, parse 7, text 5, bytes 5, quote 2).

- `apiimpersonate.rs:68 old_client` F/uncommon: GOOGLE_CLOUD_UNIVERSE_DOMAIN with impersonation (self-signed JWT base credentials) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `apiimpersonate.rs:183 token` F/exotic: a non-ASCII expireTime -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `authlib.rs:154 check_rab` F/exotic: GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED (Regional Access Boundary lookups) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `authlib.rs:311 file_credentials` F/exotic: gdch_service_account credentials (ES256 JWT, STS exchange with a custom CA) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `authlib.rs:582 token` X/impossible-in-practice: credentials: could not encode JWT: {e} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `authlib.rs:832 token` F/exotic: a non-ASCII expireTime -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `external.rs:474 handle_external_account` F/uncommon: external_account with an AWS credential source (SigV4-signed GetCallerIdentity) -> port AWS-sourced external_account (workload identity federation from AWS: IMDS/env creds + SigV4 GetCallerIdentity; awscore has SigV4)
- `external.rs:498 handle_external_account` A(D8)/uncommon: credential_source headers that differ only in case (Go map order) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs [crate outside wave 9 B1 ownership: needs a follow-up
- `external.rs:522 handle_external_account` F/exotic: external_account with an executable credential source (runs an external program) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `external.rs:538 handle_external_account` F/exotic: external_account with an X.509 certificate credential source (mTLS) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `gofs.rs:27 open` T/uncommon: open {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `gofs.rs:44 read_file` T/uncommon: read {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `keys.rs:157 parse_rsa_key` F/uncommon: a PKCS#8 key that is not RSA (e.g. EC) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `keys.rs:164 parse_rsa_key` F/uncommon: a private key that is not RSA PKCS#8/PKCS#1 -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `keys.rs:166 parse_rsa_key` F/exotic: a multi-prime RSA key -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:163 transport_preflight` G/exotic: GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB (old google.golang.org/api auth path) -> Go-library internal code-path toggle: ignore it and use the (identical-output) default path; document
- `lib.rs:168 transport_preflight` F/exotic: EXPERIMENTAL_GOOGLE_API_USE_S2A (S2A transport) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:181 transport_preflight` F/exotic: GOOGLE_API_USE_MTLS_ENDPOINT=always (mTLS endpoint) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:199 transport_preflight` F/exotic: a client certificate source (certificate_config.json / .secureConnect): Go would use mTLS -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:205 transport_preflight` F/exotic: GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS (DirectPath/ALTS) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:224 impersonation_preflight` G/exotic: GOOGLE_API_GO_EXPERIMENTAL_ENABLE_NEW_AUTH_LIB (new auth path for the impersonation client) -> Go-library internal code-path toggle: ignore it and use the default path; document
- `lib.rs:234 impersonation_preflight` F/exotic: GOOGLE_API_USE_CLIENT_CERTIFICATE=true for the impersonation client (mTLS) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:239 impersonation_preflight` F/exotic: EXPERIMENTAL_GOOGLE_API_USE_S2A (S2A transport) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `metadata.rs:204 get_with` X/impossible-in-practice: metadata transport -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `oauth2lib.rs:223 token` F/exotic: an id_token in a JWT-bearer token response (oauth2/jws.Decode) -> decode id_token (oauth2/jws.Decode) in JWT-bearer token responses
- `oauth2lib.rs:436 credentials_from_json_with_params` F/exotic: OAuth client (web/installed) credentials: Go uses a nil 3-legged auth handler -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `oauth2lib.rs:488 credentials_from_json_with_params` F/exotic: gdch_service_account credentials in golang.org/x/oauth2/google -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `oauth2lib.rs:495 credentials_from_json_with_params` F/exotic: {typ} credentials through golang.org/x/oauth2/google (tbls' impersonation path) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `token.rs:258 token` X/impossible-in-practice: token cache state -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `token.rs:264 token` X/impossible-in-practice: token cache state -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift

### crates/goexec

Exotic T rows: 10 (text 5, os 5).

- `lib.rs:186 run_capture_stdout` A(D11)/uncommon: external drivers are only run on Unix -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `lib.rs:224 run_inherit` A(D11)/uncommon: run_inherit is only implemented on Unix -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `lib.rs:365 command_path` A(D11)/uncommon: processes on this platform -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `lib.rs:447 run_spec` A(D11)/uncommon: processes on this platform -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `sys.rs:84 errno_text` T/uncommon: errno {} text -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `sys.rs:133 run` A(D11)/uncommon: Go's texts on this platform -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `sys.rs:135 run` X/impossible-in-practice: a bare command name -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:150 run` X/impossible-in-practice: dup: {e} -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:151 run` X/impossible-in-practice: dup: {e} -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:153 run` X/impossible-in-practice: file actions -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:159 run` X/impossible-in-practice: file actions -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:160 run` X/impossible-in-practice: spawn attr -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:161 run` X/impossible-in-practice: sigprocmask -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:169 run` X/impossible-in-practice: spawn attr -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:195 run` X/impossible-in-practice: waitpid -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:201 run` X/impossible-in-practice: wait status {status:#x} -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:210 run` T/uncommon: reading the driver's stdout: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `sys.rs:227 run_inherit` X/impossible-in-practice: a bare command name -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:234 run_inherit` X/impossible-in-practice: file actions -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:238 run_inherit` X/impossible-in-practice: file actions -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:240 run_inherit` X/impossible-in-practice: spawn attr -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:241 run_inherit` X/impossible-in-practice: sigprocmask -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:249 run_inherit` X/impossible-in-practice: spawn attr -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:268 run_inherit` X/impossible-in-practice: waitpid -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:279 run_inherit` X/impossible-in-practice: wait status {status:#x} -> posix_spawn setup/waitpid failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:344 run_spec` X/impossible-in-practice: a bare command name -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:352 run_spec` X/impossible-in-practice: dup: {e} -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:359 run_spec` X/impossible-in-practice: dup: {e} -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:371 run_spec` X/impossible-in-practice: file actions -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:381 run_spec` X/impossible-in-practice: file actions -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:382 run_spec` X/impossible-in-practice: spawn attr -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:383 run_spec` X/impossible-in-practice: sigprocmask -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:391 run_spec` X/impossible-in-practice: spawn attr -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:462 run_spec` X/impossible-in-practice: waitid -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:463 run_spec` X/impossible-in-practice: waitpid -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `sys.rs:472 run_spec` X/impossible-in-practice: wait status {status:#x} -> posix_spawn/waitpid setup failures with valid arguments (or a bare name LookPath already resolved): internal error at lift
- `win.rs:15 run_spec` A(D11)/uncommon: a non-UTF-8 path -> D11 (wave 9 B2): native Windows process runner in goexec (CreateProcess) as Go os/exec
- `win.rs:19 run_spec` A(D11)/uncommon: a non-UTF-8 argument -> D11 (wave 9 B2): native Windows process runner in goexec (CreateProcess) as Go os/exec
- `win.rs:29 run_spec` A(D11)/uncommon: a non-UTF-8 environment entry -> D11 (wave 9 B2): native Windows process runner in goexec (CreateProcess) as Go os/exec
- `win.rs:47 run_spec` A(D11)/uncommon: CreateProcess: {e} -> D11 (wave 9 B2): native Windows process runner in goexec (CreateProcess) as Go os/exec
- `win.rs:65 run_spec` A(D11)/uncommon: wait: {e} -> D11 (wave 9 B2): native Windows process runner in goexec (CreateProcess) as Go os/exec
- `win.rs:77 run_spec` A(D11)/uncommon: an exit status without a code -> D11 (wave 9 B2): native Windows process runner in goexec (CreateProcess) as Go os/exec

### crates/gohttp

Exotic T rows: 78 (wire 42, parse 22, text 6, bytes 5, quote 3).

- `gotime.rs:118 local_offset` F/exotic: time.Local from the embedded tzdata or an invalid TZ -> time.Local from TZ/zoneinfo exactly as Go (embedded tzdata fallback, invalid TZ => UTC)
- `http.rs:1306 read_response` F/exotic: Trailer header (fixTrailer) not ported -> port net/http Trailer handling (fixTrailer)
- `http.rs:1490 canonical_addr` F/uncommon: IDNA host name -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `http.rs:1819 dial_conn` F/exotic: an HTTPS proxy that negotiated HTTP/2 -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `http.rs:1838 dial_conn` F/exotic: proxy scheme {other} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `http.rs:1861 dial_conn` F/exotic: h2 negotiated through next_protos with HTTP/2 disabled -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `http.rs:1996 round_trip_deadline` A(D6)/exotic: GODEBUG=http2debug: x/net/http2's verbose logs are not reproduced -> D6 (wave 9 A2): ignore GODEBUG; behave as with GODEBUG unset
- `http.rs:2013 round_trip_deadline` F/exotic: Expect: 100-continue handling -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `http.rs:2174 pconn_round_trip` F/exotic: 101 Switching Protocols -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `http.rs:2227 socks_connect` X/impossible-in-practice: socks: proxy connection without addresses -> socket without addresses; internal error
- `http.rs:2414 h2_request` X/impossible-in-practice: http2: request with a {k} header -> the port builds its own requests and never sets connection-specific headers on h2
- `http.rs:2418 h2_request` F/exotic: http2: Request.Close -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `ocsp.rs:215 certificate_signature_algorithm` F/exotic: x509: RSA-PSS signature parameters (not ported) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `ocsp.rs:281 check_signature` F/exotic: x509: RSA-PSS verification (not ported) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `ocsp.rs:409 verify_ecdsa` F/exotic: x509: ECDSA curve this port has no verifier for (P-224) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `proxy.rs:333 canonical_addr` F/uncommon: IDNA host name (idna.Lookup.ToASCII) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `tls.rs:205 go_error_of` T/uncommon: i/o error without a Go text: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `tls.rs:219 net_op_error` X/impossible-in-practice: {op} error on a socket without addresses: {e} -> socket without local/peer address after connect; internal error
- `tls.rs:231 net_op_error` T/uncommon: {op} error: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `tls.rs:297 x509_key_pair` T/uncommon: tls: RSA public key in the certificate this port cannot read -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `tls.rs:334 load_x509_key_pair` T/uncommon: reading {p}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `tls.rs:501 parse_private_key` F/exotic: tls: private key this port cannot parse as Go does -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `tls.rs:553 verify_server_cert` T/uncommon: return Err(self.fail(unsupported(c.unverified.unwrap_or_default()))); -> x509 verification failures Go words differently (unverified chain reason): port the remaining x509.Verify error texts
- `tls.rs:562 verify_server_cert` T/uncommon: return Err(self.fail(unsupported(c.unverified.unwrap_or_default()))); -> x509 verification failures Go words differently (unverified chain reason): port the remaining x509.Verify error texts
- `tls.rs:808 build_rustls` A(D6)/exotic: GODEBUG=fips140 (FIPS 140-3 mode) is not reproduced -> D6 (wave 9 A2): ignore GODEBUG; behave as with GODEBUG unset
- `tls.rs:841 build_rustls` F/uncommon: TLS versions below 1.2 (rustls has none) -> TLS 1.0/1.1 client support (rustls has none): needs a pure-Rust TLS1.0/1.1 path or user decision; old SQL Server/MySQL servers
- `tls.rs:851 build_rustls` X/impossible-in-practice: rustls config: {e} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `tls.rs:1221 read` T/uncommon: rustls read: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `verify.rs:136 verify_chains` F/exotic: x509: certificate policy mappings/constraints in a candidate chain -> port x509 policy and name-constraint checking (crypto/x509 verify.go)
- `verify.rs:145 verify_chains` F/exotic: x509: name constraints in a candidate chain -> port x509 policy and name-constraint checking (crypto/x509 verify.go)
- `verify.rs:619 verify_hostname` F/exotic: VerifyHostname with an IPv6 zone -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `x509.rs:1254 path_error` T/uncommon: {op} {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `x509.rs:1320 load_on_disk_roots` X/impossible-in-practice: unreachable -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift

### crates/gojson

Exotic T rows: 2 (wire 2).


### crates/gonet

Exotic T rows: 11 (wire 9, text 1, bytes 1).

- `cgo.rs:33 cgo_lookup_ip` A(D4)/exotic: glibc's getaddrinfo off linux (lookup {name}) -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `cgo.rs:213 lookup_port` A(D4)/exotic: lookup of the named port {network}/{service} off linux -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `cgo.rs:248 cgo_lookup_port` A(D4)/exotic: lookup of the named port {network}/{service} off linux -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `darwin.rs:59 cgo_lookup_ip` X/impossible-in-practice: gai_strerror({code}) returned NULL -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `dial.rs:191 dial_single` A(D11)/uncommon: dial tcp {ra_text}: Go's dialer on this OS is not reproduced -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `dial.rs:218 dial_single` T/uncommon: dial tcp {ra_text}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `dial.rs:237 dial_udp` A(D11)/uncommon: dial udp {text}: Go's dialer on this OS is not reproduced -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `dial.rs:261 dial_udp` T/uncommon: dial udp {text}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `dial.rs:349 dial_parallel` X/impossible-in-practice: dial thread died -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `dial.rs:355 dial_parallel` X/impossible-in-practice: dial thread died -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `dial.rs:428 dial` X/impossible-in-practice: network {network} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `dial.rs:450 dial` F/exotic: dial to an empty host (local system) -> dial to an empty host = local system as Go (net.Dial ":port")
- `dial.rs:514 check_godebug` A(D6)/exotic: GODEBUG netdns debug output -> D6 (wave 9 A2): ignore GODEBUG netdns debug flags (behave as unset)
- `dns.rs:218 udp_round_trip` T/uncommon: DNS write: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `dns.rs:244 udp_round_trip` T/uncommon: DNS read: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `dns.rs:285 read_full` T/uncommon: DNS read: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `dns.rs:320 tcp_round_trip` T/uncommon: DNS write: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `dns.rs:531 try_one_name` X/impossible-in-practice: tryOneName without servers -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `dns.rs:623 go_lookup_ip` A(D6)/exotic: Go's own resolver on darwin (GODEBUG=netdns=go) is not reproduced -> D6 (wave 9 A2): ignore GODEBUG; behave as with GODEBUG unset
- `dns.rs:630 go_lookup_ip` A(D11)/uncommon: Go's resolver on this OS is not reproduced (lookup {name}, {:?}) -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `dns.rs:699 go_lookup_ip_linux` X/impossible-in-practice: DNS query thread died -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `dns.rs:778 lookup_ip_addr` X/impossible-in-practice: DNS lookup thread died -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `dns.rs:795 lookup` A(D11)/uncommon: DNS {qtype} lookup of {name} off linux is not reproduced -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `dns.rs:804 lookup` A(D6)/exotic: GODEBUG netdns debug output -> D6 (wave 9 A2): ignore GODEBUG netdns debug flags (behave as unset)
- `dns.rs:903 sort_by_priority_weight` G/exotic: more than 12 SRV records with equal priority and weight (pdqsort order) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `glibc/conf.rs:118 res_conf` A(D4)/exotic: resolv.conf: {e} -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/conf.rs:121 res_conf` A(D4)/exotic: resolv.conf is a directory -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/conf.rs:463 host_conf_multi` A(D4)/exotic: host.conf: {e} -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/conf.rs:474 host_conf_multi` A(D4)/exotic: {var} (trim domains) -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/conf.rs:551 hconf_line` A(D4)/exotic: host.conf trim -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/conf.rs:778 nsswitch` A(D4)/exotic: nsswitch.conf is a directory -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/conf.rs:809 nsswitch` A(D4)/exotic: nsswitch.conf: {e} -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/gai.rs:214 gaih_inet_host` A(D4)/exotic: nscd is running (its hosts cache answers getaddrinfo) -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/gai.rs:232 get_nss_addresses` A(D4)/exotic: an nsswitch.conf hosts line without sources -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/gai.rs:554 gaiconf` A(D4)/exotic: gai.conf: {e} -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/gai.rs:613 gaiconf` A(D4)/exotic: gai.conf prefix without /bits (glibc reads an uninitialized pointer) -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/gai.rs:654 gaiconf` A(D4)/exotic: gai.conf scopev4 without /bits -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/gai.rs:663 gaiconf` A(D4)/exotic: gai.conf scopev4 without /bits -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/gai.rs:1156 getservbyname_tcp` A(D4)/exotic: nsswitch.conf services merge -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/gai.rs:1168 files_service` A(D4)/exotic: /etc/services: {e} -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/modules.rs:62 local_addresses` A(D4)/exotic: netlink address dump failed (myhostname) -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/modules.rs:102 local_gateways` A(D4)/exotic: a route dump systemd would not read (myhostname _gateway) -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/modules.rs:139 hostname` A(D4)/exotic: myhostname with an unset host name (systemd's fallback name) -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/modules.rs:161 myhostname` A(D4)/exotic: myhostname _outbound (interface-bound sockets) -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/modules.rs:346 mdns` A(D4)/exotic: not an mdns module -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/nss.rs:139 files_hosts` A(D4)/exotic: /etc/hosts: {e} -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/nss.rs:235 next` A(D4)/exotic: DNS record name past the message -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/nss.rs:293 getanswer_slice` A(D4)/exotic: CNAME target past the message -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/nss.rs:346 getanswer_r` A(D4)/exotic: CNAME target past the message -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/nss.rs:560 check_module` A(D4)/exotic: NSS module {} (a shared library glibc would load) -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/res.rs:896 res_query` A(D4)/exotic: resolv.conf no-aaaa with an AAAA query -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/res.rs:1191 queries_match` A(D4)/exotic: DNS response question past its end -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `glibc/res.rs:1196 queries_match` A(D4)/exotic: DNS response question past its end -> D4/ADR-021 (wave 9 A2): netgo; the glibc/cgo resolver path is switched off on Linux, so this decline goes away
- `lib.rs:120 check_platform` A(D11)/uncommon: Go's net package on this OS is not reproduced -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)

### crates/gosys

Exotic T rows: 4 (bytes 3, os 1).

- `filepath.rs:557 getwd` T/uncommon: stat .: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `filepath.rs:574 getwd` T/uncommon: getwd: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `filepath.rs:593 abs` T/uncommon: filepath.Abs of a path with a NUL -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `filepath.rs:599 abs` T/uncommon: filepath.Abs({path}): verbatim path -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `filepath.rs:604 abs` T/uncommon: filepath.Abs({path}): {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code

### crates/gotemplate

Exotic T rows: 4 (parse 2, wire 1, bytes 1).

- `exec.rs:119 execute` F/exotic: break/continue outside range at run time -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `exec.rs:371 walk_range_inner` F/exotic: range over a func value of type {} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `exec.rs:405 walk_template` F/exotic: template invocations nested too deep -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `exec.rs:509 ideal_constant` F/exotic: complex constant -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `exec.rs:724 eval_field` F/exotic: zero value of a struct map element -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `exec.rs:991 eval_arg` F/exotic: complex argument -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `exec.rs:998 eval_arg` F/exotic: float32 argument -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `fmt.rs:786 fmt_flt` F/exotic: float32 formatting -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `fmt.rs:840 fmt_pointer` G/exotic: printing the address of a {} -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `fmt.rs:888 handle_methods` X/impossible-in-practice: {name} method panicked: {e} -> a ported tbls template method panicking is a Rust bug; internal error at lift
- `fmt.rs:1053 print_value` F/exotic: byte slice formatting -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `fmt.rs:1058 print_value` F/exotic: %#v of an empty slice whose nil-ness is not known -> track nil-ness of empty slices in the template value model
- `funcs.rs:127 is_nil` F/exotic: comparing with nil an empty slice whose nil-ness is not known -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `funcs.rs:173 go_equal` F/exotic: comparing interfaces holding uncomparable values -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `funcs.rs:189 go_equal` F/exotic: comparing values of type {} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `funcs.rs:366 prepare_arg` F/exotic: zero value of {} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `funcs.rs:438 index` F/exotic: zero value of {} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `funcs.rs:505 slice` F/exotic: slice beyond the length of a slice with unknown capacity -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `funcs.rs:534 slice` F/exotic: slicing a string inside a UTF-8 sequence -> carry bytes: reproduce Go's byte-level slicing (invalid UTF-8 result) instead of declining
- `funcs.rs:551 slice` F/exotic: reslicing a slice beyond its known backing array -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `funcs.rs:679 call_builtin` F/exotic: builtin {name} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `parse.rs:235 item_list` F/exotic: template nesting too deep -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `parse.rs:682 term` F/exotic: parenthesized pipelines nested too deep -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `parse.rs:735 new_number` F/exotic: complex constant {text} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `parse.rs:740 new_number` F/exotic: imaginary constant {text} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `strconv.rs:130 parse_float` F/exotic: hexadecimal float {s:?} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls

### crates/goyaml

Exotic T rows: 4 (bytes 1, wire 1, text 1, parse 1).

- `ast.rs:98 nil_deref` A(D7)/exotic: Error::Unsupported(godiag::crash::nil_dereference()) -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `ast.rs:104 spaces` A(D7)/exotic: strings: negative Repeat count -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `ast.rs:468 block_style_string` F/exotic: goccy/go-yaml slices a line inside a rune -> carry bytes: reproduce Go's byte-level slicing (invalid UTF-8 result) instead of declining
- `decode.rs:257 sprint` F/exotic: fmt.Sprint of a YAML timestamp with a zone offset (depends on time.Local) -> time.Local from TZ/zoneinfo exactly as Go (embedded tzdata fallback, invalid TZ => UTC)
- `decode.rs:470 nil_panic` A(D7)/exotic: unsup(godiag::crash::nil_dereference()) -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `decode.rs:756 step_in` F/exotic: goccy/go-yaml decoding nests deeper than this port recurses -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `decode.rs:812 node_to_value_inner` F/exotic: integer token with a float value -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `decode.rs:953 tag_to_value` F/exotic: strconv.ParseFloat of a hex float -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `decode.rs:1187 decode_value_inner` F/exotic: strconv.ParseFloat of a hex float -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `decode.rs:1248 cast_anchor_value` F/exotic: an alias makes a pointer to an anchored value (aliasing) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `decode.rs:1338 key_to_value_node_map_inner` A(D8)/uncommon: duplicate keys from a merge key (Go reports one in random map order) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `decode.rs:1393 decode_struct_inner` X/impossible-in-practice: internal: struct value expected -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `decode.rs:1540 decode_map_inner` X/impossible-in-practice: internal: string map key expected -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `decode.rs:1575 unreachable_custom` X/impossible-in-practice: internal: custom type reached the generic decoder -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `decode.rs:1585 typed_to_any` F/exotic: an alias to an anchored {} value used as interface{{}} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `encoder.rs:156 encode_value` A(D7)/exotic: MarshalYAML output without a document body (Go dereferences nil) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `format.rs:92 format_node_with_resolved_alias` G/exotic: token chain loops -> Go loops on a cyclic token chain; deterministic Rust: bounded walk with a graceful error
- `format.rs:109 format_node_with_resolved_alias` G/exotic: token chain loops -> Go loops on a cyclic token chain; deterministic Rust: bounded walk with a graceful error
- `format.rs:180 add_indent_space` A(D7)/exotic: strings: negative Repeat count -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `format.rs:211 node` F/exotic: nesting deeper than this port recurses -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `format.rs:311 node_inner` A(D7)/exotic: return Err(Error::Unsupported(godiag::crash::stack_overflow())); -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `parser.rs:870 enter` F/exotic: goccy/go-yaml re-parse nests deeper than this port recurses -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `parser.rs:940 parse_token_inner` F/exotic: goccy/go-yaml re-parse with a comment is not reproduced -> port goccy/go-yaml re-parse with comments
- `parser.rs:1785 parse_directive` A(D7)/exotic: return Err(panic_unsupported()); -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `parser.rs:1789 parse_directive` A(D7)/exotic: None => return Err(panic_unsupported()), -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `parser.rs:1925 parse_tokens` F/exotic: goccy/go-yaml input with more document markers than this port recurses -> port the feature from the Go dependency (pure Rust), prove vs ./tbls

### crates/sqlite-catalog

Exotic T rows: 22 (wire 20, parse 1, bytes 1).

- `file.rs:179 read_base` T/uncommon: disk I/O error: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `file.rs:189 read_base` T/uncommon: disk I/O error: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `file.rs:424 wal_recover` T/uncommon: unable to open database file: unknown WAL version -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `file.rs:497 open` T/uncommon: unable to open database file: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `file.rs:509 open` A(D10)/exotic: the -journal is not a regular file -> D10 (wave 9 A1): read-only in-memory journal recovery; graceful errors for odd journal files
- `file.rs:518 open` T/uncommon: disk I/O error: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `gostmt.rs:141 prepare` F/uncommon: statement other than PRAGMA in a spliced name: {} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:99 on_deep_stack` X/impossible-in-practice: cannot start the reader thread: {e} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `lib.rs:101 on_deep_stack` X/impossible-in-practice: the reader thread failed -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `lib.rs:207 rows` F/uncommon: WITHOUT ROWID table without PRIMARY KEY -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:213 rows` F/uncommon: PK column -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:273 open_with` G/uncommon: the database changed while it was read -> database written while read (race): deterministic Rust: retry once, then SQLite's SQLITE_BUSY/`database is locked` text
- `lib.rs:448 xinfo_cols` F/uncommon: PRIMARY KEY column outside the key -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:470 xinfo_cols` X/impossible-in-practice: virtual table not connected -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `lib.rs:487 xinfo_cols` F/exotic: view {}: {why} -> resolve the remaining view shapes (inner reason propagated)
- `lib.rs:492 xinfo_cols` X/impossible-in-practice: view cache lock poisoned -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `lib.rs:692 pragma` F/uncommon: PRAGMA on the temp schema -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:723 pragma` F/uncommon: PRAGMA {name} is not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:762 query` F/uncommon: statement not ported: {sql} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `resolve.rs:342 view_columns` A(D2)/exotic: a column name with SQLite's random suffix (more than five result columns of one name) -> D2/ADR-017 (wave 9 A1, done in working tree): collision-free counter suffix
- `resolve.rs:444 view_table` F/exotic: view {}: {why} -> resolve the remaining view shapes (inner reason propagated)
- `resolve.rs:447 view_table` X/impossible-in-practice: not a view -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `resolve.rs:455 view_table` F/uncommon: views nested too deeply for this port -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `resolve.rs:535 select_prep` F/exotic: subqueries nested too deeply for this port -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `resolve.rs:631 expand_expr` F/exotic: expression nested too deeply for this port -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `resolve.rs:766 expand_subquery` X/impossible-in-practice: missing subquery -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `resolve.rs:839 locate_table_item` X/impossible-in-practice: virtual table not connected -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `resolve.rs:861 locate_table_item` X/impossible-in-practice: view not computed -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `resolve.rs:982 resolve_from_term_to_cte` F/exotic: a CTE expansion with 1000 or more cursors -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `resolve.rs:996 resolve_from_term_to_cte` F/exotic: recursive CTE without a non-recursive term -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `resolve.rs:1812 walk_expr` F/exotic: expression nested too deeply for this port -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `resolve.rs:1900 resolve_expr_step` F/exotic: parameter in a view -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `resolve.rs:1901 resolve_expr_step` F/exotic: RAISE() in a view -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `resolve.rs:2167 lookup_name` X/impossible-in-practice: lookup without a match -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `resolve.rs:2531 initial_column_name` X/impossible-in-practice: column without table -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `resolve.rs:2534 initial_column_name` X/impossible-in-practice: column table -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `schema.rs:826 argv` F/exotic: a schema column holds a REAL (%!.15g text not ported) -> port SQLite %!.15g REAL formatting for schema columns
- `schema.rs:989 load_stmt` F/exotic: a CREATE TEMP statement in sqlite_schema ({name_s}) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `vtab.rs:51 connect` F/exotic: tokenizer arguments -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `vtab.rs:58 connect` F/exotic: eponymous module used as a declared table -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `vtab.rs:974 fts5` F/exotic: fts5 file format version {version} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls

### crates/tbls-expr

Exotic T rows: 14 (bytes 8, text 3, wire 2, parse 1).

- `checker.rs:669 pointer` G/exotic: Go prints the predicate scope struct with pointers -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `compiler.rs:353 compile_inner` A(D7)/exotic: Go panics: unknown unary operator -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `compiler.rs:442 compile_inner` A(D7)/exotic: Go panics: unknown pointer -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `compiler.rs:540 binary` A(D7)/exotic: Go panics: regexp compile in compiler -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `compiler.rs:569 binary` A(D7)/exotic: Go panics: unknown binary operator -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `compiler.rs:719 builtin` A(D7)/exotic: Go panics: missing builtin argument -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `compiler.rs:935 builtin` A(D7)/exotic: Go panics: unknown builtin {name} -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `funcs.rs:451 fast` X/impossible-in-practice: unknown fast builtin -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `funcs.rs:657 func` X/impossible-in-practice: unreachable -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `funcs.rs:753 func` X/impossible-in-practice: unknown builtin function -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `funcs.rs:844 get` F/exotic: FieldByNameFunc with an empty name on a time struct -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `funcs.rs:1163 fmt_s` F/exotic: fmt %s of a composite reflect.Value -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `funcs.rs:1223 safe` G/exotic: Go may run out of memory building this string -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `funcs.rs:1313 safe` X/impossible-in-practice: unknown safe builtin -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `gomath.rs:317 exp` G/exotic: math.Exp differs by CPU architecture in Go (reproduced for amd64 only) -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `gomath.rs:322 log` G/exotic: math.Log differs by CPU architecture in Go (reproduced for amd64 only) -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `gotime.rs:79 fmt_struct` G/exotic: fmt prints Location.cacheZone as a pointer address -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `lib.rs:103 is_allowed_to_execute_with` X/impossible-in-practice: internal error -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `lib.rs:109 is_allowed_to_execute_with` T/uncommon: cannot start evaluation thread: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `methods.rs:45 arg_t` F/exotic: method argument type -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `methods.rs:52 arg_d` F/exotic: method argument type -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `methods.rs:59 arg_i` F/exotic: method argument type -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `methods.rs:95 time_method` F/exotic: method argument type -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `methods.rs:113 time_method` F/exotic: method argument type -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `methods.rs:155 time_method` F/exotic: unknown time.Time method -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `methods.rs:171 duration_method` F/exotic: unknown time.Duration method -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `optimizer.rs:53 optimize` A(D7)/exotic: Go panics in the optimizer (process crash): {p} -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `optimizer.rs:364 fold` A(D7)/exotic: Go panics: filter argument is not a predicate -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `parser.rs:192 parse` X/impossible-in-practice: internal: nil node without error -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `parser.rs:280 parse_sequence_expression` F/exotic: nil first node in sequence -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `parser.rs:290 parse_sequence_expression` X/impossible-in-practice: internal: nil sequence item -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `parser.rs:302 parse_expression` F/exotic: expression nesting too deep -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `parser.rs:490 parse_conditional_if` X/impossible-in-practice: internal: nil if branch -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `parser.rs:660 parse_secondary` F/exotic: float literal -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `parser.rs:948 parse_postfix_expression` X/impossible-in-practice: internal: nil member base -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `value.rs:344 write_v` G/exotic: fmt prints a pointer inside a container as an address -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `value.rs:353 write_v` G/exotic: fmt prints a func value as its address -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `value.rs:390 fmtsort` G/exotic: fmt orders map keys of different types by Go type addresses -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `value.rs:450 fmt_compare` G/exotic: fmt orders interface values of different types by Go type addresses -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `value.rs:462 fmt_compare` G/exotic: fmt orders these map keys by pointer addresses -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `vm.rs:72 run` X/impossible-in-practice: non-bool result after cast -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:148 konst` X/impossible-in-practice: bad constant index -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:168 exec` X/impossible-in-practice: unexpected constant -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:189 exec` X/impossible-in-practice: unexpected constant -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:204 exec` X/impossible-in-practice: unexpected constant -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:332 exec` X/impossible-in-practice: unreachable -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:344 exec` X/impossible-in-practice: unexpected constant -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:350 exec` A(D7)/exotic: regexp compile panic in compiler -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `vm.rs:387 exec` X/impossible-in-practice: unexpected constant -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:396 exec` X/impossible-in-practice: bad builtin -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:406 exec` X/impossible-in-practice: bad builtin -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:413 exec` X/impossible-in-practice: bad safe function -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:419 exec` X/impossible-in-practice: bad builtin -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:496 exec` X/impossible-in-practice: sortBy accumulator read -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:574 exec` X/impossible-in-practice: sort without sortBy accumulator -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:664 slice` X/impossible-in-practice: unreachable -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:715 op_call` X/impossible-in-practice: func value without func type -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:747 op_call_typed` X/impossible-in-practice: typed call without signature -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:910 map_index` X/impossible-in-practice: fetch from optimizer constant -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `vm.rs:982 fetch` F/exotic: FieldByNameFunc with an empty name on a time struct -> port the feature from the Go dependency (pure Rust), prove vs ./tbls

### datasource-github-rs

Exotic T rows: 10 (text 9, quote 1).

- `auth.rs:216 detect` F/common: gh configuration file {p} (go-gh's YAML config is not ported) -> port go-gh config (hosts.yml oauth_token per host, GH_CONFIG_DIR/XDG) in pure Rust (goyaml); runs no program
- `auth.rs:270 detect` F/uncommon: GitHub App authentication (GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY) is not ported -> port GitHub App auth (JWT RS256 + installation token exchange) as go-github-client does
- `auth.rs:299 token_from_gh` A(D1)/exotic: `gh auth token` printed a non-UTF-8 token -> W10-D1b residue: print the token error as go-gh does (bytes) instead of declining; never echo the token
- `client.rs:214 url_error_text` G/exotic: the client timeout expired -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:459 check_no_userinfo` F/exotic: a URL with user info (net/http basic auth under the token round tripper) -> port net/http basic auth from URL userinfo under the token round tripper
- `client.rs:853 check_rate_limit` F/uncommon: rate-limit message with a time in a non-UTC time.Local -> format the rate-limit reset time in time.Local (zoneinfo/TZ like Go; reuse tbls-expr gotime)
- `client.rs:858 check_rate_limit` T/uncommon: rate-limit reset outside years 1-9999 -> edge-case parser/validation difference vs Go (x509/asn1/json/url/time): port Go's check or its error text; closest faithful text, same exit 
- `client.rs:964 do_with_timeout` G/exotic: the client timeout expired -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:970 do_with_timeout` G/exotic: the request outlived the client's 30 s timeout -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:1002 round_trip_decode` G/exotic: GetBranch's round trip outlived 30 s (Go has no timeout there) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `godecode.rs:441 decode` X/impossible-in-practice: unknown Go type index -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `lib.rs:115 ghfs_new` A(D7)/exotic: a nil tree (ghfs dereferences it: Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `lib.rs:237 read_file` A(D7)/exotic: a nil blob (ghfs dereferences it: Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack

### datasource-http-rs

- `lib.rs:44 analyze_http_resource` A(D8)/uncommon: dsn.headers keys that canonicalize alike ({k}): Go adds them in random order -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs [crate outside wave 9 B1 ownership: needs a follow-up
- `lib.rs:59 analyze_http_resource` G/exotic: write racing a server close: {t} -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `lib.rs:69 analyze_http_resource` G/uncommon: timeout racing the TLS handshake timeout: {t} -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `lib.rs:80 analyze_http_resource` G/exotic: bytes after the response on a keep-alive connection (Go logs them) -> Go logs/request-dump diagnostics: print the error text without the dump (documented deviation) or port the dump deterministically
- `lib.rs:153 decode_stream` G/exotic: the body failed right after a complete JSON value -> Go's json.Decoder error depends on network read sizes (nondeterministic); deterministic Rust: report as for a whole-body read
- `lib.rs:168 decode_stream` G/exotic: JSON syntax error whose text depends on the body's read sizes: {m} -> Go's json.Decoder error depends on network read sizes (nondeterministic); deterministic Rust: report as for a whole-body read

### datasource-rs

Exotic T rows: 5 (bytes 2, quote 2, text 1).

- `datasource.rs:209 analyze_impl` X/impossible-in-practice: AnalyzeHTTPResource needs the network -> cmd-rs answers http(s)://, github:// and mysql dsn.tls before datasource_rs; only cobra-rs' test-only JsonOnlyLoader reaches these
- `datasource.rs:212 analyze_impl` X/impossible-in-practice: AnalyzeGitHubContent needs the network -> cmd-rs answers http(s)://, github:// and mysql dsn.tls before datasource_rs; only cobra-rs' test-only JsonOnlyLoader reaches these
- `datasource.rs:284 analyze_impl` X/impossible-in-practice: re-parsed URL changed scheme -> internal invariant of dburl re-parsing; internal error at lift
- `datasource.rs:307 analyze_impl` A(D7)/exotic: snowflake DSN without a schema path: Go panics (index out of range) after connecting -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `datasource.rs:369 read_go_file_at` F/exotic: {path} is not a regular file (Go's json.Decoder reads it incrementally) -> read FIFOs/char devices incrementally like json.Decoder (error offsets as Go)
- `datasource.rs:383 analyze_json` X/impossible-in-practice: AnalyzeJSON without json:// panics (index out of range) -> analyze_json is called only for json:// URLs
- `datasource.rs:415 go_exit_status_message` A(D11)/exotic: exit status -> D11 (B2): ProcessState text for every platform/status (gosys)
- `datasource.rs:448 analyze_with_ext_driver` A(D11)/uncommon: external drivers off Unix -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `datasource.rs:463 analyze_with_ext_driver` A(D6)/uncommon: GODEBUG execerrdot changes exec.LookPath -> D6 (wave 9 A2): ignore GODEBUG (behave as unset)
- `datasource.rs:506 prepare_bigquery` A(D7)/exotic: bigquery DSN without a dataset path: Go panics (index out of range) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `datasource.rs:524 prepare_spanner` A(D7)/exotic: spanner DSN without instance/database path: Go panics (index out of range) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `datasource.rs:549 prepare_dynamodb` F/uncommon: strings.ToUpper of a non-ASCII key -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `datasource.rs:557 prepare_dynamodb` A(D8)/uncommon: more than one aws_* parameter: Go sets only the first one in random map order -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs [crate outside wave 9 B1 ownership: needs a follow-up
- `datasource.rs:672 canonicalize_sqlserver_keys` F/uncommon: strings.ToLower of a non-ASCII key -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `datasource.rs:696 canonicalize_sqlserver_keys` A(D8)/uncommon: several colliding SQL Server keys: Go's error names one in random map order -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs [crate outside wave 9 B1 ownership: needs a follow-up
- `datasource.rs:775 apply_sqlserver_tls` F/uncommon: strings.ToLower of a non-ASCII encrypt value -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `datasource.rs:807 apply_tls_config` X/impossible-in-practice: dsn.tls for mysql registers a crypto/tls config with the Go driver -> cmd-rs answers http(s)://, github:// and mysql dsn.tls before datasource_rs; only cobra-rs' test-only JsonOnlyLoader reaches these
- `dburl.rs:514 parse_depth` G/exotic: dburl.Parse recursion -> bounded recursion with Go's error text (Go recurses until stack overflow)
- `dburl.rs:1093 go_syntax` G/exotic: %#v of a dburl.URL with userinfo prints a heap pointer -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder

### drivers-bq-rs

Exotic T rows: 13 (wire 6, bytes 3, text 2, quote 2).

- `api.rs:73 default_endpoint` F/uncommon: a GOOGLE_CLOUD_UNIVERSE_DOMAIN with characters other than letters, digits, '.' and '-' (url.Parse and ResolveR -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `api.rs:336 build_url` X/impossible-in-practice: a non-reserved URI template expression -> ddl::parse_referenced_tables never returns Err / URI templates are compile-time constants
- `api.rs:411 attempt` F/uncommon: a redirect from the BigQuery API (Go's client re-authenticates each hop) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `api.rs:511 get` G/exotic: still retrying after {attempts} attempts (Go retries forever): {text} -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `bq.rs:87 new` T/uncommon: GOOGLE_SDK_GO_LOGGING_LEVEL with a local time zone the port cannot read -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `bq.rs:103 new` F/uncommon: project *detect-project-id* (credential-based project detection) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `bq.rs:171 analyze` A(D7)/exotic: Go panics (nil pointer dereference): a table without tableReference -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `bq.rs:221 analyze` X/impossible-in-practice: ddl.ParseReferencedTables: {e} -> ddl::parse_referenced_tables never returns Err / URI templates are compile-time constants
- `gojson.rs:343 decode` X/impossible-in-practice: unknown Go type index -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `model.rs:71 dataset_metadata` A(D7)/exotic: a null dataset -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2
- `model.rs:76 dataset_metadata` A(D7)/exotic: a null access entry -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2
- `model.rs:91 dataset_metadata` A(D7)/exotic: an access entry's dataset without a dataset reference -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2
- `model.rs:118 table_list` A(D7)/exotic: a null table list -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2
- `model.rs:165 fields` A(D7)/exotic: a null schema field -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2
- `model.rs:229 external_data_config` A(D7)/exotic: a null Bigtable column family -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2
- `model.rs:233 external_data_config` A(D7)/exotic: a null Bigtable column -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2
- `model.rs:248 table_metadata` A(D7)/exotic: a null table -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2
- `model.rs:259 table_metadata` A(D7)/exotic: a null foreign key -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2
- `model.rs:263 table_metadata` A(D7)/exotic: a null foreign key column reference -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2
- `model.rs:267 table_metadata` A(D7)/exotic: a foreign key without referencedTable -> D7 (wave 9 B1): print Go's `panic:` first line (nil pointer dereference), exit 2

### drivers-clickhouse-rs

Exotic T rows: 48 (wire 44, bytes 2, text 1, parse 1).

- `bind.rs:35 bind_positional` F/exotic: binding a query with quotes, comments or query parameters is not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `clickhouse.rs:44 connect` F/uncommon: debug=true: clickhouse-go's debug log on stdout is not ported -> port clickhouse-go's debug logger (debug=true DSN parameter prints [clickhouse] lines to stdout); user-configurable logging is a feature (AD
- `clickhouse.rs:49 connect` G/exotic: connection_open_strategy=random with several hosts -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `clickhouse.rs:184 open` G/exotic: conn_max_lifetime under a second: Go's health checks at Ping and each query race with it -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `clickhouse.rs:195 open_target` X/impossible-in-practice: {:?} / database/sql driver {:?} is not clickhouse -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `clickhouse.rs:206 conn` X/impossible-in-practice: connection lock poisoned -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `clickhouse.rs:479 referenced_tables` A(D8)/uncommon: dependencies {} are not tables of the schema; Go reports one of them depending on its map order ,  -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `clickhouse.rs:490 referenced_tables` A(D8)/uncommon: table {} is referenced from several tables; Go orders them at random -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `column.rs:132 parse` F/uncommon: type {t:?} without argument -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `column.rs:148 parse` F/uncommon: type {t:?} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `column.rs:152 parse` F/uncommon: type {t:?} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `column.rs:163 parse` F/uncommon: type {t:?} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `column.rs:171 parse` F/uncommon: type {t:?} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `column.rs:179 parse` F/uncommon: type {t:?} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `column.rs:184 parse` F/uncommon: type {t:?} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `column.rs:187 parse` F/uncommon: column type {t:?} is not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `compress.rs:157 read_frame` F/uncommon: ZSTD-compressed blocks are not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `compress.rs:158 read_frame` F/uncommon: compression 0x{m:02x} not implemented -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `dsn.rs:455 parse` A(D8)/uncommon: several clickhouse DSN parameters fail ({}); Go reports one of them in map order  /  -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `http.rs:220 decode_body` F/exotic: brotli responses are not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `http.rs:250 open` F/uncommon: debug=true: clickhouse-go's debug log on stdout is not ported -> port clickhouse-go's debug logger for the HTTP protocol
- `http.rs:280 open` F/exotic: brotli responses are not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `http.rs:308 open` G/exotic: a negative dial_timeout -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `http.rs:425 query` G/exotic: a broken HTTP response from a server that may speak first (Go's read and write loops race): {t} -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `http.rs:436 query` T/uncommon: reading an HTTP error body: {e:?} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `http.rs:458 query` T/uncommon: reading an HTTP response: {e:?} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `http.rs:517 decode` A(D8)/uncommon: an HTTP result failing after its first block (Go's rows.Next picks between the error and the buffered blocks a -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `native.rs:282 open` G/exotic: a negative dial_timeout (Go's dial deadline is already past) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `native.rs:291 open` X/impossible-in-practice: local address: {e} -> getsockname/getpeername on a connected socket cannot fail; internal error
- `native.rs:294 open` X/impossible-in-practice: peer address: {e} -> getsockname/getpeername on a connected socket cannot fail; internal error
- `native.rs:308 open` X/impossible-in-practice: local address: {e} -> getsockname/getpeername on a connected socket cannot fail; internal error
- `native.rs:311 open` X/impossible-in-practice: peer address: {e} -> getsockname/getpeername on a connected socket cannot fail; internal error
- `native.rs:325 open` F/uncommon: debug=true: clickhouse-go's debug log on stdout is not ported -> port clickhouse-go's debug logger for the native protocol
- `native.rs:346 open` G/exotic: a negative read_timeout (Go's read deadline is already past) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `native.rs:370 set_read_timeout` T/uncommon: set read timeout: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `native.rs:389 flush` T/uncommon: writing to the server: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `native.rs:469 ping` G/exotic: exception answering the ping (Go races it with its health check): {e} -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `native.rs:610 decode_block` F/exotic: custom serialization for column {name}. not supported by clickhouse-go driver -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `native.rs:673 query` A(D8)/uncommon: {e} with several DSN settings (Go sends them in map order, the server reports the first it rejects) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `native.rs:708 query` F/exotic: totals or extremes in a result -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `native.rs:713 query` G/exotic: server exception after the first block (Go's rows.Next drops a random number of rows): {e} -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `native.rs:752 col` X/impossible-in-practice: no column {idx} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `native.rs:762 string` A(D3)/uncommon: column {name}: a value is not UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `native.rs:768 string` F/uncommon: scanning {ty} column {name} into a string is not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `native.rs:787 bool` F/uncommon: scanning {ty} column {name} into a bool is not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `native.rs:801 u32` F/uncommon: scanning {ty} column {name} into a uint32 is not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `native.rs:816 strings` A(D3)/uncommon: column {name}: a value is not UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `native.rs:821 strings` F/uncommon: scanning {ty} column {name} into a []string is not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `wire.rs:106 at_eof` T/uncommon: reading from the server: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `wire.rs:115 raw_fill` T/uncommon: reading from the server: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `wire.rs:172 string` A(D3)/uncommon: a string is not UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does

### drivers-databricks-rs

Exotic T rows: 105 (wire 85, parse 7, text 7, bytes 6).

- `arrow.rs:449 column` F/exotic: nesting too deep -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `arrow.rs:452 column` F/exotic: dictionary-encoded field -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `arrow.rs:477 column` F/exotic: unsigned integer column (Go: unhandled type) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `arrow.rs:519 column` F/exotic: half-precision float (Go: unhandled type) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `arrow.rs:546 column` F/exotic: decimal bit width (Go: unhandled type) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `arrow.rs:561 column` F/exotic: Date64 column (Go: unhandled type) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `arrow.rs:640 column` F/uncommon: arrow type {t} (Go: unhandled type) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `arrow.rs:670 read_records` F/exotic: dictionary batch -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `arrow.rs:686 read_records` F/uncommon: ZSTD-compressed record batch body -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `arrow.rs:747 decompress_buffers` A(D7)/exotic: compressed buffer without its length prefix (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `arrow.rs:759 decompress_buffers` A(D7)/exotic: a malformed LZ4 frame (Go panics in arrow/ipc) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `arrow.rs:831 column_value` G/exotic: a TIMESTAMP string Go cannot parse (it logs and returns a zero time) -> Go logs/request-dump diagnostics: print the error text without the dump (documented deviation) or port the dump deterministically
- `arrow.rs:836 column_value` A(D3)/uncommon: a string that is not valid UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `arrow.rs:843 column_value` A(D3)/uncommon: a string that is not valid UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `driver.rs:420 get_relations` G/exotic: a foreign key whose referenced table is not analyzed (Go keeps a relation with a nil parent table on the colum -> Go keeps a relation with a nil table (later nil deref / odd output): deterministic Rust: Go's visible result or D7 panic line
- `driver.rs:432 get_relations` G/exotic: a foreign key whose table is not analyzed (Go keeps a relation with a nil table on the column) -> Go keeps a relation with a nil table (later nil deref / odd output): deterministic Rust: Go's visible result or D7 panic line
- `lib.rs:138 analyze_databricks_with` F/uncommon: DATABRICKS_LOG_LEVEL at trace/debug/info: databricks-sql-go's info and debug events are not reproduced -> port databricks-sql-go zerolog info/debug/trace events (DATABRICKS_LOG_LEVEL), credentials redacted
- `sdk.rs:214 new` F/uncommon: skip_verify in the Databricks config profile (TLS without verification) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `sdk.rs:281 resolve_host_metadata` G/exotic: a host metadata document databricks-sdk-go cannot decode (it logs a request dump) -> Go logs/request-dump diagnostics: print the error text without the dump (documented deviation) or port the dump deterministically
- `sdk.rs:409 auth_headers` X/impossible-in-practice: provider -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sdk.rs:435 user_agent` A(D7)/exotic: an agent name the SDK rejects (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sdk.rs:457 get_table` F/exotic: a table name with '#' or a URL scheme in the Unity Catalog request path -> escape the Unity Catalog request path as Go's url package does
- `sdkauth.rs:413 attempt` F/uncommon: an HTTP redirect (not followed by this port) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `sdkauth.rs:550 refresh_error` F/uncommon: an Azure Resource Manager error (resource-ID host resolution is not ported) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `sdkauth.rs:574 unmarshal_obj` G/exotic: an undecodable JSON response (Go logs a request dump in the error) -> Go logs/request-dump diagnostics: print the error text without the dump (documented deviation) or port the dump deterministically
- `sdkauth.rs:577 unmarshal_obj` G/exotic: a JSON response of the wrong type (Go adds a request dump) -> Go logs/request-dump diagnostics: print the error text without the dump (documented deviation) or port the dump deterministically
- `sdkauth.rs:588 str_field` G/exotic: a JSON response field of the wrong type (Go adds a request dump) -> Go logs/request-dump diagnostics: print the error text without the dump (documented deviation) or port the dump deterministically
- `sdkauth.rs:604 number_field` G/exotic: a json.Number field Go cannot decode (Go adds a request dump) -> Go logs/request-dump diagnostics: print the error text without the dump (documented deviation) or port the dump deterministically
- `sdkauth.rs:1156 token` F/exotic: a Retry-After date -> parse Retry-After HTTP dates as Go (http.ParseTime) and wait accordingly
- `sdkauth.rs:1466 configure` A(D1)/uncommon: the databricks CLI was found: databricks-cli auth runs it (`databricks auth token`), an external program (need -> D1/ADR-020 (wave 10 W10-D1d): run databricks/az CLI exactly as the SDK
- `sdkauth.rs:1619 configure` A(D1)/uncommon: the Azure CLI was found: azure-cli auth runs `az account get-access-token`, an external program (needs the use -> D1/ADR-020 (wave 10 W10-D1d): run databricks/az CLI exactly as the SDK
- `sdkauth.rs:1630 configure` A(D1)/uncommon: google-credentials auth (google.golang.org/api idtoken and golang.org/x/oauth2/google credentials) is not port -> D1/ADR-020 (wave 10 W10-D1d): Google strategies in the Databricks chain
- `sdkauth.rs:1639 configure` A(D1)/uncommon: google-id auth (google.golang.org/api impersonate ID tokens) is not ported -> D1/ADR-020 (wave 10 W10-D1d): Google strategies in the Databricks chain
- `sdkauth.rs:1692 load_azure_tenant_id` A(D7)/exotic: an /aad/auth redirect without a path (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sdkauth.rs:1706 look_path` A(D1)/uncommon: exec.LookPath on windows -> D1/ADR-020 (wave 10 W10-D1d): run databricks/az CLI exactly as the SDK
- `sdkauth.rs:1725 find_databricks_cli` A(D1)/uncommon: databricks CLI lookup on windows -> D1/ADR-020 (wave 10 W10-D1d): run databricks/az CLI exactly as the SDK
- `sqldb.rs:288 go_type` X/impossible-in-practice: ? -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqldb.rs:301 convert_assign` A(D3)/uncommon: bytes that are not UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `sqlgo.rs:176 extract` A(D1)/common: OAuth U2M (browser login) authentication: launching a browser needs the user's approval -> D1/ADR-020 (wave 10 W10-D1e): browser sign-in with platform opener, no shell
- `sqlgo.rs:212 extract` F/uncommon: databricks-sql-go DSN option {k:?} (driver options are not ported) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `sqlgo.rs:219 extract` A(D8)/uncommon: several databricks-sql-go session parameters (Go sends them in random map order) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `sqlgo.rs:600 plain_do` F/uncommon: an HTTP redirect (not followed by this port) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `sqlgo.rs:650 authenticate` X/impossible-in-practice: token source -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:858 http_do` X/impossible-in-practice: poisoned authenticator lock -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:874 http_do` F/uncommon: an HTTP redirect (not followed by this port) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `sqlgo.rs:934 http_do` X/impossible-in-practice: no response -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:968 telemetry_enabled` X/impossible-in-practice: poisoned flag cache -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:978 telemetry_enabled` X/impossible-in-practice: poisoned flag cache -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:1055 connect` X/impossible-in-practice: poisoned flag cache -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:1095 endpoint` F/exotic: an IPv6 or unusual host in the endpoint URL -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `sqlgo.rs:1143 connect_inner` F/exotic: a Reyden/Real-Time warehouse that rejects Thrift (the kernel backend is not ported) -> port the databricks-sql-go kernel (non-Thrift) backend for Real-Time warehouses
- `sqlgo.rs:1169 connect_inner` X/impossible-in-practice: the server enables databricks-sql-go usage telemetry (uploads to /telemetry-ext are not ported) -> cmd-rs always passes TelemetryPolicy::Off (ADR-019); only the Unsupported policy (tests) reaches it
- `sqlgo.rs:1233 query` X/impossible-in-practice: query on a connection without a session handle -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:1344 poll` X/impossible-in-practice: polling an operation without a handle -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:1559 table_schema` A(D7)/exotic: column type without entries (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sqlgo.rs:1562 table_schema` A(D7)/exotic: non-primitive type entry (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sqlgo.rs:1655 ensure_schema` X/impossible-in-practice: result set metadata of an operation without a handle -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:1679 ensure_schema` A(D7)/exotic: result set metadata without a schema (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sqlgo.rs:1749 next` X/impossible-in-practice: no page -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:1753 next` X/impossible-in-practice: row outside its page -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:1798 fetch_page` A(D7)/exotic: FetchResults without results (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sqlgo.rs:1836 next_page` X/impossible-in-practice: fetching backwards -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `sqlgo.rs:1842 next_page` X/impossible-in-practice: fetching results of an operation without a handle -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlgo.rs:1857 next_page` A(D7)/exotic: FetchResults without results (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sqlgo.rs:1951 column_rows` A(D7)/exotic: fewer result columns than schema columns (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sqlgo.rs:1982 column_value` A(D7)/exotic: row index beyond the column values (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sqlgo.rs:2003 column_value` A(D3)/uncommon: a string that is not valid UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `sqlgo.rs:2041 arrow_schema_bytes` F/exotic: an Arrow result without an Arrow schema (Go serializes one from the Thrift schema) -> serialize an Arrow schema from the Thrift schema as databricks-sql-go does
- `sqlgo.rs:2068 records_to_rows` A(D7)/exotic: more Arrow fields than Thrift columns (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sqlgo.rs:2124 cloud_fetch_rows` A(D7)/exotic: more Arrow fields than Thrift columns (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `sqlgo.rs:2206 cloud_fetch_download` F/uncommon: an HTTP redirect (not followed by this port) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `thrift.rs:181 get_string` A(D3)/uncommon: a Thrift string that is not valid UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `transport.rs:181 io_err` T/uncommon: plain HTTP transport I/O error: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `transport.rs:308 plain_round_trip` X/impossible-in-practice: unparsable URL {} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in

### drivers-dynamo-rs

- `dynamo.rs:74 with_config` X/impossible-in-practice: the embedded schemas -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `dynamo.rs:136 analyze` A(D7)/exotic: DescribeTable without Table (Go dereferences nil) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `dynamo.rs:198 req_string` A(D7)/exotic: {field} missing (Go dereferences a nil pointer) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic

### drivers-mongodb-rs

Exotic T rows: 91 (wire 47, parse 21, bytes 12, text 7, quote 4).

- `auth.rs:28 random_bytes` T/uncommon: no OS random source: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `auth.rs:583 final_msg` T/uncommon: a clock before 1970 -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `awscreds.rs:192 ctx_deadline_text` G/exotic: the 10 s credential request deadline while reading the body -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `awscreds.rs:496 uuid_v4` T/uncommon: no OS random source: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `bson.rs:482 go_value_string` F/exotic: code with scope in an index key document -> format code-with-scope index keys as the Go BSON decoder does
- `client.rs:93 random_bytes` T/uncommon: no OS random source: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `client.rs:120 check_environment` F/uncommon: MONGODB_LOG_PATH names a file (mongo-go-driver opens or creates it) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `client.rs:151 check_environment` F/uncommon: MONGODB_LOG_* enables mongo-go-driver's logger (JSON events from its monitoring goroutines on stderr) -> port mongo-go-driver logging (MONGODB_LOG_ALL/COMMAND/...; user-configurable logging is a feature, ADR-019)
- `client.rs:267 select` G/exotic: timeoutMS and serverSelectionTimeoutMS expire together (Go races them) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:283 select` G/exotic: timeoutMS and serverSelectionTimeoutMS expire together (Go races them) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:297 select_for_retry` G/exotic: expire together -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:322 check_deadline` G/exotic: the timeoutMS deadline passed (Go's texts then depend on where it expired) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:337 conn` X/impossible-in-practice: connection pool lookup -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `client.rs:534 send` G/exotic: no time left for maxTimeMS (Go's text prints the remaining time) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:609 command_error` A(D9)/uncommon: the server error echoes the command with its random session id: {e} -> D9: print server ids as received; replay normalizes only lsid/request id
- `client.rs:654 run_op` G/exotic: a retryable read error ({err}) in a sharded cluster with several routers: Go deprioritizes the failed one by d -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:676 run_op` G/exotic: a NoWritesPerformed error on the first attempt ({err}): Go goes on with a nil error -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:690 check_error_handling` G/exotic: a ReauthenticationRequired error ({e}): Go reauthenticates and retries -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `client.rs:709 check_error_handling` G/exotic: a state change error with a topologyVersion ({e}): Go compares it with the server's -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `compress.rs:83 compress` X/impossible-in-practice: snappy compression: {e} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `mongodb.rs:108 with_client` X/impossible-in-practice: poisoned MongoDB client -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `ocsp.rs:282 verify` T/uncommon: a verified TLS handshake without verified chains -> malformed server reply: closest faithful Go error text, same exit code
- `ocsp.rs:287 verify` X/impossible-in-practice: an empty verified chain -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `ocsp.rs:377 contact_responders` X/impossible-in-practice: an OCSP responder thread panicked -> internal: OCSP responder worker thread panicked (Rust bug); internal error at lift
- `ocsp.rs:388 contact_responders` G/exotic: OCSP responders that answer differently (Go takes the first answer of concurrent requests) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `options.rs:79 read_file` T/uncommon: reading {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `options.rs:525 new_client` X/impossible-in-practice: ApplyURI without options or error -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `pemkey.rs:67 run` X/impossible-in-practice: block cipher key size -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `pemkey.rs:73 run` X/impossible-in-practice: block cipher block size -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `pemkey.rs:462 decrypt_pkcs8` A(D7)/exotic: a PBES2 IV of the wrong size (Go panics in cipher.NewCBCDecrypter) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `pemkey.rs:467 decrypt_pkcs8` A(D7)/exotic: PBES2 data that is not whole blocks (Go panics in CryptBlocks) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `pemkey.rs:548 parse_pkcs8_key` F/exotic: an X25519 or ML-DSA client key (tls.X509KeyPair with it not ported) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `pemkey.rs:620 ec_key` F/exotic: a P-224 client key -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `pemkey.rs:690 rsa_key` F/exotic: a multi-prime RSA client key -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `readpref.rs:24 parse` F/uncommon: a non-ASCII read preference (Unicode lower-casing) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `saslprep.rs:78 prepare` F/exotic: unicode-normalization tables of an unreviewed Unicode version -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `scram.rs:185 hmac_of` X/impossible-in-practice: HMAC key -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `srv.rs:52 sys` X/impossible-in-practice: DNS lookups disabled -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `srv.rs:80 connection_args_from_txt` F/uncommon: a non-ASCII TXT option key (Unicode lower-casing) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `topology.rs:332 text` A(D8)/uncommon: a server with several tags in an error text (Go prints them in map order) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `uri.rs:270 shuffle` T/uncommon: no OS random source: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `uri.rs:372 add_options` F/uncommon: a non-ASCII connection string option key -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `wire.rs:109 dial_unix` F/uncommon: a Unix socket name Go and Rust's std treat differently ({addr}) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `wire.rs:117 dial_unix` T/uncommon: dial unix {addr}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `wire.rs:193 dial` X/impossible-in-practice: OCSP verification without a client -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `wire.rs:207 dial` P/exotic: a Unix domain socket address on this platform -> native Unix-socket dial on macOS (and Go's Windows AF_UNIX) for mongodb:// socket hosts
- `wire.rs:232 dial` X/impossible-in-practice: OCSP verification without a client -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `wire.rs:253 go_os_arch` P/uncommon: client metadata for OS {o} -> handshake client metadata on macOS/Windows: wave 10 package T (in-band telemetry) may drop the OS/arch fields; otherwise use GOOS/GOARCH nam
- `wire.rs:259 go_os_arch` P/uncommon: client metadata for arch {a} -> as above (arch)

### drivers-mssql-rs

Exotic T rows: 17 (wire 13, bytes 2, parse 2).

- `azuread.rs:248 read_file` T/uncommon: open {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `azuread.rs:273 provide_token` A(D7)/exotic: an STS URL without '/' (go-mssqldb panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `azuread.rs:346 provide_token` F/uncommon: fedauth={}: browser or device code sign-in (ADR-020) -> in D1/ADR-020 scope (browser/device-code sign-in, az/azd CLI) but NOT in wave 10's package list: add to the D1 work (crates/azidentity + dri
- `azuread.rs:352 provide_token` F/uncommon: fedauth={}: runs the az / azd CLI (ADR-020) -> in D1/ADR-020 scope (browser/device-code sign-in, az/azd CLI) but NOT in wave 10's package list: add to the D1 work (crates/azidentity + dri
- `azuread.rs:358 provide_token` F/uncommon: fedauth={}: not ported -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `connect.rs:108 op_error` X/impossible-in-practice: {op} error on a socket without addresses: {e} -> socket without local/peer address after connect; internal error
- `connect.rs:124 op_error` T/uncommon: {op} error: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `connect.rs:208 read_next_packet` T/uncommon: connection closed -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `connect.rs:390 dial_tcp` G/exotic: parallel dials (multiSubnetFailover) failed differently: Go reports the last -> multiSubnetFailover parallel dials: deterministic Rust picks the last error in dial order as Go reports it
- `connect.rs:452 get_instances` F/exotic: SQL Browser lookup of a zoned IPv6 -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `connect.rs:648 connect_with` F/uncommon: columnencryption (Always Encrypted) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `connect.rs:779 connect_session` A(D7)/exotic: an empty ENCRYPTION option (go-mssqldb panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `connect.rs:807 connect_session` F/exotic: epa enabled (channel binding) over TLS 1.2 -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `connect.rs:866 connect_session` A(D7)/exotic: an SSPI token without integrated authentication (go-mssqldb panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `connect.rs:938 tls_handshake` G/uncommon: TLS handshake with a packet size below 4096 (go-mssqldb fails nondeterministically) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `connect.rs:954 tls_handshake` T/uncommon: TLS: {e} -> closest faithful Go error text for this malformed/unexpected input, same exit code (no decline)
- `connect.rs:960 tls_handshake` T/uncommon: TLS handshake (Go prints its own crypto/tls error): {e} -> port the error text (Go's wording for this failure) or closest faithful text, same exit code
- `connect.rs:969 tls_handshake` T/uncommon: TLS handshake: {e} -> closest faithful Go error text for this malformed/unexpected input, same exit code (no decline)
- `connect.rs:999 tls_handshake` T/uncommon: TLS handshake: {r} -> closest faithful Go error text for this malformed/unexpected input, same exit code (no decline)
- `connect.rs:1022 tls_handshake` A(D7)/exotic: no peer certificate (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `cp.rs:127 charset_to_utf8` A(D3)/uncommon: varchar bytes that are not UTF-8 in a Unicode-only collation -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `dsn.rs:188 split_url` A(D8)/uncommon: connection string keys that differ only in case (Go reports one at random) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `dsn.rs:207 split_url` A(D8)/uncommon: several duplicate keys (Go reports one at random) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `dsn.rs:335 parse` F/uncommon: go-mssqldb ADO / ODBC connection strings -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `dsn.rs:351 parse` T/uncommon: time.LoadLocation with ZONEINFO -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `dsn.rs:636 parse_tls` F/exotic: TLS verification with a ServerName containing ':' (setupTLSCommonName, unproved) -> prove setupTLSCommonName for ServerName with ':' vs Go and enable
- `dsn.rs:655 read_certificate` T/uncommon: open {p}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `goscan.rs:35 value` X/impossible-in-practice: scan of missing column {i} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `mssql.rs:91 open_sql_env` X/impossible-in-practice: go-mssqldb driver {other:?} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `mssql.rs:110 connection` X/impossible-in-practice: connection lock poisoned -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `mssql.rs:170 analyze` X/impossible-in-practice: ddl.ParseReferencedTables: {e} -> ddl::parse_referenced_tables never returns Err / URI templates are compile-time constants
- `mssql.rs:574 convert_system_named` X/impossible-in-practice: regex: {e} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `tds.rs:47 io_err` T/uncommon: I/O error (Go prints a net.OpError): {e} -> port the error text (Go's wording for this failure) or closest faithful text, same exit code
- `tds.rs:302 read_type_info` F/uncommon: TDS column type 0x{other:02x} (text, ntext, image, sql_variant, ...) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `tds.rs:410 read_colmetadata` F/exotic: encrypted column -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `tds.rs:569 parse_response` F/exotic: RETURNVALUE token -> port the feature from the Go dependency (pure Rust), prove vs ./tbls

### drivers-mysql-rs

Exotic T rows: 32 (wire 23, bytes 6, parse 1, quote 1, text 1).

- `dsn.rs:272 parse_params` A(D7)/exotic: go-sql-driver panics on the removed strict parameter -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `dsn.rs:593 load_location` T/uncommon: time.LoadLocation with ZONEINFO set -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `dsn.rs:622 load_location` T/uncommon: reading {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `dsn.rs:638 load_location` T/uncommon: time.LoadLocation reads $GOROOT/lib/time/zoneinfo.zip -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `golog.rs:12 line` T/uncommon: clock before 1970: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `goscan.rs:55 value` X/impossible-in-practice: scan of missing column {i} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `goscan.rs:85 non_null_string` A(D3)/uncommon: value is not valid UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `goversion.rs:31 parse` X/impossible-in-practice: regex: {e} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `goversion.rs:40 parse` F/exotic: go-version segment {s:?} of {v:?}: {e} -> port hashicorp/go-version pre-release comparison and segment errors
- `goversion.rs:99 compare` F/exotic: go-version pre-release comparison of {:?} and {:?} -> port hashicorp/go-version pre-release comparison and segment errors
- `mysql.rs:34 re` X/impossible-in-practice: regex: {e} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `mysql.rs:67 support` X/impossible-in-practice: support flags lock poisoned -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `mysql.rs:128 pool` X/impossible-in-practice: connection pool lock poisoned -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `mysql.rs:136 analyze` X/impossible-in-practice: support flags lock poisoned -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `mysql.rs:368 analyze_with_support` A(D7)/exotic: constraint of table {table_name:?} not listed in information_schema.tables (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `mysql.rs:437 analyze_with_support` A(D7)/exotic: CHECK constraint of table {table_name:?} not listed in information_schema.tables (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `mysql.rs:523 analyze_with_support` X/impossible-in-practice: ddl.ParseReferencedTables: {e} -> ddl::parse_referenced_tables never returns Err / URI templates are compile-time constants
- `proto.rs:151 io_err` T/uncommon: MySQL connection I/O error: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `proto.rs:443 dial` G/uncommon: I/O timeout {t:?} shorter than 1ms: Go's deadline races the syscall -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `proto.rs:645 handle_params` A(D8)/uncommon: several charset/collation system variables: Go sets them in random order -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `proto.rs:657 handle_params` T/uncommon: SET of several system variables failed ({t}); Go's order is random -> edge-case parser/validation difference vs Go (x509/asn1/json/url/time): port Go's check or its error text; closest faithful text, same exit 
- `proto.rs:794 auth` A(D7)/exotic: short scramble (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `proto.rs:815 auth` A(D7)/exotic: short scramble (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `proto.rs:921 start_tls` X/impossible-in-practice: TLS over TLS -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `proto.rs:984 error_packet` T/uncommon: rejectReadOnly error {errno} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `proto.rs:1092 read_error` T/uncommon: MySQL connection I/O error: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `proto.rs:1288 reset_session` G/uncommon: reuse of a closed MySQL connection (database/sql retries) -> database/sql retry on a closed connection: reproduce the bounded retry deterministically
- `proto.rs:1298 reset_session` G/uncommon: closing bad idle connection: {t} (database/sql retries on another connection) -> database/sql retry on a bad idle connection: reproduce the bounded retry deterministically
- `proto.rs:1321 read_result_set_header` X/impossible-in-practice: multiple result sets -> tbls sends fixed single-statement catalog queries; a conforming server cannot return several result sets / need long data
- `proto.rs:1415 read_rows` X/impossible-in-practice: multiple result sets -> tbls sends fixed single-statement catalog queries; a conforming server cannot return several result sets / need long data
- `proto.rs:1697 execute` X/impossible-in-practice: long data parameter -> tbls sends fixed single-statement catalog queries; a conforming server cannot return several result sets / need long data
- `tls.rs:67 read_file` T/uncommon: open {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `unixsock.rs:23 dial` F/uncommon: unix socket name {addr:?} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `unixsock.rs:35 dial` T/uncommon: dial unix {addr}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `unixsock.rs:147 dial` P/uncommon: unix socket {addr} on this platform -> native macOS/Windows implementation of Go's behaviour (D11 approved; not in wave 9 B2's crate list): native implementation of Go's behaviour

### drivers-postgres-rs

Exotic T rows: 56 (wire 46, bytes 4, text 4, os 1, quote 1).

- `postgres.rs:24 re_fk` X/impossible-in-practice: regex: {e} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `postgres.rs:226 open_target` X/impossible-in-practice: database/sql driver {:?} is not lib/pq -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `postgres.rs:235 open_target` X/impossible-in-practice: {other:?} is not a postgres driver -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `postgres.rs:252 conn` X/impossible-in-practice: connection lock poisoned -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `postgres.rs:327 analyze` X/impossible-in-practice: connection pool lock poisoned -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `postgres.rs:512 analyze` X/impossible-in-practice: ddl.ParseReferencedTables: {e} -> ddl::parse_referenced_tables never returns Err / URI templates are compile-time constants
- `pq/array.rs:159 parse_array` A(D7)/exotic: pq: array dimension of length 0 (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `pq/array.rs:171 utf8` A(D3)/uncommon: array element is not UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `pq/config.rs:453 current_user` T/uncommon: uid of the process: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `pq/config.rs:456 current_user` T/uncommon: /etc/passwd: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `pq/config.rs:463 current_user` T/uncommon: uid {uid} is not in /etc/passwd -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `pq/config.rs:543 find_service` T/uncommon: open {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `pq/config.rs:551 find_service` T/uncommon: service file: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `pq/config.rs:862 set_from_tag` A(D8)/uncommon: several unknown settings in a service file (Go picks one at random) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs [crate outside wave 9 B1 ownership: needs a follow-up
- `pq/conn.rs:127 server_error` A(D7)/exotic: malformed ErrorResponse (lib/pq's readBuf panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `pq/conn.rs:133 server_error` G/uncommon: FATAL server error (database/sql retries): {} -> FATAL after connect => lib/pq ErrBadConn => database/sql retries (up to 2 more connections): deterministic Rust: perform the same bounded re
- `pq/conn.rs:142 io_err` T/uncommon: postgres connection I/O: {e} -> closest faithful Go error text for this malformed/unexpected input, same exit code (no decline)
- `pq/conn.rs:486 password_from_pgpass` T/uncommon: .pgpass line longer than bufio.Scanner's limit -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `pq/conn.rs:555 dial` A(D11)/uncommon: abstract UNIX sockets outside Linux -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `pq/conn.rs:570 dial` F/uncommon: hostaddr with an IPv6 zone -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `pq/conn.rs:712 open_and_ping` G/uncommon: Ping failed: database/sql retries (driver.ErrBadConn) -> ping failure => database/sql retries: perform the same bounded retries deterministically
- `pq/conn.rs:727 open_another` X/impossible-in-practice: connection opened without a configuration -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `pq/conn.rs:736 open_another` G/exotic: database/sql's second pooled connection reached another server \ (host #{} {}, the first is host #{} {}) -> multi-host: database/sql's second pooled connection reaching another server; deterministic Rust: reuse the first connection's host
- `pq/conn.rs:752 connect` A(D8)/uncommon: load_balance_hosts=random (Go shuffles the hosts at random) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs [crate outside wave 9 B1 ownership: needs a follow-up
- `pq/conn.rs:764 connect` A(D8)/uncommon: two run-time parameters differ only in case (Go sends them in random order) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs [crate outside wave 9 B1 ownership: needs a follow-up
- `pq/conn.rs:792 connect` G/exotic: target_session_attrs=prefer-standby and no host connects: lib/pq \ retries every host forever -> lib/pq retries forever: deterministic Rust: Go's last error after one full round (documented deviation)
- `pq/conn.rs:860 connect_host` A(D8)/uncommon: startup failed with several run-time parameters (Go sends them in \ random map order; the server names the fir -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs [crate outside wave 9 B1 ownership: needs a follow-up
- `pq/conn.rs:1003 ssl` F/exotic: TLS over a non-TCP stream -> sslmode requiring TLS over a unix socket: reproduce lib/pq's behaviour/text
- `pq/conn.rs:1018 ssl` A(D7)/exotic: verify-ca without peer certificates (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `pq/conn.rs:1169 recv` A(D7)/exotic: malformed ErrorResponse while connecting (lib/pq panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `pq/conn.rs:1240 startup` A(D7)/exotic: short BackendKeyData (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `pq/conn.rs:1539 next_rows` X/impossible-in-practice: multiple result sets are not ported -> tbls sends fixed single-statement catalog queries; a conforming server cannot return several result sets / need long data
- `pq/conn.rs:1616 extended_query` F/exotic: a result column lib/pq reads in binary format -> decode the column types lib/pq decodes (binary/text) for compatible servers (Redshift, Cockroach...)
- `pq/conn.rs:1631 extended_query` X/impossible-in-practice: too many parameters -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `pq/scan.rs:28 new` A(D7)/exotic: an empty bool value (lib/pq's textDecode panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `pq/scan.rs:70 text` F/exotic: column {i} has a type lib/pq decodes (oid {}) -> decode the column types lib/pq decodes (binary/text) for compatible servers (Redshift, Cockroach...)
- `pq/scan.rs:79 text` A(D3)/uncommon: value is not UTF-8 -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `pq/ssl.rs:36 path_error` T/uncommon: {op} {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code

### drivers-snowflake-rs

Exotic T rows: 131 (parse 61, wire 35, quote 14, bytes 11, text 10).

- `auth.rs:195 read_token` T/uncommon: current directory: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `auth.rs:234 read_token` P/uncommon: tokenFilePath outside Unix -> native macOS/Windows implementation of Go's behaviour (D11 approved; not in wave 9 B2's crate list): native implementation of Go's behaviour
- `auth.rs:352 create_request_body` X/impossible-in-practice: authenticator {} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `auth.rs:389 create_request_body` A(D8)/uncommon: two session parameters that differ only in case (Go keeps one at random) -> D8 (wave 9 B1): fixed order (sorted or URL/config order), one of Go's possible outputs
- `auth.rs:444 authenticate` F/uncommon: SNOWFLAKE_RUNNING_INSIDE_SPCS (SPCS token from disk) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `auth.rs:639 check_supported` A(D1)/common: authenticator=externalbrowser opens a web browser (an external program): needs the user's approval -> D1/ADR-020 (wave 10 W10-D1e): browser sign-in with platform opener, no shell
- `auth.rs:642 check_supported` A(D1)/common: OAUTH_AUTHORIZATION_CODE opens a web browser (an external program): needs the user's approval -> D1/ADR-020 (wave 10 W10-D1e): browser sign-in with platform opener, no shell
- `auth.rs:645 check_supported` F/exotic: TOKENACCESSOR -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `config.rs:206 sub` X/impossible-in-practice: DSN slice {a}..{b} out of range -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `conn.rs:88 check_easy_logging` F/uncommon: clientConfigFile (easy logging) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `conn.rs:91 check_easy_logging` F/uncommon: SF_CLIENT_CONFIG_FILE (easy logging) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `conn.rs:106 check_easy_logging` F/uncommon: {} exists (gosnowflake easy logging) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `conn.rs:112 check_easy_logging` T/uncommon: cannot stat {} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `conn.rs:130 check_transport` F/exotic: connectionDiagnosticsEnabled (exits the process) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `conn.rs:148 open` F/uncommon: tracing=trace/debug/info/warn: gosnowflake's info and debug lines are not reproduced -> port gosnowflake tracing at info/debug/trace/warn, secrets masked as gosnowflake does
- `conn.rs:548 rows` A(D7)/exotic: SELECT result without row type (gosnowflake panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `conn.rs:558 rows` X/impossible-in-practice: multi-statement result -> tbls sends fixed single-statement catalog queries; a conforming server cannot return several result sets / need long data
- `conn.rs:701 rows` G/exotic: several result chunks failing at once (gosnowflake's concurrent retries) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `conn.rs:729 rows` G/exotic: several result chunks failing (gosnowflake's concurrent retries) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `conn.rs:758 rows` G/exotic: an Arrow result chunk without rows (gosnowflake waits for it forever) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `conn.rs:768 rows` G/exotic: several result chunks failing (gosnowflake's concurrent retries) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `conn.rs:887 arrow_rows` A(D7)/exotic: Arrow schema width differs from the row type (gosnowflake panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `convert.rs:66 extract_timestamp` A(D7)/exotic: a fraction of more than 9 digits (gosnowflake panics in strings.Repeat) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `convert.rs:187 ltz_offset` T/uncommon: ZONEINFO (time.LoadLocation's zip/directory source) -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `convert.rs:278 json_cell` A(D3)/uncommon: BINARY bytes that are not UTF-8 (a Go string of them) -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `convert.rs:286 json_cell` A(D7)/exotic: map a MAP column without key and value metadata (gosnowflake panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `convert.rs:300 decimal_string` A(D7)/exotic: a decimal scale outside 0..38 (arrow-go panics or rounds) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `convert.rs:349 go_string` A(D3)/uncommon: Arrow bytes that are not UTF-8 (a Go string of them) -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `convert.rs:363 arrow_cell` A(D7)/exotic: a {} column sent as Arrow {:?} (gosnowflake panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `convert.rs:372 arrow_cell` F/uncommon: strings.ToUpper of a non-ASCII column type -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `convert.rs:394 arrow_cell` F/exotic: a DECFLOAT with a null field -> port the remaining Arrow cell conversions (MAP, DECFLOAT nulls, DataType.String) — tbls' catalog queries do not return them
- `convert.rs:454 arrow_cell` F/exotic: arrow.DataType.String() of a decimal or struct -> port the remaining Arrow cell conversions (MAP, DECFLOAT nulls, DataType.String) — tbls' catalog queries do not return them
- `convert.rs:460 arrow_cell` F/exotic: MAP a MAP column in an Arrow result -> port the remaining Arrow cell conversions (MAP, DECFLOAT nulls, DataType.String) — tbls' catalog queries do not return them
- `credcache.rs:63 supported` A(D1)/uncommon: gosnowflake's credential cache outside Linux is the OS keychain (99designs/keyring): needs the user's approval -> D1/ADR-020 (wave 10 W10-D1f): keychain via security-framework / CredReadW
- `credcache.rs:136 go_lower` F/uncommon: strings.ToLower of a rune with a special mapping -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `credcache.rs:290 get` A(D1)/uncommon: credential cache -> D1/ADR-020 (wave 10 W10-D1f): keychain/Credential Manager backends
- `credcache.rs:293 set` A(D1)/uncommon: credential cache -> D1/ADR-020 (wave 10 W10-D1f): keychain/Credential Manager backends
- `credcache.rs:296 delete` A(D1)/uncommon: credential cache -> D1/ADR-020 (wave 10 W10-D1f): keychain/Credential Manager backends
- `credcache.rs:658 write_cache` T/uncommon: credential cache seek: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `credcache.rs:660 write_cache` T/uncommon: credential cache truncate: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `credcache.rs:662 write_cache` T/uncommon: credential cache write: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `db.rs:120 scan` X/impossible-in-practice: scan past the last row -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `env.rs:54 os_version` T/uncommon: reading {p}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `env.rs:80 os_version` A(D11)/uncommon: CLIENT_ENVIRONMENT OS_VERSION on this OS -> D11/ADR-022 (wave 9 B2): native implementation of Go's behaviour on that OS (gosys tables)
- `jwt.rs:34 parse_pkcs8_rsa` A(D7)/exotic: 1.2.840.10045.2.1 1.3.101.112 1.3.101.110 privateKey is a non-RSA PKCS#8 key (gosnowflake panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic
- `jwt.rs:87 prepare_jwt_token` X/impossible-in-practice: MarshalPKIXPublicKey: {e} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `jwt.rs:125 prepare_jwt_token` X/impossible-in-practice: RS256 signing: {e} -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `ocsp.rs:183 ocsp_host_url` F/exotic: an OCSP cache server host url.URL escapes -> URL escaping as Go's url package for these URLs
- `ocsp.rs:217 for_config` F/uncommon: strings.ToLower of a non-ASCII cache server URL -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `ocsp.rs:453 revocation_status` F/exotic: a PrivateLink OCSP retry URL with escapes -> URL escaping as Go's url package for these URLs
- `ocsp.rs:544 retry_ocsp` G/exotic: {r} (gosnowflake would retry the OCSP request with GET) -> deterministic Rust: pick one documented outcome (e.g. the earlier deadline / first error) and print Go's text for it
- `ocsp.rs:846 decode_cert_id_key` G/exotic: an OCSP cache key with an unknown hash (Go logs %#v of it) -> Go logs/request-dump diagnostics: print the error text without the dump (documented deviation) or port the dump deterministically
- `ocsp.rs:879 validate_with_cache` G/exotic: ocsp.CreateRequest failing ({m}): gosnowflake logs it -> Go logs/request-dump diagnostics: print the error text without the dump (documented deviation) or port the dump deterministically
- `rest.rs:468 post_query` F/exotic: getResultUrl needing URL escaping -> URL escaping as Go's url package for these URLs
- `transport.rs:113 parse_target` X/impossible-in-practice: URL without a scheme: {url} -> plain transport receives only URLs the driver built (http/https with host); internal error at lift
- `transport.rs:122 parse_target` F/exotic: URL host form not handled: {authority} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `transport.rs:130 parse_target` F/exotic: URL port not handled: {authority} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `transport.rs:137 parse_target` X/impossible-in-practice: URL scheme {scheme} -> plain transport receives only URLs the driver built (http/https with host); internal error at lift
- `transport.rs:172 check_no_proxy` F/exotic: {k} is set: Go's ProxyFromEnvironment (with NO_PROXY) is not reproduced for http:// URLs -> port ProxyFromEnvironment (HTTP_PROXY/NO_PROXY/REQUEST_METHOD) for plain http:// Snowflake URLs
- `transport.rs:472 round_trip` X/impossible-in-practice: {}:// needs TLS, which this transport does not have -> plain transport receives only URLs the driver built (http/https with host); internal error at lift
- `transport.rs:511 round_trip` T/uncommon: socket timeout: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `transport.rs:532 io_error` T/uncommon: I/O error on {} (Go's text names local addresses): {e} -> I/O error text naming local/remote addresses as Go's *net.OpError

### drivers-spanner-rs

Exotic T rows: 25 (wire 13, text 10, bytes 2).

- `client.rs:44 rand_id_for_process` T/uncommon: crypto/rand: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `client.rs:383 status_error` X/impossible-in-practice: OK status treated as an error -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `client.rs:414 session` X/impossible-in-practice: session not created -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `env.rs:90 from_env` G/exotic: SPANNER_ENABLE_AUTO_TAGGING: request tags from Go call stacks are not reproduced -> deterministic Rust text: Go prints a heap/type address or other runtime-internal detail; print a fixed, documented placeholder
- `env.rs:100 from_env` F/uncommon: GRPC_GO_LOG_SEVERITY_LEVEL -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `env.rs:186 endpoint` F/uncommon: proxy configuration: {e:?} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `env.rs:190 endpoint` T/uncommon: gRPC through a {} proxy is not reproduced -> port the error text (Go's wording for this failure) or closest faithful text, same exit code
- `env.rs:196 endpoint` T/uncommon: HTTPS_PROXY without a port: grpc-go's default not reproduced -> port the error text (Go's wording for this failure) or closest faithful text, same exit code
- `grpc.rs:551 call` X/impossible-in-practice: no connection -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `lib.rs:126 analyze_spanner_ctx` T/uncommon: logging with a local time zone the port cannot read -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `rows.rs:69 add` A(D7)/exotic: ResultSetMetadata without RowType: Go panics (nil pointer dereference) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic

### drivers-sqlite-rs

Exotic T rows: 10 (wire 8, quote 2).

- `goscan.rs:49 go_value` A(D3)/uncommon: invalid UTF-8 in a SQLite BLOB value -> D3/ADR-018 (wave 9 A1 covers SQLite and "any driver crate whose only change is to pass bytes"): carry the database bytes as Go does
- `goscan.rs:115 value` X/impossible-in-practice: scan of missing column {i} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `open.rs:592 open` F/uncommon: vfs=unix-dotfile -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `open.rs:596 open` F/uncommon: URI parameter {unported} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `open.rs:613 open` F/uncommon: _auto_vacuum on a read-only in-memory database -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `open.rs:680 errno_text` T/uncommon: no Go text for errno {n} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `open.rs:685 os_errno` T/uncommon: I/O error without errno: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `open.rs:830 short` X/impossible-in-practice: lock constant out of range -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `open.rs:837 short` T/uncommon: F_GETLK: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `open.rs:860 check_locks` F/uncommon: another process holds a lock on the database -> reproduce SQLite locking (busy handler, SHARED vs RESERVED/PENDING/EXCLUSIVE, `database is locked`) read-only
- `open.rs:892 check_reserved` F/uncommon: another process holds a lock on the database -> reproduce SQLite locking (busy handler, SHARED vs RESERVED/PENDING/EXCLUSIVE, `database is locked`) read-only
- `open.rs:960 open_file` T/uncommon: fstat: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `open.rs:966 open_file` T/uncommon: not a regular file -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `open.rs:974 file_state` T/uncommon: fstat: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `open.rs:982 file_state` T/uncommon: read: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `open.rs:989 file_state` T/uncommon: the -wal is not a regular file -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `open.rs:992 file_state` A(D10)/exotic: the -journal is not a regular file -> D10 (wave 9 A1): read-only in-memory journal recovery; graceful errors for odd journal files
- `open.rs:1019 journal_is_hot` A(D10)/exotic: reading the -journal: {e} -> D10 (wave 9 A1): read-only in-memory journal recovery; graceful errors for odd journal files
- `open.rs:1048 hot_journal_error` A(D10)/exotic: the -journal is a directory -> D10 (wave 9 A1): read-only in-memory journal recovery; graceful errors for odd journal files
- `open.rs:1074 journal_deletable` A(D10)/exotic: a hot journal SQLite could not delete -> D10 (wave 9 A1): read-only in-memory journal recovery; graceful errors for odd journal files
- `open.rs:1148 file_open` F/uncommon: WAL database without locking (nolock or unix-none) -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `open.rs:1172 file_open` F/uncommon: WAL database whose -wal/-shm files SQLite could not create or use -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `open.rs:1202 file_open` F/uncommon: _auto_vacuum on this database -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `open.rs:1215 file_open` A(D10)/uncommon: _locking_mode=EXCLUSIVE on a WAL database or with a journal -> D10 extension (read-only): answer as if go-sqlite3 had applied the pragma, without writing the user's file; confirm D10 covers journal_mode/
- `open.rs:1221 file_open` A(D10)/uncommon: _journal_mode with this database state -> D10 extension (read-only): answer as if go-sqlite3 had applied the pragma, without writing the user's file; confirm D10 covers journal_mode/
- `open.rs:1226 file_open` A(D10)/uncommon: _journal_mode=WAL on an empty database file -> D10 extension (read-only): answer as if go-sqlite3 had applied the pragma, without writing the user's file; confirm D10 covers journal_mode/
- `open.rs:1234 file_open` A(D10)/uncommon: _journal_mode changes the database's journal mode -> D10 extension (read-only): answer as if go-sqlite3 had applied the pragma, without writing the user's file; confirm D10 covers journal_mode/
- `open.rs:1258 file_open` P/uncommon: SQLite open parameters on this platform -> native macOS/Windows implementation of Go's behaviour (D11 approved; not in wave 9 B2's crate list): native implementation of Go's behaviour
- `open.rs:1266 file_open` P/uncommon: SQLite open errors on this platform -> native macOS/Windows implementation of Go's behaviour (D11 approved; not in wave 9 B2's crate list): native implementation of Go's behaviour
- `sqlite.rs:38 re` X/impossible-in-practice: regex: {e} -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlite.rs:51 shadow_tables` X/impossible-in-practice: shadow table list lock poisoned -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlite.rs:110 analyze` X/impossible-in-practice: shadow table list lock poisoned -> internal invariant (cannot fail for valid program state): return an internal error, not a decline, at lift
- `sqlite.rs:451 analyze_with_shadow_tables` X/impossible-in-practice: ddl.ParseReferencedTables: {e} -> ddl::parse_referenced_tables never returns Err / URI templates are compile-time constants
- `tz.rs:22 load_location` T/uncommon: time.LoadLocation with ZONEINFO set -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `tz.rs:50 load_location` T/uncommon: no Go text for errno {n} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `tz.rs:52 load_location` T/uncommon: reading {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `tz.rs:68 load_location` T/uncommon: time.LoadLocation reads $GOROOT/lib/time/zoneinfo.zip -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code

### output-gviz-rs

Exotic T rows: 4 (text 1, bytes 1, parse 1, wire 1).

- `fonts.rs:95 resolve_er_font` F/uncommon: er.font {path}: accepted by freetype's parser but not by fontdb -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `fonts.rs:411 visit_file` T/uncommon: listFonts: cannot read {path} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `fonts.rs:419 visit_file` T/uncommon: listFonts: cannot read {path} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `fonts.rs:501 truetype_parse` F/uncommon: kern version: {version} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `fonts.rs:504 truetype_parse` F/uncommon: kern nTables: 0 -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `fonts.rs:509 truetype_parse` F/uncommon: kern coverage: 0x{coverage:04x} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `fonts.rs:633 parse_subtables` F/uncommon: {name} encoding -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `fonts.rs:647 parse_cmap` F/uncommon: language: {language} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `fonts.rs:670 parse_cmap` F/uncommon: language: {language} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `fonts.rs:681 parse_cmap` F/uncommon: cmap format: {f} -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `gostd.rs:39 path_error` T/uncommon: {op} {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `gostd.rs:51 errno_error` T/uncommon: {op} {path}: errno {errno} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `lib.rs:73 render` X/impossible-in-practice: go-graphviz format {:?} is not rendered by this port -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `lib.rs:113 write_all` T/uncommon: writing the image: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `lib.rs:209 output` T/uncommon: writing stdout: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `render.rs:47 gv_error` F/exotic: graphviz-pure: {e} -> graphviz-pure / resvg / image encoder failure on some input: fix the renderer (Go's go-graphviz renders it)
- `render.rs:217 render_raster_with` F/exotic: rasterizing the SVG: {e} -> graphviz-pure / resvg / image encoder failure on some input: fix the renderer (Go's go-graphviz renders it)
- `render.rs:272 encode_png` F/exotic: encoding the PNG: {e} -> graphviz-pure / resvg / image encoder failure on some input: fix the renderer (Go's go-graphviz renders it)
- `render.rs:275 encode_png` F/exotic: encoding the PNG: {e} -> graphviz-pure / resvg / image encoder failure on some input: fix the renderer (Go's go-graphviz renders it)
- `render.rs:283 encode_jpeg` F/exotic: a {w}x{h} JPEG is larger than the format allows -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `render.rs:298 encode_jpeg` F/exotic: encoding the JPEG: {e} -> graphviz-pure / resvg / image encoder failure on some input: fix the renderer (Go's go-graphviz renders it)
- `render.rs:305 render` F/exotic: an empty <{tag}> element in an HTML label: Graphviz 12.1.2 (go-graphviz) rejects it \ as a syntax error and tb -> empty <tag> in HTML labels: reproduce Graphviz 12.1.2's syntax error and tbls' failure text
- `textfit.rs:147 check` F/exotic: rasterizing the SVG: {e} -> graphviz-pure / resvg / image encoder failure on some input: fix the renderer (Go's go-graphviz renders it)

### output-md-rs

Exotic T rows: 2 (bytes 2).

- `doc.rs:76 write_all` T/uncommon: write {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `doc.rs:159 doc` X/impossible-in-practice: ER images ({}) need an ER image writer -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `doc.rs:185 doc` T/uncommon: write {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `gofs.rs:111 errno_error` T/uncommon: {op} {path}: errno {errno} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `gofs.rs:154 mkdir_all` T/uncommon: MkdirAll of a path with a NUL byte ({path:?}) -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `gofs.rs:206 read_dir_names` T/uncommon: readdirent {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `gofs.rs:229 remove_all` T/uncommon: RemoveAll {path}: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `md.rs:70 emit` T/uncommon: write error: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `md.rs:102 adjust_table` A(D7)/exotic: adjustTable on a short row (Go panics) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `md.rs:753 render_viewpoint_page` A(D7)/exotic: viewpoint without a schema (Go dereferences a nil *Schema and panics) -> D7: print Go's `panic:` first line, exit 2 [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 package]

### output-rs

Exotic T rows: 4 (text 2, bytes 1, parse 1).

- `dot.rs:283 render_table` X/impossible-in-practice: CollectTablesAndRelations returned no table -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `dot.rs:326 render_viewpoint` A(D7)/exotic: return Err(Error::Unsupported(godiag::crash::nil_dereference())); -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `exec.rs:28 emit` T/uncommon: write error: {e} -> map the io::Error to Go's *net.OpError/*PathError text via gosys/gonet (closest faithful text otherwise), same exit code
- `mermaid.rs:117 user_table` X/impossible-in-practice: CollectTablesAndRelations returned no table -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `plantuml.rs:131 user_table` X/impossible-in-practice: CollectTablesAndRelations returned no table -> internal invariant / dispatch already validated (driver kind, authenticator, ER format, fixed queries, compile-time templates); return an in
- `tmpl.rs:90 execute` A(D7)/exotic: return Err(Error::Unsupported(godiag::crash::panic(e))); -> D7 (wave 9 B1, landed): godiag::crash records Go's panic; front door prints `panic:` line, exit 2 (no fallback)
- `tmpl.rs:1367 ptr_method` F/exotic: method receiver is not a tbls schema object -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `tmpl.rs:1428 method` F/exotic: NormalizeTableNames rewriting its argument in place -> port the feature from the Go dependency (pure Rust), prove vs ./tbls

### output-xlsx-rs

Exotic T rows: 4 (wire 3, parse 1).

- `excl.rs:229 open_sheet` F/exotic: sheet name {name:?} holds a character whose NFKC/lowercase key differs between Go and Rust -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:322 go_temp_files_in` F/exotic: xlsx: no free temporary name -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `lib.rs:345 go_temp_files_in` F/exotic: xlsx: no free temporary name -> port the feature from the Go dependency (pure Rust), prove vs ./tbls
- `zip.rs:49 too_big` F/exotic: xlsx archive needs Zip64 records -> port the feature from the Go dependency (pure Rust), prove vs ./tbls

### schema-rs

Exotic T rows: 2 (quote 1, parse 1).

- `json/decode.rs:273 slice` F/exotic: a key given twice merges into a slice whose earlier elements are not kept -> model Go's json slice merge for duplicate keys (earlier elements kept/overwritten as Go)
- `json/decode.rs:327 ptr_structs` A(D7)/exotic: null element in []*{elem_ty} (Go keeps a nil pointer) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `json/decode.rs:414 table` A(D7)/exotic: null element in []*schema.Table (Go keeps a nil pointer) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `json/decode.rs:516 column` A(D7)/exotic: null element in []*schema.Column (Go keeps a nil pointer) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `json/decode.rs:578 relation` A(D7)/exotic: null element in []*schema.Relation (Go keeps a nil pointer) -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `schema.rs:407 collect_inner` A(D7)/exotic: CollectTablesAndRelations recursion deeper than {MAX_COLLECT_DEPTH} (Go overflows its stack on a negative dist -> D7 (wave 9 B1): print Go's `panic: <msg>` first line, exit 2, no Rust panic [crate outside wave 9 B1 ownership: needs a follow-up D7/D8 pack
- `yaml.rs:12 to_yaml_output` X/impossible-in-practice: YAML output (goccy/go-yaml) is not ported byte-exact -> dead code: no caller (YAML output goes through output-yaml-rs); delete
- `yaml.rs:19 table_to_yaml_output` X/impossible-in-practice: YAML output (goccy/go-yaml) is not ported byte-exact -> dead code: no caller; delete
- `yaml.rs:26 unmarshal_yaml` X/impossible-in-practice: YAML input (goccy/go-yaml) is not ported -> dead code: no caller (config YAML goes through goyaml); delete

## 10. Reproducing

The scan, rules and per-site judgements were scratch scripts (deleted). To redo: walk the source roots as in section 1, match the constructors and helpers named there, drop definitions/Display/re-wrapping, then classify; the JSON keeps the literal `decline_text` of each row so a later scan can be diffed by (file, decline_text) rather than by line.
