# Feature parity ledger (wave 11)

One section per work package: every class F row of decline-inventory.json for the package's crates (and any further site where Go succeeds), with its status.

## P2: expressions, templates, YAML, JSON (tbls-expr, gotemplate, goyaml, gojson, schema-rs)

Status keys: **implemented** (test) | **unreachable** (proof; now an internal error, never a fallback) | **OPEN** (still declines; doable in pure Rust, reason). No row needs user approval: everything open is implementable in pure Rust.

| crate | inventory site | behaviour | status |
|---|---|---|---|
| tbls-expr | funcs.rs:844, vm.rs:982 | `get`/index of a time struct with an empty or unexported field name | implemented (FieldByNameFunc ambiguity -> nil / `cannot fetch`; unexported -> reflect error), differential cases in exprprobe run, corpus2 |
| tbls-expr | funcs.rs:1163 | `%s` of composite values in `fromPairs` errors | implemented (`write_s`), differential run vs Go probe |
| tbls-expr | methods.rs:45,52,59,95,113 | method argument of an unexpected type | unreachable: checker + typed call convert arguments (verified `now().Add(1)`, `AddDate`, `In(nil)` = Go); internal error |
| tbls-expr | methods.rs:155,171 | unknown time.Time / Duration method | unreachable: `method_by_name` tables equal the implemented sets; internal error |
| tbls-expr | parser.rs:280 | nil first node in a sequence | unreachable: Go appends only while no error is set and every nil sets one; internal error |
| tbls-expr | parser.rs:302 | expression nesting > 6000 | implemented (no limit; thread stack grows with input), 60,000 nested parentheses = Go |
| tbls-expr | parser.rs:660 | float literal Rust's parser rejects | unreachable after Go's grammar check; mapped to Go's syntax path |
| tbls-expr | (T rows) funcs.rs:423,436,613,879,905,1299; value.rs:256; regex_go.rs:2184; parser.rs:199 | texts/values that are not UTF-8; non-UTF-8 zone names, ZONEINFO, TZ | implemented (`gobytes` escapes; `is_allowed_to_execute_bytes`), tests/bytes.rs (34 cases = Go), gotime::non_utf8_zoneinfo_and_name |
| tbls-expr | (new) whole API | `--when` expression / env values that are not UTF-8 | implemented: `is_allowed_to_execute_bytes(&[u8], &BTreeMap<Vec<u8>,Vec<u8>>)`, tests/bytes.rs; cobra-rs (P1) must call it to close its `--when that is not UTF-8` decline |
| gotemplate | exec.rs:119 | break/continue reaching the top at run time | unreachable: parser rejects them outside `{{range}}` per definition; internal error |
| gotemplate | exec.rs:371 | range over a func | implemented for non-iterators (Go's `range can't iterate over` error); iterator funcs unreachable (no tbls value is one) |
| gotemplate | exec.rs:405 | `{{template}}` recursion > 300 (Go 100,000) | OPEN: needs the command on a large stack (front door, P1) and the limit raised |
| gotemplate | exec.rs:509, parse.rs:735,740, exec.rs:991 | complex / imaginary constants and complex parameters | implemented (`fmt.Sscan`, simplifyComplex, `(0+1i)` printing), corpus 0 declines |
| gotemplate | exec.rs:998 | float32 parameter | implemented (`SetFloat` rounding) |
| gotemplate | fmt.rs:786 | float32 / complex64 printing | OPEN (no tbls value or FuncMap function is float32; needs strconv 32-bit shortest) |
| gotemplate | fmt.rs:840 (G) | printing addresses | implemented (fixed placeholders), corpus compared with addresses masked (145 cases) |
| gotemplate | fmt.rs:1053 | `%s/%q/%x/%#v` of byte slices | OPEN (no tbls value is a []byte) |
| gotemplate | fmt.rs:1058, funcs.rs:127 | nil-ness of empty slices | OPEN: the data model (output-rs, schema-rs) must record Go nil vs empty |
| gotemplate | funcs.rs:173,189 | comparing uncomparable interfaces / other types | OPEN |
| gotemplate | exec.rs:724, funcs.rs:366,438 | zero values of struct/map element types | OPEN |
| gotemplate | funcs.rs:505,551 | slicing beyond len with unknown capacity | OPEN: needs Go's capacities from the data model |
| gotemplate | funcs.rs:534 | slicing a string inside a UTF-8 sequence | OPEN: value model holds Rust strings (needs byte strings, as tbls-expr's gobytes) |
| gotemplate | funcs.rs:679 | unknown builtin name | unreachable: builtins dispatch on the fixed table; internal error |
| gotemplate | parse.rs:235,682 | template / parenthesis nesting > 2,000 | OPEN: needs a large stack (front door, P1) |
| gotemplate | strconv.rs:130 | hexadecimal float constants | implemented (atofHex port), corpus `0x1p4` = Go |
| gotemplate | (T) exec.rs:144, parse.rs:103 | error in a template whose name holds `%` | OPEN: errorf must keep format and arguments (65 call sites) |
| gotemplate | (T) strconv.rs:336 | string constant with invalid UTF-8 | OPEN (byte strings, as funcs.rs:534) |
| goyaml | decode.rs:953,1187; token.rs:266,297 | hex floats at the overflow boundary | implemented (atofHex rounding), decode::tests::closed_declines |
| goyaml | decode.rs:1248 | alias making a pointer to an anchored value | implemented (pointer to a copy), closed_declines; Go `tbls out -t md` with such config = 0 |
| goyaml | decode.rs:1585 | alias of a typed anchored struct/slice/map into interface{} | unreachable for tbls types (only interface{} field is Format's, in an all-bool anonymous struct); internal error |
| goyaml | decode.rs:257 | `fmt.Sprint` of a `!!timestamp` with an offset (time.Local) | implemented via tbls_expr::gotime; config-rs corpus: 10 former declines now identical (42,833 identical) |
| goyaml | decode.rs:812 | integer token with a float value | unreachable (scanner types integers by ToNumber); internal error |
| goyaml | decode.rs:1338 (A, D8) | duplicate keys from a merge key | implemented (smallest key), closed_declines |
| goyaml | decode.rs:756, format.rs:211, parser.rs:870,1925 | nesting deeper than the port recurses | OPEN: needs a large stack (front door, P1); config-rs corpus: 5 cases |
| goyaml | parser.rs:940 | re-parse of a group starting with a comment | OPEN |
| goyaml | ast.rs:468 | block scalar re-indentation cutting a UTF-8 sequence | OPEN: needs Go bytes in output-yaml-rs |
| goyaml | (T) decode.rs:1224 | `!!binary` that is not UTF-8 into a string | OPEN: needs Go bytes carried in config-rs (P1) |
| goyaml | (G) format.rs:92,109 | token chain loops | unreachable (finite acyclic token list); internal error |
| gojson | (T) lib.rs:91,138 | syntax error quoting runes beyond Latin-1 | implemented (Go's IsPrint tables), tests/syntax.rs::never_unsupported_beyond_latin1 |
| schema-rs | json/decode.rs:327,414,516,578 (A, D7) | `null` in tables/columns/relations/functions/viewpoints/indexes/constraints | implemented: Go's nil-dereference crash after a successful decode (every Go command panics; verified), schema::tests::null_elements_crash_like_go |
| schema-rs | json/decode.rs:327 (nil kept) | `null` in enums/labels/triggers/viewpoint groups | OPEN: Go succeeds (JSON/YAML/config/xlsx print `null`, Markdown crashes); needs nil elements in the model and the output crates (P3, output-yaml-rs owner) |
| schema-rs | json/decode.rs:273 | duplicate key merging into a longer slice of a reused value | OPEN: needs Go's backing-array tail kept across decodes |
| schema-rs | schema.rs:407 (A, D7) | CollectTablesAndRelations depth | implemented: explicit stack, no limit (distance 100,000 = Go); negative distance with a relation = Go's stack-overflow crash; tests long_positive_distance_completes, negative_distance_with_relations_is_go_stack_overflow |
| schema-rs | yaml.rs:12,19,26 (X) | dead YAML stubs | deleted (no caller) |
| schema-rs | json/mod.rs:15,24 (T) | gojson marker; reader disagreeing with Go's check | implemented (marker never produced; gojson's tree used as fallback) |

## P4: SQLite (crates/sqlite-catalog, drivers-sqlite-rs)

Every class F row of `decline-inventory.json` for the two crates, plus the further sites found
in the code (A rows still declining, setup-dependent opens). Proof: the Go probe
(go-sqlite3 v1.14.53, tags `sqlite_fts5 sqlite_json1`) against the same files; tests named
below. `w11` = `drivers-sqlite-rs/tests/w11.rs` (155 databases, Go answers in
`tests/fixtures/w11/expected.jsonl`), `open` = `tests/open.rs` (2,361 DSN cases, now 0
declined allowed), `w11_open` = `tests/w11_open.rs`, harness = `tests/fixtures/open/generator`.

| crate | file:line (inventory) | Go behaviour | status |
|---|---|---|---|
| sqlite-catalog | gostmt.rs:141 | a table/index name spliced into `PRAGMA ...(`name`)` that becomes SELECT/BEGIN/INSERT/... is run by go-sqlite3 (first step of each statement; writes included) | NEEDS USER APPROVAL: needs an SQL engine with writes; BEGIN changes later queries' connection state (`cannot start a transaction within a transaction`) |
| sqlite-catalog | lib.rs:207 | WITHOUT ROWID table without PRIMARY KEY | X: the load reports `PRIMARY KEY missing on table` first; internal error |
| sqlite-catalog | lib.rs:213 | PK column index | X: PK terms are columns (`expressions prohibited in PRIMARY KEY`); internal error |
| sqlite-catalog | lib.rs:448 | PRIMARY KEY flag on a column outside the key | implemented: `pk` = nCol+1 as SQLite's loop leaves it (lib.rs `xinfo_cols`) |
| sqlite-catalog | lib.rs:487, resolve.rs:444 | views the parser could not build (opaque) | implemented: the parser's depth guard now reports SQLite's `Recursion limit`; expression height `Expression tree is too large (maximum depth 1000)` at parse and across inlined views (w11 `deep/e_50_400`) |
| sqlite-catalog | lib.rs:692 | PRAGMA on the temp schema via a spliced name | implemented (temp holds only its schema table) — w11 `exp/spl0`, `spl5` |
| sqlite-catalog | lib.rs:723 | other PRAGMAs via spliced names | implemented for read-only queries (page_count, page_size, user_version, application_id, schema_version, freelist_count, encoding, auto_vacuum, journal_mode, database_list, table_list, index_xinfo, collation_list, compile_options, function_list, pragma_list, module_list, flags) — w11 `exp/spl*`; NEEDS USER APPROVAL: setters and pragmas that write or read every row (integrity_check, foreign_key_check, optimize, wal_checkpoint, incremental_vacuum, `x = v`) |
| sqlite-catalog | lib.rs:762 | statement with parameters | X: the driver binds parameters only to its fixed statements; internal error |
| sqlite-catalog | resolve.rs:455/535/631/1812 | nesting deeper than the guards | implemented: SQLite's limits are now reproduced before the guards (expression height 1000 incl. inlined views, VIEW/subquery nesting 1000, parser `Recursion limit`); the guards are internal errors |
| sqlite-catalog | resolve.rs:982 | CTE expansion with 1000+ cursors | implemented: nNestSel = nTab (`VIEWs and/or subqueries nested too deep`) |
| sqlite-catalog | resolve.rs:996 | recursive CTE without non-recursive term | X: the leftmost SELECT is never recursive; internal error |
| sqlite-catalog | resolve.rs:1900 | parameter in a view | implemented: the load reports `parameters are not allowed in views` (w11 `exp/param_view*`); parameters in CHECK/generated columns `parameters prohibited in ...` |
| sqlite-catalog | resolve.rs:1901 | RAISE() in a view | implemented: the Go build lists the view's columns (w11 `exp/raise_view*`); in CHECK it is `RAISE() may only be used within a trigger-program` |
| sqlite-catalog | schema.rs:826 | REAL schema column | implemented: `%!.17g` with sqlite3FpDecode's round trip (`text::real_text`, test `real_text_matches_sqlite`, w11 `exp3/*`) |
| sqlite-catalog | schema.rs:820 (T) | BLOB in a UTF-16 database's schema | implemented: translated from UTF-16 (w11 `exp/u16blob*`) |
| sqlite-catalog | schema.rs:989 | CREATE TEMP in sqlite_schema | implemented: loads into main (w11 `exp/temp_*`) |
| sqlite-catalog | schema.rs (further) | CREATE TABLE AS, root page 1, triggers (AFTER on view, INSTEAD OF on table, temp./aux. table, root page, body syntax error), NULLS FIRST/LAST, CHECK/generated resolution (unknown functions tolerated at load, aggregates, subqueries, non-deterministic, qualified names), non-constant DEFAULT, `already exists` before a syntax error | implemented with SQLite's texts (w11 `exp/ctas`, `exp2/*`, 62/62) |
| sqlite-catalog | vtab.rs:51 | fts3tokenize with arguments | implemented (`unknown tokenizer: x`) — w11 `exp/tok*` |
| sqlite-catalog | vtab.rs:58 | eponymous module declared as a table | implemented: `no such module: X` — w11 `exp/epo*` |
| sqlite-catalog | vtab.rs:974 (+939..969) | fts5 config version/table; a `%_config` that is a view or virtual table: go-sqlite3 runs `SELECT k, v FROM 'main'.'<t>_config'` (any statement a view holds) and keeps the last `version` row (`sqlite3_value_int`) | implemented: `invalid fts5 file format (found N, expected 4 or 5) - run 'rebuild'`, `vtable constructor failed: t`, sqlite3_value_int of the version — w11 `exp/f5*` (incl. `exp/f5cfgview`, now identical); views and virtual tables (ADR-029 point 2): a read-only evaluator of the resolved statement (`src/eval/`: FROM/joins of every kind, WHERE, GROUP BY/HAVING, aggregates, windows, compounds, ORDER BY/LIMIT, CTEs incl. recursive, subqueries, SQLite's value semantics, conversions and functions; fts3/fts4/fts5/single-node rtree scans; planner-dependent orders detected) — `tests/fts5cfg.rs`: 215 Go-recorded databases, 207 identical, 8 `Unsupported` (listed); 59,610 random expressions vs SQLite 3.53.1, 0 unexplained differences. Still `Unsupported` (fallback): `version` rows that disagree in an order SQLite's query planner chooses (index scans, join loop order), the LIMIT-subquery flattening, UTF-16 databases, JSON, date/time and `pragma_*` functions — `research/fts5-config-view.md` (evidence, alternatives, estimates) |
| sqlite-catalog | vtab.rs:649 | fts4 `content=` view or virtual table | implemented: the column names of `SELECT *` (w11 `exp/f4c*`, open fixture `fts4_content_view`) |
| sqlite-catalog | vtab.rs:1151..1180 | rtree shadow tables | implemented: getNodeSize / rtreeSqlInit texts (`no such table`, `no such column`, `undersize RTree blobs`, `table main.X has N columns but 2 values were supplied`, `cannot modify X because it is a view`, aux `a0` columns) — w11 `exp4/*`, vtab corpus 153/153 + 188/188 |
| drivers-sqlite-rs | open.rs:592 | vfs=unix-dotfile | implemented: dot-file lock (`<db>.lock`), busy wait, nested connection `database is locked` (open 246/303, w11_open `dotfile_lock_held_elsewhere`) |
| drivers-sqlite-rs | open.rs:596 | `modeof=`, `readonly_shm=` | implemented (stat error `disk I/O error: <errno>`, mode of new/empty files; read-only `-shm`) — open 304, w11_open `modeof_sets_the_mode_of_a_new_file` |
| drivers-sqlite-rs | open.rs:613, 1202 | `_auto_vacuum` (read-only, empty, auto-vacuum, WAL, journal) | implemented (open 364..627: no-op, `attempt to write a readonly database`, second connection `database is locked`) |
| drivers-sqlite-rs | open.rs:860, 892 | another process's locks | implemented: busy handler (`_busy_timeout`, SQLite's delays), RESERVED makes the journal not hot, `-shm` locks of a live WAL reader/writer read as recovery (lock_cases 9/9, adv_lock 14+2, adv_lock_nolock 4+3) |
| drivers-sqlite-rs | open.rs:1148 | WAL without locking (nolock, unix-none) | both fail: `unable to open database file: no such file or directory` (Go's text) — open 445/446 |
| drivers-sqlite-rs | open.rs:1172 | WAL side files SQLite cannot open/create | implemented with Go's texts (adv_cases as nobody 108/108 identical) |
| drivers-sqlite-rs | open.rs:1215..1234 (A) | `_locking_mode`, `_journal_mode` | implemented (EXCLUSIVE in WAL or after a write: `database is locked`; read-only: `disk I/O error: bad file descriptor`; conversions answered) — open 371..600 |
| drivers-sqlite-rs | open.rs:1258/1266 (P) | Windows | implemented natively (winFullPathname via `path::absolute`, read/write then read-only open, FormatMessage texts, same pragma model); other processes' locks are not probed on Windows (live check) |
| drivers-sqlite-rs | goscan/tz rows | Scan conversions, `ZONEINFO` / `$GOROOT` zip zone sources, zone file size | implemented (`go_format_float_g`, `parse_go_int`, `tz::zip_entry`) |
| drivers-sqlite-rs | sqlite.rs:133 (A, D3) | non-UTF-8 text when the calling command cannot print Go's bytes | depends on cmd-rs/outputs (`schema_rs::gostr::allow_go_bytes`); the driver answers whenever the command allows it |
| drivers-sqlite-rs | open.rs:210 (found by the P4 verifier) | a DSN query pair that decodes to bytes that are not UTF-8 (`?foo=%ff`: ignored; `_loc`/`_mutex`/`_busy_timeout`/... with such a value: Go's `Invalid ...` text holding the bytes) | implemented in the driver (`go_parse_query`; values carried as `gostr` escapes; zone file names and `strconv.Quote` as bytes) — unit test `open::tests::query_values_that_are_not_utf8`; through the front door still blocked upstream by `datasource_rs::dburl` (`u.url.query()` is `Unsupported`), cross-package |
| both | files Go writes | WAL checkpoint and `-wal`/`-shm` removal at close, hot-journal rollback (D10 approved read-only), `_journal_mode` conversion (header bytes 18/19), `_auto_vacuum` page 1 / incremental flag, page 1 of an empty file, `-wal`/`-shm`/dot-lock creation | NEEDS USER APPROVAL: outputs and errors are identical; the files are read, not written (can be implemented in pure Rust as header/page writes under SQLite's lock protocol if the user wants the side effects) |

## P11 Databricks (drivers-databricks-rs, wave 11, 2026-12-11)

Tests: `tests/closures.rs` (`dsn_driver_options`, `user_agent_entry_and_native_decimal_are_sent`, `kernel_backend_as_in_the_default_go_build`, `zerolog_formats`, `redirects_are_followed_as_go_does`, `arrow_zstd_and_unhandled_types`, `timestamps_in_the_session_location`, `google_id_strategy`, `ipv6_host_in_the_thrift_endpoint`), `tests/u2m.rs` (`u2m_browser_sign_in`), `tests/replay.rs` (fixtures `dsn_31`, `dsn_32`, `host_metadata_bad_type`, `unsupported_fk_unknown_parent`, `unsupported_telemetry_enabled` now compared with Go), `tests/recorded.rs` (complex map keys, binary into string), front-door harness `tests/tools/frontdoor.py` vs `./tbls`.

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| drivers-databricks-rs | arrow.rs:449 | nesting too deep | implemented: 100,000 levels on a 1 GiB-stack thread (`arrow::with_big_stack`); deeper = Go's stack overflow (D7) |
| drivers-databricks-rs | arrow.rs:452, 670 | dictionary-encoded field / dictionary batch | implemented as Go: `arrow row scanner unhandled type dictionary<...>` before any value (Go fails too) — `arrow_zstd_and_unhandled_types` |
| drivers-databricks-rs | arrow.rs:477, 519, 546, 561, 640 | unsigned ints, float16, decimal256, date64, other Arrow types | implemented as Go: `databricks: driver error: databricks: failed creating column value container: databricks: arrow row scanner unhandled type <type>` (Go fails too) — `arrow_zstd_and_unhandled_types` |
| drivers-databricks-rs | arrow.rs:686 | ZSTD-compressed record batch body | implemented (ruzstd) — `arrow_zstd_and_unhandled_types` |
| drivers-databricks-rs | lib.rs:138 | DATABRICKS_LOG_LEVEL info/debug/trace events | implemented: Go writes none (tbls' `drivers/databricks` init sets zerolog's global level to Disabled; checked with `./tbls`); events kept behind `zlog::GLOBAL_DISABLED`; ConsoleWriter format for the init line: `zlog::init_lines_for` — `zerolog_formats` |
| drivers-databricks-rs | sdk.rs:214 | `skip_verify` in a profile | implemented (`InsecureSkipVerify` transport for the SDK clients); live TLS check pending |
| drivers-databricks-rs | sdk.rs:457 | `#` in a Unity Catalog table name | implemented (fragment not sent, as Go) |
| drivers-databricks-rs | sdkauth.rs:413, sqlgo.rs:600, 874, 2206 | HTTP redirects | implemented (gohttp follows as Go; plain test transport `plain_client_do`) — `redirects_are_followed_as_go_does` |
| drivers-databricks-rs | sdkauth.rs:550 | Azure Resource Manager error | implemented (`mapAzureResourceManagerError`) |
| drivers-databricks-rs | sdkauth.rs:1156 | `Retry-After` HTTP date | implemented (`http.ParseTime` via tbls_expr::gotime) |
| drivers-databricks-rs | sqlgo.rs:212 | databricks-sql-go DSN options (incl. `userAgentEntry`) | implemented — `dsn_driver_options`, `user_agent_entry_and_native_decimal_are_sent`, replay `dsn_31` |
| drivers-databricks-rs | sqlgo.rs:219 (A, D8) | several session parameters | implemented (key order) — replay `dsn_32` |
| drivers-databricks-rs | sqlgo.rs:1095 | IPv6 / unusual endpoint host | implemented (Go's endpoint string and URL error) — `ipv6_host_in_the_thrift_endpoint` (checked with `./tbls`) |
| drivers-databricks-rs | sqlgo.rs:1143 | Reyden (KP001) warehouse / kernel backend | implemented as Go's default build (kernel not compiled in: Go's joined error; Reyden cache; `useKernel`/`tokenCache` errors) — `kernel_backend_as_in_the_default_go_build` |
| drivers-databricks-rs | sqlgo.rs:2041 | Arrow result without an Arrow schema | implemented (`tTableSchemaToArrowSchema` fields) |
| drivers-databricks-rs | sqlgo.rs:176 (A, D1e) | OAuth U2M browser sign-in | implemented (`src/u2m.rs`) — `u2m_browser_sign_in` |
| drivers-databricks-rs | sdkauth.rs:1630, 1639 (A, D1d) | `google-credentials`, `google-id` | implemented (`src/google.rs` on crates/gcpauth) — `google_id_strategy`; service-account JWT ID tokens and live Google endpoints: live check pending |
| drivers-databricks-rs | sdkcfg.rs (further) | `%(name)s` in `[__settings__] default_profile`, non-UTF-8 config files, negative `rate_limit`, SPOG hosts | implemented |
| drivers-databricks-rs | arrow.rs:831, 836, 843, sqlgo.rs:2003, thrift.rs:181, sqldb.rs:301 (G/A) | unparsable TIMESTAMP, non-UTF-8 strings/bytes, `timezone` locations | implemented (zero time + log as Go; ADR-018 bytes; Go's time parsing) — `timestamps_in_the_session_location`, recorded fixtures |
| drivers-databricks-rs | driver.rs:420, 432 (G) | FK to a table that is not analyzed | out json/yaml/md/dot/plantuml/mermaid/config identical to Go (dangling relation kept on the column, not listed); Go's `doc`/`diff`/`out -t xlsx` panic on the nil table — needs schema-rs + output crates to raise the D7 crash (reported) |
| drivers-databricks-rs | sdk.rs:281, sdkauth.rs:574..604 (G) | request-dump texts | deterministic: Go's error text without the `Request log` dump (random traceparent); front-door harness strips Go's dump |

### P11 verifier (wave 11)

Re-checked against databricks-sql-go v1.19.0 / arrow-go v12.0.1 sources and Go probes (arrow-go reader over corrupt LZ4/ZSTD bodies; schemas nested 1,000 to 2,000,000 levels). Tests in `tests/closures.rs`.

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| drivers-databricks-rs | sqlgo.rs:2074 (T in inventory) | Arrow batch row count differs from the declared `rowCount` | was an error; Go succeeds (rows past the declared count are never scanned; missing rows fail only that row's `rows.Next`, unchecked by tbls): implemented as Go (rows concatenated across batches, cut at `CountRows`, deferred row error) — `unreadable_batches_fail_the_row_not_the_query` |
| drivers-databricks-rs | sqlgo.rs make_scanner (new) | batch decode errors / unhandled types at query time | was an error of the query; Go reads batches lazily in `loadBatchFor`, so tbls goes on without the rows: implemented (deferred to the row; batches past the last declared row not read; schema still read when the scanner is made) — `unreadable_batches_fail_the_row_not_the_query` |
| drivers-databricks-rs | sqlgo.rs cloud_fetch_rows (new) | CloudFetch file with fewer rows than its link / download or decode error | was an error of the query; implemented as a deferred row error as Go |
| drivers-databricks-rs | arrow.rs:747, 759 (A in inventory) | compressed buffer shorter than its length prefix, corrupt LZ4/ZSTD frame | was a recorded Go crash (exit 2); arrow-go's `Reader.next` recovers it: error `arrow/ipc: unknown error while reading: <cause>` (exit 1) — `arrow_reader_panics_are_recovered_errors` |
| drivers-databricks-rs | arrow.rs:449 (F) | nesting | corrected: record loading has arrow-go's 64-level limit (`nested type limit reached`, error); schemas deeper than 100,000 levels no longer crash or fail ("bad schema field"): no batch = no rows (Go reads them up to about 1,000,000 levels), a batch = the nesting error — `arrow_reader_panics_are_recovered_errors` |
| drivers-databricks-rs | arrow.rs read_field (new) | Arrow field name that is not UTF-8 | was "bad schema field"; implemented (ADR-018 bytes; JSON `\ufffd` as Go) |
| drivers-databricks-rs | arrow.rs:836 (A) | nested JSON of strings that are not UTF-8 | corrected: Go writes the escape `\ufffd` per invalid byte (was a raw U+FFFD) |

### P2 verifier (wave 11)

Re-checked against the Go source (text/template, fmt, goccy/go-yaml v1.19.2) and Go 1.27 probes; tests in `crates/gotemplate/tests/closed_sites.rs` unless noted.

| crate | inventory site | behaviour | status |
|---|---|---|---|
| gotemplate | fmt.rs:786 | float32 / complex64 printing | implemented (32-bit shortest, `%b %x` with 23 mantissa bits), closed_sites_match_go |
| gotemplate | fmt.rs:1053 | `%s %q %x %X %v %d %#v` of byte slices | implemented (`fmtBytes`, `[]byte` at top level, `[]uint8` inside composites), closed_sites_match_go |
| gotemplate | funcs.rs:173 | `eq` of interfaces holding the same uncomparable type | Go fails too: Go's exact `error calling eq: runtime error: comparing uncomparable type []string`, closed_sites_match_go |
| gotemplate | funcs.rs:189 | `==` on kinds with no data arm | unreachable (callers reject uncomparable kinds first); internal error |
| gotemplate | fmt.rs sort_map (exec.rs:365) | map keys of struct/complex/pointer/interface kinds | implemented (`fmtsort.compare`; pointer and mixed-interface order deterministic, G), closed_sites_match_go |
| gotemplate | fmt.rs (new) | `String`/`Error` method that panics | implemented (`catchPanic`: `%!v(PANIC=String method: msg)`) |
| gotemplate | fmt.rs (new) | `printf` precision above 100,000 (`%.999999f`) | implemented (exact expansion padded), large_float_precision_is_formatted |
| gotemplate | exec.rs:724, funcs.rs:366,438 | zero value of a struct element/parameter | implemented when the type lists `field_types` (closed_sites_match_go, `index` of a missing `map[string]S` key); tbls has no such map or parameter (output-rs map types: `map[string]string`, `map[string]interface {}`; struct-typed params: none) |
| gotemplate | exec.rs:144, parse.rs:103 (T) | error in a template whose name holds `%` | both fail; message keeps the name as written (Go garbles it: `a%!d(string=index)b`), percent_in_template_name_is_a_go_error |
| gotemplate | exec.rs:405 | `{{template}}` recursion > 300 | implemented with `set_stack_budget` (Go's `exceeded maximum template depth (100000)`; adversarial corpus on 1 GiB = 2,840/2,840), template_depth_limit_is_gos, corpus::adversarial_large_stack; OPEN until the front door (P1) runs commands on a large stack and calls it |
| gotemplate | parse.rs:235,682 | template / parenthesis nesting > 2,000 | parse: implemented (own thread sized by the text, no limit); execution: as exec.rs:405 (stack-position check), deep_nesting_parses_and_executes_with_a_stack_budget |
| gotemplate | funcs.rs:534, strconv.rs:530 | bytes that are not UTF-8 in strings | OPEN: needs byte strings in the value model and writers that unescape (P3) |
| gotemplate | fmt.rs:1058, funcs.rs:127,505,551 | nil-ness / capacity of slices | engine implemented; OPEN in the data (output-rs `maybe_nil_slice`, P3) |
| goyaml | decode.rs:756, format.rs:211, parser.rs:870,1925 | nesting / document count past the port's recursion | implemented with `goyaml::set_stack_budget`, parser::tests::deep_nesting_with_a_stack_budget; OPEN until the front door (P1) calls it on a large stack |
| goyaml | parser.rs:940 | comment token in parseToken | unreachable (every entry parses with mode 0; comments filtered before grouping; `CommentToMap` unused by tbls); internal error |
| goyaml | scanner.rs:200 (`bad`, 8 sites) | scanner invariants (reslice beyond written data, multi-line state, no progress) | OPEN: not yet proven unreachable (missing from the P2 close report) |
| goyaml | decode.rs:1224, ast.rs:468 | bytes that are not UTF-8 (`!!binary` into string, block scalar cut in a rune) | OPEN: needs Go bytes through config-rs / output-yaml-rs |
| schema-rs | json/decode.rs:327, 273 | `null` in enums/labels/triggers/groups; duplicate-key slice tail | OPEN (as P2 close report) |

## P12: cloud and remote sources (drivers-bq-rs, drivers-spanner-rs, datasource-rs, datasource-http-rs, datasource-github-rs; wave 11, 2026-12-11)

Status keys as in P2. No row needs user approval. One site waits for a byte-path runner in cmd-rs (P1, marked BLOCKED); the verifier closed the `%FF` site.

| crate | inventory site | behaviour | status |
|---|---|---|---|
| datasource-github-rs | auth.rs:216 | gh `config.yml` / `hosts.yml` in full YAML (anchors, aliases, flow, tags, block scalars, duplicates; invalid YAML or a non-mapping root means no config) | implemented: `src/ghyaml.rs` on vendored libyaml-safer patched to yaml.v3's scanner; `ghyaml::corpus_matches_yaml_v3` (1,561 docs = Go's go-gh probe; seeds 2-4 4,500 docs in scratch), `auth` gh_config tests |
| datasource-github-rs | auth.rs:270 | GitHub App auth (`GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, `GITHUB_APP_PRIVATE_KEY`, installation detection, token refresh, ghinstallation error texts) | implemented: `src/app.rs` (RS256 via gcpauth), tests `app::repaired_keys`, `links`, `access_tokens` |
| datasource-github-rs | client.rs:459 | base URL with user info (Basic auth precedence, `Referer` without user info) | implemented, client tests |
| datasource-github-rs | client.rs:853 | rate-limit reset time in `time.Local` | implemented (`gotime::unix_string_local`), gotime tests (UTC, Asia/Tokyo, year 10000) |
| datasource-github-rs | (T/G) client.rs timeouts, decode, godecode timestamps | 30 s client timeout texts (headers / body), number-at-end rule, RFC 3339 errors | implemented; json_corpus 1,500/1,500 identical, 0 declined; timestamps vs `tests/fixtures/timestamp_go.txt` |
| datasource-rs | datasource.rs:369 | `json://` on a FIFO / device | implemented (`read_first_value_incrementally`), test `fifo_json_source` |
| datasource-rs | datasource.rs:549,672,775 | non-ASCII DSN keys/values (dynamodb env names, sqlserver keys/`encrypt`) | implemented (`src/gocase.rs`, Go's simple case mapping), test `gocase::as_go`, `dynamodb_non_ascii_key`, dsn corpus 6,536 records 0 mismatches |
| datasource-rs | (T) neturl bracketed hosts, path errors, PATH not UTF-8, windows LookPath | Go's `netip` texts, gosys errno words, byte-wise PATH search, `safeexec.LookPath` | implemented, neturl tests, `non_utf8_path_entries_are_searched` |
| datasource-rs | (X) http/github analysis | `http(s)://`, `github://` routed by the caller | implemented as `Analysis::HttpResource` / `GitHubContent` |
| datasource-rs | neturl.rs:138 | percent-decoding to bytes that are not UTF-8 (`%FF`); `%#v`/`%q` of byte DSNs (P1's open item) | implemented by the verifier: `src/gobytes.rs` (ADR-018 escapes), Go-byte escaping/quoting/case mapping/key order; tests `neturl::bytes_that_are_not_utf8`, `gobytes::round_trips`, `esc` (0 unsupported), dsn corpus (135 records no longer declined, 0 mismatches); front door vs `./tbls`: `pg://...?application_name=a%FFb` same schema JSON, `%#v` texts identical. Driver wire bytes: see P12 verifier note |
| datasource-rs | datasource.rs `Found::Bytes` | `tbls-driver-*` in a PATH directory that is not UTF-8 | BLOCKED: found (collision-free `gobytes` escapes now), but cmd-rs `extdriver` runs `goexec::run_capture_stdout(&str)`; needs `goexec::run_spec` with `gobytes::unescape(bin)` (P1); reported |
| datasource-http-rs | (G) lib.rs | colliding canonical headers, read-split syntax errors, value then body failure, write/TLS-alert and timeout races, unsolicited bytes | implemented deterministically (one of Go's outcomes, D8), tests `read_failure`, `colliding_header_keys_are_sent_in_key_order` |
| drivers-bq-rs | api.rs:73 | universe domain with any characters | implemented (`resolve_relative` = `googleapi.ResolveRelative`, Go's panic for an unparsable base), test `resolve_relative_as_go` |
| drivers-bq-rs | api.rs:411 | HTTP redirects | implemented (<= 10 hops, Referer, auth on each hop), replay test `redirects_and_project_detection` |
| drivers-bq-rs | bq.rs:103 | `*detect-project-id*` | implemented (`detect.ProjectID`: env, credentials JSON, metadata), replay test `redirects_and_project_detection` |
| drivers-bq-rs | (T) logging zone, non-UTF-8 bodies, gensupport floats, max attempts | tbls-expr `time.Local`; lossy text; Go's error order | implemented; json_corpus 3,953 identical, 0 declines; replay 65/65 |
| drivers-spanner-rs | env.rs:100 | `GRPC_GO_LOG_SEVERITY_LEVEL=WARNING/INFO` (+ verbosity, JSON formatter) | implemented (`src/grpclog.rs`), tests `grpclog::levels`, `resolver_state_text`; emulator: INFO 72 lines and INFO+verbosity 99 308 lines = Go's multiset; refused-connection retry lines: one channel's (Go's count varies run to run) |
| drivers-spanner-rs | env.rs:186 | proxies of any scheme, without port, configuration errors | implemented (CONNECT, :443, grpc-go's delegating_resolver error) |
| drivers-spanner-rs | (T, Go succeeds) env.rs | DirectPath (public endpoint off GCE), location API, auto tagging, universe endpoint, gax `gcp.client.request` warnings, any local zone, empty emulator host | implemented, scripted replay 78 identical 0 declined |
| drivers-spanner-rs | (T) grpc.rs/rows.rs/proto.rs | grpc-go statuses for transport anomalies, wrong value kinds, malformed protobuf | implemented (Go's texts), scripted replay `SCRIPTED_DECLINED` empty |

P12 verifier note (2026-12-11): DSN values holding Go bytes reach the drivers as `gobytes` escapes (as argument bytes already did). Checked against `./tbls` on the live containers: `pg://...?application_name=a%FFb` succeeds identically; `my://root:mypass@localhost:33308/testdb%FF` succeeds in Go but fails in Rust (`Unknown database 'testdb?'`) because drivers-mysql-rs writes the escape's UTF-8 instead of byte 0xFF in the handshake; `pg://.../testdb%FF` and `my://...?x=%FF` fail in both with different server texts. Open for the driver owners (P7 mysql/postgres; same for mssql, clickhouse, snowflake): write `datasource_rs::gobytes::unescape(..)` bytes for user, password, database and parameter values; cmd-rs (P1) should print a run whose analysis holds escapes as Go's bytes (ADR-018), as it does for escaped runs. `sq:` file names holding such bytes stay `Unsupported` in datasource-rs (test `percent_decoded_bytes_in_driver_dsns`): drivers-sqlite-rs would otherwise create a file under another name than Go's (lift with P4's byte open).

## P7: PostgreSQL + MySQL (drivers-postgres-rs, drivers-mysql-rs; wave 11, 2026-12-11)

Proof: Go `./tbls` vs the front door through fault-injecting proxies in front of PostgreSQL 15
(`drivers-postgres-rs/tests/probes/w11_proxy.py.txt`, `w11_cmp.sh.txt`: connection closes,
resets and FATAL at chosen queries, RowDescription types rewritten so lib/pq decodes and
reads binary formats), environment/file cases (`w11_cmp2.sh.txt`), the crates' live suites
(PostgreSQL 117 cases, MySQL 142 checks incl. `maria_binary` with Go's bytes) and unit tests.
No row needs user approval: everything is implemented in pure Rust (`getpwuid_r` through
`libc`, an OS binding).

| crate | file:line (inventory) | Go behaviour | status |
|---|---|---|---|
| drivers-postgres-rs | pq/scan.rs:70 (F) | lib/pq decodes bool, int2/4/8, float4/8, bytea, timestamp[tz], date, time[tz] before `Scan` (`convertAssign` into string/uint64/bool/arrays) | implemented (`pq/value.rs`); tests `value::tests::decodes_like_lib_pq`, `converts_like_database_sql`, `scan::tests::decoded_types_into_strings`, `bool_scans_like_database_sql`; proxy probes 46011-46022 identical to Go |
| drivers-postgres-rs | pq/conn.rs:1616 (F) | prepared statements read bytea/int/uuid columns in binary format (`decideColumnFormats`, `disable_prepared_binary_result`) | implemented (format codes sent, `binaryDecode`); proxy probes 46016, 46024-46026 identical (46024: Go's panic first line, exit 2) |
| drivers-postgres-rs | pq/conn.rs:570 (F) | `hostaddr` with an IPv6 zone is dialed | implemented (gonet zone); probes `hostaddr=fe80::1%lo`, `::1%lo` identical |
| drivers-postgres-rs | pq/conn.rs:1003 (F) | TLS over a UNIX socket when the server answers `S` | implemented (`Plain::Unix` under gohttp TLS); unix fake server: 2 of 3 identical, 1 differs only in the peer name of `read unix @->...` (Go prints getpeername; needs `gonet::unix` to expose it) |
| drivers-postgres-rs | pq/conn.rs:133, 712, 142 (G/T) | database/sql retries on `driver.ErrBadConn` (FATAL, EOF, nothing written); OpError texts otherwise | implemented (`pq::conn::Db`); probes 46001, 46003-46008 identical incl. connection counts |
| drivers-postgres-rs | pq/conn.rs:736 (G) | per-table queries on the pool's second connection (another server with several hosts) | implemented: queries run there as in Go; `tests/second_conn_offline.rs` `second_connection_on_another_host_answers` |
| drivers-postgres-rs | pq/conn.rs:752 (D8) | `load_balance_hosts=random` shuffles hosts | implemented (random order, `rand.Shuffle`); probe identical output |
| drivers-postgres-rs | pq/conn.rs:764, 860; config.rs:862 (D8) | run-time parameters / unknown service settings in map order | implemented: byte order (one of Go's orders); probe `unknown setting "aaa"` identical |
| drivers-postgres-rs | pq/conn.rs:792 (G) | `prefer-standby` with no host: Go retries for ever | deterministic: error after the second round |
| drivers-postgres-rs | pq/conn.rs:486, 490; config.rs:551, 555 (T, Go succeeds) | `.pgpass` / service file lines of 64 KiB+ and bytes that are not UTF-8 | implemented (`bufio.Scanner` stop; U+FFFD per byte in `splitFields`; Go bytes); 6 probes identical |
| drivers-postgres-rs | config.rs:245 (T, Go succeeds) | `PG*`/`HOME`/`USER` values that are not UTF-8 | implemented (Go bytes, ADR-018 gate shared with sqlite: needs cmd-rs `allow_go_bytes`, P1) |
| drivers-postgres-rs | config.rs:440 (T, Go succeeds) | empty/NUL run-time parameter names | implemented (sent as lib/pq writes them) |
| drivers-postgres-rs | config.rs:453-463 (T, Go succeeds) | `user.Current()` via cgo `getpwuid_r` (NSS) | implemented (`pq/passwd.rs`); probes as uid 4242 (`user: unknown userid 4242`) and 65534 identical |
| drivers-postgres-rs | pq/array.rs:171, scan.rs:79, conn.rs:130 etc. (D3) | values, error texts, protocol text that are not UTF-8 | implemented (Go bytes; ADR-018 gate) |
| drivers-postgres-rs | D7 rows (array dims 0, readBuf, empty bool, BackendKeyData, verify-ca without certs) | Go panics | implemented: Go's first line, exit 2; tests `buf::tests::panics_like_go`, `conn::tests::malformed_server_errors_panic_like_go`; probe 46023 |
| drivers-postgres-rs | (wave 9) fips140=only | lib/pq MD5 / short-key SCRAM HMAC panic | implemented (D7 first line, exit 2) |
| drivers-mysql-rs | goversion.rs:40, 99 (F) | go-version segment errors and pre-release comparison (`x` wildcard) | implemented; test `goversion::tests::parse_and_compare` |
| drivers-mysql-rs | unixsock.rs:23, 35, 147 (F/T/P) | unix sockets with NUL/`@` names, other platforms | implemented through `gonet::unix` |
| drivers-mysql-rs | goscan.rs:85, 88; proto.rs:270, 1346 (D3/T) | values, names, error texts that are not UTF-8; floats; `time.Time` | implemented; live `maria_binary` = Go's output with `allow_go_bytes`; tests `text_values_like_go`, `gobytes::tests::floats_like_go` |
| drivers-mysql-rs | proto.rs:1288, 1298 (G) | database/sql retries after `ResetSession` / closed connections | implemented (log line + retry) |
| drivers-mysql-rs | proto.rs:443, 1092 (G/T) | read/write timeouts | implemented (Go's `i/o timeout` texts; sub-µs deadlines fail at once) |
| drivers-mysql-rs | proto.rs:645, 657 (D8) | system variables in map order | implemented: byte order |
| drivers-mysql-rs | proto.rs:1326 (T, Go succeeds) | `LOCAL INFILE` (file sent with `allowAllFiles=true`) | implemented (`handle_in_file_request`) |
| drivers-mysql-rs | proto.rs:1321, 1415 (X) | multiple result sets | implemented anyway (NextResultSet, discardResults) |
| drivers-mysql-rs | proto.rs:1697, 1703 (X/T) | long data parameters, execute packet too large | implemented (`COM_STMT_SEND_LONG_DATA`, `ErrPktTooLarge`) |
| drivers-mysql-rs | proto.rs:1177 (T) | packets out of sequence | implemented (`[warn]` log, `commands out of sync`) |
| drivers-mysql-rs | proto.rs:1153 (T) | zlib errors | implemented (Go's zlib/flate texts; byte offset approximate) |
| drivers-mysql-rs | dsn.rs:593-638 (T) | `loc` with `ZONEINFO`/`GOROOT` | implemented (`tbls_expr::gotime::load_location_named`) |
| drivers-mysql-rs | auth.rs:53, 144 (T/D7) | non-RSA server key (panic), OAEP errors | implemented (Go's `interface conversion` panic; Go's rsa checks); tests `pkix_keys_like_go`, `oaep_like_go` |
| drivers-mysql-rs | proto.rs:473, 476 (T) | `udp`/`ip`/`unixgram`/`unixpacket` networks (Go waits for a handshake that never comes) | meaningful error, exit 1 (deterministic) |
| drivers-mysql-rs | (wave 9) fips140=only | `mysql_native_password` SHA-1 panic, RSA-OAEP SHA-1 error | implemented |

## P2R: residue of P2 (tbls-expr, gotemplate, goyaml, gojson, schema-rs, new crates/gostack; front-door thread in app/src/main.rs; wave 11, 2026-12-11)

Closes every row the P2 sections above leave OPEN. No row needs user approval. Tests named below (`cargo test` in the crate); Go answers from Go 1.27.3 probes (`text/template`, goccy/go-yaml v1.19.2, tbls' `schema` package, `./tbls`).

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| app + crates/gostack | (front door) | Go grows goroutine stacks to 1 GB | implemented: `app/src/main.rs` runs the command on a 1 GiB `main` thread (256/64 MiB, then the caller's thread if none can start); `gostack::has_room` reads the thread's real bounds (pthread_getattr_np / pthread_get_stack*_np / GetCurrentThreadStackLimits) — gostack tests `the_large_thread_has_about_a_gib`, `recursion_stops_at_the_end_of_the_stack` |
| gotemplate | exec.rs:405 | `{{template}}` recursion past 300 | implemented: Go's 100,000 limit always (`exceeded maximum template depth (100000)`); `set_stack_budget` removed — closed_sites `template_depth_limit_is_gos`, corpus `adversarial_large_stack` (2,840/2,840, 0 declined) |
| gotemplate | parse.rs:235,682 | template / parenthesis nesting | implemented: Go's `max expression depth exceeded` (10,000 parens); other nesting is limited only by the stack: past it Go's `fatal error: stack overflow` (godiag crash, exit 2) — `deep_nesting_parses_and_executes_on_a_large_stack`, `nesting_past_the_threads_stack_is_gos_stack_overflow` |
| gotemplate | funcs.rs:534, strconv.rs:530 | slicing a string inside a UTF-8 sequence; `"\xff"` constants; template text and data that are not UTF-8 | implemented: byte strings in the value model (`gobytes`: `schema_rs::gostr` escapes; len/index/slice/eq/lt/printf `%s %q %x %.Ns %Ns`/html/js/urlquery/print/range errors/lexer `U+FFFD`), `Template::parse_go_bytes`, `execute_bytes`, `Val::go_bytes_string` — tests/bytes.rs (20 cases = Go byte for byte) |
| gotemplate | fmt.rs:1058, funcs.rs:127 | nil-ness of empty slices the data does not record | implemented: such a slice is nil (`append` from nil, how tbls builds slices; `Val::is_nil`); exact when the caller sets `maybe_nil: false` — `unrecorded_capacity_and_nil_ness_follow_append_from_nil` |
| gotemplate | funcs.rs:505,551 | slicing past the length with an unrecorded capacity | implemented: Go's `append` capacity (`growslice`: `nextslicecap`, size classes, malloc headers; `value::go_append_cap`, 44 probe values) and the zero elements `append` leaves — `append_capacity_is_gos`, `unrecorded_capacity_and_nil_ness_follow_append_from_nil` |
| gotemplate | exec.rs:724, funcs.rs:366,438 | zero value of a struct type without `field_types` | unreachable for tbls (no map with struct elements, no struct parameter in tbls' funcs/methods): internal error naming the type (caller bug), never a fallback |
| gotemplate | fmt.rs:806, 1060 | float formatting error; `String` method returning no value | unreachable (`format_float_bits` never fails; Go methods always return a string): internal errors |
| gotemplate | funcs.rs:173,189; fmt.rs:786,1053 | uncomparable comparisons; float32/complex64; byte slices | implemented by the P2 verifier (above); re-run green |
| goyaml | decode.rs:756, format.rs:211, parser.rs:870,1925 | nesting / document count past the port's recursion | implemented: limited only by the thread's stack (1 GiB at the front door), then Go's stack overflow (godiag, exit 2) — `deep_nesting_on_a_large_stack` (10,000 levels/documents), `deep_nesting_past_the_stack_is_gos_stack_overflow` |
| goyaml | scanner.rs:199 (`bad`, 8 sites) | scanner invariants | unreachable, proofs in the `bad` doc comment (notSpaceCharPos/obuf/source bounds, `removeRightSpaceFromBuf` only outside multi-line, `idx+1 < len` for a found tab, multi-line readers only in `scanMultiLine`); "no progress" is a Go hang (G): deterministic internal error |
| goyaml | decode.rs:1224 (now 1065) | `!!binary` that is not UTF-8 into a string | implemented: Go's bytes as `gostr` escapes — `closed_declines` (`/w==` -> `\xff`, = Go) |
| goyaml | ast.rs:468 | block sequence re-indentation cutting a rune | implemented: Go's bytes as escapes — `block_sequence_string_cut_inside_a_rune_keeps_gos_bytes` (3 fuzz-found inputs = Go) |
| goyaml | encoder.rs:156 | `MarshalYAML` output without a body | Go dereferences nil: godiag nil-dereference crash (D7) |
| goyaml | decode.rs:1338 | merge-key duplicate keys | implemented earlier (D8, deterministic); unchanged |
| schema-rs | json/decode.rs:327 (nil kept) | `null` in enums / schema, table, column labels / triggers / viewpoint groups | implemented in schema-rs: decoded (`Schema::nil_elements`, `holds_nil_elements`), JSON output prints `null` — `kept_nil_elements_print_as_null` (4 fixtures = `./tbls out -t json`); viewpoint label filtering over a nil label is Go's nil-dereference crash (`filter.rs` `match_labels`), json_errors corpus 12,433 identical, 0 mismatched. OUTPUTS (P3) must consult `nil_elements()`: Go prints `null` in YAML/config, crashes in Markdown (enums, labels) and xlsx (triggers) |
| schema-rs | json/decode.rs:273 | a key given twice merging into a slice's backing-array tail | implemented: tails kept per JSON pointer (`Decoder::tails`) — `duplicate_keys_merge_into_the_backing_array_tail` (= Go) |
| tbls-expr | lib.rs `stop` | `Outcome::Unsupported` / `BytesOutcome::Crash` | never produced (expr-lang recovers every panic); the dead "Go crashes here" branch removed; variants kept for callers (cmd-rs, cobra-rs) |

### P2R verifier (wave 11)

Re-checked every P2R line against the Go source (goccy/go-yaml v1.19.2, text/template, `schema/schema.go`) and differentially against `./tbls`; fixes below.

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| goyaml | decode.rs:756 (`step_in`) | go-yaml's `maxDecodeDepth` (10000): Go fails with `exceeded max depth` (P2R had dropped the old cap and silently succeeded past it) | implemented: every `stepIn` counts, `getArrayNode`'s transient level included, the level is left again on error (Go's deferred `stepOut`, `castToTime` swallows the error) — `decode::tests::exceeded_max_depth_as_go` (Go probe: `[`x9999 ok / 10000 fails into interface{}, `{a:` 4999/5000, `[]interface{}` 9998/9999); end to end `tbls doc -c` = `./tbls` at the exact boundaries (flow/block sequences and maps, merge keys: `failed to load config file: exceeded max depth`, exit 1) |
| app + gostack | (front door) | recursion Go completes in its 1 GB stack | implemented: the command thread reserves the largest of 16/8/4/2/1 GiB, 256/64 MiB the OS grants (Rust frames are up to ~10x Go's; 1 GiB was not enough: Go parses and runs 100,000 nested `{{if}}{{with}}` pairs, the port failed with Go's stack-overflow crash) — gotemplate `closed_sites::go_depth_fits_the_command_thread` |
| gotemplate | parse.rs:235,682 | parse thread for deep templates | implemented: parses on the caller's thread when it has the room, else on a thread of the estimate or the largest `gostack::LARGE_STACKS` size the OS grants (the estimate alone was refused above memory and fell back to 64 MiB) — same test |
| schema-rs | schema.rs:417 (A, D7) | `CollectTablesAndRelations` with a negative distance (`er.distance: -1`) | implemented: Go's recursion ends when no cycle of relations is reachable (a relation without parent columns is linked one way); only a reachable cycle is Go's stack-overflow crash (it was: any relation) — `negative_distance_without_a_reachable_cycle_completes_as_go`; `./tbls doc` with such a schema: identical Markdown |

Not closable in these crates (outputs, P3): templates with Go bytes and `null` elements now succeed in the engine/model but output-rs/output-yaml-rs/output-md-rs/output-xlsx-rs still write placeholders (see the P2R report). Until P3 uses `Template::execute_bytes` and `Schema::nil_elements()`, these differ from `./tbls` (before P2R they fell back to Go): `{{ "a\xffb" }}` in a custom template (Go writes byte 0xFF, Rust U+10FFFF), `tbls out -t yaml` of `null` enums/labels/triggers/viewpoint groups (Go `- null`), `tbls out -t md` of `null` enums/labels (Go crashes).

## P1 Core CLI, config, process (app, cmd-rs, cobra-rs, config-rs, cmdutil-rs, crates/gosys, goexec, gostdio, godiag, goslog; wave 11, 2026-12-11)

Front-door proof: `rust/cmd-rs/tests/probes/w11_p1_probe.py` (vs `./tbls`, Rust run with
`TBLS_RUST_NO_FALLBACK=1`: 88 cases, 86 identical; the 2 others are listed below: a SQLite byte path (P4) and
xlsx under RLIMIT_FSIZE (ADR-028 text)), `rust/cobra-rs/tests/probes/argv_bytes.py` (1,526
cases: 1,470 identical, 0 declined, 56 known: datasource-rs dburl dump text), `argv_bytes_adv.py`
(1,257 cases, 0 declined, 0 mismatched), `rust/scripts/stdio_harness.py` RLIMIT_FSIZE modes (792:
774 identical, 18 known = xlsx, ADR-023/028), config-rs `tests/w11_p1.rs` (2,100 Go-recorded cases).

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| app | units/cmd.rs:25 | `golog::init` failing (DATABRICKS_LOG_LEVEL on a terminal, unreadable zone) | implemented: `golog::init` is infallible — w11_p1_probe `golog-*` (6 cases incl. `script` pty) |
| app | units/cmd.rs:35 | loader message holding U+10FF80..U+10FFFF in an escaped run | implemented: collision-free escapes (`argbytes`), messages pass through — argv_bytes `utf8-escape-range-*`, w11_p1_probe `real-*` |
| app | units/cmd.rs:46 | loader message that is not UTF-8 | implemented: `Error::Go(escape_bytes(..))`, cobra-rs unescapes the warning — argv_bytes `ext-*` families |
| cmd-rs | commands.rs:22 | `--when` that is not UTF-8 | implemented: `when_outcome_bytes` (tbls-expr bytes API, `os.Environ()` bytes) — w11_p1_probe `when-*` |
| cmd-rs | commands.rs:38/43 | flags/arguments that are not UTF-8 (`escaped_guard`) | implemented: guard removed, every value used as Go's bytes — argv_bytes (all families), w11_p1_probe `sqlite-table-*`, `real-out-bytesarg` |
| cmd-rs | commands.rs:137 | `out -t config` with a byte DSN/doc path | implemented: schema put into the escape convention (`gobytes::to_go_bytes`), output-yaml-rs quotes Go's bytes — w11_p1_probe `out-config-bytes`, `cfg-env-bytes` |
| cmd-rs | commands.rs:407 | user templates in an escaped run | implemented: guard removed (template errors are text, unescaped as the run's convention) — argv_bytes `doc-*` |
| cmd-rs | commands.rs:421 | schema holding U+10FF80..U+10FFFF in an escaped run | implemented: `gobytes::to_go_bytes` escapes that text byte by byte (file names keep its bytes) — argv_bytes_adv (`x\u{10FF80}y` schema), `gobytes::tests` |
| cmd-rs | commands.rs:594 | `diff` with a byte DSN/doc path | implemented: masked DSN on bytes (`gourl`), doc path walked at Go's bytes — w11_p1_probe `diff-bytes*` |
| cmd-rs | golog.rs:22 | ConsoleWriter on a terminal | implemented (`golog::console_line`, `NO_COLOR`) — `golog::tests::console_writer_lines`, w11_p1_probe `golog-console*` |
| cmd-rs | golog.rs:27 | unreadable local zone | implemented: `tbls_expr::gotime` Local (TZ, /etc/localtime, zoneinfo dirs, embedded tzdata, UTC) — `golog::tests::json_lines_in_local_time`, w11_p1_probe `golog-badzone`, `golog-tzfile` |
| cmd-rs | source.rs:185 | SQL Server/Azure env value that is not UTF-8 | implemented: read with U+FFFD (no valid tenant/id/secret holds such bytes; Go sends the bytes and fails too) — no Go-success case exists |
| cmd-rs | source.rs:224/227 | DSN that is not UTF-8 (non-json, dsn.tls) | implemented for every source except SQLite file paths: the DSN goes through datasource-rs and the drivers with its escapes — argv_bytes `*-dsn-*`; **SQLite path of bytes: still stops** (drivers-sqlite-rs opens the name's UTF-8; one-line change in P4's `open.rs`: `parse_uri(&schema_rs::gostr::unescape(name))`, then drop the stop in `source.rs`) |
| cmd-rs | source.rs:255 | doc path that reads as JSON text | implemented (Go's `AnalyzeJSONStringOrFile` of the path bytes) — w11_p1_probe `docpath-json-text` |
| cmd-rs | (wave 9) commands.rs | ls/lint/coverage over a schema holding text that is not UTF-8; `--table`/`--include` bytes on it | implemented (ADR-018 applied to every command; Scope + `unescape_buffer`; config-rs filters in a Scope) — w11_p1_probe `sqlite-*` (4 databases x 12 commands) |
| cmd-rs | (wave 9) commands.rs:192/412 | RLIMIT_FSIZE with `doc` / `out -t xlsx` | implemented in cmd-rs (EFBIG is a write error); `out -o` = Go — w11_p1_probe `fsize-out-json`, `fsize-doc` (cmd-rs turns output-md-rs's `write <path>: <io error>` into Go's text, `commands::write_error_tests`); xlsx text differs as ADR-028 documents (Go fails while staging) |
| cmd-rs | (wave 9) commands.rs:220 | xlsx `-o` write failure | implemented: Go's `write <path>: <errno>` |
| cmd-rs | (wave 9) commands.rs:200 | xlsx temp-dir error with a non-UTF-8 TMPDIR | cmd-rs maps escaped texts to `Fail::GoBytes`; **output-xlsx-rs `dir_text` returns `Unsupported` for such a TMPDIR on its error path (P3: escape the dir text)**; the success path works |
| cobra-rs | cli.rs:177 (G) | empty argv | deterministic: Go's `panic: runtime error: index out of range [0] with length 0`, exit 2 (Linux 5.18+ passes `[""]`, so only other systems) |
| cobra-rs | cli.rs:180 (G) | program named `cobra.test` | implemented: arguments ignored as cobra does |
| cobra-rs | cli.rs:185 | `__complete` with bytes | implemented — `complete::tests::escaped_words`, w11_p1_probe `complete-*` (7) |
| cobra-rs | cli.rs:382 | root `--when` with bytes | implemented — w11_p1_probe `when-root` |
| cobra-rs | complete.rs:378 | PATH not UTF-8 in completion | implemented (PATH bytes, goexec on every OS) — `complete_cases::path_with_replacement_character` |
| cobra-rs | lib.rs:236 | argument holding U+10FF80..U+10FFFF | implemented (collision-free escaped run) — argv_bytes `utf8-escape-range-arg` |
| cobra-rs | external.rs (Windows) | subcommands not `.exe`/`.com` or relative | implemented natively (goexec CreateProcessW runner, ErrDot for a bare name); needs a live Windows check |
| config-rs | config.rs:290/300/311 | environment values not UTF-8 / holding U+10FF80.. | implemented (`process_env` returns Go's bytes as escapes) — w11_p1_probe `cfg-env-*`, `when-env` |
| config-rs | config.rs:533 | escaped run with a config file holding U+10FF80.. | implemented (the file is read normally; expansion runs in the escape convention) — argv_bytes `utf8-escape-range-config` |
| config-rs | gourl.rs:295 | IP-literal URL host | implemented (`netip.ParseAddr` port with Go's error texts) — `tests/w11_p1.rs` (43 URLs) |
| config-rs | gourl.rs:494 | URL.String not UTF-8 | implemented (`gourl` on bytes) — `tests/w11_p1.rs`, w11_p1_probe `diff-bytes` |
| config-rs | pluralize.rs:359/379 | Go's simple case mapping | implemented (verified table of Go 1.27's `unicode.ToLower/ToUpper`) — `tests/w11_p1.rs` (2,057 words) |
| config-rs | pluralize.rs:410/478 | byte slicing (`token[:1]`, `word[index-1:index]`) | implemented (bytes, `strings.Map` U+FFFD) — `tests/w11_p1.rs` |
| config-rs | interpolate.rs:158 | `${VAR:off:len}` cutting a character | implemented (bytes) — w11_p1_probe `cfg-env-cut` |
| config-rs | expand.rs (quote_once) | `strconv.Unquote` yielding bytes | implemented (`strconv.Quote` of bytes) |
| gosys | filepath.rs:557-607, oserror.rs:45 | getwd/abs of bytes, errno without text | implemented (bytes; every errno text total) — `filepath::w11_tests`, w11_p1_probe `cwd-bytes*` |
| goexec | sys.rs, win.rs | setup/NUL/wait failures, Windows non-UTF-8 | Go's texts (`fork/exec <path>: <errno>`, `wait: ...`, `read \|0: ...`) — `tests::nul_bytes_are_go_errors` |
| goslog | sink.rs, prelude.rs | stderr writes | through `gostdio::print` (Go's os.Stderr semantics) |

## P10 Snowflake (drivers-snowflake-rs; wave 11b, 2026-12-11)

Status keys as above; NEEDS USER APPROVAL: none. OPEN: the Windows WAL append above (shared-crate change in gosys). Tests are in `rust/drivers-snowflake-rs` (unit tests `src/*`, `tests/*`); differential runs against Go `./tbls`: 55 replay cases at `tracing=trace` and 16 easy-logging cases (scratch harness, see the crate README "Logging").

| crate | inventory site | behaviour | status |
|---|---|---|---|
| drivers-snowflake-rs | auth.rs:444 | SPCS token (`SNOWFLAKE_RUNNING_INSIDE_SPCS`, `/snowflake/session/spcs_token` as `SPCS_TOKEN`) | implemented (`auth::spcs_token`, login body), replay suite |
| drivers-snowflake-rs | auth.rs:645 | `TOKENACCESSOR` | implemented: Go's info line, then the nil-dereference crash (D7, exit 2) |
| drivers-snowflake-rs | conn.rs:88,91,106 | easy logging (`clientConfigFile`, `SF_CLIENT_CONFIG_FILE`, `sf_client_config.json` in exe dir / `$HOME`) | implemented (`src/easylog.rs`), `tests/logging.rs::easy_logging_config_file`, 16 differential cases (files and lines identical but for the ADR-019 telemetry request and `%p`) |
| drivers-snowflake-rs | conn.rs:130 | `connectionDiagnosticsEnabled` (diagnosis, exit 0) | implemented (`src/diagnosis.rs`: allowlist, DNS, `checkProxy`, HTTP/HTTPS checks on the configuration's Snowflake transport with its OCSP/CRL check, peer certificate details via a `VerifyPeerCertificate` hook, `fetchCRL`), `diagnosis::tests::{missing_allowlist,formats_match_go,fetch_crl_lines}`; verifier differential vs Go `./tbls` with a local TLS server + CRL (9 runs: debug/info/trace, CRL ADVISORY/ENABLED/no memory cache, OCSP fail-open/closed): identical except below and Go's random backoff. OPEN (shared crate, P5): `createDiagnosticDialContext`'s remote-IP info line needs a dial hook in gohttp |
| drivers-snowflake-rs | conn.rs:148 | `tracing=trace/debug/info/warn` | implemented (`src/log.rs` + lines at Go's sources across the crate), `tests/logging.rs`, replay at trace: identical but goroutine order (multiset-equal) and Go's random backoff |
| drivers-snowflake-rs | convert.rs:372 | `strings.ToUpper` of a non-ASCII column type | implemented (`gofmt::to_upper`, Go case tables), gofmt unit tests |
| drivers-snowflake-rs | convert.rs:394,454,460 | DECFLOAT with a null field, `DataType.String()` of decimal/struct, MAP in Arrow | implemented (`arrow.rs` type model, `convert::arrow_cell`), replay arrow cases |
| drivers-snowflake-rs | credcache.rs:136 | `strings.ToLower` with special mappings | implemented (`gofmt::to_lower`) |
| drivers-snowflake-rs | ocsp.rs:183,453 | OCSP cache-server / PrivateLink retry URL needing escapes | implemented (`url.URL.String()` via gohttp::url), `ocsp::tests::ocsp_host_urls` |
| drivers-snowflake-rs | ocsp.rs:217 | `strings.ToLower` of a non-ASCII cache server URL | implemented (`gofmt::to_lower`) |
| drivers-snowflake-rs | rest.rs:468 | `getResultUrl` needing escapes | implemented (full URL escaped like Go) |
| drivers-snowflake-rs | transport.rs:122,130,172 | host/port forms, `HTTP_PROXY` for http:// | unreachable in tbls: only the test double `PlainHttp` had them; tbls uses `GoHttp` (gohttp: every URL form, proxies); internal error in the double |
| drivers-snowflake-rs | wif.rs:664 (T row, Go succeeds on AWS) | WIF AWS role chaining (`workloadIdentityImpersonationPath`) | implemented (awscore AssumeRole provider per role; sends `DurationSeconds=900`, Go omits it: same credentials use) |
| drivers-snowflake-rs | wif.rs:724 (T row, Go succeeds on AWS) | `workloadIdentityAwsUseOutboundToken` (STS GetWebIdentityToken) | implemented (`wif::web_identity_token`, awscore client + awsQuery), `wif::tests::xml_token` |
| drivers-snowflake-rs | okta.rs:380,408 | HTML entities / malformed numeric references | implemented (Go's entity table, `unescapeEntity` port), `okta::tests::html_unescape_matches_go` |
| drivers-snowflake-rs | oauth.rs:126,135,240 | Content-Type parameters, `expires_in` via `json.Number` | implemented, `oauth::tests::media_type_matches_go`, `expires_in_matches_go` |
| drivers-snowflake-rs | non-UTF-8 env / tokens / keychain / SAML / form bodies (config.rs:848, wif.rs:290, keyring.rs:54, okta.rs:341, oauth.rs:178,187) | Go strings with raw bytes | implemented (ADR-018 Go-bytes strings) |
| drivers-snowflake-rs | Go `credentialsStorage` package init (not inventoried) | `$HOME/.cache/snowflake` (0700) created when the driver starts | implemented (`credcache::package_init` in `Db::open`), easy-logging differential file trees; for non-Snowflake commands this is P1's (init of every Go tbls run) |
| drivers-snowflake-rs | ocsp.rs:544 (G) | GET fallback after an asn1 error in an OCSP response | implemented by the verifier (`Validator::fallback_get`: gohttp's `asn1: structure error ...` / `asn1: syntax error ...` texts, or a gohttp `Unsupported`, take Go's warn lines and GET retry; plus the missing `StatusCode from OCSP Server`, `OCSP Status from server`, `OCSP response did not validate` lines) |
| drivers-snowflake-rs | conn.rs:148 (verifier) | `tracing` lines of the CRL validator (`crl.go`, ~45 sites) and OCSP validator (`ocsp.go`: cache missed, OCSP Server, Fetching/Host lines, cache file/server lines, base-transport lines, responder detail, malformed cache entries) were missing | implemented by the verifier (Go texts at Go's source lines; `createTransport`'s OCSP init lines moved before the base transport's; OAuth and WIF transports now log `createTransport`); CRL revoked entries keep `RevocationTime`/`ReasonCode` for the revocation warn line; differential vs Go (above) identical, malformed-cache warnings identical as a multiset (Go map order, D8). Not written: the CRL cleaner's hourly debug lines (`time.Now()` with monotonic reading) |
| drivers-snowflake-rs | browser.rs:812,843 (verifier) | accept errors on the sign-in listeners were internal errors | implemented by the verifier: net/http's temporary-error retry with its standard-logger line and Go's `accept tcp <addr>: accept4: <errno>` text; OAuth socket: warn `error creating socket. ...` then the timeout, as Go — `browser::tests::accept_errors_match_go` |

## P6: cloud credentials (crates/awscore, crates/azidentity, crates/gcpauth; wave 11b, 2026-12-11)

Status keys as above; NEEDS USER APPROVAL: none (every open item is implementable in pure Rust; they are OPEN, each an error with a meaningful text, not a decline). Verifier (wave 11b): login refresh, WS-Trust and Regional Access Boundary implemented; the 6 gcpauth mTLS/S2A/DirectPath/X.509 rows remain OPEN, so P6 does not meet feature parity yet. Tests: `cargo test` in each crate (gcpauth with `--features gohttp`: `tests/go_oracle.rs` 182 Go-recorded scenarios, 0 mismatches); awscore through `drivers-dynamo-rs/tests/aws.rs` (155 Go-recorded cases identical).

| crate | inventory site | behaviour | status |
|---|---|---|---|
| awscore | creds.rs:341 | expired `aws login` session: refresh via signin `CreateOAuth2Token` with a DPoP proof | implemented (verifier, `login.rs`: signin v1.13.1 model + endpoint rules, ES256 DPoP per attempt, AccessDenied texts, token validated and rewritten 0600; non-PEM `dpopKey` = Go's nil-dereference crash, D7, which is what dynamo fixture `login_session_expired` exercises) — `login::tests::{refresh_as_go,refresh_errors_as_go,indent_as_go}` (DPoP signature verified with the JWK) |
| awscore | http.rs:107 | 307/308 redirects (`limitedRedirect`) | implemented (bodiless requests followed, bodies returned as Go without `GetBody`; Location errors) — `http::tests::redirects_as_go` |
| awscore | sjson.rs:675 | `date-time` / `http-date` JSON timestamps | implemented (smithy layouts, joined errors) — `client::tests::http_date_errors_as_go`, `sjson::try_parse` |
| awscore | (not inventoried) client.rs endpoint discovery, body read errors, Date warning, negative `max_attempts`; xml.rs directives / repeated attributes / CDATA outside root / syntax errors; time.Time members; non-UTF-8 env/bodies; HOME unknown; nameless section; SSO float overflow | Go succeeds or fails with its texts | implemented — `xml::tests::syntax_errors_as_go`, `imds::tests::{times_as_go,role_list_limits_as_go}`, `sso::tests::{cached_token_time_error_as_go,cached_token_overflow_is_ignored_as_go}`, `awscfg::tests::{section_without_name_as_go,home_dir_never_fails}`, `env::tests::non_utf8_values_keep_their_bytes_for_paths`; endpoint discovery is G (deterministic: regular endpoint) |
| azidentity | cert.rs:23, cert.rs:38 | PKCS#12 certificates (with / without password) | implemented (`pkcs12.rs`, x/crypto `ToPEM`) — `pkcs12::tests::*` |
| azidentity | creds.rs:304 | `AZURE_REGIONAL_AUTHORITY_NAME` (incl. TryAutoDetect via `REGION_NAME` / IMDS) | implemented (`msal.rs` region) — `msal::tests::with_tenant_rebuilds_the_authority` |
| azidentity | msal.rs:293 | ADFS / dSTS authorities | implemented (`AuthorityType`, tenant checks, ADFS assertion RS256/x5t) — `msal::tests::with_tenant_rebuilds_the_authority` |
| azidentity | msal.rs:586 | `expires_on` date forms | implemented — `msal::tests::token_responses` |
| azidentity | pipeline.rs:93, 104 | `retry-after-ms` / `Retry-After` (seconds or HTTP date) | implemented — `pipeline::tests::retry_after_as_go` |
| azidentity | (not inventoried) Azure CLI / azd / PowerShell credentials; interactive browser; device code; Azure Pipelines; on-behalf-of; MI Service Fabric / Arc / ML / Cloud Shell; `AZURE_SDK_GO_LOGGING=all` | approved D1/ADR-020 flows and Go-succeeds paths | implemented — `devtools::tests::*`, `public::tests::*`, `mi::tests::*`, `azlog::tests::*`, `creds::tests::default_chain_selection` |
| azidentity | (not inventoried) UsernamePassword with a federated user realm | WS-Trust 1.3 (MEX discovery, RST, SAML bearer grant) | implemented (verifier, `wstrust.rs`; request envelope byte-identical to Go's `xml.Marshal`, MEX/SAML read with encoding/xml merge semantics, checked against MSAL v1.8.0 defs run in Go) — `wstrust::tests::{federated_flow_as_go,request_message_as_go,mex_documents_as_go,saml_assertions_as_go}` |
| gcpauth | apiimpersonate.rs:68 | `GOOGLE_CLOUD_UNIVERSE_DOMAIN` with impersonation (self-signed JWT base) | implemented — go_oracle scenarios |
| gcpauth | apiimpersonate.rs:183, authlib.rs:832 | non-ASCII `expireTime` | implemented (Go's general parser text) — `gotime::tests::rfc3339` |
| gcpauth | authlib.rs:154 | `GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED` (Regional Access Boundary lookups and header) | implemented (verifier, `rab.rs`: SA / GCE / workload / workforce / impersonation-target configs and their Go construction errors; background lookup with Go's retry, cache and cooldown; header never on the first request, as Go; Spanner sends `x-allowed-locations`, BigQuery needs P12 to call `ClientAuth::regional_access_boundary`) — `rab::tests::{configs_as_go,header_as_go}` |
| gcpauth | authlib.rs:311, oauth2lib.rs:488 | gdch_service_account | implemented (format checks, then Go's `credentials: STSAudience must be set for the GDCH auth flows` on tbls' path; x/oauth2 JWT source) — go_oracle (gdch cases now match Go) |
| gcpauth | external.rs:474 | external_account, AWS source | implemented (`awssubject.rs`: IMDSv2, SigV4) — `awssubject::tests::*` |
| gcpauth | external.rs:522 | external_account, executable source | implemented (`execsubject.rs`) — `execsubject::tests::*` |
| gcpauth | external.rs:538 | external_account, X.509 source (mTLS to STS) | OPEN (verifier: still a Go-succeeds failure): gohttp already has client certificates (`tls::Config` certificates); missing are the workload `certificate_config.json` loader and a client-certificate field on gcpauth's `http::Request` / `GoHttpTransport`; error `... X.509 certificate credential source is not implemented in this build of tbls` |
| gcpauth | keys.rs:157, 164, 166 | EC / Ed25519 / multi-prime and every x509 parse text | implemented — `keys::tests::{ec_keys_sign_as_go,ed25519_and_x25519_as_go,empty_key_texts}` |
| gcpauth | lib.rs:168, 181, 199, 205, 234, 239 | S2A, `GOOGLE_API_USE_MTLS_ENDPOINT=always`, client certificate sources, DirectPath on Compute Engine, mTLS impersonation client | OPEN (verifier: still Go-succeeds failures): mTLS needs the certificate sources (workload config, SecureConnect `cert_provider_command`) in gcpauth plus the mTLS endpoint and client certificate wired into the BigQuery/Spanner transports (P12); S2A needs the S2A handshaker protocol and DirectPath ALTS + the GCE handshaker service, both large pure-Rust ports; errors `<feature> is not implemented in this build of tbls` (kept: sending without the client certificate would silently downgrade authentication); off-GCE DirectPath and absent certificate sources follow Go's normal path |
| gcpauth | oauth2lib.rs:223 | id_token in a JWT-bearer response (`jws.Decode`) | implemented — go_oracle scenarios |
| gcpauth | oauth2lib.rs:436 | OAuth client (web/installed) files: nil 3-legged handler | implemented (Go's nil-dereference crash, D7) |
| gcpauth | oauth2lib.rs:495 | external_account / impersonated / authorized-user through x/oauth2 | implemented (auth-lib providers) — go_oracle scenarios |
| drivers-mssql-rs | azuread.rs:346, 352 | connector arms for the new azidentity credentials | shared-crate change for P8: call `azidentity::new_azure_cli_credential`, `new_azure_developer_cli_credential`, `new_interactive_browser_credential`, `new_device_code_credential`, `new_azure_pipelines_credential`, `new_on_behalf_of_credential_with_*` |

## P5 HTTP/TLS/DNS (crates/gohttp, crates/gonet; wave 11c, 2026-12-11)

Class F rows of decline-inventory.json and further sites where Go succeeds. Tests: gohttp
`tests/http_diff.rs` (`p5-*` cases recorded with Go 1.27.3 `cmd/httpclient`),
`tests/x509_corpus.rs::x509_p5_cases_match_go` (`probes/x509p5.go.txt`),
`tests/kx_parity.rs::client_hello_fips140_matches_go`, `tests/ocsp_corpus.rs`; gonet unit tests.

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| gohttp | gotime.rs:118 | time.Local from Go's embedded tzdata, UTC for an unknown TZ | implemented (tbls-expr gotime) + `gotime::local_tests::unknown_and_embedded_zones` |
| gohttp | http.rs:1306 | HTTP/1.1 `Trailer` (fixTrailer, `bad trailer key`) | implemented + http_diff `p5-raw-trailer-announced/-bad-key/-unchunked` |
| gohttp | http.rs:1490 | IDNA host in the dial address (idnaASCII) | implemented (idna crate) + http_diff `p5-idna-proxied` |
| gohttp | http.rs:1819 | HTTPS proxy that negotiated h2 | implemented (h2 to the proxy for http targets, CONNECT over it for https) + build/unit; no live h2 proxy case |
| gohttp | http.rs:1838 | proxy URL of another scheme (HTTP proxy semantics) | implemented + http_diff `x-socks4-scheme`, `p5-proxy-other-scheme` |
| gohttp | http.rs:1861 | h2 via NextProtos with HTTP/2 disabled (HTTP/1.1 on it) | implemented (as Go: no TLSNextProto) |
| gohttp | http.rs:2013 | `Expect: 100-continue` | implemented (ExpectContinueTimeout 1 s) + http_diff `x-expect-continue`, `p5-expect-100/-final/-nobody` |
| gohttp | http.rs:2174 | 101 Switching Protocols (raw connection body) | implemented + http_diff `p5-raw-switching-101` |
| gohttp | http.rs:2418 | HTTP/2 `Request.Close` (connection not reused) | implemented (h2 pool skipped) |
| gohttp | http.rs (2414, Host/`:path`) | HTTP/2 connection headers checked/dropped, punycoded Host, `:path` rules | implemented (httpcommon.EncodeHeaders texts) |
| gohttp | http.rs (write path) | Host header IDNA (PunycodeHostPort), `idna: invalid label` | implemented + http_diff `p5-idna-host-override`, `p5-idna-badpunycode` |
| gohttp | http.rs (bodies) | non-UTF-8 header values / status line | implemented (U+FFFD; Go keeps the bytes: values differ only when printed) |
| gohttp | h2/mod.rs | GOAWAY / RST_STREAM retries (canRetryError), x/net/http2 texts, DATA beyond Content-Length, gzip gRPC messages | implemented (no Go recording of h2 protocol errors in this wave) |
| gohttp | proxy.rs:333, proxy.rs (NO_PROXY) | IDNA in the proxy matcher | implemented + `proxy_table` + http_diff `p5-idna-proxied` |
| gohttp | url/mod.rs:139, goquote.rs | non-UTF-8 percent-decoding; strconv.Quote of any rune | implemented (U+FFFD in decoded fields, wire form kept via raw_path; gojson quote tables) |
| gohttp | ocsp.rs:215/281 | RSA-PSS (parameters + verification) | implemented + `x509_p5_cases_match_go` (pss-SHA256/384/512) |
| gohttp | ocsp.rs:409 | P-224 ECDSA | implemented (p224 crate) + `x509_p5_cases_match_go` (p224-root) |
| gohttp | ocsp.rs (EXPLICIT) | encoding/asn1's lenient EXPLICIT child | implemented + ocsp_corpus `ca-rsa2048/SHA256-RSA/mut4` |
| gohttp | verify.rs:136 | certificate policies (policiesValid) | implemented (`src/policies.rs`) + x509_corpus (3 invalid-policy cases now identical) |
| gohttp | verify.rs:145 | name constraints (checkChainConstraints) | implemented (`src/constraints.rs`) + `x509_p5_cases_match_go` (16 nc-* cases) |
| gohttp | verify.rs:619 | VerifyHostname with an IPv6 zone | implemented (matched as a name, as net.ParseIP fails) |
| gohttp | x509.rs (doubts) | P-224 keys, DSA/ML-DSA keys, times in names, URI SANs, large policy OIDs | implemented (checks as Go's parser) + x509_corpus 592/592 |
| gohttp | tls.rs:501 | EC private key without public key | implemented (derived) + `tls::key_tests::ec_public_key_derived` |
| gohttp | tls.rs:808 | GODEBUG=fips140 (ADR-027 a) | implemented: Go's FIPS ClientHello + `fips140_mode()` + `kx_parity::client_hello_fips140_matches_go` |
| gohttp | tls.rs:841 | TLS 1.0/1.1 and TLS 1.2 CBC suites | IMPLEMENTED (ADR-030, 2026-12-13): purecrypto evaluated and rejected, tlskit 0.1.0 integrated in `src/tls/legacy.rs` for configurations permitting TLS 1.0/1.1 (lib/pq `ssl_min/max_protocol_version`, go-mssqldb `tlsmin` incl. `TrustServerCertificate`, S2A). Proofs: crypto/tls matrix 130/133, lib/pq front door 27/30, SQL Server 2019 TLS 1.0 13/13 ([research/legacy-tls.md](legacy-tls.md)). NEEDS USER APPROVAL for the two gaps left: default config vs TLS 1.2-CBC-only server (rustls path), TLS 1.0/1.1 + client certificate (tlskit lacks it; refused, not downgraded) |
| gohttp | (P class) | macOS trust via SecTrustEvaluateWithError | NOT DONE: darwin uses on-disk roots (keychain-only roots / admin distrust ignored); needs security-framework-sys + a Mac |
| gonet | dial.rs:450 | dial to an empty host (local system) | implemented + `dial::tests::empty_host_is_the_local_system` |
| gonet | dns.rs (lookup) | SRV/TXT on darwin and windows (Go's DNS client) | implemented (system dnsConfig per OS); type-checked only |
| gonet | cgo.rs:213 | darwin named ports (cgoLookupPort) | implemented (libSystem getaddrinfo, then Go's table); type-checked only |
| gonet | darwin.rs | IPv6 scope id names | implemented (if_indextoname); type-checked only |
| gonet | dns.rs:903 (G) | >12 SRV records with equal keys | implemented: Go's pdqsort (`gosort`) + `gosort::tests`, `dns::tests::srv_sort_many_equal_keys_in_go_order` |
| gonet | dns.rs (TXT) | TXT records that are not UTF-8 | implemented: `lookup_txt_bytes` (exact bytes); `lookup_txt` keeps U+FFFD (mongodb should switch, P9) |
| gohttp | tls.rs parse_private_key (verifier 2026-12-13) | PKCS#8 key with data after the structure (Go ignores it) | implemented + `tls::key_tests::pkcs8_error_texts_and_trailing_data` |
| gohttp | tls.rs parse_private_key (verifier, T) | `tls: failed to parse private key: <pkcs8Err>` (encoding/asn1 texts, EC/PKCS#1 hints; was missing the suffix, keypair_table had 10 diffs) | Go text via `src/goasn1.rs` + keypair_table 108/108, `goasn1::tests::go_error_texts` |
| gohttp | http.rs PunycodeHostPort (verifier) | non-ASCII Host with an empty port: port dropped as Go | implemented + `http::tests::punycode_host_drops_empty_port` |
| gohttp | tls.rs (verifier, open) | ML-DSA client key pairs (Go 1.27 tls.X509KeyPair accepts `*mldsa.PrivateKey`) | NOT DONE: Rust fails to parse the key; for the pre-lift audit |

## P8: SQL Server + ClickHouse (drivers-mssql-rs, drivers-clickhouse-rs; wave 11c, 2026-12-11)

Class F rows of decline-inventory.json and further sites where Go succeeds. Proof: Go
`./tbls` vs the front door with `TBLS_RUST_NO_FALLBACK=1` — `drivers-clickhouse-rs/tests/
probes/w11_p8_ch.py.txt` (36/36 identical after masking the log clock, server-side counts,
ephemeral ports and Go's `%+v` stack frames; Go-random cases accept any of Go's outputs),
`cases.py.txt` re-run on the compose server (170: 165 identical, 0 declined, 5 = Go
randomness / datasource-rs heap pointer), `drivers-mssql-rs/tests/probes/w11_p8_ms.py.txt`
(15/15 identical, SQL Server 2019 live), both crates' `tests/live.rs` (TBLS_LIVE_DB=1) and
unit tests. NEEDS USER APPROVAL: none (everything is pure Rust); OPEN items are errors with a
meaningful text, never a Go fallback.

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| drivers-clickhouse-rs | clickhouse.rs:44, http.rs:250, native.rs:325 | `debug=true`: clickhouse-go's slog TextHandler log on stdout (connection errors, handshake, ping, query/data/progress/profile/log/end-of-stream lines, std-driver pool lines, HTTP query lines) | implemented (`src/slog.rs`, `Pool`); `slog::tests::{lines_like_go,times_like_go,with_adds_attributes_in_order}`, probe `debug-*`, `lz4-http-debug` (Go's `%+v` stack frames of ch-go errors are printed as the message chain only) |
| drivers-clickhouse-rs | compress.rs:157, 158 | ZSTD-compressed frames (native `network_compression_method=ZSTD`, HTTP `compress=zstd`); other methods: ch-go's `compression 0x.. not implemented` | implemented (`ruzstd`); `compress::tests::zstd_frames`, probe `zstd-frames-native`, `zstd-frames-native-dbg`, `zstd-frames-http` |
| drivers-clickhouse-rs | http.rs:220, 280 | `compress=br` (any level) and `Content-Encoding: br` | implemented (`brotli-decompressor`); probe `br-http`, `br-http-enabled`, `br-http-level` |
| drivers-clickhouse-rs | native.rs:708 | totals / extremes blocks in a result (extremes rows are data, a totals block ends `rows.Next`) | implemented; probe `extremes`, `extremes-http` |
| drivers-clickhouse-rs | native.rs:768, 787, 801, 821 | scans of other column types into string / bool / uint32 / []string (`convertAssign`, `driver.Bool`, `driver.Valuer`) | implemented (`GoVal`); `native::tests::scans_like_database_sql`, `column::tests::values_like_go` |
| drivers-clickhouse-rs | column.rs:132, 148, 152, 163, 171, 179, 184, 187 | every column type `column.Type.Column` accepts (BFloat16, big ints, Decimal, IPv4/6, Date*/DateTime*, Enum8/16, Interval*, Time/Time64, geo, Nested, SimpleAggregateFunction, Variant, Map, Tuple, LowCardinality, Nullable) parsed and decoded | implemented; `column::tests::parses_types`, `decodes_array_of_strings`, `values_like_go`. OPEN: the values of the self-describing `Dynamic` / `JSON` / `QBit` / `SharedVariant` types are not decoded (an error naming the type; no `system.*` column tbls' six queries read has these types in any ClickHouse release, so a block with them cannot reach tbls through its queries) |
| drivers-clickhouse-rs | bind.rs:35 | binding with quotes, comments, `\?`, `$N` | implemented (`bind.go` for string arguments); `bind::tests::binds_positional` (tbls' queries are constants without them) |
| drivers-clickhouse-rs | (G/D8) clickhouse.rs:49, 184; native.rs:469, 713; http.rs:425, 517; dsn.rs:455; native.rs:673 | `connection_open_strategy=random`, `conn_max_lifetime` under a second (Go's health check + database/sql retries), the ping exception race, exceptions or broken streams after the first block (tbls never reads `rows.Err()`), broken HTTP responses of servers that speak first, map-ordered parameter / setting errors | implemented deterministically (one of Go's outcomes, ADR-026); `Pool` (`ResetSession`, `DB.retry`, `driver: bad connection`); probe `random-2`, `random-1bad`, `lifetime-100ms`, `debug-lifetime`, `nodb`, `max-rows`, `settings-2bad`, `params-2bad` |
| drivers-clickhouse-rs | native.rs:258, 282, 346, 357 | server time zones from the system zoneinfo / ZONEINFO, negative dial and read timeouts, settings for servers before revision 54429 | implemented (`time.LoadLocation` via tbls-expr; past deadlines; integer settings, Go's error for strings); `native::tests::time_zones_like_go`, `tests/handshake.rs`, probe `neg-read`, `neg-dial*` |
| drivers-clickhouse-rs | native.rs:762, 816; wire.rs:172 | values / names that are not UTF-8 | implemented (ADR-018 escapes, schema marked) |
| drivers-mssql-rs | dsn.rs:335 | ADO and ODBC connection strings | implemented; `dsn::tests::ado_and_odbc_strings_like_go` (expected maps from go-mssqldb's `msdsn.Parse`) |
| drivers-mssql-rs | connect.rs:648; tds.rs:410 | Always Encrypted (`columnencryption=true`): feature ext, ack, CEK tables, crypto metadata, `sp_describe_parameter_encryption` before each query with arguments | implemented; probe `ae`, `ae-md` (identical to Go on SQL Server 2019), `tds::tests::always_encrypted_metadata`. Encrypted values need a key provider in Go too (none registered: Go fails, the port fails with `no provider found for key store ...` / `Unable to find provider ...`) |
| drivers-mssql-rs | tds.rs:302 | `text`, `ntext`, `image`, `sql_variant` result columns | implemented; `tds::tests::long_len_and_variant_columns` |
| drivers-mssql-rs | tds.rs:569 | RETURNVALUE tokens | implemented (parsed and dropped); same test |
| drivers-mssql-rs | azuread.rs:346, 352, 358 | `fedauth=ActiveDirectoryInteractive` / `DeviceCode` / `AzCli` / `AzureDeveloperCli` (ADR-020) / `AzurePipelines` / `OnBehalfOf` | implemented (azidentity constructors of P6, go-mssqldb's arguments: STS authority, application client id, connection tenant, service connection + system token, user assertion with secret / certificate / assertion); no Entra tenant here (azidentity's own tests, P6) |
| drivers-mssql-rs | dsn.rs:636 | TLS verification with a server name containing `:` (`setupTLSCommonName`) | implemented (enabled; the check was ported in wave 7); probe `cn-colon` (file error); no IPv6 certificate here for a live handshake |
| drivers-mssql-rs | connect.rs:452 | SQL Browser lookup of a zoned IPv6 host | implemented (zone kept, `socket_addr`); no link-local server here |
| drivers-mssql-rs | dsn.rs:351, 529; cp.rs:127; tls.rs:33 | `timezone` with `ZONEINFO`, timeouts that overflow `time.Duration` (Go wraps), Unicode-collation `varchar` bytes that are not UTF-8, `GODEBUG=fips140` in the InsecureSkipVerify TLS config | implemented; probe `tz-zoneinfo`, `tz-bad-zoneinfo`, `dial-huge`, `conn-huge`, `fips-on`, `fips-on-encrypt`; `dsn::tests::query_bytes_like_go` |
| drivers-mssql-rs | connect.rs:807 | `epa enabled` with NTLM over TLS 1.2 (tls-unique channel binding) | implemented by the verifier for the rustls (InsecureSkipVerify / `trustservercertificate`, the default) setups: `src/cbt.rs`; `cbt::tests::{tls_unique_like_go_probe,ntlm_binding_like_go,transcript_keeps_plaintext_handshake_records}` (Go probe `tests/probes/tls_unique.go.txt`: TLSUnique and NTLM binding identical, AES-128-GCM-SHA256 and AES-256-GCM-SHA384), harness `ntlm-epa-tls12`, `ntlm-epa-tls12-full` (fakesql checks the binding: Go and Rust `cbt match`). OPEN: the verifying setups (gohttp handshake) still answer `epa enabled: NTLM channel binding over TLS 1.2 (tls-unique) with certificate verification is not implemented ...`; needs a key-log hook in crates/gohttp (pure Rust, not this package's crate) |
| drivers-clickhouse-rs | native.rs:610 | custom serialization flag in a block | Go fails too (clickhouse-go `BlockError`): same text `clickhouse [Decode]:  custom serialization for column NAME. not supported by clickhouse-go driver` |
| drivers-mssql-rs | tds.rs (verifier) | Always Encrypted value without a key store provider | Go fails too (recovered panic of `decryptColumn`): Go's texts with the key store name / index error / `invalid ordinal` — `tds::tests::encrypted_values_fail_like_go` |
| drivers-mssql-rs | (G) connect.rs:390, 938 | parallel `multiSubnetFailover` dial failures, TLS handshake with `packet size` < 4096 | deterministic (the last address's error; Go's usual `invalid packet size ...` text); probe `multisubnet`, `packet-512`; `tests/fixtures/expected/ms_testdb-packet-512.error` changed to that text |

Verifier (P8, light, 2026-12-13): no decline-to-Go path in either crate (`Unsupported` only for D7 crash records and what gonet/gohttp/azidentity pass on). Every class F row has a line (native.rs:610 added: Go fails there too). Fixed: EPA over TLS 1.2 implemented for the rustls setups (row above); Always Encrypted decrypt errors now Go's texts; harness `w11_p8_ch` accepts Go's `nodb` ping race (Go itself prints code 81 or `driver: bad connection`). Re-run: `w11_p8_ms` 15/15, `w11_p8_ch` 36/36, both crates' `tests/live.rs` passed. Still OPEN (Go succeeds, Rust errors): EPA over TLS 1.2 with certificate verification (gohttp hook), ClickHouse `Dynamic`/`JSON`/`QBit`/`SharedVariant` values (not reachable through tbls' six fixed `system.*` queries).

## P6R: residue of P6 (crates/gcpauth, drivers-bq-rs, drivers-spanner-rs, crates/awscore AssumeRole; wave 11, 2026-12-11)

Go-succeeds sites of the P6 section that were OPEN, plus the BigQuery/Spanner wiring. Proof:
gcpauth `cargo test --features gohttp` (unit tests and the Go-probe tests `s2a_probe`,
`ecp_probe`, `x509_probe`, run with the scratch probes described in the gcpauth README),
drivers-bq-rs / drivers-spanner-rs / awscore `cargo test`, replay 545/545 (fallback 0%).
NEEDS USER APPROVAL: none (everything is pure Rust; two items are blocked on a change in a
crate this package does not own, and one is not done yet; both are errors with a meaningful
text, never a Go fallback).

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| gcpauth | lib.rs:181, 199 (client certificate sources, `GOOGLE_API_USE_MTLS_ENDPOINT=always/auto`) | workload certificate_config.json, SecureConnect `cert_provider_command`, both libraries' sources, mTLS endpoint selection and the non-GDU error | implemented (`cert.rs`, `TransportPlan`) — `cert::tests::{expand_env_as_go,cert_config_as_go}`, go_oracle scenarios |
| drivers-bq-rs | api.rs, bq.rs (mTLS) | client certificate on the BigQuery transport, mTLS base path | implemented (`Api::set_client_cert`, `TransportPlan.endpoint`) — build + replay |
| drivers-spanner-rs | env.rs, grpc.rs (mTLS) | client certificate on the gRPC channels, `spanner.mtls.googleapis.com:443` | implemented (`Endpoint::Tls.client_cert`) — build + replay |
| drivers-bq-rs | api.rs (RAB) | `x-allowed-locations` through `ClientAuth::regional_access_boundary(url)` | implemented — gcpauth `rab::tests::header_as_go`; build |
| gcpauth | external.rs:538 | X.509 external-account source (subject token, trust chain, mTLS STS client) | implemented (`x509subject.rs`) — `tests/x509_probe.rs::x509_subject_token_as_go` (14 scenarios identical to Go's `x509Provider.subjectToken`) |
| gcpauth | lib.rs:168 (S2A) | `EXPERIMENTAL_GOOGLE_API_USE_S2A`: MDS auto-mTLS config, MDS mTLS credentials, S2Av2 `SetUpSession` (TLS config, server-chain validation, retries, `S2A_TIMEOUT`, `S2A_ACCESS_TOKEN`) | implemented (`s2a.rs`, `h2bidi/`, `pb.rs`; BigQuery dialer, Spanner channel dial) — `tests/s2a_probe.rs::s2a_as_go` (Go fake S2Av2 + Go client: identical output, `connection refused` text identical), `lib::direct_path_tests::s2a_plan_as_go`, spanner `grpc::s2a_tests::s2a_errors_are_handshake_failures`. Exit code of failures unchanged (the drivers' error path) |
| gcpauth | lib.rs:168 (S2A with a client certificate), ecp.rs (`libs.ecp`) | TLS client key held by S2A / the ECP signer (remote signing) | protocol implemented and tested (`s2a_probe`: `OffloadPrivateKeyOperation` signatures and status text; `tests/ecp_probe.rs::ecp_signer_as_go`: chain, public key, Sign with SHA-256 / PSS-SHA384 against ECP's test signer; a gob type-definition decoding bug of the previous run fixed); the handshake still fails with `s2a::REMOTE_KEY_NOT_IMPLEMENTED` / `ecp::NOT_IMPLEMENTED`: BLOCKED on crates/gohttp (another package): `tls::Certificate` needs a constructor from a DER chain plus a signing callback (`Fn(digest, hash/PSS opts) -> Result<Vec<u8>, String>`) used as a rustls `SigningKey` |
| gcpauth | lib.rs:205, 234 (DirectPath) | `GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS` on Compute Engine / over Interconnect: google-c2p xDS + ALTS | OPEN (not done in this run; pure Rust is possible: ALTS handshaker client + record protocol, xDS ADS client for the c2p resources): error `DirectPath (...) is not implemented in this build of tbls`. The decision is now Go's (`GOOGLE_CLOUD_DISABLE_DIRECT_PATH`, universe, Interconnect without GCE, any service account) with `logDirectPathMisconfig`'s warnings — `lib::direct_path_tests::spanner_direct_path_as_go` |
| drivers-spanner-rs | logging.rs | `logDirectPathMisconfig` text per configuration (was always the "To enable" text) | implemented (gcpauth `spanner_direct_path`) |
| awscore | sts.rs, creds.rs | `sts.AssumeRole` without `DurationSeconds` (gosnowflake WIF chaining) while `AssumeRoleProvider` keeps sending it | implemented — `sts::tests::assume_role_duration_as_go` |

Verifier (P6R, 2026-12-13): no decline-to-Go path left in gcpauth, drivers-bq-rs, drivers-spanner-rs or awscore (remaining `Unsupported` constructors are ADR-024 crash records only; gohttp's TLS 1.0/1.1 `Unsupported` is unreachable from these crates, which never lower `MaxVersion`). Every class F row of the four crates has a ledger line. Re-run against rebuilt Go probes: `s2a_probe` (plus a new case: a server chain S2A does not trust fails identically in Go and Rust: S2A's verdict, no fallback to local trust) and `ecp_probe` identical; go_oracle 182/182. Fixed: `spanner_direct_path` now also treats an endpoint with Go's `-direct.`/`force-xds` marker as Interconnect when the variable is unset or unparsable (`logDirectPathMisconfig` text), test `direct_path_tests::spanner_direct_path_as_go`. Still not at parity (Go succeeds, Rust errors): remote-key TLS (ECP keys, S2A-issued client certificates; blocked on the gohttp signing hook) and DirectPath on Compute Engine / over Interconnect (xDS + ALTS not ported).

## P3: outputs (output-rs, output-md-rs, output-gviz-rs, output-xlsx-rs, output-yaml-rs; wave 11c, 2026-12-11)

Class F rows of decline-inventory.json for the output crates, plus the sites the re-scan found
(the template methods were not inventoried: one `unsupported_method` entry stood for 30
methods). Proof for the template rows: `output-md-rs/tests/template_methods.rs` (15 Go
`tbls doc` cases, `tests/fixtures/generator/template_methods.py.txt`), and the same templates
plus an ER-template case through the front door with `TBLS_RUST_NO_FALLBACK=1` against
`./tbls` (same README, pages, stdout, exit code, `schema.json`).

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| output-gviz-rs | fonts.rs:95 | `er.font` accepted by freetype but not listed by fontdb (no `name` table) | implemented (registered under the drawing aliases with its `OS/2` weight) + `fonts::tests::a_font_without_a_name_table_is_drawn` |
| output-gviz-rs | fonts.rs:501, 504, 509, 633, 647, 670, 681 | freetype `kern` version / nTables / coverage, cmap encodings, language, cmap format | Go fails there too: Go's texts (`freetype: unsupported TrueType feature: ...`), exit 1 + `tests/fonts.rs` (413 mutated fonts vs Go, `go_freetype_mutations.jsonl`) |
| output-gviz-rs | render.rs:47, 217, 272, 275, 298; textfit.rs:147 | graphviz-pure / usvg / PNG / JPEG failures | usvg's XML error on characters XML forbids fixed (`xml_chars`, drawn as U+FFFD as go-graphviz draws them); Graphviz's own messages kept; encoder errors unreachable for the parameters used (internal text) |
| output-gviz-rs | render.rs:283 | JPEG wider/taller than 65,535 px | Go fails too: image/jpeg's `jpeg: image is too large to encode` |
| output-gviz-rs | render.rs:305 | empty HTML text element (`<font></font>`) | implemented: Graphviz 12.1.2's syntax error over graphviz-pure (`gv12.rs` sentinels) + `tests/gv12.rs` (`empty1`..`empty4`) |
| output-gviz-rs | (wave 9) | ER image of a schema with text that is not UTF-8 | implemented: image written, then `node NAME, port PORT unrecognized`, exit 1, svg/png/jpg + `tests/gv12.rs` (49 DOTs vs Go); front door vs `./tbls` on the 5 generator databases x 3 formats: same stdout, exit, files |
| output-rs | tmpl.rs:1428 | `NormalizeTableNames` rewriting its argument in place | implemented: a schema slice (viewpoint/group tables and labels, index/constraint columns, enum values, search paths) changes in the schema + `template_methods` `pg_n1` |
| output-rs | tmpl.rs:971 (re-scan; 30 methods) | `MarshalJSON` (Column, Relation, `dict.Dict`), `MarshalYAML` (Table, Column, Relation), `dict.Dict.MarchalYAML`, `ToJSONObject` (Schema, Table, Column, Relation, Driver, DriverMeta), `Clone`, `CloneWithoutViewpoints`, `FindRelation`, `Filter(nil)`, `Viewpoints.Merge` | implemented (`tmpl_methods.rs`) + `template_methods` `t1`, `t6`, `pg_n2`, `pg_n4`..`pg_n6`, `pg_n9` |
| output-rs | tmpl.rs:971 (re-scan) | `Sort`, `Repair` changing the schema for the rest of the run (page order, images, `schema.json`) | implemented (`tmpl::current`, `tmpl::Run`) + `template_methods` `t2`, `pg_n3`, `pg_n7` |
| output-rs | tmpl.rs:971 (re-scan) | `sql.NullString/NullInt32/NullFloat64.Scan` (Go 1.27 convertAssign; failed scan clears `Valid`, keeps the value) | implemented + `template_methods` `t3` (17 conversions and errors) |
| output-rs | tmpl.rs:971 (re-scan) | `UnmarshalJSON` / `UnmarshalYAML` of Table, Column, Relation, `dict.Dict` (detached tables/columns, appended referenced tables, Go's error values) | implemented + `template_methods` `t4` (13 cases, Go 1.27 json texts), `t5` (8 cases, goccy texts) |
| output-rs | tmpl.rs:971 (re-scan) | 0- and 3-result methods (`Delete`, `Store`, `Merge`, `MergeIfNotPresent`, `Range`, `FindViewpoint`, `Separate*`, `CollectTablesAndRelations`) | Go cannot call them either (`goodFunc`): same error (`pg_n8`); entry is an internal error never reached |
| output-rs | tmpl.rs:62 (re-scan) | template read error with an errno outside the common set | Go fails too: Go's `*PathError` with gosys's/Rust's errno text, exit 1 |
| output-rs | (deviation) | Go's `index`/`range` results are addressable slots: a variable bound before an in-place change sees the new element | not kept: the variable keeps its value (expressions evaluated after the change see it); Go's own output there depends on reflect aliasing, recorded here for review |
| output-xlsx-rs | excl.rs:229 | sheet-name NFKC/lowercase keys | implemented (ADR-028, `gonorm.rs`) + `tests/fold.rs` |
| output-xlsx-rs | lib.rs:322, 345 | no free temporary name | Go fails too: `mkdirtemp ... file already exists`; `CreateTemp` exhaustion is Go's nil `*os.File` crash (D7) |
| output-xlsx-rs | zip.rs:49 | Zip64 records | implemented (ADR-028) + `tests/zip64.rs` |
| output-xlsx-rs | (deviation) | `$TMPDIR/tbls.xlsx<random>` copy Go leaves behind | created and written as Go does (same failures), then removed: privacy deviation (ADR-019 style, ADR-028 addendum) + `lib::tests::temp_files_like_go` |
| output-md-rs | (wave 9, restored) | ER images + pages of a schema holding text that is not UTF-8 | implemented (the stopped run's decline was removed; doc renders the images through output-gviz-rs) |

NEEDS USER APPROVAL: none. OPEN: the Windows WAL append above (shared-crate change in gosys).

### P3 re-run (wave 11, 2026-12-13): audit and residue

Re-scan of output-rs, output-md-rs, output-gviz-rs, output-xlsx-rs, output-yaml-rs (no other
`output-*-rs` exists): no path declines to Go; every `Error::Unsupported` carries a recorded
Go crash (`godiag::crash`, D7). Every class F row of the inventory above was re-checked
against the code and stays as recorded. The stopped run's uncommitted work (pointer
normalization in the user-template generator, `%` template names answered) was kept; its
regenerated corpus exposed 78 cases where the port now answered differently from Go
(previously declined in gotemplate), all fixed here:

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| output-rs | tmpl.rs (re-scan; corpus t735, t748, t762, t849, t850, t892, t1273..t1417, t1632..t1733) | table templates (dot, PlantUML, Mermaid): `Tables` (`tables[1:]`) and `Relations` of `CollectTablesAndRelations` are non-nil when empty (`ne .Relations nil`, `eq .Tables .Tables` non-comparable error, `%#v` `[]*schema.Table{}`) | implemented (`GoData::tables_non_nil`/`relations_non_nil`) + `tests/nil_slices.rs` `table_template_slices_are_not_nil` (checked against Go), `output-md-rs/tests/user_templates.rs` |
| output-rs | dot.rs render_viewpoint (re-scan; corpus t1004, t1021, t1046) | a viewpoint schema whose filter excluded a table: `Tables`, `Relations`, column `Child/ParentRelations` non-nil; groups' `Tables` and the ungrouped `Tables` non-nil | implemented (`tmpl::note_viewpoint_schemas`, `Dot::output_viewpoint_of`) + `tests/nil_slices.rs` `viewpoint_schema_slices_follow_the_filter` (checked against Go) |
| output-rs | tmpl.rs (re-scan; corpus t556, t653, t711) | the top-level schema's empty `Tables`/`Relations` non-nil when the source built them so (JSON `"tables": []`; Go's drivers build `Tables` and most `Relations` with `[]*T{}`) | hook implemented (`tmpl::note_non_nil_slices`) + `tests/nil_slices.rs` `source_slices_recorded_for_one_run`; the loader must call it: cross-package item for cmd-rs/datasource-rs (P1/P12), see the P3 report |
| output-rs | tmpl.rs (re-scan; corpus t1085) | group table names Go normalized in place, nil viewpoint groups: address-keyed records leaked into later runs (a reused address made another schema's groups read as normalized) | fixed: forgotten when the outermost `tmpl::Run` ends + `tests/nil_slices.rs` `normalized_groups_do_not_leak_into_a_later_run` |
| output-md-rs | tests/user_templates.rs (harness) | Go 1.27 heap addresses (any 0x1000_0000_0000..0x7fff_ffff_ffff, also `%d` decimal) | generator normalizes them; corpus regenerated (21,887 records: 15,658 identical, 2,641 identical up to addresses, 3,588 ModifySchema errors, 0 Unsupported, 0 mismatched) |

NEEDS USER APPROVAL: none. OPEN: the Windows WAL append above (shared-crate change in gosys).

### P3 verifier (wave 11, 2026-12-13)

Two sites where Go succeeds and the port failed, found by the verifier (render.rs) and fixed:

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| output-gviz-rs | render.rs:217 (rasterizing the SVG; re-checked) | PNG/JPG ER drawing of more than 1,000,000 XML nodes (usvg's `NodesLimitReached`; cairo has no limit): very large schemas | implemented: `svg_trees` cuts the document between siblings (ancestor tags kept) and draws the parts in order onto one pixmap + `render::part_tests::{parts_draw_what_the_whole_draws,a_drawing_over_usvg_node_limit_is_drawn}` (same pixels) |
| output-gviz-rs | render.rs:217 (re-checked) | empty page (template `digraph g { pad=0 }`, also with `dpi`): Go writes a 0x0 JPEG (591 bytes) per table, exit 0; the port failed with `SVG has an invalid size` | implemented: Go's frame (`src/go_empty.jpg`), empty PNG files + `render::part_tests::an_empty_page_is_what_go_writes`; front door vs `./tbls doc` on the testdb: same stdout, exit 0, identical table JPEGs |
| output-gviz-rs | (G) | same with png: go-graphviz writes empty files, then fails at the 17th render with `failed to read wasm memory: (ptr, size) = ...` (wasm memory corruption) | deterministic: empty files for every image, exit 0 (as Go for up to 16 images) |

NEEDS USER APPROVAL: none. OPEN: the Windows WAL append above (shared-crate change in gosys).

## P9: MongoDB + DynamoDB (drivers-mongodb-rs, drivers-dynamo-rs; wave 11, 2026-12-13)

Class F rows of decline-inventory.json and further sites where Go succeeds. Proof: Go
`./tbls` vs the crate's probe (`examples/probe.rs`) on the compose mongod / a refused port
with the logger on (messages, keys and values identical up to clocks, durations, random ids,
lsids and one goroutine race), the offline harnesses (`tests/mock.rs` 143/143, `tests/aws.rs`
131/131, `tests/enckeys.rs` 149/151 + 2 Go panics, `tests/saslprep.rs` 4,344/4,344,
`tests/uri.rs`, `tests/srv.rs`, `tests/ocsp_outer.rs`), `tests/analyze.rs` (TBLS_LIVE_DB=1,
39/39), drivers-dynamo-rs `tests/aws.rs` (156 identical + 1 Go panic) and `tests/analyze.rs`
(live). NEEDS USER APPROVAL: none (everything is pure Rust).

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| drivers-mongodb-rs | client.rs:120 | `MONGODB_LOG_PATH` naming a file (opened/created on every connect, `O_APPEND\|O_CREATE\|O_RDWR` 0666; `error creating logger: unable to open log file: ...`) | implemented (`src/mlog.rs`); `tests/mlog.rs` `refused_server_events_like_go`, probe vs `./tbls` (file contents, unopenable path) |
| drivers-mongodb-rs | client.rs:151 | `MONGODB_LOG_ALL/COMMAND/TOPOLOGY/SERVER_SELECTION/CONNECTION` levels, `MONGODB_LOG_MAX_DOCUMENT_LENGTH`, stdout/stderr sinks: every logger message (topology, heartbeats, selection, pool incl. `Connection pool cleared`/re-ready, commands) | implemented (`src/mlog.rs`, topology.rs, client.rs); `mlog::tests::{levels_and_truncation,json_lines_sorted_and_escaped}`, `tests/mlog.rs`, probe vs `./tbls` (5 variable sets, live and refused) |
| drivers-mongodb-rs | bson.rs:482 | CodeWithScope in an index key document | implemented (`Document.String()` form); `bson::tests::document_string_like_go` |
| drivers-mongodb-rs | pemkey.rs:548 | X25519 and ML-DSA PKCS#8 client keys (encrypted) | implemented: re-marshaled as `x509.MarshalPKCS8PrivateKey` (seed-only ML-DSA; other forms fail as in Go); `pemkey::tests::x25519_mldsa_p224_like_go`, enckeys `131_plain_x25519`. OPEN end to end: Go 1.27 then loads and uses an ML-DSA key pair, Rust fails in gohttp `x509_key_pair` (gohttp row "ML-DSA client key pairs", NOT DONE, owned by gohttp); Go's X25519 text also belongs to gohttp |
| drivers-mongodb-rs | pemkey.rs:620 | P-224 client keys | implemented (`p224`); enckeys `129_plain_ec_224` identical |
| drivers-mongodb-rs | pemkey.rs:690 | multi-prime RSA client keys | implemented (earlier wave; CRT recomputed); enckeys corpus |
| drivers-mongodb-rs | readpref.rs:24 | non-ASCII read preference (Go's `strings.ToLower`) | implemented (`datasource_rs::gocase`); `tests/uri.rs` |
| drivers-mongodb-rs | saslprep.rs:78 | SASLprep with Go's Unicode tables | implemented (`saslprep_tables.rs`, `gonorm`); `tests/saslprep.rs` 4,344/4,344 (input now passed as Go bytes) |
| drivers-mongodb-rs | srv.rs:80 | non-ASCII TXT option key; TXT records that are not UTF-8 | implemented (`gocase`, `lookup_txt_bytes`); `tests/srv.rs` |
| drivers-mongodb-rs | uri.rs:372 | non-ASCII connection string option key | implemented (`gocase`); `tests/uri.rs` |
| drivers-mongodb-rs | wire.rs:109 | Unix socket names Go and std treat differently (108 bytes, `@` abstract, macOS, Windows) | implemented (`gonet::unix`); mock cases, `tests/frontdoor/mock_e2e.py` |
| drivers-mongodb-rs | auth.rs:404, 449, 457 (T rows where Go succeeds) | GCP identity token that is not UTF-8 (sent as bytes), Azure reply decoding (`expires_on,string`), IdP body read errors | implemented; `auth::tests::azure_replies_like_go` (texts from a Go 1.27 probe) |
| drivers-mongodb-rs | auth.rs:554-583 (T rows where Go succeeds) | AWS server message: key lower-casing, symbol/binary/null hosts, non-UTF-8 STS host (signed with its bytes), clock before 1970 | implemented; `auth::tests::aws_server_message_like_go` (texts from a Go probe) |
| drivers-mongodb-rs | awscreds.rs:178-210, 398-400, 452, 485-487, 584-597 | credential bodies read as Go's decoder reads them (short `Content-Length` no longer waits), body deadline, `Expiration` type errors and out-of-range floats, non-UTF-8 web identity token / IMDS role / token, overlay roots that fail to load | implemented; `tests/aws.rs` (`adv_ecs_short_body`, `web_string_expiration`, `adv_web_cert_file_is_dir` now identical), `awscreds::tests::deadline_texts` |
| drivers-mongodb-rs | (re-scan) wire.rs CONNECTION_ID | monitor/pool connection ids in `connection(host[-N])` texts and logs start at 2 (Go's `globalConnectionID`) | fixed; probe vs `./tbls` |
| drivers-mongodb-rs | (verifier) topology.rs check / client.rs handshake | `operationId` / `requestId` values in the logger's selection and command messages: Go's legacy handshakes take two request ids (Execute + OP_QUERY), the streaming monitor's awaited hello one and its RTT monitor's handshake two (was 5 lower than Go on every authenticated live run) | fixed; `tests/mlog.rs` `live_operation_ids_like_go` (TBLS_LIVE_DB=1, values from Go `./tbls`), wire request ids identical to Go through a logging proxy |
| drivers-mongodb-rs | (verifier) client.rs LogConfig.streaming | `serverMonitoringMode` in the URI is validated but ignored (v1.17.10 ApplyURI never copies it): `poll` still streams and logs the awaited heartbeat (Rust honoured it) | fixed; `live_operation_ids_like_go` (`serverMonitoringMode=poll`), front door vs `./tbls` with `MONGODB_LOG_ALL=debug` for poll/stream/invalid |
| drivers-dynamo-rs | (re-scan) tests/fixtures/aws/unsupported.txt | `endpoint_discovery_enabled` (G): awscore sends every request to the regular endpoint | deterministic (awscore, P6); output/error identical, compared on those (`TIMING` in `tests/aws.rs`); Go's `DescribeEndpoints` request and its checksum WARN lines are not reproduced (awscore's decision) |
| drivers-dynamo-rs | dynamo.rs:74 (X), 136, 198 (D7) | embedded models; `DescribeTable` without `Table` / missing fields | X: ordinary `Error::Go` (models always load); D7: Go's `panic:` line, exit 2 (`dynamo::tests`) |

## P6R2: remote-key TLS, DirectPath, macOS trust (crates/gohttp tls/remote + darwin trust, crates/gcpauth, drivers-spanner-rs, drivers-bq-rs; wave 11, 2026-12-13)

Residue of P6R (Go succeeds, Rust errored) and a re-scan of the four crates. No decline-to-Go
path is left in gcpauth, drivers-spanner-rs or drivers-bq-rs: the remaining `Unsupported`
constructors are ADR-024 crash records (`godiag::crash`). NEEDS USER APPROVAL: none. OPEN: the Windows WAL append above (shared-crate change in gosys). Proof
probes (scratch, see the crate READMEs): `p6r2probe` (ECP), `s2aprobe` (s2a-go v0.1.11),
`dpprobe` (grpc-go v1.84.0 copy). Gates: fmt, clippy -D warnings (native, windows-gnu,
aarch64-apple-darwin), cargo test of the four crates, front door, replay 545/545, fallback 0.0%.

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| gohttp | (new) tls/remote.rs, tls.rs `Certificate::with_signer` | `tls.Certificate` with a remote `crypto.Signer`: Go's scheme list per key/version, peer order, digest + `SignerOpts`, signer error texts (TLS 1.3 wrapped, TLS 1.2 as is) | implemented — `tls::remote::tests::{schemes_as_go,peer_order_and_errors,digests_passed,tls13_schemes_as_rustls}`, gcpauth `tests/ecp_tls_probe.rs` |
| gcpauth | ecp.rs `NOT_IMPLEMENTED` (P6R lib.rs:168/ecp row) | client certificate whose key is held by the ECP signer (`libs.ecp`) | implemented (`ecp::Key::tls_certificate` → `with_signer`, `SignOpts::from_tls`, `Hash::None`) — `tests/ecp_tls_probe.rs::ecp_key_tls_as_go`: 12 handshakes (RSA-2048, P-256, P-384 × TLS 1.3/1.2 × working/failing signer) identical to Go's ECP client against a Go mTLS server, exit path unchanged |
| gcpauth | s2a.rs `REMOTE_KEY_NOT_IMPLEMENTED` (P6R lib.rs:168 row) | client certificate handed out by S2A, signed by S2A during the handshake | implemented (`ClientConfig::tls_config` adds the remote-key certificate) — `tests/s2a_probe.rs::s2a_as_go` (`OK 200 ok HTTP/2.0 1`, identical to Go) |
| gcpauth | lib.rs:205, 234 (DirectPath) | `GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS` on Compute Engine / over Interconnect: google-c2p resolver, xDS (LDS/RDS/CDS: EDS, LOGICAL_DNS, aggregate; EDS), ALTS handshaker client + `ALTSRP_GCM_AES128_REKEY` | implemented (`TransportPlan.direct_path`, `xds/`, `alts.rs`; drivers-spanner-rs `Endpoint::DirectPath`) — drivers-spanner-rs `tests/dp_probe.rs::direct_path_as_go` (ALTS EDS over Interconnect identical, untrusted-platform text identical, aggregate fallback to CFE/TLS on GCE identical, missing virtual host text identical, MAGLEV NACK both Unavailable), `lib::direct_path_tests::direct_path_plan_as_go`, `xds::tests::*`, `alts::tests::*` |
| gcpauth | lib.rs:234, 239 (impersonation client) | `GOOGLE_API_USE_CLIENT_CERTIFICATE` for the impersonation client; S2A for it | implemented by P6R (`impersonation_client_cert`); S2A: Go never uses it there (no default mTLS endpoint), closed by analysis |
| gcpauth | lib.rs:199 | client certificate sources | implemented (P6R, see that section) |
| gcpauth | keys.rs:157, 164, 166 | EC / Ed25519 / multi-prime keys | implemented (P6, see that section) |
| gcpauth | apiimpersonate.rs:68, 183; authlib.rs:154, 311, 832; external.rs:474, 522, 538; oauth2lib.rs:223, 436, 488, 495; lib.rs:168, 181 | as listed in the P6 / P6R sections | implemented there (re-checked: no decline left) |
| gohttp | (P5 open item) darwin trust | macOS `systemVerify` through Security.framework (keychain-only roots, admin distrust, Go's error mapping, then Go's host name / key usage checks); system pool empty and marked system on macOS | implemented (`src/darwinverify.rs`) — type-checked and clippy-clean for aarch64-apple-darwin; NEEDS A LIVE MAC RUN (not approval) |
| gohttp | tls.rs:501, 841 | P5 rows | as in the P5 section (TLS 1.0/1.1 now the legacy-TLS package's) |
| drivers-spanner-rs | env.rs:100, 186; (new) grpc.rs DirectPath | P12 rows; DirectPath channels | P12 rows as there; DirectPath implemented (above) |
| drivers-bq-rs | api.rs:73, 411; bq.rs:103 | P12 rows | as in the P12 section (BigQuery has no DirectPath in Go: REST transport) |

Deliberate differences (no failure where Go succeeds): xDS configuration fetched once per
channel (Go keeps watching); RPCs rotate over a priority's endpoints instead of grpc-go's
weighted round-robin; EDS drop overloads not applied (Go drops at random, class G); xDS errors
of clusters are annotated `[xDS node id: ...]: <cause>` without grpc-go's balancer-internal
prefix (`failed to push new configuration ...`).

Verifier (P6R2 light check, 2026-12-13): Compute Engine detection for DirectPath now follows
`internal/compute.manufacturer()` per OS (Linux DMI file; Windows `powershell.exe "Get-WmiObject
-Class Win32_BIOS"` parsed as Go does; other systems: not GCE, no log) — implemented,
`direct_path_tests::manufacturer_parse_as_go`; earlier the port read the Linux file everywhere
(DirectPath off on Windows GCE, a spurious log line on macOS/Windows). macOS `systemVerify` now
also applies `containsDistrustedSPKIHash` (`x509: no valid chains built`) and Go's internal-error
text. Open (shared crate): metadata.OnGCE's `systemInfoSuggestsGCE` on Windows reads the
registry (`SYSTEM\HardwareConfig\Current` SystemProductName); gcpauth forbids unsafe and
gosys has no registry reader, so on Windows the port never "tries harder" (waits up to 5 s for
the second metadata probe when the first says not-GCE); only affects a Windows GCE VM whose
first probe fails while the second succeeds.

## G2: legacy TLS fallback, vendored tlskit client certificates, KeyLogWriter/EPA, ML-DSA keys (crates/gohttp tls dispatch + legacy + key parsing, rust/vendor/tlskit, drivers-mssql-rs cbt/connect wiring; wave 11, 2026-12-13)

Re-scan of the owned files (`gohttp/src/tls.rs`, `src/tls/legacy.rs`, new `src/tls/legacy/key.rs`, `src/tls/mldsa.rs`; `drivers-mssql-rs/src/cbt.rs`, `connect.rs` TLS wiring): no path declines to Go and the TLS client returns no `Error::Unsupported` any more (the last one, TLS 1.0/1.1 + client certificate, is implemented; `crate::unsupported` removed). Audit of the stopped run: it changed no code in these crates (commit 0ffb0ef only touched remote.rs tests and docs), nothing to restore.

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| gohttp | tls.rs:841 (F, TLS 1.0/1.1; ADR-030 gap 1) | default configuration (no TLS 1.0/1.1) against a TLS 1.2 server with only CBC suites: Go connects (its ClientHello offers 4 ECDHE CBC suites) | implemented (ADR-031.1): rustls, then on `negotiation_failure` a second connection with tlskit and Go's ClientHello (`client_redial`; `dial` and the HTTP transport re-dial) + `tests/tls_fallback.rs` (182 cases vs Go, connection counts checked), `tls::legacy::tests::{retry_only_for_cipher_suite_or_version_refusals,the_retry_keeps_the_configured_versions}`, `http_diff` 354/354 (the TLS 1.0-only case no longer declined) |
| gohttp | tls.rs:841 (F; ADR-030 gap 2) | TLS 1.0/1.1 server asking for the configured client certificate (lib/pq `sslcert` with `ssl_min_protocol_version=TLSv1.0`, S2A ranges): Go authenticates; the port refused with `Error::Unsupported` | implemented (ADR-031.2): vendored tlskit patch (`rust/vendor/PATCHES.md`) + `src/tls/legacy/key.rs` (RSA MD5+SHA-1 PKCS #1 v1.5, ECDSA P-224..P-521 SHA-1, Go's certificate-type/CA selection, `GetClientCertificate`, Ed25519 refused with Go's text) + `tests/tls_fallback.rs` (Go `RequireAndVerifyClientCert` / `RequireAnyClientCert` servers, TLS 1.0 and 1.1), `tls::legacy::tests::legacy_client_signatures_verify`; lib/pq front door vs `./tbls`, PostgreSQL 15 limited to TLS 1.0 / 1.1 with `clientcert=verify-ca`: 20/20 identical |
| gohttp | tls.rs (F, open in P5 verifier row) | ML-DSA-44/65/87 client key pairs (`tls.X509KeyPair` accepts `*mldsa.PrivateKey`) and their TLS 1.3 CertificateVerify | implemented: `src/tls/mldsa.rs` (RustCrypto `ml-dsa` 0.1.3, pure Rust) + `tests/mldsa_keypair.rs` (14 Go-recorded cases: seed form ok for 44/65/87, mismatches, Go's texts for expanded/both/bad tag/length/parameters forms), `tls_fallback` `mldsa65-cert` vs a Go TLS 1.3 server verifying client certificates (rustls and tlskit), `tls::mldsa::tests` |
| gohttp | (new API) | `Config.KeyLogWriter` (NSS key log entries) and `ConnectionState().CipherSuite` | implemented: `tls::KeyLogWriter` on both engines (Go's labels only), `Conn::cipher_suite()`; used by mssql EPA (row below) |
| drivers-mssql-rs | connect.rs:807 (F; P8 OPEN part) | `epa enabled` with NTLM over TLS 1.0-1.2 with certificate verification or `tlsmin=1.0|1.1` (gohttp handshake): Go binds `tls-unique`; the port answered `epa enabled: ... not implemented` | implemented: master secret from gohttp's `KeyLogWriter`, version/suite from the connection, `cbt::tls_unique_of` (tlskit's TLS 1.0/1.1 and 1.2 Finished PRFs) + `cbt::tests::tls_unique_of_gohttp_connections_matches_the_rustls_computation`; fakes `g2-epa-verify-tls12`, `-tlsmin10`, `-verify-cbc`, `-trust-cbc`, `-verify-tls10`: identical to Go, `fakesql.py` logs `cbt match` for both programs |
| drivers-mssql-rs | connect.rs (TLS wiring, ADR-031.1) | SQL Server (or front) with TLS 1.2 CBC suites only, verifying and `trustservercertificate` setups | implemented: the session is opened again (dial, PRELOGIN) and the handshake made with `gohttp::tls::client_tlskit`; `g2-cbc-default`, `g2-epa-*-cbc`, `g2-verify-tls10-default` identical to Go (8/8 `g2-*` cases) |

NEEDS USER APPROVAL: none (everything is pure Rust).

Needs other packages' crates (Go succeeds, Rust still fails; one call each, described for their owners): lib/pq (`drivers-postgres-rs/src/pq/conn.rs`, `tls::client(plain, ..)`), go-sql-driver/mysql (`drivers-mysql-rs/src/proto.rs`), MongoDB (`drivers-mongodb-rs/src/wire.rs`), Spanner gRPC (`drivers-spanner-rs/src/grpc.rs`) and S2A (`crates/gcpauth/src/s2a.rs`) against a TLS 1.2 CBC-only server with a configuration that does not permit TLS 1.0/1.1: call `gohttp::tls::client_redial(sock, &cfg, deadline, &mut |_| Some(<redo the dial and the protocol preamble up to TLS>))` instead of `tls::client` (front door vs Go, PostgreSQL 15 with `ssl_ciphers=ECDHE-RSA-AES128-SHA`, TLS 1.2 only: Go connects, Rust `remote error: tls: handshake failure`). A remote RSA client key (ECP/S2A signer) over TLS 1.0/1.1 needs `gohttp::tls::SignHash::Md5Sha1` (Go's `crypto.MD5SHA1`), which would break gcpauth's exhaustive `SignOpts::from_tls` match: add the variant and its gcpauth arm together (S2A's own Go signer refuses `crypto.MD5SHA1`, so only ECP signers that accept it are affected).

## INT: integration pass before lift (cmd-rs, app, datasource-rs, schema-rs, config-rs, output-*-rs, drivers-mysql/postgres/clickhouse/snowflake/dynamo/databricks-rs, drivers-mssql-rs DSN bytes; wave 11, 2026-12-13)

Re-scan of every crate of the package for `Decline`/`Unsupported`/`decline`/`fallback`: the
non-crash origins left were closed below; what remains is (a) `Unsupported` carrying a recorded
Go crash (D7, answered by the front door), (b) passing on another package's `Unsupported`, (c)
the front-door aggregation (`Fail::Decline` without a crash, `unanswered`) that `app lift`
turns into the internal-error exit. The 127 class F rows of these crates in
decline-inventory.json are all ledgered in the P1, P3, P7, P8, P10, P11 and P12 sections above
(output-rs tmpl.rs:1367 under P3's tmpl.rs:971 re-scan rows; checked by script). Proof:
`rust/cmd-rs/tests/probes/w11_int_probe.py ./tbls rust/app/target/debug/tbls <dir> --live`
25/25 identical; `w11_p1_probe.py` 87/88 (xlsx under RLIMIT_FSIZE, ADR-028, both fail);
`argv_bytes.py` 1526/1526 (was 1470 + 56 known); extdriver e2e 84/84, adv 96 + 3 documented
(ER images, xlsx container). NEEDS USER APPROVAL: none. OPEN: the Windows WAL append above (shared-crate change in gosys).

| crate | file:line | Go behaviour | status |
|---|---|---|---|
| cmd-rs | source.rs:85 (P1 row source.rs:224/227) | SQLite file name holding bytes that are not UTF-8 (escaped argument, `sq:/d/a%FF.db`) opens/creates exactly that file | implemented (stop removed; drivers-sqlite-rs opens `gostr::unescape(name)`; schema name marked as Go bytes) — `w11_int_probe` `sqbytes-json/yaml/md/new-file` |
| datasource-rs | datasource.rs:345 | same, at the DSN layer | implemented — `datasource::tests::percent_decoded_bytes_in_driver_dsns` |
| datasource-rs + cmd-rs | datasource.rs:573 `Found::Bytes` (P12 BLOCKED row) | `tbls-driver-*` in a `PATH` directory that is not UTF-8 runs | implemented (`Analysis::ExtDriver` with escapes, `extdriver::run_bytes_path` via `goexec::run_spec`, ErrDot kept) — `ext_driver_in_a_non_utf8_directory`, `w11_int_probe` `extdrv-zz/yy/xx` |
| datasource-rs | datasource.rs:892 (X) | library `analyze` without the MySQL `dsn.tls` registration (the front door always passes it) | X: Go-shaped internal error, never a fallback; pinned in `dsn_unsupported.txt` (15 library-only inputs) |
| drivers-mysql-rs / drivers-postgres-rs | gobytes.rs:40, pq/mod.rs:87 (X) | `go_bytes_gate` stop when `allow_go_bytes` is off | X: the front door turns it on for every command before anything runs (`app/src/units/cmd.rs`); gate kept as a pure marker |
| cmd-rs | golog.rs (Go package init, not inventoried) | every Go tbls run creates `$HOME/.cache/snowflake` (0700; `XDG_CACHE_HOME`, `SF_TEMPORARY_CREDENTIAL_CACHE_DIR`) and prints gosnowflake's slog `WARN` for an unusable `SF_TEMPORARY_CREDENTIAL_CACHE_DIR` (after databricks-sql-go's init lines) | implemented (`credcache::package_init` in `golog::init`, Go's `lookupCacheDir` texts) — `w11_int_probe` `sfcache-*` (5) |
| schema-rs, output-rs, cmd-rs | P3 verifier item (note_non_nil_slices) | nil versus empty `Tables`/`Relations`/column relations in user templates (`eq .Relations nil`, `%#v`): drivers' `[]*T{}`, JSON `[]` vs missing, `excludeTableFromSchema`, `Clone` | implemented (`schema_rs::NonNilSlices` recorded by JSON decode, `Filter`, clones and `cmd-rs::source`; read by output-rs) — `non_nil_slices_like_go`, `nil_slices::schema_records_its_non_nil_slices`, `w11_int_probe` `nonnil-*` (9) |
| schema-rs, output-md-rs, output-xlsx-rs, drivers-databricks-rs | P11 follow-up (FK to an unanalyzed table) | Databricks relation with a nil `Table`/`ParentTable` on the other table's columns: doc / diff / ER / `out -t xlsx` dereference it and panic | implemented as Go's crash (D7: `panic: runtime error: invalid memory address or nil pointer dereference`, exit 2) via `NilElements::relation_tables`; `collect_tables_and_relations_with_a_nil_table`. INT verifier: `exclude` matching any table (`excludeTableFromSchema` reads `r.Table.Name && r.ParentTable.Name` of every column relation) now crashes as Go does (it kept the placeholder before) — `exclude_table_with_a_nil_relation_table`. A user template reading `.Table.Name` of such a relation still prints the placeholder table (Go: template error); both are non-success paths |
| output-yaml-rs | schema_yaml.rs `output_schema` | `out -t yaml` of a schema holding Go bytes writes unquoted scalars as the bytes | implemented — `w11_int_probe` `sqbytes-yaml` |
| drivers-mysql-rs | proto.rs/auth.rs/dsn.rs (P12 note: `my://.../testdb%FF`) | Go sends the DSN's bytes (database, user, password hashes, attributes, queries, arguments); `%XX` in the database / parameters keeps bytes | implemented (`gobytes::wire`, `dsn::go_unescape`) — `percent_bytes_stay_go_bytes`, `w11_int_probe --live` `dsnbytes-my` (succeeds as in Go) |
| drivers-postgres-rs | pq/config.rs `parse_kv` | lib/pq scans the key=value DSN by runes: each invalid byte is U+FFFD on the wire | implemented — `dsn_bytes_are_runes`, live `dsnbytes-pg` (2) |
| drivers-mssql-rs | tds.rs `ucs2`, ntlm.rs `utf16le` (DSN bytes) | go-mssqldb `str2ucs2` = `utf16.Encode([]rune(s))` (U+FFFD per invalid byte) | implemented (`tds::go_utf16`) — `ucs2_of_go_bytes`, live `dsnbytes-ms` (succeeds as in Go) |
| drivers-clickhouse-rs | dsn.rs, wire.rs, native.rs | user/password/database `%XX` bytes sent as bytes; server exception text keeps the server's bytes | implemented over the native protocol — `percent_bytes_stay_go_bytes`; manual check vs Go (Go itself alternates with `driver: bad connection`). OPEN (cross-package): over `ch+http(s)` the same values go through gohttp's text header/query API (needs byte strings in crates/gohttp) |
| drivers-snowflake-rs | config.rs `query_unescape` (neturl.rs:95 caller) | `%XX` in user/password/database/schema/role/warehouse decoding to bytes: Go keeps them (JSON `�`, URL `%XX`, logs bytes) | implemented (no stop; `query_unescape_go`, `write_go_string` of escapes, log lines unescaped) — `int_tests::percent_bytes_stay_go_bytes`, `go_string_of_escapes` |

## P4R: SQLite residue (crates/sqlite-catalog, drivers-sqlite-rs; wave 11, 2026-12-13)

Residue of P4: the fts5 `%_config` evaluator (ADR-029 point 2), the spliced-name statements
(ADR-029 point 1) and P1's byte path. Proof: `drivers-sqlite-rs/tests/fts5cfg.rs` (268
Go-recorded databases, 53 new `p4r_*`, 266 identical, 2 listed planner cases), `tests/w11.rs`
(`adr029_escaped` rows), `tests/w11_open.rs`, differential corpora vs go-sqlite3 v1.14.53
(scratch oracle, SQLite 3.54.1): ~10,600 JSON, 3,316 date/time (5 `TZ` settings), 62 pragma,
54 UTF-16 (le/be), rtree/fts/generated/flattening sets.

| crate | file:line (inventory) | Go behaviour | status |
|---|---|---|---|
| sqlite-catalog | vtab.rs:974 (fts5 config view), JSON | json.c: every json/jsonb function, `->`/`->>`, JSON5, JSONB, `json_each`/`json_tree`, aggregates, subtype | implemented (`eval/json.rs`) — fts5cfg `p4r_json_*`, `c_jsonerr`, `vw_json_each` |
| sqlite-catalog | vtab.rs:974, date/time | date.c functions and modifiers; `localtime`/`utc` via `localtime_r` | implemented (`eval/date.rs`, `eval/localtime.rs`: TZ, /etc/localtime, TZif footer rules) — `p4r_date_*`, `s_date`, unit `localtime::tests` |
| sqlite-catalog | vtab.rs:974, `pragma_*` TVFs | pragmaVtabFilter: the pragma's rows, hidden arg/schema | implemented (`PagerRows::pragma_rows`, foreign_key_check, table_list/module_list hash order `sqlhash.rs`, temp schema, index_xinfo of WITHOUT ROWID) — `p4r_pragma_*`, `vw_pragma`, unit `sqlhash::tests` |
| sqlite-catalog | lib.rs:427 (UTF-16 database) | TEXT kept in UTF-16: hex/CAST/octet_length/BINARY | implemented (`value::ENC`) — `u16_view`, `p4r_u16_*` |
| sqlite-catalog | vtab.rs:974, LIMIT flattening | flattenSubquery moves a subquery LIMIT after the outer ORDER BY | implemented (`limit_flattened`) — `s_limit_subq`, `p4r_flatten` |
| sqlite-catalog | eval minor kinds | fts5 `content=`/contentless, fts4 contentless (`SQL logic error`), fts4 `languageid`, deep rtree scan, rtreecheck/rtreenode/rtreedepth, VIRTUAL generated columns, ADD COLUMN defaults, recursive CTE ORDER BY, row-value BETWEEN, RIGHT JOIN of a TVF, printf `%r`/`%#Q`/`%j`/`%J`/`%T`/`%S`, unistr/unistr_quote, compileoption_*, auth_* callbacks, fts3_tokenizer, subtype, fts3tokenize without input | implemented — `p4r_rtree_*`, `p4r_fts*`, `p4r_generated`, `p4r_add_column`, `p4r_rec_orderby`, `p4r_rowvalue_between`, `p4r_right_json`, `p4r_printf_ord`, `p4r_unistr`, `p4r_auth*`, `p4r_fts3tok` |
| sqlite-catalog | eval budget | SQLite streams an enormous/endless statement until memory runs out | deterministic: `out of memory` after 400M materialized values (class G) |
| sqlite-catalog | vtab.rs:1117, lib.rs:456 | `version` rows in an order SQLite's planner chooses (index scans, join loop order) | kept `Unsupported`: awaiting the user's decision (ADR-029 point 2; fixtures `pl_index`, `s_join_filter_perm`) |
| sqlite-catalog | eval fts4aux/fts5vocab rows (eval/mod.rs fts4aux_rows, fts5vocab_rows) | rows of an fts4aux/fts5vocab table read by an fts5 config view (FTS index decoding) | implemented in the P4R verification: `eval/fts3aux.rs` (sqlite3Fts3SegReaderStep merge + fts3auxNextMethod counts, `languageid =` constraint) and `eval/fts5vocab.rs` (structure record, fts5SegIterNext/_None, newest-segment merge, SKIPEMPTY, tombstones, col/row/instance, detail full/column/none, NULL for zero counts) — fts5cfg `w11v_aux_*` (14) and `w11v_vocab_*` (32), unit tests `fts3aux::tests`, `fts5vocab::tests` |
| sqlite-catalog | gostmt.rs:141, lib.rs:723 | a name holding a backtick spliced into the driver's PRAGMA: Go runs the SQL it carries | ADR-029 point 1 (approved deviation): names escaped; the real schema is read; the statements are internal errors — w11 `exp/spl*` (`adr029_escaped`), analyze `backtick_*` goldens, open.rs 30 rows counted as escaped |
| drivers-sqlite-rs | open.rs (P1 item) | `sq:` path that is not UTF-8: SQLite opens Go's bytes | implemented: `parse_uri(&gostr::unescape(name))`, error texts as Go bytes — `w11_open::escaped_byte_path_opens_go_bytes` |
| drivers-sqlite-rs | sqlite.rs:133 (A, D3) | non-UTF-8 text when a command does not print Go's bytes | resolved: every command allows Go's bytes; the driver always hands them out |
| sqlite-catalog | localtime on Windows (P) | msvcrt `localtime` with the system time zone | Windows without `TZ`: UTC (needs `GetTimeZoneInformation`, i.e. unsafe windows-sys in a `forbid(unsafe_code)` crate); `TZ` in POSIX form is honoured; listed for the user / live Windows check |

## R2: final TLS/platform residue (crates/gosys registry, crates/gcpauth, crates/gohttp SignHash, drivers-mongodb-rs, drivers-spanner-rs, the TLS call of drivers-postgres-rs / drivers-mysql-rs; wave 11, 2026-12-13)

Re-scan: no decline-to-Go path in gcpauth, drivers-mongodb-rs, drivers-spanner-rs or gosys
(remaining `Unsupported` constructors are ADR-024 crash records or other crates' answers passed
on). Every class F row of these crates in decline-inventory.json (gcpauth 21, mongodb 11,
spanner 2, gosys 0) already has an `implemented` line in sections P6, P6R, P6R2, P9 and P12;
checked by file:line / function, none missing. Nothing restored from a stopped run (the working
tree had no diff in these crates at the start). New in this package (all Go-succeeds sites):

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| drivers-postgres-rs | pq/conn.rs `ssl` (ADR-031.1 "not wired") | TLS 1.2 server with only CBC suites: Go connects (its ClientHello has 4 ECDHE CBC suites), Rust failed `remote error: tls: handshake failure` | implemented: `client_redial` with dial + deadline + SSLRequest again; `rust/scripts/r2_tls_fallback.py` pg cases (7) identical to Go |
| drivers-mysql-rs | proto.rs `start_tls` (ADR-031.1) | same, go-sql-driver/mysql | implemented: second dial, handshake packet, SSL request; auth response for the new scramble; r2_tls_fallback.py my cases (6) identical |
| drivers-mongodb-rs | wire.rs `dial` (ADR-031.1) | same, mongo-go-driver (TCP and unix); mongod closes without an alert | implemented: `client_redial` + one retry after `EOF` before any retry (`tls_handshake`); r2_tls_fallback.py mongo cases (3) identical |
| (all three) | — | certificate / host name failures must not be retried | verified: r2_tls_fallback.py `cert` cases (9) identical, Rust connection counts equal to Go's for pg/MariaDB |
| gohttp + gcpauth | tls/remote.rs `sign_legacy` (ADR-031.2 "open"), ecp.rs `SignOpts::from_tls` | remote RSA key (ECP) over TLS 1.0/1.1: Go's ECP client signs `crypto.MD5SHA1` | implemented: `SignHash::Md5Sha1`, `Hash::Md5Sha1 = 8`; tests `tls::remote::tests::legacy_digests_as_go`, `ecp::tests::md5sha1_from_tls`, live `ecp_tls_probe::ecp_rsa_key_tls10_tls11_as_go` (Go ECP client vs port, TLS 1.0 and 1.1: identical) |
| gcpauth | s2a.rs `signature_algorithm` | S2A asked for MD5SHA1 / SHA1 | Go fails too: Go's `unknown signature algorithm` kept; test `s2a::tests::signature_algorithms_as_go` |
| gcpauth | lib.rs `manufacturer` (Windows) | GCE check ran `powershell.exe` (external program, forbidden) | implemented in-process: gosys `registry` (`RegGetValueW`) `HARDWARE\DESCRIPTION\System\BIOS` `BIOSVendor`, same answer (ADR-032 deliberate deviation in failure texts only); tests `direct_path_tests::manufacturer_parse_as_go`, gosys `registry::tests::{decode_as_go,error_texts}`; `reads_the_registry` (cfg(windows)) needs a live Windows run |
| gcpauth | metadata.rs `on_gce` try-harder | Windows `systemInfoSuggestsGCE` (registry `SystemProductName`, prefix `Google`); the port read the Linux DMI file on every OS | implemented: `system_info_suggests_gce`; test `metadata::tests::windows_product_name_as_go` |
| drivers-spanner-rs | grpc.rs (non-proxy TLS via gohttp `h2::dial_tls`) | G2 made Spanner re-dial with CBC suites, which grpc-go never offers (Rust connected where Go refuses: a TLS downgrade) | fixed: `dial_grpc_tls` (no retry, grpc-go's full ALPN text); proxy path keeps `tls::client`; tests `grpc::r2_tests::grpc_tls_as_grpc_go`, `rust/scripts/r2_spanner_tls.sh` (CBC-only identical DeadlineExceeded, AEAD identical output) |
| gcpauth | s2a.rs, xds/mod.rs TLS dials | same grpc-go rule (S2A also TLS 1.3 only) | no retry by design; test `tests/s2a_tls_r2.rs` (Go error, one connection) |

NEEDS USER APPROVAL: none. OPEN: the Windows WAL append above (shared-crate change in gosys).

### R2 verifier (wave 11, 2026-12-13)

Light check. No decline-to-Go path left in gosys, gcpauth, drivers-mongodb-rs, drivers-spanner-rs
(remaining `Unsupported` values are recorded Go crashes, ADR-024, or other crates' answers passed
through; gosys `user::current` / `windows_sam_compatible_base` answer `Unsupported` only on OSes
where no caller reaches them). All 34 class F rows have ledger lines. Re-run once:
`r2_tls_fallback.py` 25/25 identical, `r2_spanner_tls.sh` identical for CBC-only and AEAD.

| crate | file:line | behaviour | status |
|---|---|---|---|
| gcpauth | lib.rs `manufacturer` (Windows) | R2 read `SystemManufacturer` (SMBIOS type 1); `Win32_BIOS.Manufacturer`, which Go's PowerShell line reports, is the SMBIOS type 0 BIOS vendor | fixed: reads `HARDWARE\DESCRIPTION\System\BIOS` `BIOSVendor`; test `direct_path_tests::manufacturer_parse_as_go` (key and value name pinned); ADR-032 corrected |

NEEDS USER APPROVAL: none. OPEN: the Windows WAL append above (shared-crate change in gosys).

## FIN: final residue (crates/awscore, crates/tbls-expr, crates/goyaml, drivers-bq-rs, cmd-rs snowflake init, drivers-snowflake-rs init; wave 11, 2026-12-13)

Re-scan of the code as it is now (grep `Decline|Unsupported|decline|fallback`): no path in
these crates declines to Go. Remaining `Unsupported` constructors are ADR-024 crash records
(`godiag::crash`, front door prints Go's `panic:` line, exit 2) or other crates' answers passed
on (`client::failure` turns them into Go text unless a crash was recorded). Nothing restored
from a stopped run (no diff in these crates at the start; the WIP commits since cb9d840 do not
touch them). Every class F row of these crates in decline-inventory.json is listed (status of
the package that closed it, re-checked; test names as they are now):

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| awscore | endpointcreds.rs:191 (not inventoried; found by the INT scan) | container endpoint whose scheme is not http/https (`AWS_CONTAINER_CREDENTIALS_FULL_URI=ftp://x/creds`; config only restricts `http` hosts): Go goes to net/http, `Get "ftp://x/creds": unsupported protocol scheme "ftp"` after 3 provider and 4 operation attempts, exit 1 | implemented (scheme check removed; gohttp's transport gives Go's text and retry class) — `endpointcreds::tests::non_http_scheme_as_go`; Go `./tbls` text identical (ftp and gopher) |
| awscore | creds.rs:341 | expired `aws login` session refresh (signin `CreateOAuth2Token`, DPoP) | implemented (P6 verifier) — `login::tests::refresh_as_go` |
| awscore | http.rs:107 | 307/308 redirects | implemented (P6) — `http::tests::redirects_as_go` |
| awscore | sjson.rs:675 | `date-time` / `http-date` JSON timestamps | implemented (P6) — `client::tests::http_date_errors_as_go` |
| goyaml | ast.rs:468 | block sequence re-indentation cutting a rune | implemented (P2R, Go's bytes) — `parser::tests::block_sequence_string_cut_inside_a_rune_keeps_gos_bytes` |
| goyaml | decode.rs:257 | `fmt.Sprint` of a `!!timestamp` with an offset (time.Local) | implemented (P2, tbls_expr::gotime) — config-rs corpus |
| goyaml | decode.rs:756, format.rs:211, parser.rs:870, parser.rs:1925 | nesting / document count past the port's recursion | implemented (P2R: thread stack, go-yaml's maxDecodeDepth) — `parser::tests::deep_nesting_on_a_large_stack`, `decode::tests::exceeded_max_depth_as_go` |
| goyaml | decode.rs:812 | integer token with a float value | unreachable (the scanner types a token as integer only when ToNumber does): internal error `goyaml: internal error: ...`, never a fallback — `decode::tests::internal_stops_are_plain_errors` |
| goyaml | decode.rs:953, decode.rs:1187 | hex floats at the overflow boundary | implemented (P2) — `decode::tests::closed_declines` |
| goyaml | decode.rs:1248 | alias making a pointer to an anchored value | implemented (P2) — `decode::tests::closed_declines` |
| goyaml | decode.rs:1585 | alias of a typed anchored struct/slice/map into `interface{}` | unreachable for tbls' types (the only `interface{}` field is Format's, decoded in an all-bool anonymous struct; DSN/dict text is untyped): internal error — `decode::tests::internal_stops_are_plain_errors` |
| goyaml | parser.rs:940 | comment token reaching parseToken | unreachable (comments filtered before grouping, mode 0): internal error |
| tbls-expr | funcs.rs:844, vm.rs:982 | `FieldByNameFunc` with an empty name on a time struct | implemented (P2) — tests/corpus2.rs |
| tbls-expr | funcs.rs:1163 | `%s` of composite values | implemented (P2, `write_s`) — tests/corpus2.rs |
| tbls-expr | methods.rs:45, 52, 59, 95, 113 | method argument of an unexpected type | unreachable (checker + typed call convert arguments): internal error `tbls-expr: internal error: ...` (exit 1) — `invariant_tests::internal_stops_are_plain_errors` |
| tbls-expr | methods.rs:155, 171 | unknown time.Time / Duration method | unreachable (`method_by_name` tables equal the implemented sets): internal error — same test |
| tbls-expr | parser.rs:280 | nil first node in a sequence | unreachable (Go appends only while no error is set): internal error — same test |
| tbls-expr | parser.rs:302 | expression nesting | implemented (P2/P2R, no limit, stack grows with input) — tests/corpus.rs |
| tbls-expr | parser.rs:660 | float literal | unreachable after Go's grammar check (Go's syntax path) |
| drivers-bq-rs | api.rs:73 | any `GOOGLE_CLOUD_UNIVERSE_DOMAIN` | implemented (P12) — `api::tests::resolve_relative_as_go` |
| drivers-bq-rs | api.rs:411 | redirects from the BigQuery API | implemented (P12) — tests/replay.rs `redirects_and_project_detection` |
| drivers-bq-rs | bq.rs:103 | `*detect-project-id*` | implemented (P12) — tests/replay.rs `redirects_and_project_detection` |

Other sites closed here (not Go-succeeds): awscore endpointcreds.rs:104, imds.rs:90, sso.rs:374
(provider built from another `CredSpec` kind: every caller passes the matching kind),
client.rs:390 (endpoint URL that does not re-parse: the rules parsed the same string), sso.rs:175
(SSO cache number beyond float64 at re-encode: such documents are already ignored), proto.rs:155
/ sts.rs:120 (unknown shape) and the missing-embedded-model sites: `client::internal` (`awscore:
internal error: ...`, a plain error, exit 1; never a crash record or fallback) — test
`endpointcreds::tests::internal_errors_are_plain_errors`. The local `unsupported(...)` helpers
are renamed `failed(...)`. tbls-expr (44 internal-invariant stops) and goyaml decode.rs (6) were
already internal errors (P2/P2R); each was re-read and is an invariant of the port's own
bytecode/AST (comment at each site). drivers-bq-rs model.rs: the 12 `panic_decline` sites are
Go's nil-pointer panics recorded through `godiag::crash` (D7), checked against Go by
tests/json_corpus.rs (47 recorded panics); renamed `nil_dereference_crash`.

ADR-019 restored in behaviour (INT had made every command run gosnowflake's package init):
cmd-rs `golog::init` no longer creates `$HOME/.cache/snowflake` (or the XDG /
`SF_TEMPORARY_CREDENTIAL_CACHE_DIR` location) or prints the slog WARN line; the Snowflake
driver does both in `Db::open` when a Snowflake DSN is used (front door vs Go with a Snowflake
DSN: same WARN line, same `.cache/snowflake` 0700, same error; `version`: Go creates the
directory, Rust does not). ADR-019's entry was not changed by INT. Harness:
`cmd-rs/tests/probes/w11_int_probe.py` compares Go's result with these side effects removed
(`adr019`, every case): 21/21 identical.

NEEDS USER APPROVAL: none. OPEN: the Windows WAL append above (shared-crate change in gosys).

FIN verifier (2026-12-13): `crates/awscore/src/http.rs` `HttpClient::send` printed the
endpoint URL of net/http's `*url.Error` with its password (`AWS_CONTAINER_CREDENTIALS_FULL_URI=
http://u:<pw>@127.0.0.1:1/c` or `ftp://u:<pw>@x/c`); Go prints `u:***@` (`stripPassword`).
Fixed, same text as Go `./tbls` for set, empty and absent passwords —
`endpointcreds::tests::url_error_strips_password`.

## S3: final SQLite residue (crates/sqlite-catalog, drivers-sqlite-rs, crates/gosys/src/wintz.rs; wave 11, 2026-12-13)

Re-scan of both crates at the start: the only remaining `Unsupported` constructors were the
planner-order answers (`lib.rs` `query_table`, `vtab.rs` fts5 `%_config`) and the random-suffix
model (`resolve.rs`); nothing from the stopped earlier run was found in `git diff HEAD` (no
site had been turned into an error). After S3 `sqlite_catalog::Error` has no `Unsupported`
variant and `drivers-sqlite-rs` constructs none. Proof: go-sqlite3 v1.14.53 oracle (scratch
`gen rows`, read-write and read-only opens) and Go `./tbls out -t json`; `tests/fts5cfg.rs`
now 361 Go-recorded databases (40 new `s3_*`, 7 `s3v_dmg_*` from the verifier).

| crate | file:line (inventory / found) | Go behaviour | status |
|---|---|---|---|
| sqlite-catalog | vtab.rs:1117, lib.rs:646 (inventory lib.rs:456) | fts5 `%_config` view whose `version` rows disagree in an order SQLite's planner chooses (index scan, join order) | implemented per ADR-031 point 3 (approved deviation): plain scan order; `s_join_filter_perm` now identical to Go, `pl_index` differs as approved (`deviations.txt`) — `fts5cfg::fts5_config_views_match_go` |
| sqlite-catalog | resolve.rs:436 (A, D2) | random suffix of the 6th+ same-named view column | X for tbls: the driver always sets deterministic suffixes (`drivers-sqlite-rs/src/sqlite.rs:107`); the test-only model of SQLite's random draw now answers `Error::Internal` — `reference::deterministic_suffix_*` |
| sqlite-catalog | eval (found: P4R residue) | JSON subtypes through flattened subqueries/views and scalar subqueries; `nullif`/`min`/`max`/`CAST AS TEXT` pass a subtype on; window results and sorters drop it | implemented (`eval/flatten.rs`: `flattenSubquery` restrictions incl. MATERIALIZED CTEs, compound arms, `SF_ComplexResult`, OmitOrderBy) — fts5cfg `s3_sub_*`, `s3_scalar*`, `s3_agg_max`, `s3_nullif`, `s3_cast`, `s3_window`; ~10,000 random views vs go-sqlite3: 0 value differences |
| sqlite-catalog | eval (found) | a column of an ordinary table with 11+ columns whose 11th value is 74 read as JSON (subtype slot read for any frame) | fixed: subtype slots only for json_each/json_tree cursors and flattened subqueries — fts5cfg `s3_slot10` |
| sqlite-catalog | eval (found) | `x UNION y LIMIT 1` and scalar `(SELECT ... UNION ...)` run their arms like UNION ALL (`unionWithLimitOne`, SQLite 3.5x) | implemented — fts5cfg `s3_union_limit1`, `s3_scalar_union1` |
| sqlite-catalog | eval (found) | a scalar subquery's implicit `LIMIT 1` blocks flattening of its LIMIT subqueries | implemented — fts5cfg `s3_scalar_limit_flat` |
| sqlite-catalog | eval (found) | `sub-select returns N columns - expected 1` at prepare time (also when no row evaluates it) | implemented — fts5cfg `s3_scalar_cols`, `s3_scalar_cols_rows` |
| sqlite-catalog | lib.rs `other_pragma` integrity_check/quick_check (inventory lib.rs:723 "reads every row") | `pragma_integrity_check` / `pragma_quick_check` report b-tree damage, wrong entry counts, NULL/type/STRICT violations, CHECK failures (not on read-only connections), missing/imprecise/non-unique index entries, WITHOUT ROWID key order, rtree damage; a constructor checking its own table fails | implemented (`integrity.rs`) — fts5cfg `s3_ic_*` (13), `fts5cfg::integrity_check_on_a_read_only_connection_ignores_check_constraints`; scratch corpus of 27 damaged/inconsistent databases × 5 views vs go-sqlite3: 24 identical; the other 3 were damaged-page reads (one failing in both), closed by the `walk` row below |
| sqlite-catalog | file.rs `walk` (found; S3 verifier) | a table or index b-tree read through a damaged page (a cell pointer past the page or past the cell area, one cell too many, a child page shared by two parents, a record header size of 0, serial types 10/11): SQLite's cursor reads the cell at the masked offset (`findCell`, `cell_size_check` off) and reports what it finds (`row 14 missing from index ti`, garbage rows, NULL columns) | implemented (S3 verifier): `Pager::walk_tree` follows SQLite's cursor (masked cell pointers, `btreeParseCellPtr[Index]` with `fetchPayload`/`accessPayload` checks through `scan::cell_payload`, cycles only along the path, depth 20) and `Pager::record` reads a header size below its own varint as no columns and serial types 10/11 as NULL — fts5cfg `s3v_dmg_ic_extra_cell`, `s3v_dmg_rows_extra_cell`, `s3v_dmg_rows_masked_ptr`, `s3v_dmg_rows_shared_child`, `s3v_dmg_rows_header0`, `s3v_dmg_rows_serial10`, `s3v_dmg_rows_wr_masked_ptr` (Go-recorded, `gen.py.txt` byte patches); a cell pointer that lands on bytes SQLite also rejects still fails in both (`database disk image is malformed`) |
| sqlite-catalog | integrity.rs (found) | fts3/fts4/fts5 `xIntegrity` compare the full-text index with the content table | OPEN (implementable in pure Rust, not done; not a user-approval item): consistent indexes report nothing as in SQLite (same answer); a damaged full-text index named in `pragma_integrity_check('<fts table>')` is not reported (Go reports it, e.g. `malformed inverted index for FTS5 table main.f`). Needs the fts5/fts3 tokenizers and checksum passes (est. 1-2k lines). Only reachable through an fts5 `%_config` view over `pragma_integrity_check` on a damaged full-text index; the same answer as HEAD (which answered `ok` for every database) |
| sqlite-catalog | schema.rs `create_auto_index` (found) | a column `PRIMARY KEY DESC` of a WITHOUT ROWID table is a DESC index key (`index_xinfo` desc=1, key order) | fixed — fts5cfg `s3_pk_desc_xinfo`, integrity corpus `wpk` |
| sqlite-catalog | eval/localtime.rs (P, P4R residue) | Windows: msvcrt `localtime` — system zone from `GetTimeZoneInformation` (current rules for every year), `TZ` in the CRT's own form with US DST rules, empty `TZ` = system zone | implemented (`eval/localtime.rs` `crt`, `gosys::wintz` reads the OS record; unsafe confined to gosys, ADR-011 OS binding) — `crt_tests::system_zone_matches_tzdb_for_current_rules` (4 Windows zones vs tzdb 2008-2037), `tz_variable_uses_the_us_rules` (EST5EDT vs America/New_York 1976-2037), `tz_variable_forms`, `near_the_epoch_and_absolute_dates`; type-checked for x86_64-pc-windows-gnu; a live Windows run remains on the manual-check list |
| both | files Go writes (P4 row) | WAL checkpoint / side-file removal, `_journal_mode` / `_auto_vacuum` conversions, page 1 of an empty file, `-wal`/`-shm`/dot-lock creation | NEEDS USER APPROVAL (unchanged from P4): answers identical, the files are not written; implementable in pure Rust as page writes under SQLite's lock protocol if the side effects are wanted |

## W12-cloud: pre-lift audit (drivers-bq/spanner/snowflake/databricks/mongodb/dynamo-rs, crates/awscore/azidentity/gcpauth; wave 12, 2026-12-13)

Decline scan: every remaining `Unsupported` in these crates is a `godiag` crash record (D7) or
another crate's error passed on; no crate constructs one of its own (the `Unsupported` variants
of awscore `xml`/`sjson`/`http`, gcpauth `gojson`/`http`/`keys` and azidentity are never
produced). Snowflake's `PlainHttp` checks (transport.rs:122/130/172) are the test double's only.
Ledger check: all 88 class F rows of these crates have a ledger line; the 16 without a named test
got one (below) or are covered by the new sweep (`rust/scripts/cloud_adv_w12.py`).

| crate | file:line (inventory / found) | behaviour | status |
|---|---|---|---|
| gcpauth | apiimpersonate.rs:68 | impersonation over a self-signed JWT (`GOOGLE_CLOUD_UNIVERSE_DOMAIN` other than googleapis.com) | implemented — go_oracle `{bq,sp}_imp_sa_universe_env`, `_universe_google` (new, Go-recorded) |
| gcpauth | oauth2lib.rs:223 | `id_token` in an x/oauth2/jwt token response (`jws.Decode`) | implemented — go_oracle `{bq,sp}_imp_sa_id_token{,_parts,_b64,_json}` (new); fixed: decode errors name `jws.ClaimSet` (were `Claims`) |
| gcpauth | keys.rs (found by the sweep) | a key whose outer DER element is not a SEQUENCE (`tags don't match (16 vs …) {…} pkcs8 @2`), a truncated header (`truncated tag or length`) | fixed: Go's encoding/asn1 texts for PKCS#8 / PKCS#1 / SEC 1 (PKCS#1 printed the rsa crate's text) — `keys::tests::outer_tag_mismatch_texts_as_go` (Go 1.27.3 outputs) |
| drivers-databricks-rs | sdk.rs:214 | `skip_verify` | test added — `sdkauth::tests::skip_verify_reaches_the_sdk_transport` (SDK client only, as Go) |
| drivers-databricks-rs | sdk.rs:457 | `#`, `?`, escapes in a Unity Catalog table name | test added — `sdk::tests::table_request_targets_as_go` (Go's `RequestURI()` for 10 names) |
| drivers-databricks-rs | sdkauth.rs:550 | Azure Resource Manager error mapping | test added — `sdkauth::tests::azure_resource_manager_errors_as_go` |
| drivers-databricks-rs | sdkauth.rs:1156 | `Retry-After` HTTP date | test added — `sdkauth::tests::retry_after_http_dates` (Go `http.ParseTime` values) |
| drivers-databricks-rs | sqlgo.rs:2041 | Arrow result without `arrowSchema` | covered — `tests/recorded.rs` `all_types` (batches without a schema message) |
| drivers-mongodb-rs | pemkey.rs:690 | multi-prime RSA client key | test added — `tests/enckeys.rs` `multi_prime_rsa_client_keys_load_as_go` (PKCS#1 and PKCS#8, armour added at run time) |
| drivers-snowflake-rs | rest.rs:468 | result URL escaping | test added — `rest::url_tests::result_urls_escaped_as_go` |
| drivers-snowflake-rs | auth.rs:645 | TOKENACCESSOR | identical to Go (first panic line, exit 2) — sweep `x_sf_tokenaccessor` |
| drivers-spanner-rs | env.rs:186 | `HTTPS_PROXY` refused / malformed | identical — sweep `x_span_proxy_refused`, `x_span_proxy_bad` |
| drivers-dynamo-rs / awscore | client.rs:211 (P6 decision) | endpoint discovery: Go sends `DescribeEndpoints` (async) and may use the discovered endpoint; the port never does | OPEN for the user (not covered by an ADR): output/errors identical, requests differ (see the wave 12 report) |

Sweep `rust/scripts/cloud_adv_w12.py` (Go `./tbls` vs the front door, new cases: GCP credential
files, BOM, `creds` edge cases, proxies; Snowflake/Databricks DSN options and offline errors;
MongoDB URI options against compose mongo; DynamoDB env/profile/endpoint options against
DynamoDB Local; multi-prime keys, TOKENACCESSOR, Spanner/BigQuery proxies): 125 cases (251 steps), 0 mismatches after normalizing random ids,
timestamps and durations (one fix, the gcpauth key texts above).

## W12-core: pre-lift audit (app, cmd-rs, cobra-rs, config-rs, cmdutil-rs, schema-rs, output-*-rs, crates/gosys/goexec/gostdio/godiag/goslog/gostack/gotemplate/goyaml/gojson/tbls-expr, datasource-rs, datasource-http-rs, datasource-github-rs; wave 12, 2026-12-13)

Decline scan: every remaining `Unsupported` / `Decline` in these crates is a `godiag` crash
record (D7, ADR-024), another crate's error passed on (gohttp, goexec), the lift's aggregation
in `app/src/units/cmd.rs` (`unanswered`, which `TBLS_RUST_NO_FALLBACK` turns into an internal
error), a test loader (`cobra-rs` `JsonOnlyLoader`), or a value that is never produced on a
supported target (`gosys::user` off macOS/windows, `goexec` "processes on this platform" off
unix/windows, `gosys::osfile::FileError::Unsupported`, `datasource_rs::neturl::unescape_utf8`'s
signal, which drivers-sqlite-rs turns into Go's bytes). Ledger check: all 111 class F rows of
these crates have a ledger line naming their file:line; every OPEN line of P2/P1 is closed by
P2R/INT.

| crate | file:line (found) | behaviour | status |
|---|---|---|---|
| output-gviz-rs | render.rs `render_go` (found by the sweep) | `doc`: a DOT syntax error in a table/viewpoint image (e.g. a table named `o."Quoted N"`) after the schema image: go-graphviz's cgraph lexer keeps the rest of the last good graph's closing line (`memiofread` feeds flex a line at a time; only a failed parse flushes it), so Go reports `syntax error in line 2` where a fresh parse says `line 1` | fixed: `LEXER_CARRY` (thread-local) prepends that rest to the next parse — `lexer_carry_tests::carried_line_after_a_successful_parse_as_go` (sequences checked with a go-graphviz 0.2.10 probe), sweep `s7.py` `r-doc`, `r-hide`, `n-doc` (6 cases) |

Sweep `rust/scripts/core_adv_w12/` (`harness.py` + `s1.py`..`s9.py`, Go `./tbls` vs the front
door with `TBLS_RUST_NO_FALLBACK=1`, new cases only): configs (format/er/viewpoints/lint/dict/
relations/comments/templates/requiredVersion/baseUrl/disableOutputSchema, YAML anchors, flow
style, CRLF, BOM, tabs, multi-doc, `${VAR...}` forms), user templates (md/dot/puml/mermaid,
every FuncMap function, fmt verbs), json:// and http:// sources (headers, userinfo, redirects,
errors), external subcommands (TBLS_SCHEMA contents/mode, env) and drivers, a scratch SQLite
schema with odd names/generated/STRICT/WITHOUT ROWID/FTS5/views/triggers, a rich json:// schema
(functions, enums, viewpoints, labels, null elements), flags/commands/completion, file-system
errors, non-UTF-8 env values, and DSN options against the compose PostgreSQL 9.5/16/18, MySQL
5.6/8, MariaDB, SQL Server, ClickHouse, MongoDB and DynamoDB Local: 354 cases, 352 identical after
the fix above and the documented normalizations (ADR-013 image bytes, ADR-024 goroutine dumps,
ADR-026 unrelatedTable order, Go pointer values in dburl dumps), 2 ADR-028 (xlsx on stdout,
`excl_<n>` in a TMPDIR error);
xlsx contents checked with `xlsx_compare` (same). Existing harnesses re-run: w11_int (25/25
live), w11_p1 (87/88, the known ADR-028 xlsx RLIMIT text), crash_order (39, all identical or
ADR-024/025), extdriver_e2e 84/84, extdriver_adv 96/99 (3 = ADR-013 svg, ADR-028 xlsx),
ls_corpus 1200/1200, ls_adv 800/800, argv_bytes 1526/1526, config panic_corpus 820 (ADR-024),
lint_unrelated_order 97/97 among Go's orders, gotemplate e2e 83/83, datasource-github-rs e2e
164/167 + 176/179 + 70/70 (the 6 others: ADR-024 dumps, and Go's own race between
`net/http: request canceled` and `context deadline exceeded` on client timeouts, which the
committed fixtures recorded the other way round).
Gates: fmt, clippy `--all-targets -D warnings` and tests of all 24 crates (gostack's
`recursion_stops_at_the_end_of_the_stack` now stops at 100x the small stack instead of touching
the whole 16 GiB reservation, which the OOM killer ended on a loaded 15 GB machine); clippy
`--lib -D warnings` for x86_64-pc-windows-gnu and aarch64-apple-darwin (48/48); replay 545/545.

## W1: SQLite approved writes and full-text xIntegrity (crates/sqlite-catalog, drivers-sqlite-rs; wave 11, 2026-12-13)

Re-scan at the start (grep `Decline|Unsupported|decline|fallback`): no decline-to-Go path in
either crate (`sqlite_catalog::Error` has no `Unsupported` variant; the only `Unsupported`
match in drivers-sqlite-rs is datasource-rs's answer for an undecodable query escape, handled
in place). `git diff HEAD` for both crates was empty: nothing from a stopped run to restore.
The class F rows of both crates in decline-inventory.json are listed with their status in
sections P4, P4R and S3 (re-checked); this package closes the two items those sections left
for the user or open. Proof: Go `./tbls` on copies (scratch harness: outputs, exit codes and
every file's bytes), `tests/writes.rs` (195 Go-recorded cases), `tests/fts5cfg.rs` (69 new
`w1_ic_*` Go-recorded databases).

| crate | file:line (inventory / found) | Go behaviour | status |
|---|---|---|---|
| both | files Go writes (P4/S3 row, ADR-029 point 3 approved) | `_auto_vacuum=1\|2` on an auto-vacuum or empty/missing database (incremental flag, change counter, full auto-vacuum of free pages at commit with page relocation and pointer map, page 1 of a new database) | implemented (`sqlite_catalog::write`, `drivers-sqlite-rs/src/write.rs`) — `tests/writes.rs::writes_leave_the_files_go_leaves` (byte-identical to Go), unit `write::tests::new_database_page_one_as_sqlite` |
| both | same | `_journal_mode=WAL` on a rollback database (bytes 18/19, counter; page 1 of an empty file) and any other mode on a WAL database (checkpoint, `-wal`/`-shm` removed, bytes 18/19 in the new mode: TRUNCATE leaves an empty `-journal`, PERSIST one with a zeroed header) | implemented — same test; PERSIST journal record checksums use a fixed nonce (Go's is random: class G) |
| drivers-sqlite-rs | open.rs Wait::Nested (found) | later database/sql connections run the pragmas again: WAL auto-vacuum databases commit once per connection (change counter + connections); in rollback mode the failing second connection's rollback deletes the `-journal` | implemented (`sqlite.rs` `open_connection`, `nested_failure`) — same test (`av_wal`, `av_full ... _journal_mode=WAL`, `... PERSIST/TRUNCATE` cases) |
| drivers-sqlite-rs | write.rs / walappend.rs (found) | the writes under SQLite's locks: busy handler on RESERVED/EXCLUSIVE (`database is locked` after `_busy_timeout`), leaving WAL with another connection attached fails at once, a WAL write with another connection attached appends frames and updates the wal-index | implemented — `tests/writes.rs::wal_write_with_another_connection_attached` (Python sqlite3 holder; skipped without python3), scratch concurrent harness vs Go (12/12 same answers and exit codes, database identical; the WAL differs only in SQLite's random salts and read-mark slots) |
| drivers-sqlite-rs | open.rs `finish_open` (found) | `_journal_mode=WAL&_locking_mode=EXCLUSIVE` on a database already in WAL: the WAL is opened with shared memory before the locking mode is set, no EXCLUSIVE lock is taken, nested queries succeed (Go exit 0; Rust failed `database is locked`) | fixed (`wal_open_shared`) — `tests/writes.rs` (`wal_nofile`/`wal_frames`/`av_wal`/`av_incr_wal_frames` `..._locking_mode=EXCLUSIVE`) |
| sqlite-catalog | integrity.rs (S3 OPEN row) | fts3/fts4/fts5 `xIntegrity`: checksum of the index against the tokenized content, fts5 `%_docsize` sizes, totals record, row counts, segment pages against `%_idx`; texts `malformed inverted index for FTS<n> table main.<t>`, `fts5: corruption found reading blob <rowid> from table "<t>"`, `fts5: corruption on page <p>, segment <s>, table "<t>"` | implemented (`src/ftsck/`: fts3 `simple`/`unicode61`, fts5 `unicode61`/`ascii`/`trigram` tokenizers with SQLite's Unicode tables copied verbatim; `eval/fts5vocab.rs` `index_cksum`, `eval/fts3aux.rs` `scan_doclists`) — fts5cfg `w1_ic_*` (69 cases: healthy, content/row/docsize/averages/leaf/idx/segdir damage; prefix indexes, detail none/column, columnsize=0, UNINDEXED, remove_diacritics 0/2, tokenchars, categories, languageid, external content, contentless), unit `ftsck::tok::tests` |
| sqlite-catalog | ftsck (found) | the content checksum of a table whose tokenizer is `porter` (fts3/fts4 and fts5, fts5 `porter` over any parent tokenizer): Go reports a damaged content table, Rust reported `ok` | implemented by the W1 verifier (`src/ftsck/porter.rs`: fts3_porter.c `porter_stemmer` + `copy_stemmer`, fts5_tokenize.c `fts5PorterCb` + steps) — unit `ftsck::porter::tests::porter_tokens_as_sqlite`, `porter_oracle` (ignored; 134,657 words x fts3/fts5/fts5-ascii identical to SQLite 3.53 fts3tokenize/fts5vocab), fts5cfg `w1v_p3_*`/`w1v_p4_*`/`w1v_p5*_*` (26 Go-recorded cases: different stem, same stem, copy stemmer, diacritics, parents ascii/unicode61 args/trigram) |
| sqlite-catalog | ftsck mod.rs (found by the W1 verifier) | fts5 content edited behind the index with the token counts unchanged: Go reports `fts5: checksum mismatch for table "t"` (set by `sqlite3Fts5IndexIntegrityCheck`), Rust reported `malformed inverted index for FTS5 table main.t` | fixed (`Damage::Checksum`) — fts5cfg `w1v_f5_cksum`, `w1v_f5col_cksum`, `w1v_p5*_content` |
| drivers-sqlite-rs | write.rs `mod lock` / walappend.rs `append` (cfg not unix) | Windows: a write (`_auto_vacuum`/`_journal_mode`) while another connection has the database open in WAL mode: Go appends to the WAL; Rust waits and fails `database is locked` | OPEN (class P): pure Rust is possible (windows-sys `LockFileEx`), but this crate forbids `unsafe` and gosys (not owned by W1) has no byte-range lock wrapper; needs `gosys` safe `lock_file_ex(file, offset, len, exclusive, fail_immediately)` / `unlock_file_ex`, then the unix lock code applies unchanged; plus a live Windows check |
| sqlite-catalog | file.rs `walk` (S3 verifier row) | lenient table-cursor reading of damaged pages in integrity_check | already implemented by the S3 verifier (re-checked; nothing left) |

Not done (approved housekeeping, ADR-029 point 3): the close checkpoint of a WAL nothing was
written to, deleting a stale `-wal` next to an empty database, the read-only `-shm`, dot-file
lock directories — checked to leave consistent, readable databases (the `sqlite3` CLI and
Python's sqlite3 read every result and pass `integrity_check`; `tests/writes.rs` counts the 10
housekeeping cases). Windows: whole-file lock (`File::try_lock`) instead of `LockFileEx` byte
ranges for the writes (live Windows check list).

NEEDS USER APPROVAL: none. OPEN: the Windows WAL append above (shared-crate change in gosys).

Existing harnesses re-run once (Go `./tbls` vs the front door, 2026-12-13): every mismatch is an
approved deviation or harness noise, none a Go-succeeds failure — xlsx container/temp leak
(ADR-028), `unrelatedTable` order (D8/ADR-026), goroutine dumps (ADR-024), both-sides-empty
images (the comparator prints object addresses), random request ids/ports, MongoDB handshake
`client` fields (ADR-019), Go-side timing (connection reuse, async retries). DynamoDB run.py
2,167 steps / adversarial 404; MongoDB TLS+replica-set 356, adversarial 196, mock 142 (2
timing flakes identical on re-run), MONGODB-AWS 131 cases (outputs and AWS requests identical;
mongo logs differ only by lsid and ADR-019 handshake fields — aws.py compares them raw);
Spanner emulator 427; BigQuery fakebq + `--spanner` 2,114; Snowflake 824; Databricks 351 of
363 fixtures (4,519 steps; the two 5-minute-retry fixtures not re-run, covered by
`tests/replay.rs`); awscore probes paths 34/34, adversarial paths 160 + 3 wording-only
(non-UTF-8 `HOME`/token-file path printed with U+FFFD where Go prints the byte; the file is
opened with its bytes; both fail), SSO write 39/39, credential_process 91/91. Cargo tests of
all 9 crates pass. Noted for other owners: Go `out -t xlsx -o out.xlsx` on the Databricks
nil-parent FK crash leaves an empty `out.xlsx` (Go creates the file before panicking); the
front door creates none (cmd-rs / output-xlsx-rs, D7 path).

## W12-net: pre-lift audit (crates/gohttp, crates/gonet, rust/vendor/tlskit, platform code of all crates; wave 12, 2026-12-13)

Decline scan: gohttp, gonet and tlskit construct no `Unsupported` that reaches a caller: the
`Error::Unsupported` variants of gohttp/gonet (and `VErr::Unsupported`, `LookupError::Unsupported`)
are never produced (kept for callers' matches); tlskit's internal `Unsupported` errors (explicit
curves, a version the engine does not speak, a scheme the client did not offer) are failures
where Go fails too and reach the caller as `tls: ...` texts. ocsp.rs `decline()` is the
`asn1: structure error: malformed DER` text (both fail). Platform code (`cfg(windows)` /
`cfg(target_os = "macos")` in 32 crates): every `Unsupported` there is off the supported
targets (`goexec` "processes on this platform", `gosys::user` off macOS/windows, browser openers
on other OSes). Stale "decline" doc comments in gohttp and cobra-rs `external.rs` corrected.
Ledger check: all 19 class F rows (and the G row) of gohttp/gonet have a ledger line marked
implemented; the four without a named test got one (below).

| crate | file:line (inventory / found) | behaviour | status |
|---|---|---|---|
| gohttp | verify.rs:619 (F, test added; behaviour fixed) | `VerifyHostname` with a scoped IPv6 name: Go 1.27 uses `netip.ParseAddr` and compares the address without its zone (the port matched it as a host name) | fixed — `tests/verify_hostname_zone.rs` (36 Go 1.27.3 answers, `probes/vhzone.go.txt`) |
| gohttp | http.rs:1819 (F, test added) | HTTPS proxy that negotiates h2 | front-door sweep `t2.py` `h2proxy-*` vs Go (gotls `h2proxy`): http targets over h2 identical; CONNECT for https targets is sent as HTTP/1.1 on the h2 connection by Go and the port alike (both fail, the same race between the proxy's SETTINGS frame and its close) |
| gohttp | http.rs:1861 (F, test added) | h2 via `NextProtos` with HTTP/2 off: HTTP/1.1 on the connection | `tests/h1_on_h2_alpn.rs` |
| gohttp | http.rs:2418 (F, test run) | HTTP/2 `Request.Close` | live `tests/h2_client.rs` `x-h2tls-conn-close` (170/170) |
| gohttp | tls.rs verify_tls12/13_signature (found) | server handshake signatures: rustls-rustcrypto offered neither ECDSA P-521/SHA-512 nor ML-DSA, and checked ECDSA curve = scheme in TLS 1.2; P-521 server keys failed (`remote error: tls: handshake failure`), as did a P-256 key signing with SHA-512 | fixed — `src/tls/hsig.rs` (Go's scheme list and order, `verifyHandshakeSignature`, TLS 1.3 `signatureSchemesForPublicKey`, Go's texts) + `hsig::tests`, sweep `t1.py` `cert-p521`, `ec-ecdsa-p521-12`, `ec-ecdsa-sha512-12` |
| gohttp | tls.rs leaf check, verify.rs, ocsp.rs (found) | ML-DSA-44/65/87 server certificates (TLS 1.3) and ML-DSA signatures in chains (Go 1.27): the port refused `*mldsa.PublicKey` and could not verify ML-DSA signatures | fixed — `x509::PublicKeyAlgorithm::MlDsa`, `tls::mldsa::verify` (RustCrypto ml-dsa), Go's `requires TLS 1.3` / parameter-mismatch / `ML-DSA verification failure` texts; sweep `t2.py` (ML-DSA leaves, ML-DSA root and intermediate, TLS 1.2-only server) |
| gohttp | tls/legacy.rs tk_config (found) | the ADR-031 tlskit retry offered tlskit's default schemes (no Ed25519, no ECDSA P-521) and no P-521 group: Ed25519 and P-521 servers limited to CBC suites failed; P-384 keys signing with SHA-256 failed tlskit's curve check | fixed — Go's scheme list, P-521 group when TLS 1.0/1.1 cannot run, TLS 1.2 signatures through `hsig`; sweep `t1.py` `ec-*-cbc`; `tests/tls_fallback.rs` 182/182 live, `scripts/r2_tls_fallback.py` 25/25 |
| gohttp | http.rs read_mime_header (found) | `MaxResponseHeaderBytes` 10 MiB (`net/http: server response headers exceeded 10485760 bytes; aborted`); an 11 MB header line was scanned quadratically (Rust hit the 10 s client timeout) | fixed — `PConn::read_limit`, linear `read_line`; sweep `t3.py` `big-header-11mb` |
| gohttp | http.rs h2 request (found) | `http2: ` prefix of HTTP/2 request-encoding errors (Connection/Upgrade/Host) | fixed — live `tests/h2_client.rs` 170/170 (was 167) |
| gohttp | tls.rs verify_server_cert (found) | `tls: failed to parse certificate from server: ...` (negative serial: `x509: negative serial number`) | fixed — `x509::parse_error_text`; sweep `t1.py` `cert-negserial` |
| gohttp / datasource-http-rs | http.rs release (found) | Go's readLoop logs bytes waiting on an idle keep-alive connection (`Unsolicited response received on idle HTTP channel starting with %q; err=<nil>`, local time, 408 answers silent) | implemented — `http::log_unsolicited`; sweep `t3.py` `long-body`, `extra-after-body`, `unsolicited-*`. Known difference: more stray bytes than one read: Go quotes its 4096-byte bufio buffer, the port the rest of its last read (same line, shorter quoted prefix possible) |

Sweep `rust/scripts/net_adv_w12/` (Go `./tbls` vs the front door, new cases): `t1.py` 129
(openssl s_server: 56 certificate shapes, host names, trust stores, 46 protocol/suite/group/
signature configurations, EC/Ed25519/PSS leaves with suite limits; 11 OpenSSL 3.5 cannot serve:
3DES, RC4, ML-KEM, SHA-1 signatures, no-EMS), `t2.py` 36 (Go 1.27.3 servers: ML-DSA, ML-KEM/
P-521 key exchanges, an h2 HTTPS proxy), `t3.py` 115 (HTTP responses, redirects with
`dsn.headers`, header values, 30 proxy-environment cases incl. CONNECT/407/NO_PROXY/CGI, 32
host-name and address forms through gonet, 12 driver DSNs against the compose databases): 280
cases, 280 identical after the fixes above (normalized: the second of the verification time and
of the standard-logger timestamp; `HOSTALIASES`, where the cgo reference build asks glibc and
netgo/the port ask DNS (ADR-021, checked with a netgo lookup probe)). Before the fixes: 7 + 4
differences (P-521 x3, ECDSA curve/hash x2, Ed25519+CBC, negative-serial text; 11 MB header,
two unsolicited-log lines, HOSTALIASES) plus 6 ML-DSA failures found with the Go server.
Existing harnesses re-run: gohttp `cargo test` (http_diff 354, x509 592+20, ocsp, keypair 108,
mldsa 14, kx offline), live `tls_fallback` 182/182, live `kx_parity` handshakes, live
`h2_client` 170/170, gonet `netgo_probe.py` 727 (715 same, 12 approved D6), gonet/tlskit unit
tests, `scripts/r2_tls_fallback.py` 25/25 (throwaway PostgreSQL 15 / MariaDB 10.5 / MongoDB 4.4).

## W2: Windows byte-range locks for SQLite writes (crates/gosys `filelock` only, drivers-sqlite-rs `write.rs` lock / `walappend.rs`; wave 11, 2026-12-13)

Re-scan at the start (grep `Decline|Unsupported|decline|fallback` in the owned files): no
decline-to-Go path; the one site was the W1 OPEN row (windows: `walappend::append` for
`cfg(not(unix))` answered `database is locked` and `write.rs` held a whole-file
`File::try_lock`). `git diff HEAD` of both crates was empty: nothing from a stopped run to
restore. decline-inventory.json has no class F row in the owned files (they postdate it); the
lines below are the sites where Go succeeds. Reference for every behaviour: SQLite 3.54.1
`os_win.c` as compiled by go-sqlite3 v1.14.53 (`winLock`, `winUnlock`, `winGetReadLock`,
`winUnlockReadLock`, `winLockSharedMemory`, `winShmLock`, `winHandleLockTimeout`,
`winShmMap`, `winZeroSharedMemory`).

| crate | file:line (found) | Go behaviour (windows) | status |
|---|---|---|---|
| drivers-sqlite-rs | write.rs `mod lock` (cfg windows; W1 OPEN row) | the write takes SQLite's database locks as byte ranges: SHARED (PENDING shared while the SHARED range is shared-locked), RESERVED byte, EXCLUSIVE (PENDING exclusive from RESERVED with 3 tries 1 ms apart, read lock released, SHARED range exclusive, read lock re-taken on failure), unlock as `winUnlock`; other processes' readers keep reading while a write waits for RESERVED/EXCLUSIVE | implemented (`write::winproto` over `gosys::filelock::lock_file_ex`/`unlock_file_ex`) — unit `write::tests::win_lock_levels_take_sqlites_ranges`, `win_exclusive_waits_for_readers_and_blocks_new_ones`, `win_shared_to_exclusive_directly_as_wal_close` (model of windows lock semantics: exclusive overlaps nothing, shared overlaps shared and own exclusive, unlock names one range); gosys `filelock::tests::locks_conflict_between_handles` (windows, not run here) |
| drivers-sqlite-rs | walappend.rs `append` (cfg not unix; W1 OPEN row) | `_auto_vacuum`/`_journal_mode` write while another connection has the database open in WAL mode: frames appended to the `-wal`, wal-index updated in the `-shm` under its locks (120..=128), Go exits 0 | implemented (walappend.rs runs on both OSes: `shm_lock` windows = `LockFileEx` with every failure SQLITE_BUSY; `Shm` reads/writes through a mapped view on windows; `pread`/`pwrite` for the `-wal`) — unix proof unchanged `tests/writes.rs::wal_write_with_another_connection_attached`; windows: clippy -D warnings x86_64-pc-windows-gnu (all targets), live check listed in the README |
| crates/gosys | filelock.rs (new) | the `-shm` is accessed through `MapViewOfFile` (byte-range locks are mandatory for `ReadFile`/`WriteFile`; `nBackfillAttempted` at 128..132 overlaps the DMS lock byte every attached connection holds shared, so a plain `WriteFile` there fails) | implemented (`read_mapped`/`write_mapped`) — `filelock::tests::mapped_copies_reach_locked_bytes` (windows, not run here) |
| drivers-sqlite-rs | walappend.rs `Shm::reset` (found) | the first connection (DMS exclusive) empties the `-shm`: windows truncates to 0, or writes 8 zero bytes when another process still maps it; unix `ftruncate(3)` | implemented (the unix path truncated to 0 before; same resulting index, now SQLite's size) — `tests/writes.rs` (unix), windows by review against `winLockSharedMemory` |
| drivers-sqlite-rs | write.rs `Handle::read`/`write` (found) | SQLite never reads or writes the lock-byte range (PENDING_BYTE..+512); on windows those bytes are mandatory-locked, so the hot-journal rollback's whole-file copy of a database over 1 GiB would fail where SQLite succeeds | implemented (`outside_lock_bytes`, used on windows) — unit `write::tests::lock_bytes_are_left_out_of_whole_file_copies` |

NEEDS USER APPROVAL: none. Not in the owned files (reported): `open.rs`'s windows open path
does not probe other processes' locks (Go waits in the busy handler or answers `database is
locked` where Rust reads); `gosys::filelock::lock_file_ex` is now available to its owner.
Live Windows check (wine 9.0 aborts here): `cargo test -p gosys filelock`, `cargo test -p
drivers-sqlite-rs`, then a write with a Python sqlite3 WAL connection attached (README).

## W12-sql: pre-lift audit (drivers-postgres-rs, drivers-mysql-rs, drivers-mssql-rs, drivers-clickhouse-rs, drivers-sqlite-rs, crates/sqlite-catalog; wave 12, 2026-12-13)

Decline scan: no decline-to-Go path. Every `Unsupported` these crates construct is a `godiag`
crash record (D7: mysql proto/auth/dsn/mysql.rs, mssql connect/azuread, pq `mod.rs`) or another
crate's `Unsupported` passed on (gonet, gohttp, gosys, azidentity, datasource-rs);
`drivers-sqlite-rs/src/open.rs:233` only matches datasource-rs's non-UTF-8 unescape (handled,
not a stop); `sqlite-catalog` `ftsck::tok::NotPorted` is a tokenizer whose xCreate fails in
SQLite too (nothing to check). Ledger check: all 70 class F rows of these crates have a line
(P4/P4R/S3/W1, P7, P8, G2, R2) marked implemented, unreachable with proof (X), both-fail, or an
approved deviation (`gostmt.rs:141` / `lib.rs:723` = ADR-029.1).

| crate | file:line | behaviour | status |
|---|---|---|---|
| drivers-clickhouse-rs | clickhouse.rs `Pool::ping` (found by the sweep) | ClickHouse 24 sends the exception for a database that does not exist right after the handshake; Go's health check races with the ping (`driver: bad connection` or `code: 81, ...`, 23/40 vs 17/40 under load). The port raced too (README claimed it was fixed) | fixed: the first ping leaves waiting bytes for the ping to read, always `code: 81, ...` (ADR-026); `clickhouse::tests::exception_waiting_before_the_ping_is_printed` (fails without the fix); 40 parallel runs identical |
| drivers-mysql-rs | tests/live.rs | the `"unsupported"` cases still expected the old library stop (`maria_binary`) | test updated: compared with `allow_go_bytes` on, as the front door runs (144 checks, 0 mismatches) |
| drivers-clickhouse-rs | column.rs:132-187 (P8 OPEN part) | `Dynamic` / `JSON` / `QBit` / `SharedVariant` values are not decoded | still an error naming the type. Proof of unreachability through ClickHouse: the 29 `system.*` columns of tbls' four metadata queries are `String` (22), `UInt8` (4), `Array(String)` (2), `UUID` (1) on 24.4; only a non-ClickHouse server could send them (user decision, see report) |

Sweep `rust/scripts/sql_adv_w12.py` (inputs: `rust/scripts/sql_adv_w12/setup.sh`; `setup.sh down`
removes them): Go `./tbls` vs the front door, 235 cases / 808 steps, all identical after
masking Go's heap address in `invalid DSN` texts, the D8 `lint.unrelatedTable` order, xlsx
relationship ids (ADR-028) and Go's leaked `tbls.xlsx*` temp copy (output-xlsx-rs privacy
deviation). New inputs: throwaway `w12adv` schemas on PostgreSQL 9.5/15/18 (partitions of
partitions, inheritance, domains, enums with quotes/pipes, composite/range/array columns,
identity, stored generated, deferrable / MATCH FULL / composite / cross-schema FKs, exclusion
constraints, RLS policies, materialized views, overloaded functions, procedures, PG18 temporal
keys and NOT ENFORCED checks; PG18 VIRTUAL columns = both fail), MySQL 5.6/8 and MariaDB 10.5
(virtual/stored generated, functional/descending/invisible/fulltext/spatial indexes, CHECK,
partitions, emoji identifiers, cross-database FKs, MERGE views, routines), SQL Server 2019
(Japanese_CI_AS database, sparse/computed/temporal tables, hierarchyid/geography/xml/sql_variant,
alias types, indexed views, synonyms, columnstore, filtered indexes), ClickHouse 24.4 (Map,
named Tuple, Variant, Nested, LowCardinality(Nullable), Decimal256, geo types, AggregateFunction,
MATERIALIZED/ALIAS columns, projections, Buffer/Distributed/Join/Log/Null engines, dictionaries,
materialized views with inner tables); DSN options and environment (PG `search_path`/`options`/
PGTZ/PGDATESTYLE/PGCLIENTENCODING/service files/pgpass/multi-host/hostaddr/TSA/protocol 3.2,
MySQL session variables incl. `sql_mode=ANSI_QUOTES`, charsets, collations, TLS modes,
`maxAllowedPacket`, `hide/show_auto_increment`, dburl aliases, SQL Server encrypt/strict/
packet size/log/ApplicationIntent/instance names/language, ClickHouse compression methods,
open strategies, settings, HTTP compression); a TLS PostgreSQL 15 (verify-ca/full, wrong CA,
`sslrootcert=system`, client certificates from files and `sslinline`, key permissions,
`sslsni=0`, direct negotiation, md5/password/scram users) and unix sockets (PG, MySQL);
`dsn.tls` configs; config include/exclude/relations/comments/dict/viewpoints/lint; `diff`;
output flags (`--table --distance`, include/exclude, plantuml/mermaid/dot/xlsx/config, `ls -l`,
`doc -j --sort --without-er --base-url`, PNG); SQLite scratch databases (STRICT, WITHOUT ROWID,
generated, fts4/fts5 with tokenizer options, rtree, window/recursive views, UTF-16, 64 KiB pages,
WAL, `mode=ro`, `immutable`, `vfs=unix-excl`, ADR-029.3 writes `_journal=WAL` /
`_auto_vacuum` / new file with the resulting database bytes compared). Re-run: crates' live
suites (TBLS_LIVE_DB=1: postgres, mysql 144 checks, mssql, clickhouse), `w11_p8_ch` 36/36,
`w11_p8_ms` 15/15, mysql `my_cases` 272 identical + 4 known (3 D7 goroutine dumps, `udp` where
Go hangs: ledger P7 row); pg `pg_cases` not re-runnable here (needs the wave-7 w7-pg PKI and
containers; covered by the TLS cases above).

## T3: pre-lift audit items (rust/vendor/tlskit P-521, crates/gohttp legacy dispatch, crates/awscore + drivers-dynamo-rs endpoint discovery, DECISIONS ADR-026/ADR-031; wave 12, 2026-12-13)

| crate | file:line (inventory) | behaviour (Go succeeds) | status |
|---|---|---|---|
| vendor/tlskit, gohttp | (W12-net audit) tls10.rs `validate` / `on_server_key_exchange`; gohttp tls/legacy.rs `tk_config` | TLS 1.0/1.1 server that accepts only P-521 for ECDHE: Go connects; Rust left P-521 out of the legacy ClientHello (`remote error: tls: handshake failure`) | implemented — vendored patch tlskit 3 (`vendor/PATCHES.md`; tlskit's own `p521`, no new dependency), gohttp offers Go's four groups; `tests/tls_fallback.rs` `legacy_p521_as_go` (56/56 vs Go `crypto/tls`, `kx=0019`), `tls::legacy::tests::legacy_tls_with_p521` |
| vendor/tlskit | (found by the new cases) sigverify.rs `verify_legacy` | TLS 1.0/1.1 server with a P-521 ECDSA certificate (ServerKeyExchange `ecdsa_sha1`): Go connects; Rust `tls: invalid signature by the server certificate: ECDSA verification failure` | implemented — 133-octet point verified with `ecdsa::p521::verify_der` (SHA-1 zero-extended); `legacy_p521_as_go` `tls11-p521-p521cert` (4 cases), `tls::legacy::tests::legacy_tls_with_p521` |
| gohttp | (found by the new cases) tls/legacy/key.rs `LegacyKey::sign` | TLS 1.0/1.1 client certificate with a P-521 key: Go authenticates; Rust's CertificateVerify was rejected (`remote error: tls: error decrypting message`): the SHA-1 half padded to 66 octets is shifted by RustCrypto's 521-bit `bits2int` | implemented — padded to 65 octets (same integer); `legacy_p521_as_go` `tls10-tls11-p521-mtls / min10-p521-cert`, `tls::legacy::tests::legacy_tls_with_p521` |
| awscore, drivers-dynamo-rs | client.rs:188 (G, exotic; ledger W12-cloud row "OPEN for the user") | `AWS_ENABLE_ENDPOINT_DISCOVERY=true` / `endpoint_discovery_enabled = true`: Go sends `DescribeEndpoints` (goroutine), caches the addresses for `CachePeriodInMinutes` and routes later requests to the first unexpired address in the region's partition; on failure keeps the regular endpoint and discovers again | implemented — `client.rs` `discover` / `discovered_host` (Go's request shape, cache TTL, partition suffix check, error dropped), synchronous right after the attempt that starts it (ordering recorded in ADR-026); `tests/aws.rs` 10 `endpoint_discovery_*` cases byte for byte vs Go probe runs (routed via HTTPS_PROXY to the discovered host, host with port, other partition, expired, first valid, empty, error, shared config, `auto`); the `TIMING` exemption is gone |
| gohttp | http.rs `log_unsolicited` (W12-net row "known difference") | idle-connection `Unsolicited response received on idle HTTP channel starting with %q` may quote fewer stray bytes than Go | accepted known difference (diagnostic text only; output, files, exit codes identical), recorded in ADR-026 |

Nothing in T3 needs user approval: everything Go does here is pure Rust now. No harness
expectation was changed to a Rust-only message (the 9 new DynamoDB expected files are Go probe
recordings; `endpoint_discovery_enabled`'s expected file is unchanged and now compared byte for
byte).

## T4: pre-lift audit items (datasource-rs invalid-DSN / `net/url` error texts, ADR-033; ClickHouse D13 waiver; wave 12, 2026-12-13)

| crate | file:line (inventory) | behaviour | status |
|---|---|---|---|
| datasource-rs | datasource.rs `analyze_impl` / `invalid_dsn` (was :267 `invalid DSN: parse {urlstr} -> {v}`), every `parse "<url>": ...` error `analyze` returns | Go fails too (exit 1, printed on stdout) and prints the DSN's password in the URL and in `%#v`'s `DSN:` field | deliberate deviation ADR-033: same text with the userinfo password and credential query values as `***`; the `%#v` is Go's for the masked URL. Tests `datasource::tests::analyze_errors_mask_credentials`, `redact::tests::*`, DSN corpus 0 mismatches (169 inputs in `tests/fixtures/dsn_adr033_expected.jsonl`, from the Go probe); front door identical to Go's output for the masked DSN; no app case affected |
| drivers-clickhouse-rs | column.rs:132-187 (P8 OPEN part, W12-sql row) | values of the self-describing `Dynamic` / `JSON` / `QBit` / `SharedVariant` types are not decoded (an error naming the type) | WAIVED under D13 (individually justified, orchestrator decision under existing user rules): unreachable through tbls. tbls' four ClickHouse metadata queries read only 29 `system.*` columns, typed `String` (22), `UInt8` (4), `Array(String)` (2) and `UUID` (1) on real ClickHouse; no query reads user table data, so no block with these types reaches the decoder from a ClickHouse server. Recorded in `obligations-review.md` (D13 section) |

The other datasource-rs class F rows of the inventory (datasource.rs:369, 549, 672, 775) were
implemented by P12 (lines above); this package changed only error texts. Nothing in T4 needs
user approval. Harness expectations changed deliberately: the 169 DSN-corpus inputs above
(listed in the fixture); rows of other harnesses that now differ from Go by the mask only are
listed in ADR-033 (`sql_adv_w12.py` `my_no_db`).

## W12-obl: obligations and final re-recording (D13-D16, 2026-12-13)

| crate | file | behaviour | status |
|---|---|---|---|
| output-md-rs | doc.rs `write_pages` / `write_each_page`, gofs.rs `close` | Go returns `close <path>: <errno>` when closing a table or viewpoint page fails (md.go:179, :197) and lets README.md's deferred close replace the result (md.go:152-157); Rust dropped close errors | DONE: closed through `gosys::osfile::close`; `rust/scripts/env_faults.py` (strace EIO on close) identical to Go |
| cmd-rs | commands.rs `out -o` | deferred `file.Close()` failure prints the error and exits 1 (cmd/out.go:129-135) | DONE, same proof |
| cobra-rs | cli.rs `create_and_write` | `completion -o`: deferred `o.Close()` failure prints `<err>\n` on stderr, exit 1 (cmd/completion.go:74-78) | DONE, same proof |
| crates/gosys | osfile.rs `close`, winapi.rs `close_handle` | `(*os.File).Close`'s system call (close(2) once; CloseHandle) | DONE (libc now a unix dependency of gosys: OS binding) |
| (environment) | datasource.go:287, gviz.go:105, md.go:138, md.go:321 | open-after-stat failure, getwd failure | identical to Go under simulation (`env_faults.py`: unix socket, removed cwd) |

## W12-lift: app lift and standalone verification (rust/app, cmd-rs, cobra-rs, output-md-rs; renames in gonet/gohttp/azidentity/gosys/goexec; 2026-12-13)

The Go fallback is gone (HANDOFF "Standalone binary"): `app/src/original.rs`, the kill
switches and `unanswered` are deleted; the decline vocabulary is renamed to `Internal`;
`app/tests/no_fallback.rs` guards it. Replay without Go: 738/738 (release binary, scratch copy
without `./tbls`, no Go on `PATH`, `strace -f -e trace=execve`: only the binary and the
recorded external driver/subcommand scripts ran). Windows under Wine (`scripts/wine_compare.py`,
Go's goreleaser windows build vs the Rust windows-gnu build): 41 command lines, 36 identical,
5 approved deviations only (ADR-009/013 SVG bytes, ADR-028 xlsx relationship ids).

| crate | file:line | Go behaviour | status |
|---|---|---|---|
| output-md-rs | gofs.rs `read_dir_names` (windows; found by the Wine comparison) | `os.ReadDir` opens with `syscall.Open(O_RDONLY\|O_DIRECTORY)` = CreateFileW(FILE_FLAG_BACKUP_SEMANTICS): a missing doc directory is `open <path>: ERROR_FILE_NOT_FOUND`; a regular file is `open <path>: ENOTDIR` (= ERROR_PATH_NOT_FOUND) | fixed: CreateFileW with FILE_FLAG_BACKUP_SEMANTICS first, then the directory check (was FindFirstFileW's ERROR_PATH_NOT_FOUND for both) — `wine_compare.py` `diff-none`, `diff-docpath-is-file` identical to Go under Wine; needs a real Windows run (gosys README list) |
