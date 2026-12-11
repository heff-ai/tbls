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
| sqlite-catalog | vtab.rs:974 (+939..969) | fts5 config version/table | implemented: `invalid fts5 file format (found N, expected 4 or 5) - run 'rebuild'`, `vtable constructor failed: t`, sqlite3_value_int of the version — w11 `exp/f5*`; NEEDS USER APPROVAL: a `%_config` that is a view or virtual table (its rows need an SQL engine) |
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

Status keys as in P2. No row needs user approval. Two sites wait for byte-string plumbing in crates P12 does not own (marked BLOCKED).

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
| datasource-rs | neturl.rs:138 | percent-decoding to bytes that are not UTF-8 (`%FF`) | BLOCKED: needs byte DSNs end to end (cmd-rs P1, the drivers); reported |
| datasource-rs | datasource.rs `Found::Bytes` | `tbls-driver-*` in a PATH directory that is not UTF-8 | BLOCKED: cmd-rs/goexec run UTF-8 paths (P1); reported |
| datasource-http-rs | (G) lib.rs | colliding canonical headers, read-split syntax errors, value then body failure, write/TLS-alert and timeout races, unsolicited bytes | implemented deterministically (one of Go's outcomes, D8), tests `read_failure`, `colliding_header_keys_are_sent_in_key_order` |
| drivers-bq-rs | api.rs:73 | universe domain with any characters | implemented (`resolve_relative` = `googleapi.ResolveRelative`, Go's panic for an unparsable base), test `resolve_relative_as_go` |
| drivers-bq-rs | api.rs:411 | HTTP redirects | implemented (<= 10 hops, Referer, auth on each hop), replay test `redirects_and_project_detection` |
| drivers-bq-rs | bq.rs:103 | `*detect-project-id*` | implemented (`detect.ProjectID`: env, credentials JSON, metadata), replay test `redirects_and_project_detection` |
| drivers-bq-rs | (T) logging zone, non-UTF-8 bodies, gensupport floats, max attempts | tbls-expr `time.Local`; lossy text; Go's error order | implemented; json_corpus 3,953 identical, 0 declines; replay 65/65 |
| drivers-spanner-rs | env.rs:100 | `GRPC_GO_LOG_SEVERITY_LEVEL=WARNING/INFO` (+ verbosity, JSON formatter) | implemented (`src/grpclog.rs`), tests `grpclog::levels`, `resolver_state_text`; emulator: INFO 72 lines and INFO+verbosity 99 308 lines = Go's multiset; refused-connection retry lines: one channel's (Go's count varies run to run) |
| drivers-spanner-rs | env.rs:186 | proxies of any scheme, without port, configuration errors | implemented (CONNECT, :443, grpc-go's delegating_resolver error) |
| drivers-spanner-rs | (T, Go succeeds) env.rs | DirectPath (public endpoint off GCE), location API, auto tagging, universe endpoint, gax `gcp.client.request` warnings, any local zone, empty emulator host | implemented, scripted replay 78 identical 0 declined |
| drivers-spanner-rs | (T) grpc.rs/rows.rs/proto.rs | grpc-go statuses for transport anomalies, wrong value kinds, malformed protobuf | implemented (Go's texts), scripted replay `SCRIPTED_DECLINED` empty |
