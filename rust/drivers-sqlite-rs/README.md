# drivers-sqlite-rs

Rust port of tbls `drivers/sqlite` (`sqlite.go`): reads a SQLite database's schema into a
`schema_rs::Schema` exactly as the Go driver does (tables, views and their referenced tables
through `ddl_rs::port::parse_referenced_tables`, columns, defaults, indexes, UNIQUE / PRIMARY
KEY / FOREIGN KEY / CHECK constraints, triggers, relations, FTS virtual tables and their
hidden shadow tables, `driver.name` / `driver.database_version`).

```rust
use drivers_sqlite_rs::Sqlite;
let driver = Sqlite::open("/path/to/testdb.sqlite3")?; // sql.Open + Ping (go-sqlite3)
let mut s = schema_rs::Schema::new();
s.name = "testdb.sqlite3".to_string();                  // datasource sets the name
driver.analyze(&mut s)?;
```

## Public API

- `Sqlite::open(dsn)`: what `sql.Open("sqlite3", dsn)` + `db.Ping()` do with go-sqlite3
  v1.14.53 and SQLite 3.54.1's unix VFS (`src/open.rs`):
  - go-sqlite3's DSN parameters after the first `?` (when it is not the first byte): every
    parameter it parses is validated with its exact error text (`Invalid _loc: x: unknown
    time zone x` through Go's `time.LoadLocation` with the embedded tzdata, `Invalid
    _foreign_keys: ...`, `strconv.ParseInt: parsing "x": invalid syntax`, ...; Go's
    `ParseUint` reports an overflow before a later non-digit, `99999999999999999999x` is
    `value out of range`; values quoted with Go's `strconv.Quote` tables), aliases
    (`_fk`, `_timeout`, `_journal`, `_vacuum`, ...) and their precedence, Go's case folding,
    `url.ParseQuery` errors (`invalid semicolon separator in query`, `invalid URL escape
    "%zz"`), the `_auth*` checks. Parameters that only configure the connection (`_loc`,
    `_fk`, `_busy_timeout`, `_mutex`, `_txlock`, `_sync`, `_cache_size`, `_cslike`,
    `_defer_fk`, `_rt`, `_query_only`, `_secure_delete`, `_ignore_check_constraints`,
    `_writable_schema`, `_stmt_cache_size`, `_auth*`, `vfs`) are answered.
  - `file:` URIs (`sqlite3ParseUri`): authority (`invalid uri authority: host`), `%HH`
    decoding (`%00`, empty names, `#`), `mode=ro|rw|rwc|memory`, `cache=shared|private`,
    `vfs=` (`unix`, `unix-none`, `unix-excl`, `memdb`; `no such vfs: x`), `immutable=1`
    (the file alone: no `-wal`, no `-journal`, no create), `nolock=1`, `psow`. URI booleans
    are SQLite 3.54.1's `sqlite3GetBoolean`: a value starting with a digit is
    `sqlite3Atoi(z) != 0` (decimal or `0x` hexadecimal, so `256` and `0x100` are true,
    `4294967296` and `0x80000000` false), else `on`/`yes`/`true`. A later `mode=` may not
    widen an earlier one (`mode=ro&mode=rw`: `access mode not allowed: rw`). `vfs=` given
    as a go-sqlite3 parameter is cut at its first NUL (`C.CString`).
  - The path as `unixFullPathname` resolves it (symbolic links, `..`) and `unixOpen`'s
    read/write then read-only retry: `unable to open database file: <errno>` (no such file
    or directory, not a directory, is a directory, permission denied), `disk I/O error: is
    a directory` for a read-only open of a directory. A missing file is created (0 bytes,
    mode 0644 before the umask) when the mode allows it; it analyzes as an empty schema.
  - In-memory and temporary databases (`""`, `:memory:`, `file::memory:`, `mode=memory`,
    `vfs=memdb`) are empty.
  - A read-only connection (`mode=ro`, or a file the process may not write) with a hot
    journal fails with `attempt to write a readonly database`; a journal SQLite cannot
    open at all counts as hot (`hasHotJournal`: `SQLITE_CANTOPEN` is taken as hot), so an
    unreadable non-empty journal gives that error, or `unable to open database file:
    permission denied` on a read/write connection; a hot journal the process
    may only read fails with `unable to open database file: permission denied`.
  - Another process holding SQLite's locks (`F_GETLK` on the lock bytes): SQLite's busy
    handler (`_busy_timeout`, default 5000 ms, `sqliteDefaultBusyCallback`'s delays) waits for
    a PENDING/EXCLUSIVE lock (any lock for `unix-excl`) to go, then `database is locked`; a
    RESERVED lock elsewhere makes the `-journal` not hot (the file is read as it is); the
    `-shm` locks of a live WAL connection do not block (the WAL is read as recovery reads
    it). `vfs=unix-dotfile` takes the `<db>.lock` directory lock (another holder: wait, then
    `database is locked`).
  - What tbls' second database/sql connection runs into (`open::Wait`): with the dot-file
    lock, with `_locking_mode=EXCLUSIVE` on a WAL database or after a write / hot-journal
    rollback, or with `_auto_vacuum=1|2` on an auto-vacuum rollback database, the first
    nested query waits the busy timeout and fails with `database is locked`, as in Go.
  - `_journal_mode` / `_auto_vacuum` / `_locking_mode` as go-sqlite3 runs them at open:
    conversions and auto-vacuum writes are made as Go makes them (see "Files SQLite
    writes"); a read-only connection gets `attempt to write a readonly database` or, leaving
    WAL or taking WAL's exclusive lock, `disk I/O error: bad file descriptor`.
  - `modeof=` (stat'ed first, `disk I/O error: <errno>`; the mode of a new or empty file),
    `readonly_shm=`, WAL side files SQLite cannot open (`unable to open database file:
    <errno>`, `attempt to write a readonly database` for a WAL it may not create), WAL
    without locking (`unable to open database file: no such file or directory`), memdb
    names over 1016 bytes, paths over 504 bytes and symbolic-link chains past 200
    (`unable to open database file: invalid argument`), FIFOs (`disk I/O error: illegal
    seek`), devices (empty), a `-journal` directory (`disk I/O error: is a directory`), a
    `-wal` directory (`unable to open database file: is a directory`), NUL in the DSN (the
    name ends there, `C.CString`), hot journals SQLite cannot delete (`disk I/O error:
    permission denied` / `operation not permitted`).
- `Sqlite::analyze(&mut Schema)` (Go `Analyze`, with the process-wide shadow-table list),
  `Sqlite::analyze_with_shadow_tables(&mut Schema, &mut Vec<String>)` (same with an explicit
  list), `Sqlite::info()` (Go `Info`), `shadow_tables()` (snapshot of the process-wide list).
- `GO_SQLITE_VERSION` (`3.54.1`).
- Re-exports `schema_rs::{Error, Result}`. `Error::Go(msg)` displays exactly the Go
  `err.Error()`. No path answers `Error::Unsupported` any more (wave 11 S3): what used to
  is answered by the Rust code (see "What is left" below).

Each `analyze`/`info` call reads the file afresh (one consistent snapshot per call, like
one go-sqlite3 connection). The files are written only where the DSN asks for it: see "Files SQLite writes" below.

## SQLite

No C SQLite is linked. The database is read by `rust/crates/sqlite-catalog`, a pure-Rust,
read-only reader of the SQLite file format that answers exactly the statements this driver
sends (`sqlite_version()`, the `sqlite_master` queries, `PRAGMA table_xinfo` /
`foreign_key_list` / `index_list` / `index_info`, `pragma_table_info(?)`) the way SQLite
3.54.1 does with the Go build's compile options (go-sqlite3 v1.14.53, tags
`sqlite_fts5 sqlite_json1`): `driver.database_version` is `3.54.1`, a view using
`soundex()` fails with `no such function: soundex`, a `dbstat` table with
`no such module: dbstat`, and so on. Where only SQLite's query planner would decide the
order of fts5 `%_config` rows that disagree, the crate reads them in its plain scan order
(ADR-031 point 3, approved deviation). See
`rust/crates/sqlite-catalog/src/lib.rs` and `rust/research/pure-rust-sqlite.md`.

## Faithfulness notes (all kept from Go)

- Go's `shadowTables` is a package variable never reset: FTS shadow-table names found by one
  `Analyze` hide same-named tables in every later `Analyze` of the process (e.g. `tbls diff`
  of two SQLite DSNs). `analyze` keeps that with a process-wide list.
- `reFTS` (`(?i)USING\s+fts([345])`) is matched against any table or view SQL: a view whose
  text contains `USING fts5` becomes a `virtual table`, `fts5vocab` counts as FTS5, and Go's
  case folding makes `uſing ftſ5` match. Go's `\s` is ASCII (`[\t\n\f\r ]`); the regexes
  spell that out (Rust's `\s` is Unicode, and its ASCII form adds `\v`).
- FOREIGN KEY IDs are ordered as strings (`10` before `2`). A FK without parent columns is
  resolved to the parent's primary key (`pragma_table_info ... ORDER BY pk`); a count
  mismatch is an error. FK parent names are re-parsed from the def with `reFK`: a parent
  table with a space fails (`can not parse foreign key: ...`); `REFERENCES users(ID)` fails
  with `not found column 'ID' ...` (SQLite reports the name as written).
- CHECK constraints come from the token scan of `parseCheckConstraints`: only `CHECK` /
  `check` (not `Check`), also inside comments and string literals; columns are matched by
  substring counts.
- An index with no named column (expression index) has `"columns": null`.
- go-sqlite3 takes the first `sqlite3_step` inside `Query`, so an error there is the query
  error (e.g. `no such table: main.gone` for a broken view); later step errors silently end
  the `rows.Next()` loop (only `primaryKeyColumns` checks `rows.Err()`). The port reads rows
  the same way.

## Files SQLite writes (ADR-029 point 3, approved)

The writes the DSN asks for are made as go-sqlite3 makes them (`src/write.rs`, pages computed
by `sqlite_catalog::write`), leaving the files byte-identical to what Go leaves once its
connections are closed (`tests/writes.rs`: 195 Go-recorded cases: 185 byte-identical, 10 differing only by the approved housekeeping):

- `_auto_vacuum=1|2` on an auto-vacuum database: `BTREE_INCR_VACUUM`, the change counter, and
  for full auto-vacuum the free pages vacuumed at commit (`autoVacuumCommit`: pages relocated,
  pointer map and parent pointers updated, the file truncated); on an empty or missing file,
  page 1 of a new database (4096 bytes). In rollback mode the second connection's own write
  then times out (`database is locked`, as before) and its rollback deletes the `-journal`;
  in WAL mode every connection database/sql opens commits again (the change counter moves
  once per connection, as in Go).
- `_journal_mode=WAL` on a rollback database (header bytes 18/19, change counter; page 1 of an
  empty file) and any other mode on a WAL database (`sqlite3PagerCloseWal`: the committed
  frames checkpointed, `-wal`/`-shm` removed, then bytes 18/19 committed with the new mode's
  journal: `TRUNCATE` leaves an empty `-journal`, `PERSIST` one with a zeroed header; its
  record checksums use a fixed nonce instead of SQLite's random one, class G).
- Under SQLite's locks: SHARED, RESERVED, PENDING/EXCLUSIVE byte ranges (unix: `fcntl` as
  `unixLock`; windows: `LockFileEx`/`UnlockFileEx` through `gosys::filelock` as SQLite
  3.54.1's `winLock`/`winUnlock`: PENDING shared while taking SHARED and exclusive from
  RESERVED with three tries 1 ms apart, the read lock on the whole SHARED range dropped before
  the exclusive lock on it and taken back when that fails; `write::winproto`), the busy
  handler with `_busy_timeout` (another reader or writer: `database is locked` after the
  timeout); leaving WAL with another connection attached fails at once (`database is
  locked`, no busy handler, as `pagerExclusiveLock`). A rollback journal is written and synced
  before the database file; a hot journal is rolled back first (on windows the copy goes
  around the mandatory-locked lock bytes, which SQLite never touches). Without locking
  (`nolock=1`, `unix-none`) no locks are taken.
- WAL mode: alone (the EXCLUSIVE lock is free), the write and the committed frames land in the
  database file and `-wal`/`-shm` are removed, which is what Go's last connection leaves after
  its close checkpoint; with another connection attached the frames are appended to the
  `-wal` and the wal-index in the `-shm` is updated under its locks (`src/walappend.rs`; a new
  log gets fixed salts instead of random ones, class G). Checked with a live Python sqlite3
  connection holding a read or write transaction: same answers and exit codes as Go, the
  database identical, the other connection and the `sqlite3` CLI read the result and pass
  `integrity_check`.
- Windows (W2, class P closed): the WAL append above runs on windows too, with the `-shm`
  lock bytes 120..=128 taken with `LockFileEx` (`winShmLock`: every failure is SQLITE_BUSY)
  and the wal-index read and written through a mapped view as `winShmMap` does (windows
  byte-range locks are mandatory, and `nBackfillAttempted` shares byte 128 with the DMS lock
  every attached connection holds shared); the first connection empties the index by
  truncating it, or by zeroing its first 8 bytes when another process still maps it
  (`winZeroSharedMemory`). Unit tests `write::tests::win_*` run the windows lock protocol on
  every platform against a model of windows lock semantics; `gosys` has the native
  `LockFileEx`/mapping tests. Live Windows check (not run: wine aborts in this container):
  `cargo test -p gosys filelock` and `cargo test -p drivers-sqlite-rs` on windows, then a
  write (`?_journal_mode=DELETE` / `_auto_vacuum=1`) while a Python sqlite3 connection holds
  the database open in WAL mode (with and without an open read transaction): Go's answer and
  exit code, the frames appended to the `-wal`, and the other connection, the `sqlite3` CLI
  and `integrity_check` reading the result.

Not done (approved deviation, consistency unaffected): housekeeping SQLite does without being
asked — the close checkpoint of a WAL nothing was written to (the `-wal` is left as it was;
SQLite reads it on the next open), deleting a stale `-wal` next to an empty database, the
`-shm` a read-only connection creates, dot-file lock directories. A hot journal with nothing
to write is still played back in memory (D10).

## What is left (feature-parity ledger P4, P4R, S3)

Everything that used to be handed to the Go original is answered by the Rust code (waves 11,
P4R, S3); nothing answers `Unsupported`.

- An fts5 `%_config` that is a view or virtual table is evaluated by `sqlite-catalog`
  (`src/eval/`, ADR-029 point 2; `tests/fts5cfg.rs`, 268 Go-recorded databases, 266 identical):
  SQL functions incl. JSON (json.c over JSONB), date/time (date.c, `localtime` with the C
  library's TZ rules), `pragma_*` table-valued functions, `json_each`/`json_tree`, UTF-16
  databases, deep rtree scans, `rtreecheck`, fts4/fts5 `content=` and contentless tables,
  VIRTUAL generated columns, ALTER TABLE ADD COLUMN defaults, recursive CTEs with ORDER BY,
  the LIMIT-subquery flattening, subtypes across flattened and scalar subqueries (S3),
  `pragma_integrity_check` / `pragma_quick_check` with SQLite's checks (S3) including the
  fts3/fts4/fts5 `xIntegrity` checks (W1: index checksum against the tokenized content,
  fts5 sizes, totals and segment pages, fts5's own `fts5: checksum mismatch` text;
  tokenizers simple, unicode61, ascii, trigram and both `porter` stemmers, fts5 `porter`
  over any parent tokenizer), tables and
  indexes with damaged pages read the way SQLite's cursor reads them (S3 verifier), Windows
  `localtime` with the C runtime's rules (S3). `version` rows that disagree in an order only
  SQLite's query planner decides (index scans, join loop order) are read in the evaluator's
  plain scan order (ADR-031 point 3, approved deviation; `tests/fixtures/fts5cfg/deviations.txt`
  lists the one recorded case, `pl_index`). The rows of fts4aux and fts5vocab tables
  read by such a view are decoded from the FTS3/FTS5 index (`eval/fts3aux.rs`,
  `eval/fts5vocab.rs`: segment merge, newest entry wins, deletes, tombstones, all three
  detail modes and vocab types, the `languageid =` constraint of fts4aux); fts5cfg cases
  `w11v_aux_*`, `w11v_vocab_*`.
- The files Go writes (below): the answers are identical, the files are not written.

Names are escaped (ADR-029 point 1, approved security fix): a table or index name holding a
backtick is doubled inside ``PRAGMA ...(`name`)``, so a crafted name reads its own object
where Go runs the SQL it carries; a NUL still cuts the text SQLite sees, as in Go. File names
are opened as Go's bytes (an escaped run carries bytes that are not UTF-8 as
`schema_rs::gostr` escapes; `open.rs` parses `gostr::unescape(name)`), test
`w11_open::escaped_byte_path_opens_go_bytes`. Text that is not UTF-8 is always handed out
as Go's bytes (every command calls `allow_go_bytes`).

Windows: the win32 VFS is reproduced natively (full path, read/write then read-only open,
FormatMessage texts, the same pragma and second-connection model); the writes take SQLite's
win32 locks (above); the read-only open path does not yet probe other processes' locks
(`open.rs`, listed for a live Windows check; `gosys::filelock::lock_file_ex` is available
for it).

The sixth and later view columns of one name get counter suffixes (`a:5`, `a:6`,
..., collision-free; ADR-017) instead of SQLite's random ones. Hot rollback journals are rolled
back in memory, read-only (D10, ADR-016 addendum; `tests/probes/journal_probe.py`). Corrupt files, `pragma_*` table-valued functions in
views, nested joins, multi-row VALUES and the other view constructs are answered as SQLite
answers them.

## Proof

`tests/analyze.rs` analyzes, for each `tests/fixtures/sql/*.sql`, the database go-sqlite3
built from that script (committed as
`rust/crates/sqlite-catalog/tests/fixtures/drivers/<case>.db`, copied to a temporary file
first) and compares `to_json_output(false/true)` byte for byte with what the Go probe printed, or the
exact Go error text. See `tests/fixtures/README.md`.

### Open, DSN parameters, URIs, WAL and locks (`tests/fixtures/open/`)

A differential harness (`generator/harness.py.txt`) runs the Go probe (`main.go.txt`:
`sql.Open`, `Ping`, `drivers/sqlite` `Analyze`, `output/json`) and this crate's probe
(`examples/dsnprobe.rs`) on the same DSN, each in a fresh copy of the fixture files, and
compares the answer (JSON or error text) and the files left behind (names, sizes, modes,
contents). Cases needing another user run as `nobody` (`setpriv`); lock cases hold POSIX
locks (`holder.py.txt`) or keep a WAL database open (`walconn.py.txt`) in another process.

| corpus | cases | identical | identical answer, Go wrote files | declined | mismatched |
| --- | --- | --- | --- | --- | --- |
| `gen_cases.py.txt`: parameters, URIs, open errors, permissions, pragmas, and the drivers / formats / journals / mutated / names corpora under `?_fk=1`, `mode=ro`, `immutable=1`, `_writable_schema=1` | 2312 | 1927 | 261 | 124 | 0 |
| `schema_gen.py.txt`: generated columns, STRICT, WITHOUT ROWID, fts3/fts4/fts5/rtree options, views | 15 | 14 | 0 | 1 | 0 |
| `lock_cases.json.txt`: PENDING / EXCLUSIVE / SHARED / RESERVED locks held, unix-excl, nolock, immutable, WAL open elsewhere | 9 | 4 | 0 | 5 | 0 |
| front door vs `./tbls` (`out`, `ls`, `doc`, `lint` on `sq://`, `sq:file:` URLs through dburl) | 32 | 30 | (3 of the 30) | 2 | 0 |
| adversarial re-check (2026-12-11), `adv_nosetup.json.txt`: strconv overflow before a non-digit, URI booleans (`256`, `0x100`, `0x80000000`, ...), widening `mode=`, `vfs=` with NUL, four vtab schemas | 172 | 154 | 18 | 0 | 0 |
| `adv_cases.json.txt` (as `nobody`): hot journal 000/200/444/666 x database 444/644/666 x mode, journal in a 555 / sticky / 333 directory, WAL x `-wal` x `-shm` permissions, empty or foreign `-wal`/`-journal`, garbage `-shm`, symlinks across directories, chains of 99..203 links | 144 | 56 | 34 | 54 | 0 |
| `adv_lock_cases.json.txt`, `adv_lock_nolock.json.txt`: the lock cases plus byte-0 / whole-file / read-PENDING locks, `-shm` locks, RESERVED + journal under `nolock=1` / `unix-none` / `unix-excl` | 23 | 7 | 4 | 12 | 0 |
| `adv_fuzz_gen.py.txt`: 480 mutated `-wal` files (4 WAL fixtures, read/write and `mode=ro`), 200 mutated hot journals | 680 | 0 | 680 | 0 | 0 |
| `vtab_diff.py.txt` on `adv_vtab_fts34.json.txt` / `adv_vtab_more.json.txt`: fts3/fts4 tokenizer and option variants, fts5 tokenizers and options, rtree / rtree_i32 column lists | 341 | 337 | 0 | 4 | 0 |
| front door, `adv_frontdoor.json.txt` (`frontdoor.py.txt`): `sq:`/`sqlite:`/`sqlite3:`/`file:` URL forms, the cases above through `out`/`ls`/`doc`/`lint`/`diff` | 62 | 60 | (2 of the 60) | 2 | 0 |

Wave 11 (2026-12-11, no Go fallback): the main corpus 2,312 cases: 2,004 identical, 290
identical answer with Go writing files, 0 mismatched, 17 needing `allow_go_bytes` (the probe
does not set it; `tests/open.rs` does and matches); lock cases 9/9; adversarial locks 14 +
2 (Go wrote files), nolock 4 + 3; adversarial permissions as `nobody` 108 + 36; nosetup 154
+ 18; schema 15/15; vtab 188/188 and 153/153; front door 62/62; `tests/w11.rs` 155
databases (CREATE TABLE AS / TEMP / REAL / UTF-16 BLOB schema rows, triggers, CHECK and
generated column resolution, DEFAULT constness, NULLS, fts3tokenize, eponymous modules,
fts5 config, fts4 content views, rtree shadow tables, spliced PRAGMAs, expression height
across views) identical but 3 needing approval. `tests/open.rs` no longer allows a declined
case (the 98 recorded as declined now match Go).

The "Go wrote files" column is the WAL checkpoint / `-shm` / hot-journal group above. The
declined cases are the "Unsupported" list (124 in the main corpus: `_auto_vacuum` 39,
`_journal_mode` 44, invalid UTF-8 in corrupt files 20, `_locking_mode` 5, the stale-errno
paths 9, the rest one to three each; in the adversarial corpora mostly WAL files SQLite
cannot use, locks, and hot journals it cannot delete). `tests/open.rs` replays the 2361
cases that need no shell setup and no other user from `expected.jsonl` (Go's error text or
the FNV-1a hash of Go's JSON; 2263 identical, 16 declined when recorded and identical now
(text that is not UTF-8, with `allow_go_bytes`), 82 declined) on every `cargo test`;
regenerate with `generator/export.py.txt` after a harness run.

The adversarial re-check found and fixed nine differences, each now in the corpora above:
`strconv` overflow reported as a syntax error; URI booleans truncated to a byte
(`immutable=256` was false; SQLite 3.54.1 compares the `int`), hexadecimal booleans
declined; `mode=ro&mode=rw` accepted (`access mode not allowed`); a go-sqlite3 `vfs=` with
a NUL not cut there; an unreadable hot journal treated as absent; a hot journal SQLite
cannot delete (now declined); `nolock=1` ignoring another process's RESERVED lock (now
declined); `SQLITE_MAX_SYMLINK` taken as 100 (it is 200; 101..200 links were declined);
`sqlite-catalog`: fts4 `notindexed=` reported the first unmatched column (SQLite reports the
last), and duplicate declared vtab columns were declined (`vtable constructor failed: t`,
rtree `duplicate column name: A`).

## Probes (wave 9, D3 and D10)

- `tests/probes/bytes_dbs.py` builds databases whose text is not UTF-8 (UTF-8 bytes rejected by
  `utf8.DecodeRune`, a real U+10FFFF, UTF-16le/be with lone surrogates, U+FFFE, odd lengths,
  malformed-schema errors); `tests/probes/bytes_probe.py` compares Go `./tbls` with a front door
  built with `rust/research/adr018-cmd-rs.patch` for every `out` format, `doc`, `diff`, `ls`,
  `lint` and `coverage` (stdout, stderr, exit code, every file written; xlsx parts without
  Go's random ids). Result 2026-12-11: crafted 4 databases + 45 corpus databases, 0 mismatched;
  declined: ER images, `ls`/`lint`/`coverage` (see ADR-018).
- `tests/probes/journal_probe.py` (with `journal_writer.py`): writers killed mid-transaction and
  damaged journals; Go vs Rust output, files unchanged by Rust, in-memory rollback image equal to
  the file Go rolled back. Result 2026-12-11 (400 kills): 2,503 states, 2,501 identical, 2
  declined, 0 mismatched, 0 writes by Rust, 1,954/1,954 images identical (ADR-016 addendum).
- Adversarial verification (2026-12-11): `tests/probes/superjournal_probe.py` (hot journals
  of multi-database commits: `pager_delsuper` reads, now modelled read-only by
  `super_journal_error`; 39 identical, files unchanged; `tests/superjournal.rs`),
  `tests/probes/suffix_fuzz.py` (D2 names vs C SQLite's loop, 9,509 random views, 0 failures),
  `tests/probes/bytes_adversarial.py` and `tests/probes/bytes_fuzz.py` (D3 orderings,
  wildcards, quoting, sheet names, random bytes: 948 identical, 0 mismatched after the
  `out -t config` and xlsx fixes of ADR-018), `journal_probe.py` seed 7 (380 states identical,
  297/297 images equal).
