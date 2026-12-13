# Decisions D1-D16 (proposed 2026-12-10, approved by the user 2026-12-11 with qualifications)

Each item gives Go's behavior, the recommendation, and where the evidence is. The user approved
all sixteen on 2026-12-11; the qualifications below are binding and take precedence over the
recommendation text where they differ. Approved items become ADRs in [../DECISIONS.md](../DECISIONS.md).

Status (2026-12-13): D13-D16 applied; see [obligations-reconciliation.md](obligations-reconciliation.md)
(147 bindings, 36 individual waivers ADR-034..069, 6 attestations ADR-070..075, final
re-recording against the netgo build per D4).

## The user's qualifications (2026-12-11, verbatim)

- **D1:** External authentication programs, browser launchers and OS keychains are approved
  strictly as existing user-facing authentication integrations. Preserve the original trust
  boundaries and credential security. Do not use external programs as shortcuts for built-in
  functionality.
- **D2:** Ensure deterministic column names remain collision-free.
- **D4:** Match the officially released netgo binaries. Document and verify any recording
  differences caused by changing the reference build.
- **D5:** Do not remove useful debugging functionality. When DEBUG=1 is set, provide meaningful
  Rust-native diagnostic information or backtraces instead of Go stack frames. Ensure
  credentials and secrets are not exposed.
- **D7:** Preserve the error message and exit code, but handle these conditions gracefully in
  Rust rather than deliberately panicking.
- **D9:** Normalize only the genuinely nondeterministic server-generated fields in compatibility
  tests.
- **D10:** Read-only journal recovery is approved, provided it produces a consistent database
  snapshot.
- **D11:** Preserve all three platforms and add native CI verification for Linux, macOS and
  Windows wherever possible.
- **D12:** Preserve authentication security and do not silently downgrade to weaker
  authentication methods.
- **D13:** Approve individually justified waivers for genuinely unreachable or irrelevant code.
  Test environment-dependent failures through simulation or fault injection where practical.
- **D16:** Attest only after every obligation is accounted for, additional tests pass, and
  supporting evidence is complete. Reconcile the original 189-item registry against the final
  bindings, waivers and attestations.
- **D11 amended (user, 2026-12-11, later):** "CI won't work. you can cut that from the
  requirements. whatever runs you do here will have to stand in for CI" — no GitHub Actions
  workflow is added; the checks run in this environment stand in for CI.
- All other recommendations (D3, D6, D8, D14, D15) are approved as written.

General direction given with the approval: keep prioritizing pure Rust, deterministic output,
reproducibility, privacy, security and preservation of user-facing functionality over incidental
Go implementation details. Do not retain Go fallbacks merely to reproduce Go-specific crashes,
runtime behavior, nondeterminism or internal diagnostics. Continue toward complete removal of the
Go runtime dependency, then the final compatibility audit and the benchmarks.

## Correction (user, 2026-12-11)
"I have NEVER authorized dropping existing functionality." Every one of the 288 missing features
in rust/research/decline-inventory.json is implemented wherever the original tbls supports it;
relaxed error wording applies only where Go and Rust both fail for equivalent reasons; anything
not reproducible in pure Rust goes to the user for explicit approval. CI is out of scope entirely.

## What each qualification means for the work

| # | Consequence |
|---|---|
| D1 | ADR-020 approved. Only the integrations Go already offers (browser sign-in, `credential_process`, `databricks`/`az` CLI token sources, OS keychain token cache); the program is the user's configured or platform opener, run without a shell; tokens never go to argv, logs or files Go does not write; nothing else may use these paths. |
| D2 | ADR-017 approved. The counter suffix must be checked against every column name of the result (and the names already assigned) and advanced until unique; test with views whose columns already contain `a:5`, `a:6`. |
| D4 | ADR-021 decided for netgo. Rebuild the Go reference with `-tags netgo` as `.goreleaser` does, re-run the recordings against it, and list every case whose output changes (expected: none outside DNS-error texts) in DECISIONS.md. |
| D5 | `DEBUG=1` prints the same error, then a Rust-native diagnostic: the error's cause chain and a `std::backtrace` captured where the error was raised, with DSN passwords, tokens, keys and auth headers redacted. No Go fallback. |
| D7 | Every Go panic site becomes an ordinary Rust error path: same `panic: <message>` first line (Go's message text) on stderr and exit 2, no goroutine dump, no Rust `panic!`/`unwrap` on that path. |
| D9 | Replay normalizes only the MongoDB `lsid` and the DynamoDB request id inside error texts; nothing else. |
| D10 | Recovery is done in memory and must yield the snapshot the database would have after rollback (all pages from the journal, consistent header and page count); test with torn and multi-transaction journals. |
| D11 | ADR-022 approved. No CI (amended by the user): Linux builds and tests run here natively; macOS (x86_64, aarch64) and Windows are checked here with `cargo check`/`clippy --target` (plus tests under an emulator only if one is available locally); what needs a real Mac or Windows machine is listed for a live check; Windows/macOS declines must become native implementations (there is no Go to fall back to after `app lift`). |
| D12 | Kerberos/GSSAPI/SSPI: where this tbls build has no support, keep Go's error; never fall back to a weaker method the user did not configure (e.g. no silent plaintext password or TLS downgrade). |
| D13 | Waive only items with an individual reason. The 6 environment-only failures get fault-injection or simulated tests where practical (e.g. failing reader, injected I/O error), not waivers. |
| D16 | Attest last, after D13-D15 land and their tests pass; produce a reconciliation table of all 189 original registry items against final binding, waiver or attestation. |

| # | Decision | Recommendation | Evidence |
|---|---|---|---|
| D1 | **ADR-020**: auth that needs an external program or the OS keychain (browser sign-in for Snowflake/Databricks, AWS `credential_process`, the `databricks`/`az` CLIs in Databricks' default chain, Snowflake's token cache in the macOS/Windows keychain) | Allow each only where Go uses it. Browser sign-in launches the platform opener and prints the URL if that fails, as Go does | DECISIONS.md ADR-020 |
| D2 | **ADR-017**: SQLite names the 6th+ same-named view column with a random number (`a:1201448407`, different every run) | Use the counter instead (`a:5`, `a:6`, ...): one of SQLite's own possible outputs, stable across runs | DECISIONS.md ADR-017; `crates/sqlite-catalog` test `random_suffix_views` |
| D3 | **ADR-018**: text that is not valid in the database encoding (Go writes the raw bytes; JSON replaces each with U+FFFD) | Carry bytes from the reader through `schema-rs` to every output and reproduce Go per format. Keeps the functionality; today it falls back | DECISIONS.md ADR-018; 134 of 1,500 mutated databases |
| D4 | **ADR-021**: which DNS resolver behavior is "the original". tbls' released binaries are built with `netgo` (Go's own resolver only); the local reference build used for the recordings uses glibc's resolver for some lookups | Match the released binaries (`netgo`): fewer behaviors, and no dependence on the machine's glibc/NSS modules. Keep the ported glibc path in `crates/gonet` but switched off. The ADR's NSS-module, version-drift and decline questions then no longer arise | DECISIONS.md ADR-021; `.goreleaser/*.yml` |
| D5 | `DEBUG=1`: Go prints the error with Go stack frames (`file.go:123`), which a Rust binary cannot produce | Print the same error line as without `DEBUG` (a deliberate deviation); today `DEBUG=1` always falls back to Go | fallback-audit.md 7.1; obligations-review.md C12 |
| D6 | `GODEBUG`: Go runtime knobs | Ignore it (with D4, `netdns=cgo` has no effect, as in the released binaries) | fallback-audit.md 7.1 |
| D7 | About 26 places where Go panics (DSN without path for bq/spanner/snowflake, viewpoint without schema, nil or negative `er.distance`, go-pluralize slicing, a MySQL constraint on an unlisted table, go-yaml nil dereferences, ...): Go prints `panic: ...` and a goroutine dump, exit 2 | Print Go's first `panic: <message>` line and exit 2 (same exit code and first line as Go, no goroutine dump) | fallback-audit.md 7.1 (sites listed) |
| D8 | Random map order changes Go's output between runs (`lint.unrelatedTable` with 2+ tables, missing relation/comment keys, several `aws_*` DSN params, colliding SQL Server keys, ClickHouse dependencies, Databricks foreign-key relation order) | Use a fixed order: sorted, or the order in the URL/config. Each is one of Go's possible outputs | fallback-audit.md 7.1 |
| D9 | Error texts that echo server-generated random ids (MongoDB lsid, DynamoDB request id) | Print the ids as received (no different from Go; listed only because replay must ignore them) | fallback-audit.md 7.1 |
| D10 | SQLite hot rollback journal: go-sqlite3 rolls the journal back into the database file (a write) before reading | Done in memory, read-only: same schema output, the user's file is never modified (already implemented) | sqlite-catalog README; `journals` corpus |
| D11 | Platforms: tbls ships Linux, macOS and Windows binaries | Target all three (wave 6 is porting per-OS errno, file-path and resolver behavior now). What can't be checked here needs a live run on macOS and Windows | fallback-audit.md sections 5-6 |
| D12 | Kerberos/GSSAPI/SSPI authentication (PostgreSQL, SQL Server, MongoDB) | Do exactly what this tbls build does: reproduce its error where Go has no support compiled in, and port in pure Rust (no system libraries) where Go uses a pure-Go implementation | fallback-audit.md 7.1 |
| D13 | Obligations C1-C3: 26 items that are unreachable Go code (17), environment-only failures a recording cannot set up (6), library/test-only exports (3) | Waive each with its own stated reason (not a blanket waiver) | obligations-review.md C1-C3 |
| D14 | Obligations group A (49 verified items) and group B (84 items needing tests) | Apply the 49 bindings to the cases that already exercise them; record the 86 proposed inputs (plus the new `--flag=value` routing inputs) in the next re-recording | obligations-review.md; obligations-proposed-bindings.toml; obligations-proposed-inputs.jsonl |
| D15 | Obligation C7, xlsx: workbooks differ between runs in Go (ids from the clock and a random number), so no recorded case can hold one | Make the Rust ids deterministic (a cosmetic deviation, new ADR) and record an `out -t xlsx -o` case; contents stay proven per ADR-015 | obligations-review.md C7; ADR-015 |
| D16 | Obligation families (export, command, flag, route, env, error-path) | Attest each once D13-D15 land, with the stated reason (route: tbls serves no routes) | obligations-review.md C8-C13 |

Already resolved, no decision needed: C4 (cloud drivers are now proven against emulators and
scripted servers), C5 (github:// is ported, wave 4), C6 (azuresql:// is being ported in pure
Rust in the SQL-driver wave 7; the user asked that nothing be dropped).

Added since the list was written (no new decision; they fall under existing items):
- Wave 6 found more Go panics in go-yaml on malformed configs (`labels: !!str x`, `[- a]`, alias
  recursion in a dsn/format/dict value, `${VAR:0:9223372036854775807}`): covered by D7.
- Wave 6 proposed further recording inputs (config `${VAR}` expansion, `ls -l` with Unicode
  names and `RUNEWIDTH_EASTASIAN`, missing external driver): covered by D14.
- `crates/goexec` (external drivers) uses the libc and nix OS bindings with two small `unsafe`
  calls, like `crates/gonet` and `crates/gosys`. This is within the existing rule (OS bindings
  allowed) and is recorded under ADR-011 exception 2.
