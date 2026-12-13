# Final compatibility report: tbls in Rust (wave 12, 2026-12-13)

This report closes wave 12, which covered the pre-lift audits (core, cloud, net, sql), the
obligations and re-recording work (D13-D16), the app lift and the standalone checks. It
collects what those steps proved and points to the evidence. The evidence lives in
[DECISIONS.md](../DECISIONS.md) (ADRs),
[feature-parity-ledger.md](feature-parity-ledger.md),
[obligations-reconciliation.md](obligations-reconciliation.md),
[decisions-pending.md](decisions-pending.md) (D1-D16 with the user's qualifications) and
[HANDOFF.md](../HANDOFF.md) ("Standalone binary").

## 1. Status in one paragraph

`rust/app` builds one pure-Rust `tbls` binary, and no Go original stands behind it.

- **Go fallback removed.** `app/src/original.rs`, the kill switches and the `unanswered` path
  are gone. `rust/app/tests/no_fallback.rs` guards against their return.
- **Replay without Go:** 738/738. The release binary ran on a repository copy that had no
  `./tbls` and no Go on `PATH`. Under `strace -f -e trace=execve`, the only programs started
  were the binary itself and the recorded external driver and subcommand scripts.
- **Obligations:** `rust-anything obligations . --check` exits 0.
- **Ledger:** every class F row of the decline inventory is implemented, unreachable (with
  proof), both-fail, or an approved deviation.
- **Open decisions:** none.
- **Not yet verified on real systems:**
  - live cloud accounts (§9);
  - macOS and Windows hardware (§6).

`rust-anything app lift` refused to run on the hand-written `main.rs`. It asks for
`original::report_fallbacks()` to be removed and also for the build to report its fallbacks,
and both cannot hold. Its steps were therefore done by hand, as HANDOFF describes.

## 2. Functionality covered and how it was proven

### 2.1 Recorded CLI cases (the app replay)

The recording was redone against the static netgo release build of Go `tbls` (ADR-005,
ADR-013 procedure, ADR-021/D4). It holds **738 cases**, up from 545. All 545 earlier cases are
unchanged when matched by arguments: 0 changed, 0 removed.

| prefix | cases | what |
|---|---:|---|
| trap | 300 | generated adversarial argv/config/DSN inputs |
| out | 116 | `out` in every format over the DB matrix (SQLite, PG 9.5/16/18, MySQL 5.6/8, MariaDB, SQL Server, azuresql, ClickHouse, MongoDB, DynamoDB Local, json://) |
| obl | 98 | reviewed obligation inputs (D14), group-C inputs, D15 xlsx `-o`/stdout |
| kept-trap | 64 | earlier traps that the new trap sample no longer drew, kept so no recorded behaviour is lost |
| doc | 33 | `doc` with ER images (SVG/PNG/JPG), viewpoints, filters, fonts |
| diff | 27 | `diff` |
| route-eq | 26 | `--flag=value` / `-f=value` forms of every flag |
| lint | 25 | `lint` incl. `--when`/env |
| example | 22 | README examples |
| coverage, ls, completion, w6, root, version | 7, 6, 5, 5, 3, 1 | the remaining commands; config `${VAR}`, `ls -l` with Unicode and `RUNEWIDTH_EASTASIAN`, missing external driver |

Results:

- **Front-door replay:** 738/738, fallback 0.0% (`app-cases/replay-report.md`). The same holds
  for the release binary with Go absent (§1).
- **Go netgo build against the recording:** 704/738 identical. The other 34 are approved
  deviations only:
  - 32 cases differ in ER image files only (ADR-009/012/013);
  - 2 cases differ in xlsx relationship ids only (ADR-028); `xlsx_compare` reports their
    contents the same.
- **`netgo_compare.py`:** no case where the netgo build and the old cgo reference build
  differ.
- **`netgo_probe --e2e`:** 332 identical, 8 approved GODEBUG deviations (ADR-027), 0
  different.

### 2.2 Wave 12 differential sweeps (Go `./tbls` vs the Rust front door)

| sweep | cases | result |
|---|---:|---|
| core (`scripts/core_adv_w12/`): configs, YAML edge forms, user templates (every FuncMap function / fmt verb), json:// and http(s):// sources, external subcommands/drivers, scratch SQLite (odd names, generated/STRICT/WITHOUT ROWID, FTS5), flags, completion, filesystem errors, non-UTF-8 env, DSN options on the compose databases | 354 | 352 identical, 2 approved ADR-028; 1 bug fixed (go-graphviz lexer carry-over in DOT error line numbers, `output-gviz-rs` `LEXER_CARRY`) |
| cloud (`scripts/cloud_adv_w12.py`): GCP credential files, Snowflake/Databricks DSN and offline errors, 45 MongoDB URIs, 20 DynamoDB env/profile/endpoint cases, multi-prime keys, proxies, TOKENACCESSOR | 125 (251 steps) | 0 mismatches after normalising random ids, timestamps and durations; gcpauth key-parse and `id_token` error texts fixed (both sides fail) |
| net (`scripts/net_adv_w12/` t1/t2/t3): certificate shapes, trust stores, protocols, suites, groups, signature algorithms (openssl s_server), ML-DSA certs, ML-KEM/P-521, h2 HTTPS proxy (Go 1.27 servers), HTTP responses/redirects/proxy env/host forms, 12 driver DSNs | 280 | all identical after fixes (server signature checks per Go, ML-DSA certificates, IPv6-zone host check, 10 MiB header limit, `http2: ` prefix, idle-connection log line); only timestamps and HOSTALIASES (ADR-021) normalised |
| sql (`scripts/sql_adv_w12.py`): throwaway schemas on PG 9.5/15/18, MySQL 5.6/8, MariaDB 10.5, SQL Server 2019, ClickHouse 24.4; ~150 DSN/env cases, `dsn.tls`, TLS PostgreSQL (cert/scram/md5/password), unix sockets, 30 SQLite scratch DBs incl. ADR-029.3 writes (DB bytes compared) | 235 (808 steps) | all identical (masked: Go heap address, D8 `unrelatedTable` order, ADR-028 ids, Go's leaked xlsx temp copy, Go's own `ch_wrong_db` race); ClickHouse ping race fixed to one of Go's outcomes (ADR-026) |
| environment faults (`scripts/env_faults.py`): strace-injected EIO on close(2), removed cwd, `schema.json` as a unix socket | 13 | 13/13 identical; found and fixed dropped close errors (output-md-rs, `out -o`, `completion -o`) |
| Windows under Wine (`scripts/wine_compare.py`): Go goreleaser windows build vs Rust windows-gnu | 41 | 36 identical, 5 approved (4 SVG ADR-009/013, 1 xlsx ADR-028); 2 bugs fixed in `output-md-rs/src/gofs.rs` |

### 2.3 Earlier harnesses re-run in wave 12

**Core harnesses**

| harness | result |
|---|---|
| w11_int | 25/25 |
| w11_p1 | 87/88 (ADR-028) |
| crash_order | 39 (identical or ADR-024/025) |
| extdriver_e2e | 84/84 |
| extdriver_adv | 96/99 (ADR-013/028) |
| ls_corpus | 1200/1200 |
| ls_adv | 800/800 |
| argv_bytes | 1526/1526 |
| argv_bytes_adv | 1257/1257 |
| stdio_harness | 3042 identical, 72 known, 0 mismatched |
| config panic_corpus | 820 (ADR-024) |
| lint_unrelated_order | 97/97 within Go's possible orders |
| gotemplate e2e | 83/83 |
| github e2e | 164/167, 176/179, 70/70: the others are ADR-024 goroutine dumps plus Go's own timeout-text race |

**Cloud harnesses**

| harness | result |
|---|---|
| DynamoDB | 2,167 steps plus 404 adversarial |
| MongoDB | TLS + replica set 356, adversarial 196, mock 142, MONGODB-AWS 131 |
| Spanner emulator | 427 steps |
| BigQuery (fakebq + Spanner) | 2,114 steps |
| Snowflake | 824 steps |
| Databricks | 351 of 363 fixtures; the two 5-minute retry fixtures are covered by `tests/replay.rs` |
| awscore probes | 34/34, 160 (+3 wording-only, both fail), 39/39, 91/91 |
| gcpauth Go-oracle scenarios | 194/194 |

**Net harnesses**

| harness | result |
|---|---|
| gohttp `tls_fallback` (live) | 182/182 |
| `h2_client` (live) | 170/170 |
| `kx_parity` | handshakes match |
| gonet `netgo_probe` | 727: 715 same, 12 approved D6 |
| `r2_tls_fallback.py` | 25/25 |
| `legacy_p521_as_go` | 56/56 |

**SQL harnesses**

| harness | result |
|---|---|
| live suites (`TBLS_LIVE_DB=1`): postgres, mysql (144 checks), mssql, clickhouse | pass |
| `w11_p8_ch` | 36/36 |
| `w11_p8_ms` | 15/15 |
| mysql `my_cases` | 272 identical, plus 4 known: 3 D7 dumps and the ledgered `udp` case where Go hangs |

Postgres `pg_cases` was not re-run: its wave-7 PKI and containers no longer exist. The new TLS
PostgreSQL cases in the sql sweep cover that ground.

### 2.4 Standing corpora behind the crates (ADR-008)

- **SQLite reader** (ADR-016): 0 mismatches against go-sqlite3 over 2,782 databases and 166,598
  statements. 300,000 fuzzed files ran without a panic.
- **datasource-rs DSN corpus:** 0 mismatches (169 inputs are compared against the Go probe's
  output for the ADR-033 masked DSN).
- **config-rs corpus:** (1213, 1383, 0), meaning no declines.
- **xlsx:** contents equal part by part (ADR-015/028).
- **Other crates:** each has its own Go-probe differential suite, listed in that crate's
  README and its ledger section.

## 3. Approved deviations

Each deviation below keeps data, structure, error meaning and exit codes, unless the ADR says
otherwise.

| ADR | deviation | user decision |
|---|---|---|
| ADR-009 / 012 / 013 / 014 | ER diagrams rendered with graphviz-pure (vendored, text-measurer patch); SVG/PNG/JPG bytes differ cosmetically; `er.font` draws all raster text; image fixtures re-recorded from the Rust build | 2026-12-10 |
| ADR-011 | pure Rust first; cosmetic or upgrade differences accepted after review; exceptions listed (external `tbls-<name>` / `tbls-driver-<name>` approved) | 2026-12-10 |
| ADR-015 | xlsx zip container written by pure Rust; contents proved equal | 2026-12-10 |
| ADR-016 (+ addendum, D10) | pure-Rust SQLite reader replaces C SQLite; hot rollback journals rolled back in memory, read-only | 2026-12-11 |
| ADR-017 (D2) | counter instead of SQLite's random 6th+ same-named column suffix, collision-free | 2026-12-11 |
| ADR-018 (D3) | text invalid in the DB encoding carried as Go's bytes through every output | 2026-12-11 |
| ADR-019 | no incidental telemetry (Spanner client metrics, Go-driver telemetry not sent) | 2026-12-10 |
| ADR-020 (D1) | external auth programs / keychain only where Go uses them (browser sign-in, `credential_process`, databricks/az CLIs, `gh auth token`, Snowflake keychain); W12 addendum lists az/azd/pwsh, Google executable-sourced credentials and the ECP signer | 2026-12-11 |
| ADR-021 (D4) | name resolution as the released netgo binaries | 2026-12-11 |
| ADR-022 (D11) | macOS and Windows targets via one `gosys` crate; no CI (amended) | 2026-12-11 |
| ADR-023 | stdout/stderr write failures as Go's runtime handles them, without the `RLIMIT_FSIZE` decline | 2026-12-11 (amended) |
| ADR-024 (D7) | Go panics become ordinary error paths: Go's first `panic:` line, exit 2, no goroutine dump | 2026-12-11 |
| ADR-025 (D5) | `DEBUG=1` prints a Rust-native diagnostic (cause chain, backtrace) with secrets redacted | 2026-12-11 |
| ADR-026 (D8/D9) | fixed order where Go's map order is random; normalise only MongoDB lsid / DynamoDB request id. Logged here: ClickHouse ping race resolved to `code: 81`; DynamoDB endpoint discovery done synchronously; the idle-connection log may quote fewer stray bytes | 2026-12-11 (log entries 2026-12-13) |
| ADR-027 (D6) | `GODEBUG` ignored | 2026-12-11 |
| ADR-028 (D15) | deterministic xlsx ids | 2026-12-11 |
| ADR-029 | SQLite table/index names escaped (security fix); FTS5 `%_config` views evaluated; explicitly requested writes done as Go does | 2026-12-11 |
| ADR-030 / 031 | TLS 1.0/1.1 and 1.2 CBC through vendored tlskit, only where the configuration permits; rustls first, tlskit retry; FTS5 version-row order | 2026-12-13 |
| ADR-032 | Windows GCE detection reads the registry instead of running PowerShell | deliberate deviation (rules: no external programs for built-in features) |
| ADR-033 | DSN passwords and credential query values masked as `***` in datasource-rs and Databricks `invalid DSN` / `net/url` errors (Go prints them) | deliberate deviation (priority rule: never print credentials) |
| ADR-034..069 | 36 individual obligation waivers (D13) | 2026-12-13 |
| ADR-070..075 | 6 family attestations (D16) | 2026-12-13 |

Other documented differences that involve no failure where Go succeeds:

- **xDS (DirectPath, P6R2):**
  - configuration is fetched once per channel instead of watched;
  - RPCs rotate over endpoints instead of weighted round-robin;
  - EDS drop overloads are not applied;
  - cluster error prefixes differ.
- **xlsx temp copy:** Go leaks a copy (`$TMPDIR/tbls.xlsx*`). The port creates it the same way
  and then removes it (privacy, ADR-019 sense).
- **awscore paths:** a non-UTF-8 `HOME` or token-file path prints U+FFFD where Go prints the raw
  byte. Both fail.
- **Crash after creating the output file:** on the Databricks nil-parent FK crash (D7),
  `out -t xlsx -o` leaves an empty `out.xlsx` in Go, and the front door creates no file. The
  `panic:` line and exit 2 are the same. This was noted for cmd-rs/output-xlsx-rs and not
  changed.

## 4. Feature-parity ledger summary

[feature-parity-ledger.md](feature-parity-ledger.md) has one section per work package, from P1
to W12-lift. It started from the 288 class F rows (and the A/G/T/P/X rows) of
[decline-inventory.json](decline-inventory.json), which listed 1,785 decline sites in 35
crates.

A rough tally of the status cells across all tables gives:

| status | count |
|---|---:|
| implemented | ~424 |
| unreachable with proof (now an internal error) | ~20 |
| both-fail | 3 |
| approved deviation | 5 |
| deleted dead code | 1 |
| narrative rows | ~60 |
| marked OPEN when written | 27 |

Every one of the 27 OPEN rows was closed by a later section:

- P2 → P2R and the P2 verifier: stack, template value model, goyaml bytes, schema `null`
  elements;
- P6 and P6R → P6R/P6R2: X.509 source, mTLS, S2A, DirectPath/ALTS;
- S3 → W1: FTS xIntegrity;
- W1 → W2: Windows byte-range locks;
- W12-cloud → T3: DynamoDB endpoint discovery implemented;
- the P6R2 Windows GCE registry item → ADR-032;
- the ClickHouse `Dynamic`/`JSON`/`QBit`/`SharedVariant` decoders → waived under D13 as
  unreachable (T4): tbls' four metadata queries read only `String`/`UInt8`/`Array(String)`/`UUID`
  columns.

Wave 12 confirmed that every class F row of the audited crates has a ledger line:

| group | class F rows |
|---|---:|
| core | 111 |
| cloud | 88, 16 of which gained named tests |
| net | 19 + 1 G row, 4 of which gained tests |
| sql | 70 |

**Open rows with a reason: none.**

The decisions raised by the four audits were all settled before the lift:

- endpoint discovery: implemented (T3);
- TLS 1.0/1.1 with P-521: tlskit patch 3 (T3);
- idle-log byte count: accepted under ADR-026;
- ClickHouse self-describing types: D13 waiver;
- DSN password in `invalid DSN`: ADR-033.

## 5. Obligations reconciliation

[obligations-reconciliation.md](obligations-reconciliation.md) maps every item of the original
189-item registry to its resolution:

| resolution | items |
|---|---:|
| bindings (49 group A, 84 group B, 14 newly recordable group C) | 147 |
| waivers, unreachable or not an error path | 17 |
| waivers, library/test-only | 3 |
| waivers, environment-only, simulated or fault-injected (`env_faults.py`) | 6 |
| waivers, cloud paths needing the real service (proven by Go-recorded scripted-server/emulator tests) | 10 |
| family attestations (export, command, flag, route, env, error-path) | 6 |
| **total** | **189** |

- **Correction found during the work:** `datasource.go:135` is reachable through a bad
  Snowflake DSN. It is now recorded and bound, not waived.
- **Note for the user:** the 10 cloud waivers rest on simulation evidence rather than recorded
  cases, which is the reading of D13 used here.

## 6. Platforms

| platform | how verified |
|---|---|
| Linux x86_64 | Natively: the full replay (738/738, also standalone without Go), all crate tests, live database suites against the compose containers, all sweeps above. The release binary is 37.6 MB stripped and links glibc dynamically (libc, libm, libgcc_s). Go's static build is 100.6 MB. |
| Windows x86_64 (windows-gnu) | `clippy --lib -D warnings` for every crate. Release build 42.5 MB, system DLLs only (Go: 101.9 MB). Run under Wine 9.0 (`/usr/lib/wine/wine64`, after `mkdir -m700 /run/user/0`): 41 command lines against Go's goreleaser windows build, 36 identical and 5 approved. gosys windows tests pass under Wine, except two that compare against real Windows English texts; the gonet connect-refused test fails for the same reason. Wine is evidence, not a substitute. |
| macOS x86_64 / aarch64 | Compile-checked only: `clippy -D warnings` for the app and its crates on both darwin targets; dependencies were only type-checked. Nothing has run on a Mac. |

**Live check list, macOS** (full lists in `crates/gosys/README.md` and the crate READMEs):

- Security.framework trust (`gohttp/src/darwinverify.rs`): keychain-only root,
  admin-distrusted root, expired leaf, host name mismatch, distrusted SPKI;
- libSystem `getaddrinfo` texts;
- goexec spawn path (signals, `fork/exec` texts);
- `getpwuid_r` user lookup;
- the Snowflake keychain cache (items shared with the Go binary);
- errno parity with Go.

**Live check list, Windows:**

- real `FormatMessageW` texts and the error codes `std` reports, including the
  `read_dir`/CreateFileW fix;
- the CryptoAPI verifier (`winverify.rs`);
- the `CreateProcessW` runner and how `.bat`/`.cmd` drivers are started;
- the resolver (hosts file, `GetAdaptersAddresses`) and Winsock dialer texts, `AF_UNIX`;
- `RegGetValueW` on a GCE VM (ADR-032);
- `filelock` byte-range locks and SQLite WAL with another connection attached;
- `MoveFileExW` renames, long paths, `RtlIsDosDeviceName_U`;
- `GetUserNameExW` / `GetUserProfileDirectoryW`;
- lib/pq `%APPDATA%\postgresql` files;
- `ShellExecuteW` for browser sign-in and Credential Manager entries.

## 7. Pure-Rust dependency audit

The audit ran `cargo tree` in `rust/app` (offline, 2026-12-13).

- **Packages:** 274 in the normal-edge tree for the host: 44 local crates (including the
  vendored `graphviz-pure-core`, `tlskit` and `libyaml-safer`) and 230 from crates.io.
- **No C, C++, assembly or WASM.** Nothing in the tree is `cc`, `cmake`, `bindgen`,
  `pkg-config`, openssl, aws-lc, libsqlite3 or wasmtime. The build directories for the host,
  windows-gnu and aarch64-darwin hold no `ring` artifact.
- **`ring` is in `Cargo.lock` but never built.** It appears with `links = ring_core_0_17_14_`
  as a disabled optional dependency of `rustls-webpki`; `cargo tree -i ring` prints nothing
  (also recorded in ADR-016).
- **Build scripts** only probe the compiler version and cfgs, or select the windows import
  libraries:
  - cpufeatures, crc32fast, curve25519-dalek, generic-array, getrandom, icu_*_data;
  - libc, libm, memoffset, nix, num-bigint-dig, num-traits, paste, proc-macro2, quote;
  - rustls, serde*, slotmap, snap, zerocopy, zmij;
  - windows_*.
- **TLS stack:** rustls 0.23 with rustls-rustcrypto (RustCrypto primitives), plus vendored
  tlskit for legacy TLS (ADR-030/031). ML-DSA comes from RustCrypto `ml-dsa`.
- **OS bindings, all approved:**

  | target | bindings |
  |---|---|
  | Linux | `libc`, `nix` |
  | Windows | `windows-sys` (with `windows-link`) |
  | macOS | `libc`, `nix`, `security-framework-sys`, `core-foundation`/`core-foundation-sys` |

- **`unsafe` in the app's tree** is confined to OS-binding modules in gosys, gonet, goexec,
  gostdio, gostack, gohttp (platform trust), azidentity, drivers-postgres-rs and
  drivers-snowflake-rs (keychain). The `unsafe` in `cmdutil-rs` and `ddl-rs` is bridge FFI
  that the binary does not link: it compiles only their `port.rs`.
- **Vendored patches** (all pure Rust; `vendor/PATCHES.md`, wired by `[patch.crates-io]`):

  | crate | patch |
  |---|---|
  | graphviz-pure-core 1.2.0 | 1: pluggable text measurer |
  | tlskit 0.1.0 | 1: client certificates over TLS 1.0/1.1 |
  | tlskit 0.1.0 | 2: ML-DSA client signatures in TLS 1.3 (one line) |
  | tlskit 0.1.0 | 3: secp521r1 in the TLS 1.0/1.1 engine, using tlskit's own `p521`, no new dependency |
  | `datasource-github-rs/vendor/libyaml-safer` 0.3.0 | `[tbls]` patches for yaml.v3 lookahead |

## 8. Security notes

- **No secrets in output.** Each audit planted a distinctive password or token, built at run
  time with no token-shaped literals in the repository, in DSNs for PG, MySQL, SQL Server,
  Snowflake, Databricks, MongoDB and DynamoDB. None appeared in output, with or without
  `DEBUG=1` and driver trace logging. `DEBUG=1` redacts DSN passwords, tokens, keys and auth
  headers (ADR-025).
- **Deliberate masking (ADR-033):** the one Go error text that prints a DSN password
  (`invalid DSN: parse ... -> &dburl.URL{...}` and `net/url` parse errors) is masked. The
  `out -t config` output still prints the configured DSN, as Go does: that is user-requested
  output, not an error.
- **TLS and auth are never weakened:**
  - unknown CA, `SSL_CERT_FILE`/`SSL_CERT_DIR`, verify-full with a wrong or missing CA,
    `sslrootcert=system`, key-file permission checks and mysql `tls=true` against a
    self-signed server all behave as in Go;
  - every added signature scheme or group is one Go offers; SHA-1 is not offered and RSA keys
    under 1024 bits are rejected;
  - legacy TLS is used only where the configuration permits it (ADR-030/031);
  - Kerberos/GSSAPI/SSPI never falls back to a weaker method (D12).
- **External programs:** the only ones run are `tbls-<name>` (and its completion),
  `tbls-driver-<name>`, and the ADR-020 authentication integrations:
  - `gh auth token`, `credential_process`;
  - the databricks/az/azd/pwsh token sources;
  - Google executable-sourced credentials, the ECP signer;
  - the platform browser opener.

  Windows GCE detection no longer runs PowerShell (ADR-032). The replay strace saw no other
  exec.
- **Privacy:**
  - no incidental telemetry (ADR-019);
  - Go's leaked xlsx temp copy is removed at once;
  - SQLite table/index names are escaped (ADR-029.1);
  - the SQLite reader never writes the user's database except for writes the user asks for
    (ADR-029.3, D10).
- **Process:** testdata/testdb.sqlite3 equalled its snapshot throughout. No files were created
  under `testdata/` or `sample/`.

## 9. Remaining live-account verification

Every cloud driver was proven against Go on emulators, local fakes or scripted servers recorded
from the Go clients, never against the real services. Per-crate lists:

- **BigQuery** (`drivers-bq-rs/README.md`):
  - TLS and protocol to `bigquery.googleapis.com`, including whether Google accepts the
    rustls-rustcrypto ClientHello;
  - real OAuth flows: service-account JWT, authorized_user, gcloud ADC, GCE metadata,
    impersonation, workload identity;
  - production-only payloads: BigLake/Iceberg, replicas, differential-privacy views;
  - real error bodies, retry/rate-limit behaviour;
  - `bigquery-public-data` docs compared via `tests/live.rs`.
- **Spanner** (`drivers-spanner-rs/README.md`):
  - successful analysis of real GoogleSQL and PostgreSQL-dialect databases;
  - production `INFORMATION_SCHEMA` features: change streams, search/vector indexes, property
    graphs, models, placements;
  - resume tokens, real token sources and `x-goog-user-project`;
  - IAM failures;
  - DirectPath/ALTS on a GCE VM.
- **Snowflake** (`drivers-snowflake-rs/README.md`):
  - TLS to `*.snowflakecomputing.com` and presigned result storage (S3/Azure/GCS, SSE-C);
  - real Arrow streams for `information_schema`/`GET_DDL`, chunking;
  - logins: key-pair, OAuth, PAT, MFA, SSO in a real browser;
  - session renewal, heartbeat over 15 min, a real proxy;
  - keychain/Credential Manager items shared with the Go binary.
- **Databricks** (`drivers-databricks-rs/README.md`, `tests/live.rs`):
  - real `system.information_schema` results and CloudFetch;
  - `/.well-known/databricks-config`, OIDC discovery and M2M on AWS/Azure/GCP;
  - TLS to the workspace hosts;
  - real error texts;
  - Azure AD / managed identity / GitHub Actions / Azure DevOps OIDC strategies.
- **AWS:**
  - DynamoDB production endpoints (`drivers-dynamo-rs/README.md`), including endpoint
    discovery against the real service;
  - STS, SSO, AssumeRole and `credential_process` against real AWS (`crates/awscore`);
  - MONGODB-AWS against real STS.
- **Azure:**
  - azuresql:// Entra ID flows: client secret/certificate, managed identity, az/azd/pwsh;
  - live Azure is unverified (`crates/azidentity/README.md`, `drivers-mssql-rs/README.md`
    "Needs live verification");
  - MONGODB-OIDC on Azure/GCP.
- **Also live-only:**
  - GitHub with a real token: private repos, renames, large files, rate limits
    (`datasource-github-rs/README.md`);
  - MongoDB Atlas: SRV with real DNS, public CAs, OCSP, load balancer
    (`drivers-mongodb-rs/README.md`);
  - IPv6 networking: the container has none.

## 10. Gates at the close of wave 12

- **fmt:** clean.
- **clippy `--all-targets -D warnings`:** clean on all 24 core crates and the 9 cloud, 6 sql and
  net crates, and on the app, cmd-rs and cobra-rs.
- **Cross-target clippy:** `clippy --lib -D warnings` for x86_64-pc-windows-gnu and
  aarch64-apple-darwin is clean for all checked crates (48 + 18 + 64 + 12 crate/target runs),
  and for the app on both darwin targets.
- **Tests:** cargo tests pass for all crates touched, including the live database suites
  (`TBLS_LIVE_DB=1`).
- **No-fallback guard:** `rust/app/tests/no_fallback.rs` fails on each planted violation.
- **Replay:** 738/738; obligations check exit 0.
- **Not committed:** the working tree holds the uncommitted lift/doc changes listed in HANDOFF,
  which the orchestrator commits.
