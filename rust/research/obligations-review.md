# Obligation registry review: evidence and proposed resolutions

> Applied 2026-12-13: final resolutions in [obligations-reconciliation.md](obligations-reconciliation.md).
> Correction: the C1 item `datasource.go#Analyze:return nil, errors.WithStack(err)` (line 135) is
> reachable (Snowflake DSN parse errors through `sql.Open`); it is bound to a recorded case.

DRAFT for the user's review, 2026-12-10. Nothing was applied: no `obligations waive` or `obligations attest` was run, and `rust/obligations-bindings.toml` / `rust/obligations-decisions.toml` were not written.
Companion files: [obligations-proposed-bindings.toml](obligations-proposed-bindings.toml) (group A, draft) and [obligations-proposed-inputs.jsonl](obligations-proposed-inputs.jsonl) (group B inputs for `app record --inputs`).

Source of the 189 items: `rust-anything obligations /home/user/tbls --check --json` (183 uncovered obligations + 6 families not complete) and `--evidence --json` (sites from `obligations --json`).

## Summary

| Group | export | flag | error-path | family | total |
| --- | ---: | ---: | ---: | ---: | ---: |
| A. VERIFIED | 43 | 1 | 5 | 0 | 49 |
| B. REQUIRES ADDITIONAL TESTS | 7 | 0 | 77 | 0 | 84 |
| C. REQUIRES THE USER'S APPROVAL | 14 | 0 | 36 | 6 | 56 |
| total | 64 | 1 | 118 | 6 | 189 |

- A (49): a recorded case already reaches the behavior and the Rust front door answers it natively (replay 545/545, 0% fallback). The draft binding names the cases. Checked on a scratch copy of the repository: with the draft as `rust/obligations-bindings.toml`, `obligations --check` goes from 183 to 134 uncovered obligations (6 families still open) and reports no invalid entry.
- B (84): the behavior is in the Go original and needs a recorded case. Every proposed input was run with the Go binary (`/home/user/tbls/tbls`) in a fresh scratch copy of `rust/app-cases/files`, attributed to the Go line with `DEBUG=1` stack traces where Go keeps one, and run with the Rust front door (`rust/app/target/debug/tbls`, with `RUST_ANYTHING_FALLBACK_JOURNAL`). For all 86 inputs the front door printed the same stdout and exit code as Go. 44 of the B items are answered natively in Rust; 40 are reached only through the Go fallback (port gap or port in progress, marked per item). A case recorded for these would replay green through the fallback, so it must not be read as proof of the Rust port until the front door answers it natively (check with the fallback journal before `app lift`).
- C (56): unreachable or environment-only Go code, library-only exports, cloud paths that wait on ADR-006, the unported azuresql:// (Azure AD), xlsx nondeterminism, and the 6 families that need an attestation. Each has a question and a recommended answer below. Nothing is blanket-waived: every waiver recommendation names its own reason.

## Cross-cutting findings (functionality the lift would drop today)

These came out of running the B inputs through the front door. Each one means a feature that works today only through the Go fallback.

1. User templates (`templates:` in the config, md/dot/puml/mermaid) are not ported. `rust/output-rs/src/exec.rs:98` and `rust/output-md-rs/src/md.rs:50` return Unsupported for any custom template path, so every `-c` config with `templates:` falls back (checked with `testdata/templates/index.md.tmpl` and `schema.dot.tmpl`: obl-custom-templates-md). No recorded case uses templates, so the recording does not show this. Porting needs a pure-Rust Go `text/template` engine. 20 B items reach their error path only through templates.
2. External drivers (`tbls-driver-<scheme>`, ADR-011 exception 2, approved) are found by `datasource-rs` but `rust/cmd-rs/src/source.rs:85` declines `Analysis::ExtDriver`, so they run only through the Go fallback (obl-ext-driver-ok).
3. `dsn.tls` and `dsn.headers`: `rust/cmd-rs/src/source.rs:26` declines any config that sets them, even the validation errors `datasource-rs` already ports (obl-dsn-tls-*).
4. JSON decoding: only some `encoding/json` errors are native. Syntax errors (`invalid character ...`) and type errors (`json: cannot unmarshal ...`) fall back (documented in `rust/schema-rs/src/json/decode.rs:12`). The proposed inputs use `unexpected EOF`, which is native.
5. `DEBUG=1` (Go stack traces) always falls back (`rust/cmd-rs/src/answer.rs:29`). A Rust binary cannot print Go stack traces, so this needs an ADR (see family:env).
6. MongoDB URI option validation (`error parsing uri: ...`), ClickHouse server exceptions during Analyze, DynamoDB SDK retry errors and SQLite `file is not a database` (ADR-016, documented) fall back.
7. http(s)://, github://, bq://, spanner://, databricks://, snowflake (sf://) and azuresql:// fall back. All but github:// and azuresql:// are assigned to other agents. github:// (GitHub API) and azuresql:// (Azure AD) have no owner (see the C questions).
8. External subcommands (`tbls-<name>`) are answered natively but no recorded case runs one. obl-ext-subcommand-nodsn is proposed. The variant with a DSN passes `TBLS_SCHEMA=/tmp/TBLS_SCHEMA<random>`, which is noise that `app record` must normalize.

## Group C questions (consolidated)

1. [C1] Unreachable Go error returns: dead branches, constructors that never return an error, and the success return the detector mistook for an error. Waive each as unreachable, with its own reason?
   - Recommended: Yes, waive each one with the reason given in its section (each was checked by reading the Go code, and by a Go probe for when.go:54). The Rust port keeps the same structure, so no behavior is lost.
   - Items (17): `error:cmdutil/when.go#IsAllowedToExecute:return false, fmt.Errorf("expected bool, but got %T", result`, `error:config/config.go#New:return nil, err`, `error:datasource/aws.go#AnalyzeDynamodb:return s, err~4`, `error:datasource/datasource.go#Analyze:return nil, err`, `error:datasource/datasource.go#Analyze:return nil, errors.WithStack(err)`, `error:datasource/datasource.go#Analyze:return nil, err~3`, `error:datasource/datasource.go#Analyze:return s, fmt.Errorf("unsupported driver '%s'", u.Driver)`, `error:datasource/gcp.go#AnalyzeBigquery:return s, err~2`, `error:datasource/gcp.go#AnalyzeSpanner:return s, err~2`, `error:datasource/gcp.go#NewBigqueryClient:return client, projectID, datasetID, err`, `error:datasource/mongo.go#AnalyzeMongodb:return s, err~4`, `error:drivers/bq/bq.go#New:func New(ctx context.Context, client *bigquery.Client, datas`, `error:drivers/dynamo/dynamo.go#New:func New(ctx context.Context, client *dynamodb.Client) (*Dyn`, `error:drivers/mariadb/mariadb.go#New:return nil, err`, `error:drivers/mongodb/mongodb.go#New:func New(ctx context.Context, client *mongo.Client, dbName s`, `error:drivers/mysql/mysql.go#New:return nil, err`, `error:drivers/spanner/spanner.go#New:func New(ctx context.Context, client *spanner.Client) (*Span`
2. [C2] Environment-only failures a recording cannot set up: os.Getwd failing because the working directory was deleted (filepath.Abs), Close failing on a regular file, and os.Open failing as root after os.Stat succeeded. Waive as environment-only?
   - Recommended: Yes, waive with the per-item reason. The Rust port maps the same errno texts (gofs.rs/gostd.rs), so nothing is dropped.
   - Items (6): `error:datasource/datasource.go#AnalyzeJSONStringOrFile:return nil, err`, `error:output/gviz/gviz.go#Output:return errors.WithStack(err)`, `error:output/md/md.go#DiffSchemaAndDocs:return "", errors.WithStack(err)`, `error:output/md/md.go#Output:return errors.WithStack(err)`, `error:output/md/md.go#Output:return errors.WithStack(err)~10`, `error:output/md/md.go#Output:return errors.WithStack(err)~7`
3. [C3] Library-only or test-only Go exports the tbls binary never calls (deprecated AnalyzeJSONString, testutil.NewSchema). Waive under ADR-001 (the CLI is what is ported)?
   - Recommended: Yes, waive. AnalyzeJSONString keeps a Rust alias anyway (datasource-rs:376).
   - Items (3): `export:datasource/datasource.go#AnalyzeJSONString`, `export:testutil/schema.go#NewSchema`, `error:datasource/datasource.go#AnalyzeJSONString:func AnalyzeJSONString(str string) (*schema.Schema, error) {`
4. [C4] ADR-006 (open): how are the cloud drivers proven (BigQuery, Spanner, Databricks, Snowflake)? Other agents are porting them now; their success paths need the network.
   - Recommended: Do not waive. Prove them with recorded HTTP/gRPC fixtures replayed by the pure-Rust crates (BigQuery and Spanner emulators where they exist), and record the offline error cases of group B now. Keep these items blocking until the fixtures exist and the front door answers natively.
   - Items (13): `export:datasource/databricks.go#AnalyzeDatabricks`, `export:datasource/gcp.go#AnalyzeBigquery`, `export:datasource/gcp.go#AnalyzeSpanner`, `export:datasource/gcp.go#NewBigqueryClient`, `export:datasource/gcp.go#NewSpannerClient`, `export:drivers/bq/bq.go#New`, `export:drivers/databricks/databricks.go#New`, `export:drivers/snowflake/snowflake.go#New`, `export:drivers/spanner/spanner.go#New`, `error:datasource/databricks.go#AnalyzeDatabricks:return nil, err~3`, `error:datasource/databricks.go#AnalyzeDatabricks:return nil, err~4`, `error:datasource/gcp.go#AnalyzeBigquery:return s, err~3`, `error:datasource/gcp.go#AnalyzeSpanner:return s, err~3`
5. [C5] github:// (GitHub REST API) has no Rust port and no owner. Port it on the pure-Rust HTTP stack (crates/gohttp) and prove it with a recorded api.github.com transcript, or approve an ADR that drops it?
   - Recommended: Port it (ADR-004 keeps every DSN scheme). Record obl-github-invalid-dsn now (group B) and prove the network paths with a recorded fixture.
   - Items (6): `export:datasource/datasource.go#AnalyzeGitHubContent`, `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err`, `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~2`, `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~3`, `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~4`, `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~5`
6. [C6] azuresql:// (Azure AD authentication) has no Rust implementation and no owner: rust/drivers-mssql-rs/src/mssql.rs:77 always returns Unsupported. Port it in pure Rust (no az CLI, ADR-011) or approve an ADR that drops or defers it?
   - Recommended: Port it (ADR-004): service principal and environment/managed-identity credentials over crates/gohttp, proven with recorded token and TDS fixtures. Record obl-azuresql-no-dbname now. Do not waive.
   - Items (4): `export:datasource/azuresql.go#AnalyzeAzureSQL`, `error:datasource/azuresql.go#AnalyzeAzureSQL:return nil, err~2`, `error:datasource/azuresql.go#AnalyzeAzureSQL:return nil, err~3`, `error:datasource/azuresql.go#AnalyzeAzureSQL:return nil, err~4`
7. [C7] xlsx: workbooks differ from run to run (relationship ids from the clock and a random number, in Go and in the faithful Rust port), so no CLI case can hold one (ADR-015). Accept the crate-level proof (7,025 differential cases, 144 live runs) and waive citing ADR-015, or make the Rust ids deterministic (a cosmetic deviation, new ADR) and record an `out -t xlsx -o` case?
   - Recommended: Make the Rust ids deterministic under an ADR and record `out sq://testdata/testdb.sqlite3 -t xlsx -o case/schema.xlsx`. Until then, waive citing ADR-015. Binding cli:out-mysql-xlsx-file is not enough: it fails opening -o before any bytes are written.
   - Items (1): `export:output/xlsx/xlsx.go#New`
8. [family:export] Attest the export family as complete for the CLI port? Methods (schema.Schema, drivers' Analyze, config.Load/ModifySchema, ...) are not enumerated; they are proven only through the recorded CLI cases (ADR-008).
   - Recommended: Attest after the group-A bindings and the group-B cases land, with the reason 'methods are exercised through the CLI cases per ADR-008; tbls is ported as a CLI (ADR-001)'.
9. [family:command] Attest the command family? cmd/*.go defines exactly doc, out, lint, diff, ls, coverage, completion, version (plus root); cobra's implicit `help` command (cli:example-021-help) and the external `tbls-<name>` subcommands (ADR-011 exception 2, rust/cobra-rs/src/external.rs) are not listed, and no recorded case runs an external subcommand.
   - Recommended: Add `help` to commands in obligations-source.toml, record obl-ext-subcommand-nodsn (proposed; Go and Rust match, answered natively), then attest.
10. [family:flag] Attest the flag family? A grep of every Flags().*VarP in cmd/*.go yields exactly the 26 declared spellings; cobra adds --help/-h (recorded: help cases).
   - Recommended: Attest once --base-url is bound.
11. [family:route] tbls has no HTTP server. Attest the route family as empty?
   - Recommended: Attest: 'tbls is a CLI, it serves no routes'.
12. [family:env] Attest the env family? Variables tbls reads: TBLS_DSN, TBLS_DOC_PATH (recorded), DEBUG (not recorded; the Rust port declines DEBUG to the Go fallback because it cannot print Go stack traces), PATH (external drivers/subcommands), AWS_ENDPOINT_URL (recorded), GOOGLE_APPLICATION_CREDENTIALS(_JSON), GOOGLE_IMPERSONATE_SERVICE_ACCOUNT(_LIFETIME), GCLOUD_PROJECT, SDK-read variables (AWS_*, DATABRICKS_*, GITHUB_*), ${VAR} expansion in config files, $VAR in --when (recorded), and TBLS_SCHEMA/TBLS_CONFIG_PATH/TBLS_DSN passed to external subcommands.
   - Recommended: Decide DEBUG first: Go prints github.com/k1LoW/errors stack traces with Go source paths, which a Rust binary cannot reproduce. Recommended ADR: under DEBUG the Rust binary prints the same error line (optionally followed by a Rust backtrace), a deliberate deviation. Then attest with the variable list above as the reason (the recorded cases cover TBLS_DSN, TBLS_DOC_PATH, AWS_ENDPOINT_URL and $VAR in --when; obl-ext-driver-ok and obl-ext-subcommand-nodsn add PATH).
13. [family:error-path] Attest the error-path family? Error paths in methods and unexported helpers (config validation, lint, schema filters, output writers, cobra flag errors) are not listed; many are recorded (300 traps, error cases).
   - Recommended: Attest after the group-B cases are recorded and the template, external-driver and TLS gaps listed under the cross-cutting findings are closed, with the reason 'called-code errors are exercised by the trap and error cases'.

## How the group-B inputs are recorded

`rust/app-inputs/cases.jsonl` is generated by `rust/app-inputs/gen.py`, whose `add(name, args, env)` has no `files`/`remove`. The proposed inputs use the `files`/`remove` keys that `app record --inputs` accepts. They create files only inside each case's fresh working copy, never in the repository. Proposed `gen.py` change (not applied):

```python
def add(name, args, env=None, files=None, remove=None):
    c = {"name": name, "args": args}
    if env:
        c["env"] = env
    if files:
        c["files"] = files
    if remove:
        c["remove"] = remove
    cases.append(c)

# then: for line in open('rust/research/obligations-proposed-inputs.jsonl'): cases.append(json.loads(line))
```

Notes: the crafted files live under `case/` in the fresh copy. The exception is obl-ext-driver-decode-error and obl-ext-driver-repair-error, which override `testdata/test_schema.json` inside the copy (the only driver fixture `cat`s it). Confirm this is acceptable under RULES.md. Inputs that use databases need the compose services (MySQL 8, PostgreSQL 15, MongoDB, ClickHouse 8123/9000). Re-recording replaces the whole recording: run the ADR-013 acceptance check (only allowed files change) afterwards.

Environment note: during this review the Docker daemon was down. The reviewer started `dockerd`, and the compose containers came back up through their restart policy. Their data was not reloaded (`make db` was not run, because it rebuilds `testdata/testdb.sqlite3`). The front door binary used was the one at `rust/app/target/debug/tbls` (built 09:32); it was not rebuilt.

## Items

### A. VERIFIED

#### `export:cmd/root.go#Execute`

- Family: export; Go site: `cmd/root.go:200`; group A
- What: the CLI entry (cobra root: routing, usage, help, flag errors, external subcommands)
- Rust port: rust/app/src/main.rs:8 (main) -> rust/app/src/units/mod.rs:14 (dispatch) -> rust/cobra-rs/src/cli.rs:116 (execute)
- Crate tests: cobra-rs tests/probe_cases.rs + tests/app_cases.rs (740 command lines vs Go, fixtures/cases.json); cmd-rs tests/pflag_corpus.rs
- Recorded cases: `cli:version`, `cli:doc-sqlite`, `cli:example-022`, `cli:root-unknown-command`, `cli:completion-bash`
- Proposed binding reason: Every recorded CLI case enters through Execute; these cover a command, usage error, unknown command and completion; replay 545/545 with 0% fallback.

#### `export:config/config.go#Adjust`

- Family: export; Go site: `config/config.go:161`; group A
- What: config option set by doc/diff --adjust-table / -j
- Rust port: rust/config-rs/src/config.rs:214 (ConfigOption::Adjust), applied at :238
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:doc-sqlite-dsn-flag`, `cli:doc-adjust`, `cli:diff-adjust`
- Proposed binding reason: --adjust-table and -j recorded on doc and diff; adjusted Markdown tables are in the recorded outputs.

#### `export:config/config.go#BaseURL`

- Family: export; Go site: `config/config.go:207`; group A
- What: config option set by doc --base-url / -b
- Rust port: rust/config-rs/src/config.rs:224 (ConfigOption::BaseUrl)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:doc-sqlite-base-url`, `cli:doc-sqlite-dsn-flag`
- Proposed binding reason: -b and --base-url recorded; the base URL appears in the recorded Markdown links.

#### `export:config/config.go#DSNURL`

- Family: export; Go site: `config/config.go:145`; group A
- What: config option set from the DSN argument / --dsn
- Rust port: rust/config-rs/src/config.rs:210 (ConfigOption::DsnUrl)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:doc-sqlite`, `cli:doc-sqlite-dsn-flag`, `cli:lint-when-env-false`, `cli:coverage-sqlite-json`
- Proposed binding reason: DSN from the positional argument and from --dsn on doc, lint and coverage.

#### `export:config/config.go#Distance`

- Family: export; Go site: `config/config.go:199`; group A
- What: config option set by out/ls --distance
- Rust port: rust/config-rs/src/config.rs:222 (ConfigOption::Distance)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:ls-mysql-table-distance`, `cli:out-sqlite-dot-table-distance`
- Proposed binding reason: --distance recorded on ls and out with --table.

#### `export:config/config.go#DocPath`

- Family: export; Go site: `config/config.go:153`; group A
- What: config option set from the DOC_PATH argument of doc/lint
- Rust port: rust/config-rs/src/config.rs:212 (ConfigOption::DocPath)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:doc-sqlite`, `cli:doc-mysql`, `cli:doc-postgres`
- Proposed binding reason: doc DSN DOC_PATH: the files are written under the recorded doc path.

#### `export:config/config.go#ERFormat`

- Family: export; Go site: `config/config.go:189`; group A
- What: config option set by doc/diff --er-format / -t
- Rust port: rust/config-rs/src/config.rs:220 (ConfigOption::ErFormat)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:diff-sqlite-er-format`, `cli:doc-sqlite-rm-dist`, `cli:doc-png`, `cli:doc-mermaid`
- Proposed binding reason: --er-format and -t recorded (svg, png, mermaid).

#### `export:config/config.go#ERSkip`

- Family: export; Go site: `config/config.go:181`; group A
- What: config option set by doc --without-er
- Rust port: rust/config-rs/src/config.rs:218 (ConfigOption::ErSkip)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:doc-sqlite-without-er`
- Proposed binding reason: --without-er recorded: no ER images written.

#### `export:config/config.go#Exclude`

- Family: export; Go site: `config/config.go:227`; group A
- What: config option set by --exclude
- Rust port: rust/config-rs/src/config.rs:228 (ConfigOption::Exclude)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:ls-mysql-include-exclude-label`, `cli:out-mysql-json-include-exclude`
- Proposed binding reason: --exclude recorded on ls and out.

#### `export:config/config.go#Include`

- Family: export; Go site: `config/config.go:217`; group A
- What: config option set by --include / --table
- Rust port: rust/config-rs/src/config.rs:226 (ConfigOption::Include)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:ls-mysql-include-exclude-label`, `cli:out-mysql-json-include-exclude`, `cli:doc-sqlite-table-filter`
- Proposed binding reason: --include and --table recorded on ls, out and doc.

#### `export:config/config.go#IncludeLabels`

- Family: export; Go site: `config/config.go:237`; group A
- What: config option set by --label
- Rust port: rust/config-rs/src/config.rs:230 (ConfigOption::IncludeLabels)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:ls-mysql-include-exclude-label`, `cli:out-mysql-label`
- Proposed binding reason: --label recorded on ls and out.

#### `export:config/config.go#New`

- Family: export; Go site: `config/config.go:247`; group A
- What: config constructor at the top of every command
- Rust port: rust/config-rs/src/config.rs:297 (Config::new)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:doc-sqlite`, `cli:out-sqlite-json`, `cli:lint-sqlite`, `cli:diff-sqlite`, `cli:ls-sqlite-long`, `cli:coverage-sqlite`
- Proposed binding reason: Called by doc, out, lint, diff, ls and coverage; one recorded case per command.

#### `export:config/config.go#Sort`

- Family: export; Go site: `config/config.go:171`; group A
- What: config option set by out/doc/diff --sort
- Rust port: rust/config-rs/src/config.rs:216 (ConfigOption::Sort)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Recorded cases: `cli:out-mysql-sort-json`, `cli:diff-mysql-sort`
- Proposed binding reason: --sort recorded on out and diff.

#### `export:config/naming.go#SelectNamingStrategy`

- Family: export; Go site: `config/naming.go:24`; group A
- What: naming strategy for detectVirtualRelations
- Rust port: rust/config-rs/src/naming.rs:22
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests) (5 cases with an unknown strategy)
- Recorded cases: `cli:doc-detect-relations`, `cli:doc-detect-relations-singular`, `cli:out-detect-relations-json`
- Proposed binding reason: Default and singularTableName strategies recorded through detectVirtualRelations configs.

#### `export:coverage/coverage.go#Measure`

- Family: export; Go site: `coverage/coverage.go:26`; group A
- What: tbls coverage
- Rust port: rust/coverage-rs/src/lib.rs:41 (measure)
- Crate tests: coverage-rs tests/measure.rs (44 cases), tests/e2e.rs, tests/app_cases.rs
- Recorded cases: `cli:coverage-sqlite`, `cli:coverage-sqlite-json`, `cli:coverage-mysql`, `cli:coverage-postgres`
- Proposed binding reason: coverage recorded on three databases in both output styles.

#### `export:datasource/aws.go#AnalyzeDynamodb`

- Family: export; Go site: `datasource/aws.go:18`; group A
- What: dynamodb:// data source
- Rust port: rust/datasource-rs/src/datasource.rs:516 (prepare_dynamodb) + rust/drivers-dynamo-rs/src/dynamo.rs:26 (analyze_dynamodb)
- Crate tests: drivers-dynamo-rs tests (31 expected fixtures recorded from Go); datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: `cli:doc-dynamodb`, `cli:out-dynamodb-json`, `cli:lint-dynamodb`, `cli:diff-dynamodb`
- Proposed binding reason: DynamoDB Local (compose) recorded for doc/out/lint/diff.

#### `export:datasource/datasource.go#Analyze`

- Family: export; Go site: `datasource/datasource.go:47`; group A
- What: datasource dispatcher
- Rust port: rust/datasource-rs/src/datasource.rs:170 (analyze_with_path) + rust/cmd-rs/src/source.rs:24 (analyze)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: `cli:doc-sqlite`, `cli:doc-postgres`, `cli:doc-mysql`, `cli:doc-mssql`, `cli:doc-clickhouse`, `cli:doc-no-dsn`
- Proposed binding reason: Every SQL data source in compose plus the no-DSN failure are recorded.

#### `export:datasource/datasource.go#AnalyzeJSON`

- Family: export; Go site: `datasource/datasource.go:250`; group A
- What: json:// data source
- Rust port: rust/datasource-rs/src/datasource.rs:354 (analyze_json)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: `cli:diff-json-sqlite`
- Proposed binding reason: diff json://testdata/testdb.json sample/sqlite decodes the JSON schema (exit 1 is the diff result).

#### `export:datasource/mongo.go#AnalyzeMongodb`

- Family: export; Go site: `datasource/mongo.go:23`; group A
- What: mongodb:// data source
- Rust port: rust/datasource-rs/src/datasource.rs:563 (prepare_mongodb) + rust/drivers-mongodb-rs/src/mongodb.rs:28 (analyze_mongodb)
- Crate tests: drivers-mongodb-rs tests (93 expected fixtures recorded from Go)
- Recorded cases: `cli:doc-mongo`, `cli:out-mongo-json`, `cli:lint-mongo`, `cli:diff-mongo`
- Proposed binding reason: MongoDB (compose) recorded for doc/out/lint/diff.

#### `export:dict/dict.go#New`

- Family: export; Go site: `dict/dict.go:15`; group A
- What: dictionary constructor (folded into schema-rs, ADR-008)
- Rust port: rust/schema-rs/src/dict.rs:17 (Dict::new)
- Crate tests: schema-rs tests/roundtrip.rs (364 fixture files, 14 cardinality fixtures incl. invalid ones), tests/ops.rs, tests/wildcard.rs
- Recorded cases: `cli:doc-dict`, `cli:out-sqlite-json`
- Proposed binding reason: dict_test_tbls.yml translations recorded in doc-dict; every config load builds the merged dict.

#### `export:drivers/clickhouse/clickhouse.go#New`

- Family: export; Go site: `drivers/clickhouse/clickhouse.go:24`; group A
- What: ClickHouse driver
- Rust port: rust/drivers-clickhouse-rs/src/clickhouse.rs:113 (open), :147 (analyze)
- Crate tests: drivers-clickhouse-rs tests (59 expected fixtures recorded from Go)
- Recorded cases: `cli:doc-clickhouse`, `cli:out-clickhouse-json`, `cli:lint-clickhouse`
- Proposed binding reason: ClickHouse (compose) recorded.

#### `export:drivers/dynamo/dynamo.go#New`

- Family: export; Go site: `drivers/dynamo/dynamo.go:44`; group A
- What: DynamoDB driver
- Rust port: rust/drivers-dynamo-rs/src/dynamo.rs:26, :122
- Crate tests: drivers-dynamo-rs tests (31 expected fixtures recorded from Go)
- Recorded cases: `cli:doc-dynamodb`, `cli:out-dynamodb-json`
- Proposed binding reason: DynamoDB Local recorded.

#### `export:drivers/mariadb/mariadb.go#New`

- Family: export; Go site: `drivers/mariadb/mariadb.go:15`; group A
- What: MariaDB driver
- Rust port: rust/drivers-mysql-rs/src/mysql.rs:114 (open_mariadb)
- Crate tests: drivers-mysql-rs tests (143 expected fixtures recorded from Go)
- Recorded cases: `cli:doc-mariadb`, `cli:out-mariadb-json`, `cli:lint-mariadb`
- Proposed binding reason: MariaDB 10.5 (compose) recorded.

#### `export:drivers/mongodb/mongodb.go#New`

- Family: export; Go site: `drivers/mongodb/mongodb.go:29`; group A
- What: MongoDB driver
- Rust port: rust/drivers-mongodb-rs/src/mongodb.rs:28, :79
- Crate tests: drivers-mongodb-rs tests (93 expected fixtures recorded from Go)
- Recorded cases: `cli:doc-mongo`, `cli:out-mongo-json`
- Proposed binding reason: MongoDB recorded.

#### `export:drivers/mssql/mssql.go#New`

- Family: export; Go site: `drivers/mssql/mssql.go:34`; group A
- What: SQL Server driver
- Rust port: rust/drivers-mssql-rs/src/mssql.rs:59/:66 (open, open_sql), :97 (analyze)
- Crate tests: drivers-mssql-rs tests (87 expected fixtures recorded from Go)
- Recorded cases: `cli:doc-mssql`, `cli:doc-azuresql`, `cli:out-mssql-json`
- Proposed binding reason: SQL Server testdb and azuresqldb (ms://) recorded.

#### `export:drivers/mysql/mysql.go#New`

- Family: export; Go site: `drivers/mysql/mysql.go:56`; group A
- What: MySQL driver
- Rust port: rust/drivers-mysql-rs/src/mysql.rs:109 (open), :132 (analyze)
- Crate tests: drivers-mysql-rs tests (143 expected fixtures recorded from Go)
- Recorded cases: `cli:doc-mysql`, `cli:doc-mysql56`, `cli:out-mysql-json`
- Proposed binding reason: MySQL 5.6 and 8 recorded.

#### `export:drivers/postgres/postgres.go#New`

- Family: export; Go site: `drivers/postgres/postgres.go:27`; group A
- What: PostgreSQL driver
- Rust port: rust/drivers-postgres-rs/src/postgres.rs:214/:220 (open, open_target), :256 (analyze)
- Crate tests: drivers-postgres-rs tests (198 expected fixtures recorded from Go)
- Recorded cases: `cli:doc-postgres`, `cli:doc-postgres95`, `cli:doc-postgres18`
- Proposed binding reason: PostgreSQL 9.5, 15 and 18 recorded.

#### `export:drivers/sqlite/sqlite.go#New`

- Family: export; Go site: `drivers/sqlite/sqlite.go:28`; group A
- What: SQLite driver
- Rust port: rust/drivers-sqlite-rs/src/sqlite.rs:81 (open), :132 (analyze) on crates/sqlite-catalog (ADR-016)
- Crate tests: drivers-sqlite-rs tests (244 expected fixtures recorded from Go); crates/sqlite-catalog (2,782 databases, 166,598 statements vs go-sqlite3)
- Recorded cases: `cli:doc-sqlite`, `cli:out-sqlite-json`, `cli:lint-sqlite`
- Proposed binding reason: testdata/testdb.sqlite3 recorded across commands.

#### `export:output/config/config.go#New`

- Family: export; Go site: `output/config/config.go:22`; group A
- What: out -t config
- Rust port: rust/output-yaml-rs/src/config_yaml.rs:577 (output_config)
- Crate tests: output-yaml-rs tests/differential.rs (25,108 cases), tests/go_tests.rs (4)
- Recorded cases: `cli:out-sqlite-config`, `cli:out-mysql-config`
- Proposed binding reason: -t config recorded.

#### `export:output/dot/dot.go#New`

- Family: export; Go site: `output/dot/dot.go:33`; group A
- What: out -t dot
- Rust port: rust/output-rs/src/dot.rs:229
- Crate tests: output-rs tests/differential.rs (4,086 cases), tests/funcs.rs (fixtures/funcs.json), tests/go_tests.rs (11), tests/recorded.rs (4)
- Recorded cases: `cli:out-sqlite-dot`, `cli:out-mysql-dot`
- Proposed binding reason: -t dot recorded.

#### `export:output/gviz/gviz.go#New`

- Family: export; Go site: `output/gviz/gviz.go:31`; group A
- What: ER image renderer (graphviz-pure, ADR-009/013)
- Rust port: rust/output-gviz-rs/src/lib.rs:48 (Gviz::new)
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases)
- Recorded cases: `cli:doc-sqlite`, `cli:doc-png`, `cli:doc-font`
- Proposed binding reason: SVG and PNG ER images recorded from the Rust build (ADR-013).

#### `export:output/gviz/gviz.go#Output`

- Family: export; Go site: `output/gviz/gviz.go:100`; group A
- What: writes the ER image files of tbls doc
- Rust port: rust/output-gviz-rs/src/lib.rs:171 (output)
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases)
- Recorded cases: `cli:doc-sqlite`, `cli:doc-png`, `cli:doc-exists-no-force`
- Proposed binding reason: Image files and the exists error recorded.

#### `export:output/json/json.go#New`

- Family: export; Go site: `output/json/json.go:16`; group A
- What: out -t json
- Rust port: rust/schema-rs/src/json/mod.rs:71 (to_json_output)
- Crate tests: schema-rs tests/roundtrip.rs (364 fixture files, 14 cardinality fixtures incl. invalid ones), tests/ops.rs, tests/wildcard.rs
- Recorded cases: `cli:out-sqlite-json`, `cli:out-postgres-json`
- Proposed binding reason: -t json recorded.

#### `export:output/md/md.go#DiffSchemaAndDocs`

- Family: export; Go site: `output/md/md.go:317`; group A
- What: tbls diff DSN DOC_PATH
- Rust port: rust/output-md-rs/src/doc.rs:265
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5); tests/difflib.rs
- Recorded cases: `cli:diff-sqlite`, `cli:diff-mysql`, `cli:diff-missing-docpath`
- Proposed binding reason: diff against sample docs recorded.

#### `export:output/md/md.go#DiffSchemas`

- Family: export; Go site: `output/md/md.go:206`; group A
- What: tbls diff DSN DSN
- Rust port: rust/output-md-rs/src/doc.rs:196
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5); tests/difflib.rs
- Recorded cases: `cli:diff-postgres18-vs-postgres`
- Proposed binding reason: DSN vs DSN diff recorded (exit 1 = differences).

#### `export:output/md/md.go#New`

- Family: export; Go site: `output/md/md.go:41`; group A
- What: Markdown renderer
- Rust port: rust/output-md-rs/src/md.rs:102
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: `cli:out-sqlite-md`, `cli:doc-sqlite`
- Proposed binding reason: -t md and doc recorded.

#### `export:output/md/md.go#Output`

- Family: export; Go site: `output/md/md.go:133`; group A
- What: writes the Markdown files of tbls doc
- Rust port: rust/output-md-rs/src/doc.rs:112
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: `cli:doc-sqlite`, `cli:doc-sqlite-without-er`, `cli:doc-sqlite-rm-dist`
- Proposed binding reason: doc file trees recorded.

#### `export:output/mermaid/mermaid.go#New`

- Family: export; Go site: `output/mermaid/mermaid.go:25`; group A
- What: out -t mermaid / er.format mermaid
- Rust port: rust/output-rs/src/mermaid.rs:71
- Crate tests: output-rs tests/differential.rs (4,086 cases), tests/funcs.rs (fixtures/funcs.json), tests/go_tests.rs (11), tests/recorded.rs (4)
- Recorded cases: `cli:out-sqlite-mermaid`, `cli:doc-mermaid`
- Proposed binding reason: -t mermaid recorded.

#### `export:output/output.go#Funcs`

- Family: export; Go site: `output/output.go:23`; group A
- What: template function map of the embedded templates
- Rust port: rust/output-rs/src/funcs.rs
- Crate tests: output-rs tests/differential.rs (4,086 cases), tests/funcs.rs (fixtures/funcs.json), tests/go_tests.rs (11), tests/recorded.rs (4)
- Recorded cases: `cli:out-sqlite-md`, `cli:out-sqlite-dot`, `cli:out-sqlite-plantuml`, `cli:out-sqlite-mermaid`
- Proposed binding reason: The embedded md/dot/plantuml/mermaid templates call these functions. Caveat: user templates (config templates:) are not ported and fall back, see the cross-cutting findings.

#### `export:output/output.go#LabelJoin`

- Family: export; Go site: `output/output.go:103`; group A
- What: label_join template function
- Rust port: rust/output-rs/src/funcs.rs:73
- Crate tests: output-rs tests/differential.rs (4,086 cases), tests/funcs.rs (fixtures/funcs.json), tests/go_tests.rs (11), tests/recorded.rs (4)
- Recorded cases: `cli:out-sqlite-md`, `cli:doc-sqlite`
- Proposed binding reason: test_tbls.yml labels (`sample` `tbls`) are joined in the recorded README.

#### `export:output/plantuml/plantuml.go#New`

- Family: export; Go site: `output/plantuml/plantuml.go:25`; group A
- What: out -t plantuml
- Rust port: rust/output-rs/src/plantuml.rs:85
- Crate tests: output-rs tests/differential.rs (4,086 cases), tests/funcs.rs (fixtures/funcs.json), tests/go_tests.rs (11), tests/recorded.rs (4)
- Recorded cases: `cli:out-sqlite-plantuml`, `cli:out-mysql-plantuml`
- Proposed binding reason: -t plantuml recorded.

#### `export:schema/cardinality.go#ToCardinality`

- Family: export; Go site: `schema/cardinality.go:49`; group A
- What: cardinality aliases from config and JSON
- Rust port: rust/schema-rs/src/cardinality.rs:55
- Crate tests: schema-rs tests/roundtrip.rs (364 fixture files, 14 cardinality fixtures incl. invalid ones), tests/ops.rs, tests/wildcard.rs
- Recorded cases: `cli:out-sqlite-json`, `cli:diff-json-sqlite`
- Proposed binding reason: test_tbls.yml relation 'cardinality: exactly one' becomes exactly_one in the recorded JSON; testdb.json cardinalities decode in diff-json-sqlite.

#### `export:schema/schema.go#ViewpointName`

- Family: export; Go site: `schema/schema.go:92`; group A
- What: viewpoint-N file names
- Rust port: rust/schema-rs/src/model.rs:199 (viewpoint_name)
- Crate tests: schema-rs tests/roundtrip.rs (364 fixture files, 14 cardinality fixtures incl. invalid ones), tests/ops.rs, tests/wildcard.rs
- Recorded cases: `cli:doc-viewpoints`, `cli:out-viewpoints-md-0`
- Proposed binding reason: viewpoint-N.md/.svg written by doc-viewpoints.

#### `flag:main.go#--base-url`

- Family: flag; Go site: `main.go:1`; group A
- What: doc --base-url (long form)
- Rust port: rust/cobra-rs/src/model.rs (flag table) -> rust/config-rs/src/config.rs:224
- Crate tests: cobra-rs tests/probe_cases.rs + tests/app_cases.rs (740 command lines vs Go, fixtures/cases.json); cmd-rs tests/pflag_corpus.rs
- Recorded cases: `cli:doc-sqlite-dsn-flag`
- Proposed binding reason: The evidence pass only looked at cli:trap-224-doc (exit 1); cli:doc-sqlite-dsn-flag records --base-url https://example.com with exit 0 and the links appear in dbdoc/*.md.

#### `error:cmdutil/when.go#IsAllowedToExecute:return false, errors.WithStack(err)`

- Family: error-path; Go site: `cmdutil/when.go:46`; group A
- What: expr.Compile error of --when
- Rust port: rust/crates/tbls-expr/src/lib.rs:40 (is_allowed_to_execute), rust/cmd-rs/src/commands.rs:15 (when)
- Crate tests: crates/tbls-expr tests/corpus.rs (15,831 Go-checked --when expressions: 12,347 errors, 3,481 booleans); cmdutil-rs bridged unit cases (570, 211 IsAllowedToExecute; gate pass)
- Recorded cases: `cli:out-when-bad-expr`, `cli:trap-235-out`, `cli:trap-236-when`, `unit:rust/cmdutil-rs:205`, `unit:rust/cmdutil-rs:207`
- Proposed binding reason: Recorded stdout holds the exact compile error ('unexpected token EOF (1:2)' with the caret lines); the cmdutil unit cases hold more compile errors.

#### `error:datasource/datasource.go#Analyze:return nil, errors.WithStack(err)~2`

- Family: error-path; Go site: `datasource/datasource.go:141`; group A
- What: db.Ping error (connection refused, authentication)
- Rust port: the drivers' open functions (e.g. rust/drivers-postgres-rs/src/postgres.rs:220, rust/drivers-mysql-rs/src/mysql.rs:109) with crates/gonet error texts
- Crate tests: crates/gonet tests/go_texts.rs (7); drivers-mysql-rs tests (143 expected fixtures recorded from Go)
- Recorded cases: `cli:out-unreachable-pg`, `cli:out-mysql-bad-password`, `cli:example-020-doc`, `cli:example-001-doc`
- Proposed binding reason: Recorded stdout holds Ping's errors: 'dial tcp 127.0.0.1:1: connect: connection refused', 'Error 1045 (28000): Access denied ...', DNS failure.

#### `error:datasource/datasource.go#AnalyzeWithExtDriver:return nil, fmt.Errorf("unsupported driver '%s'", scheme)`

- Family: error-path; Go site: `datasource/datasource.go:309`; group A
- What: unsupported driver '<scheme>' (no tbls-driver-<scheme> on PATH)
- Rust port: rust/datasource-rs/src/datasource.rs:436-451
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: `cli:doc-no-dsn`, `cli:trap-224-doc`, `cli:trap-233-lint`
- Proposed binding reason: Recorded stdout 'unsupported driver ''' (230 recorded cases end with it).

#### `error:output/gviz/gviz.go#Output:return errors.New("output ER diagram files already exists")`

- Family: error-path; Go site: `output/gviz/gviz.go:109`; group A
- What: 'output ER diagram files already exists'
- Rust port: rust/output-gviz-rs/src/lib.rs:201-202
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases)
- Recorded cases: `cli:doc-exists-no-force`
- Proposed binding reason: Recorded stdout holds the exact error.

#### `error:output/md/md.go#DiffSchemaAndDocs:return "", errors.WithStack(err)~6`

- Family: error-path; Go site: `output/md/md.go:426`; group A
- What: diff DSN DOC_PATH: ReadDir(docPath) fails
- Rust port: rust/output-md-rs/src/doc.rs:310 (read_dir_names)
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: `cli:diff-missing-docpath`
- Proposed binding reason: Recorded stdout 'open [CWD]/sample/no_such_dir: no such file or directory'.

### B. REQUIRES ADDITIONAL TESTS

#### `export:datasource/datasource.go#AnalyzeHTTPResource`

- Family: export; Go site: `datasource/datasource.go:187`; group B
- What: http(s):// JSON schema data source
- Rust port: NOT ported in the CLI: rust/datasource-rs/src/datasource.rs:189 returns Unsupported (crates/gohttp in progress, other agent)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back to Go until the HTTP datasource is wired (crates/gohttp)
- Proposed input `obl-http-ok`: `{"name": "obl-http-ok", "args": ["out", "http://localhost:8123/?query=SELECT%20%27%7B%22name%22%3A%22x%22%2C%22tables%22%3A%5B%7B%22name%22%3A%22a%22%2C%22type%22%3A%22TABLE%22%2C%22columns%22%3A%5B%7B%22name%22%3A%22id%22%2C%22type%22%3A%22int%22%2C%22nullable%22%3Afalse%7D%5D%7D%5D%7D%27%20FORMAT%20TSVRaw", "-t", "json"]}`
  - Checked: Go exit 0, stdout ends `}`; Rust front door: same stdout and exit, answered by the Go fallback

#### `export:datasource/datasource.go#AnalyzeJSONStringOrFile`

- Family: export; Go site: `datasource/datasource.go:276`; group B
- What: reads <docPath>/schema.json instead of the database (out, ls, coverage)
- Rust port: rust/datasource-rs/src/datasource.rs:366 + rust/cmd-rs/src/source.rs:11 (schema_from_json_or_dsn)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-out-schema-json-from-docpath`: `{"name": "obl-out-schema-json-from-docpath", "args": ["out", "-c", "testdata/mysql_testdb_tbls.yml", "-t", "json"]}`
  - Checked: Go exit 0, stdout ends `}`; Rust front door: same stdout and exit, answered natively
- Proposed input `obl-ls-schema-json-from-docpath`: `{"name": "obl-ls-schema-json-from-docpath", "args": ["ls", "-c", "testdata/mysql_testdb_tbls.yml"]}`
  - Checked: Go exit 0, stdout ends `users`; Rust front door: same stdout and exit, answered natively

#### `export:datasource/datasource.go#AnalyzeWithExtDriver`

- Family: export; Go site: `datasource/datasource.go:301`; group B
- What: external driver tbls-driver-<scheme> on PATH (approved extensibility, ADR-011 exception 2)
- Rust port: lookup ported: rust/datasource-rs/src/datasource.rs:436; running it is NOT wired: rust/cmd-rs/src/source.rs:85 declines Analysis::ExtDriver
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224) (tests/dsn.rs runs ext drivers)
- Recorded cases: none reach it
- Rust status: PORT GAP: cmd-rs declines Analysis::ExtDriver, so external drivers run only through the Go fallback; at lift this approved feature would be dropped
- Proposed input `obl-ext-driver-ok`: `{"name": "obl-ext-driver-ok", "args": ["out", "foodb://x", "-t", "json"], "env": {"PATH": "testdata/bin:/usr/bin:/bin"}}`
  - Checked: Go exit 0, stdout ends `}`; Rust front door: same stdout and exit, answered by the Go fallback

#### `export:drivers/mysql/mysql.go#HideAutoIcrrement`

- Family: export; Go site: `drivers/mysql/mysql.go:45`; group B
- What: ?hide_auto_increment DSN option
- Rust port: rust/datasource-rs/src/datasource.rs:241-248 (query removal) + rust/drivers-mysql-rs/src/mysql.rs:75 (Options.hide_auto_increment)
- Crate tests: drivers-mysql-rs tests (143 expected fixtures recorded from Go)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-mysql-hide-auto-increment`: `{"name": "obl-mysql-hide-auto-increment", "args": ["out", "my://root:mypass@localhost:33308/testdb?hide_auto_increment", "-t", "json"]}`
  - Checked: Go exit 0, stdout ends `}`; Rust front door: same stdout and exit, answered natively

#### `export:drivers/mysql/mysql.go#ShowAutoIcrrement`

- Family: export; Go site: `drivers/mysql/mysql.go:35`; group B
- What: ?show_auto_increment DSN option
- Rust port: rust/datasource-rs/src/datasource.rs:241-248 + rust/drivers-mysql-rs/src/mysql.rs:74 (Options.show_auto_increment)
- Crate tests: drivers-mysql-rs tests (143 expected fixtures recorded from Go)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-mysql-show-auto-increment`: `{"name": "obl-mysql-show-auto-increment", "args": ["out", "my://root:mypass@localhost:33308/testdb?show_auto_increment", "-t", "json"]}`
  - Checked: Go exit 0, stdout ends `}`; Rust front door: same stdout and exit, answered natively

#### `export:drivers/redshift/redshift.go#New`

- Family: export; Go site: `drivers/redshift/redshift.go:14`; group B
- What: Redshift driver (rs:// / redshift://)
- Rust port: rust/drivers-postgres-rs/src/postgres.rs:198 (new_redshift)
- Crate tests: drivers-postgres-rs tests (198 expected fixtures recorded from Go); tests/redshift_offline.rs (fake_redshift fixtures)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-redshift-on-postgres`: `{"name": "obl-redshift-on-postgres", "args": ["out", "rs://postgres:pgpass@localhost:55413/testdb?sslmode=disable", "-t", "json"]}`
  - Checked: Go exit 0, stdout ends `}`; Rust front door: same stdout and exit, answered natively
- Note: No Redshift server exists locally; the proposed case runs the Redshift driver against PostgreSQL 15 (Go succeeds), which exercises redshift.New and its queries, not a real Redshift. Real Redshift stays an ADR-006 question.

#### `export:output/output.go#ShowOnlyFirstParagraph`

- Family: export; Go site: `output/output.go:90`; group B
- What: format.showOnlyFirstParagraph
- Rust port: rust/output-rs/src/funcs.rs:55
- Crate tests: output-rs tests/differential.rs (4,086 cases), tests/funcs.rs (fixtures/funcs.json), tests/go_tests.rs (11), tests/recorded.rs (4)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-md-first-paragraph`: `{"name": "obl-md-first-paragraph", "args": ["out", "sq://testdata/testdb.sqlite3", "-c", "case/tbls.yml", "-t", "md"], "files": {"case/tbls.yml": "format:\n  showOnlyFirstParagraph: true\ncomments:\n  - table: users\n    tableComment: |-\n      First paragraph.\n\n      Second paragraph.\n"}}`
  - Checked: Go exit 0, stdout ends `> Generated by [tbls](https://github.com/k1LoW/tbls)`; Rust front door: same stdout and exit, answered natively
- Note: No testdata config enables showOnlyFirstParagraph, so no recorded case trims a comment.

#### `error:cmdutil/when.go#IsAllowedToExecute:return false, errors.WithStack(err)~2`

- Family: error-path; Go site: `cmdutil/when.go:50`; group B
- What: expr.Run (runtime) error of --when
- Rust port: rust/crates/tbls-expr/src/eval.rs:55 (run) via lib.rs:40
- Crate tests: crates/tbls-expr tests/corpus.rs (15,831 Go-checked --when expressions: 12,347 errors, 3,481 booleans); cmdutil-rs bridged unit cases (570, 211 IsAllowedToExecute; gate pass) (runtime faults, e.g. 'index out of range')
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-when-runtime-error`: `{"name": "obl-when-runtime-error", "args": ["out", "sq://testdata/testdb.sqlite3", "--when", "[1][5] == 1"]}`
  - Checked: Go exit 1, stdout ends ` | ...^`; Go stack (DEBUG=1): cmdutil/when.go:50 < cmd/out.go:58; Rust front door: same stdout and exit, answered natively
- Note: Every recorded --when error is a compile error; a Go probe (expr.Compile then expr.Run) confirmed '[1][5] == 1' compiles and fails in Run.

#### `error:config/naming.go#SelectNamingStrategy:return nil, fmt.Errorf("naming strategy does not exist. stra`

- Family: error-path; Go site: `config/naming.go:58`; group B
- What: unknown detectVirtualRelations.strategy
- Rust port: rust/config-rs/src/naming.rs:22-31
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests) (5 fixtures with this exact error)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-config-naming-strategy-invalid`: `{"name": "obl-config-naming-strategy-invalid", "args": ["out", "sq://testdata/testdb.sqlite3", "-c", "case/tbls.yml", "-t", "json"], "files": {"case/tbls.yml": "detectVirtualRelations:\n  enabled: true\n  strategy: nope\n"}}`
  - Checked: Go exit 1, stdout ends `naming strategy does not exist. strategy: nope`; Rust front door: same stdout and exit, answered natively

#### `error:datasource/aws.go#AnalyzeDynamodb:return s, err`

- Family: error-path; Go site: `datasource/aws.go:22`; group B
- What: url.Parse error of a dynamodb:// DSN
- Rust port: rust/datasource-rs/src/datasource.rs:516 (prepare_dynamodb)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-dynamo-url-parse-error`: `{"name": "obl-dynamo-url-parse-error", "args": ["out", "dynamodb://a b", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `parse "dynamodb://a b": invalid character " " in host name`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/aws.go#AnalyzeDynamodb:return s, err~2`

- Family: error-path; Go site: `datasource/aws.go:28`; group B
- What: os.Setenv of an aws_* query value fails
- Rust port: rust/datasource-rs/src/datasource.rs:516, check_setenv
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-dynamo-setenv-error`: `{"name": "obl-dynamo-setenv-error", "args": ["out", "dynamodb://ap-northeast-1?aws_x=a%00b", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `setenv: invalid argument`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/aws.go#AnalyzeDynamodb:return s, err~3`

- Family: error-path; Go site: `datasource/aws.go:35`; group B
- What: config.LoadDefaultConfig error (bad AWS profile)
- Rust port: rust/drivers-dynamo-rs/src/dynamo.rs:26 (analyze_dynamodb)
- Crate tests: drivers-dynamo-rs tests (31 expected fixtures recorded from Go)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-dynamo-loadconfig-error`: `{"name": "obl-dynamo-loadconfig-error", "args": ["out", "dynamodb://ap-northeast-1", "-t", "json"], "env": {"AWS_PROFILE": "tbls-no-such-profile", "AWS_CONFIG_FILE": "case/none", "AWS_SHARED_CREDENTIALS_FILE": "case/none"}}`
  - Checked: Go exit 1, stdout ends `failed to get shared config profile, tbls-no-such-profile`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/aws.go#AnalyzeDynamodb:return s, err~5`

- Family: error-path; Go site: `datasource/aws.go:53`; group B
- What: DynamoDB ListTables error during Analyze
- Rust port: rust/drivers-dynamo-rs/src/dynamo.rs:122 (analyze)
- Crate tests: drivers-dynamo-rs tests (31 expected fixtures recorded from Go)
- Recorded cases: none reach it
- Rust status: falls back: the SDK retry error text ('exceeded maximum number of attempts, 4') is not reproduced yet (production DynamoDB work, other agent)
- Proposed input `obl-dynamo-analyze-error`: `{"name": "obl-dynamo-analyze-error", "args": ["out", "dynamodb://ap-northeast-1", "-t", "json"], "env": {"AWS_ENDPOINT_URL": "http://127.0.0.1:1", "AWS_ACCESS_KEY_ID": "dummy", "AWS_SECRET_ACCESS_KEY": "dummy", "AWS_DEFAULT_REGION": "ap-northeast-1"}}`
  - Checked: Go exit 1, stdout ends `operation error DynamoDB: ListTables, exceeded maximum number of attempts, 4, https response error StatusCode: 0, RequestID: , request send failed, Post "http://127.0.0.1:1/": dial tcp 127.0.0.1:1: connect: connection...`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/azuresql.go#AnalyzeAzureSQL:return nil, err`

- Family: error-path; Go site: `datasource/azuresql.go:73`; group B
- What: prepareAzureSQLURL error (no database name, key collisions, dsn.tls)
- Rust port: rust/datasource-rs/src/datasource.rs:799 (prepare_azuresql_url)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-azuresql-no-dbname`: `{"name": "obl-azuresql-no-dbname", "args": ["out", "azuresql://host", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `no database name in azuresql connection string`; Go stack (DEBUG=1): datasource/azuresql.go:69 < datasource/azuresql.go:73 < datasource/datasource.go:86 < cmd/cmd.go:22; Rust front door: same stdout and exit, answered natively

#### `error:datasource/databricks.go#AnalyzeDatabricks:return nil, err`

- Family: error-path; Go site: `datasource/databricks.go:40`; group B
- What: url.Parse error of a databricks:// DSN
- Rust port: rust/datasource-rs/src/datasource.rs:599 (prepare_databricks)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-databricks-url-parse-error`: `{"name": "obl-databricks-url-parse-error", "args": ["out", "databricks://a b/x", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `parse "databricks://a b/x": invalid character " " in host name`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/databricks.go#AnalyzeDatabricks:return nil, errors.New("no catalog name in the connection st`

- Family: error-path; Go site: `datasource/databricks.go:45`; group B
- What: no catalog in the DSN
- Rust port: rust/datasource-rs/src/datasource.rs:599-604
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-databricks-no-catalog`: `{"name": "obl-databricks-no-catalog", "args": ["out", "databricks://host/sql/1.0/warehouses/x?token=t", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `no catalog name in the connection string`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/databricks.go#AnalyzeDatabricks:return nil, err~2`

- Family: error-path; Go site: `datasource/databricks.go:54`; group B
- What: token / OAuth credential validation
- Rust port: rust/datasource-rs/src/datasource.rs:578 (validate_databricks_auth)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-databricks-auth-missing`: `{"name": "obl-databricks-auth-missing", "args": ["out", "databricks://host/sql/1.0/warehouses/x?catalog=c", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `authentication required: provide either 'token' for PAT authentication or both 'client_id' and 'client_secret' for OAuth authentication`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/databricks.go#AnalyzeDatabricks:return nil, fmt.Errorf("failed to create Databricks workspac`

- Family: error-path; Go site: `datasource/databricks.go:77`; group B
- What: databricks.NewWorkspaceClient error (config profile resolution)
- Rust port: in progress (drivers-databricks-rs)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines databricks (drivers-databricks-rs in progress)
- Proposed input `obl-databricks-workspace-client-error`: `{"name": "obl-databricks-workspace-client-error", "args": ["out", "databricks://127.0.0.1/sql/1.0/warehouses/x?catalog=c&token=t", "-t", "json"], "env": {"DATABRICKS_CONFIG_PROFILE": "nope", "DATABRICKS_CONFIG_FILE": "case/dbx.cfg"}, "files": {"case/dbx.cfg": "[x]\nhost=1\n"}}`
  - Checked: Go exit 1, stdout ends `failed to create Databricks workspace client: resolve: case/dbx.cfg has no nope profile configured. Config: host=https://127.0.0.1, token=***, profile=nope, config_file=case/dbx.cfg. Env: DATABRICKS_CONFIG_PROFILE, DA...`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/datasource.go#Analyze:return nil, err~2`

- Family: error-path; Go site: `datasource/datasource.go:104`; group B
- What: applyTLSConfig error
- Rust port: rust/datasource-rs/src/datasource.rs apply_tls_config / apply_postgres_tls
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224); drivers-postgres-rs tests/tls_offline.rs
- Recorded cases: none reach it
- Rust status: PORT GAP: rust/cmd-rs/src/source.rs:26 declines any config with dsn.tls or dsn.headers before datasource-rs runs, although datasource-rs ports these checks
- Proposed input `obl-dsn-tls-conflicts-sslmode`: `{"name": "obl-dsn-tls-conflicts-sslmode", "args": ["out", "-c", "case/tbls.yml", "-t", "json"], "files": {"case/tbls.yml": "dsn:\n  url: pg://postgres:pgpass@localhost:55413/testdb?sslmode=disable\n  tls:\n    verify: identity\n"}}`
  - Checked: Go exit 1, stdout ends `dsn.tls conflicts with sslmode=disable`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/datasource.go#Analyze:return nil, err~4`

- Family: error-path; Go site: `datasource/datasource.go:181`; group B
- What: driver.Analyze error after a successful Ping
- Rust port: driver analyze functions, e.g. rust/drivers-clickhouse-rs/src/clickhouse.rs:147
- Crate tests: drivers-clickhouse-rs tests (59 expected fixtures recorded from Go)
- Recorded cases: none reach it
- Rust status: falls back: drivers-clickhouse-rs declines the server exception (code 161) / unknown URL settings
- Proposed input `obl-analyze-clickhouse-driver-error`: `{"name": "obl-analyze-clickhouse-driver-error", "args": ["out", "clickhouse://default@localhost:9000/testdb?max_columns_to_read=1", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `code: 161, message: Limit for number of columns to read exceeded. Requested: 12, maximum: 1`; Go stack (DEBUG=1): drivers/clickhouse/clickhouse.go:63 < datasource/datasource.go:179 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback
- Note: Not found natively: sqlite 'file is not a database' and unknown databases fail at Ping (141) in Go, not here.

#### `error:datasource/datasource.go#Analyze:return nil, fmt.Errorf("dsn.tls is not supported for this da`

- Family: error-path; Go site: `datasource/datasource.go:58`; group B
- What: dsn.tls on a datasource without TLS support
- Rust port: rust/datasource-rs/src/datasource.rs:177-186
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: PORT GAP: rust/cmd-rs/src/source.rs:26 declines any config with dsn.tls or dsn.headers before datasource-rs runs, although datasource-rs ports these checks
- Proposed input `obl-dsn-tls-unsupported-datasource`: `{"name": "obl-dsn-tls-unsupported-datasource", "args": ["out", "-c", "case/tbls.yml", "-t", "json"], "files": {"case/tbls.yml": "dsn:\n  url: sq://testdata/testdb.sqlite3\n  tls:\n    verify: identity\n"}}`
  - Checked: Go exit 1, stdout ends `dsn.tls is not supported for this datasource`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/datasource.go#Analyze:return nil, fmt.Errorf("dsn.tls: at least one of ca, cert, k`

- Family: error-path; Go site: `datasource/datasource.go:55`; group B
- What: dsn.tls present but empty
- Rust port: rust/datasource-rs/src/datasource.rs:172-176
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: PORT GAP: rust/cmd-rs/src/source.rs:26 declines any config with dsn.tls or dsn.headers before datasource-rs runs, although datasource-rs ports these checks
- Proposed input `obl-dsn-tls-empty`: `{"name": "obl-dsn-tls-empty", "args": ["out", "-c", "case/tbls.yml", "-t", "json"], "files": {"case/tbls.yml": "dsn:\n  url: sq://testdata/testdb.sqlite3\n  tls: {}\n"}}`
  - Checked: Go exit 1, stdout ends `dsn.tls: at least one of ca, cert, key, verify must be set (check that env vars referenced under dsn.tls are set)`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/datasource.go#Analyze:return s, fmt.Errorf("invalid DSN: parse %s -> %#v", urlstr,`

- Family: error-path; Go site: `datasource/datasource.go:99`; group B
- What: 'invalid DSN: parse %s -> %#v' (dburl Short() without a path)
- Rust port: rust/datasource-rs/src/datasource.rs:225-229 (with a %#v port of dburl.URL)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-dsn-invalid-short`: `{"name": "obl-dsn-invalid-short", "args": ["out", "pg://localhost", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `invalid DSN: parse pg://localhost -> &dburl.URL{URL:url.URL{Scheme:"pg", Opaque:"", User:(*url.Userinfo)(nil), Host:"localhost", Path:"", Fragment:"", RawQuery:"", RawPath:"", RawFragment:"", ForceQuery:false, OmitHos...`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, fmt.Errorf("invalid dsn: %s", dsn.URL)`

- Family: error-path; Go site: `datasource/datasource.go:222`; group B
- What: github:// DSN without owner/repo/path
- Rust port: rust/datasource-rs/src/datasource.rs:192 (Unsupported before the check)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: github:// is Unsupported in datasource-rs:192 (no port yet)
- Proposed input `obl-github-invalid-dsn`: `{"name": "obl-github-invalid-dsn", "args": ["out", "github://owner/repo", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `invalid dsn: github://owner/repo`; Go stack (DEBUG=1): datasource/datasource.go:218 < datasource/datasource.go:222 < datasource/datasource.go:65 < cmd/cmd.go:22; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/datasource.go#AnalyzeHTTPResource:return nil, err`

- Family: error-path; Go site: `datasource/datasource.go:194`; group B
- What: http.NewRequest error
- Rust port: rust/datasource-rs/src/datasource.rs:189 (Unsupported)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: http(s):// is Unsupported in datasource-rs:189 until crates/gohttp (other agent) is wired
- Proposed input `obl-http-newrequest-error`: `{"name": "obl-http-newrequest-error", "args": ["out", "http://a b/x", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `parse "http://a b/x": invalid character " " in host name`; Go stack (DEBUG=1): datasource/datasource.go:189 < datasource/datasource.go:194 < datasource/datasource.go:62 < cmd/cmd.go:22; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/datasource.go#AnalyzeHTTPResource:return nil, err~2`

- Family: error-path; Go site: `datasource/datasource.go:202`; group B
- What: HTTP client error
- Rust port: rust/datasource-rs/src/datasource.rs:189 (Unsupported)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: http(s):// is Unsupported in datasource-rs:189 until crates/gohttp (other agent) is wired
- Proposed input `obl-http-do-error`: `{"name": "obl-http-do-error", "args": ["out", "http://127.0.0.1:1/schema.json", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `Get "http://127.0.0.1:1/schema.json": dial tcp 127.0.0.1:1: connect: connection refused`; Go stack (DEBUG=1): datasource/datasource.go:189 < datasource/datasource.go:202 < datasource/datasource.go:62 < cmd/cmd.go:22; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/datasource.go#AnalyzeHTTPResource:return nil, err~3`

- Family: error-path; Go site: `datasource/datasource.go:207`; group B
- What: HTTP body is not JSON
- Rust port: rust/datasource-rs/src/datasource.rs:189 (Unsupported)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: http(s):// is Unsupported in datasource-rs:189 until crates/gohttp (other agent) is wired
- Proposed input `obl-http-decode-error`: `{"name": "obl-http-decode-error", "args": ["out", "http://localhost:8123/", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `invalid character 'O' looking for beginning of value`; Go stack (DEBUG=1): datasource/datasource.go:189 < datasource/datasource.go:207 < datasource/datasource.go:62 < cmd/cmd.go:22; Rust front door: same stdout and exit, answered by the Go fallback
- Note: Uses ClickHouse's HTTP port 8123 from compose as a local HTTP server.

#### `error:datasource/datasource.go#AnalyzeHTTPResource:return nil, err~4`

- Family: error-path; Go site: `datasource/datasource.go:210`; group B
- What: HTTP JSON fails Repair
- Rust port: rust/datasource-rs/src/datasource.rs:189 (Unsupported)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: http(s):// is Unsupported in datasource-rs:189 until crates/gohttp (other agent) is wired
- Proposed input `obl-http-repair-error`: `{"name": "obl-http-repair-error", "args": ["out", "http://localhost:8123/?query=SELECT%20%27%7B%22name%22%3A%22x%22%2C%22tables%22%3A%5B%7B%22name%22%3A%22a%22%2C%22type%22%3A%22TABLE%22%2C%22columns%22%3A%5B%7B%22name%22%3A%22id%22%2C%22type%22%3A%22int%22%2C%22nullable%22%3Afalse%7D%5D%7D%5D%2C%22relations%22%3A%5B%7B%22table%22%3A%22zzz%22%2C%22columns%22%3A%5B%22id%22%5D%2C%22parent_table%22%3A%22a%22%2C%22parent_columns%22%3A%5B%22id%22%5D%2C%22def%22%3A%22x%22%7D%5D%7D%27%20FORMAT%20TSVRaw", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `failed to repair relation: not found table 'zzz'`; Go stack (DEBUG=1): schema/schema.go:251 < schema/schema.go:258 < schema/schema.go:494 < schema/schema.go:401; Rust front door: same stdout and exit, answered by the Go fallback
- Note: ClickHouse HTTP returns the JSON literal of the query (SELECT '...' FORMAT TSVRaw).

#### `error:datasource/datasource.go#AnalyzeJSON:return nil, err`

- Family: error-path; Go site: `datasource/datasource.go:258`; group B
- What: json:// file cannot be opened
- Rust port: rust/datasource-rs/src/datasource.rs:333 (read_go_file), :354
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-json-open-error`: `{"name": "obl-json-open-error", "args": ["out", "json://case/nope.json", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `open case/nope.json: no such file or directory`; Go stack (DEBUG=1): datasource/datasource.go:252 < datasource/datasource.go:258 < datasource/datasource.go:68 < cmd/cmd.go:22; Rust front door: same stdout and exit, answered natively

#### `error:datasource/datasource.go#AnalyzeJSON:return nil, err~2`

- Family: error-path; Go site: `datasource/datasource.go:262`; group B
- What: json:// file does not decode
- Rust port: rust/datasource-rs/src/datasource.rs:354 + rust/schema-rs/src/json/decode.rs
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-json-decode-error`: `{"name": "obl-json-decode-error", "args": ["out", "json://case/s.json", "-t", "json"], "files": {"case/s.json": "{"}}`
  - Checked: Go exit 1, stdout ends `unexpected EOF`; Go stack (DEBUG=1): datasource/datasource.go:252 < datasource/datasource.go:262 < datasource/datasource.go:68 < cmd/cmd.go:22; Rust front door: same stdout and exit, answered natively
- Note: (only some encoding/json errors are ported natively: syntax errors such as "invalid character ..." and type errors "json: cannot unmarshal ..." fall back; the proposed input uses "unexpected EOF", answered natively)

#### `error:datasource/datasource.go#AnalyzeJSON:return nil, err~3`

- Family: error-path; Go site: `datasource/datasource.go:265`; group B
- What: json:// schema fails Repair
- Rust port: rust/datasource-rs/src/datasource.rs:354 + rust/schema-rs/src/json/mod.rs:56 (load_json -> repair)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-json-repair-error`: `{"name": "obl-json-repair-error", "args": ["out", "json://case/s.json", "-t", "json"], "files": {"case/s.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}], \"relations\": [{\"table\": \"zzz\", \"columns\": [\"id\"], \"parent_table\": \"a\", \"parent_columns\": [\"id\"], \"def\": \"x\"}]}"}}`
  - Checked: Go exit 1, stdout ends `failed to repair relation: not found table 'zzz'`; Go stack (DEBUG=1): schema/schema.go:251 < schema/schema.go:258 < schema/schema.go:494 < schema/schema.go:401; Rust front door: same stdout and exit, answered natively

#### `error:datasource/datasource.go#AnalyzeJSONStringOrFile:return nil, err~2`

- Family: error-path; Go site: `datasource/datasource.go:292`; group B
- What: <docPath>/schema.json does not decode
- Rust port: rust/datasource-rs/src/datasource.rs:366 + rust/cmd-rs/src/source.rs:11
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-schemafile-decode-error`: `{"name": "obl-schemafile-decode-error", "args": ["out", "-t", "json"], "env": {"TBLS_DOC_PATH": "case/doc"}, "files": {"case/doc/schema.json": "{"}}`
  - Checked: Go exit 1, stdout ends `unexpected EOF`; Go stack (DEBUG=1): datasource/datasource.go:278 < datasource/datasource.go:292 < cmd/cmd.go:13 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively
- Note: (only some encoding/json errors are ported natively: syntax errors such as "invalid character ..." and type errors "json: cannot unmarshal ..." fall back; the proposed input uses "unexpected EOF", answered natively)

#### `error:datasource/datasource.go#AnalyzeJSONStringOrFile:return nil, err~3`

- Family: error-path; Go site: `datasource/datasource.go:295`; group B
- What: <docPath>/schema.json fails Repair
- Rust port: rust/datasource-rs/src/datasource.rs:366
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-schemafile-repair-error`: `{"name": "obl-schemafile-repair-error", "args": ["out", "-t", "json"], "env": {"TBLS_DOC_PATH": "case/doc"}, "files": {"case/doc/schema.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}], \"relations\": [{\"table\": \"zzz\", \"columns\": [\"id\"], \"parent_table\": \"a\", \"parent_columns\": [\"id\"], \"def\": \"x\"}]}"}}`
  - Checked: Go exit 1, stdout ends `failed to repair relation: not found table 'zzz'`; Go stack (DEBUG=1): schema/schema.go:251 < schema/schema.go:258 < schema/schema.go:494 < schema/schema.go:401; Rust front door: same stdout and exit, answered natively

#### `error:datasource/datasource.go#AnalyzeWithExtDriver:return nil, err`

- Family: error-path; Go site: `datasource/datasource.go:304`; group B
- What: url.Parse error before the external-driver lookup
- Rust port: rust/datasource-rs/src/datasource.rs:436-437
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-ext-url-parse-error`: `{"name": "obl-ext-url-parse-error", "args": ["out", "foo://a b/c", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `parse "foo://a b/c": invalid character " " in host name`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/datasource.go#AnalyzeWithExtDriver:return nil, err~2`

- Family: error-path; Go site: `datasource/datasource.go:319`; group B
- What: external driver exits non-zero
- Rust port: rust/datasource-rs/src/datasource.rs go_exit_status_message (ported); running is not wired
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224) (tests/dsn.rs runs drivers)
- Recorded cases: none reach it
- Rust status: PORT GAP: rust/cmd-rs/src/source.rs:85 declines Analysis::ExtDriver (external drivers run only through the Go fallback)
- Proposed input `obl-ext-driver-run-error`: `{"name": "obl-ext-driver-run-error", "args": ["out", "foodb://x", "-t", "json"], "env": {"PATH": "testdata/bin:/usr/bin:/bin"}, "remove": ["testdata/test_schema.json"]}`
  - Checked: Go exit 1, stdout ends `exit status 1`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/datasource.go#AnalyzeWithExtDriver:return nil, err~3`

- Family: error-path; Go site: `datasource/datasource.go:324`; group B
- What: external driver output is not JSON
- Rust port: rust/datasource-rs/src/datasource.rs:382 (decode_ext_driver_output)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: PORT GAP: rust/cmd-rs/src/source.rs:85 declines Analysis::ExtDriver (external drivers run only through the Go fallback)
- Proposed input `obl-ext-driver-decode-error`: `{"name": "obl-ext-driver-decode-error", "args": ["out", "foodb://x", "-t", "json"], "env": {"PATH": "testdata/bin:/usr/bin:/bin"}, "files": {"testdata/test_schema.json": "{"}}`
  - Checked: Go exit 1, stdout ends `unexpected EOF`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback
- Note: The input overwrites testdata/test_schema.json inside the case's fresh copy (never the repository), because the only driver fixture (testdata/bin/tbls-driver-foodb) cats that file. RULES.md forbids creating files under testdata/ in the repository; confirm a per-case override is acceptable.

#### `error:datasource/datasource.go#AnalyzeWithExtDriver:return nil, err~4`

- Family: error-path; Go site: `datasource/datasource.go:327`; group B
- What: external driver JSON fails Repair
- Rust port: rust/datasource-rs/src/datasource.rs:382
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: PORT GAP: rust/cmd-rs/src/source.rs:85 declines Analysis::ExtDriver (external drivers run only through the Go fallback)
- Proposed input `obl-ext-driver-repair-error`: `{"name": "obl-ext-driver-repair-error", "args": ["out", "foodb://x", "-t", "json"], "env": {"PATH": "testdata/bin:/usr/bin:/bin"}, "files": {"testdata/test_schema.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}], \"relations\": [{\"table\": \"zzz\", \"columns\": [\"id\"], \"parent_table\": \"a\", \"parent_columns\": [\"id\"], \"def\": \"x\"}]}"}}`
  - Checked: Go exit 1, stdout ends `failed to repair relation: not found table 'zzz'`; Go stack (DEBUG=1): schema/schema.go:251 < schema/schema.go:258 < schema/schema.go:494 < schema/schema.go:401; Rust front door: same stdout and exit, answered by the Go fallback
- Note: Same per-case testdata/test_schema.json override as :324.

#### `error:datasource/gcp.go#AnalyzeBigquery:return s, err`

- Family: error-path; Go site: `datasource/gcp.go:31`; group B
- What: AnalyzeBigquery: NewBigqueryClient error
- Rust port: rust/datasource-rs/src/datasource.rs:477
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines bq/spanner (drivers-bq-rs, drivers-spanner-rs, crates/gcpauth in progress) (the url.Parse variant is answered natively)
- Proposed input `obl-bq-newclient-error`: `{"name": "obl-bq-newclient-error", "args": ["out", "bq://p/d?creds=case/none.json", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `bigquery: constructing client: open case/none.json: no such file or directory`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback
- Proposed input `obl-bq-url-parse-error`: `{"name": "obl-bq-url-parse-error", "args": ["out", "bq://a b/d", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `parse "bq://a b/d": invalid character " " in host name`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/gcp.go#AnalyzeSpanner:return s, err`

- Family: error-path; Go site: `datasource/gcp.go:103`; group B
- What: AnalyzeSpanner: NewSpannerClient error
- Rust port: rust/datasource-rs/src/datasource.rs:495
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines bq/spanner (drivers-bq-rs, drivers-spanner-rs, crates/gcpauth in progress) (the url.Parse variant is answered natively)
- Proposed input `obl-spanner-newclient-error`: `{"name": "obl-spanner-newclient-error", "args": ["out", "spanner://p/i/d?creds=case/none.json", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `open case/none.json: no such file or directory`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback
- Proposed input `obl-spanner-url-parse-error`: `{"name": "obl-spanner-url-parse-error", "args": ["out", "spanner://a b/i/d", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `parse "spanner://a b/i/d": invalid character " " in host name`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/gcp.go#NewBigqueryClient:return nil, "", "", err`

- Family: error-path; Go site: `datasource/gcp.go:51`; group B
- What: url.Parse error of a bq:// DSN
- Rust port: rust/datasource-rs/src/datasource.rs:477-478
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-bq-url-parse-error`: `{"name": "obl-bq-url-parse-error", "args": ["out", "bq://a b/d", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `parse "bq://a b/d": invalid character " " in host name`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/gcp.go#NewBigqueryClient:return nil, "", "", err~2`

- Family: error-path; Go site: `datasource/gcp.go:63`; group B
- What: setEnvGoogleApplicationCredentials fails
- Rust port: rust/datasource-rs/src/datasource.rs:463 (google_credentials_env)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-bq-setenv-error`: `{"name": "obl-bq-setenv-error", "args": ["out", "bq://p/d?creds=a%00b", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `setenv: invalid argument`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/gcp.go#NewBigqueryClient:return nil, "", "", err~3`

- Family: error-path; Go site: `datasource/gcp.go:71`; group B
- What: GOOGLE_APPLICATION_CREDENTIALS_JSON does not parse
- Rust port: crates/gcpauth (in progress)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines bq/spanner (drivers-bq-rs, drivers-spanner-rs, crates/gcpauth in progress)
- Proposed input `obl-bq-creds-json-error`: `{"name": "obl-bq-creds-json-error", "args": ["out", "bq://p/d", "-t", "json"], "env": {"GOOGLE_APPLICATION_CREDENTIALS_JSON": "not json"}}`
  - Checked: Go exit 1, stdout ends `invalid character 'o' in literal null (expecting 'u')`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/gcp.go#NewBigqueryClient:return nil, "", "", err~4`

- Family: error-path; Go site: `datasource/gcp.go:81`; group B
- What: GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME does not parse
- Rust port: crates/gcpauth (in progress)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines bq/spanner (drivers-bq-rs, drivers-spanner-rs, crates/gcpauth in progress)
- Proposed input `obl-bq-impersonate-lifetime-error`: `{"name": "obl-bq-impersonate-lifetime-error", "args": ["out", "bq://p/d", "-t", "json"], "env": {"GOOGLE_IMPERSONATE_SERVICE_ACCOUNT": "sa@p.iam.gserviceaccount.com", "GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME": "xsec"}}`
  - Checked: Go exit 1, stdout ends `strconv.ParseFloat: parsing "": invalid syntax`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/gcp.go#NewBigqueryClient:return nil, "", "", err~5`

- Family: error-path; Go site: `datasource/gcp.go:85`; group B
- What: impersonation token source error
- Rust port: crates/gcpauth (in progress)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines bq/spanner (drivers-bq-rs, drivers-spanner-rs, crates/gcpauth in progress)
- Proposed input `obl-bq-impersonate-tokensource-error`: `{"name": "obl-bq-impersonate-tokensource-error", "args": ["out", "bq://p/d?creds=case/none.json", "-t", "json"], "env": {"GOOGLE_IMPERSONATE_SERVICE_ACCOUNT": "sa@p.iam.gserviceaccount.com"}}`
  - Checked: Go exit 1, stdout ends `google: error getting credentials using GOOGLE_APPLICATION_CREDENTIALS environment variable: open case/none.json: no such file or directory`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/gcp.go#NewBigqueryClient:return nil, "", "", err~6`

- Family: error-path; Go site: `datasource/gcp.go:92`; group B
- What: bigquery.NewClient error (credentials)
- Rust port: crates/gcpauth (in progress)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines bq/spanner (drivers-bq-rs, drivers-spanner-rs, crates/gcpauth in progress)
- Proposed input `obl-bq-newclient-error`: `{"name": "obl-bq-newclient-error", "args": ["out", "bq://p/d?creds=case/none.json", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `bigquery: constructing client: open case/none.json: no such file or directory`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/gcp.go#NewSpannerClient:return nil, "", err`

- Family: error-path; Go site: `datasource/gcp.go:123`; group B
- What: url.Parse error of a spanner:// DSN
- Rust port: rust/datasource-rs/src/datasource.rs:495-496
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-spanner-url-parse-error`: `{"name": "obl-spanner-url-parse-error", "args": ["out", "spanner://a b/i/d", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `parse "spanner://a b/i/d": invalid character " " in host name`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/gcp.go#NewSpannerClient:return nil, "", err~2`

- Family: error-path; Go site: `datasource/gcp.go:137`; group B
- What: setEnvGoogleApplicationCredentials fails
- Rust port: rust/datasource-rs/src/datasource.rs:463
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-spanner-setenv-error`: `{"name": "obl-spanner-setenv-error", "args": ["out", "spanner://p/i/d?creds=a%00b", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `setenv: invalid argument`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/gcp.go#NewSpannerClient:return nil, "", err~3`

- Family: error-path; Go site: `datasource/gcp.go:145`; group B
- What: GOOGLE_APPLICATION_CREDENTIALS_JSON does not parse
- Rust port: crates/gcpauth (in progress)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines bq/spanner (drivers-bq-rs, drivers-spanner-rs, crates/gcpauth in progress)
- Proposed input `obl-spanner-creds-json-error`: `{"name": "obl-spanner-creds-json-error", "args": ["out", "spanner://p/i/d", "-t", "json"], "env": {"GOOGLE_APPLICATION_CREDENTIALS_JSON": "not json"}}`
  - Checked: Go exit 1, stdout ends `invalid character 'o' in literal null (expecting 'u')`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/gcp.go#NewSpannerClient:return nil, "", err~4`

- Family: error-path; Go site: `datasource/gcp.go:155`; group B
- What: impersonation lifetime does not parse
- Rust port: crates/gcpauth (in progress)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines bq/spanner (drivers-bq-rs, drivers-spanner-rs, crates/gcpauth in progress)
- Proposed input `obl-spanner-impersonate-lifetime-error`: `{"name": "obl-spanner-impersonate-lifetime-error", "args": ["out", "spanner://p/i/d", "-t", "json"], "env": {"GOOGLE_IMPERSONATE_SERVICE_ACCOUNT": "sa@p.iam.gserviceaccount.com", "GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME": "xsec"}}`
  - Checked: Go exit 1, stdout ends `strconv.ParseFloat: parsing "": invalid syntax`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/gcp.go#NewSpannerClient:return nil, "", err~5`

- Family: error-path; Go site: `datasource/gcp.go:159`; group B
- What: impersonation token source error
- Rust port: crates/gcpauth (in progress)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines bq/spanner (drivers-bq-rs, drivers-spanner-rs, crates/gcpauth in progress)
- Proposed input `obl-spanner-impersonate-tokensource-error`: `{"name": "obl-spanner-impersonate-tokensource-error", "args": ["out", "spanner://p/i/d?creds=case/none.json", "-t", "json"], "env": {"GOOGLE_IMPERSONATE_SERVICE_ACCOUNT": "sa@p.iam.gserviceaccount.com"}}`
  - Checked: Go exit 1, stdout ends `google: error getting credentials using GOOGLE_APPLICATION_CREDENTIALS environment variable: open case/none.json: no such file or directory`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/gcp.go#NewSpannerClient:return nil, "", err~6`

- Family: error-path; Go site: `datasource/gcp.go:166`; group B
- What: cloudspanner.NewClient error (credentials)
- Rust port: crates/gcpauth (in progress)
- Crate tests: no crate test exercises this path
- Recorded cases: none reach it
- Rust status: falls back: cmd-rs declines bq/spanner (drivers-bq-rs, drivers-spanner-rs, crates/gcpauth in progress)
- Proposed input `obl-spanner-newclient-error`: `{"name": "obl-spanner-newclient-error", "args": ["out", "spanner://p/i/d?creds=case/none.json", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `open case/none.json: no such file or directory`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/mongo.go#AnalyzeMongodb:return nil, errors.New("no database name in the connection s`

- Family: error-path; Go site: `datasource/mongo.go:32`; group B
- What: no database name in the DSN
- Rust port: rust/datasource-rs/src/datasource.rs:566-569
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-mongo-no-dbname`: `{"name": "obl-mongo-no-dbname", "args": ["out", "mongodb://localhost:27017", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `no database name in the connection string`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/mongo.go#AnalyzeMongodb:return s, err`

- Family: error-path; Go site: `datasource/mongo.go:27`; group B
- What: url.Parse error of a mongodb:// DSN
- Rust port: rust/datasource-rs/src/datasource.rs:563
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-mongo-url-parse-error`: `{"name": "obl-mongo-url-parse-error", "args": ["out", "mongodb://a b/x", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `parse "mongodb://a b/x": invalid character " " in host name`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/mongo.go#AnalyzeMongodb:return s, err~2`

- Family: error-path; Go site: `datasource/mongo.go:39`; group B
- What: mongo.Connect error (URI option validation)
- Rust port: rust/drivers-mongodb-rs/src/mongodb.rs:28
- Crate tests: drivers-mongodb-rs tests (93 expected fixtures recorded from Go)
- Recorded cases: none reach it
- Rust status: falls back: mongo-go-driver URI option validation ('error parsing uri: invalid value for ...') is not reproduced (MongoDB TLS/SRV work, other agent)
- Proposed input `obl-mongo-connect-error`: `{"name": "obl-mongo-connect-error", "args": ["out", "mongodb://localhost:27017/test?connectTimeoutMS=abc", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `error parsing uri: invalid value for "connectTimeoutMS": "abc"`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:datasource/mongo.go#AnalyzeMongodb:return s, err~3`

- Family: error-path; Go site: `datasource/mongo.go:44`; group B
- What: Ping error (authentication failure)
- Rust port: rust/drivers-mongodb-rs/src/mongodb.rs:28 (SCRAM)
- Crate tests: drivers-mongodb-rs tests (93 expected fixtures recorded from Go)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-mongo-ping-error`: `{"name": "obl-mongo-ping-error", "args": ["out", "mongodb://mongoadmin:wrong@localhost:27017/test?authSource=admin", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `connection() error occurred during connection handshake: auth error: unable to authenticate using mechanism "SCRAM-SHA-256": (AuthenticationFailed) Authentication failed.`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:datasource/mongo.go#AnalyzeMongodb:return s, err~5`

- Family: error-path; Go site: `datasource/mongo.go:67`; group B
- What: Analyze error (listCollections unauthorized)
- Rust port: rust/drivers-mongodb-rs/src/mongodb.rs:79 (analyze)
- Crate tests: drivers-mongodb-rs tests (93 expected fixtures recorded from Go)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-mongo-analyze-error`: `{"name": "obl-mongo-analyze-error", "args": ["out", "mongodb://localhost:27017/tbls_no_such_db", "-t", "json"]}`
  - Checked: Go exit 1, stdout ends `(Unauthorized) command listCollections requires authentication`; Go stack (DEBUG=1): datasource/datasource.go:49 < datasource/datasource.go:184 < cmd/cmd.go:22 < cmd/out.go:79; Rust front door: same stdout and exit, answered natively

#### `error:output/gviz/gviz.go#Output:return errors.WithStack(err)~2`

- Family: error-path; Go site: `output/gviz/gviz.go:114`; group B
- What: MkdirAll(docPath) fails
- Rust port: rust/output-gviz-rs/src/lib.rs:204
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases) (docpath_is_file, parent_is_file)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-doc-er-mkdir-error`: `{"name": "obl-doc-er-mkdir-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "sample/sqlite/README.md"]}`
  - Checked: Go exit 1, stdout ends `mkdir [CWD]/sample/sqlite/README.md: not a directory`; Go stack (DEBUG=1): output/gviz/gviz.go:114 < cmd/doc.go:96; Rust front door: same stdout and exit, answered natively

#### `error:output/gviz/gviz.go#Output:return errors.WithStack(err)~3`

- Family: error-path; Go site: `output/gviz/gviz.go:122`; group B
- What: schema.<fmt> cannot be created
- Rust port: rust/output-gviz-rs/src/lib.rs:211
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-doc-er-schema-open-error`: `{"name": "obl-doc-er-schema-open-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "-f"], "files": {"case/doc/schema.svg/keep": ""}}`
  - Checked: Go exit 1, stdout ends `open [CWD]/case/doc/schema.svg: is a directory`; Go stack (DEBUG=1): output/gviz/gviz.go:122 < cmd/doc.go:96; Rust front door: same stdout and exit, answered natively

#### `error:output/gviz/gviz.go#Output:return errors.WithStack(err)~4`

- Family: error-path; Go site: `output/gviz/gviz.go:126`; group B
- What: schema image rendering fails
- Rust port: rust/output-gviz-rs/src/lib.rs:183-195
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases) (font_not_found, font_bad_ttf)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-doc-er-font-error`: `{"name": "obl-doc-er-font-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "-c", "case/tbls.yml", "-t", "png"], "files": {"case/tbls.yml": "er:\n  font: case/no-such-font.ttf\n"}}`
  - Checked: Go exit 1, stdout ends `could not find font: case/no-such-font.ttf`; Go stack (DEBUG=1): output/gviz/gviz.go:172 < output/gviz/gviz.go:72 < output/gviz/gviz.go:44 < output/gviz/gviz.go:125; Rust front door: same stdout and exit, answered natively
- Note: A user dot template variant also reaches it but falls back (templates gap).

#### `error:output/gviz/gviz.go#Output:return errors.WithStack(err)~5`

- Family: error-path; Go site: `output/gviz/gviz.go:136`; group B
- What: <table>.<fmt> cannot be created
- Rust port: rust/output-gviz-rs/src/lib.rs:211
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases) (image_is_dir)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-doc-er-table-open-error`: `{"name": "obl-doc-er-table-open-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "-f"], "files": {"case/doc/users.svg/keep": ""}}`
  - Checked: Go exit 1, stdout ends `open [CWD]/case/doc/users.svg: is a directory`; Go stack (DEBUG=1): output/gviz/gviz.go:136 < cmd/doc.go:96; Rust front door: same stdout and exit, written files differ (ER images only: graphviz-pure, ADR-009/013), answered natively

#### `error:output/gviz/gviz.go#Output:return errors.WithStack(err)~6`

- Family: error-path; Go site: `output/gviz/gviz.go:139`; group B
- What: table image rendering fails
- Rust port: rust/output-gviz-rs/src/lib.rs:183-195
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-doc-er-table-render-error`: `{"name": "obl-doc-er-table-render-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "templates:\n  dot:\n    table: case/missing.tmpl\n"}}`
  - Checked: Go exit 1, stdout ends `open case/missing.tmpl: no such file or directory`; Go stack (DEBUG=1): output/dot/dot.go:154 < output/dot/dot.go:67 < output/gviz/gviz.go:50 < output/gviz/gviz.go:138; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/gviz/gviz.go#Output:return errors.WithStack(err)~7`

- Family: error-path; Go site: `output/gviz/gviz.go:149`; group B
- What: viewpoint-N.<fmt> cannot be created
- Rust port: rust/output-gviz-rs/src/lib.rs:211
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-doc-er-viewpoint-open-error`: `{"name": "obl-doc-er-viewpoint-open-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "-f", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "viewpoints:\n  - name: one\n    desc: only users\n    tables:\n      - users\n", "case/doc/viewpoint-0.svg/keep": ""}}`
  - Checked: Go exit 1, stdout ends `open [CWD]/case/doc/viewpoint-0.svg: is a directory`; Go stack (DEBUG=1): output/gviz/gviz.go:149 < cmd/doc.go:96; Rust front door: same stdout and exit, written files differ (ER images only: graphviz-pure, ADR-009/013), answered natively

#### `error:output/gviz/gviz.go#Output:return errors.WithStack(err)~8`

- Family: error-path; Go site: `output/gviz/gviz.go:152`; group B
- What: viewpoint image rendering fails
- Rust port: rust/output-gviz-rs/src/lib.rs:183-195
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-doc-er-viewpoint-render-error`: `{"name": "obl-doc-er-viewpoint-render-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "viewpoints:\n  - name: one\n    desc: only users\n    tables:\n      - users\ntemplates:\n  dot:\n    schema: case/s.dot.tmpl\n", "case/s.dot.tmpl": "digraph g { \"{{ (index .Tables 3).Name }}\" }\n"}}`
  - Checked: Go exit 1, stdout ends `template: one:1:17: executing "one" at <index .Tables 3>: error calling index: index out of range: 3`; Go stack (DEBUG=1): output/dot/dot.go:129 < output/gviz/gviz.go:59 < output/gviz/gviz.go:151 < cmd/doc.go:96; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/md/md.go#DiffSchemaAndDocs:return "", errors.WithStack(err)~2`

- Family: error-path; Go site: `output/md/md.go:329`; group B
- What: diff DSN DOC_PATH: README rendering fails
- Rust port: rust/output-md-rs/src/doc.rs:265
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-diff-docs-index-template-error`: `{"name": "obl-diff-docs-index-template-error", "args": ["diff", "sq://testdata/testdb.sqlite3", "sample/sqlite", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "templates:\n  md:\n    index: case/missing.tmpl\n"}}`
  - Checked: Go exit 1, stdout ends `open case/missing.tmpl: no such file or directory`; Go stack (DEBUG=1): output/md/md.go:468 < output/md/md.go:50 < output/md/md.go:328 < cmd/diff.go:139; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/md/md.go#DiffSchemaAndDocs:return "", errors.WithStack(err)~3`

- Family: error-path; Go site: `output/md/md.go:340`; group B
- What: diff DSN DOC_PATH: MaskedDSN fails
- Rust port: rust/output-md-rs/src/doc.rs:280
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-diff-docs-masked`: `{"name": "obl-diff-docs-masked", "args": ["diff", "json://case/a%zz.json", "sample/sqlite"], "files": {"case/a%zz.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}]}"}}`
  - Checked: Go exit 1, stdout ends `parse "json://case/a%zz.json": invalid URL escape "%zz"`; Go stack (DEBUG=1): config/config.go:607 < output/md/md.go:338 < cmd/diff.go:139; Rust front door: same stdout and exit, answered natively

#### `error:output/md/md.go#DiffSchemaAndDocs:return "", errors.WithStack(err)~4`

- Family: error-path; Go site: `output/md/md.go:366`; group B
- What: diff DSN DOC_PATH: table rendering fails
- Rust port: rust/output-md-rs/src/doc.rs:265
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-diff-docs-table-template-error`: `{"name": "obl-diff-docs-table-template-error", "args": ["diff", "sq://testdata/testdb.sqlite3", "sample/sqlite", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "templates:\n  md:\n    table: case/missing.tmpl\n"}}`
  - Checked: Go exit 1, stdout ends `open case/missing.tmpl: no such file or directory`; Go stack (DEBUG=1): output/md/md.go:483 < output/md/md.go:77 < output/md/md.go:365 < cmd/diff.go:139; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/md/md.go#DiffSchemaAndDocs:return "", errors.WithStack(err)~5`

- Family: error-path; Go site: `output/md/md.go:399`; group B
- What: diff DSN DOC_PATH: viewpoint rendering fails
- Rust port: rust/output-md-rs/src/doc.rs:265
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-diff-docs-viewpoint-template-error`: `{"name": "obl-diff-docs-viewpoint-template-error", "args": ["diff", "sq://testdata/testdb.sqlite3", "sample/sqlite", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "viewpoints:\n  - name: one\n    desc: only users\n    tables:\n      - users\ntemplates:\n  md:\n    viewpoint: case/missing.tmpl\n"}}`
  - Checked: Go exit 1, stdout ends `open case/missing.tmpl: no such file or directory`; Go stack (DEBUG=1): output/md/md.go:498 < output/md/md.go:105 < output/md/md.go:398 < cmd/diff.go:139; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/md/md.go#DiffSchemaAndDocs:return "", errors.WithStack(err)~7`

- Family: error-path; Go site: `output/md/md.go:440`; group B
- What: diff DSN DOC_PATH: an extra *.md cannot be read
- Rust port: rust/output-md-rs/src/doc.rs:310-
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-diff-docs-readfile-error`: `{"name": "obl-diff-docs-readfile-error", "args": ["diff", "sq://testdata/testdb.sqlite3", "case/doc"], "files": {"case/doc/extra.md/keep": ""}}`
  - Checked: Go exit 1, stdout ends `read [CWD]/case/doc/extra.md: is a directory`; Go stack (DEBUG=1): output/md/md.go:440 < cmd/diff.go:139; Rust front door: same stdout and exit, answered natively

#### `error:output/md/md.go#DiffSchemas:return "", errors.WithStack(err)`

- Family: error-path; Go site: `output/md/md.go:214`; group B
- What: diff DSN DSN: first README rendering fails
- Rust port: rust/output-md-rs/src/doc.rs:196
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-diff-dsns-index-template-error`: `{"name": "obl-diff-dsns-index-template-error", "args": ["diff", "sq://testdata/testdb.sqlite3", "json://testdata/testdb.json", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "templates:\n  md:\n    index: case/missing.tmpl\n"}}`
  - Checked: Go exit 1, stdout ends `open case/missing.tmpl: no such file or directory`; Go stack (DEBUG=1): output/md/md.go:468 < output/md/md.go:50 < output/md/md.go:213 < cmd/diff.go:141; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/md/md.go#DiffSchemas:return "", errors.WithStack(err)~2`

- Family: error-path; Go site: `output/md/md.go:219`; group B
- What: diff DSN DSN: second README rendering fails
- Rust port: rust/output-md-rs/src/doc.rs:196
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-diff-dsns-index-template-error-second`: `{"name": "obl-diff-dsns-index-template-error-second", "args": ["diff", "json://case/a.json", "json://case/b.json", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "templates:\n  md:\n    index: case/i.tmpl\n", "case/i.tmpl": "{{ (index .Schema.Tables 0).Name }}\n", "case/a.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}]}", "case/b.json": "{\"name\": \"y\", \"tables\": []}"}}`
  - Checked: Go exit 1, stdout ends `template: index:1:4: executing "index" at <index .Schema.Tables 0>: error calling index: reflect: slice index out of range`; Go stack (DEBUG=1): output/md/md.go:70 < output/md/md.go:218 < cmd/diff.go:141; Rust front door: same stdout and exit, answered by the Go fallback
- Note: Both sides share one config, so only a data-dependent template error (index of an empty table list) fails the second side alone.

#### `error:output/md/md.go#DiffSchemas:return "", errors.WithStack(err)~3`

- Family: error-path; Go site: `output/md/md.go:224`; group B
- What: diff DSN DSN: MaskedDSN of the first DSN fails
- Rust port: rust/output-md-rs/src/doc.rs:209 (masked_dsn)
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-diff-dsns-masked-first`: `{"name": "obl-diff-dsns-masked-first", "args": ["diff", "json://case/a%zz.json", "json://case/b.json"], "files": {"case/a%zz.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}]}", "case/b.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}]}"}}`
  - Checked: Go exit 1, stdout ends `parse "json://case/a%zz.json": invalid URL escape "%zz"`; Go stack (DEBUG=1): config/config.go:607 < output/md/md.go:222 < cmd/diff.go:141; Rust front door: same stdout and exit, answered natively
- Note: json://case/a%zz.json opens as a file but is not a valid URL ('invalid URL escape "%zz"').

#### `error:output/md/md.go#DiffSchemas:return "", errors.WithStack(err)~4`

- Family: error-path; Go site: `output/md/md.go:230`; group B
- What: diff DSN DSN: MaskedDSN of the second DSN fails
- Rust port: rust/output-md-rs/src/doc.rs:211
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-diff-dsns-masked-second`: `{"name": "obl-diff-dsns-masked-second", "args": ["diff", "json://case/b.json", "json://case/a%zz.json"], "files": {"case/a%zz.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}]}", "case/b.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}]}"}}`
  - Checked: Go exit 1, stdout ends `parse "json://case/a%zz.json": invalid URL escape "%zz"`; Go stack (DEBUG=1): config/config.go:607 < output/md/md.go:228 < cmd/diff.go:141; Rust front door: same stdout and exit, answered natively

#### `error:output/md/md.go#DiffSchemas:return "", errors.WithStack(err)~5`

- Family: error-path; Go site: `output/md/md.go:257`; group B
- What: diff DSN DSN: table of the first schema fails to render
- Rust port: rust/output-md-rs/src/doc.rs:196
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-diff-dsns-table-template-error-first`: `{"name": "obl-diff-dsns-table-template-error-first", "args": ["diff", "json://case/a.json", "json://case/b.json", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "templates:\n  md:\n    table: case/t.tmpl\n", "case/t.tmpl": "{{ (index .Table.Columns 0).Name }}\n", "case/a.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": []}]}", "case/b.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}]}"}}`
  - Checked: Go exit 1, stdout ends `template: a:1:4: executing "a" at <index .Table.Columns 0>: error calling index: reflect: slice index out of range`; Go stack (DEBUG=1): output/md/md.go:97 < output/md/md.go:256 < cmd/diff.go:141; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/md/md.go#DiffSchemas:return "", errors.WithStack(err)~6`

- Family: error-path; Go site: `output/md/md.go:265`; group B
- What: diff DSN DSN: same-name table of the second schema fails to render
- Rust port: rust/output-md-rs/src/doc.rs:196
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-diff-dsns-table-template-error-second`: `{"name": "obl-diff-dsns-table-template-error-second", "args": ["diff", "json://case/a.json", "json://case/b.json", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "templates:\n  md:\n    table: case/t.tmpl\n", "case/t.tmpl": "{{ (index .Table.Columns 0).Name }}\n", "case/a.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}]}", "case/b.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": []}]}"}}`
  - Checked: Go exit 1, stdout ends `template: a:1:4: executing "a" at <index .Table.Columns 0>: error calling index: reflect: slice index out of range`; Go stack (DEBUG=1): output/md/md.go:97 < output/md/md.go:264 < cmd/diff.go:141; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/md/md.go#DiffSchemas:return "", errors.WithStack(err)~7`

- Family: error-path; Go site: `output/md/md.go:294`; group B
- What: diff DSN DSN: table only in the second schema fails to render
- Rust port: rust/output-md-rs/src/doc.rs:196
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-diff-dsns-table-template-error-second-only`: `{"name": "obl-diff-dsns-table-template-error-second-only", "args": ["diff", "json://case/a.json", "json://case/b.json", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "templates:\n  md:\n    table: case/t.tmpl\n", "case/t.tmpl": "{{ (index .Table.Columns 0).Name }}\n", "case/a.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}]}", "case/b.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}, {\"name\": \"b\", \"type\": \"TABLE\", \"columns\": []}]}"}}`
  - Checked: Go exit 1, stdout ends `template: b:1:4: executing "b" at <index .Table.Columns 0>: error calling index: reflect: slice index out of range`; Go stack (DEBUG=1): output/md/md.go:97 < output/md/md.go:293 < cmd/diff.go:141; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/md/md.go#Output:return errors.New("output files already exists")`

- Family: error-path; Go site: `output/md/md.go:142`; group B
- What: 'output files already exists'
- Rust port: rust/output-md-rs/src/doc.rs:91
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5) (352 Go-recorded scenarios with this exact error)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-doc-md-exists`: `{"name": "obl-doc-md-exists", "args": ["doc", "sq://testdata/testdb.sqlite3", "sample/sqlite", "--without-er"]}`
  - Checked: Go exit 1, stdout ends `output files already exists`; Rust front door: same stdout and exit, answered natively
- Note: The recorded doc-exists-no-force hits the ER check first (gviz.go:109); this needs --without-er.

#### `error:output/md/md.go#Output:return errors.WithStack(err)~2`

- Family: error-path; Go site: `output/md/md.go:147`; group B
- What: MkdirAll(docPath) fails
- Rust port: rust/output-md-rs/src/doc.rs:93
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5) ('not a directory' scenario)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-doc-md-mkdir-error`: `{"name": "obl-doc-md-mkdir-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "sample/sqlite/README.md", "--without-er"]}`
  - Checked: Go exit 1, stdout ends `mkdir [CWD]/sample/sqlite/README.md: not a directory`; Go stack (DEBUG=1): output/md/md.go:147 < cmd/doc.go:101; Rust front door: same stdout and exit, answered natively

#### `error:output/md/md.go#Output:return errors.WithStack(err)~3`

- Family: error-path; Go site: `output/md/md.go:159`; group B
- What: README.md cannot be created
- Rust port: rust/output-md-rs/src/doc.rs (README create, deferred Close)
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5) ('invalid argument' scenario)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-doc-md-readme-create-error`: `{"name": "obl-doc-md-readme-create-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "--without-er", "-f"], "files": {"case/doc/README.md/keep": ""}}`
  - Checked: Go exit 1, stdout ends `invalid argument`; Rust front door: same stdout and exit, answered natively
- Note: Go prints 'invalid argument', not the create error: the deferred f.Close() on the nil *os.File (md.go:152-156) overwrites the returned error. The Rust port reproduces this.

#### `error:output/md/md.go#Output:return errors.WithStack(err)~4`

- Family: error-path; Go site: `output/md/md.go:163`; group B
- What: README rendering fails
- Rust port: rust/output-md-rs/src/md.rs:731 (output_schema), :300
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-doc-md-index-template-error`: `{"name": "obl-doc-md-index-template-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "--without-er", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "templates:\n  md:\n    index: case/missing.tmpl\n"}}`
  - Checked: Go exit 1, stdout ends `open case/missing.tmpl: no such file or directory`; Go stack (DEBUG=1): output/md/md.go:468 < output/md/md.go:50 < output/md/md.go:162 < cmd/doc.go:101; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/md/md.go#Output:return errors.WithStack(err)~5`

- Family: error-path; Go site: `output/md/md.go:172`; group B
- What: <table>.md cannot be created
- Rust port: rust/output-md-rs/src/doc.rs (table loop)
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5) ('is a directory' scenario)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-doc-md-table-create-error`: `{"name": "obl-doc-md-table-create-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "--without-er", "-f"], "files": {"case/doc/users.md/keep": ""}}`
  - Checked: Go exit 1, stdout ends `open [CWD]/case/doc/users.md: is a directory`; Go stack (DEBUG=1): output/md/md.go:172 < cmd/doc.go:101; Rust front door: same stdout and exit, answered natively

#### `error:output/md/md.go#Output:return errors.WithStack(err)~6`

- Family: error-path; Go site: `output/md/md.go:176`; group B
- What: table rendering fails
- Rust port: rust/output-md-rs/src/md.rs:570
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-doc-md-table-template-error`: `{"name": "obl-doc-md-table-template-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "--without-er", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "templates:\n  md:\n    table: case/missing.tmpl\n"}}`
  - Checked: Go exit 1, stdout ends `open case/missing.tmpl: no such file or directory`; Go stack (DEBUG=1): output/md/md.go:483 < output/md/md.go:77 < output/md/md.go:174 < cmd/doc.go:101; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:output/md/md.go#Output:return errors.WithStack(err)~8`

- Family: error-path; Go site: `output/md/md.go:190`; group B
- What: viewpoint-N.md cannot be created
- Rust port: rust/output-md-rs/src/doc.rs (viewpoint loop)
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-doc-md-viewpoint-create-error`: `{"name": "obl-doc-md-viewpoint-create-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "--without-er", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "viewpoints:\n  - name: one\n    desc: only users\n    tables:\n      - users\n", "case/doc/viewpoint-0.md/keep": ""}}`
  - Checked: Go exit 1, stdout ends `open [CWD]/case/doc/viewpoint-0.md: is a directory`; Go stack (DEBUG=1): output/md/md.go:190 < cmd/doc.go:101; Rust front door: same stdout and exit, answered natively

#### `error:output/md/md.go#Output:return errors.WithStack(err)~9`

- Family: error-path; Go site: `output/md/md.go:194`; group B
- What: viewpoint rendering fails
- Rust port: rust/output-md-rs/src/md.rs:643
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Recorded cases: none reach it
- Rust status: PORT GAP: user templates (config templates:) are not ported: rust/output-rs/src/exec.rs:98 and rust/output-md-rs/src/md.rs:50 return Unsupported
- Proposed input `obl-doc-md-viewpoint-template-error`: `{"name": "obl-doc-md-viewpoint-template-error", "args": ["doc", "sq://testdata/testdb.sqlite3", "case/doc", "--without-er", "-c", "case/tbls.yml"], "files": {"case/tbls.yml": "viewpoints:\n  - name: one\n    desc: only users\n    tables:\n      - users\ntemplates:\n  md:\n    viewpoint: case/missing.tmpl\n"}}`
  - Checked: Go exit 1, stdout ends `open case/missing.tmpl: no such file or directory`; Go stack (DEBUG=1): output/md/md.go:498 < output/md/md.go:105 < output/md/md.go:192 < cmd/doc.go:101; Rust front door: same stdout and exit, answered by the Go fallback

#### `error:schema/cardinality.go#ToCardinality:return "", fmt.Errorf("invalid cardinality: %s", in)`

- Family: error-path; Go site: `schema/cardinality.go:52`; group B
- What: 'invalid cardinality: %s'
- Rust port: rust/schema-rs/src/cardinality.rs:55
- Crate tests: schema-rs tests/roundtrip.rs (364 fixture files, 14 cardinality fixtures incl. invalid ones), tests/ops.rs, tests/wildcard.rs (synth-cardinality-invalid* fixtures with this exact error); output-yaml-rs fixtures
- Recorded cases: none reach it
- Rust status: answered natively by the front door
- Proposed input `obl-config-relation-cardinality-invalid`: `{"name": "obl-config-relation-cardinality-invalid", "args": ["out", "sq://testdata/testdb.sqlite3", "-c", "case/tbls.yml", "-t", "json"], "files": {"case/tbls.yml": "relations:\n  - table: posts\n    columns:\n      - user_id\n    parentTable: users\n    parentColumns:\n      - id\n    cardinality: bogus\n"}}`
  - Checked: Go exit 1, stdout ends `failed to add relation: invalid cardinality: bogus`; Go stack (DEBUG=1): config/config.go:666 < config/config.go:674 < config/config.go:578 < config/config.go:457; Rust front door: same stdout and exit, answered natively
- Proposed input `obl-json-cardinality-invalid`: `{"name": "obl-json-cardinality-invalid", "args": ["out", "json://case/s.json", "-t", "json"], "files": {"case/s.json": "{\"name\": \"x\", \"tables\": [{\"name\": \"a\", \"type\": \"TABLE\", \"columns\": [{\"name\": \"id\", \"type\": \"int\", \"nullable\": false}]}], \"relations\": [{\"table\": \"a\", \"columns\": [\"id\"], \"parent_table\": \"a\", \"parent_columns\": [\"id\"], \"cardinality\": \"bogus\", \"def\": \"x\"}]}"}}`
  - Checked: Go exit 1, stdout ends `invalid cardinality: bogus`; Go stack (DEBUG=1): datasource/datasource.go:252 < datasource/datasource.go:262 < datasource/datasource.go:68 < cmd/cmd.go:22; Rust front door: same stdout and exit, answered natively

### C. REQUIRES THE USER'S APPROVAL

#### `export:datasource/azuresql.go#AnalyzeAzureSQL`

- Family: export; Go site: `datasource/azuresql.go:68`; group C
- What: azuresql:// data source (Azure AD authentication through go-mssqldb/azuread)
- Rust port: URL preparation ported: rust/datasource-rs/src/datasource.rs:799 (prepare_azuresql_url); connection NOT ported: rust/drivers-mssql-rs/src/mssql.rs:77 (open_azuresql always Unsupported); rust/cmd-rs/src/source.rs:85 declines
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C6): azuresql:// (Azure AD auth: service principal, managed identity, default credential chain) has no Rust implementation and no agent assigned. Port it in pure Rust (Azure AD token acquisition over the pure-Rust HTTP/TLS stack, no az CLI per ADR-011) or approve an ADR that drops/defers it?
- Recommended answer: Port it (ADR-004 keeps DSN schemes): service principal (client secret) and environment/managed-identity credentials over crates/gohttp; record the offline errors now (obl-azuresql-no-dbname); prove the live path with recorded HTTP fixtures like the other cloud drivers. Do not waive.

#### `export:datasource/databricks.go#AnalyzeDatabricks`

- Family: export; Go site: `datasource/databricks.go:35`; group C
- What: databricks:// data source
- Rust port: DSN/auth checks ported: rust/datasource-rs/src/datasource.rs:599 (prepare_databricks), :578 (validate_databricks_auth); driver in progress (rust/drivers-databricks-rs, other agent); rust/cmd-rs/src/source.rs:85 declines
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C4): ADR-006: how to prove the Databricks driver (no container stands in for it)?
- Recommended answer: Recorded HTTP fixtures (Thrift-over-HTTP and SDK REST) replayed by drivers-databricks-rs, plus the offline error cases proposed in group B; keep blocking until then.

#### `export:datasource/datasource.go#AnalyzeGitHubContent`

- Family: export; Go site: `datasource/datasource.go:216`; group C
- What: github://owner/repo/path data source (GitHub API)
- Rust port: NOT ported: rust/datasource-rs/src/datasource.rs:192 returns Unsupported (falls back to Go)
- Crate tests: no crate test exercises this path
- Question (C5): github:// needs the GitHub REST API (network, token). How should it be proven, and who ports it (the HTTP/TLS agent's crates/gohttp)?
- Recommended answer: Port on crates/gohttp; prove with recorded HTTP fixtures (a replayed api.github.com transcript) plus obl-github-invalid-dsn; do not waive.

#### `export:datasource/datasource.go#AnalyzeJSONString`

- Family: export; Go site: `datasource/datasource.go:271`; group C
- What: deprecated alias of AnalyzeJSONStringOrFile; no caller in the tbls binary
- Rust port: rust/datasource-rs/src/datasource.rs:376 (analyze_json_string)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C3): AnalyzeJSONString is a deprecated Go library API that the tbls CLI never calls. Waive it (ADR-001: the CLI is what is ported)?
- Recommended answer: Waive: no CLI behavior; the Rust alias exists anyway.

#### `export:datasource/gcp.go#AnalyzeBigquery`

- Family: export; Go site: `datasource/gcp.go:26`; group C
- What: bq:// data source
- Rust port: DSN/credential env ported: rust/datasource-rs/src/datasource.rs:477 (prepare_bigquery); driver in progress (drivers-bq-rs, crates/gcpauth, other agents); cmd-rs declines
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C4): ADR-006: how to prove BigQuery?
- Recommended answer: Recorded REST fixtures replayed by drivers-bq-rs (or the BigQuery emulator container) plus the offline error cases in group B.

#### `export:datasource/gcp.go#AnalyzeSpanner`

- Family: export; Go site: `datasource/gcp.go:98`; group C
- What: spanner:// data source
- Rust port: DSN ported: rust/datasource-rs/src/datasource.rs:495 (prepare_spanner); driver in progress (drivers-spanner-rs); cmd-rs declines
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C4): ADR-006: how to prove Spanner?
- Recommended answer: The Spanner emulator (gcr.io/cloud-spanner-emulator) as a compose service, or recorded gRPC fixtures; plus the offline cases in group B.

#### `export:datasource/gcp.go#NewBigqueryClient`

- Family: export; Go site: `datasource/gcp.go:48`; group C
- What: BigQuery client construction (credentials, impersonation)
- Rust port: credential env: rust/datasource-rs/src/datasource.rs:463 (google_credentials_env); client in progress (crates/gcpauth)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C4): Covered by the ADR-006 BigQuery decision; its offline error paths are group B.
- Recommended answer: Bind to the obl-bq-* cases once recorded and answered natively.

#### `export:datasource/gcp.go#NewSpannerClient`

- Family: export; Go site: `datasource/gcp.go:120`; group C
- What: Spanner client construction
- Rust port: rust/datasource-rs/src/datasource.rs:495, :463; client in progress (crates/gcpauth)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C4): Covered by the ADR-006 Spanner decision; its offline error paths are group B.
- Recommended answer: Bind to the obl-spanner-* cases once recorded and answered natively.

#### `export:drivers/bq/bq.go#New`

- Family: export; Go site: `drivers/bq/bq.go:24`; group C
- What: BigQuery driver constructor
- Rust port: in progress (drivers-bq-rs, other agent)
- Crate tests: no crate test exercises this path
- Question (C4): ADR-006 (BigQuery).
- Recommended answer: Bind with the BigQuery fixtures once they exist.

#### `export:drivers/databricks/databricks.go#New`

- Family: export; Go site: `drivers/databricks/databricks.go:48`; group C
- What: Databricks driver constructor
- Rust port: in progress (rust/drivers-databricks-rs/src/driver.rs, other agent)
- Crate tests: no crate test exercises this path
- Question (C4): ADR-006 (Databricks).
- Recommended answer: Bind with the Databricks fixtures once they exist.

#### `export:drivers/snowflake/snowflake.go#New`

- Family: export; Go site: `drivers/snowflake/snowflake.go:18`; group C
- What: Snowflake driver constructor
- Rust port: in progress (rust/drivers-snowflake-rs, other agent)
- Crate tests: no crate test exercises this path
- Question (C4): ADR-006 (Snowflake).
- Recommended answer: Recorded HTTP fixtures replayed by drivers-snowflake-rs.

#### `export:drivers/spanner/spanner.go#New`

- Family: export; Go site: `drivers/spanner/spanner.go:20`; group C
- What: Spanner driver constructor
- Rust port: in progress (drivers-spanner-rs, other agent)
- Crate tests: no crate test exercises this path
- Question (C4): ADR-006 (Spanner).
- Recommended answer: Spanner emulator or recorded gRPC fixtures.

#### `export:output/xlsx/xlsx.go#New`

- Family: export; Go site: `output/xlsx/xlsx.go:23`; group C
- What: out -t xlsx
- Rust port: rust/output-xlsx-rs/src/lib.rs:29 (output_schema)
- Crate tests: output-xlsx-rs tests/differential.rs (7,025 cases, ADR-015) + 144 live runs
- Question (C7): xlsx bytes are not reproducible run to run (Go and the Rust port both take relationship ids from the clock and a random number), so no CLI case can hold a workbook (ADR-015), and bindings can only name recorded cases. cli:out-mysql-xlsx-file reaches xlsx.New but fails opening -o before any bytes. Accept the crate-level proof (waive citing ADR-015), or make the Rust ids deterministic (a cosmetic deviation needing an ADR) and record an out -t xlsx -o case?
- Recommended answer: Make the ids deterministic in Rust (cosmetic, ADR under ADR-011) and record obl-style `out sq://testdata/testdb.sqlite3 -t xlsx -o case/schema.xlsx`; until then waive citing ADR-015's 7,025-case proof.

#### `export:testutil/schema.go#NewSchema`

- Family: export; Go site: `testutil/schema.go:9`; group C
- What: Go test helper (testutil/, out of scope per MAP.md)
- Rust port: none (test helper)
- Crate tests: no crate test exercises this path
- Question (C3): testutil.NewSchema is a Go test fixture builder, not part of the tbls binary. Waive?
- Recommended answer: Waive: out of scope (MAP.md), no CLI behavior.

#### `error:cmdutil/when.go#IsAllowedToExecute:return false, fmt.Errorf("expected bool, but got %T", result`

- Family: error-path; Go site: `cmdutil/when.go:54`; group C
- What: 'expected bool, but got %T' after Run
- Rust port: rust/crates/tbls-expr/src/eval.rs:55-67: the final OpCast makes the result bool (nil -> false) or a run error
- Crate tests: crates/tbls-expr tests/corpus.rs (15,831 Go-checked --when expressions: 12,347 errors, 3,481 booleans); cmdutil-rs bridged unit cases (570, 211 IsAllowedToExecute; gate pass)
- Question (C1): Unreachable: with expr.AsBool() expr v1.17.8 compiles a final cast to bool, so Run returns a bool or an error (probe: '[1,true][0]' fails in Run with 'invalid operation: bool(int)'; '123' fails in Compile with 'expected bool, but got int'). Waive as unreachable?
- Recommended answer: Waive (unreachable; the Rust port has the same structure).

#### `error:config/config.go#New:return nil, err`

- Family: error-path; Go site: `config/config.go:251`; group C
- What: config.New: setDefault error
- Rust port: rust/config-rs/src/config.rs:297 (Config::new always Ok)
- Crate tests: config-rs tests/differential.rs (474 Load cases fixtures/load.json, 487 ModifySchema cases fixtures/modify.json, recorded from Go), tests/go_tests.rs (24 ported Go tests)
- Question (C1): Unreachable: setDefault (config.go:292) always returns nil. Waive?
- Recommended answer: Waive (dead code).

#### `error:datasource/aws.go#AnalyzeDynamodb:return s, err~4`

- Family: error-path; Go site: `datasource/aws.go:47`; group C
- What: dynamo.New error
- Rust port: rust/drivers-dynamo-rs/src/dynamo.rs:26
- Crate tests: drivers-dynamo-rs tests (31 expected fixtures recorded from Go)
- Question (C1): Unreachable: dynamo.New always returns a nil error (drivers/dynamo/dynamo.go:44). Waive?
- Recommended answer: Waive (dead code).

#### `error:datasource/azuresql.go#AnalyzeAzureSQL:return nil, err~2`

- Family: error-path; Go site: `datasource/azuresql.go:80`; group C
- What: sql.Open("azuresql") error
- Rust port: rust/drivers-mssql-rs/src/mssql.rs:77
- Crate tests: no crate test exercises this path
- Question (C6): Unreachable: sql.Open only fails for an unregistered driver and azuread registers 'azuresql'. Waive?
- Recommended answer: Waive (dead code).

#### `error:datasource/azuresql.go#AnalyzeAzureSQL:return nil, err~3`

- Family: error-path; Go site: `datasource/azuresql.go:85`; group C
- What: Azure AD login / ping failure
- Rust port: NOT ported: rust/drivers-mssql-rs/src/mssql.rs:77 always Unsupported
- Crate tests: no crate test exercises this path
- Question (C6): Part of the azuresql:// (Azure AD) question: port or drop?
- Recommended answer: Port (see AnalyzeAzureSQL) and prove with recorded fixtures.

#### `error:datasource/azuresql.go#AnalyzeAzureSQL:return nil, err~4`

- Family: error-path; Go site: `datasource/azuresql.go:90`; group C
- What: Analyze error on Azure SQL
- Rust port: NOT ported (as above)
- Crate tests: no crate test exercises this path
- Question (C6): Part of the azuresql:// (Azure AD) question.
- Recommended answer: Port; prove with fixtures.

#### `error:datasource/databricks.go#AnalyzeDatabricks:return nil, err~3`

- Family: error-path; Go site: `datasource/databricks.go:84`; group C
- What: sql.Open("databricks") DSN error
- Rust port: in progress (drivers-databricks-rs)
- Crate tests: no crate test exercises this path
- Question (C4): Reachable offline only with a host without port (e.g. databricks://127.0.0.1/...), but NewWorkspaceClient first fetches https://<host>/.well-known/databricks-config and logs a timestamped warning on stderr (and with 127.0.0.1 it hung for over 120 s here), so a recorded case would depend on the network. Record it with a network fixture, or accept the code-reading proof?
- Recommended answer: Prove it with the Databricks fixture setup (ADR-006); do not record against the live network.

#### `error:datasource/databricks.go#AnalyzeDatabricks:return nil, err~4`

- Family: error-path; Go site: `datasource/databricks.go:98`; group C
- What: Databricks Analyze error
- Rust port: in progress (drivers-databricks-rs)
- Crate tests: no crate test exercises this path
- Question (C4): ADR-006 (Databricks).
- Recommended answer: Recorded fixtures.

#### `error:datasource/datasource.go#Analyze:return nil, err`

- Family: error-path; Go site: `datasource/datasource.go:95`; group C
- What: 'if err != nil' after the external-driver branch
- Rust port: rust/datasource-rs/src/datasource.rs:222-226 (no equivalent branch)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C1): Dead code: any dburl.Parse error already returned through AnalyzeWithExtDriver two lines above. Waive?
- Recommended answer: Waive (dead code).

#### `error:datasource/datasource.go#Analyze:return nil, errors.WithStack(err)`

- Family: error-path; Go site: `datasource/datasource.go:135`; group C
- What: dburl.Open error
- Rust port: rust/datasource-rs/src/datasource.rs:262-265 (Unsupported 're-parsed URL changed scheme')
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C1): Unreachable in tbls: urlstr already parsed, and sql.Open fails only for an unregistered driver; all drivers in supportDriversWithDburl are registered. Waive?
- Recommended answer: Waive (unreachable).

#### `error:datasource/datasource.go#Analyze:return nil, err~3`

- Family: error-path; Go site: `datasource/datasource.go:162`; group C
- What: mysql.New / mariadb.New error
- Rust port: rust/drivers-mysql-rs/src/mysql.rs:109/:114
- Crate tests: drivers-mysql-rs tests (143 expected fixtures recorded from Go)
- Question (C1): Unreachable: the only options (Show/HideAutoIcrrement) return nil. Waive?
- Recommended answer: Waive (dead code).

#### `error:datasource/datasource.go#Analyze:return s, fmt.Errorf("unsupported driver '%s'", u.Driver)`

- Family: error-path; Go site: `datasource/datasource.go:177`; group C
- What: unsupported driver after the dburl switch
- Rust port: rust/datasource-rs/src/datasource.rs:294
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C1): Unreachable: every driver in supportDriversWithDburl has a switch case. Waive?
- Recommended answer: Waive (dead code).

#### `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err`

- Family: error-path; Go site: `datasource/datasource.go:228`; group C
- What: GitHub client construction error
- Rust port: NOT ported
- Crate tests: no crate test exercises this path
- Question (C5): github:// network paths: how to prove (recorded GitHub API fixtures)?
- Recommended answer: Port on crates/gohttp; prove with a recorded api.github.com transcript.

#### `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~2`

- Family: error-path; Go site: `datasource/datasource.go:233`; group C
- What: ghfs.New error (GitHub API)
- Rust port: NOT ported
- Crate tests: no crate test exercises this path
- Question (C5): github:// network paths (as above).
- Recommended answer: Recorded GitHub fixtures.

#### `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~3`

- Family: error-path; Go site: `datasource/datasource.go:237`; group C
- What: GitHub file read error
- Rust port: NOT ported
- Crate tests: no crate test exercises this path
- Question (C5): github:// network paths (as above).
- Recommended answer: Recorded GitHub fixtures.

#### `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~4`

- Family: error-path; Go site: `datasource/datasource.go:241`; group C
- What: GitHub file is not JSON
- Rust port: NOT ported
- Crate tests: no crate test exercises this path
- Question (C5): github:// network paths (as above).
- Recommended answer: Recorded GitHub fixtures.

#### `error:datasource/datasource.go#AnalyzeGitHubContent:return nil, err~5`

- Family: error-path; Go site: `datasource/datasource.go:244`; group C
- What: GitHub JSON fails Repair
- Rust port: NOT ported
- Crate tests: no crate test exercises this path
- Question (C5): github:// network paths (as above).
- Recommended answer: Recorded GitHub fixtures.

#### `error:datasource/datasource.go#AnalyzeJSONString:func AnalyzeJSONString(str string) (*schema.Schema, error) {`

- Family: error-path; Go site: `datasource/datasource.go:271`; group C
- What: AnalyzeJSONString (deprecated, never called by the CLI)
- Rust port: rust/datasource-rs/src/datasource.rs:376
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C3): Library-only deprecated API: waive (with the AnalyzeJSONString export)?
- Recommended answer: Waive.

#### `error:datasource/datasource.go#AnalyzeJSONStringOrFile:return nil, err`

- Family: error-path; Go site: `datasource/datasource.go:287`; group C
- What: os.Open of <docPath>/schema.json fails after os.Stat succeeded
- Rust port: rust/datasource-rs/src/datasource.rs:333 (read_go_file maps errno to Go's text)
- Crate tests: datasource-rs tests/dsn.rs (6,536 DSNs fixtures/dsn_corpus.jsonl vs Go; 563 listed as Unsupported), tests/json.rs (171 JSON inputs), tests/schemes.rs (59), tests/esc.rs (224)
- Question (C2): Reachable only when the file exists but cannot be opened (permissions as non-root, or a race); the path is already clean (filepath.Join), and recordings run as root. Waive as environment-only?
- Recommended answer: Waive (environment-only; the Rust errno mapping mirrors Go).

#### `error:datasource/gcp.go#AnalyzeBigquery:return s, err~2`

- Family: error-path; Go site: `datasource/gcp.go:38`; group C
- What: bq.New error
- Rust port: drivers-bq-rs (in progress)
- Crate tests: no crate test exercises this path
- Question (C1): Unreachable: bq.New always returns nil error. Waive?
- Recommended answer: Waive (dead code).

#### `error:datasource/gcp.go#AnalyzeBigquery:return s, err~3`

- Family: error-path; Go site: `datasource/gcp.go:42`; group C
- What: BigQuery Analyze error (network)
- Rust port: drivers-bq-rs (in progress)
- Crate tests: no crate test exercises this path
- Question (C4): ADR-006 (BigQuery).
- Recommended answer: Recorded REST fixtures / emulator.

#### `error:datasource/gcp.go#AnalyzeSpanner:return s, err~2`

- Family: error-path; Go site: `datasource/gcp.go:110`; group C
- What: spanner.New error
- Rust port: drivers-spanner-rs (in progress)
- Crate tests: no crate test exercises this path
- Question (C1): Unreachable: spanner.New always returns nil error. Waive?
- Recommended answer: Waive (dead code).

#### `error:datasource/gcp.go#AnalyzeSpanner:return s, err~3`

- Family: error-path; Go site: `datasource/gcp.go:114`; group C
- What: Spanner Analyze error (network)
- Rust port: drivers-spanner-rs (in progress)
- Crate tests: no crate test exercises this path
- Question (C4): ADR-006 (Spanner).
- Recommended answer: Spanner emulator or recorded fixtures.

#### `error:datasource/gcp.go#NewBigqueryClient:return client, projectID, datasetID, err`

- Family: error-path; Go site: `datasource/gcp.go:94`; group C
- What: the success return of NewBigqueryClient (err is nil here)
- Rust port: n/a
- Crate tests: no crate test exercises this path
- Question (C1): Detector false positive: 'return client, projectID, datasetID, err' is the success return; err is always nil there. Waive?
- Recommended answer: Waive (not an error path).

#### `error:datasource/mongo.go#AnalyzeMongodb:return s, err~4`

- Family: error-path; Go site: `datasource/mongo.go:62`; group C
- What: mongodb.New error
- Rust port: rust/drivers-mongodb-rs/src/mongodb.rs:28
- Crate tests: drivers-mongodb-rs tests (93 expected fixtures recorded from Go)
- Question (C1): Unreachable: mongodb.New always returns nil error. Waive?
- Recommended answer: Waive (dead code).

#### `error:drivers/bq/bq.go#New:func New(ctx context.Context, client *bigquery.Client, datas`

- Family: error-path; Go site: `drivers/bq/bq.go:24`; group C
- What: bq.New declared with an error result it never returns
- Rust port: drivers-bq-rs (in progress)
- Crate tests: no crate test exercises this path
- Question (C1): No error path exists (the function always returns nil error). Waive?
- Recommended answer: Waive (detector false positive).

#### `error:drivers/dynamo/dynamo.go#New:func New(ctx context.Context, client *dynamodb.Client) (*Dyn`

- Family: error-path; Go site: `drivers/dynamo/dynamo.go:44`; group C
- What: dynamo.New declared with an error result it never returns
- Rust port: rust/drivers-dynamo-rs/src/dynamo.rs:26
- Crate tests: drivers-dynamo-rs tests (31 expected fixtures recorded from Go)
- Question (C1): No error path exists. Waive?
- Recommended answer: Waive (detector false positive).

#### `error:drivers/mariadb/mariadb.go#New:return nil, err`

- Family: error-path; Go site: `drivers/mariadb/mariadb.go:18`; group C
- What: mariadb.New propagating mysql.New's error
- Rust port: rust/drivers-mysql-rs/src/mysql.rs:114
- Crate tests: drivers-mysql-rs tests (143 expected fixtures recorded from Go)
- Question (C1): Unreachable (mysql.New options never fail). Waive?
- Recommended answer: Waive (dead code).

#### `error:drivers/mongodb/mongodb.go#New:func New(ctx context.Context, client *mongo.Client, dbName s`

- Family: error-path; Go site: `drivers/mongodb/mongodb.go:29`; group C
- What: mongodb.New declared with an error result it never returns
- Rust port: rust/drivers-mongodb-rs/src/mongodb.rs:28
- Crate tests: drivers-mongodb-rs tests (93 expected fixtures recorded from Go)
- Question (C1): No error path exists. Waive?
- Recommended answer: Waive (detector false positive).

#### `error:drivers/mysql/mysql.go#New:return nil, err`

- Family: error-path; Go site: `drivers/mysql/mysql.go:63`; group C
- What: mysql.New option error
- Rust port: rust/drivers-mysql-rs/src/mysql.rs:109
- Crate tests: drivers-mysql-rs tests (143 expected fixtures recorded from Go)
- Question (C1): Unreachable: ShowAutoIcrrement/HideAutoIcrrement return nil. Waive?
- Recommended answer: Waive (dead code).

#### `error:drivers/spanner/spanner.go#New:func New(ctx context.Context, client *spanner.Client) (*Span`

- Family: error-path; Go site: `drivers/spanner/spanner.go:20`; group C
- What: spanner.New declared with an error result it never returns
- Rust port: drivers-spanner-rs (in progress)
- Crate tests: no crate test exercises this path
- Question (C1): No error path exists. Waive?
- Recommended answer: Waive (detector false positive).

#### `error:output/gviz/gviz.go#Output:return errors.WithStack(err)`

- Family: error-path; Go site: `output/gviz/gviz.go:105`; group C
- What: filepath.Abs(docPath) error
- Rust port: rust/output-gviz-rs/src/lib.rs:200 (gostd::abs, getwd error mapped)
- Crate tests: output-gviz-rs tests/output.rs (12 gviz.Output scenarios recorded from Go, fixtures/errors.jsonl: exists, mkdir not a directory, image is a directory, font errors), tests/svg.rs + raster.rs + dot.rs (28 diagram cases)
- Question (C2): Reachable only when os.Getwd fails (the working directory was deleted) with a relative doc path; a recording cannot set that up. Waive as environment-only?
- Recommended answer: Waive (environment-only; Rust mirrors it).

#### `error:output/md/md.go#DiffSchemaAndDocs:return "", errors.WithStack(err)`

- Family: error-path; Go site: `output/md/md.go:321`; group C
- What: diff DSN DOC_PATH: filepath.Abs error
- Rust port: rust/output-md-rs/src/doc.rs:273
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Question (C2): Environment-only (os.Getwd fails). Waive?
- Recommended answer: Waive (environment-only).

#### `error:output/md/md.go#Output:return errors.WithStack(err)`

- Family: error-path; Go site: `output/md/md.go:138`; group C
- What: filepath.Abs(docPath) error
- Rust port: rust/output-md-rs/src/doc.rs:89 (env.abs; gofs.rs:39)
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Question (C2): Environment-only (os.Getwd fails). Waive?
- Recommended answer: Waive (environment-only).

#### `error:output/md/md.go#Output:return errors.WithStack(err)~10`

- Family: error-path; Go site: `output/md/md.go:198`; group C
- What: Close of a viewpoint file fails
- Rust port: rust/output-md-rs/src/doc.rs
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Question (C2): Environment-only (as md.go:180). Waive?
- Recommended answer: Waive (environment-only).

#### `error:output/md/md.go#Output:return errors.WithStack(err)~7`

- Family: error-path; Go site: `output/md/md.go:180`; group C
- What: Close of a table file fails
- Rust port: rust/output-md-rs/src/doc.rs
- Crate tests: output-md-rs tests/differential.rs (15,717 cases), tests/files.rs (4,520 Output/doc file-system scenarios recorded from Go, 352 of them 'output files already exists'), tests/go_tests.rs (6), tests/recorded.rs (5)
- Question (C2): Close of a just-written regular file fails only on I/O errors (full disk, NFS); not recordable. Waive?
- Recommended answer: Waive (environment-only).

#### `family:export`

- Family: family; Go site: `(ledger)`; group C
- What: the Go scan lists exported top-level functions only (67); methods, types, constants and variables are not listed
- Rust port: n/a (family-level attestation)
- Crate tests: n/a
- Question (F:family:export): Attest the export family as complete for the CLI port? Methods (schema.Schema, drivers' Analyze, config.Load/ModifySchema, ...) are not enumerated; they are proven only through the recorded CLI cases (ADR-008).
- Recommended answer: Attest after the group-A bindings and the group-B cases land, with the reason 'methods are exercised through the CLI cases per ADR-008; tbls is ported as a CLI (ADR-001)'.

#### `family:command`

- Family: family; Go site: `(ledger)`; group C
- What: no Go command detector; 8 commands declared in rust/obligations-source.toml, all matched
- Rust port: n/a (family-level attestation)
- Crate tests: n/a
- Question (F:family:command): Attest the command family? cmd/*.go defines exactly doc, out, lint, diff, ls, coverage, completion, version (plus root); cobra's implicit `help` command (cli:example-021-help) and the external `tbls-<name>` subcommands (ADR-011 exception 2, rust/cobra-rs/src/external.rs) are not listed, and no recorded case runs an external subcommand.
- Recommended answer: Add `help` to commands in obligations-source.toml, record obl-ext-subcommand-nodsn (proposed; Go and Rust match, answered natively), then attest.

#### `family:flag`

- Family: family; Go site: `(ledger)`; group C
- What: no Go flag detector; 26 flags declared, 25 matched (+ --base-url bound in group A)
- Rust port: n/a (family-level attestation)
- Crate tests: n/a
- Question (F:family:flag): Attest the flag family? A grep of every Flags().*VarP in cmd/*.go yields exactly the 26 declared spellings; cobra adds --help/-h (recorded: help cases).
- Recommended answer: Attest once --base-url is bound.

#### `family:route`

- Family: family; Go site: `(ledger)`; group C
- What: no route detector; 0 routes
- Rust port: n/a (family-level attestation)
- Crate tests: n/a
- Question (F:family:route): tbls has no HTTP server. Attest the route family as empty?
- Recommended answer: Attest: 'tbls is a CLI, it serves no routes'.

#### `family:env`

- Family: family; Go site: `(ledger)`; group C
- What: no environment-variable detector; 0 listed
- Rust port: n/a (family-level attestation)
- Crate tests: n/a
- Question (F:family:env): Attest the env family? Variables tbls reads: TBLS_DSN, TBLS_DOC_PATH (recorded), DEBUG (not recorded; the Rust port declines DEBUG to the Go fallback because it cannot print Go stack traces), PATH (external drivers/subcommands), AWS_ENDPOINT_URL (recorded), GOOGLE_APPLICATION_CREDENTIALS(_JSON), GOOGLE_IMPERSONATE_SERVICE_ACCOUNT(_LIFETIME), GCLOUD_PROJECT, SDK-read variables (AWS_*, DATABRICKS_*, GITHUB_*), ${VAR} expansion in config files, $VAR in --when (recorded), and TBLS_SCHEMA/TBLS_CONFIG_PATH/TBLS_DSN passed to external subcommands.
- Recommended answer: Decide DEBUG first: Go prints github.com/k1LoW/errors stack traces with Go source paths, which a Rust binary cannot reproduce. Recommended ADR: under DEBUG the Rust binary prints the same error line (optionally followed by a Rust backtrace), a deliberate deviation. Then attest with the variable list above as the reason (the recorded cases cover TBLS_DSN, TBLS_DOC_PATH, AWS_ENDPOINT_URL and $VAR in --when; obl-ext-driver-ok and obl-ext-subcommand-nodsn add PATH).

#### `family:error-path`

- Family: family; Go site: `(ledger)`; group C
- What: a line scan of exported functions; errors raised elsewhere or by called code are not followed
- Rust port: n/a (family-level attestation)
- Crate tests: n/a
- Question (F:family:error-path): Attest the error-path family? Error paths in methods and unexported helpers (config validation, lint, schema filters, output writers, cobra flag errors) are not listed; many are recorded (300 traps, error cases).
- Recommended answer: Attest after the group-B cases are recorded and the template, external-driver and TLS gaps listed under the cross-cutting findings are closed, with the reason 'called-code errors are exercised by the trap and error cases'.


## D13: individually justified waivers (wave 12 additions)

D13 (user, 2026-12-11): waive only items with an individual reason.

#### `drivers-clickhouse-rs column.rs:132-187` (ClickHouse `Dynamic` / `JSON` / `QBit` / `SharedVariant` values)

- What: clickhouse-go decodes the values of the self-describing column types `Dynamic`,
  `JSON`, `QBit` and `SharedVariant`; the port parses these type names but answers an error
  naming the type when a block carries their values.
- Reason (waived, unreachable through tbls; orchestrator decision under D13, 2026-12-13): tbls
  reads ClickHouse only through its four fixed metadata queries (`drivers/clickhouse`), which
  select 29 `system.*` columns; on real ClickHouse these are typed `String` (22), `UInt8` (4),
  `Array(String)` (2) and `UUID` (1). tbls never selects user table data, so no block with a
  `Dynamic` / `JSON` / `QBit` / `SharedVariant` column reaches the decoder from a ClickHouse
  server. Ledger: `feature-parity-ledger.md` T4 (and the P8 / W12-sql rows it closes).
