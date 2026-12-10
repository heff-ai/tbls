# config-rs

Rust port of tbls `config/` (`config.go`, `yaml.go`, `naming.go`, `viewpoints.go`,
`templates.go`, `lint.go`) and the output logic of `cmd/lint.go`, built on `schema-rs`.
Proved differentially against the Go package, byte for byte.

## API (`config_rs`)

- `Config` (every YAML key: `name`, `desc`, `labels`, `dsn` (`Dsn`, `Tls`), `docPath`,
  `format`, `er` (`Er`, `ShowColumnTypes`), `include`, `exclude`, `distance`, `lint`
  (`Lint` and its rule structs), `lintExclude`, `viewpoints` (`Viewpoint`,
  `ViewpointGroup`), `relations` (`AdditionalRelation`), `comments`
  (`AdditionalComment`), `dict`, `templates` (`Templates`, `MdTemplates`, ...),
  `detectVirtualRelations`, `baseUrl`, `requiredVersion`, `disableOutputSchema`),
  plus `merged_dict`, `path`, `include_labels()`/`set_include_labels`, `set_root`.
- `Config::new`, `load`, `load_option` (`ConfigOption` = Go `Option` funcs),
  `load_environ`, `load_config_file`, `load_config`, `validate`, `check_version`,
  `schema_file_path`, `need_to_generate_er_images`, `masked_dsn`; `*_with_env` variants
  take an `EnvLookup` instead of the process environment.
- `Config::modify_schema`, `merge_additional_data`, `filter_tables`;
  `merge_detected_relations`, `NamingStrategy`, `select_naming_strategy`.
- Constants `DEFAULT_DOC_PATH`, `DEFAULT_CONFIG_FILE_PATHS`, `DEFAULT_ER_FORMAT`,
  `SUPPORT_ER_FORMAT`, `SCHEMA_FILE_NAME`, `DEFAULT_ER_DISTANCE`, `TBLS_VERSION`.
- Lint (`lint.rs`): every rule's `check(&self, s: &Schema, exclude: &[String])`
  (`RequireTableComment`, ..., `RequireViewpoints`; `UnrelatedTable::check` returns
  `Result`), `Lint::check` (all rules in Go's field order), `RuleWarn`,
  `check_label_style_big_query`, `format_lint_report(warns, color)`, and the CLI entry
  `lint_report(c: &Config, s: &Schema, color: bool) -> Result<LintReport>`
  (`LintReport { stdout, exit_code, warns }`): call it after `c.modify_schema(&mut s)`;
  print `stdout` as is (nothing goes to stderr) and exit with `exit_code` (1 when anything
  was detected, else 0). `color` is gommon's global state: true iff stdout is a terminal.
- Helper ports: `pluralize` (gertd/go-pluralize), `version` (aquasecurity/go-version
  constraints), `yaml` (the goccy/go-yaml subset tbls configs use, and k1LoW/expand
  `ReplaceYAML`), `gopath` (path/filepath).

Errors are `Error::Go(msg)` with Go's exact message, or `Error::Unsupported(reason)`
where the port does not reproduce Go (the caller falls back to the Go binary).

## What returns `Unsupported`

- YAML outside the reproduced goccy subset: anchors/aliases, tags, multi-document,
  directives, non-mapping roots, `null` document, CRLF, BOM, tabs, duplicate keys,
  non-string keys, flow collections spanning lines, multi-line plain/quoted scalars,
  block indicators where a scalar is expected, reserved indicators (`@`, `` ` ``, `!`,
  `%`, `&`, `*`, `|`, `>`, `?`, a lone `-`), `.inf`/`.nan`, timestamps where goccy
  would build a time; scalars of the wrong kind for a field (e.g. `dsn: 123`, a
  non-numeric `distance`, `yes` for a bool) since goccy's messages are not reproduced.
- Expansion: `${VAR?msg}` with VAR unset, `${VAR:off:len}`, expansions producing
  a YAML error (unbalanced quotes, flow indicators, `${...}` in flow collections),
  unknown/invalid double-quoted escapes.
- `ModifySchema`: an error after a relation was attached to a column (Go leaves a
  relation with a nil `ParentTable`), a missing key among two or more keys of a
  `columnComments`/`columnLabels`/`indexComments`/`constraintComments`/`triggerComments`
  map (Go's random map order decides what was applied and which key is reported).
- `MaskedDSN`: IP-literal hosts, http(s) hosts with several colons, net/url error
  messages that would quote non-ASCII text.
- Lint: `unrelatedTable` when two or more unrelated tables would be listed (Go ranges over
  a map, so their order in the message is random); with `allOrNothing` and no related table
  the rule is silent and stays supported.
- Non-UTF-8 config files or environment values; Unicode case mappings Go and Rust
  disagree on (pluralize).

## Tests

- `tests/go_tests.rs`: the Go tests of `config_test.go`, `cardinality_regression_test.go`
  and `naming_test.go`.
- `tests/lint_go_tests.rs`: the Go tests of `lint_test.go` plus the report format.
- `tests/lint.rs`: the recorded `rust/app-cases/lint-*` CLI cases (22) and 3202 Go probe
  cases of lint configs x schemas, plus 463 BigQuery label checks (`tests/fixtures/lint/`).
- `tests/differential.rs`: replays the recorded Go outputs of `tests/fixtures/` (see its
  README); 0 mismatches required.
