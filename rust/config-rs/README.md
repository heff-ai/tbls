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
  constraints), `yaml` (k1LoW/expand `ReplaceYAML` over the go-yaml lexer, with
  buildkite/interpolate and Go's `unicode.IsLetter`/`IsNumber` tables; `yaml.Unmarshal`
  into the config structs on the full goccy/go-yaml v1.19.2 decoder port in
  `rust/crates/goyaml`, with tbls' `DSN`, `Format` and `dict.Dict` `UnmarshalYAML`),
  `gopath` (path/filepath).

## Go strings that are not UTF-8 (`argbytes`)

`argbytes` carries Go's bytes through `String`s for the front door's escaped runs (arguments,
`TBLS_DSN` or `TBLS_DOC_PATH` that are not UTF-8): each byte `utf8.DecodeRune` rejects is the
character U+10FF00+byte (`escape`, `unescape`, `has_escapes`, `os_path`, `decode_rune`).
`Config::set_escaped()` before `load` makes the config path and the options escaped texts:
the config file is read at the bytes they stand for (`gopath::read_file_at`), `TBLS_DSN` and
`TBLS_DOC_PATH` that are not UTF-8 are escaped (`process_env_escaped`), and a config file or
environment value that holds U+10FF80..U+10FFFF as real UTF-8 is `Unsupported` (so every
escape character in the run stands for an argument byte). Error texts keep the escapes; the
caller (`cmd-rs`, `cobra-rs`) turns them into Go's bytes.

## Config loading (`LoadConfig`)

1. The bytes become text as Go's `[]rune` conversion does (every invalid UTF-8 byte is
   U+FFFD).
2. `expand.ExpandenvYAMLBytes`: the text is rebuilt from the go-yaml lexer's token origins;
   each line of a plain/quoted value token goes through `InterpolateRepFn` (`${VAR}`,
   `${VAR:-x}`, `${VAR-x}`, `${VAR:off:len}`, `${VAR?msg}`, `\$`/`$$` escapes) and is
   re-quoted with `strconv.Quote` when `token.IsNeedQuoted` says so (JSON arrays/objects are
   left as inline YAML). A lexer error or an interpolation error (`${VAR?}` unset, a bad
   brace expansion) makes Go's `ExpandYAML` return an empty document, which decodes to the
   zero `Config` (unexported fields and `Path` included), as in Go.
3. `yaml.Unmarshal` (goyaml `decode`): all documents are evaluated (`nodeToValue`), the first
   one with a value is decoded over the config (CRLF/CR line breaks, tabs, BOM, anchors,
   aliases, merge keys, tags, block and multi-line scalars, flow collections, multiple
   documents, directives), with go-yaml's type conversions (`distance: "3"` is 3, `name:
   1.50` is `1.5`, `yes` is a string, `!!int`, ...) and its exact errors, prefixed `failed
   to load config file: `.
4. `MergedDict.Merge(Dict.Dump())`.

Errors are `Error::Go(msg)` with Go's exact message. `Error::Unsupported(reason)` remains
only as the stop of a recorded Go crash (`godiag::crash`, ADR-024: the front door prints Go's
first panic line and exits 2), never as "let Go answer".

## No Go fallback (wave 11, package P1)

What used to return `Unsupported` and runs in Rust now:

- Environment values that are not UTF-8 (and real U+10FF80..U+10FFFF): `process_env` returns
  Go's bytes in the escape convention of `argbytes` (collision-free since wave 11: a real
  character of the range is carried byte by byte); `TBLS_DSN`/`TBLS_DOC_PATH` are text
  outside an escaped run (the front door starts one when they are not UTF-8).
- `${VAR}` expansion of bytes: the expansion runs on Go's bytes (escape convention),
  `${VAR:offset:length}` slices bytes (a cut through a character leaves bytes that are not
  UTF-8), `strconv.Quote` re-quoting of bytes (`\xNN`), and the result is read as Go's lexer
  does (`[]rune`, U+FFFD per invalid byte). A config file holding a real U+10FF80..U+10FFFF
  in an escaped run is read normally.
- `MaskedDSN` on Go's bytes (`gourl`, also for an escaped run's DSN), IP-literal hosts with a
  port of `netip.ParseAddr` (zones, embedded IPv4, every Go error text), `strconv.Quote` of
  non-ASCII text in net/url errors (`gojson::quote`).
- go-pluralize case mapping: Go's simple `unicode.ToLower`/`ToUpper` (the multi-rune Rust
  mappings: ß, ŉ, ligatures, the Greek with ypogegrammeni, U+0130) and `strings.Map`'s U+FFFD
  for bytes that are not UTF-8; `restoreCase` slices bytes (`token[:1]`, `word[index-1:index]`)
  as Go does. `word[index-1:index]` with index 0 is Go's panic (D7).
- `ModifySchema` and `filter_tables` read names and patterns as Go's bytes (a
  `schema_rs::gostr::Scope` for a schema holding text that is not UTF-8, ADR-018, and for an
  escaped run's `--table`/`--include`/`--exclude`); lint's BigQuery label style counts Go's
  bytes.
- Internal invariants (constant regexes, the Format/Dict decoders) are `unreachable!` with
  their reason instead of a stop.

Proof: `tests/w11_p1.rs` (2,100 cases recorded from Go 1.27.3: go-pluralize on 2,057 words
with the runes above, `MaskedDSN` of 43 URLs with IP literals and non-ASCII text; probe source
`tests/fixtures/generator/w11_p1_probe.go.txt`), the existing differential suites
(`differential.rs`, `corpus.rs` 43,658 configs, unchanged), and the front-door probe
`rust/cmd-rs/tests/probes/w11_p1_probe.py`.

## Tests

- `tests/go_tests.rs`: the Go tests of `config_test.go`, `cardinality_regression_test.go`
  and `naming_test.go`.
- `tests/lint_go_tests.rs`: the Go tests of `lint_test.go` plus the report format.
- `tests/lint.rs`: the recorded `rust/app-cases/lint-*` CLI cases (22) and 3202 Go probe
  cases of lint configs x schemas, plus 463 BigQuery label checks (`tests/fixtures/lint/`).
- `tests/differential.rs`: replays the recorded Go outputs of `tests/fixtures/` (see its
  README); 0 mismatches required (all 474 load cases, both modes, now match, including the
  164 formerly declined as exotic YAML).
- `tests/corpus.rs`: 39,920 configs through `config.New()` + `Load(path)` in Go (probe
  `probe_main.go.txt`, mode `loadb`) and Rust, compared on the full config dump or the
  exact error text (FNV-1a of Go's canonical result in `tests/fixtures/corpus.jsonl`,
  packed by `pack_corpus.py.txt`): 39,090 identical, 820 Go panics declined, 10 declines
  (`!!timestamp` with a zone offset printed through `fmt.Sprint`), 0 mismatches. Inputs:
  `features.py.txt` (every value form x every typed position, with anchors of five Go types,
  and 20 whole-file transforms of each `testdata/*.yml`: CRLF, CR, BOM, tabs, document
  markers, comments), 6,000 cases of `corpus.py.txt` (random configs from tbls' keys and
  YAML features, and mutations of the repository configs), 3,000 of `interp.py.txt`
  (random `${...}` expressions).
- Scratch runs beyond the committed corpus (same probes): `corpus.py` seeds 1-5 (193,000
  configs), the full `features.py` (30,920), `interp.py` (20,000): 249,920 configs, 0
  mismatches; every decline is a Go panic except the 10 time-zone cases.
- Debug helpers: `examples/load_probe.rs` (the Rust side of the corpus, JSON lines in and
  out), `expand_main.go.txt` (Go's `ExpandYAMLBytes` and lexer tokens),
  `unicode_tables.go.txt` (generates `src/yaml/unicode_tables.rs`).

## Wave 9 (2026-12-11): Go panics and map order

- Go panics are recorded crashes (ADR-024), not declines: goccy/go-yaml nil dereferences and
  alias recursion (stack overflow) via `crates/goyaml`, buildkite/interpolate
  `${VAR:off:len}` overflow (`slice bounds out of range [:-N]`), the go-pluralize guards. The
  820 corpus configs on which Go panics give Go's first line and exit 2 through the front door
  (`tests/probes/panic_corpus.py`: 820/820).
- Map order (ADR-026): `unrelatedTable` lists its tables in schema order (97 lint cases Go
  answers in random order: the port's answer is among Go's, `tests/probes/
  lint_unrelated_order.py`, `tests/fixtures/lint/unrelated_order.json`, checked by
  `tests/lint.rs`; two cases with more than 8 tables needed a longer search); missing
  `columnComments` & co. keys name the first missing key in sorted order; a relation that
  fails part way gives Go's error text (the half-attached relation is never printed).
  `tests/differential.rs` compares ModifySchema errors by text only (11 cases).
- `tests/corpus.rs` runs on an 8 MiB thread (the front door's main-thread stack): the deepest
  flagged inputs overflowed a 2 MiB test thread (also before wave 9).
- Raise sites for `DEBUG=1` (ADR-025): `error::go_err` records each Go error.
