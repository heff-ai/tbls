# github.com/goccy/go-yaml: research for the tbls Go to Rust port

Dependency source read: `/root/go/pkg/mod/github.com/goccy/go-yaml@v1.19.2` (cited below as `GY/`).
Rust crate sources read: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/<crate>` (cited as `CR/<crate>/`).
Every behaviour marked "(verified)" was run against the pinned Go code. The harness is a scratch Go module with `replace github.com/k1LoW/tbls => /home/user/tbls`, plus a tbls binary built with the Makefile tags (`timetzdata sqlite_fts5 sqlite_json1 minicore_disabled`). Each Rust behaviour marked "(verified)" was run against the crate version named.

---

## 1. Pinned version and call sites

* `go.mod:22`: `github.com/goccy/go-yaml v1.19.2`. go.sum:225-226 has `h1:PmFC1S6h8ljIz6gMRBopkjP1TVT7xuwrButHID66PoM=`.
* Indirect use: `github.com/k1LoW/expand v0.16.7` (go.mod:26) imports `goccy/go-yaml/lexer` and `goccy/go-yaml/token` to pre-process every config file (`expand.go:10-12`, `:33-118`, `:168-190`). It runs before the decoder, so it is part of the go-yaml semantics tbls depends on. See section 2.4.
* `gopkg.in/yaml.v3` appears in go.mod:205 only as `// indirect`. tbls code does not import it.

| File:line | Call | Purpose |
|---|---|---|
| config/config.go:435 | `yaml.Unmarshal(expand.ExpandenvYAMLBytes(in), c)` | Loads every config file (`.tbls.yml`, `-c`) into `*Config` |
| config/yaml.go:11, :13 | `yaml.Marshal(dsn)` / `yaml.Marshal(d)` | `DSN.MarshalYAML` (BytesMarshaler) |
| config/yaml.go:18, :28 | `yaml.Unmarshal(data, &dsn)` / `(&p)` | `DSN.UnmarshalYAML`: `dsn:` may be a scalar or a mapping |
| config/yaml.go:51, :53 | `yaml.Marshal(s)` / `yaml.Marshal(f)` | `Format.MarshalYAML` |
| config/yaml.go:64 | `yaml.Unmarshal(data, &s)` | `Format.UnmarshalYAML`: `hideColumnsWithoutValues` may be a bool or a list |
| dict/dict.go:86 | `yaml.Marshal(d.Dump())` | in `MarchalYAML` (**misspelt**, so it is never called) |
| dict/dict.go:91 | `yaml.Unmarshal(data, &m)` | `Dict.UnmarshalYAML` for the config `dict:` key |
| schema/yaml.go:14, :42, :64, :98 | `yaml.Marshal(&struct{...})` | `Table`, `Column` (two variants) and `Relation` `MarshalYAML` |
| schema/yaml.go:133, :167, :200 | `yaml.Unmarshal(data, &s)` | `Table`, `Column` and `Relation` `UnmarshalYAML`. Only `output/yaml/yaml_test.go:46` decodes YAML schema at present; no runtime command does |
| output/yaml/yaml.go:15-16, :25-26 | `yaml.NewEncoder(wr).Encode(s / t)` | `tbls out -t yaml` |
| output/config/config.go:90-92 | `yaml.NewEncoder(wr)` + `Encode(c.config)` | `tbls out -t config` |
| output/yaml/yaml_test.go:46 | `yaml.NewDecoder(buf).Decode(s2)` | Round-trip test only |

Golden files that fix the formatting: `testdata/yaml_output_schema.golden`, `testdata/config_test.yml.golden`.

---

## 2. Semantics tbls depends on

### 2.1 Struct field mapping (encode and decode)
* Key name: the `yaml` tag is used first. **If there is no `yaml` tag, the `json` tag is used** (`GY/struct.go:28-37`). Without either tag the key is the lower-cased Go field name (`GY/struct.go:41`). Most `schema.*` structs carry only `json` tags, so YAML keys come from the json tag: `Index.Table` becomes `table` and `Function.ReturnType` becomes `returnType`, because a yaml tag overrides it (schema/schema.go:204).
* Private fields and `yaml:"-"` are skipped (`GY/struct.go:84-90`).
* **Keys are emitted in struct-field declaration order** (`GY/encode.go:873-996` iterates `value.NumField()`).
* `omitempty` (`GY/encode.go:801-837`) omits `""`, `0`, `false`, nil pointers and interfaces, **zero-length** slices and maps, and **any non-pointer struct whose exported fields are all omittable** (recursively). This is wider than encoding/json. For example, `Config.Lint` disappears when every rule is disabled, and `Config.Dict` (a struct with one private field) is **always** omitted.

### 2.2 Encoder output format (`Marshal` and `NewEncoder().Encode`)
* Indentation is 2 (`GY/encode.go:24`, `:66`). **Sequences are not indented under their parent key**, because `indentSequence` defaults to false (`GY/encode.go:606-621`):
  ```yaml
  tables:
  - name: a
    columns:
    - name: a
  ```
* Go maps: keys are sorted by `fmt.Sprint(key) < fmt.Sprint(key)` (`GY/encode.go:688-690`), which is a byte-wise comparison. Verified order: `"10"`, `"9"`, `B`, `_`, `a`, `b`.
* A nil slice and an empty slice both print `[]`. An empty map or struct prints `{}`. A nil pointer prints `null` (`GY/encode.go:273-289`, `:526-529`). The slice result is verified: `nil: []`. Examples: `columns: []`, `table: null` for an `Index` with a nil table, `meta: {}`, `dict: {}`.
* Floats use `strconv.FormatFloat('g')` and add `.0` when there is no `.` or `e` (`GY/encode.go:541-561`). For example, `1` becomes `1.0` and `0.1` stays `0.1`.
* The encoder writes no leading `---`. A second `Encode` on the same encoder writes `---\n` (`GY/encode.go:98-103`). tbls calls `Encode` once per encoder.
* **BytesMarshaler types are marshalled, then re-parsed and spliced in as AST nodes** (`GY/encode.go:260-271`, `:371-380`). tbls `Table`, `Column`, `Relation`, `DSN` and `Format` use this path, and so does everything nested inside a `Table`. This re-parse causes the tab-loss quirk (Trap T3).

### 2.3 String scalar style (the most important part for byte-exact output)
`encodeString` (`GY/encode.go:590-599`) applies `strconv.Quote` (**Go escaping, double quotes**) when `token.IsNeedQuoted(v)` is true (`GY/token/token.go:678-715`). Otherwise the string stays plain, or becomes a literal block if it contains a line break.

`IsNeedQuoted` is true for any of these:
* the empty string;
* a reserved word: `null Null NULL ~ true True TRUE false False FALSE`, and the legacy YAML 1.1 words `y Y yes Yes YES n N no No NO on On ON off Off OFF` (`GY/token/token.go:287-322`, `:356-375`);
* `isNumber`: decimal, `0x`, `0o`, `0b`, a leading `0` (read as octal), `_` separators, or exactly one `.`. Strings like `1e3` and `1.0.0` are **not** numbers (`GY/token/token.go:568-656`);
* `-` on its own;
* a first character in ``* & [ { } ] , ! | > % ' " @ <space> ` ``;
* a last character of `:` or space;
* a timestamp matching RFC3339Nano, `2006-01-02 15:04:05`, `2006-01-02` or `15:4` (so `12:30` and `1:2` are quoted) (`GY/token/token.go:658-675`);
* a `#` or `\` anywhere, or `": "` or `"- "` anywhere (`GY/token/token.go:704-713`).

Line breaks do not appear in that list. A multi-line string that passes `IsNeedQuoted` is printed by `StringNode.String()` (`GY/ast/ast.go:826-839`) as a literal block:
* the header is `|-`, `|` or `|+`, depending on trailing line breaks (`GY/token/token.go:718-731`);
* every line is indented by `column-1 + IndentNum` spaces. **Empty lines are also padded with that indent**, so the output has trailing whitespace;
* a multi-line string that fails `IsNeedQuoted` is a single double-quoted line with `\n` escapes. Verified: `desc: "select table a and label red\n\n- table a\n- label red"` in `testdata/yaml_output_schema.golden:102`.

Verified Go outputs for `map[string]string{"k": v}`:

| input `v` | go-yaml v1.19.2 output |
|---|---|
| `""` | `k: ""` |
| `yes`, `on`, `n`, `Y` | `k: "yes"`, `k: "on"`, `k: "n"`, `k: "Y"` |
| `1.0`, `0123`, `1_000`, `-1`, `.5`, `15.0` | all double-quoted |
| `1e3`, `1.0.0`, `?q`, `=`, `<<`, `.inf`, `.nan` | **plain** (`k: .inf` reads back as infinity: go-yaml bug) |
| `a#c` | `k: "a#c"` (`#` anywhere is quoted) |
| `back\slash` | `k: "back\\slash"` |
| `a:b`, `http://x`, `x{y}`, `a,b`, `a]b` | plain |
| `"$user"` | `k: "\"$user\""` |
| `nextval('a_id_seq'::regclass)` | plain |
| `''::character varying` | `k: "''::character varying"` |
| `- (Foreign key ID: 0)` | `name: "- (Foreign key ID: 0)"` (real sqlite output) |
| `tab<TAB>here` | `k: tab<TAB>here` (raw tab, plain) |
| `bell\x07`, `nul\x00` | **raw control bytes emitted unquoted** (output is not valid YAML) |
| `a:  b` | `k: "a:  b"` (Go `strconv.Quote` escapes non-printables as `\uXXXX`) |
| `CREATE TABLE a (\n  id int\n)` | `k: \|-` then `  CREATE TABLE a (` / `    id int` / `  )` |
| `line1\nline2\n` | `k: \|` block |
| `line1\nline2\n\n` | `k: \|+` block |
| `a\n\n  b` | `\|-` block whose empty line is written as two spaces (trailing whitespace) |
| `\n  indented first` | `\|-` block **without an indentation indicator**. This is lossy: it reads back as `\nindented first` |
| ` SELECT a,\n    b` (leading space) | `k: " SELECT a,\n    b"` (quoted single line) |
| `x\n- y`, `multi\nwith: colon`, `x\n# y`, `x\n-- y` | quoted single line with `\n` |
| `cr\r\nlf` | `\|-` block with CRLF line breaks inside the output |

### 2.4 Config loading (`config.LoadConfig`, config/config.go:430-440)
1. **Pre-pass with `expand.ExpandenvYAMLBytes`.** It tokenises with the go-yaml lexer and expands `${VAR}` and `$VAR`. It also re-quotes **any single-line non-key scalar for which `token.IsNeedQuoted` is true, even when no variable was expanded** (expand@v0.16.7 `expand.go:69-79`, `:168-190`). Verified side effects:
   * `[x, y]` becomes `["x", "y"]`. This is harmless.
   * **An alias whose anchor name is a "need-quoted" word breaks.** For example, `&n v` … `*n` becomes `*"n"`, which fails with `could not find alias "\"n\""`. The same happens for anchor names such as `y`, `on` or `yes`.
   * Numbers, `null`, `true` and `false` are left untouched.
2. **`Unmarshal` decodes only the first document** (`GY/yaml.go:194-214`; `io.EOF` maps to nil). An empty file, a comment-only file or a bare `---` produces no error and leaves the defaults in place (verified; `testdata/empty.yml`).
3. **Decoding overlays the existing struct.** `Config` is already filled by `setDefault`, and missing keys keep their prior values. A `null` value for a scalar field leaves it unchanged (`GY/decode.go:1036-1047`: no `Set` when the value is invalid).
4. **Unknown keys are ignored** (`disallowUnknownField=false`, `GY/decode.go:65`). Key matching is case-sensitive: `Name:` does not match `name`.
5. **Duplicate keys are an error at every level** (`GY/decode.go:66`, `:1655-1663`). Example: `mapping key "a" already defined at [1:5]`.
6. **Anchors, aliases and `<<` merge keys work** (verified).
7. **Lenient scalar coercion** (`GY/decode.go:622-666`, `:956-1034`):
   * into a `string` field: int becomes its decimal text, float becomes `fmt.Sprint(float)`, bool becomes `"true"`/`"false"`, null becomes `""`. Verified: `name: 1.50` gives `"1.5"`, `name: 0x10` gives `"16"`, `name: 010` gives `"8"` (leading-zero octal), `name: 1e3` gives `"1e3"`, and `- null` in a `[]string` gives `""`;
   * into an `int` field: the string `"3"` gives 3, `1.0` gives 1, `1e2` gives 100, `010` gives 8, `1_000` gives 1000, and `null` gives 0 (unchanged);
   * into a `float` field: the string `"1.5"` gives 1.5;
   * into a `bool` field: only `true/True/TRUE/false/False/FALSE` are accepted. `yes`, `on`, a quoted `"true"` and `1` are errors.
   * mapping keys are coerced too: `{1: x, true: y, null: z}` into `map[string]string` gives `"1"`, `"true"` and `""`.
8. **Custom `UnmarshalYAML([]byte)`** receives the node re-serialised with aliases resolved (`GY/decode.go:699-764`). tbls behaviour on this path:
   * `DSN` (config/yaml.go:16-34): a scalar sets the URL, and a mapping is decoded into `{url, headers, tls}`. A `null` matches neither type-switch arm, so it is silently ignored.
   * `Format` (config/yaml.go:56-86): `hideColumnsWithoutValues: true` gives `schema.HideableColumns`; `false` gives nil; a list keeps **only string items** (`[1, Default]` gives `["Default"]`).
   * `Dict` (dict/dict.go:89-98): reads a `map[string]string` with the coercions above.
9. Tabs: a leading tab, or a tab used as indentation, is an error (`tab character cannot use as a map key directly`). A UTF-8 BOM at the start is **not** stripped: the first key becomes `﻿name` and is silently ignored (verified).
10. Error text format: `[line:col] message` followed by a source snippet with a `>` marker, no ANSI colour (`GY/internal/errors/error.go:20-21`, `:132-230`). tbls wraps it as `failed to load config file: ...`.

### 2.5 Output-specific behaviour (verified on real output)
* `tbls out -t yaml`: the top-level `Schema` uses json-tag fallback names. `Driver.Meta.Dict` is a non-nil `*dict.Dict` for mysql, postgres, mssql, mongodb, dynamo, clickhouse and bq (`drivers/*/…: Dict: &dct`). It has no exported fields and no working marshaler, so the output contains **`dict: {}`** under `meta` even when the dict is populated. sqlite has no `meta`.
* `tbls out -t config`:
  * `dsn:` is the bare URL string when there are no headers or TLS (`dsn: ""` when empty);
  * `lint:` is printed in full (every rule and every field, `exclude: []`) when any rule is non-zero;
  * `dict` is never printed;
  * `labels: [yes, 1]` from the input comes back as `- "yes"` and `- "1"`;
  * `columnComments` keys are sorted.
* **Crash in the Go original:** `DSN.MarshalYAML` calls `yaml.Marshal(d)` when `Headers` or `TLS` is set, and `Format.MarshalYAML` calls `yaml.Marshal(f)` when `HideColumnsWithoutValues` is non-empty. Both values implement BytesMarshaler again, so the call **recurses forever**. Verified with the real binary: `tbls out -t config -c testdata/hide_test_tbls.yml sq://…/testdb.sqlite3` exits with **code 2**, `fatal error: stack overflow` and a goroutine dump on stderr.

---

## 3. Rust crate options

Measured with two harnesses. The first is 92 string inputs, each serialised as `{"k": v}` and compared byte-for-byte with go-yaml. The second is 71 decode inputs into a struct of shape `{name: String, labels: Vec<String>, distance: i64, flag: bool, m: BTreeMap<String,String>, p: Option<i64>, f: f64}`, compared with Go.

| Crate (version) | Encode: inputs differing from Go (of 92) | Decode: error/success mismatches (of 71) | Fit |
|---|---|---|---|
| **serde-saphyr 3.0.0** (pure Rust, MIT/Apache, MSRV 1.89) | 18 (also 18 with `folded_wrap_chars` raised) | 17 by default; most can be fixed with options and shims | **partial; best decoder**, closest stock encoder |
| yaml_serde 0.10.7 (YAML-org fork of serde_yaml, libyaml-rs) | 68 | 9, but with silent value differences (below) | partial |
| serde_yaml 0.9.34+deprecated, serde_yaml_ng 0.10.0, serde_norway 0.9.42 | 68 each (same emitter as yaml_serde) | same as yaml_serde | partial (serde_yaml is unmaintained) |
| serde_yml 0.0.13 | 91 (no trailing newline, different empty-line handling) | not pursued | none (avoid) |
| saphyr 0.4.1 / yaml-rust2 0.13.2 (`YamlEmitter`, multiline on) | 92 (always writes a `---` header; quotes far more) | n/a (event or DOM level) | none for output; usable as a parser base |

**Recommendation:**
* **Decode:** use `serde-saphyr = "3.0.0"` with options: `strict_booleans = true`, `legacy_octal_numbers = true`, `duplicate_keys = Error` (the default), `merge_keys = Merge` (the default). Use goccy-compatible `deserialize_with` shims for `String`, `Vec<String>` and integer fields (section 4).
* **Encode:** write a **small, purpose-built goccy-compatible emitter** (an ordered node tree plus `is_need_quoted` and `go_strconv_quote`, about 300 lines). No crate reproduces go-yaml byte-for-byte. If a crate is used anyway, the closest is `serde_saphyr::to_string_with_options` with `folded_wrap_chars` set very high, and it still differs on the 18 cases listed below.

### 3.1 Encoder traps (Go output compared with Rust output, verified)
* **E1: default quote style.** serde_yaml, yaml_serde, serde_yaml_ng and serde_norway use **single** quotes: `k: ''`, `k: 'true'`, `name: '9'`. Go always uses double quotes: `k: ""`, `k: "true"`. serde-saphyr also uses double quotes, except for `-`, where it writes `'-'` and Go writes `"-"`.
* **E2: YAML 1.1 words.** The libyaml-family crates print `yes`, `on`, `Off`, `1_000`, `2024-01-01`, `12:30` and `1:2` **plain**. Go quotes all of them. tbls output has `name: "n"` for a column named `n`, while serde_yaml has `'9': n`.
* **E3: strings Go leaves plain but Rust quotes.** `1e3`, `1.0.0` (a `databaseVersion` value), `.inf`, `.nan`, `=` and `<<` are plain in Go but quoted by serde-saphyr. `?q`, `a:b`, `http://x` and `x{y}` are quoted by serde_yml, saphyr and yaml-rust2.
* **E4: `#` and `\`.** Go quotes `a#c` and `back\slash`. Every serde crate prints them plain.
* **E5: multi-line strings.** Every serde crate writes **any** string containing `\n` as a block (`|-`, or `|2-` with an indentation indicator). Go uses a block **only if `IsNeedQuoted` is false for the whole string**. Otherwise it writes one double-quoted line. Examples where Go quotes and Rust writes a block:
  * `x\n- y`;
  * `multi\nwith: colon`;
  * `select table a and label red\n\n- table a\n- label red` (golden line 102);
  * ` SELECT a,\n    b` (Rust: `|2-`). This shape matches PostgreSQL view definitions, which start with a space.
* **E6: empty lines inside a block.** Go pads them with indentation (`  a\n  \n    b`). serde crates write truly empty lines. This gives a whitespace-only diff.
* **E7: first line indented more than the rest.** Go writes no indentation indicator, which is lossy. serde-saphyr writes `|2-`.
* **E8: CRLF.** Go writes a block with CRLF line breaks. serde-saphyr writes `"cr\r\nlf"`.
* **E9: control characters.** Go writes raw tabs, BEL and NUL plain. The serde crates escape them (`"tab\there"`, `"bell\a"`), saphyr writes `\u0007`, and serde_yml writes `\x07`.
* **E10: escaping inside quotes.** Go uses `strconv.Quote` and escapes non-printable runes (` `, `​`). serde-saphyr keeps them raw (`"a: \u{a0}b"`), and yaml_serde switches to single quotes with the raw rune.
* **E11: serde-saphyr default line folding.** `prefer_block_scalars = true` and `folded_wrap_chars = 80` (`CR/serde-saphyr-3.0.0/src/ser/options.rs:127-137`, `:184`, `:210-214`) **fold any string longer than 80 characters into `>-`**. That breaks every long `def:`. Set `folded_wrap_chars` very high. Setting `prefer_block_scalars = false` also disables `|-` blocks.
* **E12: what already matches.** serde-saphyr and yaml_serde both match Go on structure: sequences not indented under their key, 2-space indent, `[]` and `{}` for empty collections, `null` for `None`, floats with `.0`, struct field order. BTreeMap key order also matches Go's byte-wise sort. Do **not** use `HashMap`. `IndexMap` must be sorted before emitting.
* **E13: trailing newline and header.** serde_yml has no final `\n`. saphyr and yaml-rust2 always emit `---\n` and no final `\n`.

### 3.2 Decoder traps (verified)
| Input | go-yaml | serde-saphyr 3.0.0 (defaults) | yaml_serde 0.10.7 |
|---|---|---|---|
| `name: null`, `name: ~`, `name:` | `""` (field unchanged) | **error** (null into String) | `"null"`, `"~"`, `""` (wrong text) |
| `labels:` (empty) | `[]` | **error** | `[]` |
| `labels: [a, null]` | `["a", ""]` | error | `["a", "null"]` |
| `name: 1.50` / `0x10` / `010` | `"1.5"` / `"16"` / `"8"` | `"1.50"` / `"0x10"` / `"010"` | same as serde-saphyr |
| `distance: "3"`, `1.0`, `1e2`, `010` | 3, 1, 100, 8 | error (`010` gives 8 with `legacy_octal_numbers`) | error |
| `distance: 1_000` | 1000 | 1000 | error |
| `distance: null` | 0 | error | error |
| `f: "1.5"` | 1.5 | error | error |
| `flag: yes` / `on` | **error** | `true` (set `strict_booleans = true` to make it an error) | error |
| `m: {a: x, a: y}` (nested duplicate) | error | error | **silently `y`** |
| `<<: *d` merge into struct | merged | merged | **not merged** (needs `Value::apply_merge`, `CR/yaml_serde-0.10.7/src/value/mod.rs:629`) |
| `m: {null: z}` | key `""` | error | key `"null"` |
| two documents | first doc only | error | error |
| `---` only | ok (defaults) | error | ok |
| `\tname: x` | error | **accepted** | error |
| leading BOM | key silently not matched | BOM stripped, value set | BOM stripped, value set |
| error message text | `[1:7] cannot unmarshal …` plus snippet | different format | different format |

Config features verified to behave the same in Go and Rust:
* block `|`/`>` chomping;
* comments;
* flow collections;
* CRLF input;
* `!!str` and unknown local tags (`!custom foo` gives `"foo"`);
* `? key` explicit keys;
* `%YAML 1.1` directive;
* unknown keys ignored.

**Comments are never preserved** (go-yaml decodes into structs, and tbls never round-trips comments). Key order in the input does not matter: everything lands in structs or Go maps, and maps are re-sorted on output.

---

## 4. Port guidance

1. **Keep two YAML layers.**
   * `yaml_in`: serde-saphyr 3.0.0 with `Options { strict_booleans: true, legacy_octal_numbers: true, ..Default }`. Take only the first document: split on a top-level `---` or use `from_str_multiple(...)[0]`. Treat empty, comment-only and `---`-only input as "all defaults".
   * `yaml_out`: a hand-written emitter over an ordered tree. Do not rely on serde_yaml, yaml_serde or serde-saphyr formatting for `tbls out -t yaml|config` replay.
2. **Port `IsNeedQuoted` verbatim** (`GY/token/token.go:678-715`), together with its helpers:
   * the keyword table, including the legacy y/n/yes/no/on/off words;
   * `toNumber`, with the leading-`0` octal rule, `_` separators and the single-dot rule;
   * the timestamp formats, including `15:4`.

   Implement Go `strconv.Quote` exactly: `\a \b \f \n \r \t \v \\ \"`, `\uXXXX`/`\UXXXXXXXX` for non-printable runes per Go `unicode.IsPrint`, and `\xNN` for invalid UTF-8. Do **not** use Rust `{:?}`/`escape_debug`, which writes `\u{a0}`.
3. **Literal-block rule:** use a block only if the string contains a line break and `!is_need_quoted(s)`.
   * Header: `|-` with no trailing break, `|` with exactly one, `|+` with two or more.
   * Indent every line, empty lines included, by the parent column plus 2.
   * The line break is `\r\n` if the string contains one, else `\n`. Reproduce the padding on empty lines.
   * Also reproduce two go-yaml oddities seen through the `Table` re-parse path (verified):
     * an indented-first-line block (`\n  x`) gets an extra blank line before the next key;
     * a `|+` block that ends the whole document loses its extra trailing blank line (`x\ny\n\n` becomes `|+` / `x` / `y` with a single final `\n`).

     Check both against recordings.
4. **Trap T3: tab loss.** Inside a `Table`, plain single-line scalars lose their tab characters, because go-yaml re-parses the bytes returned by `Table`/`Column`/`Relation.MarshalYAML`. Verified: comment `a\tb` becomes `comment: ab`, and `a \tb` becomes `a b`. Top-level `desc:` and `functions[].name` keep the raw tab. Tabs inside `|-` blocks are kept. To replay at 100%, strip `\t` from plain-style single-line strings at or below `tables[]`, and from `tbls out -t yaml -t <table>` output. Record a DB comment that contains a tab to confirm.
5. **Struct model for output:** serialise in Go field-declaration order. Use json-tag names where tbls has no yaml tag. Implement go-yaml `omitempty`, where an all-zero struct is omitted, and add `skip_serializing_if` for every `omitempty` tag. Remember:
   * nil `Vec` prints `[]` (not omitted unless the field has `omitempty`);
   * nil `Option<String>` prints `null` (`Index.table: null`);
   * `driver.meta.dict` always prints `{}` when the driver sets it;
   * `Config.dict` is never printed;
   * `Config.lint` prints every rule as soon as any rule is non-zero.
6. **Decoder shims** (`deserialize_with`), needed because stock serde rejects or changes these:
   * `GoString`: accepts null as "leave unchanged" (or `""`), bool as `"true"`/`"false"`, int as its decimal text after goccy number parsing (`0x10` gives `"16"`, `010` gives `"8"`), and float as Go `%v` text (`1.50` gives `"1.5"`). Keep `1e3` as written, because go-yaml does not treat it as a number.
   * `GoInt`: accepts quoted numeric strings, floats (truncated) and `1e2`.
   * `GoStringList`: maps null items to `""`, and maps an absent or null list to `[]`.

   Model config decode as "overlay onto defaults". Use `Option<T>` everywhere and merge, instead of `#[serde(default)]` that rebuilds the struct. Reject `yes`/`on` for bools (`strict_booleans`).
7. **`dsn:`** is an untagged enum, `String` or `{url, headers, tls}`; null is ignored. **`format.hideColumnsWithoutValues`** is an untagged enum, `bool` or `Vec<any>`. Keep only string items; `true` maps to `schema::HIDEABLE_COLUMNS`.
8. **Run the `expand` pre-pass before parsing** (port `k1LoW/expand` `ReplaceYAML`). That includes its "quote any IsNeedQuoted single-line scalar" side effect, because it changes which configs error (the alias-named-`n` breakage). Share the same `is_need_quoted` code.
9. **Decide on the Go crash:** `tbls out -t config` with `dsn.headers`/`dsn.tls` set, or with a non-empty `hideColumnsWithoutValues`, stack-overflows (exit 2, runtime dump). For replay parity, record it as an expected failure and emit an exit-2 error. Do not invent the output Go would have produced. Log the decision with `rules`.
10. **Error messages:** go-yaml's `[l:c] msg` plus source snippet is impractical to reproduce. Normalise YAML error text in `app replay`, or compare only the `failed to load config file:` prefix and the exit code.
11. Golden checks for the emitter: `testdata/yaml_output_schema.golden`, `testdata/config_test.yml.golden`, and the 92-string table in section 2.3. Every row there is a unit test for `is_need_quoted` and the emitter.
