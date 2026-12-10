# config-rs fixtures

Expected outputs recorded from the Go `config` package (tbls 1.97.1, go1.27.3,
goccy/go-yaml v1.19.2, k1LoW/expand v0.16.7, gertd/go-pluralize v0.2.1,
aquasecurity/go-version v0.0.1). The tests in `tests/differential.rs` replay every case
through the Rust port and require byte equality (or, only for cases flagged
`"unsupported": true`, an `Error::Unsupported`); they need no Go toolchain.

| file | cases | what |
|------|-------|------|
| `load.json` | 474 (each in 2 modes: `LoadConfig` bytes, `New()+Load(path)`) | YAML + env expansion + decoding, defaults, validation, errors |
| `modify.json` | 487 (`cases` + deduplicated `blobs`) | `LoadConfig` + `ModifySchema` on a schema; result JSON, hidden fields, viewpoints, config |
| `pluralize.json` | 1589 words | go-pluralize `Plural`/`Singular` and every naming strategy |
| `version.json` | 1720 | go-version constraint parse/check, `checkVersion` |
| `masked.json` | 66 | `MaskedDSN` (net/url Parse/String) |
| `corpus.jsonl` | 43,658 | `config.New()` + `Load(path)` of generated and mutated configs (`tests/corpus.rs`); Go's result as an FNV-1a hash. The last 3,738 lines come from a verification pass (`generator/verify_adv.py.txt`, `generator/verify_docs.py.txt` seed 5, maps of 199 to 1,000 entries; env `"v"`) |
| `schemas/` | | schemas used by `modify.json` (copies of `sample/*/schema.json`, `testdata/test_schema.json`) |
| `go_testdata/` | | copies of the repo `testdata/` inputs and goldens of the Go tests ported in `tests/go_tests.rs` |

## Regenerating

`generator/` holds the probe sources (as `.txt`, so they are not built): a Go module
outside the repo with `replace github.com/k1LoW/tbls => <repo>` containing
`cmd/probe/{main,dump}.go` (`probe_main.go.txt`, `probe_dump.go.txt`),
`cmd/expand/main.go` and `cmd/analyze/main.go` (debug helpers), and `gen/run.py`,
`gen/load_cases.py`, `gen/modify_cases.py`. `python3 gen/run.py` builds the probe,
runs every case through Go and rewrites these fixture files.

`corpus.jsonl`: build the probe (`go build -o bin/probe ./cmd/probe`), then
`python3 features.py > f.jsonl`, `python3 corpus.py 6000 7 > r.jsonl`,
`python3 interp.py 1 3000 > i.jsonl`; run each through `bin/probe loadb` (with
`PROBE_WORK` set) and `cargo run --release --example load_probe`, and pack with
`python3 pack_corpus.py tests/fixtures/corpus.jsonl f.jsonl go_f.jsonl rs_f.jsonl ...`.
