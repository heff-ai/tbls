# Fixtures

Recorded from the real Go packages (`output/yaml`, `output/config`, `config`, `schema`)
by the probe in `generator/` (copied as `.txt` so no Go/Python tooling picks them up).

To regenerate: make a scratch Go module outside the repo whose `go.mod` is tbls' `go.mod`
with the module renamed and `replace github.com/k1LoW/tbls => /path/to/tbls`; put
`probe_main.go.txt` in `probe/main.go` and `dumpts_main.go.txt` in `dumpts/main.go`, build
them (`go build -o probe/probe ./probe`), then `python3 gen.py` (writes `inputs/`,
`cases.jsonl`) and `python3 run.py` (runs the probe with an empty environment, writes
`expected.jsonl`, `blobs.jsonl`).

- `cases.jsonl`: one case per line: a schema (`schema`: file under `inputs/schemas`, or
  `template` + `value`: `inputs/templates/<slot>.json` with `"@@V@@"` replaced by the JSON
  string of `value`), an optional config (`inputs/configs`, loaded like `tbls out -c`), the
  DSN argument, whether `ModifySchema` runs, and which outputs to make (`yaml`: `out -t
  yaml`, `table`: `OutputTable`, `cfg`: `out -t config`).
- `expected.jsonl`: the Go results: `{"h": "<fnv1a64>-<len>"}` for an output, `{"e": msg}`
  for an error (`err.Error()`), `{"crash": true}` where Go overflows its stack;
  `load_err`/`schema_err`/`modify_err` mark cases Go rejects before the output (skipped).
- `blobs.jsonl`: the full text of every non-synthetic output, by hash (shown on mismatch).
- `inputs/templates/`: the synthetic schema with the tricky value in one slot (`all`: every
  slot). The values are hand-picked edge cases (quoting rules, numbers, timestamps, line
  breaks of every kind, indicators, control and Unicode space characters) and 2000 seeded
  random strings.
- `go/`: `testutil.NewSchema` as JSON (`dumpts`) and the Go goldens
  `testdata/yaml_output_schema.golden` and `testdata/config_test.yml.golden`.
- `app-cases/`: copies of the recorded CLI cases `out-<db>-{yaml,config,json}` from
  `rust/app-cases` (14 databases).

`fuzz2.py.txt` builds bigger random corpora into a scratch directory; run them with
`OUTPUT_YAML_FIXTURES=<dir> cargo test --release --test differential`.
