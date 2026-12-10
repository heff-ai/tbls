# Fixtures

Generated from the real Go package by the probe in `generator/` (`main.go.txt`,
`synth.py.txt`, `gen.py.txt`). To regenerate, copy them to a scratch Go module outside the
repo whose `go.mod` is tbls' `go.mod` with the module renamed and
`replace github.com/k1LoW/tbls => /path/to/tbls`, then `go build -o probe . && python3
synth.py && python3 gen.py` (paths at the top of `gen.py`).

- `roundtrip/<name>.input.json`: input; `.indent.golden` / `.compact.golden`: Go output of
  `output/json` after `Decode` + `Repair`; `.meta.json`: Go errors and pointer-graph dumps.
  `unsupported.txt`: inputs the port must answer with `Error::Unsupported`.
  `duplicates.txt`: inputs skipped because their bytes equal an earlier input.
- `ops/<name>.spec.json` / `.expected.json`: step lists and the Go results.
- `wildcard.tsv`: go-wildcard `Match` table.
- `go-tests/test_repair.golden`: `testdata/test_repair.golden` used by the ported TestRepair.
