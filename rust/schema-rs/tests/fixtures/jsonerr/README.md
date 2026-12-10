# JSON error corpus (`tests/json_errors.rs`)

Go 1.27.3 `json.NewDecoder(r).Decode(&schema.Schema{})` + `Repair` + `output/json` (what
`datasource.AnalyzeJSON` and `tbls out json://...` do) over a mutation corpus: every
truncation, byte substitutions and insertions, bad escapes, invalid UTF-8, control characters,
wrong JSON types at every path of a full schema, case-folded / escaped / duplicate keys with
Go's merge semantics, unknown fields, trailing data, huge numbers, nesting depth, runes cut by
jsontext's 64/128/... byte read buffer, and random local multi-mutations.

- `cases.tsv`: `@<text>` lines are the interned Go error texts (`#<n>` refers to the n-th);
  case lines are `name \t base \t splice \t kind \t want`. `base` `-`: `splice` is the whole
  input; `0`/`1`: `splice` `start:end:bytes` replaces `bases.json` line `base` bytes
  `start..end` (`_`: no change). Bytes: printable ASCII, `\\`, `\xNN`, `\r<count>*<byte>`
  runs. `kind`/`want`: `ok <fnv1a64 of the compact output>`, `decode #n`, `repair #n`,
  `panic <text>` (a Go panic or fatal stack overflow: the port must decline).
- Regenerate: copy `probe.go.txt` to `main.go` in a scratch module whose `go.mod` is tbls'
  `go.mod` renamed, with `replace github.com/k1LoW/tbls => /path/to/tbls`; build it with
  tbls' tags; `python3 corpus.py corpus.b64 corpus.names`, `./probe < corpus.b64 >
  corpus.go.jsonl`, `python3 pack.py corpus.b64 corpus.names corpus.go.jsonl .`.
