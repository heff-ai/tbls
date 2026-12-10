# Go oracles for drivers-bq-rs

Go sources are stored as `*.go.txt` so tbls' Go module does not build them.

Set up (outside the repository):

```sh
P=/tmp/bqprobe; mkdir -p $P/go/{fakebq,jsoncheck,typegen,retrychk}
sed 's#^module github.com/k1LoW/tbls#module bqprobe#' /home/user/tbls/go.mod > $P/go/go.mod
printf '\nrequire github.com/k1LoW/tbls v0.0.0\n\nreplace github.com/k1LoW/tbls => /home/user/tbls\n' >> $P/go/go.mod
cp /home/user/tbls/go.sum $P/go/
for n in fakebq jsoncheck typegen retrychk; do cp $n.go.txt $P/go/$n/main.go; done
cd $P/go
GOFLAGS=-mod=mod go build -o ../fakebq ./fakebq
GOFLAGS=-mod=mod go build -ldflags=-checklinkname=0 -o ../jsoncheck ./jsoncheck
GOFLAGS=-mod=mod go run ./typegen > ../types.json     # -> tests/fixtures/gotypes.json, then gen_types.py
cp ../../*.py $P/                                     # e2e.py cmp.py gen_*.py (edit P= at the top)
```

- `fakebq.go.txt`: scripted BigQuery REST server + OAuth token endpoint behind an HTTPS MITM
  proxy (test CA written to `-ca`), so the unmodified `./tbls` reaches it with
  `HTTPS_PROXY` + `SSL_CERT_FILE`; `upstream` forwards unmatched calls to the
  goccy/bigquery-emulator.
- `e2e.py <case> <result> [go|rust|both]`: runs `./tbls out -t json` / `tbls doc -f` and the
  `bqtbls` example through fakebq; `cmp.py results/*.json` compares stdout, exit status,
  docs and every recorded request (method, host, URI, headers, body).
- `gen_cases.py` / `gen_samples.py`: the scenarios in `tests/fixtures/cases`
  (`gen_samples.py <dir> svg` gives the SVG-ER variant used for the Go-vs-`sample/` check).
- `jsoncheck.go.txt`: `json.Unmarshal` into `**bq.Dataset|TableList|Table` plus the client's
  `bqTo*` conversions (via `go:linkname`), and `googleapi.CheckResponseWithBody`;
  `gen_corpus.py <seed> <n>` makes `tests/fixtures/json/corpus.jsonl`, `jsoncheck <
  corpus.jsonl > go.jsonl`.
- `typegen.go.txt` + `gen_types.py`: `src/gotypes.rs` from a `reflect` dump of the types.
- `retrychk.go.txt`: `retryableError` on JSON decoding errors (none are retried).
