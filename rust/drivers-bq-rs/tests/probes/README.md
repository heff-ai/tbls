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

## Front door (end to end, `rust/app/target/debug/tbls`)

`frontdoor.py` runs every scenario of `../fixtures/cases` through the real front door (cobra-rs
→ cmd-rs → `source.rs` → this crate) and Go `./tbls`, over the command matrix of
`rust/scripts/frontdoor_matrix.py`: `out -t json/yaml/md/dot/plantuml/mermaid/config/xlsx/svg/png`,
`doc` (default SVG, again without `-f` = the "already exists" error, `-f`, `-t mermaid`,
`-t png`), `diff` (own doc, another source's doc, two DSNs), `lint` (config with every rule;
the same without `unrelatedTable`, whose Go output order is random with 2+ hits; `lint DSN
DOC`), `ls`, `coverage` (text and JSON), and `out`/`doc`/`diff`/`ls`/`lint` from a config file
whose `dsn:` is the `bq://`/`bigquery://` DSN. Each command gets a fresh fakebq, and its
recorded requests (incl. token exchanges) are compared as well as stdout, stderr, exit code
and every written file (ER images: exist and decode, ADR-013; xlsx: contents, ADR-015).

```sh
# fakebq built as above; optional emulators:
docker run -d --name fdbq -p 19050:9050 -v $PWD:/data ghcr.io/goccy/bigquery-emulator:latest \
    --project=proj --data-from-yaml=/data/emu_data.yaml
python3 emu_setup.py http://127.0.0.1:19050          # the DDL view + described table
docker run -d --name fdspan -p 19010:9010 -p 19020:9020 gcr.io/cloud-spanner-emulator/emulator
python3 ../../../drivers-spanner-rs/tests/fixtures/emulator/setup.py http://localhost:19020
cargo build --manifest-path ../../../app/Cargo.toml
python3 frontdoor.py $P/fakebq /tmp/fd-bq.json -j 2 --emulator 127.0.0.1:19050 --spanner localhost:19010
python3 frontdoor.py $P/fakebq /tmp/fd-bq-frozen.json --only emu_doc_ds,emu_out_ds,emu_out_empty,emu_out_missing,emu_out_noproject
docker rm -f fdbq fdspan
```

`--emulator` sends the `emu_*` cases to the live emulator instead of their frozen responses.
`--spanner` adds `diff bq:// span://`, `diff span:// bq://` and `diff span://…?creds=A bq://`
(the BigQuery DSN has no `creds=`: Go's `os.Setenv` from the Spanner DSN must still apply,
so the token exchange uses A's refresh token) in one process; `diff bq://…?creds=A bq://…`
checks the same between two BigQuery DSNs.

Result (2026-12-10, front door built from this tree): 2,114 steps, 2,084 identical, 30
declined, 0 mismatched; frozen `emu_*` (no `--emulator`): 165 steps, 163 identical, 2 declined,
0 mismatched. `token_500` (token endpoint answers 500, retried forever by both) runs 4
commands with a 30 s timeout and compares the distinct requests.
