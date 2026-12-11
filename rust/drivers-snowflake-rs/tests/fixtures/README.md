# Fixtures of drivers-snowflake-rs

- `scenarios/*.json`: what the scripted endpoint (`tests/common/mock.rs`, also
  `cargo run --example mock -- <scenario> <port-file> <log-file>`) answers. Written by
  `generator/gen_main.go.txt` (Go; Arrow IPC streams encoded with arrow-go v18.4.0, the version
  gosnowflake uses; the TPCH_SF1 schema is read from `sample/snowflake/*.md`).
- `cases.json`: case name, scenario, DSN template (`$PORT$`, `$PRIVKEY$` = `jwt_key.pkcs8.b64url`),
  environment of the Go run.
- `expected/<case>.json`: what the Go probe (`generator/probe_main.go.txt`: tbls'
  `datasource.Analyze` + `output/json`, built with tbls' release tags
  `timetzdata sqlite_fts5 sqlite_json1 minicore_disabled`) printed (`error`, `json`,
  `json_inline`), wrote to stderr, and sent to the endpoint (`requests`, as the mock logged
  them).
- `dsn/corpus.json` (`generator/gen_dsn.py`) and `dsn/expected.json`: gosnowflake `ParseDSN`
  results (`probe parsedsn`, `generator/probe_parsedsn.go.txt`).

## Regenerate

The probe lives outside the repository (a Go module with
`replace github.com/k1LoW/tbls => /home/user/tbls` and tbls' `go.mod` requirements):

```sh
P=<scratch>/probes/drivers-snowflake-rs          # main.go, parsedsn.go, gen/main.go from generator/
go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o $P/probe $P
(cd $P && go run ./gen /home/user/tbls/rust/drivers-snowflake-rs/tests/fixtures)
cargo build --example mock --manifest-path rust/drivers-snowflake-rs/Cargo.toml
python3 $P/run_cases.py            # expected/*.json (cases run with SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true)
python3 $P/gen_dsn.py && <probe parsedsn over dsn/corpus.json>   # see run in the crate history
```

`generator/doc.sh` reproduces `sample/snowflake` with Go `tbls doc` and with the Rust front
door; `generator/https_check.sh` (+ `tlsproxy.py`, a test CA made with openssl) runs Go and
Rust over HTTPS.

## Probe fixtures (2026-12-11)

- `scenarios/arrow_types.json`: one-column Arrow IPC streams of every column type gosnowflake
  converts (`generator/gen_arrow_types.go.txt`, arrow-go v18.4.0; build it in a module with
  that requirement and redirect its stdout here), used by `tests/frontdoor/probe_auth.py`.
- `generator/ocspfront.go.txt`: the TLS front with OCSP responder, OCSP cache server and CRL
  endpoints for the OCSP/CRL cases of `probe_auth.py`.
