# Fixtures

Expected outputs come from the real Go code: `datasource.Analyze(config.DSN{URL: dsn})`
(`mongo.Connect` + `Ping` with mongo-go-driver v1.17.10, `drivers/mongodb` New + Analyze), then
`output/json`, before any config is applied. Server: the compose `mongo:4.4.18` on
`localhost:27017` (`mongoadmin`/`secret`, `authSource=admin`).

- `js/<case>.js`: a case. `// dsn: <url>` lines are the URLs analyzed (index `i` in file
  order); the file is run with the legacy `mongo` shell inside the container. Cases create only
  `tblsm_*` databases and users defined on `tblsm_auth`; `00_test` and `01_errors` only read
  (the compose `test` database, and `admin`).
- `expected/<case>.<i>.golden` / `.inline.golden`: `output/json` indented / inline;
  `.extra`: one JSON array per column `[table, column, occurrences, percents as IEEE-754 bits]`
  (fields `output/json` does not print); `.error`: Go's `err.Error()`.
- `unsupported.txt`: `<case>.<i>` the port must answer with `Error::Unsupported` (their
  `.error` file holds one Go output; the text contains a random session id, so Go's text
  changes on every run).

The live test re-creates each case's databases, so MongoDB assigns new collection UUIDs and
`listCollections` (catalog order, i.e. UUID order on 4.4) may list the collections in another
order than when Go ran. The test asks the server for today's order with the mongo shell and
puts the expected tables in that order (through schema-rs, after checking that schema-rs
writes the Go file back byte for byte) before the byte comparison.

## Regenerating

Copy `generator/main.go.txt` to `main.go` and `generator/gen.py.txt` to `gen.py` in a scratch
Go module outside the repo whose `go.mod` is tbls' `go.mod` with the module renamed, plus
`require github.com/k1LoW/tbls v0.0.0` and `replace github.com/k1LoW/tbls => /path/to/tbls`,
then

    GOFLAGS=-mod=mod go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o probe .
    python3 gen.py /path/to/tbls/rust/drivers-mongodb-rs [case ...]

`gen.py` drops every `tblsm_*` database (and the `tblsm_auth` users), runs the case, analyzes
each URL 5 times, writes the first result, reports the URLs whose output varied, and drops
everything again.

## Scripted servers, SRV, connection strings, live topologies

- `mock/cases.txt`, `mock/expected/<n>.json`, `mock/unsupported.txt`: DSNs run against the
  scripted servers of `tests/support/mock.rs` (`cargo run --example mockmongo -- <scenario>
  <log>` serves a scenario for the Go probe and writes the requests it records). Each
  expected file holds Go's error (`Average RTT` values replaced by `<rtt>`), `output/json`,
  the extras, the normalized requests and, for MONGODB-AWS, Go's final payloads with the
  server nonces. Regenerate with `generator/gen_mock.py.txt <crate dir> <go probe>` (add
  `--rust` to compare the Rust probe without writing). TLS cases use `tls/` (test-only
  certificates: CA, localhost server, other host, OCSP-responder server, RSA and EC client
  certificates, an encrypted key with password `secret`); DSNs name them relative to the
  crate directory, where Go and the tests run.
- `srv/cases.txt`, `srv/expected/<n>.json`: `mongodb+srv` DSNs. Go side:
  `generator/srv_main.go.txt` built as a slim probe, run by `generator/gen_srv.py.txt` in a
  mount namespace whose `/etc/resolv.conf` is `nameserver 127.0.0.1`, with
  `cargo run --example mockdns -- 127.0.0.1:53` serving `tests/support/dns.rs`'s zone.
- `uri/uris.txt`, `uri/expected.json`: connection strings whose outcome is decided before a
  server answers (`generator/gen_uri.py.txt`).
- `live/setup.sh`, `live/dsns.txt`, `live/expected.json`: the TLS-only mongod and the replica
  set of `tests/live.rs` (`generator/gen_live.py.txt`).

## MONGODB-AWS credential providers (`tests/aws.rs`)

- `aws/cases.json` (written by `generator/gencases_aws.py.txt <crate dir>`): name, DSN (the
  `standalones` scenario's MONGODB-AWS server, localhost:37123), `env` (`$TMP` per-case scratch
  directory, `$FIXTURES` = `tests/fixtures/aws`), `files`, `servers` (one proxy on
  127.0.0.1:37180 that answers `CONNECT` with TLS for `sts.amazonaws.com` and serves plain
  absolute-form requests for `169.254.170.2` / `169.254.169.254`; `hang` replies answer nothing
  for 15 s), `creds` (access key, secret and `X-Amz-Security-Token` the final message must be
  signed with) and `t` (the token it carries).
- `aws/certs/`: the scratch CA and server certificate (copied from drivers-dynamo-rs;
  `generator/gencerts_aws.go.txt` regenerates them).
- `aws/expected/<case>.json`: Go's `error` / `json` / `extra`, the MongoDB `requests`, the AWS
  `http` requests (raw, `RoleSessionName=<uuid>` for the random session name) and `aws` (the
  final payloads and server nonces).
- `aws/unsupported.txt`: cases the port must decline.

Regenerate: `cargo build --examples`, then
`python3 generator/gen_aws.py.txt <crate dir> <go probe> [case ...]` with the probe of
`generator/main.go.txt` (it starts `examples/mockmongo standalones` and `examples/mockaws` per
case and runs the probe with exactly the case's environment).
