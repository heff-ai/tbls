# Fixtures

Expected outputs come from the real Go code: `datasource.Analyze(config.DSN{URL: dsn})`
(`config.LoadDefaultConfig` + `AWS_ENDPOINT_URL` with aws-sdk-go-v2 v1.48.0 / config v1.33.18,
`service/dynamodb` v1.74.0, `drivers/dynamo` New + Analyze), then `output/json`, before any
config is applied. Server: the compose `amazon/dynamodb-local` (`-inMemory`, no `-sharedDb`)
on `localhost:18000`.

DynamoDB Local keeps one database per access key and region, so every case has its own access
key (letters and digits only; DynamoDB Local rejects others) and never sees the compose tables,
except `00_compose`, which only reads the compose tables of access key `dummy`
(`testdata/ddl/dynamodb.sh`).

- `cases/<case>.json`: `access_key`, `region`, `tables` (CreateTable inputs, created in
  `region`), `generate` (`count` tables named `<prefix>000`... in `region`), and `dsns`: each
  `dsn` is analyzed with the environment `AWS_ACCESS_KEY_ID=<access_key>`,
  `AWS_SECRET_ACCESS_KEY=dummy`, `AWS_ENDPOINT_URL=http://localhost:18000` over the process
  environment, then its `env` (`$FIXTURES` = this directory), minus its `unset`.
- `aws/`: shared config / credentials / CA bundle files some DSNs point to.
- `expected/<case>.<i>.golden` / `.inline.golden`: `output/json` indented / inline;
  `.error`: Go's `err.Error()`.
- `unsupported.txt`: `<case>.<i>` the port must answer with `Error::Unsupported` (an API error
  whose Go text holds a random request id; a shared config `endpoint_url`;
  `AWS_ENDPOINT_URL_DYNAMODB`).
- `generator/sigv4.go.txt`: prints aws-sdk-go-v2's SigV4 `Authorization` values used by the
  `sigv4` unit test.

## Regenerating

Copy `generator/main.go.txt` to `main.go` and `generator/gen.py.txt` to `gen.py` in a scratch
Go module outside the repo whose `go.mod` is tbls' `go.mod` with the module renamed, plus
`require github.com/k1LoW/tbls v0.0.0` and `replace github.com/k1LoW/tbls => /path/to/tbls`,
then

    GOFLAGS=-mod=mod go build -tags "timetzdata sqlite_fts5 sqlite_json1 minicore_disabled" -o probe .
    python3 gen.py /path/to/tbls/rust/drivers-dynamo-rs [case ...]

`gen.py` deletes the case's tables, creates them, analyzes each DSN 3 times, writes the first
result, reports DSNs whose output varied, and deletes the tables again.
