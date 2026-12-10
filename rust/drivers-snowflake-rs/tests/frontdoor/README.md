# Front-door harness (Snowflake)

`run.py`: Go `./tbls` vs the Rust front door (`rust/app/target/debug/tbls`) against the
scripted Snowflake endpoint, one fresh mock per command (see the crate README, Proof).

    cargo build --example mock --manifest-path rust/drivers-snowflake-rs/Cargo.toml
    cp rust/scripts/tlsfront.go.txt <dir>/main.go && (cd <dir> && go mod init tlsfront && go build)
    TLSFRONT=<dir>/tlsfront python3 rust/drivers-snowflake-rs/tests/frontdoor/run.py [results.json] [-j 2] [--only case,...]

Shared pieces: `rust/scripts/frontdoor_matrix.py` (command matrix, comparison),
`rust/scripts/frontdoor_cloud.py` (cases, parallel runs), `rust/scripts/tlsfront.go.txt`
(CONNECT proxy + TLS terminator with a throw-away CA). Exit status 1 on any difference, or
if the front door sent a `/telemetry/send` request (ADR-019).

`adversarial.py` (independent verification, 2026-12-10): variants run.py does not cover:
platform-detection environment (detector variables, AWS IMDS / endpoint / credential
settings: Go detects, the front door sends `["disabled"]`, ADR-019), proxy rules (loopback
and `localhost` bypass of `HTTP_PROXY`, refused and malformed `HTTPS_PROXY`), error scenarios
and telemetry over HTTPS, `ocspFailOpen` with an untrusted CA, `tracing`, session and
heartbeat options, a bad `loginTimeout`, lower-case database/schema, `dsn.tls` config and a
`diff` against json://. Result (first 20 variants): 262 steps, 199 identical, 63 declined
(`tracing` levels: gosnowflake logging is not ported, 39; OCSP opt-in, 13; `lint -c` map
order), 0 different; the AWS platform variants added later: 0 different.
