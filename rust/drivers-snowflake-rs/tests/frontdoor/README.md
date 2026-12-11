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

`probe_auth.py` (2026-12-11): the Go probe (`tests/fixtures/generator/probe_main.go.txt`) vs
`examples/analyze` for the authenticators, caches, proxies, result types, chunk failures, OCSP
and CRL cases (see the crate README, Proof). Needs the probe (`PROBE`), `TLSFRONT` and
`OCSPFRONT` (build `tests/fixtures/generator/ocspfront.go.txt` as its header says), and
`cargo build --example analyze --example mock`. `--list`, `--only a,b`.

`adversarial_adr019.py` (independent ADR-019 verification, 2026-12-11): Go with platform
detection on (run.py runs almost every case with it off) vs the front door, over 6 commands
(`out -t json|config`, `doc`, `diff`, `ls`, `lint -c`) for 39 variants: every scenario family
(auth, login/query errors, retries, session renewal, query polling, chunks, gzip, HTTPS with
telemetry enabled, untrusted CA), detector environments (Azure Functions with and without
`IDENTITY_HEADER`, Cloud Run job, Lambda, GitHub Actions), kill-switch spellings,
`SF_TELEMETRY_DISABLE_CONNECTION_SHAPE`, `AWS_CSM_ENABLED`, and the AWS configuration Go's
detection reads (missing profile, malformed or directory config, IMDS disabled, keys without
region, bad retry mode, `credential_process`). Result: 234 steps, 202 identical, 32 declined
(`lint -c` map order, `edge_*` doc), 0 different; Go sent 408 `/telemetry/send` uploads and
detected a platform in 396 logins, the front door neither. The one behaviour left out of the
comparison is Go running a profile's `credential_process` during detection and showing its
stderr (7 lines); with the kill switch Go does not either (ADR-019).
