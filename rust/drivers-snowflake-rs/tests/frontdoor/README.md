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
