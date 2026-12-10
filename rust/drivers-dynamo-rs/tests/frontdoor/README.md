# Front-door harness (DynamoDB production-style endpoints)

    cargo build --example mockserver --manifest-path rust/drivers-dynamo-rs/Cargo.toml
    python3 rust/drivers-dynamo-rs/tests/frontdoor/run.py [results.json] [-j 3] [--only case,...]

Go `./tbls` vs the Rust front door for every offline case of `../fixtures/aws/cases`
(scripted DynamoDB / STS / SSO / OIDC / IMDS / container endpoints over HTTPS with
`AWS_CA_BUNDLE`, CONNECT proxies via `HTTPS_PROXY`, `AWS_ENDPOINT_URL`), fresh servers per
command, real clock (SigV4 dates and signatures, invocation ids and time stamps
normalized; retry backoffs really sleep). Case ports are fixed and distinct, so cases run in
parallel.
