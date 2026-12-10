# Front-door harness (DynamoDB production-style endpoints)

    cargo build --example mockserver --manifest-path rust/drivers-dynamo-rs/Cargo.toml
    python3 rust/drivers-dynamo-rs/tests/frontdoor/run.py [results.json] [-j 3] [--only case,...]

Go `./tbls` vs the Rust front door for every offline case of `../fixtures/aws/cases`
(scripted DynamoDB / STS / SSO / OIDC / IMDS / container endpoints over HTTPS with
`AWS_CA_BUNDLE`, CONNECT proxies via `HTTPS_PROXY`, `AWS_ENDPOINT_URL`), fresh servers per
command, real clock (SigV4 dates and signatures, invocation ids and time stamps
normalized; retry backoffs really sleep). Case ports are fixed and distinct, so cases run in
parallel.

`adversarial.py` (independent verification, 2026-12-10): 31 variants of the offline cases
that run.py does not cover (CA bundle as a directory / empty file, `SSL_CERT_FILE` /
`SSL_CERT_DIR` instead of `AWS_CA_BUNDLE`, endpoint URLs without scheme / with userinfo,
query, an escaped path, an opaque path, upper-case scheme, a bad IPv6 literal or an IP not in the certificate,
`AWS_ENDPOINT_URL_DYNAMODB` over `AWS_ENDPOINT_URL`, refused / malformed proxies,
`NO_PROXY`, lower-case proxy variables, loopback proxy bypass, DSN vs `AWS_REGION`,
defaults modes, `AWS_MAX_ATTEMPTS` 0/1 on 500s, credentials file as a directory, a `diff`
against json://), server ports moved to 23100+. Result: 404 steps, 383 identical, 21
declined (`lint -c` map order), 0 different. It found one difference, fixed in
`crates/awscore/src/client.rs`: an endpoint Go parses as opaque (`AWS_ENDPOINT_URL=localhost:8000`)
becomes `localhost:///` in Go's request URL (resolveEndpointV2Middleware copies only scheme,
host, path and raw path); the port had kept the opaque part.
