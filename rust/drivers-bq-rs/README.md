# drivers-bq-rs

Pure-Rust port of tbls `drivers/bq/bq.go` and the BigQuery half of `datasource/gcp.go`
(`AnalyzeBigquery`, `NewBigqueryClient`), as built with `cloud.google.com/go/bigquery` v1.86.2,
`google.golang.org/api` v0.304.0 (`bigquery/v2`), `cloud.google.com/go/auth` and Go 1.27.3.
There is no Go runtime and no C, FFI or WASM. Errors are `schema_rs::Error::Go(exact text tbls
prints)` or `Error::Unsupported(reason)` (since wave 11 only Go's recorded crashes and
what gcpauth / gohttp pass on); an unsupported case is never a silent
difference.

## API

```rust
// What datasource.AnalyzeBigquery does after datasource-rs parsed the DSN:
pub fn analyze_bigquery(project_id: &str, dataset_id: &str, schema_name: &str,
                        env: &[(String, String)]) -> schema_rs::Result<Schema>;
// The same, with test knobs (endpoint override, auth context, retry sleeper, attempt cap):
pub fn analyze_bigquery_with(project_id, dataset_id, schema_name, env, opts: Options) -> Result<Schema>;
pub struct Options { pub endpoint: Option<String>, pub ctx: Option<gcpauth::Ctx>,
                     pub sleeper: Option<api::Sleeper>, pub max_attempts: Option<usize> }
pub struct Bigquery;  // Bigquery::new(project, dataset, env, opts)?.analyze(&mut s)?, .info()
pub fn info() -> schema_rs::Driver;              // name "bigquery", dict Comment -> Description
pub fn process_ctx(env) -> gcpauth::Ctx;         // GoHttpTransport + process env + DSN overlay
```

`Options::default()` is exactly tbls. Tbls has no endpoint option, so `endpoint` is for tests
only.

### Glue (cmd-rs `source.rs`, datasource-rs)

datasource-rs already returns `Analysis::Bigquery { project_id, dataset_id, schema_name, env }`
for `bq://` and `bigquery://` DSNs. Here `env` holds what Go `os.Setenv`s from
`creds=` / `credentials=` / `google_application_credentials=`. Add this arm next to the DynamoDB
one:

```rust
Analysis::Bigquery { project_id, dataset_id, schema_name, env } => {
    return Ok(drivers_bq_rs::analyze_bigquery(&project_id, &dataset_id, &schema_name, &env)?);
}
```

Then `c.modify_schema(&mut s)` runs as for every other source. On `Error::Go(m)`, print `m`
(`fmt.Println(err)`, exit 1). `Error::Unsupported` is a recorded Go crash (D7) or an
inherited internal case. Add
`drivers-bq-rs = { path = "../drivers-bq-rs" }` to cmd-rs. `gcpauth` keeps its process state
in `ProcessState::global()`, so one process means one auth state, as in Go.

## What is reproduced

- **Client construction.** gcpauth does credentials: ADC, credential files,
  `GOOGLE_APPLICATION_CREDENTIALS_JSON`, impersonation, quota project, universe domain, with
  `bigquery: constructing client: ` where Go adds it. The endpoint is
  `https://bigquery.<GOOGLE_CLOUD_UNIVERSE_DOMAIN|googleapis.com>/bigquery/v2/`.
  `detect.ProjectID` only reacts to the sentinel.
- **Calls, in tbls' order.** First `datasets.get`. Then `tables.list` with Go's iterator: a
  page is fetched whenever the buffer is empty, `pageToken=` is always sent (empty on the first
  page), and empty pages that carry a token are followed. Each listed table gets a `tables.get`,
  using the project, dataset and table IDs from its `tableReference`.
- **Requests.**
  - Query: `alt=json&prettyPrint=false`, with `pageToken` sorted in.
  - Path: `{+var}` reserved URI-template expansion into `Path`/`RawPath`, then Go's
    `EscapedPath`. So `?` and `#` in an ID make Go escape the whole path, and `/` stays a path
    separator. That last one is a Go bug, kept.
  - Headers: `User-Agent: gcloud-golang-bigquery/1.86.2`, `Authorization`,
    `X-Goog-User-Project`, and `Accept-Encoding: gzip`, which gohttp adds with transparent
    gunzip. Go also sends `X-Goog-Api-Client`; the port does not (ADR-019, below).
- **Responses.**
  - Decoding is `json.Unmarshal` into the Go types, as Go 1.27's json/v2-backed v1 does it.
    `src/gotypes.rs` is generated from a `reflect` dump of the 183 reachable types. All decode
    rules and error texts (merges, `,string` ints, gensupport floats and the rest) are listed
    in `src/gojson.rs`.
  - The `bqTo*` conversions follow, including their errors (`bigquery: invalid access value`,
    base64 `illegal base64 data at input byte N` in Bigtable qualifiers) and their panics, which
    print Go's `panic:` line and exit 2 (D7).
- **Errors.**
  - `googleapi.CheckResponseWithBody`: the JSON object form and the `[...]` array form, the
    `Error()` text, `Details` re-encoded the way `json.Encoder` does with `SetIndent("", "  ")`
    (sorted keys, HTML escaping, Go float format), `TrimSpace`, and the partial body when a
    body read fails.
  - 304 and 204 handling. `*url.Error` texts `Get "<url>": ...`, both for transport failures
    and for per-request auth failures.
- **`runWithRetry`.** gax backoff of 1s, x2, max 32s with full jitter, and it never gives up,
  because tbls' context never ends. Retried:
  - `backendError` and `rateLimitExceeded` reasons, and codes 500/502/503/504 (the JSON code
    when present);
  - `connection refused` / `connection reset`, `i/o timeout`, TLS handshake timeouts, and
    `io.ErrUnexpectedEOF` (truncated bodies);
  - auth errors that gcpauth marks retryable.
- **Driver (`bq.go`).**
  - Dataset description and labels: `k:v`, stable-sorted.
  - Table name: `strings.Split(FullID, dataset+".")[1:]` joined.
  - Columns: nested `RECORD`s become `a.b.c`, and `Nullable = mode != REQUIRED`.
  - Views get `ReferencedTables` from `ddl.ParseReferencedTables`; a name that is not found
    becomes an external table.

## Client identification (ADR-019, applied 2026-12-11)

| Field | What Go sends | Why it is not required | What Rust sends |
|---|---|---|---|
| `X-Goog-Api-Client` on every API call | `gl-go/1.27.3 gccl/1.86.2` | client usage metrics; the BigQuery API does not require it | nothing |
| `X-Goog-Api-Client` on the external-account STS token exchange (gcpauth) | `gl-go/1.27.3 auth/unknown google-byoid-sdk source/<file\|url> sa-impersonation/<bool> config-lifetime/<bool>` | describes the user's credential configuration | nothing |
| `User-Agent` | `gcloud-golang-bigquery/1.86.2` | static client name and version | kept |

Proof: `tests/replay.rs` removes only `X-Goog-Api-Client` from Go's recorded API requests (65
scenarios, 311 requests, everything else compared) and checks the port sends none;
`tests/probes/frontdoor.py` and `tests/probes/logcmp.py` do the same on Go's side only.

## Logging (`GOOGLE_SDK_GO_LOGGING_LEVEL`, ADR-019: user-configurable logging is kept)

`GOOGLE_SDK_GO_LOGGING_LEVEL=debug|info|warn|error` (any case; other values: off) turns on
gax-go's `internallog` JSON logger on stderr, through `crates/goslog` (`src/logging.rs`).
BigQuery's reachable paths only log at debug level:

- `api request` (`doRequest`, after `http.NewRequest`, before the auth transport fetches a
  token): `method`, `url`, the call's headers (`User-Agent: google-api-go-client/0.5`; Go
  also lists the `X-Goog-Api-Client` the port does not send), one line per attempt of
  `runWithRetry`;
- `api response` (`Do`, after a 2xx body decoded; a 204 has no payload): status, response
  headers, the body through `map[string]any` (sorted keys, Go's float format);
- the auth library's lines, written by `crates/gcpauth`: `2LO token`, `3LO token`,
  `impersonated token`, `sts token`, `url subject token`, `metadata` request/response
  (x/oauth2 paths such as `GOOGLE_APPLICATION_CREDENTIALS_JSON` log nothing, as in Go).

Proof: `tests/probes/logcmp.py` (Go `./tbls` vs the front door through fakebq, `out -t json`,
levels `debug DEBUG info warn error verbose`): the 60 fixture scenarios: 360 runs identical,
0 declined, 0 mismatches (1,350 log lines); `tests/probes/logcases` (`gen_logcases.py`:
service account 2LO incl. 400 and HTML errors, impersonated_service_account files incl. 403,
external_account with URL subject (text and JSON), STS errors, impersonation, GCE metadata
incl. a 503 retry): 72 runs identical, 0 mismatches. Normalized only where Go is not
deterministic: timestamps (RFC 3339 shape checked), `Date` headers, header member order (a
Go map), JWT `iat`/`exp`/signatures, the fake's port.

## Wave 11 (2026-12-11): what happens where the port used to decline

- **Go would crash (nil dereference panics).** A `null` body or `null` element in `tables`,
  `access`, schema `fields`, Bigtable `columnFamilies`/`columns`, `foreignKeys` or
  `columnReferences`; a table-list entry without `tableReference`; a foreign key without
  `referencedTable`; an access `dataset` entry without `dataset`: Go's first line, exit 2
  (D7, `godiag`).
- **Logging** in any local zone: where gohttp's zone reader cannot give `time.Local` (a `TZ`
  zone only Go's embedded tzdata has, an invalid `TZ`), log-line times come from
  `tbls_expr::gotime` (Go's `initLocal` with `timetzdata`).
- **Universe domain** with any characters: the endpoint `https://bigquery.<ud>/bigquery/v2/`
  and `googleapi.ResolveRelative` (`resolve_relative`); a base URL Go cannot parse makes Go
  panic (`failed to parse "<base>"`, D7). A value that is not UTF-8 is read with U+FFFD for
  its invalid bytes (Go keeps the bytes; the host then fails to resolve in both).
- **Project detection** (`bq://*detect-project-id*/...`): `detect.ProjectID` with tbls'
  options: `GOOGLE_CLOUD_PROJECT`, else the `project_id` of `GOOGLE_APPLICATION_CREDENTIALS_JSON`
  or of the default credentials file (none for impersonation or a client-secrets file), else
  the metadata server's project on GCE; else `unable to detect projectID, please refer to docs
  for DetectProjectID`. `fetching creds: ...` for a credential error.
- **Redirects**: followed as `http.Client` does (at most 10, `Referer`, the first request's
  headers), with the auth transport's `Authorization` on every hop.
- **Non-UTF-8 bodies**: success bodies decode with U+FFFD as `encoding/json` does; error
  bodies are shown with U+FFFD where Go prints the raw bytes.
- **gensupport float fields**: a saved type error wins over a later float error (json/v2's
  legacy order); a type error inside those objects is reported with the outer path (Go's
  text comes from the inner `Unmarshal`; a malformed response, exit 1 in both). Plain
  `float64` fields decode as Go does.
- **Retries**: Go retries until the context ends (never, for tbls), as the port does; the
  `max_attempts` test knob stops with the last error.
- **Inherited from other crates (their owners close them).**
  - gcpauth: gdch, AWS/executable/X.509 external accounts and its other listed cases. See
    crates/gcpauth/README.md.
  - mTLS and S2A (P6R): the transport presents the certificate_config.json / SecureConnect
    client certificate, uses the mTLS endpoint as `GOOGLE_API_USE_MTLS_ENDPOINT` and the
    certificate source select it, and with `EXPERIMENTAL_GOOGLE_API_USE_S2A` secures its
    connections through S2A (the S2A configuration is fetched at the first connection; a
    failure is that request's `Get "...": <S2A error>` and is tried again on the next
    attempt). The Regional Access Boundary header comes from
    `ClientAuth::regional_access_boundary(url)`. Remotely held client keys (ECP, S2A-issued
    certificates) still fail until gohttp has a remote-signing hook (gcpauth README).
  - gohttp: TLS/HTTP edge cases. See crates/gohttp/README.md.
  - (Former: JSON syntax errors at runes beyond Latin-1 — the scanner now quotes every rune
    with Go's tables; `ddl::parse_referenced_tables` never fails.)
- **One cosmetic difference, not a decline.** Go's transport speaks HTTP/2 to Google, while
  gohttp speaks HTTP/1.1. Requests and responses carry the same content.
- **Retry classification.** gohttp reports error texts only, so the `Timeout()` /
  `io.ErrUnexpectedEOF` chain that `retryableError` walks is derived from the text. This only
  steers retries, never the text that is printed.

## Proof (ADR-008; every comparison 0 mismatches)

| Test | Oracle | Result |
|---|---|---|
| `tests/replay.rs` `replay_matches_go` (offline, no Go, no network) | 65 scenarios recorded from the real `./tbls` (Go 1.27.3) talking to `tests/probes/fakebq.go.txt` through an HTTPS MITM proxy: stdout, exit status, docs, every API request (method, URI, headers) and token requests | 65/65 identical, 311 API requests identical |
| same scenarios, scratch run of both real binaries through the MITM proxy (TLS, proxy, OAuth exchange, gzip; no normalization) | `e2e.py` + `cmp.py` | 60 fake-server + 5 emulator cases: identical (363 recorded requests incl. token exchanges); 0 declines |
| `tests/replay.rs` `sample_docs_reproduced` | the repository's recorded `sample/bigquery_crypto_zcash` and `sample/bigquery_census_bureau_international` docs | 14/14 markdown files byte-identical |
| Go vs recorded samples (scratch) | `./tbls doc` against the fake serving those datasets | 14/14 identical, so the fake responses are faithful |
| `tests/json_corpus.rs` | `tests/probes/jsoncheck.go.txt`: `json.Unmarshal` + the client's `bqTo*` conversions (via `go:linkname`) + `googleapi.CheckResponseWithBody`, over 4,000 random mutations of realistic bodies | 3,930 identical, 47 Go panics declined, 23 documented declines, 0 mismatches |
| goccy/bigquery-emulator (ghcr.io, `sha256:f4e428d2…`) | both binaries through the MITM proxy forwarding to the emulator (nested/repeated records, view made by DDL, table description/labels via PATCH, 404 dataset and project); responses frozen into `tests/fixtures/cases/emu_*.json` | 5/5 identical, also replayed offline |
| Front door (`rust/app/target/debug/tbls`, cobra-rs → cmd-rs → `source.rs`), `tests/probes/frontdoor.py` | Go `./tbls`, both through fakebq per command; all 65 scenarios × the command matrix of `rust/scripts/frontdoor_matrix.py` (`out` in 10 formats, `doc` ×5, `diff` ×4–7, `lint` ×3, `ls` ×2, `coverage` ×2, `-c` config with `dsn:`), `emu_*` live on goccy/bigquery-emulator, plus `diff bq:// span://`, `diff span:// bq://`, `diff span://…?creds=A bq://` and `diff bq://…?creds=A bq://` in one process (Setenv persistence) against the Spanner emulator | 2,114 steps: 2,084 identical, 30 declined, 0 mismatches; frozen `emu_*` again: 165 steps, 163 identical, 2 declined, 0 mismatches |

Front-door declines (30): `lint` with `unrelatedTable` and two or more hits (Go's random map
order; 10 cases incl. `echo_ids`); `crossref`/`fullid` ER images and `doc` (an empty table name gives an empty
`<font></font>`, which Go's Graphviz 12 rejects, see output-gviz-rs; 12); `echo_ids` ER images
and `doc` (graphviz-pure rejects a quoted `/` node id; 6), `ls` (go-runewidth widths; 2).

**What the scenarios cover**

- Labels, nested and repeated records, every table type:
  - view, materialized view, external CSV/Bigtable, snapshot, clone;
  - primary and foreign keys, partitioning, clustering, streaming buffer;
  - a differential-privacy view.
- `FullID` edge cases, cross-dataset references, paging (an empty page with a token, tokens
  with `+/=`, 120 tables over 3 pages).
- Status 204 and 304. Table IDs with spaces, Unicode, `? # / % [ ] ! $ & ' ( ) * + , ; = : @ { } " \` and tab. Dataset escaping.
- Both DSN schemes and all three credential parameters, `GOOGLE_APPLICATION_CREDENTIALS`, and
  the quota project from the file and from the environment.
- Error bodies:
  - 404, 403 with details, multiple errors, the array form, plain text, empty, a code
    mismatch, whitespace trimming;
  - retries: 500, 503 `backendError`, 400 `rateLimitExceeded`, a JSON code of 504, 502,
    truncated bodies on 200 and on 500, a connection closed before the response;
  - no retry on 429 `quotaExceeded`.
- Bad bodies: JSON syntax errors, trailing data, type errors at depth, quoted-int errors,
  HTML, invalid access entries, invalid Bigtable base64, a bad privacy-policy float.
- Token errors: `invalid_grant`, and a 500 that is retried forever in both Go and Rust. A
  missing or invalid credentials file. A universe-domain match and mismatch. An invalid
  `GOOGLE_APPLICATION_CREDENTIALS_JSON`. An invalid impersonation lifetime.

Fixtures live in `tests/fixtures/`:

- `cases/` holds the scenarios, `go/` Go's recorded results.
- `json/` holds the corpus and Go's outputs.
- `gotypes.json` is the reflect dump.

The probes are in `tests/probes/`; its README explains how to rebuild and re-record them.

**Live (network + credentials).**
`BQ_LIVE_DSN='bq://project/dataset[?creds=...]' [BQ_LIVE_GO_TBLS=/path/to/tbls] cargo test --test live -- --nocapture`.
It prints the schema JSON and, with the Go binary, asserts byte equality with
`tbls out -t json`. Without `BQ_LIVE_DSN` it skips.

## Pure Rust

`cargo tree -e normal,build --target all` lists 112 crates: schema-rs, gcpauth, gohttp, gonet,
rustls 0.23 with rustls-rustcrypto, the RustCrypto stack (rsa, sha2, p256/p384, aes-gcm,
chacha20poly1305, ed25519/x25519-dalek), miniz_oxide, base64, libc/getrandom (OS bindings),
and build-time helpers (proc-macro2/quote/syn, autocfg, rustc_version). None of these appear:
`*-sys`, `cc`, `bindgen`, `cmake`, a `links =` key, ring, aws-lc-rs, openssl, native-tls, or
WASM. `ring` appears in Cargo.lock as an unused optional package of rustls; it is not in any
resolved graph (`cargo tree -i ring -e all --target all` prints nothing). The dev-only
dependencies are datasource-rs, config-rs, output-md-rs and serde_json, for tests and the
`bqtbls` example.

## Requires live-account verification

The following cannot be proved offline. Everything above was proved against Go on a scripted
fake server and on the open-source emulator, not against Google.

1. **The real `bigquery.googleapis.com` over TLS.** Go negotiates HTTP/2 there and gohttp uses
   HTTP/1.1. The response content is expected to be equal, including gzip, but the protocol
   path differs.
2. **Real OAuth flows.**
   - The service-account JWT exchange, authorized-user refresh, gcloud ADC, GCE metadata
     tokens, impersonation via iamcredentials, and workload identity.
   - gcpauth proves these against fakes only.
   - It also needs checking that Google accepts gohttp's TLS ClientHello: rustls-rustcrypto
     offers no X25519MLKEM768 and no CBC suites.
3. **Real response shapes.**
   - Payloads seen only in production: BigLake/Iceberg tables, external catalog options,
     table replicas, real differential-privacy views, legacy model tables.
   - Their every field is type-checked against the v0.304.0 types. Their actual JSON, beyond
     the API reference, was not observed.
4. **Real pagination tokens and error bodies:** the `details` payloads (ErrorInfo/Help) and the
   `status` strings the service emits.
5. **Retry behavior against real 5xx/429 and rate limits.** The backoff and the endless retry
   are reproduced, but not observed live.
6. **The current public datasets.** `make doc_bigquery` / `test_bigquery` against
   `bigquery-public-data` (which changed since `sample/` was recorded): compare `tbls out -t json`
   from both builds with `tests/live.rs` (`BQ_LIVE_GO_TBLS`).

## Wave 9 (2026-12-11): Go panics are crashes (ADR-024)

The nil-dereference conversions record `panic: runtime error: invalid memory address or nil
pointer dereference` (the JSON corpus checks the recorded first line against the Go probe's
panic text: 47/47).
