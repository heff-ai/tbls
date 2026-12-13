# drivers-spanner-rs

Pure-Rust port of tbls `drivers/spanner` (`spanner.go`) and the Spanner part of
`datasource/gcp.go` (`AnalyzeSpanner`, `NewSpannerClient`), including what tbls uses of
`cloud.google.com/go/spanner` v1.96.1 (grpc-go v1.84.0, gax v2.27.0, Go 1.27.3):

- a multiplexed session (`CreateSession`, gax retry on Unavailable/ResourceExhausted with the
  30 s timeout and jittered backoff) on a 4-channel pool, with Go's channel and request-id
  numbering (`x-goog-spanner-request-id: 1.<randIDForProcess>.<client>.<channel>.<n>.<attempt>`);
- five `Single().Query` calls (`ExecuteStreamingSql`, single-use strong read-only) with the
  `resumableStreamDecoder` (queue until a new resume token, 128 MiB rule, restart from the last
  token on Unavailable / some Internal / ResourceExhausted-with-RetryInfo, forever as in Go),
  `partialResultSetDecoder` (chunked string/list merging) and `Row.Columns` decoding into
  `string`, `spanner.NullString`, `bool`;
- `*spanner.Error` texts (`spanner: code = "…", desc = "…", requestID = "…"`, the Unknown and
  DeadlineExceeded special cases, decode-error decoration), `validDatabaseName`;
- gRPC over HTTP/2 from `crates/gohttp` (h2c for `SPANNER_EMULATOR_HOST`, TLS + ALPN h2 for
  `spanner.googleapis.com:443`), HTTP CONNECT tunnels through `HTTPS_PROXY` like grpc-go,
  per-RPC credentials from `crates/gcpauth`.

TLS is grpc-go's `credentials.NewTLS`: only HTTP/2-permitted suites (RFC 7540 appendix A
removes the CBC suites), which is what rustls offers, so the ADR-031 second connection with Go's
CBC suites is not made here (`grpc.rs` `dial_grpc_tls`, R2 2026-12-13; gohttp's `h2::dial_tls`
would make one): a CBC-only server fails as in Go (`remote error: tls: handshake failure`, one
connection; `grpc_tls_as_grpc_go`, `rust/scripts/r2_spanner_tls.sh`), and a server without
ALPN gets grpc-go's full `missing selected ALPN property. ...` text on both dial paths.

Protobuf is hand-written (`src/proto.rs`, `src/pb.rs`): no protoc, no build script. Requests
are byte-identical to the Go client's (checked against recordings).

Errors are `schema_rs::Error`: `Go(text)` is exactly Go's `err.Error()`; `Unsupported(why)`
is left only for Go's recorded crashes (D7, `godiag`: Go's `panic:` line, exit 2) and what
gcpauth / gohttp pass on; since wave 11 nothing falls back to Go. The 16 hex digits of `randIDForProcess` in a requestID
are random per process (crypto/rand), as in Go.

## API

```rust
// datasource-rs: Analysis::Spanner { project_id, instance_id, database_id, db, env }
pub fn drivers_spanner_rs::analyze_spanner(db: &str, env: &[(String, String)])
    -> schema_rs::Result<schema_rs::Schema>;
// with an explicit gcpauth context (env, HTTP transport for token endpoints, clock):
pub fn drivers_spanner_rs::analyze_spanner_ctx(db: &str, ctx: &gcpauth::Ctx)
    -> schema_rs::Result<schema_rs::Schema>;
// the seam the tests use (transport, per-RPC auth, request-id process part injected):
pub fn drivers_spanner_rs::analyze_with(db: &str, config: client::Config,
    transport: &mut dyn grpc::Transport, auth: Option<&dyn client::PerRpcAuth>,
    rand_id: String) -> schema_rs::Result<schema_rs::Schema>;
pub fn drivers_spanner_rs::spanner::analyze(client: &mut client::Client, s: &mut Schema)
    -> schema_rs::Result<()>;   // Spanner.Analyze
pub fn drivers_spanner_rs::spanner::info() -> schema_rs::Driver; // Spanner.Info
```

`analyze_spanner` sets `s.name = db` first, as `AnalyzeSpanner` does.

### Glue for cmd-rs / datasource

In `cmd-rs/src/source.rs`:

```rust
Analysis::Spanner { db, env, .. } => {
    return Ok(drivers_spanner_rs::analyze_spanner(&db, &spanner_env(&env))?);
}
```

`env` is what gcp.go `os.Setenv`s from the DSN (`GOOGLE_APPLICATION_CREDENTIALS` from
`creds=`/`credentials=`/`google_application_credentials=`). Go's `Setenv` persists for the
rest of the process, so with two Google DSNs in one run (`tbls diff`) the second still sees the
first one's variable: keep a process-wide overlay of every `env` pair seen so far (the same one
for BigQuery) and pass it whole (`spanner_env` above). Values are overlaid on the process
environment (`gcpauth::ProcessEnv`). Nothing else is needed: the endpoint, emulator, proxy and
credentials are resolved inside, in Go's order (GOOGLE_APPLICATION_CREDENTIALS_JSON and
impersonation before `validDatabaseName`, credential detection after it).

## Proof (ADR-008): 0 mismatches

Go oracle: tbls itself (`datasource.Analyze` + `output/json`, probe `tests/fixtures/probes/
analyze.go.txt`, module with `replace github.com/k1LoW/tbls => /home/user/tbls`), outside
the repository.

| Compared with Go | Identical | Declined |
|---|---|---|
| Cloud Spanner emulator (gcr.io/cloud-spanner-emulator/emulator:latest): 6 databases (`main`, `types` with every column type incl. UUID, TOKENLIST, vectors, PROTO/ENUM, generated/hidden/default columns, check constraints, TTL, sequences, identity, reserved names; `rel` with interleaving (`INTERLEAVE IN` and `IN PARENT … CASCADE/NO ACTION`), multi-column/self/unique-index FKs, NULL_FILTERED/UNIQUE/STORING/interleaved indexes, search and vector indexes, named schemas, views (invoker/definer), change streams, roles, property graph, model; `big` with 300 tables × 41 columns → chunked results; `empty`; `pgdb` PostgreSQL dialect) + 5 error DSNs (missing database/instance/project, escaped name, `span://`) | 11 | 0 |
| ...same, wire level: every RPC's method, metadata and protobuf bytes (recording gRPC proxy `probes/proxy.go.txt`), replayed offline | 45 RPCs | 0 |
| Scripted gRPC server (`probes/fakespanner.go.txt`, scenarios `probes/gen_scenarios.py`): every status code incl. Unknown and Code(99), status-message quoting (`\t`, `\r\n`, `%`, Latin-1, CJK, C1 controls), CreateSession retries (incl. the 30 s deadline), per-query errors at each of the 5 positions, request-id ordinals after multi-message/token/last-flag/empty/retried streams, resume tokens, stream restarts (Unavailable, Internal RST_STREAM, ResourceExhausted with RetryInfo), chunk merges and merge errors, NULL/type-mismatch/nil-type/column-count decode errors, early stream end, missing/late metadata, analysis errors (missing parent table, missing PK/FK columns, duplicate tables, empty names) | 77 scenarios, 298 RPCs | 1 |
| Credential and validation paths before any network use (missing/empty/directory credential files, `creds=` DSN parameters, GOOGLE_APPLICATION_CREDENTIALS_JSON errors and precedence, impersonation lifetime errors, invalid database names with each) | 18 | 0 |
| `strconv.Quote` (with Go 1.27.3's `IsPrint` tables), `url.QueryEscape`, `validDBPattern` corpus | 6,337 strings | 0 |
| Live only (not in the offline suite): connection refused, silent server (preface timeout), HTTP/1 server, unresolvable host (each `context deadline exceeded` after 30 s); HTTP CONNECT proxy (2 DSNs, CONNECT request bytes identical incl. Basic auth; a 407 proxy → deadline); real `spanner.googleapis.com` through the agent proxy (2) and directly (1) (`Unauthenticated` / per-RPC credential error); `SPANNER_OPTIMIZER_*`, end-to-end-tracing and AFE headers (wire-identical, 2 DSNs) | 12 | 0 |

Offline tests (`cargo test`, no Go, no network): `tests/replay.rs` — `emulator_replay`,
`scripted_server` (requests compared with Go's too), `credentials_before_network`,
`go_text_corpus`. Live tests (`tests/live.rs`), skipped unless set:

```sh
docker run -d -p 9010:9010 -p 9020:9020 gcr.io/cloud-spanner-emulator/emulator:latest
python3 tests/fixtures/emulator/setup.py http://localhost:9020
SPANNER_RS_LIVE_EMULATOR=localhost:9010 cargo test --test live -- --nocapture
# scripted server: build probes/fakespanner.go.txt as a Go module, run
#   fakespanner 127.0.0.1:19030 tests/fixtures/fake/scenarios.json /tmp/log.jsonl
SPANNER_RS_LIVE_SCRIPTED=localhost:19030 cargo test --test live -- --nocapture
SPANNER_RS_LIVE_GOOGLE=1 cargo test --test live -- --nocapture   # real spanner.googleapis.com
```

Re-recording: copy `tests/fixtures/probes/*.go.txt` to `cmd/<name>/main.go` of a scratch module
(`go.mod` = tbls' with `module probe` + the replace), build, start an emulator, run
`setup.py`, then run `analyze` through `proxy` for `emulator/dsns.txt` (expected +
`go_wire.jsonl`, gzip them), `fakespanner` for `fake/` (run `gen_scenarios.py` first),
`record_creds.py` for `creds.json`, `units > units.json` (gzip). `compare.py`, `wirecmp.py`,
`credcases.sh` are the live Go-vs-Rust comparators used during development.

### Front door (end to end): 0 mismatches

`tests/fixtures/frontdoor/run.py` drives the real front door (`rust/app/target/debug/tbls`:
cobra-rs → cmd-rs → `source.rs` `Analysis::Spanner` → this crate) and Go `./tbls` on the
emulator, for every DSN of `emulator/dsns.txt` (6 databases + 5 error DSNs incl. `span://`)
and three config-file variants (`dsn:` = `spanner://`, `span://`, and `?creds=` a missing
file, with comments/labels/a virtual relation, also as the default `.tbls.yml`). The command
matrix is `rust/scripts/frontdoor_matrix.py`: `out -t json/yaml/md/dot/plantuml/mermaid/
config/xlsx/svg/png`, `doc` (default SVG, again = "already exists", `-f`, `-t mermaid`,
`-t png`), `diff` (own doc, another database's doc, two DSNs), `lint` (all rules; without
`unrelatedTable`; `lint DSN DOC`), `ls`, `coverage` (text, JSON), and `out`/`doc`/`diff`/`ls`/
`lint` through `-c` config. Compared: stdout, stderr, exit code, every written file (ER images
must exist and decode, ADR-013; xlsx contents, ADR-015), Go's `tbls.xlsx*` temp-file leak. The
requestID's 16 random hex digits are normalized (random per process in Go too). Each
implementation runs in its own work directory with the same relative paths. `big` skips the
PNG renders (Go's WASM Graphviz is OOM-killed on 300 tables).

```sh
docker run -d --name fdspan -p 19010:9010 -p 19020:9020 gcr.io/cloud-spanner-emulator/emulator
python3 tests/fixtures/emulator/setup.py http://localhost:19020
cargo build --manifest-path ../app/Cargo.toml
python3 tests/fixtures/frontdoor/run.py localhost:19010 /tmp/fd-span.json -j 2
docker rm -f fdspan
```

| Run (2026-12-10) | Steps | Identical | Declined | Mismatched |
|---|---|---|---|---|
| 14 sources × 30–33 commands | 427 | 425 | 2 | 0 |

The 2 declines are `lint` with `unrelatedTable` on `types` and `rel` (two or more unrelated
tables: Go prints them in random map order). `diff bq:// span://` in one process is in the
BigQuery front-door harness (`drivers-bq-rs/tests/probes/frontdoor.py --spanner`).

## Wave 11 (2026-12-11): what happens where the port used to decline

- A result Value whose kind does not match its column type: Go's `spanner: code =
  "InvalidArgument" ... cannot use <prototext>(Kind: <type>) as String Value` (the prototext
  as protobuf-go prints it for these values); an ARRAY type without element type:
  `FAILED_PRECONDITION` `array type code:ARRAY is with nil array element type`.
- `ResultSetMetadata` without `RowType`: Go's nil-pointer panic line, exit 2 (D7).
- Malformed protobuf in responses: grpc-go's `grpc: failed to unmarshal the received message:
  proto: cannot parse invalid wire-format data` (Internal); CreateSession OK without a message:
  `Unknown` `unexpected EOF`, as the stream read reports it.
- gRPC/HTTP/2 transport anomalies get grpc-go's statuses: non-200 HTTP status
  (`HTTPStatusConvTab`, `unexpected HTTP status code received from server: N (text)`),
  missing content type / non-gRPC content type, missing trailers, bad
  `grpc-status-details-bin`, unknown compressors (`grpc: Decompressor is not installed for
  grpc-encoding "x"`), truncated frames (`unexpected EOF`), a broken connection mid-RPC
  (`Unavailable` `error reading from server: ...`), TLS without h2 (grpc-go's ALPN text), TLS
  handshake failures (`connection error: desc = "transport: authentication handshake failed:
  ..."`).
- Environment:
  - `GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS=true`: off Compute Engine (or with
    `GOOGLE_CLOUD_DISABLE_DIRECT_PATH`) the client uses the public endpoint, as the port does,
    with grpctransport's warning (`DirectPath is disabled. DirectPath is only available in a
    GCE environment.` / `... To enable, ...`). On Compute Engine (or over Interconnect) the
    channels are DirectPath channels as in Go (P6R2): `Endpoint::DirectPath` resolves
    `google-c2p:///<host>` through Traffic Director (gcpauth `xds`), routes each RPC to its
    cluster and dials that cluster's prioritized endpoints with ALTS (gcpauth `alts`;
    DirectPath clusters, refused off Compute Engine with grpc-go's `ALTS: untrusted platform`
    text) or TLS (CFE clusters); xDS failures are `Unavailable` with grpc-go's texts (node ID
    annotated). Proof: `tests/dp_probe.rs` (`SPANNER_DP_PROBE`), against Go-built fakes and
    grpc-go's own google-c2p client: an EDS DirectPath cluster over ALTS (Interconnect form),
    ALTS refused off Compute Engine, an aggregate cluster falling back from a dead DirectPath
    endpoint to a CFE LOGICAL_DNS cluster over TLS (Compute Engine form, zone and IPv6 from a
    fake metadata server), a NACKed cluster (MAGLEV) and a missing virtual host (text
    identical). The probe is a scratch copy of google.golang.org/grpc v1.84.0 with
    `credentials/alts/dpprobe/main.go` (go-control-plane snapshot server over TLS, grpc-go's
    `testutil.FakeHandshaker`, an ALTS and a TLS echo backend, a metadata server; `-mode
    client` is grpc-go's client with `google.NewDefaultCredentialsWithOptions`) and three
    test-only switches in the copy: `DPPROBE_ON_GCE`, `DPPROBE_HANDSHAKER`, `DPPROBE_METADATA`.
  - `EXPERIMENTAL_GOOGLE_API_USE_S2A=true` with S2A addresses from the metadata server: the
    channels are secured through S2A (gcpauth `s2a`), endpoint `spanner.mtls.googleapis.com`;
    S2A failures are `transport: authentication handshake failed: ...`. Client certificates
    from certificate_config.json / SecureConnect are presented when the server asks.
  - `GOOGLE_SPANNER_EXPERIMENTAL_LOCATION_API=true`, `SPANNER_ENABLE_AUTO_TAGGING=true`:
    accepted; neither changes the RPCs tbls makes or their results.
  - `GRPC_GO_LOG_SEVERITY_LEVEL=WARNING|warning|INFO|info` with `GRPC_GO_LOG_VERBOSITY_LEVEL`
    and `GRPC_GO_LOG_FORMATTER=json`: grpc-go's channel diagnostics (`src/grpclog.rs`):
    channel/subchannel creation, resolver state (verbosity 2), state changes, picks, transport
    failures and shutdown, in grpc-go's text and JSON forms. Go creates 4 channels from
    concurrent goroutines (ids in a racy order) and retries failing subchannels with jittered
    backoff; the port prints the lines for each channel in creation order and the retry lines
    of the channel it dials (Go's count of retry lines varies from run to run).
  - `GOOGLE_SDK_GO_EXPERIMENTAL_LOGGING` (or `GOOGLE_SDK_GO_LOGGING`) `=true` at warn or
    below: gax's `gcp.client.request` warning on a failed call (`src/logging.rs`).
  - Any local zone while logging (tbls-expr's `time.Local`), any
    `GOOGLE_CLOUD_UNIVERSE_DOMAIN` (`spanner.<domain>:443`), values that are not UTF-8 (read
    with U+FFFD; such a value cannot name a host Go would reach either), `SPANNER_EMULATOR_HOST`
    with only a scheme (an empty target: grpc-go's dial error), any proxy scheme (grpc-go
    CONNECTs to any proxy URL host, default port 443), a proxy configuration error (every dial
    fails with grpc-go's `delegating_resolver` text).
- Inherited from other crates (their owners close them): `crates/gcpauth` (mTLS/S2A, gdch,
  AWS/executable/X.509 external accounts, EC keys, ...); datasource-rs DSNs without
  instance/database are Go's panic (D7).

Supported from the environment: `SPANNER_EMULATOR_HOST` (with `http://`, `https://`,
`passthrough:///` prefixes), `SPANNER_OPTIMIZER_VERSION`,
`SPANNER_OPTIMIZER_STATISTICS_PACKAGE`, `SPANNER_ENABLE_END_TO_END_TRACING`,
`SPANNER_DISABLE_AFE_SERVER_TIMING=false`, `HTTPS_PROXY`/`NO_PROXY` (CONNECT, Basic auth), and
all of gcp.go's credential variables (via gcpauth).

## Client identification (ADR-019, applied 2026-12-11)

| Field | What Go sends | Why it is not required | What Rust sends |
|---|---|---|---|
| gRPC metadata `x-goog-api-client` | `gl-go/1.27.3 gccl/1.96.1 gapic/1.96.1 gax/2.27.0 grpc/1.84.0 pb/1.36` | client usage metrics; Spanner and the emulator answer without it | nothing |
| `user-agent` (and on proxy `CONNECT`) | `spanner-go/v1.96.1 grpc-go/1.84.0` | static client name and version | kept |
| `x-goog-request-params`, `google-cloud-resource-prefix`, `x-goog-spanner-route-to-leader`, `x-goog-spanner-request-id`, opt-in tracing/timing | routing, resource and request ids | operational | kept |

Proof: `tests/replay.rs` leaves `x-goog-api-client` out of Go's recorded metadata only
(emulator: 45 RPCs byte-identical; scripted server: 297 RPCs) and asserts the port never sends
it; `tests/fixtures/probes/wirecmp.py` and `logcmp.py` drop it from Go's side only.

## Logging (ADR-019: user-configurable logging is kept; `src/logging.rs`, `crates/goslog`)

- `GOOGLE_SDK_GO_LOGGING_LEVEL=debug|info|warn|error`: gax-go's JSON logger on stderr.
  WARN: `DirectPath is disabled. To enable, ...` once per process when grpctransport dials
  with credentials (not with the emulator). DEBUG: per `CreateSession` attempt `api request`
  (outgoing metadata without the request id, the request as protojson through
  `map[string]any`) and, on success, `api response` (the `Session`: name, labels, createTime
  / approximateLastUseTime in protojson's RFC 3339, creatorRole, multiplexed); per
  `ExecuteStreamingSql` attempt `api streaming client request` / `... response` around the
  stream's creation; gcpauth's `created self-signed JWT` and token request lines. The
  built-in metrics exporter's `monitoring.googleapis.com` lines are not printed: the export is
  not reproduced (ADR-019).
- `GOOGLE_CLOUD_SPANNER_ENABLE_LOG_CLIENT_OPTIONS` / `..._DISABLE_...` (`strconv.ParseBool`):
  NewClient's `log.Printf` block (`-----Client Options--------`, project, 4 channels, LAR,
  DirectPath false, end-to-end tracing false (the config field, not the variable), built-in
  metrics from `SPANNER_DISABLE_BUILTIN_METRICS`, gRPC metrics from
  `SPANNER_DISABLE_DIRECT_ACCESS_GRPC_BUILTIN_METRICS`), before the session's CreateSession.
- `GRPC_GO_LOG_SEVERITY_LEVEL` `""`/`ERROR`/`error` (the default) and every other value but
  WARNING/INFO (which switch grpc-go's logger off), with any `GRPC_GO_LOG_VERBOSITY_LEVEL`
  and `GRPC_GO_LOG_FORMATTER`: nothing is printed on the reproduced paths, as in Go.
  WARNING/INFO: see wave 11 above (emulator, 2026-12-11: INFO 72 lines and INFO with
  verbosity 99 308 lines, the same multiset of lines as Go after normalizing dates and
  pointers).

Proof: `tests/fixtures/probes/logcmp.py` (Go `./tbls` vs the front door): the emulator (5
DSNs × 6 levels, 7 client-options variants, 6 gRPC logger variants, `diff` of two DSNs)
and the scripted server (every scenario incl. CreateSession and stream retries, at debug and
with client options): 363 identical, 5 declined (3 intended: gRPC INFO/WARNING, experimental
logging; 2 pre-existing `q-wrong-kind`), 0 mismatches, 2,655 stderr lines; real
spanner.googleapis.com with fake credentials (service account, authorized user; debug, warn,
client options, `diff`; `SPANNER_DISABLE_BUILTIN_METRICS=true`): 10 identical, 0 mismatches.
Normalized: timestamps and `log.Printf` dates (shape checked), header member order, the
process's request-id part, server clock values, session numbers, JWT claims' times, and the
token endpoint's response headers on the live runs (Go speaks HTTP/2 to Google, gohttp
HTTP/1.1).

## Deliberately not reproduced (no output effect; for the user's review)

- **Built-in client metrics.** Outside the emulator, and unless
  `SPANNER_DISABLE_BUILTIN_METRICS=true`, the Go client detects the GCP resource and exports
  client-side metrics (OpenTelemetry) to `monitoring.googleapis.com` in the background and at
  `Close`; failures are not printed (verified: no stderr with a rejected key). The Rust port
  sends no telemetry: an intentional deviation from Go, approved by the user (ADR-019,
  no incidental telemetry). Credential errors the exporter's construction would raise first are the
  same texts as the Spanner client's (verified for every offline credential case).
- Transport details: HTTP/2 SETTINGS/window sizes, keepalive pings (120 s), the exact
  `grpc-timeout` value (computed from the remaining deadline the same way), session creation
  started at the first query instead of asynchronously at `NewClient` (no visible effect: tbls
  queries immediately).

## Requires live-account verification

Not provable offline or with the emulator (Go and Rust were compared live only for the
`Unauthenticated` path on real Spanner):

- A successful analysis of a real Cloud Spanner database (GoogleSQL and PostgreSQL dialect)
  with real credentials: production `INFORMATION_SCHEMA` contents for features the emulator
  may model differently (change streams, search/vector indexes, named schemas, property
  graphs, models, placements/locality groups), real resume tokens and chunk sizes (resume-token
  queueing and stream restarts are covered by the scripted server only).
- Real token sources end to end (service-account self-signed JWT accepted by Spanner,
  authorized_user, GCE metadata, impersonation, external accounts — gcpauth's scope) and the
  `x-goog-user-project` quota-project header.
- Real IAM failures (PermissionDenied texts pass through from the server unchanged).
- The built-in metrics export above (absent in Rust).

## Pure Rust

`cargo tree -e normal,build --target all`: 112 crates, no `*-sys`, no `cc`/`bindgen`/`cmake`,
no `links =`, no ring/aws-lc/openssl/native-tls, no WASM. Build scripts (cpufeatures,
curve25519-dalek, generic-array, getrandom, libc, libm, num-bigint-dig, num-traits, paste,
proc-macro2, quote, rustls, zerocopy) only probe `rustc --version`/cfgs. TLS is rustls with
rustls-rustcrypto (via gohttp); randomness is getrandom (OS, via libc); `wasi`/`r-efi` appear
only as getrandom's target-specific Rust crates for wasm/UEFI targets.

## Wave 9 (2026-12-11)

`ResultSetMetadata` without `RowType` records Go's nil-dereference crash (ADR-024); DSNs
without instance/database record Go's index-out-of-range crash in `datasource-rs`.
