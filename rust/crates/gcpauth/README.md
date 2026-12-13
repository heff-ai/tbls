# gcpauth

Pure-Rust port of how tbls (Go 1.27.3) obtains Google credentials for `bq://` (BigQuery) and
`spanner://` (Spanner): `datasource/gcp.go` on top of

- `cloud.google.com/go/auth` v0.24.1-0.20261001053825-dbc26066f70a (`credentials.DetectDefault`,
  credential files, `httptransport`/`grpctransport` per-request auth) — both clients use this
  "new auth" path by default (`EnableNewAuthLibrary`),
- `golang.org/x/oauth2` v0.38.0 / `golang.org/x/oauth2/google` (`GOOGLE_APPLICATION_CREDENTIALS_JSON`,
  and the base credentials of the impersonation client),
- `google.golang.org/api` v0.304.0 `impersonate.CredentialsTokenSource` (old-auth `transport/http`),
- `cloud.google.com/go/compute/metadata` v0.10.0 (`OnGCE`, metadata server, retries),
- `github.com/k1LoW/duration` v1.2.0 (`GOOGLE_IMPERSONATE_SERVICE_ACCOUNT_LIFETIME`).

Errors are `schema_rs::Error::Go(exact Go text)`; no path declines to Go (the two open
items below are errors with a meaningful text, never a silent difference). No unsafe, no C, no WASM.

## API

```rust
use std::sync::Arc;
use gcpauth::{Ctx, ProcessEnv, ProcessState, Service, SystemClock};
use gcpauth::gohttp_transport::GoHttpTransport; // feature "gohttp"

// One Ctx per process (ProcessState::global() holds metadata.OnGCE's sync.Once and the
// cached project id; GoHttpTransport pools connections).
let ctx = Ctx {
    http: Arc::new(GoHttpTransport::new()),
    // `env` of datasource_rs::Analysis::{Bigquery,Spanner}: what tbls os.Setenv's from the
    // DSN (GOOGLE_APPLICATION_CREDENTIALS from creds=/credentials=/google_application_credentials=).
    // Go's Setenv persists for the rest of the process: keep the overlay process-wide.
    env: Arc::new(ProcessEnv { overlay: env }),
    clock: Arc::new(SystemClock),
    process: ProcessState::global(),
};

// What NewBigqueryClient / NewSpannerClient do with credentials (construction time:
// GOOGLE_APPLICATION_CREDENTIALS_JSON parsing, impersonation token fetch, ADC detection,
// quota project). Errors are the texts tbls prints.
let auth: gcpauth::ClientAuth = gcpauth::client_auth(Service::Bigquery, &ctx)?;

// Per API request (authTransport.RoundTrip / grpcCredentialsProvider.GetRequestMetadata):
auth.authorization()?            // -> Option<String>: the Authorization value (None: no auth)
auth.authorization_ex()          // same, error carries Go's chain flags (TokErr)
auth.request_headers()?          // BigQuery: [("Authorization", ..), ("X-Goog-User-Project", ..)]
                                 // Spanner gRPC metadata: [("authorization", ..), ("x-goog-user-project", ..)]
auth.quota_project()             // Option<&str>
auth.is_no_auth()                // Spanner with SPANNER_EMULATOR_HOST
```

`Transport` (src/http.rs) is the seam: `round_trip(&Request) -> Result<Response, HttpError>`
and `lookup_host`. `GoHttpTransport` (feature `gohttp`) maps each `ClientProfile` to the Go
client the library uses (auth `DefaultClient` 30s timeout + proxy env; oauth2
`http.DefaultClient`; metadata client without proxy, 2s dial, 5s timeout; 1s context for
`universe/universe-domain`). Tests use an in-memory transport.

### Glue: what the drivers must add around it

- **BigQuery** (`drivers/bq` port): `client_auth` errors already include
  `bigquery: constructing client: ` where `bigquery.NewClient` adds it (tbls' own
  GAC_JSON/impersonation errors are bare, as in Go). A per-request error `e` is returned by
  Go's `http.Client` as `Get "<url>": <e>` and `bigquery.runWithRetry` retries it (backoff 1s,
  x2, max 32s, until the context ends: `retry failed with context deadline exceeded; last
  error: ...`) when `e.retryable_for_bigquery()` or the whole `url.Error` text contains
  `connection refused` / `connection reset`. Project `*detect-project-id*` (credential-based
  project detection) is not handled here: decline it.
- **Spanner** (`drivers/spanner` port): Go detects credentials once per
  `gtransport.DialPool` (call `client_auth(Service::Spanner, ..)` once per pool; note
  `cloudspanner.NewClient` builds its built-in metrics exporter first unless
  `SPANNER_DISABLE_BUILTIN_METRICS=true`, which may surface the same credential errors
  earlier). The per-RPC error is
  `rpc error: code = Unauthenticated desc = transport: per-RPC creds failed due to error: <e>`
  at the gRPC layer; tbls printed, live:
  `spanner: code = "Unauthenticated", desc = "transport: per-RPC creds failed due to error: <e>", requestID = "..."`.
- The transport must add what Go's adds: `User-Agent: Go-http-client/1.1` when unset (Go
  uses HTTP/2 and `Go-http-client/2.0` towards Google; cosmetic), `Accept-Encoding: gzip` with
  transparent decompression, `Content-Length` from the body.

## What is covered (Go behavior reproduced)

- `GOOGLE_APPLICATION_CREDENTIALS[_JSON]` precedence exactly as gcp.go (JSON only when the
  file variable is empty; JSON must be `service_account`; JSON + impersonation =
  `multiple credential options provided`, after the impersonation token was fetched).
- ADC search (env file, `$HOME/.config/gcloud/application_default_credentials.json`, GCE
  metadata via `OnGCE`: `GCE_METADATA_HOST`, the 169.254.169.254 HTTP probe and the
  `metadata.google.internal.` DNS probe racing, DMI product name), with both libraries' texts.
- Credential files: `service_account` (BigQuery: OAuth 2LO JWT-bearer, RS256 with the auth-lib
  claim order; Spanner: self-signed JWT with scopes; non-default universe: self-signed),
  `authorized_user` (refresh token; the file's `token_uri` is ignored by the auth library but
  honored by x/oauth2), `impersonated_service_account`, `external_account` (file and URL
  subject tokens, text/json formats, STS exchange, SA impersonation, workforce
  `userProject`), `external_account_authorized_user`, OAuth client files (auth handler error).
- `GOOGLE_APPLICATION_CREDENTIALS_JSON` via x/oauth2 (jws claim order, `audience` override,
  RetrieveError → `auth.Error` adaptation, token type normalisation).
- Impersonation (`GOOGLE_IMPERSONATE_SERVICE_ACCOUNT`, lifetime parsed with k1LoW/duration,
  `%.fs` formatting, 12h limit, eager static token when lifetime ≠ 0, lazy cached otherwise),
  base credentials through `google.FindDefaultCredentials` (service account / authorized
  user / metadata), quota project header, `url.Error` texts.
- Token caches: `auth.CachedTokenProvider` (225s early expiry, async refresh while stale,
  blocking when invalid), `oauth2.ReuseTokenSource` (10s), `StaticTokenSource` (never
  refreshed, as in Go).
- Metadata server: token with `scopes=`, retries (5xx/429/reset/refused/temporary, 5
  attempts, jittered backoff), `NotDefinedError`, `compute: Received ...`, universe domain.
- Universe-domain check per request, quota project (`GOOGLE_CLOUD_QUOTA_PROJECT` / file).
- Go 1.27's `encoding/json` is implemented on json/v2 (GOEXPERIMENT jsonv2 is on by default
  in 1.27.3): syntax errors, `UnmarshalTypeError` texts (root type name, JSON-path fields,
  array-index form), case-insensitive field matching, invalid UTF-8 handling are those of v2.

## Client identification (ADR-019, applied 2026-12-11)

| Field | What Go sends | Why it is not required | What Rust sends |
|---|---|---|---|
| `X-Goog-Api-Client` on the external-account STS token exchange | `gl-go/1.27.3 auth/unknown google-byoid-sdk source/<file\|url> sa-impersonation/<bool> config-lifetime/<bool>` | usage metrics describing the user's credential configuration; the RFC 8693 token exchange does not use it | nothing |
| `User-Agent` on metadata-server requests | `gcloud-golang/0.1` | static client name | kept |
| `User-Agent` elsewhere | Go's `net/http` default `Go-http-client/1.1` | static | kept |

The token-request debug lines (`GOOGLE_SDK_GO_LOGGING_LEVEL`) list only the headers sent.
Proof: `tests/go_oracle.rs` removes only that header from Go's recorded requests (8 of 180
scenarios carry it), compares everything else, and asserts no port request carries
`X-Goog-Api-Client`.

## Logging (`GOOGLE_SDK_GO_LOGGING_LEVEL`, ADR-019)

`src/internallog.rs` (on `crates/goslog`): the auth library's debug lines, `<what> request`
before `client.Do` (method, URL, the headers the library set, the body) and `<what>
response` once the body was read, whatever the status: `2LO token`, `3LO token`,
`impersonated token`, `sts token`, `url subject token`, and `metadata` for each attempt of
the auth library's metadata client (`get_logged`: compute token, universe domain; the
default client used by x/oauth2 and `metadata.ProjectID()` logs nothing), plus `created
self-signed JWT` with the token. x/oauth2 and `google.golang.org/api/impersonate` log
nothing. An `http.NewRequest` failure precedes Go's request line, so none is written then.
`ProcessState::log_sink` / `log_time` are the seams (stderr and local time by default).
Proved end to end through drivers-bq-rs and drivers-spanner-rs (their READMEs).

## No declines (wave 11, P6)

No path declines to Go (`DecodeError::Unsupported`, `HttpError::Unsupported` and
`KeyError::Unsupported` are kept for callers; the last carries Go texts). Ported this wave:
gdch_service_account (format checks, then Go's `STSAudience must be set` error), AWS-sourced
(`awssubject.rs`: IMDSv2, SigV4) and executable-sourced (`execsubject.rs`, output-file
cache, `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES`) external accounts; EC P-224/256/384/521
and Ed25519 keys and every x509 parse error text (`keys.rs`); x/oauth2 id_token / expiry /
`expires_in` decoding; OAuth client files (Go's nil-dereference crash, D7); impersonation
base credentials of every type and non-default universes; non-UTF-8 env values (`HOME`,
`APPDATA`, `GOOGLE_APPLICATION_CREDENTIALS` keep their bytes), bodies and form values;
`HOME` unset (`user.Current`); `%`/`?`/`#` in metadata suffixes and principals; lifetimes
beyond `time.Duration`; `GOOGLE_API_GO_EXPERIMENTAL_{ENABLE,DISABLE}_NEW_AUTH_LIB` (ignored,
as tbls' path); Regional Access Boundary (`rab.rs`, `GOOGLE_AUTH_TRUST_BOUNDARY_ENABLED`:
the per-credential lookup configs and their construction errors, the background lookup with
Go's retry/cooldown/cache, `x-allowed-locations` on Spanner requests and through
`ClientAuth::regional_access_boundary` for the BigQuery transport).

### Certificate-based access, S2A, DirectPath (wave 11, P6R)

- **Client certificates (mTLS)** (`cert.rs`): the workload `certificate_config.json`
  (`GOOGLE_API_CERTIFICATE_CONFIG`, `cert_configs.workload`), SecureConnect
  (`~/.secureConnect/context_aware_metadata.json`, `cert_provider_command`), both libraries'
  `sync.Once` sources, `GOOGLE_API_USE_CLIENT_CERTIFICATE`, and `GOOGLE_API_USE_MTLS_ENDPOINT`
  (`always`/`auto`/`never`, the mTLS endpoints, `mTLS is not supported in any universe other
  than googleapis.com`). `TransportPlan` carries the endpoint and certificate to the BigQuery
  and Spanner transports (both wired).
- **X.509 external accounts** (`x509subject.rs`): subject token, trust chain checks and the
  mTLS client for STS/impersonation; `tests/x509_probe.rs` (14 scenarios identical to Go's
  `x509Provider.subjectToken`).
- **S2A** (`s2a.rs`, `h2bidi/`, `pb.rs`; `EXPERIMENTAL_GOOGLE_API_USE_S2A`): the MDS
  auto-mTLS configuration, the MDS mTLS credentials (`/run/google-mds-mtls/`, a load failure
  logged as Go logs it), `S2A_TIMEOUT`, `S2A_ACCESS_TOKEN`, a bidirectional `SetUpSession`
  stream (own minimal HTTP/2 client; HPACK copied from gohttp), `GetTlsConfigurationReq`,
  server-chain validation by S2A as `VerifyPeerCertificate`, `OffloadPrivateKeyOperationReq`,
  retries as `retry.Run`. BigQuery (dialer: the S2A configuration fetched at the first
  connection, again after a failure) and Spanner (per channel dial, failures reported as
  authentication handshake failures) use it. `tests/s2a_probe.rs` runs it against s2a-go's
  fake S2Av2 service and compares with Go's `NewS2ADialTLSContextFunc` client.
- **Enterprise Certificate Proxy** (`ecp.rs`, `libs.ecp`): the signer process and its
  net/rpc+gob protocol (`CertificateChain`, `Public`, `Sign` with `crypto.Hash` and
  `*rsa.PSSOptions`); `tests/ecp_probe.rs` against enterprise-certificate-proxy's test signer.
  The requests are byte-identical to Go's client except the message framing of the first PSS
  call (Go splits the interface type definition into its own message; Go's decoder accepts
  both).
- **Remote client keys** (P6R2): an ECP key (`ecp::Key::tls_certificate`) and a chain handed
  out by S2A (`s2a::ClientConfig::tls_config`) become a gohttp `tls::Certificate::with_signer`:
  crypto/tls's signature schemes for the leaf's key (`signatureSchemesForCertificate`, the
  peer's order), the digest and `crypto.SignerOpts` passed to the signer / S2A, the signer's
  error failing the handshake with Go's text (`tls: failed to sign handshake: ...` in TLS
  1.3, the error itself in TLS 1.2). `tests/ecp_tls_probe.rs` (12 handshakes: RSA, P-256,
  P-384 keys, TLS 1.3 and 1.2, a failing signer; identical to Go's ECP client against a Go
  mTLS server) and `tests/s2a_probe.rs` (an S2A-issued certificate: `OK 200 ok HTTP/2.0 1`,
  identical to Go).
- **DirectPath** (P6R2; `GOOGLE_SPANNER_ENABLE_DIRECT_ACCESS=true` on Compute Engine, or
  over Interconnect): `TransportPlan.direct_path` (`configureDirectPath`'s
  `google-c2p:///<host>` target, the `-direct.` host and authority over Interconnect, no client
  certificate or S2A); `xds/` is grpc-go's google-c2p resolver (bootstrap, C2P node with the
  zone and IPv6 capability from the metadata server, `GRPC_TEST_ONLY_GOOGLE_C2P_RESOLVER_TRAFFIC_DIRECTOR_URI`)
  and xDS client (one ADS stream over TLS with Application Default Credentials; Listener,
  RouteConfiguration, Cluster: EDS, LOGICAL_DNS, aggregate; ClusterLoadAssignment; grpc-go's
  validations, NACKs, 15 s watch expiry, virtual host and route matching, prioritized
  endpoints); `alts.rs` is the ALTS handshaker client (`grpc.gcp.HandshakerService`) and the
  `ALTSRP_GCM_AES128_REKEY` record protocol. drivers-spanner-rs dials each endpoint with ALTS
  (DirectPath clusters, Compute Engine only: `ALTS: untrusted platform` elsewhere, as Go) or
  TLS (CFE clusters). Proved against Go-built fakes in drivers-spanner-rs `tests/dp_probe.rs`.
  Deliberate differences (no failure where Go succeeds): the configuration is fetched once per
  channel (grpc-go keeps the stream for updates); RPCs rotate over a priority's endpoints
  instead of grpc-go's weighted pickers; EDS drop overloads are not applied (Go drops RPCs at
  random). Compute Engine detection (`compute.OnComputeEngine`, grpc-go `googlecloud.OnGCE`)
  is per OS as Go: the Linux DMI product name; on Windows the BIOS manufacturer, which Go
  takes from `powershell.exe "Get-WmiObject -Class Win32_BIOS"` and the port reads in-process
  from the registry value `Win32_BIOS.Manufacturer` reports (`HKLM\HARDWARE\DESCRIPTION\System\BIOS`
  `BIOSVendor`, via gosys `registry`; no PowerShell, ADR-032); elsewhere not GCE (no
  log). `metadata.OnGCE`'s `systemInfoSuggestsGCE` reads `HKLM\SYSTEM\HardwareConfig\Current`
  `SystemProductName` on Windows, as Go does.

R2 (2026-12-13), TLS: an ECP-held RSA key signs TLS 1.0/1.1 handshakes as Go's ECP client does
(`SignOpts::Hash(Hash::Md5Sha1)`, `crypto.Hash(8)` over the 36-byte digest; proof
`tests/ecp_tls_probe.rs` `ecp_rsa_key_tls10_tls11_as_go` with
`tests/fixtures/probe/r2probe.go.txt`), S2A refuses `MD5SHA1`/`SHA1` with Go's `unknown
signature algorithm`. The S2A and xDS connections make no ADR-031 second connection: grpc-go's
`credentials.NewTLS` offers no CBC suite (and S2A's requires TLS 1.3), so a CBC-only server
fails as in Go with one connection (`tests/s2a_tls_r2.rs`).

Probes for the tests above (outside the repository, scratch Go modules): s2a-go v0.1.11
copied with a `cmd/s2aprobe` main (`-mode server -certs <fakes2av2/testdata>` starts the fake
S2Av2 service and an HTTPS server presenting `server_root_cert.pem`, or with `-badserver`
`client_root_cert.pem`, which S2A does not trust, and prints both addresses; `-noclientcreds`,
`-token`; `-mode client -s2a <addr> -url <url>` is Go's `NewS2ADialTLSContextFunc` client
printing `OK <status> <body>` or `ERR <error>`), the
enterprise-certificate-proxy test signer with `gob.Register` of the hash/PSS types (as the
real signers), and cloud.google.com/go/auth copied with an exported wrapper of
`x509Provider.subjectToken`. Env: `GCPAUTH_S2A_PROBE`, `GCPAUTH_S2A_CERTS`,
`GCPAUTH_ECP_SIGNER`, `GCPAUTH_ECP_CERT`, `GCPAUTH_X509_PROBE` (skipped when unset).

P6R2 probe (`tests/ecp_tls_probe.rs`, `GCPAUTH_P6R2_PROBE`, `GCPAUTH_P6R2_CERTS`): a scratch
module requiring enterprise-certificate-proxy v0.3.23 with one main and four modes:
`gencerts DIR` (a CA, an ECDSA server certificate for 127.0.0.1, RSA-2048, P-256 and P-384
client certificates as cert+key PEMs), `ecpsigner CERT` (the test signer's net/rpc protocol
signing with the key for real; `P6R2_ECP_FAIL=1` makes `Sign` fail, `P6R2_ECP_ECHO=1` echoes
the digest as the original test signer, usable as `GCPAUTH_ECP_SIGNER` through a wrapper
script), `mtlsserver -ca -cert -max 12|13` (`RequireAndVerifyClientCert`, answers
`ok <proto> <version> <client CN>`), `ecpclient -config -ca -url` (Go's `client.Cred` with
`GetClientCertificate` on an `http.Transport`). The s2aprobe's server requests client
certificates (`VerifyClientCertIfGiven` with `client_root_cert.pem`) and answers
`ok <proto> <number of client certificates>`.

## Proof (ADR-008)

The Go oracle (`tests/fixtures/probe/main.go.txt`, built outside the repository as a module
with `replace github.com/k1LoW/tbls => /home/user/tbls` and tbls' go.sum) runs gcp.go's code
(copied verbatim, plus a test endpoint option) with the real libraries against fake token,
STS, IAM, metadata and API servers (plain HTTP, and a MITM HTTPS proxy with a test CA for
the fixed `https://oauth2.googleapis.com` / `iamcredentials.googleapis.com` endpoints, and a
TLS gRPC server for Spanner), one process per scenario. It records every request (method,
host, URI, headers, form/JSON bodies; JWTs decoded with `iat`/`exp` made relative and the
RS256 signature verified) and the construction and per-request errors.

- `tests/go_oracle.rs`: 194 scenarios (`tests/fixtures/scenarios`, generator
  `tests/fixtures/gen_scenarios.py`; wave 12 added impersonation over a self-signed JWT in
  another universe and x/oauth2/jwt `id_token` decoding): 194 identical to Go (gdch included), 0
  mismatches.
- `tests/go_batch.rs`: 141 `encoding/json` cases (Unmarshal/Decoder into the credential
  structs), 28 `time.Parse(RFC3339)`, 36 `duration.Parse`: 0 mismatches.
- `tests/gohttp_loopback.rs` (feature `gohttp`): service-account exchange and metadata token
  over real HTTP connections with crates/gohttp.

Regenerate: copy `tests/fixtures/probe/*.txt` to a scratch module (drop `.txt`), `go build -o
probe .`, then `run_all.sh`. Tests need neither Go nor network. Live (real Google, needs
credentials): `GCPAUTH_LIVE=bigquery|spanner cargo test --features gohttp live -- --nocapture`;
`cargo run --features gohttp --example authz -- bigquery|spanner` prints what gcpauth resolves.

## Notes for reviewers

- `GoHttpTransport` derives the `Timeout()`/`Temporary()`/retry flags Go's callers test from
  gohttp's error texts (gohttp reports texts only): they only steer retries (metadata retries,
  BigQuery `runWithRetry`), never texts. Exact classification needs gohttp to expose error kinds.
- RS256 signing uses RustCrypto `rsa` 0.9 with blinding (`sign_with_rng`); PKCS#1 v1.5
  signatures are deterministic, so they equal Go's for the same key and claims.
- `gojson` / `goquote` re-export the shared `crates/gojson` (Go 1.27.3 syntax check, value
  tree, `json.Decoder` read-buffer model, `strconv.Quote`/`IsPrint` with Go's tables); the
  typed decoding into the credential structs stays here.
