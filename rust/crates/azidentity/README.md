# azidentity

Pure-Rust port (no C, no FFI, no external programs; ADR-011) of the Microsoft Entra ID
(Azure AD) token acquisition tbls reaches through go-mssqldb v1.11.2's `azuread` connector
(`azuresql://`, `ms://...?fedauth=...`):

- azidentity v1.14.1: `ClientSecretCredential`, `ClientCertificateCredential` (PEM
  certificate + RSA key, PS256 assertion with `x5t#S256`, optional `x5c`),
  `ClientAssertionCredential`, `WorkloadIdentityCredential`, `UsernamePasswordCredential`,
  `ManagedIdentityCredential` (IMDS and App Service), `EnvironmentCredential`,
  `DefaultAzureCredential` (Environment, WorkloadIdentity, ManagedIdentity with the 1 s IMDS
  probe, `AZURE_TOKEN_CREDENTIALS`), their error types and texts
  (`AuthenticationFailedError` with the response dump and troubleshooting link,
  `credentialUnavailableError`, chained errors).
- azcore v1.23.1's pipeline as azidentity builds it: `User-Agent: azsdk-go-azidentity/v1.14.1
  (go1.27.3; <os>)`, the retry policy (status codes, exponential delay with jitter,
  `Retry-After`), the default transport (`ProxyFromEnvironment`, TLS 1.2+, HTTP/2) on
  `crates/gohttp`; the IMDS retry options of `managedIdentityClient`.
- MSAL for Go v1.8.0: authority info, instance discovery (the cache's `aadMetadata` with its
  fallback, the resolver's for hosts outside the trusted list), OpenID configuration and its
  checks (missing endpoints, issuer validation), user realm, token requests (client
  credentials, client assertion, ROPC) with MSAL's headers (`Client-Request-Id`,
  `Return-Client-Request-Id`, `X-Client-Sku/Os/Cpu/Ver`), `CallErr` texts, the token
  response decoding rules (expiry required, `error` fields, declined scopes), managed identity
  requests and responses.
- MSAL details that change requests: `WithTenantID` on every confidential-client request
  (the authority is rebuilt as `https://<host>/<tenant>` when its first path segment is not
  the tenant, e.g. an `AZURE_AUTHORITY_HOST` with a path or an upper-case host; its `common`
  / `consumers` errors), `WithInstanceDiscovery(false)` also turning authority validation off
  (no instance discovery for custom hosts), MSAL's JSON decoder (an empty 200 body is the
  zero response: `response is missing access_token`, `authorize endpoint was not found`), the
  user realm path built with `url.PathEscape`.

Only the token value leaves the crate; nothing is cached across processes (Go keeps MSAL's
cache in memory for one process too).

```rust
let env = |k: &str| std::env::var(k).ok();
let mut cred = azidentity::new_client_secret_credential("tenant", "client-id", "secret",
    &azidentity::Options::default(), &env)?;
let token = cred.get_token("https://database.windows.net//.default")?;
```

## Declines (`Error::Unsupported`, the caller falls back to Go)

- Anything that runs a program or a browser (ADR-020, awaiting the user's approval): the
  default chain reaching `AzureCLICredential` (then `AzureDeveloperCLICredential`,
  `AzurePowerShellCredential`); the connector's `ActiveDirectoryAzCli`,
  `ActiveDirectoryAzureDeveloperCli`, `ActiveDirectoryInteractive`,
  `ActiveDirectoryDeviceCode` (decided in `drivers-mssql-rs/src/azuread.rs`).
- Not ported: `ActiveDirectoryAzurePipelines`, `ActiveDirectoryOnBehalfOf`; managed
  identity on Service Fabric, Azure Arc (incl. the `/opt/azcmagent/bin/himds` check), Azure ML
  and Cloud Shell; PKCS#12 certificates and non-RSA keys; ADFS / dSTS authorities; regional
  authorities (`AZURE_REGIONAL_AUTHORITY_NAME`); WS-Trust (federated user realms).
- `AZURE_SDK_GO_LOGGING=all` (azcore's log lines on stderr: user-configurable logging,
  ADR-019, to implement).
- Responses whose decoding Go judges with texts not reproduced: an empty instance discovery
  body, 200 bodies that are not a JSON object or have fields of unexpected types, `expires_on` dates, `id_token` / `client_info`
  values, non-UTF-8 bodies; a request that runs past 25 s (MSAL's 30 s context); a failed or
  slow IMDS probe (its text depends on Go's 1 s deadline).

## Go's own nondeterminism kept out

- MSAL's user realm request (`ActiveDirectoryPassword`) builds its headers from
  `http.Header{"client-request-id": ...}` (a non-canonical key) plus `addStdHeaders`' canonical
  `Client-Request-Id`; azidentity's transport adapter copies them in map order with `Add`, so
  Go sends one `Client-Request-Id` (usually) or two (the other order). This crate always sends
  one, which is one of Go's outcomes; output and errors do not depend on it.

## Go string semantics

`gostr.rs`: `strings.ToLower` / `strings.ToUpper` (Go's simple per-rune mappings, checked
against Go 1.27's tables for every rune), `strings.EqualFold` with an ASCII word (KELVIN SIGN
and LONG S fold to `k` / `s`; used for `AZURE_TOKEN_CREDENTIALS` and by drivers-mssql-rs) and
`strconv.Quote` (`%q`, via `crates/gojson`'s Go printability tables: the
`AZURE_TOKEN_CREDENTIALS` error, the certificate parse error of `EnvironmentCredential`, the
IMDS `unexpected response` body).

## ADR-019

No telemetry exists in these flows beyond in-band client identification, kept identical to Go
pending the user's decision: azcore's `User-Agent` and MSAL's `X-Client-Sku`, `X-Client-Ver`,
`X-Client-Os`, `X-Client-Cpu` headers (no extra request is made for them). azcore's
distributed tracing and log policies have no listener in tbls and send nothing.

## Proof

`drivers-mssql-rs/tests/probes/az_cases.py.txt` (run with `azcmp.py.txt`): Go `./tbls` and the
Rust driver connect to a scripted SQL Server front (`fakesql.py.txt fedauth`, FEDAUTHINFO,
then the real throwaway SQL Server) and a scripted Entra ID / IMDS / App Service / CONNECT
proxy (`fakeentra.py.txt`, real host names through `HTTPS_PROXY`/`HTTP_PROXY`); output and
every request (method, target, header names and values in order, form body; request ids
normalized, client assertions compared by header and claim names) are compared. Results in
the drivers-mssql-rs README.

Live Azure is unverified (no account here): see "Needs live verification" in the
drivers-mssql-rs README.
