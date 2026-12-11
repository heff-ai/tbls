# azidentity

Pure-Rust port (no C; external programs and the browser only where Go runs them, ADR-020;
the Windows browser opener uses `windows-sys`' `ShellExecuteW`) of the Microsoft Entra ID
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

## No declines (wave 11, P6)

`Error::Unsupported` is kept for callers and never constructed. Ported this wave: Azure CLI,
Azure Developer CLI and Azure PowerShell credentials (`devtools.rs`, azidentity's
`shellExec`: `/bin/sh -c` / `cmd.exe /c`, 10 s timeout, Go's exit-code and stderr texts),
interactive browser (PKCE, loopback redirect, `pkg/browser` openers) and device code
(`public.rs`), Azure Pipelines, on-behalf-of (secret, certificate, assertion), managed
identity on Service Fabric, Azure Arc (challenge file), Azure ML and Cloud Shell (`mi.rs`),
PKCS#12 certificates (`pkcs12.rs`, x/crypto `ToPEM`: 3DES / RC2-40, SHA-1 MAC), ADFS and dSTS
authorities, regional authorities (`AZURE_REGIONAL_AUTHORITY_NAME`, IMDS region detection),
`AZURE_SDK_GO_LOGGING=all` (`azlog.rs`), MSAL's full token-response decoding (`expires_on`
forms, `id_token` / `client_info`, type errors), azcore's 30 s request deadline and
`Retry-After` forms, the 1 s IMDS probe texts, and username/password sign-in for federated
user realms (`wstrust.rs`: the MEX document read as `encoding/xml` unmarshals MSAL's structs,
the WS-Trust 1.3 request byte for byte as Go marshals it, the SAML 1.1/2.0 assertion and its
bearer grant; XML syntax texts from `awscore::xml`); see
`rust/research/feature-parity-ledger.md` (P6). The mssql connector arms that reach the
new credentials (`ActiveDirectoryAzCli`, `...AzureDeveloperCli`, `...Interactive`,
`...DeviceCode`, `...AzurePipelines`, `...OnBehalfOf`) are wired in `drivers-mssql-rs` (P8).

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
