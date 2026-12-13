# Legacy TLS (TLS 1.0/1.1, TLS 1.2 CBC): existing pure-Rust crates evaluated

Ledger row: gohttp `TLS 1.0/1.1 and TLS 1.2 CBC suites`. Decision record: ADR-030.
Evaluated 2026-12-13 from the published crate sources (downloaded into scratch, read, and
exercised by small probes against throwaway Go 1.27.3 `crypto/tls` servers). As the user asked,
purecrypto was evaluated first and tlskit after it.

## What Go 1.27.3 does (the target)

- `Config.supportedVersions(roleClient)`: TLS 1.3 to 1.0, cut by `MinVersion` (0 = TLS 1.2)
  and `MaxVersion` (0 = TLS 1.3). Under `GODEBUG=fips140=on|only`: TLS 1.2 and 1.3 only.
- One ClientHello per connection, with every allowed version in `supported_versions`. Go
  continues with the version and suite the server picks. It never retries.
- Cipher suites (`cipherSuitesPreferenceOrder`, or `...NoAES` without AES-GCM hardware, minus
  `disabledCipherSuites`; GODEBUG is ignored, ADR-027): ECDHE AEAD
  (`C02B C02F C02C C030 CCA9 CCA8`, TLS 1.2 only), then **CBC
  `C009 C013 C00A C014`** (`TLS_ECDHE_{ECDSA,RSA}_WITH_AES_{128,256}_CBC_SHA`, every version),
  then the TLS 1.3 suites. RSA key exchange, 3DES, the `*_CBC_SHA256` suites and RC4 are off
  unless `Config.CipherSuites` lists them. No driver tbls uses sets `CipherSuites`.
- The CBC suites are in **every** ClientHello, including the default (`MinVersion` 1.2). A
  server with only TLS 1.2 + CBC (for example Schannel on Windows Server 2008 R2/2012 with an
  RSA certificate) gets a connection from Go with the default configuration.
- Certificates: `x509.Certificate.Verify` (chains, host name, validity, name constraints, EKU
  serverAuth, system or `RootCAs` roots), then `VerifyPeerCertificate`, then the handshake
  signature checked against the leaf key (TLS 1.0/1.1: RSA `MD5||SHA1`, ECDSA SHA-1).
- `renegotiation_info` is not required (Go connects to a pre-RFC 5746 server), EMS is offered
  but not required, no compression, SNI as `hostnameInSNI`, and RSA keys of 1024 bits and up.

Driver options that lower the version (searched over every non-test Go package in tbls'
build, `go list -deps`): go-mssqldb `tlsmin=1.0|1.1`, lib/pq `ssl_min_protocol_version` /
`ssl_max_protocol_version` (`TLSv1.0`, `TLSv1.1`), and S2A v2 (`tlsconfigstore`:
min/max versions from the S2A server). Nothing else does: go-sql-driver/mysql (also
`tls=preferred`/`skip-verify`), clickhouse-go, mongo-go-driver, gosnowflake
(`SNOWFLAKE_MIN_TLS_VERSION` only raises the minimum to 1.2/1.3), databricks-sql-go (1.2),
the AWS/Azure/GCP clients and net/http use the defaults or higher. The TLS 1.0 floor in
apache/thrift's `TSSLSocket` is unreachable: databricks-sql-go uses the HTTP transport.

## purecrypto 0.10.9 (MIT, KarpelesLab), evaluated first

| Requirement | Finding | Verdict |
|---|---|---|
| TLS 1.0/1.1 | Client works with `tls-legacy` (probe: TLS 1.0 and 1.1, ECDHE-RSA, against Go servers) | ok |
| **TLS 1.2 CBC suites** | **Not in the client**: `client12::on_server_hello` looks the suite up in the AEAD table only (`lookup_suite_12(..).ok_or(HandshakeFailure)`); the CBC table is used only when the server picks TLS 1.0/1.1. Probe: TLS 1.2 + `ECDHE-RSA-AES128-SHA` server, client sends `handshake_failure` | **missing** |
| ECDHE-ECDSA CBC (`C009`, `C00A`) | Not implemented (`LEGACY_CBC_SUITES`: ECDHE-RSA and static RSA only). Go offers these first among the CBC suites | **missing** |
| One ClientHello for 1.0..1.3 | `supported_versions` lists only 1.3 and 1.2 even with `min_version` 1.0 (`client_supported_versions_with_tls12`). A server that reads that extension and caps at 1.0/1.1 (Go, OpenSSL 1.1.1+, BoringSSL) refuses: probe got `client offered only unsupported versions: [304 303]` | **deviates** |
| Pre-RFC 5746 servers | `renegotiation_info` required in the ServerHello (TLS 1.0/1.1 and 1.2): `HandshakeFailure` where Go connects | deviates |
| Extra suites | 3DES, static RSA, `*_CBC_SHA256` exist. They can be filtered with `cipher_suites` | ok |
| Certificate validation | Own X.509 path validation with an embedded root bundle. It can be switched off and replaced (`verify_certificates(false)` + `certificate_verifier`), so gohttp's port of Go's verifier could run instead | ok (by hook) |
| RSA key floor | 2048 by default, configurable down to 1024 (`min_rsa_key_bits`) | ok |
| Lucky13 / padding oracle | Constant-time padding check, uniform `bad_record_mac`, compression equaliser. Its own doc names a remaining gap: the MAC length still depends on the padding | partial |
| BEAST | 1/n-1 split on TLS 1.0 | ok |
| Bleichenbacher | Client-side only (encrypts). Go does not offer RSA key exchange anyway | n/a |
| Renegotiation, compression, SNI, EMS | Policy configurable, null compression, SNI, EMS offered (requirement configurable) | ok |
| Peer certs, version, ALPN, OCSP | `peer_certificates`, `negotiated_version`, `alpn_selected`, `peer_ocsp_response`. No `tls-unique` (go-mssqldb EPA over TLS 1.2 needs it; already an open ledger row) | ok / tls-unique missing |
| Client certificates | TLS 1.0/1.1 and 1.2 (one identity) | ok |
| Transitive purity | `default-features = false, ["std", "tls-legacy"]`: **zero dependencies**, `build = false`. Platform entropy: `/dev/urandom` or a raw `getrandom` syscall, `arc4random_buf` (libSystem) on Apple, `ProcessPrng` raw-dylib on Windows. One libc `poll` extern for the external-signer API. Empty `asm!` value barriers. No C compiled | ok |
| Maturity | Created 2026-05, 10 MB crate, releases every few days, about 45k downloads. No third-party human audit (the crate says so), only automated audits. GitHub issues were not reachable from this session | caution |
| Licence | MIT | ok |
| API / transport fit | Sans-I/O (`feed`/`pop`/`send`/`recv`), blocking-friendly. Fits gohttp's `Socket` | ok |

Verdict: **does not satisfy** the requirements. TLS 1.2 CBC (the default-configuration case
too) and the ECDSA CBC suites are missing. Its version-spanning ClientHello cannot reach modern
servers capped at TLS 1.0/1.1, and it refuses servers without RFC 5746. Each of these is a case
where Go connects and tbls would fail.

## tlskit 0.1.0 (Apache-2.0, b1tninja-labs), evaluated next

| Requirement | Finding | Verdict |
|---|---|---|
| Suites | Exactly Go's CBC set (`C009 C013 C00A C014`) for TLS 1.0/1.1 (`tls10`) and as opt-in CBC-HMAC for TLS 1.2, plus the AEAD and TLS 1.3 suites. RSA key exchange behind a flag (left off, as Go). No 3DES (Go does not offer it by default) | ok |
| One ClientHello for 1.0..1.3 | Front end `tls::Client` with `with_legacy_tls(floor)`: one hello, every version in `supported_versions`, continues as the server chooses | ok |
| Probes against Go servers | TLS 1.0/1.1/1.2-CBC with RSA **and** ECDSA certificates, TLS 1.2 GCM and 1.3, all connect | ok |
| Pre-RFC 5746 servers | TLS 1.0/1.1 engine records whether `renegotiation_info` came, does not require it | ok |
| EMS | Policy `OfferedAndTolerated` (Go's behaviour) | ok |
| Groups | X25519, P-256, P-384 (the TLS 1.0/1.1 engine refuses P-521 in the list). No ML-KEM hybrids | difference (below) |
| Certificate validation | None by design (`Authenticator` trait: chain, name, validity **and** the handshake signature are the caller's). gohttp plugs in its port of Go's verifier (`GoVerifier`, the same as on the rustls path) and checks the signature with `tlskit::sigverify` (RSA, ECDSA) or ed25519-dalek | ok (stricter control: Go's own rules) |
| Lucky13 / padding oracle | Data-independent CBC open: the same padding scan and up to 256 candidate MAC computations whatever the padding claims, one `bad_record_mac` (`record_tls12::open_cbc_body`). No dudect-style measurement (stated) | ok, unmeasured |
| BEAST | 1/n-1 split on TLS 1.0 | ok |
| Renegotiation | Refused (Go's `RenegotiateNever`) | ok |
| Compression, SNI | Null only. No SNI for IP literals (`hostnameInSNI`) | ok |
| Client certificates | TLS 1.3 and TLS 1.2 (credentials with issuer DNs, Go's selection rule). **TLS 1.0/1.1: not implemented**: a CertificateRequest is answered with an empty Certificate | **gap** |
| OCSP stapling | `status_request` not sent (backlog) | gap, unreachable (below) |
| Peer certs, version, ALPN | `peer_certificates`, `version`, `alpn_protocol`. `tls_server_end_point` and the exporter exist. No `tls-unique` | ok |
| Transitive purity | **No dependencies of any kind**, `build = false`, `#![no_std]` + alloc, `unsafe_code = "forbid"`, no `extern`/`asm!`. Entropy comes from gohttp (`getrandom`, already a dependency) | ok |
| Maturity | One release (2026-12-05), 13 downloads, about 40k lines, interop checked by hand against OpenSSL 3.5, Python, Schannel and curl. No audit. Pinned `=0.1.0` | **caution** |
| Licence | Apache-2.0 (compatible with tbls' MIT, like rustls) | ok |
| API / transport fit | Sans-I/O. gohttp feeds it whole records read by its own record reader (Go's header checks and texts) | ok |

Verdict: **satisfies the requirements except TLS 1.0/1.1 client certificates** (and the
unreachable stapled OCSP). It is integrated (ADR-030). purecrypto would have needed more
custom work (TLS 1.2 CBC, ECDSA CBC, version negotiation, RFC 5746) than tlskit's one gap.

## What was integrated

`crates/gohttp/src/tls/legacy.rs`. Hooks in `tls.rs`: `mod legacy`, the dispatch at the top
of `client_detailed`, `Conn` now wrapping the rustls connection or the legacy one, and
`net_op_error` returning an error a socket wrapper already gave in Go's form.

- Used **only** when Go's `supportedVersions` contains TLS 1.0 or 1.1 (`MinVersion` < 1.2) and
  FIPS 140-3 mode is off. Every other configuration stays on rustls, unchanged.
- tlskit then runs the whole connection: Go's single ClientHello cannot be continued by a
  different engine. So a server that answers with TLS 1.3 or TLS 1.2 AEAD is also served by
  tlskit under such a configuration. This difference cannot be avoided, short of a second
  connection, which Go never makes.
- ClientHello: Go's versions, Go's suite list and order (`aes_gcm_hardware` as on the rustls
  path), ALPN, SNI as `hostnameInSNI`, EMS offered. Go's check of the ServerHello version
  (`tls: server selected unsupported protocol version %x` + `protocol_version` alert) is done
  on the plaintext ServerHello.
- Certificates: `GoVerifier` (Go's chain/host/validity/EKU/name-constraint rules, `RootCAs`
  or system roots, `InsecureSkipVerify`, the public key type check, `VerifyPeerCertificate`,
  `VerifiedChains`), then the handshake signature. Go's texts: `tls: failed to verify
  certificate: x509: ...`, `tls: invalid signature by the server certificate: ...`,
  `remote error: tls: <alert>`, the record header errors, `EOF`.
- Client certificates (TLS 1.2/1.3): the rustls-rustcrypto signing key of the rustls path,
  offered to a CertificateRequest whose CAs issued a chain certificate (Go's
  `getClientCertificate`), always with `get_client_certificate`. If a TLS 1.0/1.1 server asks
  and the configuration has a certificate, the connection is refused (`Error::Unsupported`,
  `handshake_failure` alert). It never silently connects without the configured certificate.
- Wiring: lib/pq options reach it unchanged (`pq/ssl.rs` passes min/max). go-mssqldb
  `tlsmin=1.0|1.1` now goes through gohttp also with `TrustServerCertificate` /
  `InsecureSkipVerify` (`drivers-mssql-rs/src/connect.rs`, the TDS socket unchanged). S2A
  configs reach it through `gohttp::tls::Config` (S2A client certificates are a separate
  open row: the signing hook).

## Proof (Go `./tbls` / Go `crypto/tls` vs Rust; throwaway peers, PKI generated in scratch)

| Harness | Peer | Cases | Same | Differences |
|---|---|---|---|---|
| gohttp `tls::dial` vs Go `tls.DialWithDialer` (versions × names × roots × insecure × ALPN × client cert) | Go servers: TLS 1.0, 1.1 (RSA, ECDSA, expired, RSA-1024, RSA-kx-only, mTLS), TLS 1.2 CBC (RSA, ECDSA, mTLS), 1.2 GCM, 1.3 (mTLS) | 133 | 130 | 2 × default config vs TLS 1.2-CBC-only server (rustls path, gap 1); 1 × TLS 1.0 + client certificate (gap 2) |
| `tbls out -t json` front door vs `./tbls`, lib/pq `ssl_min/max_protocol_version`, `sslmode` require/verify-full, wrong roots, IP host, client certificate | postgres:15 limited to TLS 1.0 / TLS 1.1 / TLS 1.2 + `ECDHE-RSA-AES128-SHA` | 30 | 27 | pg12cbc default config (gap 1); TLS 1.0 and 1.1 with `sslcert` (gap 2: Rust refuses, the front door fell back to Go) |
| `tbls out -t json` front door vs `./tbls`, go-mssqldb `tlsmin`, `encrypt=true/false/disable`, `TrustServerCertificate`, `certificate`, `hostnameincertificate` | SQL Server 2019, `tlsprotocols = 1.0`, ECDHE-RSA CBC | 13 | 13 | none (fallback 0) |

## Remaining gaps (Go connects, Rust does not)

Update (G2, 2026-12-13, ADR-031): gaps 1 and 2 are closed. Gap 1: rustls first, then a second
connection with tlskit and Go's ClientHello when the server refused rustls' offer
(`gohttp::tls::client_redial`; `tls::dial`, the HTTP transport and drivers-mssql-rs re-dial;
lib/pq, MySQL, MongoDB, Spanner and S2A still need the one-call change in their crates). Gap 2:
vendored tlskit patch (`rust/vendor/PATCHES.md`). Proof: `crates/gohttp/tests/tls_fallback.rs`
182/182 against Go; lib/pq front door 20/20 against PostgreSQL 15 at TLS 1.0 / 1.1 with
client certificates. The list below is the state before G2.

1. **Default configuration (MinVersion 1.2) against a TLS 1.2 server that offers only CBC
   suites.** Go offers the CBC suites in every ClientHello. rustls has none, and this
   integration keeps rustls for these configurations, as the user asked. Options for the
   user: (a) accept; (b) route every configuration through tlskit (Go-exact, but rustls then
   serves no connection); (c) rustls first, then on `handshake_failure` a second connection
   with tlskit (needs a redial in every driver, and the server sees two connections, which Go
   never makes).
2. **TLS 1.0/1.1 with a client certificate** (lib/pq `sslcert`, S2A). tlskit 0.1.0 lacks it.
   Options: upstream request, a small patch in `rust/vendor` (Certificate +
   CertificateVerify `MD5||SHA1` / SHA-1 in `tls10`), or accept.
3. Not observable through tbls: no ML-KEM hybrid groups and no P-521 in the legacy
   ClientHello (only for configurations with `MinVersion` < 1.2; servers still negotiate
   X25519/P-256/P-384); no stapled OCSP on the legacy path (`ocsp_response` is empty; its users,
   MongoDB and Snowflake, never lower the version); one client credential chosen by issuer DN
   (Go also checks key/scheme compatibility first).
