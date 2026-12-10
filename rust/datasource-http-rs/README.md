# datasource-http-rs

Rust port of tbls `datasource.AnalyzeHTTPResource` (the `http://` / `https://` datasource with
`dsn.headers`), over `crates/gohttp` (Go 1.27.3's `net/http` client, `crypto/tls`, `crypto/x509`
and `ProxyFromEnvironment`, pure Rust, ADR-011). The front door calls it from
`cmd-rs/src/source.rs` when `dsn.tls` is not set (with `dsn.tls`, `datasource-rs` gives Go's
`dsn.tls is not supported for this datasource`).

The same proof kit (below) also covers `dsn.tls` and the native TLS parameters of the SQL
drivers wired in this change: `drivers-postgres-rs` (lib/pq `ssl.go`: `sslmode`,
`sslrootcert`, `sslcert`/`sslkey`, `~/.postgresql`, `sslsni`, `ssl_min/max_protocol_version`),
`drivers-mysql-rs` (go-sql-driver `tls=true|skip-verify|preferred|<name>`, tbls
`registerMySQLTLS` through `datasource_rs::analyze_with_mysql_tls`) and `drivers-mssql-rs`
(go-mssqldb `TrustServerCertificate=false`, `certificate=*.pem|*.der`).

## What Go does, and what is reproduced

- `http.NewRequest("GET", url, nil)`, each `dsn.headers` entry `Header.Add`ed,
  `http.Client{Timeout: 10s}` on the default transport (redirects, gzip, HTTP/2 over TLS,
  proxies from the environment, system roots / `SSL_CERT_FILE` / `SSL_CERT_DIR`): gohttp.
- The status code is not checked: a 404 page is decoded as JSON (Go's decode error).
- `json.NewDecoder(resp.Body).Decode(s)` then `s.Repair()`: the body is read while decoding
  (`decode_stream`): when the body fails, Go returns the read error (`unexpected EOF`, the
  client timeout's `context deadline exceeded (Client.Timeout or context cancellation while
  reading body)`) unless a syntax error or a complete value came first.

## Declined (`Unsupported`, the original answers)

- Two `dsn.headers` keys that canonicalize alike (`x-a`, `X-A`): Go adds them in map order,
  which is random.
- JSON syntax errors whose text quotes a non-ASCII rune, a high byte or an escape: jsontext
  reports them on what its buffer held, which depends on how the network split the body.
- A body that fails right after a complete JSON value (whether jsontext reads on is not
  modelled).
- `... write: broken pipe` and `remote error: tls: ...` request errors: a TLS 1.3 server that
  rejects the client after the handshake races the request write; Go prints the alert, a
  broken pipe, a reset or `http2: client conn could not be established` from run to run.
- A client timeout on an `https://` URL: the 10 s client timeout and the transport's 10 s TLS
  handshake timeout race in Go when the handshake stalls.
- Whatever gohttp declines (SOCKS proxies, HTTPS proxies speaking HTTP/2, ...).
- Bytes after the response on a keep-alive HTTP/1.x connection (a server sending more than
  its Content-Length, or after a 204/304 or the last chunk): Go's transport logs
  `Unsolicited response received on idle HTTP channel ...` to stderr once the body was read
  to its end (whether it got there races when the decoder stops early); the log line is not
  reproduced (`gohttp::http::unsolicited_response_seen`, `Body::has_bytes_after_body`).

## Proof (differential against Go `./tbls`, 2026-12-10)

Probe sources are in `tests/probes/` (`*.go.txt` are Go files, `*.py.txt` the case lists and
runner; the last results are `result_*.txt`). Setup, in a scratch directory outside the repo:

- `httpsrv.go.txt` (module `httpsrv.go.mod.txt`): HTTP and HTTPS test servers on
  127.0.0.1:18801-18816 with a throwaway CA (good, mismatched, expired, self-signed,
  client-certificate-required, TLS 1.2-only, HTTP/1.1-only certificates), forward proxies
  (CONNECT, 407 with Basic auth), raw TCP misbehaviour (close, reset, garbage, partial
  headers, hang).
- `pki.go.txt`: CA, other CA, intermediate, server and client certificates for the database
  servers; throwaway containers (never the shared compose ones, which were only connected to):
  PostgreSQL 15 with `pg-start.sh.txt` (ports 55491, 45492 intermediate chain, 55493 expired,
  55494 other CA, 55495 RSA; `hostssl ... cert` for `certuser`), MySQL 8.4 with
  `my-start.sh.txt` (43391, 43397 other CA), MariaDB 10.5 (43393), SQL Server 2019 with
  `mssql.conf.txt` (41433).
- `run.py.txt <cases>`: runs Go `./tbls` and the front door (`RUST_ANYTHING_FALLBACK_LOG`
  counts declines) with a clean environment, compares stdout, stderr and exit code (ephemeral
  ports, certificate-expiry timestamps and go-sql-driver log timestamps normalized).

| cases | total | identical | declined | mismatched |
|---|---:|---:|---:|---:|
| `http_cases` (http(s) source, headers, TLS errors, redirects, proxies, timeouts, URL errors, decode errors, dsn.tls rejection) | 146 | 141 | 5 | 0 |
| `pg_cases` (sslmode, sslrootcert, client certs, `~/.postgresql`, dsn.tls rewrite + conflicts) | 79 | 79 | 0 | 0 |
| `my_cases` (tls param, caching_sha2/sha256 over TLS, dsn.tls registration + errors, servers without TLS) | 64 | 63 | 1 | 0 |
| `ms_cases` (TrustServerCertificate=false, certificate .pem/.der, dsn.tls rewrite + conflicts) | 39 | 36 | 3 | 0 |

Declines in the database suites: MySQL client certificate rejected by the server
(go-sql-driver logs and returns `invalid connection`); SQL Server `certificate=*.der` that Go
rejects with an asn1 text; `tlsmin=1.3` against a TLS 1.2 server and `encrypt=strict`.

Independent verification (2026-12-10): `verify_srv_extra.go.txt` adds to a copy of the test
server (ports shifted to 198xx) a raw-response server on 19820 (malformed status lines and
headers, duplicate/negative Content-Length, unsupported Transfer-Encoding, bad chunks, 1xx,
101, 204/304, broken gzip, odd redirects, BOM, deep nesting, bytes after the body) and TLS
servers 19821-19833 (CN-only, client-auth-only EKU, intermediate sent/missing, not yet valid,
RSA TLS 1.2, wildcard-only, IP-only, TLS 1.0-only, junk chain, many names, CA as leaf). Case
lists `verify_*_cases.py.txt` (also URL forms, header edge cases, proxy/NO_PROXY variants,
SSL_CERT_FILE/DIR variants, dsn.tls validation for every driver, shared MySQL 8 / SQL Server
TLS, throwaway PostgreSQL 15 and MariaDB 10.5 with TLS); results in `verify_results.txt`:

| cases | total | identical | declined | mismatched |
|---|---:|---:|---:|---:|
| `verify_http_cases` | 163 | 149 | 14 | 0 |
| `verify_extra_cases` (bytes after the body) | 14 | 4 | 10 | 0 |
| `verify_db_cases` (dsn.tls validation, shared servers) | 86 | 84 | 2 | 0 |
| `verify_maria_cases` (MariaDB with TLS) | 30 | 29 | 1 | 0 |
| `verify_pg_cases` (the 79 `pg_cases` + 26 more) | 105 | 104 | 1 | 0 |

Unit tests: `cargo test` (decode_stream against scripted bodies).
