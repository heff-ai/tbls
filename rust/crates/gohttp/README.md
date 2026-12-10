# gohttp

Pure-Rust port (no C, no asm, no WASM; ADR-011) of the parts of Go 1.27.3's `crypto/tls`,
`crypto/x509` (Linux system roots, `Certificate.Verify`), `encoding/pem`, `net/http`
(HTTP/1.1 `Client`/`Transport`), `golang.org/x/net/http/httpproxy` (`ProxyFromEnvironment`)
and a minimal HTTP/2 client for gRPC, with Go's exact error texts. TCP is dialed through
`crates/gonet` (Go's resolver and dialer texts). TLS is rustls 0.23 with the RustCrypto
provider (`rustls-rustcrypto`); certificate verification is a port of Go's verifier, not
webpki's.

Everything Go does that this crate does not reproduce exactly returns
`Error::Unsupported(..)` (the caller declines); it never silently differs.

## API (sync, no async runtime)

```rust
use gohttp::{Error, Result};               // Error::Go(exact Go err.Error()) | Error::Unsupported(why)

// ---- crypto/x509 -------------------------------------------------------------------
gohttp::x509::CertPool::new() -> CertPool                         // x509.NewCertPool()
gohttp::x509::CertPool::system() -> Result<CertPool>             // x509.SystemCertPool(): SSL_CERT_FILE,
                                                                  // SSL_CERT_DIR, /etc/ssl/certs/ca-certificates.crt, ...
pool.append_certs_from_pem(&pem_bytes) -> bool                    // CertPool.AppendCertsFromPEM
pool.add_cert(gohttp::x509::parse_certificate(&der)?)            // CertPool.AddCert
pool.len(); pool.subjects()
gohttp::x509::verify(&leaf, &VerifyOptions{..}) -> Result<()>     // Certificate.Verify
gohttp::x509::load_on_disk_roots(file, dir)                       // loadOnDiskRoots (tests)

// ---- crypto/tls ----------------------------------------------------------------------
gohttp::tls::x509_key_pair(cert_pem: &[u8], key_pem: &[u8]) -> Result<tls::Certificate>   // tls.X509KeyPair
gohttp::tls::load_x509_key_pair(cert_file: &str, key_file: &str) -> Result<tls::Certificate> // tls.LoadX509KeyPair

#[derive(Clone, Default)]
pub struct gohttp::tls::Config {                // tls.Config (the fields drivers set)
    pub server_name: String,                    // "" -> host of the dialed address (tls.Dial / net/http)
    pub insecure_skip_verify: bool,
    pub root_cas: Option<CertPool>,             // None -> system roots (loaded once, like Go)
    pub certificates: Vec<tls::Certificate>,    // client certificates (Go's selection rules)
    pub next_protos: Vec<String>,               // ALPN
    pub min_version: u16,                       // 0 = Go default (TLS 1.2); tls::VERSION_TLS12/13
    pub max_version: u16,                       // 0 = Go default (TLS 1.3)
}

pub trait gohttp::tls::Socket: Read + Write     // what a net.Conn gives the error texts
    { fn addrs(&self) -> Option<(SocketAddr, SocketAddr)>; fn set_read_timeout(..); fn set_write_timeout(..) }
gohttp::tls::TcpConn::new(std::net::TcpStream) // TcpStream + the addresses Go keeps from the dial (preferred)
                                                // (TcpStream itself also implements Socket)

// tls.Client(conn, cfg).Handshake(): over any Socket (gonet's TcpStream wrapped in TcpConn,
// or a stream that already spoke a pre-TLS protocol, e.g. Postgres SSLRequest)
gohttp::tls::client<S: Socket>(conn: S, cfg: &Config) -> Result<tls::Conn<S>>
gohttp::tls::client_detailed(conn, cfg, deadline: Option<Instant>) // + RecordHeaderError header, ctx deadline
// tls.DialWithDialer(&net.Dialer{Timeout}, network, addr, cfg)
gohttp::tls::dial(network: &str, addr: &str, cfg: &Config, timeout: Option<Duration>)
    -> Result<tls::Conn<tls::TcpConn>>
impl Read + Write for tls::Conn<S>; impl Socket for tls::Conn<S>   // io errors carry Go texts:
gohttp::tls::go_error_of(&io::Error) -> Error                       //   `unexpected EOF`, `remote error: tls: ...`,
                                                                    //   `read tcp L->R: read: connection reset by peer`
conn.negotiated_protocol() -> Option<String>    // ConnectionState().NegotiatedProtocol
conn.version() -> u16                           // ConnectionState().Version
conn.peer_certificates() -> Vec<Vec<u8>>        // DER, leaf first
conn.get_ref() -> &S; conn.get_mut() -> &mut S; conn.close()        // close_notify

// ---- net/http ------------------------------------------------------------------------
gohttp::http::Header                            // http.Header (canonical keys): add/set/get/values/del/has/iter
gohttp::http::Request::new(method, url, body: Option<Vec<u8>>) -> Result<Request>
                                                // http.NewRequest: `parse "u": ...`, `net/http: invalid method "M"`
req.header; req.host; req.close                 // pub fields

#[derive(Clone, Default)]                        // Default = http.DefaultTransport's settings
pub struct gohttp::http::Transport {
    pub tls_client_config: Option<tls::Config>,
    pub proxy: http::Proxy,                     // FromEnvironment (default) | None | Url(String) | Config(proxy::Config)
    pub disable_compression: bool,
    pub disable_keep_alives: bool,
    pub dial_timeout: Option<Duration>,         // 30s
    pub tls_handshake_timeout: Option<Duration>,// 10s
    pub response_header_timeout: Option<Duration>, // must stay None (declines otherwise)
    pub idle_conn_timeout: Option<Duration>,    // 90s
    pub max_idle_conns_per_host: usize,         // 2
    pub proxy_connect_header: Header,
    pub pool: ConnPool,                         // keep-alive pool, shared by clones
}
#[derive(Clone, Default)]
pub struct gohttp::http::Client { pub transport: Transport, pub timeout: Option<Duration> }   // http.Client
client.do_request(req) -> Result<Response>      // Client.Do: errors are `Get "url": <cause>` (*url.Error)
client.get(url) -> Result<Response>             // Client.Get
transport.round_trip(&req) -> Result<Response>  // Transport.RoundTrip (no redirects, no url.Error)
gohttp::http::analyze_http_resource_get(url, headers) -> Result<Response>  // tbls' AnalyzeHTTPResource request
gohttp::http::gunzip_bytes(&[u8]) -> Result<Vec<u8>>                       // compress/gzip ReadAll

pub struct gohttp::http::Response {
    pub status: String, pub status_code: u16, pub proto: String, pub proto_major: u32, pub proto_minor: u32,
    pub header: Header, pub content_length: i64, pub transfer_encoding: Vec<String>, pub close: bool,
    pub uncompressed: bool, pub body: http::Body, pub request_url: String,
}
impl Read for Body                              // io errors: tls::go_error_of(&e)
resp.body.read_all() -> Result<Vec<u8>>         // io.ReadAll(resp.Body) with Go's error text

// ---- golang.org/x/net/http/httpproxy ----------------------------------------------------
gohttp::proxy::Config::from_environment()       // HTTP_PROXY/http_proxy, HTTPS_PROXY/https_proxy, NO_PROXY/no_proxy,
                                                // CGI = REQUEST_METHOD set
cfg.proxy_func().proxy_for_url(&url) -> Result<Option<Url>>   // ProxyFunc()(reqURL)
gohttp::proxy::env_proxy_func()                 // envProxyFunc (read once per process)
gohttp::url::parse(s) -> Result<Url>            // net/url.Parse (copy of datasource-rs's port)

// ---- HTTP/2 (gRPC) --------------------------------------------------------------------
gohttp::h2::dial_tls(addr, &tls::Config, timeout) -> Result<h2::Conn<tls::Conn<TcpConn>>>  // ALPN h2
gohttp::h2::dial_h2c(addr, timeout) -> Result<h2::Conn<TcpConn>>       // prior knowledge (Spanner emulator)
gohttp::h2::Conn::handshake(sock: impl Socket)
conn.request(&h2::Request{method, scheme, authority, path, headers, body}) -> Result<h2::Response>
h2::Response { status, headers, body, trailers }; resp.get("grpc-status")
gohttp::h2::grpc_frame(&msg) -> Vec<u8>; gohttp::h2::grpc_unframe(&body) -> Result<Vec<Vec<u8>>>

// ---- time ---------------------------------------------------------------------------
gohttp::gotime::format_local_rfc3339(unix_secs) -> Result<String>   // t.Format(RFC3339) in time.Local
```

## Glue for consumers

- tbls `http(s)://` datasource (`AnalyzeHTTPResource`): `http::analyze_http_resource_get(url,
  &dsn.headers)`; an `Err(Error::Go(t))` is Go's error text (`Get "url": ...`); then decode
  `resp.body` as JSON. Go decodes from the stream (`json.NewDecoder(resp.Body).Decode`): a body
  read error is Go's decoder error; reading with `body.read_all()` first is identical unless the
  body fails after a complete JSON value (Go then succeeds): read incrementally to keep that.
- `github://`: no helper yet; ghfs/go-github-client (token env vars, contents API) must be
  ported on top of `http::Client` (unowned).
- MongoDB TLS, Postgres/MySQL/SQL Server TLS: dial (gonet), speak the pre-TLS bytes, wrap the
  stream in `tls::TcpConn::new(stream)` and call `tls::client(conn, &cfg)` with `server_name` set
  the way the Go driver sets `tls.Config.ServerName`; `dsn.tls.ca/cert/key` map to
  `CertPool::append_certs_from_pem` and `tls::load_x509_key_pair`.
- Cloud REST clients (Snowflake, Databricks, DynamoDB, BigQuery, OAuth token endpoints): one
  `http::Client` per Go client (it pools keep-alive connections); the error text of a failed
  call is exactly Go's `*url.Error` text; build SDK-specific wrapping on top.
- Spanner (gRPC): `h2::dial_tls(host:443, &cfg, ..)` or `h2::dial_h2c(SPANNER_EMULATOR_HOST)`,
  then `conn.request` with `content-type: application/grpc`, `te: trailers`, a `grpc_frame`d
  protobuf body; read `grpc-status`/`grpc-message` from the trailers. grpc-go's error texts are
  the Spanner crate's to reproduce. HTTP/2 is needed only by Spanner (BigQuery uses REST/JSON).

## What is not reproduced (declines with `Unsupported`)

- TLS alerts that can come from rustls offering something Go does not (handshake_failure,
  illegal_parameter, insufficient_security, missing/unsupported_extension; protocol_version when
  `min_version` < TLS 1.2): rustls-rustcrypto has no TLS 1.2 CBC suites, no TLS 1.0/1.1, no
  X25519MLKEM768; any other rustls error without a Go text.
- Certificates: signature algorithms/keys the RustCrypto provider lacks (P-521, ECDSA with a
  hash not matching the curve pairs P-256/P-384 x SHA-256/384, unusual RSA-PSS parameters);
  chains needing name constraints or certificate-policy processing; certificates whose DER
  this parser rejects (Go's parse texts); a hint text with non-ASCII names.
- `time.Local` from Go's embedded tzdata (zone name not found on disk).
- HTTP: SOCKS proxies, IDNA host names, `Expect: 100-continue`, `ResponseHeaderTimeout`,
  101 Switching Protocols, response `Trailer` declarations, failed request writes, corrupt
  deflate data in gzip bodies (`flate: corrupt input before offset N`), non-UTF-8 status lines
  and header values.
- Private keys Go reports with `asn1:` parse texts.
- HTTP/2 protocol errors (stream resets, GOAWAY, bad frames) decline; HTTP/2 is not used for
  `https://` requests of `http::Client` (ALPN offers `http/1.1`, where Go's DefaultTransport
  offers `h2` and would speak HTTP/2 to servers that accept it: same responses, different
  protocol on the wire).

## Proof (differential against Go 1.27.3; all tests run offline, without Go)

Probes live outside the repo (`/tmp/claude-0/s/471792556918/scratchpad/probes/gohttp`, module
`gohttpprobe`, golang.org/x/net v0.62.0 as tbls' go.mod). Fixtures and Go's outputs are in
`tests/fixtures`.

| test | oracle | result |
|---|---|---|
| `tests/x509_corpus.rs` | `cmd/x509corpus`: random chains (RSA/ECDSA/Ed25519/P-521 keys, expiry, CA flags, path length, key usage, EKU, SANs/IPs/wildcards/CN-only, critical extensions, decoy CAs with same subjects, missing/extra intermediates, self-signed leaves, time zones) and `Certificate.Verify` | 600 cases committed: 570 identical, 22 declined, 0 different; 10,000 more (seeds 2-11) run in scratch: 9,347 identical, 437 declined, 0 different |
| `tests/http_diff.rs` | `cmd/httpclient` (net/http, crypto/tls) against the same in-process scripted servers (`tests/support`, `examples/testserver.rs`) | 206 cases: 205 identical, 1 declined (SOCKS), 0 different; the Go oracle re-recorded twice, identical |
| `tests/proxy_table.rs` | `cmd/proxytable` (`httpproxy.Config.ProxyFunc`) | 3,000 identical, 0 different |
| `tests/roots_table.rs` | `cmd/roots` (`x509.SystemCertPool` with `SSL_CERT_FILE`/`SSL_CERT_DIR`) | 16 identical; live default roots (ignored test) identical (121 certs) |
| `tests/keypair_table.rs` | `cmd/keypair` (`tls.LoadX509KeyPair`) | 108 pairs: 98 identical, 10 declined (asn1 texts), 0 different |
| `tests/tz_table.rs` | `cmd/tz` (`-tags timetzdata`) | 98: 91 identical, 7 declined (zone only in embedded tzdata), 0 different |
| `tests/h2_replay.rs` | `cmd/h2probe` (x/net/http2 server + Transport) | replay of a recorded Go h2c server: identical to Go's client; live (h2c and TLS/ALPN, 9 requests each incl. flow control, CONTINUATION, HPACK dynamic table, trailers, RST_STREAM): identical |

The probe sources are kept in `tests/probes/` (`<name>.go.txt` is `cmd/<name>/main.go`,
`go.mod.txt` the module file; renamed so tbls' Go module does not build them). To re-record:
copy them back into a module outside the repo, `go run ./cmd/gencerts tests/fixtures/certs` (new
PKI), `python3 cases.py > tests/fixtures/http_cases.json`, then `record.sh.txt` (starts
`examples/testserver`, runs `cmd/httpclient`, writes `http_expected.jsonl`) and the other
probes as described at the top of each test file. Live tests: `GOHTTP_LIVE_SYSTEM_ROOTS=<cmd/roots
output> cargo test -- --ignored`.
