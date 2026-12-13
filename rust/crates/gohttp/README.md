# gohttp

Pure-Rust port (no C, no asm, no WASM; ADR-011) of the parts of Go 1.27.3's `crypto/tls`,
`crypto/x509` (Linux system roots, `Certificate.Verify`), `encoding/pem`, `net/http`
(`Client`/`Transport`: HTTP/1.1, HTTP/2 over ALPN `h2` as `DefaultTransport`, HTTP(S) and
SOCKS5 proxies), `golang.org/x/net/http/httpproxy` (`ProxyFromEnvironment`),
`golang.org/x/crypto/ocsp` (v0.58.0) and a synchronous HTTP/2 client (also used by gRPC), with
Go's exact error texts. TCP is dialed through
`crates/gonet` (Go's resolver and dialer texts). TLS is rustls 0.23 with the RustCrypto
provider (`rustls-rustcrypto`); certificate verification is a port of Go's verifier, not
webpki's. Configurations that permit TLS 1.0/1.1 (`min_version` below TLS 1.2, outside FIPS
140-3 mode) run on tlskit instead (`src/tls/legacy.rs`, ADR-030): TLS 1.0/1.1 and the TLS 1.2
CBC suites with Go's single ClientHello.

Since wave 11 (P5, 2026-12-11) nothing here declines to Go. Since G2 (2026-12-13) the TLS
client returns no `Error::Unsupported` at all: TLS 1.0/1.1 client certificates are sent
(vendored tlskit patch), and a TLS 1.2 server with only CBC suites gets a connection with the
default configuration (rustls, then a second connection with tlskit; ADR-031). Where Go and
this crate both fail, a few rare internal texts are meaningful Rust texts instead of Go's
(listed below).

## API (sync, no async runtime)

```rust
use gohttp::{Error, Result};               // Error::Go(exact Go err.Error()) | Error::Unsupported(why)

// ---- crypto/tls key exchanges (Go 1.27.3 defaults, in Go's order) -------------------------
gohttp::kx::go_default_groups()                 // X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024,
                                                // X25519, P-256, P-384, P-521 (RustCrypto ml-kem, x25519-dalek,
                                                // p256/p384/p521); key shares X25519MLKEM768 + X25519 as Go;
                                                // GODEBUG (tlsmlkem=0, tlssecpmlkem=0) ignored: D6

// ---- golang.org/x/crypto/ocsp (primitives for mongo-go-driver / gosnowflake ports) -----------
gohttp::ocsp::parse_response_for_cert(der, cert: Option<&Certificate>, issuer: Option<&Certificate>)
    -> Result<ocsp::Response>                   // ocsp.ParseResponseForCert: ParseError/ResponseError texts,
                                                // `bad OCSP signature: ...`, `bad signature on embedded certificate: ...`
gohttp::ocsp::parse_response(der, issuer)       // ocsp.ParseResponse
ocsp::Response { raw, status (GOOD|REVOKED|UNKNOWN), serial_number, produced_at, this_update, next_update,
    revoked_at, revocation_reason, certificate, tbs_response_data, signature, signature_algorithm,
    issuer_hash, raw_responder_name: Option, responder_key_hash: Option, extensions }
resp.check_signature_from(&issuer)              // Response.CheckSignatureFrom
gohttp::ocsp::create_request(cert, issuer, Option<Hash>) -> Result<Vec<u8>>   // ocsp.CreateRequest (SHA-1 default)
gohttp::ocsp::parse_request(der) -> Result<ocsp::Request>   // ocsp.ParseRequest; Request::marshal()
gohttp::ocsp::check_signature(cert, algo, signed, sig)      // x509.Certificate.CheckSignature (SHA-1 allowed)
gohttp::ocsp::certificate_signature_algorithm(cert)         // Certificate.SignatureAlgorithm
gohttp::ocsp::GoTime { secs, nanos }: .string() (time.Time.String(), UTC), .is_zero(), GoTime::zero()
// Policies (must-staple, responder EKU, thisUpdate/nextUpdate windows, caches, responder
// fetches over http::Client) are the consumers' (drivers-mongodb-rs, drivers-snowflake-rs).

// ---- crypto/x509 -------------------------------------------------------------------
gohttp::x509::CertPool::new() -> CertPool                         // x509.NewCertPool()
gohttp::x509::CertPool::system() -> Result<CertPool>             // x509.SystemCertPool(): SSL_CERT_FILE,
                                                                  // SSL_CERT_DIR, /etc/ssl/certs/ca-certificates.crt, ...
pool.append_certs_from_pem(&pem_bytes) -> bool                    // CertPool.AppendCertsFromPEM
pool.add_cert(gohttp::x509::parse_certificate(&der)?)            // CertPool.AddCert
pool.len(); pool.subjects()
gohttp::x509::verify(&leaf, &VerifyOptions{..}) -> Result<()>     // Certificate.Verify
gohttp::x509::verify_chains(&leaf, &opts) -> Result<Vec<Vec<Arc<Certificate>>>>   // its chains, Go's order
cert.extensions: Vec<x509::Extension{id, critical, value}>         // Certificate.Extensions (OID content bytes)
cert.ocsp_server; cert.issuing_certificate_url                     // OCSPServer, IssuingCertificateURL
cert.unverified: Option<&str>   // Go's parser validates a part this one cannot (P-224 point, ML-DSA/DSA
                                // key, times in names, URI SANs, name constraints): Go outcome unknown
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
}   // makeClientHello's config errors: `tls: invalid NextProtos value`, `tls: NextProtos values
    // too large`, `tls: no supported versions satisfy MinVersion and MaxVersion` (after the dial)

pub trait gohttp::tls::Socket: Read + Write     // what a net.Conn gives the error texts
    { fn addrs(&self) -> Option<(SocketAddr, SocketAddr)>; fn set_read_timeout(..); fn set_write_timeout(..) }
gohttp::tls::TcpConn::new(std::net::TcpStream) // TcpStream + the addresses Go keeps from the dial (preferred)
                                                // (TcpStream itself also implements Socket)

// tls.Client(conn, cfg).Handshake(): over any Socket (gonet's TcpStream wrapped in TcpConn,
// or a stream that already spoke a pre-TLS protocol, e.g. Postgres SSLRequest)
gohttp::tls::client<S: Socket>(conn: S, cfg: &Config) -> Result<tls::Conn<S>>
gohttp::tls::client_detailed(conn, cfg, deadline: Option<Instant>) // + RecordHeaderError header, ctx deadline
gohttp::tls::client_redial(conn, cfg, deadline, &mut |first_err| Some(new_socket)) // ADR-031 retry
gohttp::tls::client_tlskit(conn, cfg, deadline)   // the second connection, for drivers that redo a preamble
gohttp::tls::negotiation_failure(&rustls_err, server_hello_seen) / retry_permitted(&cfg)
// tls.DialWithDialer(&net.Dialer{Timeout}, network, addr, cfg)
gohttp::tls::dial(network: &str, addr: &str, cfg: &Config, timeout: Option<Duration>)
    -> Result<tls::Conn<tls::TcpConn>>
impl Read + Write for tls::Conn<S>; impl Socket for tls::Conn<S>   // io errors carry Go texts:
gohttp::tls::go_error_of(&io::Error) -> Error                       //   `unexpected EOF`, `remote error: tls: ...`,
                                                                    //   `read tcp L->R: read: connection reset by peer`
conn.negotiated_protocol() -> Option<String>    // ConnectionState().NegotiatedProtocol
conn.version() -> u16                           // ConnectionState().Version
conn.verified_chains() -> Vec<Vec<Vec<u8>>>     // ConnectionState().VerifiedChains (DER, leaf first, Go's order;
                                                //   empty with insecure_skip_verify)
conn.ocsp_response() -> Vec<u8>                 // ConnectionState().OCSPResponse (stapled; TLS 1.2 and 1.3)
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
    pub response_header_timeout: Option<Duration>, // net/http: timeout awaiting response headers
                                                //   (HTTP/2: http2: timeout awaiting response headers)
    pub idle_conn_timeout: Option<Duration>,    // 90s
    pub max_idle_conns_per_host: usize,         // 2
    pub proxy_connect_header: Header,
    pub pool: ConnPool,                         // keep-alive pools (HTTP/1.1, HTTP/2), shared by clones
    pub force_attempt_http2: bool,              // true (DefaultTransport); HTTP/2 off when false and a
    pub custom_dial: bool,                      //   tls_client_config or a Go DialContext (custom_dial) is set
}                                               //   (Transport.protocols); GODEBUG=http2client=0 ignored (D6)
// Proxy URLs: http, https, socks5, socks5h (SOCKS5 with user/password from the URL userinfo).
// HTTPS to a server that picks ALPN h2: HTTP/2 (x/net/http2 as bundled in net/http): Proto
// "HTTP/2.0", Status "<code> <StatusText>", Content-Length rules, transparent gzip, connection
// reuse; HTTP/1.1 otherwise, unchanged.
gohttp::http::status_text(code) -> &str         // http.StatusText
#[derive(Clone, Default)]
pub struct gohttp::http::Client { pub transport: Transport, pub timeout: Option<Duration> }   // http.Client
client.do_request(req) -> Result<Response>      // Client.Do: errors are `Get "url": <cause>` (*url.Error)
client.get(url) -> Result<Response>             // Client.Get
transport.round_trip(&req) -> Result<Response>  // Transport.RoundTrip (no redirects, no url.Error)
gohttp::http::analyze_http_resource_get(url, headers) -> Result<Response>  // tbls' AnalyzeHTTPResource request
gohttp::http::gunzip_bytes(&[u8]) -> Result<Vec<u8>>                       // compress/gzip ReadAll
gohttp::http::unsolicited_response_seen() -> bool   // an idle HTTP/1.x conn had bytes waiting (logged to stderr as Go's readLoop does, W12)
body.has_bytes_after_body() -> bool                 // bytes buffered past this HTTP/1.x body's end (Go logs them once the body is read to its end)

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
conn.send_request(&req) -> Result<u32>          // streaming: stream id; then read_head(sid) -> h2::Head
conn.read_head(sid); conn.read_data(sid) -> Result<Option<Vec<u8>>>; conn.take_trailers(); conn.usable()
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
  Bytes after a keep-alive response are logged to stderr when the connection is released
  (`Unsolicited response received on idle HTTP channel ...`, Go's standard logger line).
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

## W12 pre-lift audit (2026-12-13)

Found by the front-door sweep `rust/scripts/net_adv_w12/` (Go `./tbls` vs the front door) and
fixed here, each where Go succeeds or prints something the port did not:
- Server handshake signatures as Go checks them (`src/tls/hsig.rs`, both engines): Go's
  `signature_algorithms` list (ML-DSA-44/65/87 when TLS 1.3 is possible, ECDSA P-521/SHA-512,
  Ed25519; rustls-rustcrypto offered neither ML-DSA nor 0x0603), ECDSA over the key's own curve
  with the scheme's hash in TLS 1.2, `signatureSchemesForPublicKey` in TLS 1.3, Go's texts
  (`tls: certificate used with invalid signature algorithm`, `expected an ECDSA public key, got
  ...`). Before: P-521 server keys and ECDSA keys signing with another curve's hash failed.
- ML-DSA certificates (Go 1.27): TLS 1.3 server keys (`tls: server's certificate uses ML-DSA,
  which requires TLS 1.3` otherwise) and ML-DSA signatures in chains (`x509::PublicKeyAlgorithm::
  MlDsa`, Go's parameter-mismatch and `ML-DSA verification failure` texts).
- The tlskit retry (ADR-031) offers Go's signature schemes and P-521: Ed25519 and P-521
  servers limited to CBC suites now connect as with Go.
- `VerifyHostname` parses with `netip.ParseAddr` (Go 1.27): scoped IPv6 names match IP SANs
  without the zone (`tests/verify_hostname_zone.rs`, Go-recorded).
- `tls: failed to parse certificate from server: ...` around server certificate parse errors
  (`x509: negative serial number` where Go says so).
- `MaxResponseHeaderBytes` (10 MiB): `net/http: server response headers exceeded 10485760
  bytes; aborted`; a long header line is scanned once (an 11 MB header took longer than the
  client timeout).
- HTTP/2 request-encoding errors carry Go's `http2: ` prefix (h2_client 170/170 live).
- The `Unsolicited response received on idle HTTP channel starting with %q; err=<nil>` log line
  (408 answers closed silently). Known difference: with more stray bytes than one read, Go
  quotes what its 4096-byte bufio buffer holds and the port the rest of its last read (same
  line, the quoted prefix can be shorter).

## Former declines, and what happens now (wave 11 P5, 2026-12-11)

Implemented as Go does (proof in parentheses; `tests/http_diff.rs` cases `p5-*`, recorded
with Go 1.27.3's `cmd/httpclient`, and `tests/x509_corpus.rs` `x509_p5_cases_match_go`,
recorded with `probes/x509p5.go.txt`):

- IDNA host names: `idnaASCII` (UTS 46 Lookup profile, `idna` crate) for the dial address and
  the proxy matcher (`NO_PROXY` entries too), `httpguts.PunycodeHostPort` (`idna.ToASCII`) for
  the Host header, `idna: invalid label "..."` (cases `p5-idna-*`).
- HTTP/1.1 `Trailer` (`fixTrailer`: header removed, keys in `Response::trailer`, `bad trailer
  key`; `p5-raw-trailer-*`), `Expect: 100-continue` (`Transport::expect_continue_timeout`,
  1 s like DefaultTransport; body after `100 Continue` or the timeout, not sent after a final
  answer; `p5-expect-*`), `101 Switching Protocols` (the body is the raw connection;
  `p5-raw-switching-101`), proxy URLs of any other scheme as HTTP proxies
  (`x-socks4-scheme`, `p5-proxy-other-scheme`), an HTTPS proxy that negotiates h2 (HTTP/2 to
  the proxy for http targets, CONNECT over it for https targets), h2 offered by a caller's
  `NextProtos` with HTTP/2 off (HTTP/1.1 on that connection, as Go), request write failures
  (`nothingWrittenError` / `HTTP/1.x transport connection broken`), non-UTF-8 header values
  and status lines (kept with U+FFFD; Go keeps the bytes), SOCKS5 target errors
  (`strconv.Atoi` texts), invalid IP-literal URL hosts (`invalid host: ParseAddr(...)`).
- HTTP/2: x/net/http2's texts (`connection error: PROTOCOL_ERROR`, `stream error: stream ID
  N; CODE; received from peer`, `http2: server sent GOAWAY and closed the connection; ...`,
  `http2: Transport received GOAWAY from server ErrCode:...`), retries on a new connection as
  `canRetryError` (graceful GOAWAY, REFUSED_STREAM, peer PROTOCOL_ERROR; up to 7 retries,
  1 s, 2 s, 4 s ... without Go's random jitter), connection-specific request headers checked
  (`invalid Connection request header: [...]`) and dropped, `Request.Close` (connection not
  reused), punycoded Hosts, `:path` rules, DATA beyond Content-Length
  (`net/http: server replied with more than declared Content-Length; truncated`), gzip gRPC
  messages.
- X.509: name constraints (`src/constraints.rs`: Go 1.27.3's sorted/pruned constraint sets,
  DNS/IP/e-mail/URI, `x509: a root or intermediate certificate is not authorized to sign for
  this name: ...`), certificate policies (`src/policies.rs`: `policiesValid`, RFC 9618 policy
  graph; `x509: no valid chains built: N candidate chains with invalid policies`), RSA-PSS
  (parameters as `getSignatureAlgorithmFromAI`, `rsa.VerifyPSS` with the hash's salt length),
  P-224 (keys and ECDSA, `p224` crate), DSA/ML-DSA key checks, times in names, URI SANs
  (`url.Parse`), VerifyHostname with an IPv6 zone (matched as a name, as Go), the two newer
  distrusted SPKI hashes; the x509 corpus is now 592 identical, 0 declined.
- `GODEBUG=fips140=on|only|debug` (ADR-027 option a): the ClientHello offers exactly Go's
  FIPS set (no X25519, AES-GCM suites only; `kx_parity::client_hello_fips140_matches_go`);
  `gohttp::fips140_mode()` returns the mode for drivers.
- `time.Local` from Go's embedded tzdata, and UTC for an unknown `TZ` (via `tbls-expr`).
- OCSP: EXPLICIT fields read as `encoding/asn1` does (child parsed from the enclosing bytes),
  RSA-PSS and P-224 responder signatures, Go's `crypto/rsa` key texts.
- EC private keys without the public key (derived, as `ParseECPrivateKey`).

Both fail; a meaningful text instead of Go's internal one (same exit code):

- DER that Go's `encoding/asn1` also rejects: `asn1: structure error: malformed DER` (OCSP
  corpus: 538 such cases, all failing in Go with `asn1: ...` texts), certificates Go's parser
  rejects: `x509: malformed certificate`; private keys: `tls: failed to parse private key`.
- rustls failures without a Go counterpart: `tls: <rustls error>`; server alerts: Go's
  `remote error: tls: <alert>`; handshake signature failures: `tls: invalid signature by the
  server certificate: ...`; flate corruption: `flate: corrupt input before offset N` (the
  offset where this inflater stopped).

## TLS 1.0/1.1 and TLS 1.2 CBC (ADR-030, 2026-12-13)

Evaluation of the existing crates (purecrypto rejected, tlskit adopted):
[research/legacy-tls.md](../../research/legacy-tls.md).

- `tls::client`/`client_detailed`/`dial` take the legacy path when Go's
  `Config.supportedVersions(roleClient)` contains TLS 1.0 or 1.1 (`min_version` 0x0301/0x0302)
  and `GODEBUG=fips140` is off (Go then offers only 1.2/1.3; `max_version` below 1.2 fails with
  `tls: no supported versions satisfy MinVersion and MaxVersion`). tlskit 0.1.0 (pure Rust, no
  dependencies) then runs the whole connection, also when the server picks TLS 1.2 AEAD or 1.3:
  Go sends one ClientHello, and no handshake can move to rustls after it. Every other
  configuration is on rustls exactly as before.
- ClientHello: Go's versions; Go's suites in Go's order (AEAD, then
  `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_{128,256}_CBC_SHA`, then TLS 1.3; no RSA key exchange, 3DES,
  RC4); ALPN; SNI as `hostnameInSNI`; EMS offered, not required; no renegotiation. Groups:
  X25519, P-256, P-384, P-521 (tlskit has no ML-KEM hybrids, which Go offers only with TLS 1.3;
  the vendored tlskit's TLS 1.0/1.1 engine has P-521 since T3, `rust/vendor/PATCHES.md` tlskit 3:
  a server limited to TLS 1.0/1.1 that accepts only P-521, or whose certificate key is P-521,
  now connects as with Go, `tests/tls_fallback.rs` `legacy_p521_as_go`, 56/56 vs Go).
- Verification as on the rustls path (`GoVerifier`: chain, host, validity, `RootCAs`/system
  roots, `insecure_skip_verify`, public key type, `verify_peer_certificate`,
  `verified_chains`), then the handshake signature (tlskit `sigverify`, ed25519-dalek). Go's
  texts for the common failures, including `tls: server selected unsupported protocol version
  %x`.
- Client certificates, every version (ADR-031 point 2, G2): tlskit is vendored in
  `rust/vendor/tlskit` with a narrow patch (`rust/vendor/PATCHES.md`) that answers a TLS 1.0/1.1
  CertificateRequest with the chain and a `CertificateVerify` (RSA: PKCS #1 v1.5 over `MD5 ||
  SHA-1`, no DigestInfo; ECDSA: SHA-1; `src/tls/legacy/key.rs` signs with the key itself, P-224
  to P-521 included). The chain is chosen as Go's `getClientCertificate` +
  `SupportsCertificate` do before TLS 1.2: the request must list the key's certificate type
  (`rsa_sign`, `ecdsa_sign`) and, when it lists CAs, one of the chain's issuers; with
  `get_client_certificate` (lib/pq) the certificate is always sent, and an Ed25519 key then
  fails with Go's `tls: Ed25519 public keys are not supported before TLS 1.2`. A remote ECDSA
  key signs `crypto.SHA1` over the SHA-1 half; a remote RSA key is asked for
  `crypto.MD5SHA1` (`SignHash::Md5Sha1`, the 36-byte `MD5 || SHA-1`), as crypto/tls asks Go's
  `crypto.Signer` (R2; gcpauth's ECP signer passes it on as `crypto.Hash(8)`, S2A refuses it
  with Go's `unknown signature algorithm`).
- `ocsp_response()` is empty on this path (no `status_request`; its users never lower the
  version).

## The rustls-then-tlskit retry (ADR-031 point 1, G2, 2026-12-13)

rustls stays the engine of every configuration that does not permit TLS 1.0/1.1. Go's
ClientHello also offers four ECDHE CBC suites (TLS 1.2), so Go connects where rustls cannot: a
TLS 1.2 server with only CBC suites. `tls::client_redial(conn, cfg, deadline, redial)` makes a
second connection with tlskit (Go's ClientHello for the same `cfg`: versions, roots, server
name, ALPN, client certificates, verification; TLS 1.0/1.1 only when `min_version` permits
them) only when `tls::negotiation_failure` holds for the rustls error: the server's
`handshake_failure`, `insufficient_security` or `protocol_version` alert in answer to the
ClientHello (before any ServerHello), or a ServerHello with a version or suite rustls did not
offer; and `tls::retry_permitted(cfg)` (TLS 1.2 offered, FIPS 140-3 mode off: Go's FIPS hello
has no CBC suites). Certificate, host name, authentication and all other failures are returned
from the first connection, never retried. The retry's error, if it fails too, is Go's (its
ClientHello is Go's). `tls::dial` and the HTTP transport (TCP dial, proxy TLS, SOCKS, CONNECT
tunnel again) re-dial by themselves; `tls::client`/`client_detailed` never retry (no way to
open a second socket); a driver whose TLS follows its own preamble calls `client_redial` with a
closure that redoes it, or `tls::client_tlskit` on its second session (drivers-mssql-rs).
The server sees two connections where Go makes one.
Callers (R2, 2026-12-13): lib/pq, go-sql-driver/mysql and MongoDB re-dial with their preamble;
the gRPC connections (Spanner, gcpauth's S2A and xDS) do not: grpc-go's `credentials.NewTLS`
offers only HTTP/2-permitted suites, rustls' set, so Go fails against CBC-only servers there
too. `h2::dial_tls` still re-dials through `tls::dial` (and its ALPN error is shorter than
grpc-go's); drivers-spanner-rs no longer uses it.

`tls::Config::key_log_writer` (`KeyLogWriter`, Go's `Config.KeyLogWriter`): the label, the
ClientHello random and the secret of each NSS key log line crypto/tls writes (`CLIENT_RANDOM`
for TLS 1.0-1.2; the four TLS 1.3 traffic secrets), on both engines; `KeyLogWriter::nss_line`
formats Go's line. `Conn::cipher_suite()` is `ConnectionState().CipherSuite`. go-mssqldb's EPA
`tls-unique` uses both (drivers-mssql-rs `cbt.rs`).

ML-DSA client keys (G2): `x509_key_pair` accepts ML-DSA-44/65/87 PKCS #8 keys (seed form) for an
ML-DSA leaf, with Go 1.27's texts for the other forms (`src/tls/mldsa.rs`, RustCrypto `ml-dsa`),
and the TLS 1.3 CertificateVerify signs with them (schemes 0x0904-0x0906, pure ML-DSA, empty
context) when the server lists the key's scheme, on rustls and on tlskit.
- A `Socket` whose reads/writes already fail with a `GoIoError` (go-mssqldb's TDS framing)
  has that error returned unchanged, as crypto/tls does, on both paths.

macOS trust (P6R2, 2026-12-13): `src/darwinverify.rs` is Go's `root_darwin.go`
`systemVerify` through `security-framework-sys`/`core-foundation-sys` (no C compiled, the
bindings approved for the Snowflake keychain): with no roots or `SystemCertPool()` roots the
chain is built and evaluated by Security.framework (`SecTrustCreateWithCertificates`, SSL
policy for the DNS name, `SecTrustSetVerifyDate`, `SecTrustEvaluateWithError`), so keychain-only
roots and administrator distrust apply; `errSecCertificateExpired` / `errSecHostNameMismatch` /
`errSecNotTrusted` / other codes map to Go's texts; then Go's host name and key usage checks.
The system pool on macOS is empty and marked as the system's, as Go's (SSL_CERT_FILE is not
read there). Type-checked and linted for aarch64-apple-darwin; needs a live Mac run (a
keychain-only root, an admin-distrusted root, an expired leaf, a host name mismatch).

Remote client keys (P6R2): `tls::Certificate::with_signer(chain, sign)` is a
`tls.Certificate` whose `PrivateKey` is a `crypto.Signer` held elsewhere (`src/tls/remote.rs`):
the signature schemes of `signatureSchemesForCertificate` for the leaf's key (TLS 1.2 vs 1.3,
RSA modulus sizes, ECDSA curves), the peer's preference order (`selectSignatureScheme`), the
digest and `SignerOpts` (`Hash`, `Pss` with salt length = hash) given to the callback, and the
callback's error as Go returns it (`tls: failed to sign handshake: <e>` in TLS 1.3, `<e>` in
TLS 1.2). gcpauth uses it for ECP keys and S2A-issued certificates.

## Platforms (D11, ADR-022; 2026-12-11)

- System roots on windows: Go's `Verify` hands chains to CryptoAPI when `Roots` is nil or
  comes from `SystemCertPool()` (`root_windows.go` `systemVerify`), and so does this crate
  (`src/winverify.rs`): an in-memory store with the leaf and the intermediates,
  `CertGetCertificateChain` (requested usages as Go's OIDs, `CERT_CHAIN_RETURN_LOWER_QUALITY_CONTEXTS`,
  the verification time when set), `CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL)`
  with the DNS name, Go's error mapping (expired: `x509: certificate has expired or is not yet
  valid: ` with an empty detail, incompatible usage, `HostnameError`, unknown authority), the
  ECDSA re-check (CVE-2020-0601) and the distrusted SPKI hashes. `SystemCertPool()` there is an
  empty pool marked as the system's; with extra roots appended, Go's own algorithm runs when
  CryptoAPI fails. `SSL_CERT_FILE`/`SSL_CERT_DIR` are not read on windows (as in Go).
- System roots on darwin: Security.framework evaluates the chain as in Go (`src/darwinverify.rs`,
  P6R2); not yet run on a Mac.
- File errors (`tls.LoadX509KeyPair`, root files): `gosys::osfile::read_file` (the running
  OS's `*PathError` texts); socket I/O errors name Go's system call (`wsarecv`/`wsasend` on
  windows, `gonet::io_syscall`) and a deadline is `i/o timeout` on every OS
  (`gonet::is_deadline_error`).
- `tests/http_diff.rs`, `roots_table.rs` and `tz_table.rs` compare with Go runs recorded on
  the development machine (its resolver, CA files and zoneinfo) and always run (CI is out of
  scope, amended D11; the `TBLS_RUST_CI` skip a draft workflow used was removed).

## Proof (differential against Go 1.27.3; all tests run offline, without Go)

Probes live outside the repo (`/tmp/claude-0/s/471792556918/scratchpad/probes/gohttp`, module
`gohttpprobe`, golang.org/x/net v0.62.0 as tbls' go.mod). Fixtures and Go's outputs are in
`tests/fixtures`.

| test | oracle | result |
|---|---|---|
| `tests/x509_corpus.rs` | `cmd/x509corpus`: random chains (RSA/ECDSA/Ed25519/P-521 keys, expiry, CA flags, path length, key usage, EKU, SANs/IPs/wildcards/CN-only, critical extensions, decoy CAs with same subjects, missing/extra intermediates, self-signed leaves, time zones) and `Certificate.Verify` | 592 cases committed: 592 identical, 0 declined, 0 different (wave 11 P5), plus 20 `x509_p5_corpus` cases (name constraints, RSA-PSS, P-224): 20 identical; 10,000 more (seeds 2-11) run in scratch: 9,347 identical, 437 declined, 0 different |
| `tests/http_diff.rs` | `cmd/httpclient` (net/http, crypto/tls) against the same in-process scripted servers (`tests/support`, `examples/testserver.rs`), incl. `ResponseHeaderTimeout`, SOCKS5 (auth, failures, IPv4/IPv6/FQDN targets, TLS through SOCKS), `ConnectionState` OCSP staples and verified chains; independent verification (2026-12-10) added 101 adversarial cases (SOCKS5 user/password/FQDN/port limits, socks5h, SOCKS with RHT/timeouts/redirects/keep-alive, RHT with HEAD/POST/CONNECT proxies/redirects/TLS 1.2, request header and method shapes, NextProtos and version errors, ConnectionState variants) | 354 cases: 354 identical (G2, 2026-12-13: the TLS 1.0-only case too), 0 declined, 0 different (wave 11 P5 added 11 `p5-*` cases); Go recorded twice, identical; `garbage-server` races in Go (3 texts over 30 runs, `fixtures/http_go_alternatives.json`) |
| `tests/h2_client.rs` (live) | `cmd/httpclient` against Go's net/http server (`probes/h2server.go.txt`) with HTTP/2 (`h2tls`) and without (`h1tls`); 70 adversarial cases (Connection/Upgrade/Te/Transfer-Encoding/Keep-Alive headers, invalid and uppercase Hosts, 60 headers, a 20 KB header, DEL/UTF-8 values, custom methods, GET bodies, HEAD and redirects, RHT with a 70 KB body and with reuse) | 170 cases: 170 identical (W12, 2026-12-13: the `http2: ` prefix of request-encoding errors fixed), 0 declined, 0 different; Go recorded twice on fresh servers, identical (`/conn` prints fixed-width ids, so the expected bodies do not depend on the server's connection count); `GODEBUG` is ignored (D6), so the `http2client=0` runs of Go are no longer expected to match |
| `tests/kx_parity.rs` | `probes/kxprobe.go.txt`: Go's ClientHello; Go servers restricted to one key exchange each | supported_groups, key_share groups/lengths and versions identical (TLS 1.3 and 1.2-only); under the 12 `GODEBUG` values of `fixtures/kx_hello_godebug.json` (Go's hellos with `tlsmlkem=0`, ...) the port sends Go's hello with `GODEBUG` unset (D6, 24 ClientHellos); live: 14 servers, 11 identical, 3 declined (hybrid-only servers at TLS 1.2: Go gets handshake_failure), 0 different (the `GODEBUG=tlsmlkem=0` / `tlssecpmlkem=0` oracles `fixtures/kx_handshake_tlsmlkem0.json` / `..._tlssecpmlkem0.json` describe Go only since D6) |
| `tests/ocsp_corpus.rs` | `probes/ocspcorpus.go.txt`: x/crypto/ocsp v0.58.0 + crypto/x509 on generated responses, requests and byte mutations | committed seed (wave 11 P5): 1,062 responses (637 identical, 425 both fail with the meaningful DER text, 0 declined, 0 different), 240 requests (127/113/0/0), 32 certificate field sets identical; seeds 2-6 in scratch: 25,370 responses (11,272 identical, 14,098 declined, 0 different), 6,300 requests (2,405/3,895/0); seeds 7-8 with 12 mutations (verification): 3,540 responses (1,832 identical, 1,708 declined, 0 different), 840 requests (368/472/0) |
| `tests/proxy_table.rs` | `cmd/proxytable` (`httpproxy.Config.ProxyFunc`) | 3,000 identical, 0 different |
| `tests/roots_table.rs` | `cmd/roots` (`x509.SystemCertPool` with `SSL_CERT_FILE`/`SSL_CERT_DIR`) | 16 identical; live default roots (ignored test) identical (121 certs) |
| `tests/keypair_table.rs` | `cmd/keypair` (`tls.LoadX509KeyPair`) | 108 pairs: 98 identical, 10 declined (asn1 texts), 0 different |
| `tests/mldsa_keypair.rs` | `probes/mldsakeys.go.txt` (`tls.X509KeyPair` with ML-DSA-44/65/87 leaves and keys built from a recipe, no key bytes stored) | 14 cases identical (G2) |
| `tests/tls_fallback.rs` (live: `GOHTTP_TLS_PROBE`, `GOHTTP_TLS_CERTS`) | `probes/tlsfallback.go.txt`: Go `crypto/tls` servers (TLS 1.2 CBC-only RSA/ECDSA, with client authentication, expired and wrong-host certificates on CBC and AEAD servers, RSA-key-exchange-only, TLS 1.0/1.1-only with and without client authentication, TLS 1.3 requiring a certificate) × 14 client configurations (default, insecure, wrong name, `min_version` 1.0, `max_version` 1.1, RSA/P-256/P-384/Ed25519/ML-DSA-65 client certificates, `GetClientCertificate`) against Go's `tls.DialWithDialer` | 182 cases identical (answers and the server's view of version, suite and client certificate), and the server saw exactly one Rust connection except the fallback cases (two: CBC-only / TLS 1.0-only servers with configurations rustls serves); G2. Plus `legacy_p521_as_go` (T3): servers limited to P-521 (`-curves p521`) on TLS 1.0, 1.1, 1.0-1.1 with client authentication (RSA, P-256, P-521 certificates; RSA and P-521 client keys), TLS 1.2 CBC/AEAD and TLS 1.3 × 7 client configurations: 56 cases identical, the server reporting group `0x0019` |
| `tests/tz_table.rs` | `cmd/tz` (`-tags timetzdata`) | 98: 91 identical, 7 declined (zone only in embedded tzdata), 0 different |
| `tests/h2_replay.rs` | `cmd/h2probe` (x/net/http2 server + Transport) | replay of a recorded Go h2c server: identical to Go's client; live (h2c and TLS/ALPN, 9 requests each incl. flow control, CONTINUATION, HPACK dynamic table, trailers, RST_STREAM): identical |

The probe sources are kept in `tests/probes/` (`<name>.go.txt` is `cmd/<name>/main.go`,
`go.mod.txt` the module file; renamed so tbls' Go module does not build them). To re-record:
copy them back into a module outside the repo, `go run ./cmd/gencerts tests/fixtures/certs` (new
PKI), `python3 cases.py > tests/fixtures/http_cases.json`, then `record.sh.txt` (starts
`examples/testserver`, runs `cmd/httpclient`, writes `http_expected.jsonl`) and the other
probes as described at the top of each test file (`h2cases.py`, `h2server`, `kxprobe`,
`ocspcorpus`). Live tests (`cargo test -- --ignored`): `GOHTTP_LIVE_SYSTEM_ROOTS=<cmd/roots
output>`; `GOHTTP_H2_PORTS=<h2server tests/fixtures/certs output>`; `GOHTTP_KX_PORTS=<kxprobe
serve tests/fixtures/certs output>` (`GOHTTP_KX_EXPECTED` for another oracle); more OCSP seeds: `GOHTTP_OCSP_CORPUS=<ocspcorpus SEED N output>[,...]`. Ad-hoc case
files: `GOHTTP_CASES`/`GOHTTP_EXPECTED` (`http_diff`, `GOHTTP_DUMP` writes Rust's outputs) and
`GOHTTP_H2_CASES`/`GOHTTP_H2_EXPECTED` (`h2_client`).
