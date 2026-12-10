# gohttp

Pure-Rust port (no C, no asm, no WASM; ADR-011) of the parts of Go 1.27.3's `crypto/tls`,
`crypto/x509` (Linux system roots, `Certificate.Verify`), `encoding/pem`, `net/http`
(HTTP/1.1 `Client`/`Transport`) and `golang.org/x/net/http/httpproxy` that tbls and its
drivers use, with Go's exact error texts. TCP is dialed through `crates/gonet` (Go's resolver
and dialer texts). TLS is rustls with the RustCrypto provider (`rustls-rustcrypto`).

Everything Go does that this crate does not reproduce exactly returns
`Error::Unsupported(..)` (the caller declines); it never silently differs.

## API (stable for other agents; sync, no async runtime)

```rust
use gohttp::{Error, Result};               // Error::Go(exact Go err.Error()) | Error::Unsupported(why)

// ---- crypto/x509 -------------------------------------------------------------------
gohttp::x509::CertPool::new() -> CertPool                         // x509.NewCertPool()
gohttp::x509::CertPool::system() -> Result<CertPool>             // x509.SystemCertPool(): SSL_CERT_FILE,
                                                                  // SSL_CERT_DIR, /etc/ssl/certs/ca-certificates.crt, ...
pool.append_certs_from_pem(&pem_bytes) -> bool                    // CertPool.AppendCertsFromPEM
pool.len() -> usize

// ---- crypto/tls ----------------------------------------------------------------------
gohttp::tls::x509_key_pair(cert_pem: &[u8], key_pem: &[u8]) -> Result<tls::Certificate>   // tls.X509KeyPair
gohttp::tls::load_x509_key_pair(cert_file: &str, key_file: &str) -> Result<tls::Certificate> // tls.LoadX509KeyPair

#[derive(Clone, Default)]
pub struct gohttp::tls::Config {                // tls.Config (only the fields drivers set)
    pub server_name: String,                    // "" -> host of the dialed address (tls.Dial / net/http)
    pub insecure_skip_verify: bool,
    pub root_cas: Option<CertPool>,             // None -> system roots (Go's lazy systemRootsPool)
    pub certificates: Vec<tls::Certificate>,    // client certificates
    pub next_protos: Vec<String>,               // ALPN
    pub min_version: u16,                       // 0 = Go default (TLS 1.2); tls::VERSION_TLS12/13
    pub max_version: u16,                       // 0 = Go default (TLS 1.3)
}

// tls.Client(conn, cfg).Handshake(): any Read+Write transport (e.g. gonet's TcpStream)
gohttp::tls::client<S: Read + Write>(conn: S, cfg: &Config) -> Result<tls::Conn<S>>
// tls.DialWithDialer(&net.Dialer{Timeout}, network, addr, cfg)
gohttp::tls::dial(network: &str, addr: &str, cfg: &Config, timeout: Option<Duration>)
    -> Result<tls::Conn<std::net::TcpStream>>
impl<S: Read + Write> Read + Write for tls::Conn<S>
conn.negotiated_protocol() -> Option<String>    // ConnectionState().NegotiatedProtocol
conn.version() -> u16                           // ConnectionState().Version
conn.peer_certificates() -> Vec<Vec<u8>>        // DER, leaf first
conn.get_ref() -> &S; conn.get_mut() -> &mut S
conn.close() -> std::io::Result<()>             // sends close_notify

// ---- net/http ------------------------------------------------------------------------
gohttp::http::Header                            // http.Header: canonical keys (CanonicalMIMEHeaderKey)
header.add(k, v); header.set(k, v); header.get(k) -> &str; header.values(k) -> &[String]; header.del(k)

gohttp::http::Request::new(method: &str, url: &str, body: Option<Vec<u8>>) -> Result<Request>
                                                // http.NewRequest: `parse "u": ...`, `net/http: invalid method "M"`
req.header: Header                              // pub field
req.host: String                                // pub field: Host header override ("" = from URL)

#[derive(Clone, Default)]
pub struct gohttp::http::Transport {            // http.Transport (DefaultTransport semantics by default)
    pub tls_client_config: Option<tls::Config>, // TLSClientConfig
    pub proxy: http::Proxy,                     // default ProxyFromEnvironment (as DefaultTransport)
    pub disable_compression: bool,
    pub disable_keep_alives: bool,
    pub dial_timeout: Option<Duration>,         // DefaultTransport: 30s
    pub tls_handshake_timeout: Option<Duration>,// DefaultTransport: 10s
    pub response_header_timeout: Option<Duration>,
}
pub enum gohttp::http::Proxy { FromEnvironment, None, Url(String) }

#[derive(Clone, Default)]
pub struct gohttp::http::Client { pub transport: Transport, pub timeout: Option<Duration> } // http.Client
client.do_request(req: Request) -> Result<Response>   // Client.Do: errors are `Get "url": <cause>` (url.Error)
client.get(url: &str) -> Result<Response>             // Client.Get

pub struct gohttp::http::Response {
    pub status: String,          // "200 OK"
    pub status_code: u16,
    pub proto: String,           // "HTTP/1.1"
    pub header: Header,
    pub content_length: i64,     // -1 if unknown
    pub uncompressed: bool,      // transparently gunzipped
    pub body: http::Body,        // impl Read (io errors carry Go texts via Body::read_all)
}
resp.body.read_all() -> Result<Vec<u8>>  // io.ReadAll(resp.Body): `unexpected EOF`, `gzip: invalid header`,
                                         // `context deadline exceeded (Client.Timeout or context cancellation while reading body)`

// ---- golang.org/x/net/http/httpproxy ----------------------------------------------------
gohttp::proxy::Config::from_environment() -> Config      // HTTP_PROXY/http_proxy, HTTPS_PROXY/https_proxy,
                                                         // NO_PROXY/no_proxy, REQUEST_METHOD (CGI rule)
cfg.proxy_for(scheme: &str, host_port: &str) -> Result<Option<String>> // ProxyFunc()(reqURL)
```

### Glue notes for consumers

- MongoDB TLS: dial with `gonet::Dialer`, then `gohttp::tls::client(tcp, &cfg)`; set
  `cfg.server_name` the way the mongo driver does (host without port).
- Cloud REST clients (Snowflake, Databricks, DynamoDB, BigQuery): build one `http::Client`
  (it pools keep-alive connections) and call `do_request`; the error text of a failed call
  is exactly Go's `*url.Error` text.
- HTTP/2 / gRPC: see the "HTTP/2" section below (Spanner).
