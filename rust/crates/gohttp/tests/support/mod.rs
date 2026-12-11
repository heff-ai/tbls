//! Scripted local servers for gohttp's differential tests (plain HTTP, HTTPS with the test
//! PKI, TLS echo, proxies, raw misbehaving servers). The Go oracle was recorded against the
//! same servers (`examples/testserver.rs`), so both clients meet identical bytes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    dead_code
)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};

pub struct Servers {
    pub ports: BTreeMap<String, u16>,
}

fn pem_blocks(path: &str, typ: &str) -> Vec<Vec<u8>> {
    let data = std::fs::read(path).unwrap();
    let mut rest: &[u8] = &data;
    let mut out = Vec::new();
    loop {
        let (b, r) = gohttp::pem::decode(rest);
        rest = r;
        match b {
            Some(b) if b.type_ == typ => out.push(b.bytes),
            Some(_) => {}
            None => break,
        }
    }
    out
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls_rustcrypto::provider())
}

/// The OCSP response the `*_ocsp` servers staple (the bytes are passed through unchecked).
pub const STAPLE: &[u8] = b"\x30\x03\x0a\x01\x06stapled-by-gohttp-tests";

fn server_config(
    dir: &str,
    name: &str,
    client_auth: bool,
    tls12_only: bool,
    alpn: &[&str],
) -> Arc<rustls::ServerConfig> {
    server_config_ocsp(dir, name, client_auth, tls12_only, alpn, None)
}

fn server_config_ocsp(
    dir: &str,
    name: &str,
    client_auth: bool,
    tls12_only: bool,
    alpn: &[&str],
    ocsp: Option<&[u8]>,
) -> Arc<rustls::ServerConfig> {
    let certs: Vec<CertificateDer<'static>> =
        pem_blocks(&format!("{dir}/{name}.pem"), "CERTIFICATE")
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    let key = PrivateKeyDer::Pkcs8(
        pem_blocks(&format!("{dir}/{name}.key"), "PRIVATE KEY")
            .remove(0)
            .into(),
    );
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let b = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap();
    let b = if client_auth {
        let mut roots = rustls::RootCertStore::empty();
        for c in pem_blocks(&format!("{dir}/ca.pem"), "CERTIFICATE") {
            roots.add(CertificateDer::from(c)).unwrap();
        }
        let v = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider(),
        )
        .build()
        .unwrap();
        b.with_client_cert_verifier(v)
    } else {
        b.with_no_client_auth()
    };
    let mut c = match ocsp {
        Some(o) => b
            .with_single_cert_with_ocsp(certs, key, o.to_vec())
            .unwrap(),
        None => b.with_single_cert(certs, key).unwrap(),
    };
    c.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Arc::new(c)
}

trait Conn: Read + Write + Send {}
impl<T: Read + Write + Send> Conn for T {}

fn listen() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    (l, p)
}

fn spawn_accept<F>(l: TcpListener, f: F)
where
    F: Fn(TcpStream, usize) + Send + Sync + 'static,
{
    let f = Arc::new(f);
    let n = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let f = f.clone();
            let id = n.fetch_add(1, Ordering::SeqCst) + 1;
            thread::spawn(move || f(s, id));
        }
    });
}

fn tls_wrap(s: TcpStream, cfg: &Arc<rustls::ServerConfig>) -> Option<Box<dyn Conn>> {
    let conn = rustls::ServerConnection::new(cfg.clone()).ok()?;
    let mut st = rustls::StreamOwned::new(conn, s);
    while st.conn.is_handshaking() {
        if st.conn.complete_io(&mut st.sock).is_err() {
            return None;
        }
    }
    Some(Box::new(st))
}

struct ReqHead {
    raw: Vec<u8>,
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_request(r: &mut BufReader<Box<dyn Conn>>) -> Option<ReqHead> {
    let mut raw = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = r.read_until(b'\n', &mut line).ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&line);
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let mut lines = text.split("\r\n");
    let first = lines.next()?.to_string();
    let mut parts = first.splitn(3, ' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let cl: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; cl];
    r.read_exact(&mut body).ok()?;
    Some(ReqHead {
        raw,
        method,
        target,
        headers,
        body,
    })
}

fn hdr<'a>(h: &'a ReqHead, k: &str) -> &'a str {
    h.headers
        .iter()
        .find(|(x, _)| x == k)
        .map_or("", |(_, v)| v.as_str())
}

fn gz(data: &[u8]) -> Vec<u8> {
    // Stored (uncompressed) deflate blocks are a valid gzip member: no compressor needed.
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(65535).collect()
    };
    let last = chunks.len() - 1;
    for (i, c) in chunks.iter().enumerate() {
        out.push(u8::from(i == last));
        let l = c.len() as u16;
        out.extend_from_slice(&l.to_le_bytes());
        out.extend_from_slice(&(!l).to_le_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn resp(status: &str, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n").into_bytes();
    for (k, v) in headers {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn ok(ct: &str, body: &[u8]) -> Vec<u8> {
    resp(
        "200 OK",
        &[
            ("Content-Type", ct.to_string()),
            ("Content-Length", body.len().to_string()),
        ],
        body,
    )
}

fn raw(name: &str) -> Option<&'static [u8]> {
    Some(match name {
        "bad-status-line" => b"HTTP/1.1\r\n\r\n",
        "bad-code" => b"HTTP/1.1 2x0 OK\r\n\r\n",
        "short-code" => b"HTTP/1.1 20 OK\r\n\r\n",
        "bad-version" => b"HTTZ/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        "no-colon" => b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n",
        "space-key" => b"HTTP/1.1 200 OK\r\nBad Key: v\r\nContent-Length: 0\r\n\r\n",
        "bad-key" => b"HTTP/1.1 200 OK\r\nBad@Key: v\r\nContent-Length: 0\r\n\r\n",
        "bad-value" => b"HTTP/1.1 200 OK\r\nX: a\x01b\r\nContent-Length: 0\r\n\r\n",
        "bad-cl" => b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
        "neg-cl" => b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        "empty-cl" => b"HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n",
        "multi-cl" => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc",
        "multi-cl-same" => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length:  2\r\n\r\nab",
        "te-gzip" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        "te-multi" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        "te-http10" => b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "short-body" => b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello",
        "until-close" => b"HTTP/1.0 200 OK\r\nX-A: 1\r\n\r\nbody until close",
        "until-close11" => b"HTTP/1.1 200 OK\r\n\r\nbody until close",
        "chunk-ok" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6  \r\n world\r\n0\r\nX-Trailer: t\r\n\r\n",
        "chunk-bad-hex" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n",
        "chunk-empty-hex" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\nhello\r\n0\r\n\r\n",
        "chunk-big-hex" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n11111111111111111\r\nhello\r\n0\r\n\r\n",
        "chunk-bare-lf" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\n0\n\n",
        "chunk-cr" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\rx\r\nhello\r\n0\r\n\r\n",
        "chunk-trunc" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
        "chunk-bad-end" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
        "chunk-no-trailer-end" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
        "eof" => b"",
        "partial-status" => b"HTTP/1.1 200",
        "partial-headers" => b"HTTP/1.1 200 OK\r\nX-A: 1\r\n",
        "initial-space" => b"HTTP/1.1 200 OK\r\n X: y\r\n\r\n",
        "continuation" => b"HTTP/1.1 200 OK\r\nX: a\r\n  b\r\n\tc\r\nContent-Length: 0\r\n\r\n",
        "continue-100" => b"HTTP/1.1 100 Continue\r\nX-Info: 1\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "status-204-cl" => b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
        "status-304" => b"HTTP/1.1 304 Not Modified\r\nETag: x\r\n\r\n",
        "http10-ka" => b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok",
        "code-only" => b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n",
        "spaces-status" => b"HTTP/1.1    404   Not  Found \r\nContent-Length: 0\r\n\r\n",
        "pragma" => b"HTTP/1.1 200 OK\r\nPragma: no-cache\r\nContent-Length: 0\r\n\r\n",
        "conn-close" => b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
        "lf-only" => b"HTTP/1.1 200 OK\nContent-Length: 2\nX-Lf: 1\n\nok",
        "dup-headers" => b"HTTP/1.1 200 OK\r\nset-cookie: a=1\r\nSet-Cookie: b=2\r\nx-mixed-CASE: v\r\nContent-Length: 0\r\n\r\n",
        "status-999" => b"HTTP/1.1 999 Weird\r\nContent-Length: 0\r\n\r\n",
        "http2-version" => b"HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n",
        "http-1-2" => b"HTTP/1.2 200 OK\r\nContent-Length: 0\r\n\r\n",
        "non-ascii-header" => b"HTTP/1.1 200 OK\r\nX-U: caf\xc3\xa9\r\nContent-Length: 0\r\n\r\n",
        "trailer-announced" => b"HTTP/1.1 200 OK\r\nTrailer: X-T, x-other\r\nTrailer: X-T\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-T: v\r\n\r\n",
        "trailer-bad-key" => b"HTTP/1.1 200 OK\r\nTrailer: X-A, content-length\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        "trailer-unchunked" => b"HTTP/1.1 200 OK\r\nTrailer: X-T\r\nContent-Length: 2\r\n\r\nok",
        "switching-101" => b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x-test\r\nConnection: Upgrade\r\n\r\nraw stream bytes",
        "final-417" => b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 1\r\n\r\nx",
        "gzip-badheader" => b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nnope",
        "gzip-empty" => b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n",
        "gzip-uppercase" => b"HTTP/1.1 200 OK\r\nContent-Encoding: GZIP\r\nContent-Length: 4\r\n\r\nnope",
        _ => return None,
    })
}

fn handle_http(conn: Box<dyn Conn>, id: usize, ports: Arc<BTreeMap<String, u16>>) {
    let mut r = BufReader::new(conn);
    loop {
        let Some(req) = read_request(&mut r) else {
            return;
        };
        let path = req.target.split('?').next().unwrap_or("").to_string();
        let query = req
            .target
            .split_once('?')
            .map(|x| x.1.to_string())
            .unwrap_or_default();
        let close = hdr(&req, "connection").eq_ignore_ascii_case("close");
        let w = r.get_mut();
        if let Some(name) = path.strip_prefix("/raw/")
            && let Some(b) = raw(name)
        {
            let _ = w.write_all(b);
            let _ = w.flush();
            return;
        }
        let out: Vec<u8> = match path.as_str() {
            "/echo" => {
                let mut b = req.raw.clone();
                b.extend_from_slice(&req.body);
                ok("text/plain", &b)
            }
            "/json" => ok("application/json", br#"{"name":"testdb","tables":[]}"#),
            "/conn-id" => ok("text/plain", id.to_string().as_bytes()),
            "/head" => resp("200 OK", &[("Content-Length", "1234".into())], b""),
            "/gzip" | "/gzip-multi" | "/gzip-badcrc" | "/gzip-trunc" => {
                let body = b"{\"compressed\":true}\n";
                if hdr(&req, "accept-encoding").contains("gzip") {
                    let mut g = gz(body);
                    if path == "/gzip-multi" {
                        g.extend_from_slice(&gz(b"second member\n"));
                    }
                    if path == "/gzip-badcrc" {
                        let n = g.len();
                        g[n - 6] ^= 0xff;
                    }
                    if path == "/gzip-trunc" {
                        g.truncate(g.len() - 3);
                    }
                    resp(
                        "200 OK",
                        &[
                            ("Content-Encoding", "gzip".into()),
                            ("Content-Length", g.len().to_string()),
                            ("Vary", "Accept-Encoding".into()),
                        ],
                        &g,
                    )
                } else {
                    ok("application/json", body)
                }
            }
            "/gzip-chunked" => {
                let g = gz(b"chunked gzip body\n");
                let mut b = format!("{:x}\r\n", g.len()).into_bytes();
                b.extend_from_slice(&g);
                b.extend_from_slice(b"\r\n0\r\n\r\n");
                resp(
                    "200 OK",
                    &[
                        ("Content-Encoding", "gzip".into()),
                        ("Transfer-Encoding", "chunked".into()),
                    ],
                    &b,
                )
            }
            "/noloc" => resp("302 Found", &[("Content-Length", "0".into())], b""),
            "/badloc" => resp(
                "302 Found",
                &[
                    ("Location", "http://[::1".into()),
                    ("Content-Length", "0".into()),
                ],
                b"",
            ),
            "/loop" => resp(
                "302 Found",
                &[("Location", "/loop".into()), ("Content-Length", "0".into())],
                b"",
            ),
            "/303" => resp(
                "303 See Other",
                &[("Location", "/echo".into()), ("Content-Length", "0".into())],
                b"",
            ),
            "/307" => resp(
                "307 Temporary Redirect",
                &[("Location", "/echo".into()), ("Content-Length", "0".into())],
                b"",
            ),
            "/308" => resp(
                "308 Permanent Redirect",
                &[
                    ("Location", "echo?from=308".into()),
                    ("Content-Length", "0".into()),
                ],
                b"",
            ),
            "/relative/a/b" => resp(
                "301 Moved Permanently",
                &[
                    ("Location", "../../echo?x=1#frag".into()),
                    ("Content-Length", "3".into()),
                ],
                b"abc",
            ),
            "/abs-redirect" => {
                let target = if query.is_empty() {
                    "plain2".to_string()
                } else {
                    query.clone()
                };
                let port = ports.get(&target).copied().unwrap_or(1);
                let scheme = if target.starts_with("tls") {
                    "https"
                } else {
                    "http"
                };
                resp(
                    "302 Found",
                    &[
                        ("Location", format!("{scheme}://127.0.0.1:{port}/echo")),
                        ("Content-Length", "0".into()),
                    ],
                    b"",
                )
            }
            "/slow-headers" => {
                thread::sleep(Duration::from_millis(1500));
                ok("text/plain", b"late")
            }
            "/slow-body" => {
                let _ = w.write_all(&resp(
                    "200 OK",
                    &[("Content-Length", "10".into())],
                    b"hello",
                ));
                let _ = w.flush();
                thread::sleep(Duration::from_millis(1500));
                b"world".to_vec()
            }
            "/redirect-slow" => resp(
                "302 Found",
                &[
                    ("Location", "/slow-headers".into()),
                    ("Content-Length", "0".into()),
                ],
                b"",
            ),
            p if p.starts_with("/redirect/") => {
                let n: u32 = p["/redirect/".len()..].parse().unwrap_or(0);
                let loc = if n == 0 {
                    "/echo".to_string()
                } else {
                    format!("/redirect/{}", n - 1)
                };
                resp(
                    "302 Found",
                    &[("Location", loc), ("Content-Length", "0".into())],
                    b"",
                )
            }
            p if p.starts_with("/status/") => {
                let code = &p["/status/".len()..];
                let text = match code {
                    "404" => "Not Found",
                    "500" => "Internal Server Error",
                    "401" => "Unauthorized",
                    _ => "Status",
                };
                resp(
                    &format!("{code} {text}"),
                    &[("Content-Length", "5".into())],
                    b"error",
                )
            }
            _ => resp(
                "404 Not Found",
                &[("Content-Length", "9".into())],
                b"not found",
            ),
        };
        if w.write_all(&out).is_err() || w.flush().is_err() {
            return;
        }
        if close || req.method == "CLOSE" {
            return;
        }
    }
}

fn handle_echo(conn: Box<dyn Conn>) {
    let mut r = BufReader::new(conn);
    loop {
        let mut line = Vec::new();
        match r.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let w = r.get_mut();
        if w.write_all(b"echo: ").is_err() || w.write_all(&line).is_err() || w.flush().is_err() {
            return;
        }
    }
}

fn pipe(a: TcpStream, b: TcpStream) {
    let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
    let (mut a, mut b) = (a, b);
    thread::spawn(move || {
        let _ = std::io::copy(&mut a2, &mut b2);
        let _ = b2.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut b, &mut a);
    let _ = a.shutdown(std::net::Shutdown::Write);
}

/// A forward proxy: absolute-form requests are answered with the raw request; CONNECT is
/// tunnelled to 127.0.0.1 targets (`mode`: "open", "auth" or "deny").
fn handle_proxy(conn: Box<dyn Conn>, tcp: Option<TcpStream>, mode: &'static str) {
    let mut r = BufReader::new(conn);
    let Some(req) = read_request(&mut r) else {
        return;
    };
    let w = r.get_mut();
    if mode == "auth" && hdr(&req, "proxy-authorization") != "Basic dXNlcjpwYXNz" {
        let _ = w.write_all(&resp(
            "407 Proxy Authentication Required",
            &[("Content-Length", "0".into())],
            b"",
        ));
        return;
    }
    if req.method == "CONNECT" {
        if mode == "deny" {
            let _ = w.write_all(&resp(
                "403 Forbidden",
                &[("Content-Length", "0".into())],
                b"",
            ));
            return;
        }
        let Some(tcp) = tcp else {
            let _ = w.write_all(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n");
            return;
        };
        let target = req.target.replace("proxied.test:", "127.0.0.1:");
        let Ok(up) = TcpStream::connect(&target) else {
            let _ = w.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        };
        let mut head = b"HTTP/1.1 200 Connection established\r\n".to_vec();
        head.extend_from_slice(b"X-Proxy-Saw: ");
        head.extend_from_slice(req.raw.escape_ascii().to_string().as_bytes());
        head.extend_from_slice(b"\r\n\r\n");
        if w.write_all(&head).is_err() {
            return;
        }
        pipe(tcp, up);
        return;
    }
    let mut b = b"proxied\n".to_vec();
    b.extend_from_slice(&req.raw);
    let _ = w.write_all(&ok("text/plain", &b));
}

/// A SOCKS5 server (RFC 1928/1929): `mode` "open", "auth" (user/pass), "fail" (reply 2),
/// "badver" (answers version 4), "close" (closes after the greeting). CONNECT targets go
/// to 127.0.0.1 on the requested port whatever the host.
fn handle_socks(mut c: TcpStream, mode: &'static str) {
    let mut hdr = [0u8; 2];
    if c.read_exact(&mut hdr).is_err() {
        return;
    }
    let mut methods = vec![0u8; usize::from(hdr[1])];
    if c.read_exact(&mut methods).is_err() {
        return;
    }
    match mode {
        "close" => return,
        "badver" => {
            let _ = c.write_all(&[4, 0]);
            thread::sleep(Duration::from_millis(200));
            return;
        }
        "auth" => {
            if !methods.contains(&2) {
                let _ = c.write_all(&[5, 0xff]);
                thread::sleep(Duration::from_millis(200));
                return;
            }
            let _ = c.write_all(&[5, 2]);
            let mut v = [0u8; 2];
            if c.read_exact(&mut v).is_err() {
                return;
            }
            let mut user = vec![0u8; usize::from(v[1])];
            let mut pl = [0u8; 1];
            if c.read_exact(&mut user).is_err() || c.read_exact(&mut pl).is_err() {
                return;
            }
            let mut pass = vec![0u8; usize::from(pl[0])];
            if c.read_exact(&mut pass).is_err() {
                return;
            }
            let ok = user == b"user" && pass == b"pass";
            let _ = c.write_all(&[1, if ok { 0 } else { 1 }]);
            if !ok {
                thread::sleep(Duration::from_millis(200));
                return;
            }
        }
        _ => {
            let _ = c.write_all(&[5, 0]);
        }
    }
    let mut req = [0u8; 4];
    if c.read_exact(&mut req).is_err() {
        return;
    }
    let skip = match req[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            if c.read_exact(&mut l).is_err() {
                return;
            }
            usize::from(l[0])
        }
        _ => {
            // Not a SOCKS5 request (an HTTP client that took this for an HTTP proxy): end
            // the stream with a FIN after what was written, then drain, so the client reads
            // the reply and EOF (closing with unread input would reset the connection).
            let _ = c.shutdown(std::net::Shutdown::Write);
            let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
            let mut sink = [0u8; 4096];
            while matches!(c.read(&mut sink), Ok(n) if n > 0) {}
            return;
        }
    };
    let mut addr = vec![0u8; skip + 2];
    if c.read_exact(&mut addr).is_err() {
        return;
    }
    let port = u16::from_be_bytes([addr[skip], addr[skip + 1]]);
    if mode == "fail" {
        let _ = c.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
        thread::sleep(Duration::from_millis(200));
        return;
    }
    let Ok(up) = TcpStream::connect(("127.0.0.1", port)) else {
        let _ = c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
        return;
    };
    // Bound address: a domain name, as some servers answer.
    let mut rep = vec![5, 0, 0, 3, 9];
    rep.extend_from_slice(b"socks.box");
    rep.extend_from_slice(&port.to_be_bytes());
    if c.write_all(&rep).is_err() {
        return;
    }
    pipe(c, up);
}

pub fn start(dir: &str) -> Servers {
    let mut ports = BTreeMap::new();
    let mut pending: Vec<(String, TcpListener)> = Vec::new();
    for name in [
        "plain",
        "plain2",
        "tls_good",
        "tls_chain",
        "tls_nochain",
        "tls_wronghost",
        "tls_expired",
        "tls_notyet",
        "tls_selfsigned",
        "tls_ecdsa",
        "tls_ed25519",
        "tls_cnonly",
        "tls12",
        "tls_clientauth",
        "echo_tls",
        "echo_tls_alpn",
        "echo_tls_clientauth",
        "echo_tls12",
        "echo_tls_ocsp",
        "echo_tls12_ocsp",
        "echo_tls_chain_ocsp",
        "echo_plain",
        "garbage",
        "alert",
        "close",
        "proxy",
        "proxy_auth",
        "proxy_deny",
        "tls_proxy",
        "socks",
        "socks_auth",
        "socks_fail",
        "socks_badver",
        "socks_close",
        "refused",
        "http400",
        "reset",
    ] {
        let (l, p) = listen();
        ports.insert(name.to_string(), p);
        pending.push((name.to_string(), l));
    }
    let shared = Arc::new(ports.clone());
    for (name, l) in pending {
        let ports = shared.clone();
        let tls = |cert: &str, ca: bool, t12: bool, alpn: &[&str]| {
            server_config(dir, cert, ca, t12, alpn)
        };
        match name.as_str() {
            "plain" | "plain2" => {
                spawn_accept(l, move |s, id| handle_http(Box::new(s), id, ports.clone()))
            }
            "refused" => drop(l),
            n if n.starts_with("tls") && n != "tls_proxy" => {
                let (cert, ca, t12) = match n {
                    "tls_good" => ("good", false, false),
                    "tls_chain" => ("chain", false, false),
                    "tls_nochain" => ("nochain", false, false),
                    "tls_wronghost" => ("wronghost", false, false),
                    "tls_expired" => ("expired", false, false),
                    "tls_notyet" => ("notyet", false, false),
                    "tls_selfsigned" => ("selfsigned", false, false),
                    "tls_ecdsa" => ("ecdsa", false, false),
                    "tls_ed25519" => ("ed25519", false, false),
                    "tls_cnonly" => ("cnonly", false, false),
                    "tls12" => ("good", false, true),
                    "tls_clientauth" => ("good", true, false),
                    _ => ("good", false, false),
                };
                let cfg = tls(cert, ca, t12, &[]);
                spawn_accept(l, move |s, id| {
                    if let Some(c) = tls_wrap(s, &cfg) {
                        handle_http(c, id, ports.clone());
                    }
                });
            }
            n if n.starts_with("echo_tls") => {
                let cfg = match n {
                    "echo_tls_alpn" => tls("good", false, false, &["proto-a", "mongodb"]),
                    "echo_tls_clientauth" => tls("good", true, false, &[]),
                    "echo_tls12" => tls("good", false, true, &[]),
                    "echo_tls_ocsp" => {
                        server_config_ocsp(dir, "good", false, false, &[], Some(STAPLE))
                    }
                    "echo_tls12_ocsp" => {
                        server_config_ocsp(dir, "good", false, true, &[], Some(STAPLE))
                    }
                    "echo_tls_chain_ocsp" => {
                        server_config_ocsp(dir, "chain", false, false, &[], Some(STAPLE))
                    }
                    _ => tls("good", false, false, &[]),
                };
                spawn_accept(l, move |s, _| {
                    if let Some(c) = tls_wrap(s, &cfg) {
                        handle_echo(c);
                    }
                });
            }
            "echo_plain" => spawn_accept(l, |s, _| handle_echo(Box::new(s))),
            "garbage" => spawn_accept(l, |mut s, _| {
                let _ = s.write_all(b"SSH-2.0-OpenSSH_9.0\r\n");
                thread::sleep(Duration::from_millis(300));
            }),
            "alert" => spawn_accept(l, |mut s, _| {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                // A plaintext fatal alert: internal_error (80).
                let _ = s.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 80]);
                thread::sleep(Duration::from_millis(300));
            }),
            // Reads what the client sent, then closes: the client sees EOF.
            "close" => spawn_accept(l, |mut s, _| {
                let mut buf = [0u8; 65536];
                let _ = s.read(&mut buf);
                drop(s)
            }),
            // Closes with the client's bytes unread: the kernel answers with RST.
            "reset" => spawn_accept(l, |s, _| {
                thread::sleep(Duration::from_millis(300));
                drop(s)
            }),
            "http400" => spawn_accept(l, |mut s, _| {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
                thread::sleep(Duration::from_millis(200));
            }),
            "proxy" => spawn_accept(l, |s, _| {
                let t = s.try_clone().ok();
                handle_proxy(Box::new(s), t, "open")
            }),
            "proxy_auth" => spawn_accept(l, |s, _| {
                let t = s.try_clone().ok();
                handle_proxy(Box::new(s), t, "auth")
            }),
            "proxy_deny" => spawn_accept(l, |s, _| handle_proxy(Box::new(s), None, "deny")),
            n if n.starts_with("socks") => {
                let mode = match n {
                    "socks_auth" => "auth",
                    "socks_fail" => "fail",
                    "socks_badver" => "badver",
                    "socks_close" => "close",
                    _ => "open",
                };
                spawn_accept(l, move |s, _| handle_socks(s, mode));
            }
            "tls_proxy" => {
                let cfg = tls("good", false, false, &[]);
                spawn_accept(l, move |s, _| {
                    if let Some(c) = tls_wrap(s, &cfg) {
                        handle_proxy(c, None, "open");
                    }
                });
            }
            _ => {}
        }
    }
    Servers { ports }
}
