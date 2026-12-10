//! Scripted local AWS endpoints for the MONGODB-AWS differential tests (adapted from
//! drivers-dynamo-rs `tests/support`): plain HTTP and HTTPS servers (the test CA in
//! `tests/fixtures/aws/certs`) and a proxy that answers `CONNECT` and terminates TLS for any
//! host the test certificate names (`sts.amazonaws.com`), or serves plain absolute-form proxy
//! requests itself (`http://169.254.170.2/...`, `http://169.254.169.254/...`). The Go driver's
//! endpoints are fixed, so `HTTP_PROXY` / `HTTPS_PROXY` point both sides here. Responses come
//! from a case's script (`hang`: answer nothing for 15 s); every request is logged as received.
//! The Go probe was recorded against the same servers (`examples/mockaws.rs`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    dead_code
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::Value;

/// One scripted response.
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Close the connection without answering.
    pub close: bool,
    /// Answer nothing for 15 s, then close.
    pub hang: bool,
}

#[derive(Clone, Debug)]
pub struct Route {
    pub method: Option<String>,
    pub path: Option<String>,
    /// `X-Amz-Target` operation name (after the dot).
    pub target: Option<String>,
    /// `Action=` of a form body.
    pub action: Option<String>,
    pub replies: Vec<Reply>,
    pub next: Arc<Mutex<usize>>,
}

#[derive(Clone, Debug)]
pub struct ServerDef {
    pub name: String,
    pub port: u16,
    pub tls: bool,
    pub proxy: bool,
    pub routes: Vec<Route>,
}

pub struct Servers {
    pub log: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    ports: Vec<u16>,
}

impl Drop for Servers {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for p in &self.ports {
            let _ = TcpStream::connect(("127.0.0.1", *p));
        }
    }
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

pub fn parse_servers(case: &Value) -> Vec<ServerDef> {
    let mut out = Vec::new();
    for sv in case["servers"].as_array().cloned().unwrap_or_default() {
        let mut routes = Vec::new();
        for r in sv["routes"].as_array().cloned().unwrap_or_default() {
            let replies = r["replies"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|x| Reply {
                    status: x["status"].as_u64().unwrap_or(200) as u16,
                    reason: s(x, "reason")
                        .unwrap_or_else(|| reason(x["status"].as_u64().unwrap_or(200) as u16)),
                    headers: x["headers"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .iter()
                        .map(|h| {
                            (
                                h[0].as_str().unwrap().to_string(),
                                h[1].as_str().unwrap().to_string(),
                            )
                        })
                        .collect(),
                    body: s(x, "body").unwrap_or_default().into_bytes(),
                    close: x["close"].as_bool().unwrap_or(false),
                    hang: x["hang"].as_bool().unwrap_or(false),
                })
                .collect();
            routes.push(Route {
                method: s(&r, "method"),
                path: s(&r, "path"),
                target: s(&r, "target"),
                action: s(&r, "action"),
                replies,
                next: Arc::new(Mutex::new(0)),
            });
        }
        out.push(ServerDef {
            name: s(&sv, "name").unwrap(),
            port: sv["port"].as_u64().unwrap() as u16,
            tls: sv["tls"].as_bool().unwrap_or(false),
            proxy: sv["proxy"].as_bool().unwrap_or(false),
            routes,
        });
    }
    out
}

fn reason(status: u16) -> String {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
    .to_string()
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls_rustcrypto::provider())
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

pub fn tls_config(certs_dir: &str) -> Arc<rustls::ServerConfig> {
    let certs: Vec<CertificateDer<'static>> =
        pem_blocks(&format!("{certs_dir}/server.pem"), "CERTIFICATE")
            .into_iter()
            .map(CertificateDer::from)
            .collect();
    let key = PrivateKeyDer::Pkcs8(
        pem_blocks(&format!("{certs_dir}/server.key"), "PRIVATE KEY")
            .remove(0)
            .into(),
    );
    let mut c = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(c)
}

trait Conn: Read + Write + Send {}
impl<T: Read + Write + Send> Conn for T {}

/// Read one request (head + Content-Length body); `None` at EOF.
fn read_request(r: &mut BufReader<Box<dyn Conn>>) -> Option<(String, Vec<u8>)> {
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = r.read_until(b'\n', &mut line).ok()?;
        if n == 0 {
            return None;
        }
        head.extend_from_slice(&line);
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut len = 0usize;
    for l in text.lines() {
        if let Some((k, v)) = l.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).ok()?;
    Some((text, body))
}

fn pick(routes: &[Route], head: &str, body: &[u8]) -> Option<Reply> {
    let first = head.lines().next().unwrap_or_default();
    let mut parts = first.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default();
    // Absolute-form (a plain HTTP proxy request): match on the path.
    let path = match path.strip_prefix("http://") {
        Some(rest) => rest.find('/').map_or("/", |i| &rest[i..]),
        None => path,
    };
    let xtarget = head
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("x-amz-target"))
                .map(|(_, v)| v.trim().to_string())
        })
        .unwrap_or_default();
    let op = xtarget.rsplit('.').next().unwrap_or_default().to_string();
    let form = String::from_utf8_lossy(body);
    let action = form
        .split('&')
        .find_map(|kv| kv.strip_prefix("Action="))
        .unwrap_or_default()
        .to_string();
    for r in routes {
        if r.method.as_deref().is_some_and(|m| m != method)
            || r.path.as_deref().is_some_and(|p| p != path)
            || r.target.as_deref().is_some_and(|t| t != op)
            || r.action.as_deref().is_some_and(|a| a != action)
        {
            continue;
        }
        let mut n = r.next.lock().unwrap();
        let i = (*n).min(r.replies.len().saturating_sub(1));
        *n += 1;
        return r.replies.get(i).cloned();
    }
    None
}

fn serve(conn: Box<dyn Conn>, name: &str, routes: &[Route], log: &Arc<Mutex<Vec<String>>>) {
    let r = BufReader::new(conn);
    serve_from(r, None, name, routes, log);
}

fn serve_from(
    mut r: BufReader<Box<dyn Conn>>,
    mut first: Option<(String, Vec<u8>)>,
    name: &str,
    routes: &[Route],
    log: &Arc<Mutex<Vec<String>>>,
) {
    while let Some((head, body)) = first.take().or_else(|| read_request(&mut r)) {
        log.lock()
            .unwrap()
            .push(format!("{name}\n{head}{}", String::from_utf8_lossy(&body)));
        let reply = pick(routes, &head, &body).unwrap_or(Reply {
            status: 404,
            reason: "Not Found".into(),
            headers: Vec::new(),
            body: b"no route".to_vec(),
            close: false,
            hang: false,
        });
        if reply.close {
            return;
        }
        if reply.hang {
            thread::sleep(Duration::from_secs(15));
            return;
        }
        let mut out = format!("HTTP/1.1 {} {}\r\n", reply.status, reply.reason).into_bytes();
        let mut has_len = false;
        for (k, v) in &reply.headers {
            has_len |= k.eq_ignore_ascii_case("content-length");
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        if !has_len {
            out.extend_from_slice(format!("Content-Length: {}\r\n", reply.body.len()).as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&reply.body);
        let w = r.get_mut();
        if w.write_all(&out).is_err() || w.flush().is_err() {
            return;
        }
    }
}

fn tls_accept(s: TcpStream, cfg: &Arc<rustls::ServerConfig>) -> Option<Box<dyn Conn>> {
    let conn = rustls::ServerConnection::new(cfg.clone()).ok()?;
    let mut st = rustls::StreamOwned::new(conn, s);
    while st.conn.is_handshaking() {
        if st.conn.complete_io(&mut st.sock).is_err() {
            return None;
        }
    }
    Some(Box::new(st))
}

/// Start the case's servers.
pub fn start(case: &Value, certs_dir: &str) -> Servers {
    let defs = parse_servers(case);
    let log = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let tls = tls_config(certs_dir);
    let mut ports = Vec::new();
    for d in defs {
        let l = TcpListener::bind(("127.0.0.1", d.port))
            .unwrap_or_else(|e| panic!("bind 127.0.0.1:{}: {e}", d.port));
        ports.push(d.port);
        let log = log.clone();
        let stop = stop.clone();
        let tls = tls.clone();
        thread::spawn(move || {
            for s in l.incoming() {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(s) = s else { continue };
                let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
                let d = d.clone();
                let log = log.clone();
                let tls = tls.clone();
                thread::spawn(move || {
                    if d.proxy {
                        // CONNECT host:port, then TLS for that host.
                        let mut r =
                            BufReader::new(Box::new(s.try_clone().unwrap()) as Box<dyn Conn>);
                        let Some((head, body)) = read_request(&mut r) else {
                            return;
                        };
                        if !head.starts_with("CONNECT ") {
                            serve_from(r, Some((head, body)), &d.name, &d.routes, &log);
                            return;
                        }
                        log.lock().unwrap().push(format!("{}\n{head}", d.name));
                        let mut w = s.try_clone().unwrap();
                        let _ = w.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                        if let Some(c) = tls_accept(s, &tls) {
                            serve(c, &d.name, &d.routes, &log);
                        }
                    } else if d.tls {
                        if let Some(c) = tls_accept(s, &tls) {
                            serve(c, &d.name, &d.routes, &log);
                        }
                    } else {
                        serve(Box::new(s), &d.name, &d.routes, &log);
                    }
                });
            }
        });
    }
    Servers { log, stop, ports }
}
