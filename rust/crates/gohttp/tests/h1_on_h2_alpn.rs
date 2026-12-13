//! decline-inventory http.rs:1861: a caller's `NextProtos` lists `h2` while HTTP/2 is off
//! (a custom `TLSClientConfig`, no `ForceAttemptHTTP2`). Go's Transport then has no
//! `TLSNextProto["h2"]` and speaks HTTP/1.1 on the connection even though the server agreed to
//! h2 (`persistConn.readLoop` reads an HTTP/1.1 answer). The server here negotiates `h2` over
//! ALPN and checks that the request it reads is HTTP/1.1.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

use gohttp::http::{Client, Proxy, Request, Transport};
use gohttp::tls;
use gohttp::x509::CertPool;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

fn blocks(path: &str, typ: &str) -> Vec<Vec<u8>> {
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

#[test]
fn http11_on_a_connection_that_negotiated_h2_when_http2_is_off() {
    let dir = format!("{}/tests/fixtures/certs", env!("CARGO_MANIFEST_DIR"));
    let certs: Vec<CertificateDer<'static>> = blocks(&format!("{dir}/good.pem"), "CERTIFICATE")
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let key = PrivateKeyDer::Pkcs8(
        blocks(&format!("{dir}/good.key"), "PRIVATE KEY")
            .remove(0)
            .into(),
    );
    let mut sc =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    sc.alpn_protocols = vec![b"h2".to_vec()];
    let sc = Arc::new(sc);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let conn = rustls::ServerConnection::new(sc).unwrap();
        let mut s = rustls::StreamOwned::new(conn, tcp);
        let mut req = Vec::new();
        let mut b = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut b).unwrap();
            assert!(n > 0, "client closed before a request");
            req.extend_from_slice(&b[..n]);
        }
        let alpn = s.conn.alpn_protocol().map(<[u8]>::to_vec);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        s.flush().unwrap();
        s.conn.send_close_notify();
        let _ = s.flush();
        (alpn, String::from_utf8_lossy(&req).into_owned())
    });
    let mut roots = CertPool::new();
    roots.append_certs_from_pem(&std::fs::read(format!("{dir}/ca.pem")).unwrap());
    let client = Client {
        transport: Transport {
            tls_client_config: Some(tls::Config {
                root_cas: Some(roots),
                next_protos: vec!["h2".into()],
                ..tls::Config::default()
            }),
            proxy: Proxy::None,
            force_attempt_http2: false,
            ..Transport::default()
        },
        timeout: Some(std::time::Duration::from_secs(10)),
    };
    let req = Request::new("GET", &format!("https://127.0.0.1:{port}/x"), None).unwrap();
    let mut resp = client.do_request(req).unwrap();
    let mut body = String::new();
    resp.body.read_to_string(&mut body).unwrap();
    let (alpn, seen) = server.join().unwrap();
    assert_eq!(alpn.as_deref(), Some(&b"h2"[..]), "the server agreed to h2");
    assert!(seen.starts_with("GET /x HTTP/1.1\r\n"), "request: {seen:?}");
    assert_eq!(
        (resp.status_code, resp.proto.as_str(), body.as_str()),
        (200, "HTTP/1.1", "ok")
    );
}
