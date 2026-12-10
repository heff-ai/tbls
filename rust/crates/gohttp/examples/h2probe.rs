//! Runs the HTTP/2 probe requests with `gohttp::h2` and prints results in the format of the Go
//! probe (`probes/gohttp/cmd/h2probe client`), for the live differential run against Go's
//! HTTP/2 servers: `h2probe h2c|tls <addr> <certs dir>`.

// A probe for differential runs, not a product path.
#![allow(clippy::indexing_slicing, clippy::panic, clippy::type_complexity)]

use gohttp::h2::{self, Request, Response};
use gohttp::x509::CertPool;
use sha2::Digest;

pub const REQS: &[(&str, &str, usize)] = &[
    ("GET", "/small", 0),
    ("GET", "/big", 0),
    ("POST", "/echo", 200_000),
    ("GET", "/trailers", 0),
    ("POST", "/grpc", 7),
    ("GET", "/headers", 0),
    ("GET", "/status/404", 0),
    ("GET", "/reset", 0),
    ("GET", "/small", 0),
];

fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

fn print(path: &str, r: &gohttp::Result<Response>) {
    let Ok(r) = r else {
        println!("{path} ERR");
        return;
    };
    let sha: String = sha2::Sha256::digest(&r.body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("{path} {} len={} sha={sha}", r.status, r.body.len());
    let mut h: Vec<String> = r
        .headers
        .iter()
        .filter(|(k, _)| k != "date")
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    h.sort();
    for x in h {
        println!("  H {x}");
    }
    let mut t: Vec<String> = r
        .trailers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    t.sort();
    for x in t {
        println!("  T {x}");
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (mode, addr, certs) = (a[1].as_str(), a[2].as_str(), a[3].as_str());
    let scheme = if mode == "h2c" { "http" } else { "https" };
    let mut conn: Box<dyn FnMut(&Request) -> gohttp::Result<Response>> = if mode == "h2c" {
        let mut c = h2::dial_h2c(addr, None).unwrap_or_else(|e| panic!("{e}"));
        Box::new(move |r| c.request(r))
    } else {
        let mut p = CertPool::new();
        p.append_certs_from_pem(&std::fs::read(format!("{certs}/ca.pem")).unwrap_or_default());
        let cfg = gohttp::tls::Config {
            root_cas: Some(p),
            ..Default::default()
        };
        let mut c = h2::dial_tls(addr, &cfg, None).unwrap_or_else(|e| panic!("{e}"));
        Box::new(move |r| c.request(r))
    };
    for (m, path, n) in REQS {
        let req = Request {
            method: (*m).into(),
            scheme: scheme.into(),
            authority: addr.into(),
            path: (*path).into(),
            headers: vec![],
            body: body(*n),
        };
        let r = conn(&req);
        print(path, &r);
    }
}
