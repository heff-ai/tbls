//! Offline proof of the HTTP/2 client: replays what Go's HTTP/2 server (golang.org/x/net
//! v0.62.0 `http2` + `h2c`) sent on a recorded h2c connection (`fixtures/h2c_server.bin.gz`,
//! recorded by `probes/gohttp/cmd/h2probe server` while `examples/h2probe` ran), and checks the
//! client's results against what Go's `http2.Transport` read from the same server
//! (`fixtures/h2_expected.txt`). The replay sends each stream's recorded frames once the
//! client opens that stream. The live run (h2c and TLS with ALPN, both identical to Go) is
//! described in the README.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

use gohttp::h2::{self, Request, Response};
use sha2::Digest;

const REQS: &[(&str, &str, usize)] = &[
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

fn render(path: &str, r: &gohttp::Result<Response>) -> String {
    let Ok(r) = r else {
        return format!("{path} ERR\n");
    };
    let sha: String = sha2::Sha256::digest(&r.body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut s = format!("{path} {} len={} sha={sha}\n", r.status, r.body.len());
    let mut h: Vec<String> = r
        .headers
        .iter()
        .filter(|(k, _)| k != "date")
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    h.sort();
    for x in h {
        s.push_str(&format!("  H {x}\n"));
    }
    let mut t: Vec<String> = r
        .trailers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    t.sort();
    for x in t {
        s.push_str(&format!("  T {x}\n"));
    }
    s
}

/// Splits a recorded server byte stream into frames: (stream id, raw frame).
fn frames(mut b: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    while b.len() >= 9 {
        let len = (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]);
        let sid = u32::from_be_bytes([b[5], b[6], b[7], b[8]]) & 0x7fff_ffff;
        out.push((sid, b[..9 + len].to_vec()));
        b = &b[9 + len..];
    }
    out
}

#[test]
fn h2_replay_matches_go() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let gz = std::fs::read(format!("{dir}/tests/fixtures/h2c_server.bin.gz")).unwrap();
    let rec = frames(&gohttp::http::gunzip_bytes(&gz).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut r = s.try_clone().unwrap();
        let mut w = s;
        let (tx, rx) = mpsc::channel::<u32>();
        // Reader: the client's preface, then frames; new stream ids go to the writer.
        thread::spawn(move || {
            let mut pre = [0u8; 24];
            if r.read_exact(&mut pre).is_err() {
                return;
            }
            let _ = tx.send(0);
            loop {
                let mut h = [0u8; 9];
                if r.read_exact(&mut h).is_err() {
                    return;
                }
                let len = (usize::from(h[0]) << 16) | (usize::from(h[1]) << 8) | usize::from(h[2]);
                let mut p = vec![0u8; len];
                if r.read_exact(&mut p).is_err() {
                    return;
                }
                if h[3] == 0x1 {
                    let _ = tx.send(u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff);
                }
            }
        });
        let mut sent = 0;
        while let Ok(sid) = rx.recv() {
            // Send the recording up to this stream's last frame (or the server's opening
            // SETTINGS for the preface).
            let end = if sid == 0 {
                rec.iter()
                    .position(|(s, _)| *s != 0)
                    .unwrap_or(rec.len())
                    .min(1)
            } else {
                rec.iter()
                    .rposition(|(s, _)| *s == sid)
                    .map_or(sent, |i| i + 1)
            };
            for (_, f) in rec.iter().take(end).skip(sent) {
                if w.write_all(f).is_err() {
                    return;
                }
            }
            sent = sent.max(end);
        }
    });
    let mut c = h2::dial_h2c(&addr, None).unwrap();
    let mut out = String::new();
    for (m, path, n) in REQS {
        let req = Request {
            method: (*m).into(),
            scheme: "http".into(),
            authority: addr.clone(),
            path: (*path).into(),
            headers: vec![],
            body: (0..*n).map(|i| (i % 251) as u8).collect(),
        };
        out.push_str(&render(path, &c.request(&req)));
    }
    let want = std::fs::read_to_string(format!("{dir}/tests/fixtures/h2_expected.txt")).unwrap();
    assert_eq!(out, want);
}
