//! TLS key-exchange parity with Go 1.27.3's `crypto/tls` client (probe `probes/kxprobe.go.txt`).
//!
//! - `client_hello_groups_match_go` (offline): the ClientHello's supported_groups and key_share
//!   entries (group and length) equal Go's (`fixtures/kx_hello.json`, `kxprobe hello 0` and
//!   `kxprobe hello 303`). Cipher suites and signature algorithms are printed, not compared: Go
//!   also offers the ECDHE CBC suites and ML-DSA, which rustls has no implementation of.
//! - `client_hello_ignores_godebug` (offline): under `GODEBUG` values (`tlsmlkem=0`,
//!   `tlssecpmlkem=0`, ...) the ClientHello stays Go's with `GODEBUG` unset (D6).
//! - `handshakes_match_go` (live, ignored): against Go servers restricted to one key exchange
//!   each (`kxprobe serve <certs>`, ports in `GOHTTP_KX_PORTS`), the negotiated group and
//!   version equal what Go's client got (`fixtures/kx_handshake.json`, `kxprobe client`);
//!   server alerts Go gets because of its offer decline here.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use gohttp::tls::{self, Config};
use gohttp::x509::CertPool;
use gohttp::{Error, http};
use serde_json::{Value, json};

fn be16(b: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([b[0], b[1]]))
}

/// The same summary as kxprobe's `parseHello`.
fn parse_hello(b: &[u8]) -> Value {
    let mut groups = Vec::new();
    let mut shares = Vec::new();
    let mut versions = Vec::new();
    let mut suites = Vec::new();
    let mut sig_algs = Vec::new();
    let mut p = &b[4 + 2 + 32..];
    let sl = usize::from(p[0]);
    p = &p[1 + sl..];
    let cl = be16(p);
    for i in (0..cl).step_by(2) {
        suites.push(be16(&p[2 + i..]));
    }
    p = &p[2 + cl..];
    p = &p[1 + usize::from(p[0])..];
    let el = be16(p);
    let mut ext = &p[2..2 + el];
    while ext.len() >= 4 {
        let t = be16(ext);
        let l = be16(&ext[2..]);
        let d = &ext[4..4 + l];
        ext = &ext[4 + l..];
        match t {
            10 => {
                let n = be16(d);
                for i in (0..n).step_by(2) {
                    groups.push(be16(&d[2 + i..]));
                }
            }
            51 => {
                let mut q = &d[2..];
                while q.len() >= 4 {
                    let g = be16(q);
                    let kl = be16(&q[2..]);
                    shares.push(json!({"group": g, "len": kl}));
                    q = &q[4 + kl..];
                }
            }
            43 => {
                for i in (1..d.len()).step_by(2) {
                    versions.push(be16(&d[i..]));
                }
            }
            13 => {
                let n = be16(d);
                for i in (0..n).step_by(2) {
                    sig_algs.push(be16(&d[2 + i..]));
                }
            }
            _ => {}
        }
    }
    json!({"groups": groups, "key_shares": shares, "versions": versions, "suites": suites, "sig_algs": sig_algs})
}

fn rust_hello(max: u16) -> Value {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let t = std::thread::spawn(move || {
        let cfg = Config {
            server_name: "example.test".into(),
            max_version: max,
            ..Config::default()
        };
        let _ = tls::dial("tcp", &addr, &cfg, Some(Duration::from_secs(2)));
    });
    let (mut c, _) = l.accept().unwrap();
    let mut msg = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        c.read_exact(&mut hdr).unwrap();
        let mut rec = vec![0u8; be16(&hdr[3..])];
        c.read_exact(&mut rec).unwrap();
        msg.extend_from_slice(&rec);
        if msg.len() >= 4 {
            let n = (usize::from(msg[1]) << 16) | (usize::from(msg[2]) << 8) | usize::from(msg[3]);
            if msg.len() >= 4 + n {
                break;
            }
        }
    }
    drop(c);
    let _ = t.join();
    parse_hello(&msg)
}

#[test]
fn client_hello_groups_match_go() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let go: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{dir}/tests/fixtures/kx_hello.json")).unwrap(),
    )
    .unwrap();
    for (key, max) in [("max0", 0u16), ("max303", tls::VERSION_TLS12)] {
        let rs = rust_hello(max);
        let g = &go[key];
        eprintln!(
            "{key}: go groups {} key_shares {}",
            g["groups"], g["key_shares"]
        );
        eprintln!(
            "{key}: rs groups {} key_shares {}",
            rs["groups"], rs["key_shares"]
        );
        eprintln!(
            "{key}: go suites {} sig_algs {}",
            g["suites"], g["sig_algs"]
        );
        eprintln!(
            "{key}: rs suites {} sig_algs {}",
            rs["suites"], rs["sig_algs"]
        );
        assert_eq!(rs["groups"], g["groups"], "{key} supported_groups");
        let shares = |v: &Value| v.as_array().cloned().unwrap_or_default();
        assert_eq!(
            shares(&rs["key_shares"]),
            shares(&g["key_shares"]),
            "{key} key_share"
        );
        assert_eq!(rs["versions"], g["versions"], "{key} supported_versions");
    }
}

/// `client_hello_ignores_godebug`'s child: prints the ClientHello summary under the
/// `GODEBUG` the parent set (`GOHTTP_KX_CHILD_MAX`: the max version).
#[test]
#[ignore = "child process of client_hello_ignores_godebug"]
fn kx_hello_child() {
    let max = std::env::var("GOHTTP_KX_CHILD_MAX")
        .unwrap()
        .parse()
        .unwrap();
    println!("KXHELLO {}", rust_hello(max));
}

/// `GODEBUG` is ignored (D6): under every value of `fixtures/kx_hello_godebug.json` (Go's
/// ClientHellos with `tlsmlkem=0`, `tlssecpmlkem=0`, ... recorded with `GODEBUG=<value>
/// kxprobe hello 0|303`, kept to show what Go would drop) the port sends Go's ClientHello
/// with `GODEBUG` unset (`fixtures/kx_hello.json`), post-quantum hybrids included.
#[test]
fn client_hello_ignores_godebug() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let read = |f: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}/tests/fixtures/{f}")).unwrap())
            .unwrap()
    };
    let godebug_values = read("kx_hello_godebug.json");
    let unset = read("kx_hello.json");
    let exe = std::env::current_exe().unwrap();
    let mut n = 0;
    for godebug in godebug_values.as_object().unwrap().keys() {
        for (key, max) in [("max0", 0u16), ("max303", tls::VERSION_TLS12)] {
            let out = std::process::Command::new(&exe)
                .args(["kx_hello_child", "--exact", "--ignored", "--nocapture"])
                .env("GODEBUG", godebug)
                .env("GOHTTP_KX_CHILD_MAX", max.to_string())
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text
                .lines()
                .find_map(|l| l.strip_prefix("KXHELLO "))
                .unwrap_or_else(|| panic!("no hello from the child: {text}"));
            let rs: Value = serde_json::from_str(line).unwrap();
            let g = &unset[key];
            let shares = |v: &Value| v.as_array().cloned().unwrap_or_default();
            assert_eq!(
                rs["groups"], g["groups"],
                "GODEBUG={godebug:?} {key} groups"
            );
            assert_eq!(
                shares(&rs["key_shares"]),
                shares(&g["key_shares"]),
                "GODEBUG={godebug:?} {key} key_share"
            );
            assert_eq!(
                rs["versions"], g["versions"],
                "GODEBUG={godebug:?} {key} versions"
            );
            n += 1;
        }
    }
    eprintln!("ClientHellos under GODEBUG values: {n}, all Go's with GODEBUG unset");
}

#[test]
#[ignore = "needs `kxprobe serve` running (GOHTTP_KX_PORTS)"]
fn handshakes_match_go() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let ports: Value = serde_json::from_str(&std::env::var("GOHTTP_KX_PORTS").unwrap()).unwrap();
    // GOHTTP_KX_EXPECTED: another oracle (e.g. `GODEBUG=tlsmlkem=0 kxprobe client ...`).
    let want: Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::env::var("GOHTTP_KX_EXPECTED")
                .unwrap_or_else(|_| format!("{dir}/tests/fixtures/kx_handshake.json")),
        )
        .unwrap(),
    )
    .unwrap();
    let mut pool = CertPool::new();
    pool.append_certs_from_pem(
        &std::fs::read(format!("{dir}/tests/fixtures/certs/ca.pem")).unwrap(),
    );
    let (mut same, mut declined, mut diff) = (0, 0, 0);
    for (name, port) in ports.as_object().unwrap() {
        let cfg = Config {
            root_cas: Some(pool.clone()),
            server_name: "127.0.0.1".into(),
            ..Config::default()
        };
        let addr = format!("127.0.0.1:{}", port.as_u64().unwrap());
        let got = match tls::dial("tcp", &addr, &cfg, Some(Duration::from_secs(5))) {
            Ok(mut c) => {
                c.write_all(b"ping\n").unwrap();
                let mut line = String::new();
                BufReader::new(&mut c).read_line(&mut line).unwrap();
                line
            }
            Err(Error::Go(e)) => format!("ERR {e}"),
            Err(Error::Unsupported(u)) => {
                eprintln!("declined {name}: {u}");
                declined += 1;
                continue;
            }
        };
        if got == want[name].as_str().unwrap() {
            same += 1;
        } else {
            diff += 1;
            eprintln!("DIFF {name}: go {:?} rs {got:?}", want[name]);
        }
    }
    eprintln!("kx handshakes: {same} identical, {declined} declined, {diff} different");
    assert_eq!(diff, 0);
    let _ = http::DEFAULT_USER_AGENT;
}

/// `GODEBUG=fips140=on|only|debug` (ADR-027 option a): the ClientHello offers exactly Go
/// 1.27.3's FIPS 140-3 set (`fixtures/kx_hello_fips.json`, `GODEBUG=fips140=on kxprobe
/// hello 0|303`): groups, key shares, versions and cipher suites equal Go's.
#[test]
fn client_hello_fips140_matches_go() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let go: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{dir}/tests/fixtures/kx_hello_fips.json")).unwrap(),
    )
    .unwrap();
    let exe = std::env::current_exe().unwrap();
    for mode in ["fips140=on", "fips140=only", "fips140=debug"] {
        for (key, max) in [("max0", 0u16), ("max303", tls::VERSION_TLS12)] {
            let out = std::process::Command::new(&exe)
                .args(["kx_hello_child", "--exact", "--ignored", "--nocapture"])
                .env("GODEBUG", mode)
                .env("GOHTTP_KX_CHILD_MAX", max.to_string())
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text
                .lines()
                .find_map(|l| l.strip_prefix("KXHELLO "))
                .unwrap_or_else(|| panic!("no hello from the child: {text}"));
            let rs: Value = serde_json::from_str(line).unwrap();
            let g = &go[key];
            let shares = |v: &Value| v.as_array().cloned().unwrap_or_default();
            assert_eq!(rs["groups"], g["groups"], "{mode} {key} groups");
            assert_eq!(
                shares(&rs["key_shares"]),
                shares(&g["key_shares"]),
                "{mode} {key} shares"
            );
            assert_eq!(rs["versions"], g["versions"], "{mode} {key} versions");
            // rustls signals secure renegotiation with the SCSV (0x00ff) where Go sends the
            // renegotiation_info extension: not a cipher suite, left out of the comparison.
            let suites: Vec<Value> = shares(&rs["suites"])
                .into_iter()
                .filter(|v| v.as_u64() != Some(0xff))
                .collect();
            assert_eq!(suites, shares(&g["suites"]), "{mode} {key} suites");
        }
    }
}
