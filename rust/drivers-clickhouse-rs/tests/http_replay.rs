//! Offline replay of the HTTP protocol (`ch+http://`): a fake server answers each request
//! with what ClickHouse 24.4 answered the Go reference (`./tbls out -t json`, recorded by
//! `tests/fixtures/generator/httprecord.py.txt` into `tests/fixtures/http/<name>/`), and
//! every request the port sends must be byte for byte the request Go sent (the `Host`
//! header's port aside). The analysis must equal Go's output.

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

use common::{analyze, compare, fixtures};

const RECORDED_PORT: &str = "28123";

fn read_request(r: &mut BufReader<std::net::TcpStream>) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        if r.read_until(b'\n', &mut line).ok()? == 0 {
            return None;
        }
        head.extend_from_slice(&line);
        if line == b"\r\n" {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head).to_lowercase();
    let n: usize = text
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; n];
    r.read_exact(&mut body).ok()?;
    head.extend_from_slice(&body);
    Some(head)
}

/// (what the port sent, what Go sent), per request.
type Exchanges = Vec<(Vec<u8>, Vec<u8>)>;

/// Serve the recorded exchanges; send back what the client sent, per request.
fn serve(name: &str) -> (u16, mpsc::Receiver<Exchanges>) {
    let dir = fixtures().join("http").join(name);
    let mut exchanges = Vec::new();
    for i in 0.. {
        let (q, a) = (dir.join(format!("{i}.req")), dir.join(format!("{i}.resp")));
        if !q.exists() {
            break;
        }
        exchanges.push((fs::read(q).expect("req"), fs::read(a).expect("resp")));
    }
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut got = Vec::new();
        let mut it = exchanges.into_iter();
        'conns: while let Ok((s, _)) = l.accept() {
            let mut w = s.try_clone().expect("clone");
            let mut r = BufReader::new(s);
            while let Some(req) = read_request(&mut r) {
                let Some((want, resp)) = it.next() else {
                    got.push((req, Vec::new()));
                    break 'conns;
                };
                w.write_all(&resp).expect("write");
                got.push((req, want));
                if it.len() == 0 {
                    break 'conns;
                }
            }
        }
        let _ = tx.send(got);
    });
    (port, rx)
}

fn run(name: &str, query: &str, stem: &str) {
    let (port, rx) = serve(name);
    let url = format!("ch+http://default@127.0.0.1:{port}/{query}");
    let (_, bad) = compare(stem, analyze(&url), &[]);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    let got = rx.recv().expect("exchanges");
    assert!(!got.is_empty());
    for (i, (req, want)) in got.iter().enumerate() {
        let want = String::from_utf8_lossy(want).replace(
            &format!("Host: 127.0.0.1:{RECORDED_PORT}\r\n"),
            &format!("Host: 127.0.0.1:{port}\r\n"),
        );
        assert_eq!(
            String::from_utf8_lossy(req),
            want,
            "{name}: request {i} differs from clickhouse-go's"
        );
    }
}

#[test]
fn http_testdb_matches_go() {
    run("testdb", "testdb", "00_testdb.0");
}

#[test]
fn http_lz4_matches_go() {
    run("testdb_lz4", "testdb?compress=lz4", "00_testdb.0");
}

#[test]
fn http_gzip_matches_go() {
    run("testdb_gzip", "testdb?compress=gzip", "00_testdb.0");
}

#[test]
fn http_missing_database_matches_go() {
    let (port, rx) = serve("nope");
    let url = format!("ch+http://default@127.0.0.1:{port}/nope");
    let err = analyze(&url).err();
    assert_eq!(
        err,
        Some(drivers_clickhouse_rs::Error::Go(
            "failed to query server hello: failed to query server hello info: sendQuery: [HTTP 404] code: 81, message: Database nope does not exist. (UNKNOWN_DATABASE) (version 24.4.4.113 (official build))".into()
        ))
    );
    let got = rx.recv().expect("exchanges");
    assert_eq!(got.len(), 1);
}
