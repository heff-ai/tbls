//! Offline proof (always runs): a fake server replays what ClickHouse 24.4 sent to the Go
//! probe (clickhouse-go v2.51.0, through `datasource.Analyze`), recorded by
//! `fixtures/generator/record.py.txt`, and
//! - the port's analysis must equal the Go probe's output for the same database
//!   (`expected/*.golden`, or the Go error text), and
//! - the bytes the port sends must equal the bytes clickhouse-go sent, once the per-run
//!   client info (local address, `$USER`, host name) is put in.

mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

use common::{analyze, compare, fixtures};

struct Replay {
    /// Bytes the client sent.
    client: Vec<u8>,
    /// The client's address as the server saw it.
    peer: String,
}

/// Serve one connection: send every recorded server byte, collect what the client sends
/// until it closes. Returns the port and a receiver for the result.
fn serve(server_bytes: Vec<u8>) -> (u16, mpsc::Receiver<Replay>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut s, peer) = l.accept().expect("accept");
        s.write_all(&server_bytes).expect("write");
        let mut client = Vec::new();
        let _ = s.read_to_end(&mut client);
        let _ = tx.send(Replay {
            client,
            peer: peer.to_string(),
        });
    });
    (port, rx)
}

fn lp(s: &str) -> Vec<u8> {
    assert!(s.len() < 128);
    let mut v = vec![u8::try_from(s.len()).expect("short")];
    v.extend_from_slice(s.as_bytes());
    v
}

/// `initial_address`, start time, interface, `$USER`, host name: the per-run part of the
/// client info of every query packet.
fn client_info(addr: &str, user: &str, host: &str) -> Vec<u8> {
    let mut v = lp(addr);
    v.extend_from_slice(&[0; 8]);
    v.push(1);
    v.extend(lp(user));
    v.extend(lp(host));
    v
}

fn replace_all(hay: &[u8], from: &[u8], to: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    let mut n = 0;
    while i < hay.len() {
        if hay[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
            n += 1;
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    (out, n)
}

fn env_file(name: &str) -> (String, String, String) {
    let text = fs::read_to_string(fixtures().join("transcripts").join(format!("{name}.env")))
        .expect("env");
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .unwrap_or("")
            .to_string()
    };
    (get("addr"), get("user"), get("hostname"))
}

fn run(name: &str, user: &str, db: &str, stem: &str, queries: usize) {
    let t = fixtures().join("transcripts");
    let server = fs::read(t.join(format!("{name}.server"))).expect("server bytes");
    let go_client = fs::read(t.join(format!("{name}.client"))).expect("client bytes");
    let (port, rx) = serve(server);
    let url = format!("clickhouse://{user}@127.0.0.1:{port}/{db}");
    let result = analyze(&url);
    let (_, bad) = compare(stem, result, &[]);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    let got = rx.recv().expect("replay");
    let want = if queries == 0 {
        go_client
    } else {
        let (addr, go_user, go_host) = env_file(name);
        let rs_user = std::env::var("USER").unwrap_or_default();
        let rs_host = fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|s| s.trim_end_matches('\n').to_string())
            .unwrap_or_default();
        let (w, n) = replace_all(
            &go_client,
            &client_info(&addr, &go_user, &go_host),
            &client_info(&got.peer, &rs_user, &rs_host),
        );
        assert_eq!(n, queries, "client info occurrences in the Go transcript");
        w
    };
    assert!(
        got.client == want,
        "{name}: the port sent other bytes than clickhouse-go ({} vs {} bytes)",
        got.client.len(),
        want.len()
    );
}

#[test]
fn testdb_replay_matches_go() {
    // version(), tables, columns, indices, functions
    run("testdb", "default", "testdb", "00_testdb.0", 5);
}

#[test]
fn unicode_identifiers_replay_matches_go() {
    run("tblsch_ident", "default", "tblsch_ident", "03_idents.0", 5);
}

#[test]
fn authentication_error_replay_matches_go() {
    // The exception comes in answer to the hello; nothing else is sent.
    run("bad_user", "bad", "testdb", "15_errors.0", 0);
}
