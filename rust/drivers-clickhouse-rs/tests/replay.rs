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
/// A minimal reader of the server's side of a transcript (revision 54460, no compression),
/// to answer each request with its own response: clickhouse-go's health check (a
/// non-blocking read before the ping and each query) fails when a server has sent more.
struct Scan<'a> {
    b: &'a [u8],
    p: usize,
}

impl Scan<'_> {
    fn byte(&mut self) -> u8 {
        self.p += 1;
        self.b[self.p - 1]
    }
    fn uv(&mut self) -> u64 {
        let (mut x, mut s) = (0u64, 0);
        loop {
            let b = self.byte();
            x |= u64::from(b & 0x7f) << s;
            if b < 0x80 {
                return x;
            }
            s += 7;
        }
    }
    fn skip(&mut self, n: usize) {
        self.p += n;
    }
    fn str(&mut self) -> String {
        let n = self.uv() as usize;
        self.p += n;
        String::from_utf8_lossy(&self.b[self.p - n..self.p]).into_owned()
    }
    fn values(&mut self, ty: &str, rows: usize) {
        match ty {
            "String" => (0..rows).for_each(|_| {
                self.str();
            }),
            "UUID" => self.skip(16 * rows),
            "UInt8" | "Bool" | "Int8" => self.skip(rows),
            "UInt16" | "Int16" => self.skip(2 * rows),
            "UInt32" | "Int32" | "DateTime" => self.skip(4 * rows),
            "UInt64" | "Int64" => self.skip(8 * rows),
            t if t.starts_with("Enum8") => self.skip(rows),
            t if t.starts_with("Array(") => {
                let mut last = 0u64;
                for _ in 0..rows {
                    last = u64::from_le_bytes(self.b[self.p..self.p + 8].try_into().expect("8"));
                    self.p += 8;
                }
                self.values(&t[6..t.len() - 1], last as usize);
            }
            t => panic!("transcript column type {t}"),
        }
    }
    fn block(&mut self) {
        self.str(); // name
        self.uv();
        self.byte();
        self.uv();
        self.skip(4);
        self.uv();
        let cols = self.uv();
        let rows = self.uv() as usize;
        for _ in 0..cols {
            self.str();
            let ty = self.str();
            self.byte(); // custom serialization
            if rows > 0 {
                self.values(&ty, rows);
            }
        }
    }
    /// The end of the response that starts here (a hello, a pong, an exception, or the
    /// packets up to the end of stream).
    fn response(&mut self) -> usize {
        loop {
            match self.byte() {
                0 => {
                    self.str();
                    self.uv();
                    self.uv();
                    self.uv();
                    self.str();
                    self.str();
                    self.uv();
                    return self.p;
                }
                1 | 7 | 8 | 10 | 14 => self.block(),
                2 => {
                    loop {
                        self.skip(4);
                        self.str();
                        self.str();
                        self.str();
                        if self.byte() == 0 {
                            break;
                        }
                    }
                    return self.p;
                }
                3 => (0..6).for_each(|_| {
                    self.uv();
                }),
                4 | 5 => return self.p,
                6 => {
                    self.uv();
                    self.uv();
                    self.uv();
                    self.byte();
                    self.uv();
                    self.byte();
                }
                p => panic!("transcript packet {p}"),
            }
        }
    }
}

fn serve(server_bytes: Vec<u8>) -> (u16, mpsc::Receiver<Replay>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut s, peer) = l.accept().expect("accept");
        let mut client = Vec::new();
        let mut sc = Scan {
            b: &server_bytes,
            p: 0,
        };
        let mut buf = [0u8; 65536];
        // Each read of a request (hello, addendum + ping, each query) gets the next
        // response; the addendum and the ping arrive in one or two reads.
        while sc.p < server_bytes.len() {
            let n = s.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            client.extend_from_slice(&buf[..n]);
            // The addendum (a lone empty string) has no response.
            if n == 1 && buf[0] == 0 {
                continue;
            }
            let start = sc.p;
            let end = sc.response();
            s.write_all(&server_bytes[start..end]).expect("write");
        }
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
