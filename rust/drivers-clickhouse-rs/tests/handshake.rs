//! Offline: exotic native handshakes from a scripted fake server, with the texts Go `./tbls`
//! printed for the same scripts (`tests/probes/fakenative.py.txt`, adversarial run of
//! 2026-12-11, `tests/probes/result_adversarial.txt`).

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use common::analyze;
use drivers_clickhouse_rs::Error;

fn uv(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn s(x: &str, out: &mut Vec<u8>) {
    uv(x.len() as u64, out);
    out.extend_from_slice(x.as_bytes());
}

fn hello(rev: u64, tz: &str) -> Vec<u8> {
    let mut b = vec![0u8];
    s("ClickHouse", &mut b);
    uv(24, &mut b);
    uv(4, &mut b);
    uv(rev, &mut b);
    if rev >= 54058 {
        s(tz, &mut b);
    }
    if rev >= 54372 {
        s("fake", &mut b);
    }
    if rev >= 54401 {
        uv(4, &mut b);
    }
    b
}

fn exc(code: i32, name: &str, msg: &str, nested: Option<Vec<u8>>) -> Vec<u8> {
    let mut b = code.to_le_bytes().to_vec();
    s(name, &mut b);
    s(msg, &mut b);
    s("stack", &mut b);
    match nested {
        Some(n) => {
            b.push(1);
            b.extend(n);
        }
        None => b.push(0),
    }
    b
}

fn packet(kind: u8, body: Vec<u8>) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend(body);
    b
}

/// Read what the client sent so far (until it pauses).
fn drain(c: &mut TcpStream) {
    let mut buf = [0u8; 65536];
    let _ = c.set_read_timeout(Some(Duration::from_millis(150)));
    loop {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let _ = c.set_read_timeout(Some(Duration::from_millis(30)));
            }
        }
    }
}

/// Serve every connection with `script`: before each step read what the client sent, then
/// write the step; `None` closes the connection.
fn serve(script: Vec<Option<Vec<u8>>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            let script = script.clone();
            thread::spawn(move || {
                for step in script {
                    drain(&mut c);
                    match step {
                        Some(b) => {
                            if c.write_all(&b).is_err() {
                                return;
                            }
                        }
                        None => return,
                    }
                }
                drain(&mut c);
            });
        }
    });
    port
}

fn run(script: Vec<Option<Vec<u8>>>) -> (u16, Result<schema_rs::Schema, Error>) {
    let port = serve(script);
    (port, analyze(&format!("ch://default@127.0.0.1:{port}/db")))
}

fn go_err(script: Vec<Option<Vec<u8>>>) -> (u16, String) {
    match run(script) {
        (port, Err(Error::Go(t))) => (port, t),
        (_, other) => panic!("expected a Go error, got {other:?}"),
    }
}

fn boom() -> Option<Vec<u8>> {
    Some(packet(
        2,
        exc(1, "DB::Exception", "DB::Exception: boom", None),
    ))
}

const PONG: u8 = 4;

#[test]
fn server_closing_before_its_hello() {
    // Go: ch-go's reader wraps io.EOF as "read: EOF".
    let (port, t) = go_err(vec![None]);
    assert_eq!(
        t,
        format!(
            "handshake: failed to read packet from 127.0.0.1:{port} (conn_id=1, auth_db=db): read: EOF"
        )
    );
}

#[test]
fn end_of_stream_instead_of_hello_skips_the_revision_check() {
    // Go returns from the handshake without an error; the queries then run at revision
    // 54460 (fake-1: `code: 1, message: boom`).
    let (_, t) = go_err(vec![Some(vec![5]), Some(vec![PONG]), boom()]);
    assert_eq!(t, "code: 1, message: boom");
}

#[test]
fn hello_revisions_and_time_zones() {
    let (_, t) = go_err(vec![Some(hello(54000, "")), Some(vec![PONG]), boom()]);
    assert_eq!(t, "clickhouse: unsupported server revision");
    for (rev, tz) in [
        (54050, ""),
        (54428, "UTC"),
        (54441, "Asia/Tokyo"),
        (54460, ""),
        (54460, "Local"),
        (54460, "Etc/GMT+5"),
        (54460, "Fixed/UTC+05:30:00"),
    ] {
        let (_, t) = go_err(vec![Some(hello(rev, tz)), Some(vec![PONG]), boom()]);
        assert_eq!(t, "code: 1, message: boom", "{rev} {tz}");
    }
    // time.LoadLocation's errors, as Go prints them.
    for (tz, why) in [
        ("Nope/Zone", "unknown time zone Nope/Zone"),
        ("../etc", "time: invalid location name"),
        ("Fixed/UTC+05:61:00", "unknown time zone Fixed/UTC+05:61:00"),
    ] {
        let (port, t) = go_err(vec![Some(hello(54460, tz)), Some(vec![PONG]), boom()]);
        assert_eq!(
            t,
            format!(
                "handshake: failed to decode server hello from 127.0.0.1:{port} (conn_id=1): could not load time location: {why}"
            )
        );
    }
}

#[test]
fn exception_texts() {
    let nested = exc(7, "X", "inner", None);
    let mut ping = vec![3u8];
    for n in 1..=6 {
        uv(n, &mut ping);
    }
    ping.push(PONG);
    let (_, t) = go_err(vec![
        Some(hello(54460, "Asia/Tokyo")),
        Some(ping),
        Some(packet(
            2,
            exc(
                42,
                "DB::Exception",
                "  DB::Exception:  spaced \n",
                Some(nested),
            ),
        )),
    ]);
    assert_eq!(t, "code: 42, message: DB::Exception:  spaced");
    let (_, t) = go_err(vec![Some(packet(
        2,
        exc(
            516,
            "DB::Exception",
            "DB::Exception: auth: bad",
            Some(exc(1, "Y", "n2", None)),
        ),
    ))]);
    assert_eq!(t, "code: 516, message: auth: bad");
    let (_, t) = go_err(vec![
        Some(hello(54460, "UTC")),
        Some(vec![PONG]),
        Some(packet(2, exc(-5, "DB::Exception", "DB::Exception:", None))),
    ]);
    assert_eq!(t, "code: -5, message: ");
    let (_, t) = go_err(vec![Some(hello(54460, "UTC")), Some(vec![9])]);
    assert_eq!(t, "unexpected packet 9");
}

#[test]
fn debug_runs_with_its_log() {
    // stdDriver.Open logs every failed address on stdout with debug=true (the lines are
    // compared with Go's in tests/probes/w11_p8_ch.py.txt); the error is Go's.
    assert_eq!(
        analyze("ch://default@127.0.0.1:1/db?debug=true").err(),
        Some(Error::Go(
            "dial tcp 127.0.0.1:1: connect: connection refused".into()
        ))
    );
    assert!(matches!(
        analyze("ch+http://default@127.0.0.1:1/db?debug=1"),
        Err(Error::Go(_))
    ));
}
