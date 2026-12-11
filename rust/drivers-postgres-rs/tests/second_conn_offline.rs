//! database/sql's second pooled connection (opened at the first per-table query) runs the
//! per-table queries, as in Go. With several hosts it can land elsewhere (here: the first host
//! admits one connection, so lib/pq moves on to the second): the per-table queries go to that
//! server, as Go sends them (Go's answer for real servers is in
//! `tests/probes/adv2_result.txt`, `svc-*-m-*`). Runs always.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};

use drivers_postgres_rs::{Error, Postgres};
use schema_rs::Schema;

#[path = "fake_redshift/server.rs"]
#[allow(dead_code)]
mod server;

fn pipe(mut from: TcpStream, mut to: TcpStream) {
    let mut buf = [0u8; 8192];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// A port that forwards its first connection to `target` and closes every later one at once.
fn one_connection_proxy(target: u16) -> u16 {
    let l = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = l.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let mut first = true;
        for c in l.incoming().flatten() {
            if !first {
                drop(c);
                continue;
            }
            first = false;
            let up = TcpStream::connect(("127.0.0.1", target)).expect("connect");
            let (c2, up2) = (
                c.try_clone().expect("clone"),
                up.try_clone().expect("clone"),
            );
            std::thread::spawn(move || pipe(c, up));
            std::thread::spawn(move || pipe(up2, c2));
        }
    });
    port
}

fn analyze(dsn: &str) -> Result<Schema, Error> {
    let mut p = Postgres::open(dsn)?;
    p.enable_rs_mode();
    let mut s = Schema::new();
    s.name = "dev".into();
    p.analyze(&mut s)?;
    Ok(s)
}

#[test]
fn second_connection_on_another_host_answers() {
    let a = server::start(0).expect("start fake server");
    let b = server::start(0).expect("start fake server");
    let dsn = |p1: u16, p2: u16| {
        format!("host=127.0.0.1,127.0.0.1 port={p1},{p2} user=awsuser dbname=dev sslmode=disable")
    };
    // Both connections on the first host.
    let same = analyze(&dsn(a, b)).expect("same host");
    // The first host admits one connection: the second one reaches host #1, which answers
    // the per-table queries (the same catalog here).
    let proxy = one_connection_proxy(a);
    let other = analyze(&dsn(proxy, b)).expect("other host");
    assert_eq!(same.to_json_output(false), other.to_json_output(false));
}
