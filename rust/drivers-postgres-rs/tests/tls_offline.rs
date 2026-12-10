//! TLS is not ported: a server that accepts the SSLRequest makes the connection
//! `Unsupported` (the caller falls back to Go), for every sslmode that asks for SSL;
//! `sslmode=disable` never sends the request. Runs always (a local listener stands in for the
//! server).

use std::io::{Read, Write};
use std::net::TcpListener;

use drivers_postgres_rs::pq::config::Env;
use drivers_postgres_rs::{Conn, Error};

/// A listener that answers one SSLRequest with `S` and then closes.
fn ssl_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let mut req = [0u8; 8];
            if c.read_exact(&mut req).is_ok() && req[4..] == 80_877_103i32.to_be_bytes() {
                let _ = c.write_all(b"S");
            }
        }
    });
    port
}

#[test]
fn tls_is_unsupported() {
    let port = ssl_server();
    let env = Env {
        vars: vec![("HOME".into(), "/nonexistent-home".into())],
    };
    for mode in [
        "",
        "sslmode=require",
        "sslmode=prefer",
        "sslmode=verify-full",
    ] {
        let dsn = format!("host=127.0.0.1 port={port} user=u password=p dbname=d {mode}");
        match Conn::open_with_env(&dsn, &env) {
            Err(Error::Unsupported(r)) => assert!(r.contains("TLS"), "{mode}: {r}"),
            other => panic!("{mode}: expected Unsupported, got {other:?}"),
        }
    }
    // Certificate settings need TLS too (lib/pq reads the files before it dials).
    let dsn = format!("host=127.0.0.1 port={port} user=u sslmode=require sslrootcert=/x.pem");
    assert!(matches!(
        Conn::open_with_env(&dsn, &env),
        Err(Error::Unsupported(_))
    ));
}
