//! TLS setup errors that come before or without a real TLS server (lib/pq `ssl.go` reads
//! the certificate files after dialing, before the SSLRequest). The handshakes themselves
//! are proved against Go on live TLS servers (see the README). Runs always (a local
//! listener stands in for the server).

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

fn env() -> Env {
    Env {
        vars: vec![("HOME".into(), "/nonexistent-home".into())],
    }
}

#[test]
fn certificate_files_are_read_first() {
    let port = ssl_server();
    let dsn = format!(
        "host=127.0.0.1 port={port} user=u sslmode=verify-full sslrootcert=/nonexistent/x.pem"
    );
    assert_eq!(
        Conn::open_with_env(&dsn, &env()).unwrap_err(),
        Error::Go("open /nonexistent/x.pem: no such file or directory".into())
    );
    let dsn = format!(
        "host=127.0.0.1 port={port} user=u sslmode=require sslcert=/dev/null sslkey=/nonexistent/k"
    );
    assert_eq!(
        Conn::open_with_env(&dsn, &env()).unwrap_err(),
        Error::Go("stat /nonexistent/k: no such file or directory".into())
    );
}

#[test]
fn a_server_that_closes_fails() {
    let port = ssl_server();
    for mode in ["sslmode=require", "sslmode=verify-full"] {
        let dsn = format!("host=127.0.0.1 port={port} user=u password=p dbname=d {mode}");
        assert!(Conn::open_with_env(&dsn, &env()).is_err(), "{mode}");
    }
}
