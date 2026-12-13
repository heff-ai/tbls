//! ADR-031 against Go 1.27.3 (`tests/probes/tlsfallback.go.txt`): the rustls-then-tlskit
//! fallback (point 1) and client certificates over TLS 1.0/1.1 (point 2, vendored tlskit
//! patch). Each case starts a fresh Go `crypto/tls` server and dials it once with Go's
//! `tls.DialWithDialer` and once with `gohttp::tls::dial` for the same configuration: the
//! answers (the server's view of version, suite and client certificate, or the error) must be
//! identical, and the server must see exactly one connection from Rust except where the
//! fallback applies (two: rustls, then tlskit).
//!
//! Live: set `GOHTTP_TLS_PROBE` (the built probe) and `GOHTTP_TLS_CERTS` (its `gencerts`
//! output); skipped otherwise.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

use gohttp::tls;

struct Server {
    child: Child,
    out: BufReader<ChildStdout>,
    addr: String,
}

impl Server {
    fn start(bin: &str, dir: &str, args: &[&str]) -> Server {
        let mut child = Command::new(bin)
            .args(["server", "-dir", dir])
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        let addr = line.trim().strip_prefix("LISTEN ").unwrap().to_string();
        Server { child, out, addr }
    }

    /// Stops the server; the number of connections it accepted.
    fn accepts(mut self) -> usize {
        std::thread::sleep(Duration::from_millis(150));
        let _ = self.child.kill();
        let _ = self.child.wait();
        let mut rest = String::new();
        let _ = self.out.read_to_string(&mut rest);
        rest.lines().filter(|l| *l == "ACCEPT").count()
    }
}

#[derive(Clone, Copy, Default)]
struct Client<'a> {
    name: Option<&'a str>,
    insecure: bool,
    min: Option<&'a str>,
    max: Option<&'a str>,
    cert: Option<&'a str>,
    getcert: bool,
}

fn version(s: Option<&str>) -> u16 {
    match s {
        Some("1.0") => tls::VERSION_TLS10,
        Some("1.1") => tls::VERSION_TLS11,
        Some("1.2") => tls::VERSION_TLS12,
        Some("1.3") => tls::VERSION_TLS13,
        _ => 0,
    }
}

fn go_client(bin: &str, dir: &str, addr: &str, c: Client) -> String {
    let mut cmd = Command::new(bin);
    cmd.args(["client", "-dir", dir, "-addr", addr]);
    cmd.args(["-name", c.name.unwrap_or("localhost")]);
    if c.insecure {
        cmd.arg("-insecure");
    }
    if let Some(v) = c.min {
        cmd.args(["-min", v]);
    }
    if let Some(v) = c.max {
        cmd.args(["-max", v]);
    }
    if let Some(n) = c.cert {
        cmd.args(["-cert", n]);
    }
    if c.getcert {
        cmd.arg("-getcert");
    }
    let out = cmd.output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim_end().to_string()
}

fn rust_client(dir: &str, addr: &str, c: Client) -> String {
    let mut pool = gohttp::x509::CertPool::new();
    pool.append_certs_from_pem(&std::fs::read(format!("{dir}/ca.pem")).unwrap());
    let mut cfg = tls::Config {
        server_name: c.name.unwrap_or("localhost").to_string(),
        insecure_skip_verify: c.insecure,
        root_cas: Some(pool),
        min_version: version(c.min),
        max_version: version(c.max),
        get_client_certificate: c.getcert,
        ..tls::Config::default()
    };
    if let Some(n) = c.cert {
        match tls::load_x509_key_pair(&format!("{dir}/{n}.pem"), &format!("{dir}/{n}.key")) {
            Ok(k) => cfg.certificates.push(k),
            Err(e) => return format!("ERR {e}"),
        }
    }
    match tls::dial("tcp", addr, &cfg, Some(Duration::from_secs(5))) {
        Ok(mut conn) => {
            let mut line = String::new();
            match BufReader::new(&mut conn).read_line(&mut line) {
                Ok(_) => line.trim_end().to_string(),
                Err(e) => format!("ERR {e}"),
            }
        }
        Err(e) => format!("ERR {e}"),
    }
}

/// Times in x509 validity errors differ between two runs.
fn normalize(s: &str) -> String {
    match s.find("current time ") {
        Some(i) => {
            let rest = &s[i + 13..];
            let end = rest.find(' ').unwrap_or(rest.len());
            format!("{}current time T{}", &s[..i], &rest[end..])
        }
        None => s.to_string(),
    }
}

const CBC_RSA: &str = "c013,c014";
const CBC_ECDSA: &str = "c009,c00a";

#[test]
fn fallback_and_legacy_client_certificates_as_go() {
    let (Ok(bin), Ok(dir)) = (
        std::env::var("GOHTTP_TLS_PROBE"),
        std::env::var("GOHTTP_TLS_CERTS"),
    ) else {
        eprintln!("GOHTTP_TLS_PROBE / GOHTTP_TLS_CERTS unset: skipped");
        return;
    };
    // (name, server args, rustls refuses the server's suites: Rust's second connection)
    let servers: &[(&str, &[&str], bool)] = &[
        (
            "tls12-cbc-rsa",
            &["-cert", "server-rsa", "-max", "1.2", "-suites", CBC_RSA],
            true,
        ),
        (
            "tls12-cbc-ecdsa",
            &["-cert", "server-ecdsa", "-max", "1.2", "-suites", CBC_ECDSA],
            true,
        ),
        (
            "tls12-cbc-mtls",
            &[
                "-cert",
                "server-rsa",
                "-max",
                "1.2",
                "-suites",
                CBC_RSA,
                "-clientauth",
                "verify",
            ],
            true,
        ),
        (
            "tls12-cbc-expired",
            &["-cert", "server-expired", "-max", "1.2", "-suites", CBC_RSA],
            true,
        ),
        ("tls12-aead-expired", &["-cert", "server-expired"], false),
        (
            "tls12-aead-otherhost",
            &["-cert", "server-otherhost", "-max", "1.2"],
            false,
        ),
        (
            "tls13-mtls-verify",
            &["-cert", "server-ecdsa", "-clientauth", "verify"],
            false,
        ),
        (
            "tls12-aead-mtls-any",
            &["-cert", "server-rsa", "-max", "1.2", "-clientauth", "any"],
            false,
        ),
        (
            "tls12-rsa-kx-only",
            &["-cert", "server-rsa", "-max", "1.2", "-suites", "002f"],
            true,
        ),
        (
            "tls10-only",
            &["-cert", "server-rsa", "-min", "1.0", "-max", "1.0"],
            true,
        ),
        (
            "tls10-mtls",
            &[
                "-cert",
                "server-rsa",
                "-min",
                "1.0",
                "-max",
                "1.0",
                "-clientauth",
                "verify",
            ],
            true,
        ),
        (
            "tls11-mtls-ecdsa",
            &[
                "-cert",
                "server-ecdsa",
                "-min",
                "1.1",
                "-max",
                "1.1",
                "-clientauth",
                "verify",
            ],
            true,
        ),
        (
            "tls10-mtls-any",
            &[
                "-cert",
                "server-ecdsa",
                "-min",
                "1.0",
                "-max",
                "1.0",
                "-clientauth",
                "any",
            ],
            true,
        ),
    ];
    let legacy = Some("1.0");
    let clients: &[(&str, Client)] = &[
        ("default", Client::default()),
        (
            "default-rsa-cert",
            Client {
                cert: Some("client-rsa"),
                ..Client::default()
            },
        ),
        (
            "insecure",
            Client {
                insecure: true,
                ..Client::default()
            },
        ),
        (
            "wrong-name",
            Client {
                name: Some("wrong.example"),
                ..Client::default()
            },
        ),
        (
            "min10",
            Client {
                min: legacy,
                ..Client::default()
            },
        ),
        (
            "min10-rsa-cert",
            Client {
                min: legacy,
                cert: Some("client-rsa"),
                ..Client::default()
            },
        ),
        (
            "min10-ecdsa-cert",
            Client {
                min: legacy,
                cert: Some("client-ecdsa"),
                ..Client::default()
            },
        ),
        (
            "min10-p384-cert",
            Client {
                min: legacy,
                cert: Some("client-p384"),
                ..Client::default()
            },
        ),
        (
            "min10-ed25519-cert",
            Client {
                min: legacy,
                cert: Some("client-ed25519"),
                ..Client::default()
            },
        ),
        (
            "min10-ed25519-getcert",
            Client {
                min: legacy,
                cert: Some("client-ed25519"),
                getcert: true,
                ..Client::default()
            },
        ),
        (
            "min10-rsa-getcert",
            Client {
                min: legacy,
                cert: Some("client-rsa"),
                getcert: true,
                ..Client::default()
            },
        ),
        (
            "min10-max11-ecdsa-cert",
            Client {
                min: legacy,
                max: Some("1.1"),
                cert: Some("client-ecdsa"),
                ..Client::default()
            },
        ),
        (
            "mldsa65-cert",
            Client {
                cert: Some("client-mldsa65"),
                ..Client::default()
            },
        ),
        (
            "min10-mldsa65-cert",
            Client {
                min: legacy,
                cert: Some("client-mldsa65"),
                ..Client::default()
            },
        ),
    ];
    let mut diffs = Vec::new();
    let mut n = 0;
    for (sname, sargs, cipher_mismatch) in servers {
        for (cname, c) in clients {
            n += 1;
            let s = Server::start(&bin, &dir, sargs);
            let go = go_client(&bin, &dir, &s.addr, *c);
            let go_accepts = s.accepts();
            let s = Server::start(&bin, &dir, sargs);
            let rs = rust_client(&dir, &s.addr, *c);
            let rs_accepts = s.accepts();
            if normalize(&go) != normalize(&rs) {
                diffs.push(format!("{sname} / {cname}:\n  go: {go}\n  rs: {rs}"));
            }
            // One connection, except the fallback: a configuration rustls serves (no TLS
            // 1.0/1.1) meeting a server that refuses rustls' suites.
            let fallback = *cipher_mismatch && c.min.is_none();
            let want = if fallback { 2 } else { 1 };
            if go_accepts != 1 || rs_accepts != want {
                diffs.push(format!(
                    "{sname} / {cname}: connections go {go_accepts}, rust {rs_accepts} (want {want})"
                ));
            }
            eprintln!("{sname} / {cname}: {rs}");
        }
    }
    assert!(
        diffs.is_empty(),
        "{} of {n} cases differ:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

/// The vendored tlskit's TLS 1.0/1.1 engine with secp521r1 (PATCHES.md tlskit 3): Go servers
/// limited to TLS 1.0/1.1 (and, for comparison, TLS 1.2 CBC / TLS 1.3) that accept only
/// P-521 for ECDHE. The server reports the group it used (`kx=0019`).
#[test]
fn legacy_p521_as_go() {
    let (Ok(bin), Ok(dir)) = (
        std::env::var("GOHTTP_TLS_PROBE"),
        std::env::var("GOHTTP_TLS_CERTS"),
    ) else {
        eprintln!("GOHTTP_TLS_PROBE / GOHTTP_TLS_CERTS unset: skipped");
        return;
    };
    // (name, server args, rustls cannot serve the server: Rust's second connection for
    // configurations without TLS 1.0/1.1)
    let servers: &[(&str, &[&str], bool)] = &[
        (
            "tls10-p521-rsa",
            &[
                "-cert",
                "server-rsa",
                "-min",
                "1.0",
                "-max",
                "1.0",
                "-curves",
                "p521",
            ],
            true,
        ),
        (
            "tls11-p521-rsa",
            &[
                "-cert",
                "server-rsa",
                "-min",
                "1.1",
                "-max",
                "1.1",
                "-curves",
                "p521",
            ],
            true,
        ),
        (
            "tls10-p521-ecdsa",
            &[
                "-cert",
                "server-ecdsa",
                "-min",
                "1.0",
                "-max",
                "1.0",
                "-curves",
                "p521",
            ],
            true,
        ),
        (
            "tls11-p521-p521cert",
            &[
                "-cert",
                "server-p521",
                "-min",
                "1.1",
                "-max",
                "1.1",
                "-curves",
                "p521",
            ],
            true,
        ),
        (
            "tls10-tls11-p521-mtls",
            &[
                "-cert",
                "server-rsa",
                "-min",
                "1.0",
                "-max",
                "1.1",
                "-curves",
                "p521",
                "-clientauth",
                "verify",
            ],
            true,
        ),
        (
            "tls12-cbc-p521",
            &[
                "-cert",
                "server-rsa",
                "-max",
                "1.2",
                "-suites",
                CBC_RSA,
                "-curves",
                "p521",
            ],
            true,
        ),
        (
            "tls12-aead-p521",
            &["-cert", "server-rsa", "-max", "1.2", "-curves", "p521"],
            false,
        ),
        (
            "tls13-p521",
            &["-cert", "server-ecdsa", "-curves", "p521"],
            false,
        ),
    ];
    let legacy = Some("1.0");
    let clients: &[(&str, Client)] = &[
        ("default", Client::default()),
        (
            "min10",
            Client {
                min: legacy,
                ..Client::default()
            },
        ),
        (
            "min10-max11",
            Client {
                min: legacy,
                max: Some("1.1"),
                ..Client::default()
            },
        ),
        (
            "min10-max10",
            Client {
                min: legacy,
                max: legacy,
                ..Client::default()
            },
        ),
        (
            "min10-rsa-cert",
            Client {
                min: legacy,
                cert: Some("client-rsa"),
                ..Client::default()
            },
        ),
        (
            "min10-p521-cert",
            Client {
                min: legacy,
                cert: Some("client-p521"),
                ..Client::default()
            },
        ),
        (
            "min10-wrong-name",
            Client {
                min: legacy,
                name: Some("wrong.example"),
                ..Client::default()
            },
        ),
    ];
    let mut diffs = Vec::new();
    let mut n = 0;
    for (sname, sargs, cipher_mismatch) in servers {
        for (cname, c) in clients {
            n += 1;
            let s = Server::start(&bin, &dir, sargs);
            let go = go_client(&bin, &dir, &s.addr, *c);
            let go_accepts = s.accepts();
            let s = Server::start(&bin, &dir, sargs);
            let rs = rust_client(&dir, &s.addr, *c);
            let rs_accepts = s.accepts();
            if normalize(&go) != normalize(&rs) {
                diffs.push(format!("{sname} / {cname}:\n  go: {go}\n  rs: {rs}"));
            }
            let fallback = *cipher_mismatch && c.min.is_none();
            let want = if fallback { 2 } else { 1 };
            if go_accepts != 1 || rs_accepts != want {
                diffs.push(format!(
                    "{sname} / {cname}: connections go {go_accepts}, rust {rs_accepts} (want {want})"
                ));
            }
            eprintln!("{sname} / {cname}: go {go} | rs {rs}");
        }
    }
    assert!(
        diffs.is_empty(),
        "{} of {n} cases differ:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}
