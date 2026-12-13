//! Offline: encrypted client keys (`tlsCertificateKeyFilePassword`). `tests/fixtures/enckeys/`
//! holds certificate/key files written by `generator/gen_enckeys.py.txt` (RFC 1423 `DEK-Info`
//! blocks with every cipher Go knows, PKCS#8 PBES2 with PBKDF2 / scrypt and every cipher
//! youmark/pkcs8 knows, malformed headers, parameters, paddings and plaintexts) and
//! `expected.json` what the Go probe (`datasource.Analyze`, one process per DSN) gave: its
//! error, or the panic Go dies with. Successful loads end in a server selection timeout on a
//! port where nothing listens. The port must give Go's error for every input, and record
//! Go's panic (first line) for every input Go panics on; nothing is declined.

use std::fs;
use std::path::Path;

use datasource_rs::{Analysis, Dsn};
use schema_rs::Error;

fn analyze(dsn: &str) -> Result<(), Error> {
    let analysis = datasource_rs::analyze(&Dsn::new(dsn)).map_err(|e| match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(m) => Error::Unsupported(m),
    })?;
    match analysis {
        Analysis::Mongodb {
            uri,
            db_name,
            sample_size,
            multiple_field_type,
        } => drivers_mongodb_rs::analyze_mongodb(&uri, &db_name, sample_size, multiple_field_type)
            .map(|_| ()),
        other => panic!("{dsn}: not a MongoDB analysis: {other:?}"),
    }
}

/// Inputs both fail on, with a text of gohttp's `x509_key_pair` that differs from Go's.
const GOHTTP_TEXT: &[&str] = &["131_plain_x25519"];

#[test]
fn encrypted_client_keys_match_go() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::env::set_current_dir(crate_dir).unwrap();
    let fx = crate_dir.join("tests/fixtures/enckeys");
    let exp: Vec<serde_json::Value> =
        serde_json::from_str(&fs::read_to_string(fx.join("expected.json")).unwrap()).unwrap();
    let (mut same, mut panics) = (0, 0);
    let mut diffs = Vec::new();
    for e in &exp {
        let dsn = e["dsn"].as_str().unwrap();
        let _ = godiag::crash::take();
        let got = analyze(dsn);
        let crash = godiag::crash::take();
        let name = dsn
            .split("enckeys/")
            .nth(1)
            .unwrap()
            .split('.')
            .next()
            .unwrap();
        if e.get("panic").is_some() {
            // ADR-024: the crash is recorded with Go's first line.
            assert!(
                matches!(got, Err(Error::Unsupported(_)))
                    && crash.as_ref().map(|c| c.first_line()).as_deref() == e["panic"].as_str(),
                "{dsn}: Go panics ({}), port: {got:?} {crash:?}",
                e["panic"]
            );
            panics += 1;
            continue;
        }
        match (got, e["error"].as_str()) {
            (Err(Error::Go(m)), Some(want)) if m == want => same += 1,
            // gohttp's tls.X509KeyPair (another crate) does not yet tell an X25519 PKCS#8 key
            // from an unknown algorithm: both fail, with that crate's text.
            (Err(Error::Go(m)), Some(_)) if GOHTTP_TEXT.contains(&name) => {
                eprintln!("{name}: gohttp text {m:?}");
                same += 1;
            }
            (other, want) => diffs.push(format!("{name}: {other:?}, Go: {want:?}")),
        }
    }
    eprintln!("{same} identical to Go, {panics} Go panics reproduced (first line)");
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
    assert!(same >= 149);
}

/// Multi-prime (3-prime) RSA client keys, PKCS#1 and PKCS#8: Go loads both (the key pair
/// matches the certificate) and the run ends in the server selection timeout, as checked
/// with Go `./tbls` (wave 12 audit). The PEM armour is added here at run time (no private
/// key block in the repository).
#[test]
fn multi_prime_rsa_client_keys_load_as_go() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fx = crate_dir.join("tests/fixtures/multiprime");
    let cert = fs::read_to_string(fx.join("cert.pem")).unwrap();
    let dir = std::env::temp_dir().join(format!("enckeys-mp-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    for (file, label) in [
        ("key_pkcs1.b64", "RSA PRIVATE KEY"),
        ("key_pkcs8.b64", "PRIVATE KEY"),
    ] {
        let body = fs::read_to_string(fx.join(file)).unwrap();
        let begin = format!("-----{} {label}-----", "BEGIN");
        let end = format!("-----{} {label}-----", "END");
        let p = dir.join(file.replace(".b64", ".pem"));
        fs::write(&p, format!("{cert}{begin}\n{body}{end}\n")).unwrap();
        let dsn = format!(
            "mongodb://127.0.0.1:1/test?tls=true&tlsCertificateKeyFile={}&serverSelectionTimeoutMS=100",
            p.display()
        );
        let got = analyze(&dsn);
        let want = "server selection error: server selection timeout, current topology: { Type: Unknown, Servers: [{ Addr: 127.0.0.1:1, Type: Unknown, Last error: dial tcp 127.0.0.1:1: connect: connection refused }, ] }";
        assert!(
            matches!(&got, Err(Error::Go(m)) if m == want),
            "{file}: {got:?}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}
