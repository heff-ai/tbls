//! Offline differential tests against scripted servers (`tests/support/mock.rs`).
//!
//! `tests/fixtures/mock/cases.txt` lists (scenario, DSN) pairs; `expected/<n>.json` is what
//! the Go probe (`datasource.Analyze` with mongo-go-driver v1.17.10) gave against the same
//! scripted servers (`examples/mockmongo.rs`): its error (`Average RTT` values, which vary in
//! Go from run to run, replaced by `<rtt>`), `output/json`, the column extras, and every
//! request its application connections sent (normalized: session ids, nonces and cursor ids
//! replaced). The port must give the same error or output and send the same requests;
//! cases in `unsupported.txt` (empty since 2026-12-13) must be declined. MONGODB-AWS signatures are checked against
//! the final messages Go sent (`aws`: payload and server nonce).
//!
//! ADR-019: the port's handshake `client` document keeps `application`, `driver` and
//! `os.type` and leaves out mongo-go-driver's `os.architecture`, `platform` and `env`.
//! `mock::adr019_go_log` removes exactly those from the `client` documents of Go's recorded
//! requests; the port's requests are compared as sent.

#[path = "support/mock.rs"]
mod mock;

use std::fs;
use std::path::{Path, PathBuf};

use datasource_rs::{Analysis, Dsn};
use drivers_mongodb_rs::bson::{Bson, decode_document};
use schema_rs::{Error, Schema};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mock")
}

fn analyze(dsn: &str) -> Result<Schema, Error> {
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
        } => drivers_mongodb_rs::analyze_mongodb(&uri, &db_name, sample_size, multiple_field_type),
        other => panic!("{dsn}: not a MongoDB analysis: {other:?}"),
    }
}

fn extra(s: &Schema) -> String {
    let mut out = String::new();
    for (tid, t) in s.iter_tables() {
        for (_, c) in s.table_columns(tid) {
            let occ = c
                .occurrences
                .map_or_else(|| "-".to_string(), |o| o.to_string());
            let pct = c
                .percents
                .map_or_else(|| "-".to_string(), |p| format!("{:016x}", p.to_bits()));
            out.push_str(
                &serde_json::to_string(&[t.name.clone(), c.name.clone(), occ, pct]).unwrap(),
            );
            out.push('\n');
        }
    }
    out
}

#[test]
fn adr019_normalization() {
    let go = r#"QUERY {isMaster: 1, helloOk: true, compression: [], client: {application: {name: "a}b"}, driver: {name: "mongo-go-driver", version: "1.17.10"}, os: {type: "linux", architecture: "amd64"}, platform: "go1.27.3", env: {name: "aws.lambda", memory_mb: 1024, container: {runtime: "docker"}}}}"#;
    assert_eq!(
        mock::adr019_go_log(go),
        r#"QUERY {isMaster: 1, helloOk: true, compression: [], client: {application: {name: "a}b"}, driver: {name: "mongo-go-driver", version: "1.17.10"}, os: {type: "linux"}}}"#
    );
}

fn norm_rtt(e: &str) -> String {
    let mut out = String::new();
    let mut rest = e;
    while let Some(i) = rest.find("Average RTT: ") {
        out.push_str(&rest[..i + 13]);
        rest = &rest[i + 13..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        out.push_str("<rtt>");
        rest = &rest[digits..];
    }
    out.push_str(rest);
    out
}

/// Values that differ between runs in Go itself: connection ids (`addr[-N]`, a process-wide
/// counter raced by the monitors), local ports in `net.OpError` texts (`L->R`), and the
/// current time in OCSP validity texts.
fn norm_run(e: &str) -> String {
    let mut out = String::new();
    let mut rest = e;
    loop {
        let next = [("[-", ']'), ("127.0.0.1:", '-'), ("current time ", '}')]
            .iter()
            .filter_map(|(p, end)| rest.find(p).map(|i| (i, *p, *end)))
            .min_by_key(|(i, _, _)| *i);
        let Some((i, p, end)) = next else { break };
        out.push_str(&rest[..i + p.len()]);
        rest = &rest[i + p.len()..];
        let n = rest.find(end).unwrap_or(rest.len());
        let field = &rest[..n];
        // Only a local port (followed by "->") or a connection id is replaced.
        let replace = match p {
            "127.0.0.1:" => {
                rest[n..].starts_with("->") && field.bytes().all(|b| b.is_ascii_digit())
            }
            "[-" => field.bytes().all(|b| b.is_ascii_digit()),
            _ => true,
        };
        if replace {
            out.push_str("<n>");
            rest = &rest[n..];
        }
    }
    out.push_str(rest);
    out
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Requests to several OCSP responders of one certificate go out concurrently (in Go and in
/// the port): a run of consecutive `OCSP POST` lines is compared as a sorted run.
/// The CSOT `maxTimeMS` values (the remaining time of an operation) vary from run to run:
/// compared as present, each at most the case's timeoutMS.
fn norm_max_time(log: &str) -> String {
    let mut out = String::new();
    let mut rest = log;
    while let Some(i) = rest.find("maxTimeMS: NumberLong(") {
        out.push_str(&rest[..i + 22]);
        rest = &rest[i + 22..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let v: u64 = rest[..digits].parse().unwrap();
        assert!(v > 0 && v <= 10_250, "maxTimeMS {v}");
        out.push_str("<n>");
        rest = &rest[digits..];
    }
    out.push_str(rest);
    out
}

fn sort_ocsp_runs(log: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut run: Vec<&str> = Vec::new();
    for l in log.lines() {
        if l.starts_with("OCSP POST ") {
            run.push(l);
            continue;
        }
        run.sort_unstable();
        out.append(&mut run);
        out.push(l);
    }
    run.sort_unstable();
    out.append(&mut run);
    out.join("\n")
}

/// Go's MONGODB-AWS final messages: the Authorization the port computes for the same date and
/// server nonce must be Go's.
fn check_aws(dsn: &str, aws: &str) -> usize {
    if aws.trim().is_empty() {
        return 0;
    }
    let creds = dsn
        .strip_prefix("mongodb://")
        .and_then(|r| r.split_once('@'))
        .map(|(c, _)| c.split_once(':').unwrap())
        .unwrap();
    let token = dsn
        .split_once("AWS_SESSION_TOKEN:")
        .map(|(_, t)| t.split('&').next().unwrap().replace("%2B", "+"))
        .unwrap_or_default();
    let mut n = 0;
    for line in aws.lines().filter(|l| !l.is_empty()) {
        let (payload, nonce) = line.split_once(' ').unwrap();
        let d = decode_document(&hex(payload)).unwrap();
        let text = |k: &str| match d.get(k) {
            Some(Bson::String(s)) => String::from_utf8(s.clone()).unwrap(),
            _ => String::new(),
        };
        assert_eq!(text("t"), token, "{dsn}: session token");
        let got = drivers_mongodb_rs::auth::aws_authorization(
            creds.0,
            creds.1,
            &token,
            "sts.us-west-2.amazonaws.com",
            &text("d"),
            &hex(nonce),
        )
        .unwrap();
        assert_eq!(got, text("a"), "{dsn}: Authorization");
        n += 1;
    }
    n
}

#[test]
fn mock_servers_match_go() {
    let fx = fixtures();
    let cases: Vec<(String, String)> = fs::read_to_string(fx.join("cases.txt"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (s, d) = l.split_once(' ').unwrap();
            (s.to_string(), d.trim().to_string())
        })
        .collect();
    let unsupported: Vec<usize> = fs::read_to_string(fx.join("unsupported.txt"))
        .unwrap()
        .lines()
        .map(|l| l.trim().parse().unwrap())
        .collect();
    // TBLS_MONGO_MOCK_SCENARIOS=a,b: only those scenarios (e.g. when another process holds a
    // scenario's fixed ports).
    let only: Option<Vec<String>> = std::env::var("TBLS_MONGO_MOCK_SCENARIOS")
        .ok()
        .map(|v| v.split(',').map(str::to_string).collect());
    let selected = |s: &str| only.as_ref().is_none_or(|o| o.iter().any(|x| x == s));
    let (mut same, mut declined, mut aws) = (0, 0, 0);
    for scenario in mock::SCENARIOS {
        if !selected(scenario) {
            continue;
        }
        let m = mock::start(mock::scenario(scenario).unwrap());
        for (n, (scen, dsn)) in cases.iter().enumerate() {
            if scen != scenario {
                continue;
            }
            let exp: serde_json::Value = serde_json::from_str(
                &fs::read_to_string(fx.join(format!("expected/{n:02}.json"))).unwrap(),
            )
            .unwrap();
            assert_eq!(exp["dsn"].as_str(), Some(dsn.as_str()), "case {n}");
            aws += check_aws(dsn, exp["aws"].as_str().unwrap_or_default());
            m.clear();
            let t0 = std::time::Instant::now();
            let got = analyze(dsn);
            if t0.elapsed() > std::time::Duration::from_secs(5) {
                eprintln!("slow case {n} {dsn}: {:?}", t0.elapsed());
            }
            if unsupported.contains(&n) {
                assert!(
                    matches!(got, Err(Error::Unsupported(_))),
                    "case {n} {dsn}: {got:?}"
                );
                declined += 1;
                continue;
            }
            match (&got, exp["error"].as_str()) {
                (Err(Error::Go(e)), Some(want)) => {
                    assert_eq!(norm_run(&norm_rtt(e)), norm_run(want), "case {n} {dsn}")
                }
                (Ok(s), None) => {
                    let json = String::from_utf8(s.to_json_output(false)).unwrap();
                    assert_eq!(Some(json.as_str()), exp["json"].as_str(), "case {n} {dsn}");
                    assert_eq!(
                        Some(extra(s).as_str()),
                        exp["extra"].as_str(),
                        "case {n} {dsn}"
                    );
                }
                other => panic!("case {n} {dsn}: {other:?}"),
            }
            let got_log = m.log();
            for dropped in ["architecture: ", "platform: ", "env: {"] {
                assert!(
                    !got_log.contains(dropped),
                    "case {n} {dsn}: ADR-019: the port sent {dropped}"
                );
            }
            assert_eq!(
                sort_ocsp_runs(&norm_max_time(&got_log)),
                sort_ocsp_runs(&norm_max_time(&mock::adr019_go_log(
                    exp["requests"].as_str().unwrap()
                ))),
                "case {n} {dsn}: requests"
            );
            same += 1;
        }
    }
    assert_eq!(
        same + declined,
        cases.iter().filter(|(s, _)| selected(s)).count()
    );
    assert!(only.is_some() || aws >= 2, "AWS vectors checked: {aws}");
    eprintln!("{same} identical to Go, {declined} declined, {aws} AWS signatures");
}
