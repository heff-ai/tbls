//! Differential proof of `time.Local` handling (`TZ`, `/etc/localtime`, zoneinfo files,
//! POSIX footer rules) used in x509 expiry texts, against Go built with `-tags timetzdata`
//! (as tbls): `fixtures/tz_table.json`, recorded by `probes/gohttp/cmd/tz`.
//!
//! Each TZ value runs in a child process (this test binary, `tz_child`), since the
//! environment cannot be changed safely in-process. The recording depends on this machine's
//! zoneinfo files (tzdata) and `/etc/localtime` (UTC here), like Go's own behavior.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use gohttp::Error;
use gohttp::gotime::format_local_rfc3339;

#[test]
fn tz_child() {
    let Ok(list) = std::env::var("GOHTTP_TZ_CHILD") else {
        return;
    };
    for s in list.split(',') {
        let r = match format_local_rfc3339(s.parse().unwrap()) {
            Ok(t) => t,
            Err(Error::Unsupported(_)) => "DECLINED".into(),
            Err(Error::Go(e)) => format!("ERR {e}"),
        };
        println!("TZOUT {r}");
    }
}

#[test]
fn tz_matches_go() {
    // Recorded against Go on the development machine (its resolver, CA files, zoneinfo):
    // skipped where `TBLS_RUST_CI` is set (the GitHub workflow `rust-port.yml`).
    if std::env::var_os("TBLS_RUST_CI").is_some() {
        eprintln!("skipped: machine-recorded differential (TBLS_RUST_CI)");
        return;
    }
    let dir = env!("CARGO_MANIFEST_DIR");
    let table: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{dir}/tests/fixtures/tz_table.json")).unwrap(),
    )
    .unwrap();
    let exe = std::env::current_exe().unwrap();
    let (mut same, mut declined, mut diffs) = (0, 0, Vec::new());
    for c in table.as_array().unwrap() {
        let inst: Vec<String> = c["instants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_i64().unwrap().to_string())
            .collect();
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(["--exact", "tz_child", "--nocapture", "--test-threads=1"])
            .env("GOHTTP_TZ_CHILD", inst.join(","));
        match c["tz"].as_str() {
            Some(tz) => cmd.env("TZ", tz),
            None => cmd.env_remove("TZ"),
        };
        let out = String::from_utf8(cmd.output().unwrap().stdout).unwrap();
        let got: Vec<&str> = out
            .lines()
            .filter_map(|l| l.find("TZOUT ").map(|i| &l[i + 6..]))
            .collect();
        assert_eq!(got.len(), inst.len(), "{out}");
        for (g, w) in got.iter().zip(c["want"].as_array().unwrap()) {
            if *g == "DECLINED" {
                declined += 1;
            } else if *g == w.as_str().unwrap() {
                same += 1;
            } else {
                diffs.push(format!("TZ={:?}: go={w} rust={g}", c["tz"]));
            }
        }
    }
    eprintln!(
        "tz table: {same} identical, {declined} declined, {} different",
        diffs.len()
    );
    for d in &diffs {
        eprintln!("{d}");
    }
    assert!(diffs.is_empty());
}
