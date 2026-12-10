//! Live comparison with Go on real servers: a TLS-only mongod and a three-member replica set
//! (`tests/fixtures/live/setup.sh` starts them). Gated by `TBLS_LIVE_TOPOLOGY=1`.
//! `tests/fixtures/live/expected.json` is what the Go probe (`datasource.Analyze`) gave for
//! each DSN of `dsns.txt` (`Average RTT` values replaced by `<rtt>`).

use std::fs;
use std::path::Path;

use datasource_rs::{Analysis, Dsn};
use schema_rs::{Error, Schema};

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

#[test]
fn live_tls_and_replica_set_match_go() {
    if std::env::var("TBLS_LIVE_TOPOLOGY").as_deref() != Ok("1") {
        return;
    }
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/live");
    let exp: Vec<serde_json::Value> =
        serde_json::from_str(&fs::read_to_string(fx.join("expected.json")).unwrap()).unwrap();
    let mut same = 0;
    for e in &exp {
        let dsn = e["dsn"].as_str().unwrap();
        match (analyze(dsn), e["error"].as_str()) {
            (Err(Error::Go(m)), Some(want)) => assert_eq!(norm_rtt(&m), want, "{dsn}"),
            (Ok(s), None) => {
                let json = String::from_utf8(s.to_json_output(false)).unwrap();
                assert_eq!(Some(json.as_str()), e["json"].as_str(), "{dsn}");
            }
            other => panic!("{dsn}: {other:?}"),
        }
        same += 1;
    }
    eprintln!("{same} live DSNs identical to Go");
}
