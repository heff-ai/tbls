//! Offline: connection strings and client options. `tests/fixtures/uri/uris.txt` holds DSNs
//! whose outcome is decided before any server answers (parse, validation, `ApplyURI` file and
//! read preference errors, authenticator creation, or a server selection timeout on a port
//! where nothing listens); `expected.json` is what the Go probe (`datasource.Analyze`) gave
//! for each. The port must give the same error, except for the DSNs listed in `DECLINED`.

use std::fs;
use std::path::Path;

use datasource_rs::{Analysis, Dsn};
use schema_rs::Error;

/// Go SASLprep's a password with a zero-width space (mapped to nothing): declined.
const DECLINED: &[&str] =
    &["mongodb://u:p%E2%80%8B@127.0.0.1:1/test?serverSelectionTimeoutMS=150&readPreference=bogus"];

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

#[test]
fn connection_string_errors_match_go() {
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/uri");
    let exp: Vec<serde_json::Value> =
        serde_json::from_str(&fs::read_to_string(fx.join("expected.json")).unwrap()).unwrap();
    let uris: Vec<String> = fs::read_to_string(fx.join("uris.txt"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect();
    assert_eq!(uris.len(), exp.len());
    let (mut same, mut declined) = (0, 0);
    for (u, e) in uris.iter().zip(&exp) {
        assert_eq!(e["dsn"].as_str(), Some(u.as_str()));
        let got = analyze(u);
        if DECLINED.contains(&u.as_str()) {
            assert!(matches!(got, Err(Error::Unsupported(_))), "{u}: {got:?}");
            declined += 1;
            continue;
        }
        match (got, e["error"].as_str()) {
            (Err(Error::Go(m)), Some(want)) => assert_eq!(m, want, "{u}"),
            (Ok(()), None) => {}
            (other, want) => panic!("{u}: {other:?}, Go: {want:?}"),
        }
        same += 1;
    }
    eprintln!("{same} identical to Go, {declined} declined");
}
