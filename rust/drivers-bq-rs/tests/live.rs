//! Live check against the real BigQuery API (needs network and credentials; skipped unless
//! `BQ_LIVE_DSN` is set, e.g. `bq://bigquery-public-data/crypto_zcash?creds=/path/key.json`).
//! With `BQ_LIVE_GO_TBLS=/path/to/tbls` (the Go reference build) the Rust schema JSON must
//! equal `tbls out -t json <dsn>` byte for byte.
//!
//! ```sh
//! BQ_LIVE_DSN='bq://bigquery-public-data/crypto_zcash' GOOGLE_APPLICATION_CREDENTIALS=... \
//!   BQ_LIVE_GO_TBLS=/home/user/tbls/tbls cargo test --test live -- --nocapture
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[test]
fn live_bigquery() {
    let Ok(dsn) = std::env::var("BQ_LIVE_DSN") else {
        eprintln!("BQ_LIVE_DSN not set: skipped");
        return;
    };
    let analysis = datasource_rs::analyze(&datasource_rs::Dsn::new(dsn.clone()))
        .unwrap_or_else(|e| panic!("datasource: {e:?}"));
    let datasource_rs::Analysis::Bigquery {
        project_id,
        dataset_id,
        schema_name,
        env,
    } = analysis
    else {
        panic!("BQ_LIVE_DSN is not a bq:// DSN");
    };
    let got = match drivers_bq_rs::analyze_bigquery(&project_id, &dataset_id, &schema_name, &env) {
        Ok(s) => {
            let mut c = config_rs::Config::new().unwrap();
            c.load("", &[config_rs::ConfigOption::DsnUrl(dsn.clone())])
                .unwrap();
            let mut s = s;
            c.modify_schema(&mut s).unwrap();
            String::from_utf8(s.to_json_output(false)).unwrap()
        }
        Err(drivers_bq_rs::Error::Go(m)) => format!("{m}\n"),
        Err(drivers_bq_rs::Error::Unsupported(u)) => panic!("declined: {u}"),
    };
    eprintln!("{got}");
    if let Ok(go) = std::env::var("BQ_LIVE_GO_TBLS") {
        let out = std::process::Command::new(go)
            .args(["out", "-t", "json", &dsn])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), got);
    }
}
