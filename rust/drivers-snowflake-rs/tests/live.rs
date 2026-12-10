//! Live check against a real Snowflake account (skipped unless `TBLS_SNOWFLAKE_DSN` is set):
//!
//! ```sh
//! TBLS_SNOWFLAKE_DSN='snowflake://user:pass@myorg-myaccount/DB/SCHEMA' \
//! TBLS_SNOWFLAKE_GO_JSON=/path/to/go.json  # optional: `tbls out -t json` of the Go original
//! cargo test --test live -- --nocapture
//! ```
//!
//! Prints the analysis (`output/json` form) and, with `TBLS_SNOWFLAKE_GO_JSON`, requires it
//! to equal the Go original's output byte for byte.

#[test]
fn live_snowflake() {
    let Ok(dsn) = std::env::var("TBLS_SNOWFLAKE_DSN") else {
        eprintln!("TBLS_SNOWFLAKE_DSN not set: skipped");
        return;
    };
    let t = match datasource_rs::analyze(&datasource_rs::Dsn::new(dsn)) {
        Ok(datasource_rs::Analysis::Sql(t)) => t,
        other => panic!("not a Snowflake DSN: {other:?}"),
    };
    let s = match drivers_snowflake_rs::analyze_target(&t) {
        Ok(s) => s,
        Err(e) => panic!("analysis failed: {e}"),
    };
    let json = s.to_json_output(false);
    print!("{}", String::from_utf8_lossy(&json));
    if let Ok(p) = std::env::var("TBLS_SNOWFLAKE_GO_JSON") {
        let want = std::fs::read(&p).unwrap();
        assert!(want == json, "differs from {p}");
    }
}
