//! Live check against a real Databricks workspace (not run by default).
//!
//!     DATABRICKS_LIVE_URL='databricks://<host>:443/<http path>?catalog=..&schema=..&token=..' \
//!     DATABRICKS_LIVE_GO_JSON=/path/to/go-output.json \   # optional: `tbls out -t json` of the Go original
//!     cargo test --test live -- --nocapture
//!
//! Without DATABRICKS_LIVE_GO_JSON it only checks that the port answers without
//! `Unsupported` and prints the JSON.

#[test]
fn live_workspace() {
    let Ok(url) = std::env::var("DATABRICKS_LIVE_URL") else {
        eprintln!("DATABRICKS_LIVE_URL not set: skipped");
        return;
    };
    let a = datasource_rs::analyze(&datasource_rs::Dsn::new(url.as_str()))
        .map_err(drivers_databricks_rs::from_datasource)
        .expect("datasource");
    let t = drivers_databricks_rs::Target::from_analysis(&a).expect("databricks URL");
    let s = drivers_databricks_rs::analyze_databricks(&t).expect("analyze");
    let got = String::from_utf8_lossy(&s.to_json_output(false)).into_owned();
    println!("{got}");
    if let Ok(p) = std::env::var("DATABRICKS_LIVE_GO_JSON") {
        let want = std::fs::read_to_string(p).expect("go json");
        let norm = |t: &str| -> serde_json::Value {
            let mut j: serde_json::Value = serde_json::from_str(t).expect("json");
            if let Some(serde_json::Value::Array(r)) = j.get_mut("relations") {
                r.sort_by_key(|x| (x["table"].as_str().unwrap_or("").to_string(), x.to_string()));
            }
            j
        };
        assert_eq!(norm(&got), norm(&want));
    }
}
