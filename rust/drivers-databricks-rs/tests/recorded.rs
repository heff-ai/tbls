//! Real Databricks SQL warehouse responses (the recordings shipped in databricks-sql-go's
//! `internal/rows/**/testdata`, converted back to Thrift) served by the mock: the Go driver
//! (`database/sql` + databricks-sql-go v1.19.0, scanning every cell into `sql.NullString`)
//! and this port must agree on every cell the port reproduces; cells holding values whose
//! Go string conversion is not ported (floats, decimals, dates, timestamps) must come back
//! `Unsupported`, never different.

mod mock;

#[path = "mock/testenv.rs"]
mod testenv;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use drivers_databricks_rs::{Error, sqldb, sqlgo};
use serde_json::Value as J;
use sha2::Digest;

const DSN: &str = "token:dapi123@dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc";

fn run(dir: &Path) -> Result<(), String> {
    let name = dir.file_name().unwrap().to_string_lossy().to_string();
    let scenario: J =
        serde_json::from_slice(&std::fs::read(dir.join("scenario.json")).unwrap()).unwrap();
    let exp: J =
        serde_json::from_slice(&std::fs::read(dir.join("expected.json")).unwrap()).unwrap();
    let m = mock::Mock::start(scenario, 0);
    let env = Arc::new(testenv::TestEnv::new(&m.addr, BTreeMap::new()));
    let cfg = sqlgo::parse_dsn(DSN).unwrap();
    let mut db =
        sqldb::Db::new(sqlgo::Connector::new(cfg, env, sqlgo::TelemetryPolicy::Skip).unwrap());
    let mut rows_out: Vec<J> = Vec::new();
    let mut unsupported = 0u64;
    let err: Option<String> = match db.query("SELECT * FROM t", &[]) {
        Err(e) => Some(e.to_string()),
        Ok(mut r) => {
            while r.next(&mut db).map_err(|e| format!("{name}: {e}"))? {
                let mut row = Vec::new();
                for i in 0..r.column_names().len() {
                    row.push(match r.scan_null_string(i) {
                        Ok(Some(s)) => J::String(s),
                        Ok(None) => J::Null,
                        Err(Error::Unsupported(_)) => {
                            unsupported += 1;
                            J::String("<UNSUPPORTED>".into())
                        }
                        Err(e) => return Err(format!("{name}: scan: {e}")),
                    });
                }
                rows_out.push(J::Array(row));
            }
            r.err().map(|e| e.to_string())
        }
    };
    db.close().map_err(|e| format!("{name}: close {e}"))?;
    if J::from(err.clone()) != exp["error"] {
        return Err(format!("{name}: error {err:?} vs Go {}", exp["error"]));
    }
    if rows_out.len() as u64 != exp["go_rows"].as_u64().unwrap() {
        return Err(format!(
            "{name}: {} rows vs Go {}",
            rows_out.len(),
            exp["go_rows"]
        ));
    }
    if std::env::var("DBX_DUMP").is_ok() {
        eprintln!("{name}: {}", J::Array(rows_out.clone()));
    }
    if unsupported != exp["unsupported_cells"].as_u64().unwrap() {
        return Err(format!(
            "{name}: {unsupported} unsupported cells, expected {}",
            exp["unsupported_cells"]
        ));
    }
    if let Some(want) = exp.get("rows") {
        if J::Array(rows_out.clone()) != *want {
            return Err(format!("{name}: rows differ"));
        }
    } else {
        let text = serde_json::to_string(&J::Array(rows_out.clone())).unwrap();
        let h = sha2::Sha256::digest(text.as_bytes());
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        if hex != exp["rows_sha256"].as_str().unwrap() {
            return Err(format!("{name}: rows hash differs"));
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    let got: Vec<J> = m.log().iter().map(mock::Logged::to_json).collect();
    if J::Array(got) != exp["requests"] {
        return Err(format!("{name}: requests differ"));
    }
    Ok(())
}

#[test]
fn recorded_server_results() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/recorded");
    let mut dirs: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    dirs.sort();
    assert!(dirs.len() >= 12);
    let errs: Vec<String> = dirs.iter().filter_map(|d| run(d).err()).collect();
    assert!(errs.is_empty(), "{}", errs.join("\n"));
}
