//! ADR-019 (no incidental telemetry): against scenarios whose login enables
//! `CLIENT_TELEMETRY_ENABLED` (and whose SQL errors would add `client_sql_exception` events in
//! Go), the port sends no request to `/telemetry/send`, and every login request says
//! `"PLATFORM":["disabled"]` (no cloud platform detection), as Go with
//! `SNOWFLAKE_DISABLE_PLATFORM_DETECTION=true`. ADR-019 (client identification): the login's
//! `CLIENT_ENVIRONMENT` carries none of the dropped descriptive fields, `OS_VERSION` and
//! `APPLICATION_PATH` are `unknown`, while `CLIENT_APP_ID` / `CLIENT_APP_VERSION` stay. `tests/replay.rs` checks
//! that output, errors, stderr and all other requests equal Go's.

mod common;

use common::mock::Mock;
use drivers_snowflake_rs::{Options, Snowflake, log::Logger};
use serde_json::Value;

const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

#[test]
fn no_telemetry_and_no_platform_detection() {
    for scenario in [
        "telemetry_and_close_errors.json",
        "tpch_json.json",
        "session_renew.json",
    ] {
        let sc: Value =
            serde_json::from_slice(&std::fs::read(format!("{FIX}/scenarios/{scenario}")).unwrap())
                .unwrap();
        let mock = Mock::start(sc);
        let dsn = format!(
            "sf://tbls_user:secret@127.0.0.1:{}/SNOWFLAKE_SAMPLE_DATA/TPCH_SF1?account=myaccount&protocol=http&maxRetryCount=1",
            mock.port
        );
        let t = match datasource_rs::analyze(&datasource_rs::Dsn::new(&dsn)) {
            Ok(datasource_rs::Analysis::Sql(t)) => t,
            _ => panic!("not a SQL target"),
        };
        let (logger, lines) = Logger::capture();
        let opts = Options {
            logger,
            ..Default::default()
        };
        let mut s = schema_rs::Schema::new();
        let _ = Snowflake::open(&t.driver_dsn, opts).and_then(|d| d.analyze(&mut s));
        std::thread::sleep(std::time::Duration::from_millis(50));
        let log = mock.log();
        let paths: Vec<&str> = log
            .iter()
            .map(|r| {
                r["target"]
                    .as_str()
                    .unwrap_or("")
                    .split('?')
                    .next()
                    .unwrap_or("")
            })
            .collect();
        assert!(
            !paths.iter().any(|p| p.ends_with("/telemetry/send")),
            "{scenario}: {paths:?}"
        );
        let logins: Vec<&str> = log
            .iter()
            .filter(|r| {
                r["target"]
                    .as_str()
                    .unwrap_or("")
                    .starts_with("/session/v1/login-request")
            })
            .map(|r| r["body"].as_str().unwrap_or(""))
            .collect();
        assert!(!logins.is_empty(), "{scenario}");
        for b in logins {
            assert!(
                b.contains(r#","PLATFORM":["disabled"]}"#),
                "{scenario}: {b}"
            );
            // ADR-019 (client identification): no descriptive machine fields, no binary path.
            for k in [
                "OS_DETAILS",
                "ISA",
                "CORE_VERSION",
                "CORE_LOAD_ERROR",
                "CORE_FILE_NAME",
                "CGO_ENABLED",
                "LINKING_MODE",
                "LIBC_FAMILY",
                "LIBC_VERSION",
            ] {
                assert!(!b.contains(&format!("\"{k}\":")), "{scenario}: {k} in {b}");
            }
            assert!(
                b.contains(r#""APPLICATION_PATH":"unknown","#),
                "{scenario}: {b}"
            );
            // ADR-019: no kernel / Windows release either.
            assert!(b.contains(r#","OS_VERSION":"unknown","#), "{scenario}: {b}");
            assert!(
                b.contains(r#""CLIENT_APP_ID":"Go","CLIENT_APP_VERSION":"2.4.0","#),
                "{scenario}: {b}"
            );
        }
        let stderr = lines.lock().unwrap().concat();
        assert!(!stderr.contains("telemetry.go"), "{scenario}: {stderr}");
    }
}
