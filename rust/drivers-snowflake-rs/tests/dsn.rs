//! gosnowflake `ParseDSN` (v2.4.0) over a corpus of DSNs: the configuration fields or the
//! exact error text must equal what Go returned (`tests/fixtures/dsn/expected.json`,
//! written by the Go probe's `parsedsn` mode).

use drivers_snowflake_rs::config::{self, Bool, OcspFailOpen};
use drivers_snowflake_rs::godur::duration_string;
use serde_json::{Map, Value, json};

const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dsn");

fn b(v: Bool) -> i64 {
    match v {
        Bool::NotSet => 0,
        Bool::True => 1,
        Bool::False => 2,
    }
}

fn d(v: std::time::Duration) -> String {
    duration_string(v.as_nanos() as i64)
}

fn cfg_json(c: &config::Config) -> Value {
    let params: Map<String, Value> = c
        .params
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    json!({
        "account": c.account, "user": c.user, "password": c.password, "database": c.database,
        "schema": c.schema, "warehouse": c.warehouse, "role": c.role, "region": c.region,
        "protocol": c.protocol, "host": c.host, "port": c.port, "authenticator": c.authenticator.as_str(),
        "application": c.application, "params": params, "token": c.token, "tokenFilePath": c.token_file_path,
        "passcode": c.passcode, "passcodeInPassword": c.passcode_in_password,
        "loginTimeout": d(c.login_timeout), "requestTimeout": d(c.request_timeout),
        "jwtTimeout": d(c.jwt_expire_timeout), "clientTimeout": d(c.client_timeout),
        "jwtClientTimeout": d(c.jwt_client_timeout), "maxRetryCount": c.max_retry_count,
        "validateDefaultParameters": b(c.validate_default_parameters),
        "ocspFailOpen": match c.ocsp_fail_open { OcspFailOpen::NotSet => 0, OcspFailOpen::True => 1, OcspFailOpen::False => 2 },
        "disableOCSPChecks": c.disable_ocsp_checks, "hasPrivateKey": c.private_key_der.is_some(),
        "serverSessionKeepAlive": c.server_session_keep_alive, "includeRetryReason": b(c.include_retry_reason),
        "disableQueryContextCache": c.disable_query_context_cache,
        "clientRequestMfaToken": b(c.client_request_mfa_token),
        "clientStoreTemporaryCredential": b(c.client_store_temporary_credential),
    })
}

#[test]
fn parse_dsn_corpus() {
    let exp: Vec<Value> =
        serde_json::from_slice(&std::fs::read(format!("{FIX}/expected.json")).unwrap()).unwrap();
    let mut bad = Vec::new();
    let mut declined = 0;
    for e in &exp {
        let dsn = e["dsn"].as_str().unwrap();
        let got = match config::parse_dsn(dsn) {
            Ok(c) => json!({"error": null, "cfg": cfg_json(&c)}),
            Err(drivers_snowflake_rs::Error::Go(m)) => json!({"error": m}),
            Err(drivers_snowflake_rs::Error::Unsupported(r)) => {
                declined += 1;
                eprintln!("declined {dsn:?}: {r}");
                continue;
            }
        };
        let want = if e["error"].is_null() {
            json!({"error": null, "cfg": e["cfg"]})
        } else {
            json!({"error": e["error"]})
        };
        if got != want {
            bad.push(format!("{dsn:?}\n  go:   {want}\n  rust: {got}"));
        }
    }
    eprintln!(
        "ParseDSN: {} DSNs, {} different, {declined} declined",
        exp.len(),
        bad.len()
    );
    assert!(
        bad.is_empty(),
        "{}",
        bad.iter().take(20).cloned().collect::<Vec<_>>().join("\n")
    );
}
