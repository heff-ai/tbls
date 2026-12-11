//! `authType=OauthU2M`: the browser sign-in of databricks-sql-go (its own test binary: it
//! listens on localhost:8030 as Go does).

mod mock;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::Arc;

use drivers_databricks_rs::{sqldb, sqlgo};
use serde_json::{Value as J, json};

#[path = "mock/testenv.rs"]
mod testenv;

#[test]
fn u2m_browser_sign_in() {
    let mut s: J = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/basic/scenario.json"
        ))
        .unwrap(),
    )
    .unwrap();
    s["openid"] = json!({"body": {
        "authorization_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/authorize",
        "token_endpoint": "https://dbc-mock.cloud.databricks.com/oidc/v1/token"}});
    s["token"] = json!({"body": {"access_token": "u2m-at", "token_type": "Bearer",
        "expires_in": 3600, "refresh_token": "r1"}});
    let m = mock::Mock::start(s, 0);
    let env = Arc::new(testenv::TestEnv::new(&m.addr, BTreeMap::new()));
    // The identity provider's redirect to the local callback.
    let cb = std::thread::spawn(|| {
        for _ in 0..200 {
            if let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", 8030)) {
                c.write_all(
                    b"GET /?code=the-code&state=x HTTP/1.1\r\nHost: localhost:8030\r\n\r\n",
                )
                .unwrap();
                let mut out = String::new();
                let _ = c.read_to_string(&mut out);
                return out;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        String::new()
    });
    let cfg = sqlgo::parse_dsn(
        "dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc?authType=OauthU2M&catalog=workspace&schema=tpch",
    )
    .unwrap();
    let conn = sqlgo::Connector::new(cfg, env.clone(), sqlgo::TelemetryPolicy::Skip).unwrap();
    let mut db = sqldb::Db::new(conn);
    let _ = db.query("SELECT 1", &[]);
    let _ = db.close();
    let page = cb.join().unwrap();
    // State mismatch (the callback sent another state): Go answers 400 and still exchanges
    // the code.
    assert!(page.starts_with("HTTP/1.1 400 Bad Request"), "{page}");
    assert!(page.contains("Authentication state received did not match original request"));
    let logs = env.logs.lock().unwrap().clone();
    let url = logs
        .iter()
        .find_map(|l| l.strip_prefix("BROWSER "))
        .expect("browser opened");
    assert!(
        url.starts_with("https://dbc-mock.cloud.databricks.com/oidc/v1/authorize?client_id=databricks-sql-connector&code_challenge="),
        "{url}"
    );
    assert!(url.contains("&code_challenge_method=S256&redirect_uri=http%3A%2F%2Flocalhost%3A8030&response_type=code&scope=offline_access+sql&state="));
    std::thread::sleep(std::time::Duration::from_millis(50));
    let reqs: Vec<J> = m.log().iter().map(mock::Logged::to_json).collect();
    let token = reqs
        .iter()
        .find(|r| r["target"] == "/oidc/v1/token")
        .expect("code exchange");
    let body = token["body"].as_str().unwrap();
    assert!(body.contains("code=the-code"), "{body}");
    assert!(body.contains("code_verifier="), "{body}");
    assert!(body.contains("grant_type=authorization_code"), "{body}");
    let open = reqs
        .iter()
        .find(|r| r["headers"]["Content-Type"] == "application/x-thrift")
        .expect("OpenSession");
    assert_eq!(open["headers"]["Authorization"], "Bearer u2m-at");
}
