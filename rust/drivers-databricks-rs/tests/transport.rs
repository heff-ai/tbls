//! The real transport (`crates/gohttp`) sends the same request bytes the plain-HTTP test
//! transport sends (which the replay fixtures prove equal to Go's), and reads responses the
//! same way. Checked over http:// to the mock (TLS is gohttp's own proof).

mod mock;

use drivers_databricks_rs::env::{ClientKind, HttpRequest};
use drivers_databricks_rs::transport::{gohttp_round_trip, plain_round_trip};

fn requests(base: &str) -> Vec<HttpRequest> {
    let mut a = HttpRequest::new(
        "POST",
        &format!("{base}/sql/1.0/warehouses/abc"),
        ClientKind::SqlDriver,
    );
    a.set_header("Content-Type", "application/x-thrift");
    a.add_header("User-Agent", "godatabrickssqlconnector/1.19.0");
    a.set_header("Authorization", "Bearer dapi123");
    a.body = Some(drivers_databricks_rs::thrift::encode_call(
        "OpenSession",
        1,
        drivers_databricks_rs::thrift::TStruct::new(),
    ));
    let mut b = HttpRequest::new(
        "GET",
        &format!("{base}/.well-known/databricks-config"),
        ClientKind::Sdk,
    );
    b.set_header("Accept", "application/json");
    b.set_header("traceparent", "00-0102-0304-01");
    b.set_header(
        "User-Agent",
        "unknown/0.0.0 databricks-sdk-go/0.199.0 go/1.27.3 os/linux",
    );
    let c = HttpRequest::new(
        "GET",
        &format!("{base}/api/2.1/unity-catalog/tables/a.b.c?"),
        ClientKind::Sdk,
    );
    let mut d = HttpRequest::new(
        "POST",
        &format!("{base}/oidc/v1/token"),
        ClientKind::Default,
    );
    d.set_header("Content-Type", "application/x-www-form-urlencoded");
    d.body = Some(b"grant_type=client_credentials&scope=all-apis".to_vec());
    vec![a, b, c, d]
}

#[test]
fn gohttp_sends_what_the_plain_transport_sends() {
    let scenario = serde_json::json!({
        "host_metadata": {"status": 200, "body": {"workspace_id": "1"}},
        "token": {"status": 401, "body": "nope", "content_type": "text/plain"},
        "open_session": {}
    });
    let plain = mock::Mock::start(scenario.clone(), 0);
    let real = mock::Mock::start(scenario, 0);
    for (p, g) in requests(&format!("http://{}", plain.addr))
        .iter()
        .zip(requests(&format!("http://{}", real.addr)))
    {
        let rp = plain_round_trip(&plain.addr, p).expect("plain");
        let rg = gohttp_round_trip(&g).expect("gohttp");
        assert_eq!(rp.status_code, rg.status_code);
        assert_eq!(rp.status, rg.status);
        assert_eq!(rp.body, rg.body);
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    let norm = |l: &mock::Logged, addr: &str| {
        let mut j = l.to_json();
        j["headers"]["Host"] = serde_json::Value::String(
            j["headers"]["Host"]
                .as_str()
                .unwrap_or("")
                .replace(addr, "HOST"),
        );
        j
    };
    let a: Vec<_> = plain.log().iter().map(|l| norm(l, &plain.addr)).collect();
    let b: Vec<_> = real.log().iter().map(|l| norm(l, &real.addr)).collect();
    assert_eq!(a.len(), 4);
    assert_eq!(a, b);
}
