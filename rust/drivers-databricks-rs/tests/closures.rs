//! Wave 11 (P11): behavior that used to be declined to the Go original and is now done in
//! Rust (or answered with Go's error), one test per closed site.

mod mock;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

use drivers_databricks_rs::env::{ClientKind, HttpRequest};
use drivers_databricks_rs::{Error, Options, Target, TelemetryPolicy, arrow, sqlgo, zlog};
use serde_json::{Value as J, json};

#[path = "mock/testenv.rs"]
mod testenv;

fn fixture(name: &str) -> J {
    let p = format!(
        "{}/tests/fixtures/{name}/scenario.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(p).expect("scenario")).expect("json")
}

/// Analyze a `databricks://` URL against a fresh mock; (result, requests, logs).
fn analyze(
    scenario: J,
    url: &str,
    vars: &[(&str, &str)],
) -> (Result<String, Error>, Vec<J>, Vec<String>) {
    let m = mock::Mock::start(scenario, 0);
    let vars: BTreeMap<String, String> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.replace("@MOCK@", &m.addr)))
        .collect();
    let env = Arc::new(testenv::TestEnv::new(&m.addr, vars));
    let a = datasource_rs::analyze_with_path(&datasource_rs::Dsn::new(url), "").expect("dsn");
    let t = Target::from_analysis(&a).expect("databricks");
    let r = drivers_databricks_rs::analyze_databricks_with(
        &t,
        env.clone(),
        Options {
            telemetry: TelemetryPolicy::Skip,
        },
    )
    .map(|s| String::from_utf8_lossy(&s.to_json_output(false)).into_owned());
    std::thread::sleep(std::time::Duration::from_millis(50));
    let reqs = m.log().iter().map(mock::Logged::to_json).collect();
    let logs = env.logs.lock().unwrap().clone();
    (r, reqs, logs)
}

const BASE: &str = "databricks://dbc-mock.cloud.databricks.com:443/sql/1.0/warehouses/abc?catalog=workspace&schema=tpch&token=dapi123";

/// A tbls URL whose schema value carries extra databricks-sql-go DSN parameters (tbls copies
/// it into the DSN unescaped).
fn with_params(params: &str) -> String {
    let enc: String = params
        .bytes()
        .map(|b| match b {
            b'&' => "%26".to_string(),
            b'=' => "%3D".to_string(),
            b'/' => "%2F".to_string(),
            b => (b as char).to_string(),
        })
        .collect();
    BASE.replace("schema=tpch", &format!("schema=tpch{}", enc))
}

#[test]
fn dsn_driver_options() {
    let c = sqlgo::parse_dsn(
        "token:t@h.cloud.databricks.com:443/p?catalog=c&maxRows=7&timeout=30&userAgentEntry=acme-tool&useCloudFetch=false&maxDownloadThreads=3&enableMetricViewMetadata=true&useArrowNativeDecimal=true&warehouseId=w&enableTelemetry=false&telemetry_batch_size=5&telemetry_flush_interval=1s&b=2&a=1",
    )
    .expect("parse");
    assert_eq!(c.max_rows, 7);
    assert_eq!(c.query_timeout_secs, 30);
    assert_eq!(c.user_agent_entry, "acme-tool");
    assert!(!c.use_cloud_fetch);
    assert_eq!(c.max_download_threads, 3);
    assert!(c.use_arrow_native_decimal);
    assert_eq!(c.warehouse_id, "w");
    // Session parameters in key order (D8), metric-view metadata folded in.
    assert_eq!(
        c.session_params,
        vec![
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
            (
                "spark.sql.thriftserver.metadata.metricview.enabled".to_string(),
                "true".to_string()
            ),
        ]
    );
    let err = |d: &str| match sqlgo::parse_dsn(d) {
        Err(Error::Go(m)) => m,
        r => panic!("{d}: {r:?}"),
    };
    assert_eq!(
        err("token:t@h:443/p?maxRows=x"),
        "databricks: request error: invalid DSN: param maxRows with value x is not of type int: strconv.Atoi: parsing \"x\": invalid syntax"
    );
    assert_eq!(
        err("token:t@h:443/p?useKernel=maybe"),
        "databricks: request error: invalid DSN: param useKernel with value maybe is not of type bool: strconv.ParseBool: parsing \"maybe\": invalid syntax"
    );
    assert_eq!(
        err("token:t@h:443/p?TimeZone=Nowhere/Bad"),
        "unknown time zone Nowhere/Bad"
    );
    assert!(sqlgo::parse_dsn("token:t@h:443/p?timezone=Asia/Tokyo").is_ok());
    assert_eq!(
        sqlgo::parse_dsn("h:443/p?authType=OauthU2M")
            .expect("u2m")
            .auth,
        sqlgo::SqlAuth::U2m
    );
}

#[test]
fn user_agent_entry_and_native_decimal_are_sent() {
    let (r, reqs, _) = analyze(
        fixture("basic"),
        &with_params("&userAgentEntry=acme&useArrowNativeDecimal=true"),
        &[],
    );
    r.expect("analyze");
    let thrift: Vec<&J> = reqs
        .iter()
        .filter(|q| q["headers"]["Content-Type"] == "application/x-thrift")
        .collect();
    assert!(!thrift.is_empty());
    for q in &thrift {
        assert_eq!(
            q["headers"]["User-Agent"],
            "godatabrickssqlconnector/1.19.0 (acme)"
        );
    }
    let exec = thrift
        .iter()
        .find(|q| {
            q["body"]
                .as_str()
                .unwrap_or("")
                .contains("ExecuteStatement")
        })
        .expect("execute");
    assert!(
        exec["body"]
            .as_str()
            .unwrap()
            .contains("1286:{1:Bool(true) 2:Bool(true) 3:Bool(true) 4:Bool(false)}"),
        "{}",
        exec["body"]
    );
}

const KERNEL: &str = "databricks: the SEA-via-kernel backend is not compiled into this binary; rebuild with -tags databricks_kernel and CGO_ENABLED=1, or unset WithUseKernel";

#[test]
fn kernel_backend_as_in_the_default_go_build() {
    let (r, reqs, _) = analyze(fixture("basic"), &with_params("&useKernel=true"), &[]);
    assert_eq!(r.unwrap_err(), Error::Go(KERNEL.into()));
    assert!(
        reqs.iter()
            .all(|q| q["headers"]["Content-Type"] != "application/x-thrift"),
        "no Thrift request"
    );
    let (r, _, _) = analyze(fixture("basic"), &with_params("&tokenCache=true"), &[]);
    assert_eq!(
        r.unwrap_err(),
        Error::Go("databricks: a WithKernel* option requires the SEA-via-kernel backend; add WithUseKernel(true) or remove it".into())
    );
    // A Reyden warehouse rejects Thrift (KP001): Go re-opens on the kernel backend, which
    // its build lacks (errors.Join of both).
    let mut s = fixture("basic");
    s["open_session"] =
        json!({"status_code": 3, "sql_state": "KP001", "error_message": "Thrift not supported"});
    zlog::capture(zlog::INFO, 1_765_000_000);
    // A warehouse of its own: the Reyden cache is process-wide (other tests use "abc").
    let reyden = BASE.replace("warehouses/abc", "warehouses/reyden");
    let (r, _, _) = analyze(s, &reyden, &[]);
    let logged = String::from_utf8(zlog::take_captured()).unwrap();
    assert_eq!(
        r.unwrap_err(),
        Error::Go(format!(
            "{KERNEL}\ndatabricks: request error: error connecting: host=dbc-mock.cloud.databricks.com port=443, httpPath=/sql/1.0/warehouses/reyden: Thrift not supported"
        ))
    );
    assert!(logged.contains("{\"level\":\"info\",\"time\":\"2025-12-06T05:46:40Z\",\"message\":\"Thrift is not supported for this Reyden/Real-Time warehouse; transparently re-opening the session on the kernel backend\"}") || logged.contains("Thrift is not supported for this Reyden"), "{logged}");
}

#[test]
fn zerolog_formats() {
    let f = [
        ("connId", zlog::Fv::Str("a b".into())),
        ("elapsed", zlog::Fv::Raw("1.5".into())),
    ];
    assert_eq!(
        zlog::json_line("debug", &f, "T", b"m"),
        "{\"level\":\"debug\",\"connId\":\"a b\",\"elapsed\":1.5,\"time\":\"T\",\"message\":\"m\"}\n"
    );
    // ConsoleWriter (no colour): time, level, message, sorted fields (strings quoted when
    // needed).
    let l = zlog::console_line("info", &f, 0, b"hello", true);
    assert!(
        l.ends_with(" INF hello connId=\"a b\" elapsed=1.5\n"),
        "{l}"
    );
    assert!(zlog::console_line("info", &[], 0, b"x", false).contains("\x1b[32mINF\x1b[0m"));
    assert_eq!(
        String::from_utf8(zlog::init_lines_for(Some(b"debug"), 0, false)).unwrap(),
        format!(
            "{{\"level\":\"info\",\"time\":\"{}\",\"message\":\"setting log level to debug\"}}\n",
            zlog::rfc3339_local(0)
        )
    );
}

/// An HTTP server answering `resps` in turn (the last one repeated), `n` requests; returns
/// its address and the request heads it saw.
fn serve(resps: Vec<&'static str>, n: usize) -> (String, std::sync::mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (i, s) in l.incoming().take(n).enumerate() {
            let mut s = s.unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut head = String::new();
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                head.push_str(&line);
            }
            let cl = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; cl];
            let _ = r.read_exact(&mut body);
            tx.send(head).unwrap();
            let resp = resps.get(i).or(resps.last()).unwrap();
            s.write_all(resp.as_bytes()).unwrap();
        }
    });
    (addr, rx)
}

#[test]
fn redirects_are_followed_as_go_does() {
    let mut req = HttpRequest::new("POST", "https://h.example/start", ClientKind::Default);
    req.body = Some(b"x".to_vec());
    req.set_header("Authorization", "Bearer secret");
    // Same host: a 302 POST becomes a body-less GET, Authorization kept, Referer set.
    let (addr, rx) = serve(
        vec![
            "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        ],
        2,
    );
    let r = drivers_databricks_rs::transport::plain_client_do(&addr, &req).unwrap();
    assert_eq!(r.body, b"ok".to_vec());
    let _ = rx.recv().unwrap();
    let h = rx.recv().unwrap();
    assert!(h.starts_with("GET /final"), "{h}");
    assert!(h.contains("Authorization: Bearer secret"), "{h}");
    assert!(h.contains("Referer: https://h.example/start"), "{h}");
    assert!(!h.contains("Content-Length"), "{h}");
    // Another host: Authorization dropped, 307 keeps method and body; at most 10 redirects.
    let (addr, rx) = serve(
        vec![
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://other.example/x\r\nContent-Length: 0\r\n\r\n",
        ],
        11,
    );
    let r = drivers_databricks_rs::transport::plain_client_do(&addr, &req);
    let mut heads = Vec::new();
    while let Ok(h) = rx.recv_timeout(std::time::Duration::from_secs(2)) {
        heads.push(h);
    }
    assert_eq!(heads.len(), 11);
    assert!(heads[1].starts_with("POST /x"), "{}", heads[1]);
    assert!(!heads[1].contains("Authorization"), "{}", heads[1]);
    assert_eq!(
        r.unwrap_err(),
        drivers_databricks_rs::TransportError::Go("stopped after 10 redirects".into())
    );
}

#[test]
fn arrow_zstd_and_unhandled_types() {
    use mock::arrowgen::{Cell, Ty, ZSTD, batch_message_with, schema_message};
    let cols = vec![("a".to_string(), Ty::Utf8), ("n".to_string(), Ty::I64)];
    let rows = vec![
        vec![Cell::Str("x".repeat(100)), Cell::Int(7)],
        vec![Cell::Null, Cell::Int(-1)],
    ];
    ZSTD.with(|z| z.set(true));
    let mut stream = schema_message(&cols);
    stream.extend(batch_message_with(&cols, &rows, Some(true)));
    ZSTD.with(|z| z.set(false));
    let (_, recs) = arrow::read_records(&stream).expect("zstd body");
    assert_eq!(recs[0].num_rows, 2);
    let utc = drivers_databricks_rs::govalue::utc();
    let cx = arrow::ValueCtx {
        db_type: 7,
        native_decimal: false,
        loc: &utc,
        column: "a",
    };
    assert_eq!(
        arrow::column_value(&recs[0].columns[0], 0, &cx),
        arrow::Value::Str("x".repeat(100))
    );
    assert_eq!(
        arrow::column_value(&recs[0].columns[0], 1, &cx),
        arrow::Value::Nil
    );
    assert_eq!(
        arrow::column_value(&recs[0].columns[1], 1, &cx),
        arrow::Value::Int(-1)
    );

    // Go's scanner has no container for uint32: its error, before any value is read.
    let cols = vec![("u".to_string(), Ty::U32)];
    let mut stream = schema_message(&cols);
    stream.extend(batch_message_with(&cols, &[vec![Cell::Int(1)]], None));
    assert_eq!(
        arrow::read_records(&stream).unwrap_err(),
        Error::Go("databricks: driver error: databricks: failed creating column value container: databricks: arrow row scanner unhandled type uint32".into())
    );
}

/// arrow-go's `Reader.next` recovers the panics of record loading: a corrupt compressed
/// buffer, a compressed buffer shorter than its length prefix and nesting past 64 levels
/// are errors (`arrow/ipc: unknown error while reading: ...`, exit 1), not Go crashes.
/// Checked against arrow-go v12.0.1 (a Go probe over LZ4/ZSTD bodies with flipped bytes:
/// `unknown error while reading: lz4: invalid source or destination buffer too short`).
#[test]
fn arrow_reader_panics_are_recovered_errors() {
    use mock::arrowgen::{Cell, Ty, ZSTD, batch_message_with, deep_list_stream, schema_message};
    const PREFIX: &str = "databricks: driver error: databricks: unable to read arrow batch: arrow/ipc: unknown error while reading: ";
    let cols = vec![("a".to_string(), Ty::Utf8)];
    let rows = vec![vec![Cell::Str("hello world ".repeat(20))]];
    for zstd in [false, true] {
        ZSTD.with(|z| z.set(zstd));
        let mut stream = schema_message(&cols);
        let batch = batch_message_with(&cols, &rows, Some(true));
        ZSTD.with(|z| z.set(false));
        let mut bad = batch.clone();
        let n = bad.len();
        for b in &mut bad[n - 24..n - 8] {
            *b ^= 0x5a;
        }
        stream.extend(bad);
        match arrow::read_records(&stream) {
            Err(Error::Go(m)) => assert!(m.starts_with(PREFIX), "{m}"),
            r => panic!("zstd={zstd}: {r:?}"),
        }
    }
    // 65 nested lists: loadChild's limit (kMaxNestingDepth = 64); 64 load.
    assert_eq!(
        arrow::with_big_stack(|| arrow::read_records(&deep_list_stream(65, true))).unwrap_err(),
        Error::Go(format!("{PREFIX}arrow/ipc: nested type limit reached"))
    );
    let (_, recs) =
        arrow::with_big_stack(|| arrow::read_records(&deep_list_stream(64, true))).unwrap();
    assert_eq!(recs.len(), 1);
    // Deeper than the reader parses: Go reads such a schema (it overflows its stack only
    // past 1,000,000 levels); without a batch there is nothing to load.
    let deep = arrow::with_big_stack(|| deep_list_stream(100_001, false));
    assert!(arrow::check_schema(&deep).is_ok());
    let (f, r) = arrow::with_big_stack(|| arrow::read_records(&deep)).unwrap();
    assert!(f.is_empty() && r.is_empty());
    let deep = arrow::with_big_stack(|| deep_list_stream(100_001, true));
    assert_eq!(
        arrow::with_big_stack(|| arrow::read_records(&deep).map(|_| ())).unwrap_err(),
        Error::Go(format!("{PREFIX}arrow/ipc: nested type limit reached"))
    );
}

/// Go's arrow row scanner reads batches (and makes its value containers) only when a row is
/// scanned, so a batch it cannot read fails `rows.Next`, not the query; tbls' loops never
/// check `rows.Err()`, so Go goes on without those rows. A uint32 column in the constraint
/// query: the schema is the one without constraints rows, not an error.
#[test]
fn unreadable_batches_fail_the_row_not_the_query() {
    let mut s = fixture("basic");
    let qs = s["queries"].as_array_mut().unwrap();
    let i = qs
        .iter()
        .position(|q| q["match"].as_str().unwrap().contains("table_constraints"))
        .unwrap();
    let mut empty = s.clone();
    empty["queries"][i]["rows"] = json!([]);
    s["queries"][i]["columns"][0][1] = json!("UINT32");
    let (bad, _, _) = analyze(s, BASE, &[]);
    let (none, _, _) = analyze(empty, BASE, &[]);
    let none = none.expect("no constraint rows");
    assert_eq!(bad.expect("rows.Next error is swallowed"), none);
}

#[test]
fn timestamps_in_the_session_location() {
    let tokyo = tbls_expr::gotime::load_location_named(b"Asia/Tokyo").unwrap();
    let t =
        drivers_databricks_rs::govalue::parse_datetime("2024-01-02 03:04:05.5", true, "c", &tokyo)
            .unwrap();
    assert_eq!(t.rfc3339_nano(), "2024-01-02T03:04:05.5+09:00");
    let e = drivers_databricks_rs::govalue::parse_datetime("nope", true, "c", &tokyo).unwrap_err();
    assert!(
        e.starts_with("databricks: unable to parse TIMESTAMP value 'nope' from column c: parsing time \"nope\""),
        "{e}"
    );
    // A negative year (parseInLocation strips the sign and negates the year).
    let utc = drivers_databricks_rs::govalue::utc();
    let n =
        drivers_databricks_rs::govalue::parse_datetime("-0044-03-15", false, "c", &utc).unwrap();
    assert_eq!(n.rfc3339_nano(), "-0044-03-15T00:00:00Z");
}

#[test]
fn google_id_strategy() {
    let dir = std::env::temp_dir().join(format!("dbx-google-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let adc = dir.join("adc.json");
    // A fake user credential, assembled at run time.
    let rt = format!("{}-{}", "refresh", "value");
    std::fs::write(
        &adc,
        format!(
            "{{\"type\":\"authorized_user\",\"client_id\":\"cid\",\"client_secret\":\"cs\",\"refresh_token\":\"{rt}\"}}"
        ),
    )
    .unwrap();
    let id_token = format!("{}.{}.sig", "eyJhbGciOiJSUzI1NiJ9", "eyJleHAiOjB9");
    let mut s = fixture("nested");
    // The workspace says it is on GCP (tbls' host carries :443, which no DNS zone matches).
    s["host_metadata"] = json!({"body": {"cloud": "gcp"}});
    s["seq"] = json!({
        "/token": [{"body": {"access_token": "base-at", "token_type": "Bearer", "expires_in": 3600}},
                   {"body": {"access_token": "base-at", "token_type": "Bearer", "expires_in": 3600}}],
        "/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateIdToken": [{"body": {"token": id_token}}],
        "/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken": [{"body": {"accessToken": "sa-at", "expireTime": "2099-01-01T00:00:00Z"}}]
    });
    let case: J = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/nested/case.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let url = case["dsn"]
        .as_str()
        .unwrap()
        .replace("cloud.databricks.com", "gcp.databricks.com");
    let (res, reqs, logs) = analyze(
        s,
        &url,
        &[
            ("DATABRICKS_AUTH_TYPE", "google-id"),
            (
                "DATABRICKS_GOOGLE_SERVICE_ACCOUNT",
                "sa@p.iam.gserviceaccount.com",
            ),
            ("GOOGLE_APPLICATION_CREDENTIALS", adc.to_str().unwrap()),
            ("HOME", dir.to_str().unwrap()),
        ],
    );
    let _ = std::fs::remove_dir_all(&dir);
    if std::env::var("DBX_DUMP").is_ok() {
        for q in &reqs {
            eprintln!("{q}");
        }
        eprintln!("{logs:?} {res:?}");
    }
    let gen_req = reqs
        .iter()
        .find(|q| {
            q["target"]
                .as_str()
                .unwrap_or("")
                .ends_with(":generateIdToken")
        })
        .expect("generateIdToken");
    assert_eq!(gen_req["headers"]["Authorization"], "Bearer base-at");
    assert_eq!(
        gen_req["body"],
        "{\"audience\":\"https://dbc-mock.gcp.databricks.com:443\",\"includeEmail\":true}"
    );
    let table = reqs
        .iter()
        .find(|q| {
            q["target"]
                .as_str()
                .unwrap_or("")
                .starts_with("/api/2.1/unity-catalog/tables/")
        })
        .expect("Tables.Get");
    assert_eq!(
        table["headers"]["Authorization"],
        format!("Bearer {id_token}")
    );
    assert_eq!(
        table["headers"]["X-Databricks-Gcp-Sa-Access-Token"],
        "sa-at"
    );
    assert!(
        logs.iter()
            .any(|l| l == "[INFO] Using Google Default Application Credentials"),
        "{logs:?}"
    );
}

/// An IPv6 workspace host: Go builds `https://::1:1/...` and its URL parser rejects it
/// (compared with `./tbls` on `databricks://[::1]:1/...`).
#[test]
fn ipv6_host_in_the_thrift_endpoint() {
    let (r, _, _) = analyze(
        fixture("basic"),
        "databricks://[::1]:1/sql/1.0/warehouses/abc?catalog=c&token=t",
        &[],
    );
    assert_eq!(
        r.unwrap_err(),
        Error::Go("databricks: driver error: error initializing thrift client: databricks: request error: invalid URL: parse \"https://::1:1/sql/1.0/warehouses/abc\": invalid port \"::1:1\" after host".into())
    );
}
