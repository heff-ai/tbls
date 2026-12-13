//! Offline: mongo-go-driver's logger (`MONGODB_LOG_*`, `MONGODB_LOG_PATH`) on a server that
//! refuses connections, in the order Go v1.17.10's `./tbls` logs it (recorded 2026-12-13
//! with `MONGODB_LOG_ALL=debug`: every failed heartbeat clears the pool, the wait for a
//! suitable server is logged once). The logger reads the process environment, so the
//! analysis runs in a child process of this test binary.

/// The child: runs only when the parent set the variables.
#[test]
fn child_analysis() {
    if std::env::var_os("TBLS_MLOG_CHILD").is_none() {
        return;
    }
    let r = drivers_mongodb_rs::analyze_mongodb(
        "mongodb://127.0.0.1:1/test?serverSelectionTimeoutMS=700",
        "test",
        1000,
        false,
    );
    assert!(r.is_err());
}

#[test]
fn refused_server_events_like_go() {
    let dir = std::env::temp_dir().join(format!("tbls-mlog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mongo.log");
    let st = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_analysis", "--nocapture"])
        .env("TBLS_MLOG_CHILD", "1")
        .env("MONGODB_LOG_ALL", "debug")
        .env("MONGODB_LOG_PATH", &path)
        .status()
        .unwrap();
    assert!(st.success());
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let msgs: Vec<String> = text
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["message"].as_str().unwrap().to_string()
        })
        .collect();
    let first = [
        "Starting topology monitoring",
        "Topology description changed",
        "Connection pool created",
        "Starting server monitoring",
        "Connection pool ready",
    ];
    assert_eq!(&msgs[..5], &first);
    let n = |m: &str| msgs.iter().filter(|x| *x == m).count();
    assert_eq!(n("Waiting for suitable server to become available"), 1);
    assert!(n("Server heartbeat failed") >= 1);
    assert_eq!(n("Server heartbeat failed"), n("Connection pool cleared"));
    for (i, m) in msgs.iter().enumerate() {
        if m == "Server heartbeat failed" {
            let next: Vec<&String> = msgs[i + 1..].iter().take(2).collect();
            assert!(
                next.iter().any(|x| *x == "Connection pool cleared"),
                "{msgs:?}"
            );
        }
    }
    assert!(msgs.iter().any(|m| m == "Server selection failed"));
    assert!(text.contains("\"serviceId\":null"));
}

/// The live child (compose mongod): runs only when the parent set the variables.
#[test]
fn child_live_analysis() {
    if std::env::var_os("TBLS_MLOG_LIVE_CHILD").is_none() {
        return;
    }
    drivers_mongodb_rs::analyze_mongodb(
        "mongodb://mongoadmin:secret@localhost:27017/test?authSource=admin&serverMonitoringMode=poll",
        "test",
        1000,
        false,
    )
    .unwrap();
}

/// Live (TBLS_LIVE_DB=1): the operation ids of Go's selection logs come from the request id
/// counter every wire message shares (the monitor's and the pooled connection's legacy
/// handshakes take two ids each, the streaming monitor's awaited hello and its RTT monitor's
/// handshake three more), and `serverMonitoringMode` from the URI does not reach the servers
/// (v1.17.10 ApplyURI): values recorded from Go `./tbls out` on the compose database
/// (2026-12-13).
#[test]
fn live_operation_ids_like_go() {
    if std::env::var_os("TBLS_LIVE_DB").is_none() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("tbls-mlog-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mongo.log");
    let st = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_live_analysis", "--nocapture"])
        .env("TBLS_MLOG_LIVE_CHILD", "1")
        .env("MONGODB_LOG_ALL", "debug")
        .env("MONGODB_LOG_PATH", &path)
        .status()
        .unwrap();
    assert!(st.success());
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let mut ids = Vec::new();
    let mut awaited = false;
    for l in text.lines() {
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        if v["message"] == "Server selection started" {
            ids.push((
                v["operation"].as_str().unwrap().to_string(),
                v["operationId"].as_i64().unwrap(),
            ));
        }
        awaited |= v["message"] == "Server heartbeat started" && v["awaited"] == true;
    }
    let want: Vec<(String, i64)> = [
        ("", 1),
        ("listCollections", 10),
        ("listIndexes", 11),
        ("count", 12),
        ("aggregate", 13),
        ("endSessions", 15),
    ]
    .iter()
    .map(|(o, i)| (o.to_string(), *i))
    .collect();
    assert_eq!(ids, want, "{text}");
    assert!(awaited, "{text}");
}
