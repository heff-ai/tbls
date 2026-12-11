//! gosnowflake's leveled logger (`tracing=...`) and easy logging (`clientConfigFile`).

use drivers_snowflake_rs::log::Logger;

#[test]
fn levels_filter_and_format() {
    let (lg, lines) = Logger::capture();
    lg.info("driver.go:73", "hidden at the default error level", None);
    lg.error("driver.go:96", "shown", Some(7));
    {
        let l = lines.lock().unwrap();
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(l[0].contains("level=ERROR"), "{}", l[0]);
        assert!(l[0].contains("source=driver.go:96"), "{}", l[0]);
        assert!(l[0].contains("msg=shown"), "{}", l[0]);
        assert!(l[0].contains("LOG_SESSION_ID=7"), "{}", l[0]);
    }
    lg.set_log_level("debug").unwrap();
    lg.debug("connection.go:101", "exec: \"x\"", None);
    lg.log(
        drivers_snowflake_rs::log::TRACE,
        "auth.go:378",
        "trace is below debug",
        None,
    );
    let l = lines.lock().unwrap();
    assert_eq!(l.len(), 2, "{l:?}");
    assert!(l[1].contains("level=DEBUG"), "{}", l[1]);
    // slog's text handler quotes values that need it.
    assert!(l[1].contains(r#"msg="exec: \"x\"""#), "{}", l[1]);
}

#[test]
fn unknown_tracing_level_is_an_error() {
    let (lg, _) = Logger::capture();
    assert!(lg.set_log_level("verbose").is_err());
    assert!(lg.set_log_level("TRACE").is_ok());
    assert!(lg.enabled(drivers_snowflake_rs::log::TRACE));
}

#[cfg(unix)]
#[test]
fn easy_logging_config_file() {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = std::env::temp_dir().join(format!("sf-easylog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let logs = dir.join("logs");
    let cfg = dir.join("config.json");
    let write = |body: &str| {
        let _ = std::fs::remove_file(&cfg);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&cfg)
            .unwrap();
        std::io::Write::write_all(&mut f, body.as_bytes()).unwrap();
    };
    let (lg, _) = Logger::capture();
    write(&format!(
        r#"{{"common":{{"log_level":"INFO","log_path":"{}"}}}}"#,
        logs.display()
    ));
    drivers_snowflake_rs::easylog::init(&lg, cfg.to_str().unwrap()).unwrap();
    let md = std::fs::metadata(logs.join("go")).unwrap();
    assert_eq!(md.permissions().mode() & 0o777, 0o700);
    assert!(lg.enabled(drivers_snowflake_rs::log::INFO));

    // An unknown level fails the connection with Go's client configuration error.
    let (lg, _) = Logger::capture();
    write(r#"{"common":{"log_level":"LOUD"}}"#);
    let e = drivers_snowflake_rs::easylog::init(&lg, cfg.to_str().unwrap()).unwrap_err();
    let text = format!("{e:?}");
    assert!(text.contains("unknown log level: LOUD"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}
