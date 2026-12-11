//! gosnowflake's easy logging (`easy_logging.go`, `client_configuration.go`): a client
//! configuration file (`clientConfigFile` in the DSN, `SF_CLIENT_CONFIG_FILE`, or
//! `sf_client_config.json` next to the executable or in the home directory) whose
//! `common.log_level` / `common.log_path` replace the global logger with one at that level
//! writing to `<log_path>/go/snowflake.log` (created `0640`, its directory `0700`).

use crate::errors::{Error, Result, SnowflakeError, go};
use crate::log::Logger;

/// `easyLoggingInitTrials`.
#[derive(Debug, Default, Clone)]
pub struct InitTrials {
    ever_tried: bool,
    input: String,
    configure_counter: u32,
}

/// `ErrCodeClientConfigFailed`.
pub const ERR_CODE_CLIENT_CONFIG_FAILED: i64 = 260012;

/// A Go `*PathError` text for an I/O error of `op` on `path` (the closest faithful text when
/// the errno has no Go text on this OS).
pub fn path_error(op: &str, path: &str, e: &std::io::Error) -> String {
    gosys::oserror::path_error_any(op, path, e).unwrap_or_else(|t| t)
}

/// `os.UserHomeDir()`.
pub fn user_home_dir() -> std::result::Result<String, String> {
    let (var, name) = if cfg!(windows) {
        ("USERPROFILE", "%userprofile%")
    } else {
        ("HOME", "$HOME")
    };
    match std::env::var_os(var) {
        Some(v) if !v.is_empty() => Ok(schema_rs::gostr::from_go_bytes(&os_bytes(&v)).into_owned()),
        _ => Err(format!("{name} is not defined")),
    }
}

fn os_bytes(v: &std::ffi::OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        v.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        v.to_string_lossy().into_owned().into_bytes()
    }
}

/// `os.Getenv(name)` as Go's bytes (escaped where not UTF-8).
fn getenv(name: &str) -> String {
    std::env::var_os(name)
        .map(|v| schema_rs::gostr::from_go_bytes(&os_bytes(&v)).into_owned())
        .unwrap_or_default()
}

/// `initEasyLogging(clientConfigFileInput)`.
pub fn init(logger: &Logger, input: &str) -> Result<()> {
    let st = logger.state();
    // easyLoggingInitTrials.mu is held for the whole function in Go; the trials live in
    // the logger's state here.
    let trials = match st.lock() {
        Ok(s) => s.easy.clone(),
        Err(p) => p.into_inner().easy.clone(),
    };
    let set_trials = |t: InitTrials| match st.lock() {
        Ok(mut s) => s.easy = t,
        Err(p) => p.into_inner().easy = t,
    };
    if !allowed_to_initialize(logger, &trials, input) {
        logger.info(
            "easy_logging.go:45",
            "Skipping Easy Logging initialization as it is not allowed to initialize",
            None,
        );
        return Ok(());
    }
    logger.info(
        "easy_logging.go:48",
        "Trying to initialize Easy Logging",
        None,
    );
    let fail = |logger: &Logger, src: &str, err: String| -> Error {
        logger.error(
            src,
            &format!("Failed to initialize Easy Logging, err: {err}"),
            None,
        );
        SnowflakeError::new(
            ERR_CODE_CLIENT_CONFIG_FAILED,
            format!("client configuration failed: {err}"),
        )
        .into()
    };
    let (config, config_path) = match get_client_config(logger, input) {
        Ok(Some(c)) => c,
        Ok(None) => {
            logger.info(
                "easy_logging.go:55",
                "Easy Logging is disabled as no config has been found",
                None,
            );
            let mut t = trials;
            t.ever_tried = true;
            t.input = input.to_string();
            set_trials(t);
            return Ok(());
        }
        Err(e) => return Err(fail(logger, "easy_logging.go:51", e)),
    };
    let log_level = if config.log_level.is_empty() {
        logger.warn(
            "easy_logging.go:147",
            "LogLevel in client config not found. Using default value: OFF",
            None,
        );
        "OFF".to_string()
    } else {
        match to_log_level(&config.log_level) {
            Ok(l) => l,
            Err(e) => return Err(fail(logger, "easy_logging.go:62", e)),
        }
    };
    let log_path = match get_log_path(logger, &config.log_path) {
        Ok(p) => p,
        Err(e) => return Err(fail(logger, "easy_logging.go:68", e)),
    };
    logger.info(
        "easy_logging.go:71",
        &format!(
            "Initializing Easy Logging with logPath={log_path} and logLevel={log_level} from file: {config_path}"
        ),
        None,
    );
    let r = reconfigure(logger, &log_level, &log_path);
    if let Err(e) = &r {
        logger.error(
            "easy_logging.go:74",
            &format!("Failed to initialize Easy Logging, err: {e}"),
            None,
        );
    }
    let mut t = trials;
    t.ever_tried = true;
    t.input = input.to_string();
    t.configure_counter += 1;
    set_trials(t);
    r.map_err(go)
}

/// `allowedToInitialize`.
fn allowed_to_initialize(logger: &Logger, t: &InitTrials, input: &str) -> bool {
    let tried_without_file = t.ever_tried && t.input.is_empty();
    let allowed = !t.ever_tried || (tried_without_file && !input.is_empty());
    if !allowed && t.input != input {
        logger.warn(
            "easy_logging.go:140",
            &format!(
                "Easy logging will not be configured for CLIENT_CONFIG_FILE={input} because it was previously configured for a different client config"
            ),
            None,
        );
    }
    allowed
}

/// `toLogLevel`.
fn to_log_level(s: &str) -> std::result::Result<String, String> {
    let upper = crate::gofmt::to_upper(s);
    match upper.as_str() {
        "OFF" | "ERROR" | "WARN" | "INFO" | "DEBUG" | "TRACE" => Ok(upper),
        _ => Err(format!("unknown log level: {s}")),
    }
}

/// `ClientConfigCommonProps`.
#[derive(Debug, Default)]
struct ClientConfig {
    log_level: String,
    log_path: String,
}

/// `getClientConfig`: the configuration and its path, `None` when no file was found.
fn get_client_config(
    logger: &Logger,
    input: &str,
) -> std::result::Result<Option<(ClientConfig, String)>, String> {
    let dirs = predefined_dirs(logger);
    let path = find_client_config_file_path(logger, input, &dirs)?;
    if path.is_empty() {
        return Ok(None);
    }
    let c = parse_client_configuration(logger, &path)
        .map_err(|e| format!("parsing client config failed: {e}"))?;
    Ok(Some((c, path)))
}

fn find_client_config_file_path(
    logger: &Logger,
    input: &str,
    dirs: &[String],
) -> std::result::Result<String, String> {
    if !input.is_empty() {
        logger.info(
            "client_configuration.go:43",
            &format!("Using client configuration path from a connection string: {input}"),
            None,
        );
        return Ok(input.to_string());
    }
    let env = getenv("SF_CLIENT_CONFIG_FILE");
    if !env.is_empty() {
        logger.info(
            "client_configuration.go:48",
            &format!("Using client configuration path from an environment variable: {env}"),
            None,
        );
        return Ok(env);
    }
    for dir in dirs {
        let file = datasource_rs::gopath::join(&[dir, "sf_client_config.json"]);
        match std::fs::metadata(go_path(&file)) {
            Ok(_) => {
                logger.info(
                    "client_configuration.go:62",
                    &format!("Using client configuration from a default directory: {file}"),
                    None,
                );
                return Ok(file);
            }
            Err(e) if gosys::osfile::is_not_exist(&e) => {}
            Err(e) => {
                return Err(format!(
                    "error while searching for client config in directory: {dir}, err: {}",
                    path_error("stat", &file, &e)
                ));
            }
        }
        logger.debug(
            "client_configuration.go:65",
            &format!("No client config found in directory: {dir}"),
            None,
        );
    }
    logger.info(
        "client_configuration.go:67",
        "No client config file found in default directories",
        None,
    );
    Ok(String::new())
}

/// The OS path of a Go string (escapes back to bytes on Unix).
pub fn go_path(s: &str) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let b = schema_rs::gostr::unescape(s);
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&b))
    }
    #[cfg(not(unix))]
    {
        std::path::PathBuf::from(s)
    }
}

/// `clientConfigPredefinedDirs`.
fn predefined_dirs(logger: &Logger) -> Vec<String> {
    let mut dirs = Vec::new();
    match std::env::current_exe() {
        Ok(exe) => {
            let s = exe.to_string_lossy().into_owned();
            dirs.push(gosys::filepath::dir(&s));
        }
        Err(e) => logger.warn(
            "client_configuration.go:86",
            &format!(
                "Unable to access the application directory for client configuration search, err: {e}"
            ),
            None,
        ),
    }
    match user_home_dir() {
        Ok(h) => dirs.push(h),
        Err(e) => logger.warn(
            "client_configuration.go:92",
            &format!("Unable to access Home directory for client configuration search, err: {e}"),
            None,
        ),
    }
    dirs
}

/// `getFileContents` (posix: `O_RDONLY|O_NOFOLLOW`, permission bits, owner; windows:
/// `os.ReadFile`).
fn get_file_contents(path: &str) -> std::result::Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(go_path(path))
            .map_err(|e| path_error("open", path, &e))?;
        let md = f.metadata().map_err(|e| path_error("stat", path, &e))?;
        // Group (5th LSB) or others (2nd LSB) may write.
        if md.mode() & (1 << 4 | 1 << 1) != 0 {
            return Err(format!("incorrect permissions of {path}"));
        }
        if md.uid() != current_uid() {
            return Err(format!("incorrect owner of {path}"));
        }
        let mut b = Vec::new();
        f.read_to_end(&mut b)
            .map_err(|e| path_error("read", path, &e))?;
        Ok(b)
    }
    #[cfg(not(unix))]
    {
        gosys::osfile::read_file(path).map_err(|e| e.text().to_string())
    }
}

/// `user.Current().Uid` (Go's pure `os/user` on Linux and its libSystem lookup on darwin
/// both answer the process's real user id).
#[cfg(unix)]
fn current_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

/// `parseClientConfiguration`.
fn parse_client_configuration(
    logger: &Logger,
    path: &str,
) -> std::result::Result<ClientConfig, String> {
    let body = get_file_contents(path)?;
    let v = crate::gojson::unmarshal_typed(&body, &CLIENT_CONFIG).map_err(|e| e.to_string())?;
    // getUnknownValues: the "common" key exactly, keys lower-cased; Go ranges over a map
    // (random order): the keys are sorted here (D8).
    let raw = crate::gojson::unmarshal_any(&body).unwrap_or(serde_json::Value::Null);
    if let Some(serde_json::Value::Object(common)) = raw.get("common") {
        let mut unknown: Vec<(String, &serde_json::Value)> = Vec::new();
        for (k, x) in common {
            let lk = crate::gofmt::to_lower(k);
            if lk == "log_level" || lk == "log_path" {
                continue;
            }
            match unknown.iter_mut().find(|(n, _)| *n == lk) {
                Some(e) => e.1 = x,
                None => unknown.push((lk, x)),
            }
        }
        unknown.sort_by(|a, b| a.0.cmp(&b.0));
        for (k, x) in unknown {
            logger.warn(
                "client_configuration.go:131",
                &format!(
                    "Unknown configuration entry: {k} with value: {}",
                    go_fmt_s(x)
                ),
                None,
            );
        }
    }
    // Field matching is case-insensitive (`json.Unmarshal`); a later "common" object
    // decodes into the struct already allocated (fields merge), a later null resets the
    // pointer. The decoded value (`unmarshal_typed`) holds that merge.
    let common = match v.get("common") {
        Some(serde_json::Value::Object(m)) => m,
        _ => return Err("common section in client config not found".into()),
    };
    let mut c = ClientConfig::default();
    if let Some(serde_json::Value::String(s)) = common.get("log_level") {
        c.log_level.clone_from(s);
    }
    if let Some(serde_json::Value::String(s)) = common.get("log_path") {
        c.log_path.clone_from(s);
    }
    if !c.log_level.is_empty() {
        to_log_level(&c.log_level)?;
    }
    Ok(c)
}

/// Go's `fmt.Sprintf("%s", v)` of a decoded JSON value (`any`).
pub fn go_fmt_s(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => "%!s(<nil>)".into(),
        serde_json::Value::Bool(b) => format!("%!s(bool={b})"),
        serde_json::Value::Number(n) => {
            let f = n.as_f64().unwrap_or(0.0);
            format!("%!s(float64={})", crate::gofmt::float_v(f))
        }
        serde_json::Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(go_fmt_s).collect();
            format!("[{}]", parts.join(" "))
        }
        serde_json::Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| format!("{k}:{}", m.get(*k).map(go_fmt_s).unwrap_or_default()))
                .collect();
            format!("map[{}]", parts.join(" "))
        }
    }
}

use crate::gojson::{GoType, StructDef};

static CLIENT_CONFIG_COMMON: StructDef = StructDef {
    name: "ClientConfigCommonProps",
    type_string: "gosnowflake.ClientConfigCommonProps",
    fields: &[("log_level", GoType::Str), ("log_path", GoType::Str)],
};
static CLIENT_CONFIG_COMMON_PTR: GoType = GoType::Struct(&CLIENT_CONFIG_COMMON);
static CLIENT_CONFIG_DEF: StructDef = StructDef {
    name: "ClientConfig",
    type_string: "gosnowflake.ClientConfig",
    fields: &[("common", GoType::Ptr(&CLIENT_CONFIG_COMMON_PTR))],
};
static CLIENT_CONFIG: GoType = GoType::Struct(&CLIENT_CONFIG_DEF);

/// `getLogPath`.
fn get_log_path(logger: &Logger, log_path: &str) -> std::result::Result<String, String> {
    let mut base = log_path.to_string();
    if log_path.is_empty() {
        base = user_home_dir()
            .map_err(|e| format!("user home directory is not accessible, err: {e}"))?;
        logger.warn(
            "easy_logging.go:161",
            &format!(
                "LogPath in client config not found. Using user home directory as a default value: {base}"
            ),
            None,
        );
    }
    let with_go = datasource_rs::gopath::join(&[&base, "go"]);
    let exists = match std::fs::metadata(go_path(&with_go)) {
        Ok(m) => m.is_dir(),
        Err(e) if gosys::osfile::is_not_exist(&e) => false,
        Err(e) => return Err(path_error("stat", &with_go, &e)),
    };
    if !exists {
        mkdir_all(&with_go, 0o700)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let md =
            std::fs::metadata(go_path(&with_go)).map_err(|e| path_error("stat", &with_go, &e))?;
        let perm = md.permissions().mode() & 0o777;
        if perm != 0o700 {
            logger.warn(
                "easy_logging.go:179",
                &format!(
                    "Log directory: {with_go} could potentially be accessed by others. Directory chmod: 0{perm:o}"
                ),
                None,
            );
        }
    }
    Ok(with_go)
}

/// `os.MkdirAll(path, perm)` (`perm` is only applied on Unix, as Go's).
#[cfg_attr(not(unix), allow(clippy::only_used_in_recursion))]
pub fn mkdir_all(path: &str, perm: u32) -> std::result::Result<(), String> {
    match std::fs::metadata(go_path(path)) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(gosys::oserror::path_error_text(
                "mkdir",
                path,
                &gosys::errno::errno_text(gosys::errno::consts::ENOTDIR)
                    .unwrap_or_else(|| "not a directory".into()),
            ));
        }
        Err(_) => {}
    }
    // The parent: strip trailing separators, then the last element.
    let b = path.as_bytes();
    let mut i = b.len();
    while i > 0 && is_sep(b[i - 1]) {
        i -= 1;
    }
    let mut j = i;
    while j > 0 && !is_sep(b[j - 1]) {
        j -= 1;
    }
    if j > 1 {
        let parent = &path[..j - 1];
        mkdir_all(parent, perm)?;
    }
    let r = {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(perm);
        }
        b.create(go_path(path))
    };
    if let Err(e) = r {
        if std::fs::symlink_metadata(go_path(path)).is_ok_and(|m| m.is_dir()) {
            return Ok(());
        }
        return Err(path_error("mkdir", path, &e));
    }
    Ok(())
}

fn is_sep(c: u8) -> bool {
    c == b'/' || (cfg!(windows) && c == b'\\')
}

/// `reconfigureEasyLogging`.
fn reconfigure(logger: &Logger, level: &str, log_path: &str) -> std::result::Result<(), String> {
    let l = match crate::log::parse_tracing(level) {
        crate::log::Tracing::Level(l) => l,
        crate::log::Tracing::Unknown(e) => return Err(e),
    };
    let output = if log_path.eq_ignore_ascii_case("STDOUT") {
        crate::log::Output::Stdout
    } else {
        let file = datasource_rs::gopath::join(&[log_path, "snowflake.log"]);
        let mut o = std::fs::OpenOptions::new();
        o.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o640);
        }
        let f = o
            .open(go_path(&file))
            .map_err(|e| path_error("open", &file, &e))?;
        crate::log::Output::File(std::sync::Arc::new(f))
    };
    logger.replace(l, output);
    Ok(())
}
