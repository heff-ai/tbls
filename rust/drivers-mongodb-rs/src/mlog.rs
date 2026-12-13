//! mongo-go-driver's logger (`internal/logger`, v1.17.10): user-configurable logging of the
//! command, topology, server selection and connection components (ADR-019: a feature).
//!
//! `MONGODB_LOG_ALL`, `MONGODB_LOG_COMMAND`, `MONGODB_LOG_TOPOLOGY`,
//! `MONGODB_LOG_SERVER_SELECTION` and `MONGODB_LOG_CONNECTION` set the levels (`ParseLevel`:
//! `off`, or a syslog level name, any case: `debug`/`trace` are debug, the others info;
//! `MONGODB_LOG_ALL` overrides the others); `MONGODB_LOG_PATH` picks the sink (`stderr`,
//! `stdout` in any case, or a file opened `O_APPEND|O_CREATE|O_RDWR`, mode 0666; default
//! stderr); `MONGODB_LOG_MAX_DOCUMENT_LENGTH` the command truncation width (default 1000).
//! Each event is one JSON object per line (`json.Encoder` of a map: keys sorted, HTML
//! characters escaped) with `timestamp` (Unix nanoseconds) and `message`.
//!
//! As in Go there are two loggers: the topology's (created on every connect, whatever the
//! variables, so a `MONGODB_LOG_PATH` file is always opened or created) and the client's
//! (command messages; created only when a component variable is non-empty).

use std::io::Write;

/// `logger.Level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Off = 0,
    Info = 1,
    Debug = 2,
}

/// `logger.Component`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    All = 0,
    Command = 1,
    Topology = 2,
    ServerSelection = 3,
    Connection = 4,
}

/// The component variables, indexed by [`Component`].
const COMPONENT_VARS: [&str; 5] = [
    "MONGODB_LOG_ALL",
    "MONGODB_LOG_COMMAND",
    "MONGODB_LOG_TOPOLOGY",
    "MONGODB_LOG_SERVER_SELECTION",
    "MONGODB_LOG_CONNECTION",
];

/// A logged value (what the Go call sites pass: strings, integers, booleans, nil pointers).
#[derive(Debug, Clone, PartialEq)]
pub enum V {
    S(String),
    I(i64),
    U(u64),
    B(bool),
    Null,
}

impl From<&str> for V {
    fn from(s: &str) -> V {
        V::S(s.to_string())
    }
}

impl From<String> for V {
    fn from(s: String) -> V {
        V::S(s)
    }
}

impl From<i64> for V {
    fn from(i: i64) -> V {
        V::I(i)
    }
}

impl From<bool> for V {
    fn from(b: bool) -> V {
        V::B(b)
    }
}

/// Keys and values in call order (a later duplicate key wins, as in Go's map).
pub type Kv = Vec<(&'static str, V)>;

enum Sink {
    Stderr,
    Stdout,
    File(std::fs::File),
    /// Tests: events collected in memory.
    Memory(std::sync::Arc<std::sync::Mutex<Vec<String>>>),
}

/// `logger.Logger`.
pub struct Logger {
    levels: [Level; 5],
    sink: Sink,
    /// `MaxDocumentLength`: the command/reply truncation width.
    pub max_document_length: u32,
}

fn var(k: &str) -> std::ffi::OsString {
    std::env::var_os(k).unwrap_or_default()
}

/// `logger.ParseLevel` (`strings.EqualFold` with the ASCII literals: no other character
/// folds to one of their letters).
pub fn parse_level(v: &std::ffi::OsStr) -> Level {
    let v = v.to_string_lossy();
    const INFO: [&str; 7] = [
        "emergency",
        "alert",
        "critical",
        "error",
        "warning",
        "notice",
        "info",
    ];
    if INFO.iter().any(|l| v.eq_ignore_ascii_case(l)) {
        Level::Info
    } else if v.eq_ignore_ascii_case("debug") || v.eq_ignore_ascii_case("trace") {
        Level::Debug
    } else {
        Level::Off
    }
}

/// `logger.EnvHasComponentVariables`.
pub fn env_has_component_variables() -> bool {
    COMPONENT_VARS.iter().any(|k| !var(k).is_empty())
}

/// `os.OpenFile(path, O_APPEND|O_CREATE|O_RDWR, 0666)`; Go's `*PathError` text on failure.
fn open_log_file(path: &std::ffi::OsStr) -> Result<std::fs::File, String> {
    let mut o = std::fs::OpenOptions::new();
    o.append(true).create(true).read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o666);
    }
    let shown = path.to_string_lossy();
    if shown.contains('\0') {
        let e = std::io::Error::from(std::io::ErrorKind::InvalidInput);
        let (Ok(t) | Err(t)) = gosys::oserror::path_error_any("open", &shown, &e);
        return Err(t);
    }
    o.open(path).map_err(|e| {
        let (Ok(t) | Err(t)) = gosys::oserror::path_error_any("open", &shown, &e);
        t
    })
}

impl Logger {
    /// `logger.New(nil, 0, nil)`: the levels from the environment, the sink from
    /// `MONGODB_LOG_PATH` (`unable to open log file: <PathError>` when the file cannot be
    /// opened).
    pub fn from_env() -> Result<Logger, String> {
        // selectComponentLevels: MONGODB_LOG_ALL, when set, gives every component its level.
        let all = var("MONGODB_LOG_ALL");
        let mut levels = [Level::Off; 5];
        for (i, k) in COMPONENT_VARS.iter().enumerate() {
            levels[i] = if all.is_empty() {
                parse_level(&var(k))
            } else {
                parse_level(&all)
            };
        }
        // selectMaxDocumentLength: strconv.ParseUint(v, 10, 32).
        let max_document_length = var("MONGODB_LOG_MAX_DOCUMENT_LENGTH")
            .to_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(1000);
        // selectLogSink.
        let path = var("MONGODB_LOG_PATH");
        let lower = path.to_string_lossy().to_lowercase();
        let sink = if lower == "stderr" {
            Sink::Stderr
        } else if lower == "stdout" {
            Sink::Stdout
        } else if !path.is_empty() {
            Sink::File(open_log_file(&path).map_err(|e| format!("unable to open log file: {e}"))?)
        } else {
            Sink::Stderr
        };
        Ok(Logger {
            levels,
            sink,
            max_document_length,
        })
    }

    /// A logger that collects its lines (tests).
    pub fn memory(
        levels: [Level; 5],
        lines: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) -> Logger {
        Logger {
            levels,
            sink: Sink::Memory(lines),
            max_document_length: 1000,
        }
    }

    /// `LevelComponentEnabled`.
    pub fn enabled(&self, level: Level, c: Component) -> bool {
        level != Level::Off
            && (self.levels[c as usize] >= level || self.levels[Component::All as usize] >= level)
    }

    /// `Logger.Print` through `IOSink.Info`: one JSON line, keys sorted.
    pub fn print(&self, level: Level, c: Component, msg: &str, kv: Kv) {
        if !self.enabled(level, c) {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
        let mut map: Vec<(&str, V)> = vec![("timestamp", V::I(now)), ("message", msg.into())];
        for (k, v) in kv {
            map.retain(|(k2, _)| *k2 != k);
            map.push((k, v));
        }
        map.sort_by(|a, b| a.0.cmp(b.0));
        let mut line = String::from("{");
        for (i, (k, v)) in map.iter().enumerate() {
            if i > 0 {
                line.push(',');
            }
            gcpauth::gojson::append_string(&mut line, k);
            line.push(':');
            match v {
                V::S(s) => gcpauth::gojson::append_string(&mut line, s),
                V::I(n) => line.push_str(&n.to_string()),
                V::U(n) => line.push_str(&n.to_string()),
                V::B(b) => line.push_str(if *b { "true" } else { "false" }),
                V::Null => line.push_str("null"),
            }
        }
        line.push_str("}\n");
        // Encode's write error is ignored (a closed stdout/stderr pipe still kills, as Go's
        // os.File does).
        match &self.sink {
            Sink::Stderr => gostdio::print(gostdio::Stream::Stderr, line.as_bytes()),
            Sink::Stdout => gostdio::print(gostdio::Stream::Stdout, line.as_bytes()),
            Sink::File(f) => {
                let mut f: &std::fs::File = f;
                let _ = f.write_all(line.as_bytes());
            }
            Sink::Memory(m) => {
                if let Ok(mut m) = m.lock() {
                    m.push(line);
                }
            }
        }
    }
}

/// `logger.truncate` + `FormatMessage`: at most `width` bytes, cut before a split UTF-8
/// sequence, then `...`; an empty message is `{}`.
pub fn format_message(msg: &str, width: u32) -> String {
    if msg.is_empty() {
        return "{}".to_string();
    }
    let width = width as usize;
    if width == 0 {
        return String::new();
    }
    if msg.len() <= width {
        return msg.to_string();
    }
    let b = &msg.as_bytes()[..width];
    let last = b[b.len() - 1];
    let cut = if last & 0xC0 == 0xC0 {
        b.len() - 1
    } else if last & 0xC0 == 0x80 {
        match b.iter().rposition(|&x| x & 0xC0 == 0xC0) {
            Some(i) => i,
            None => b.len(),
        }
    } else {
        b.len()
    };
    let mut s = String::from_utf8_lossy(&b[..cut]).into_owned();
    s.push_str("...");
    s
}

/// `net.SplitHostPort(addr)` (the whole address as the host when it fails) and
/// `strconv.ParseInt(port, 10, 32)` (`None` when that fails).
pub fn host_port(addr: &str) -> (String, Option<i64>) {
    match gonet::dial::split_host_port(addr) {
        Ok((h, p)) => (h, parse_port(&p)),
        Err(_) => (addr.to_string(), None),
    }
}

/// `strconv.ParseInt(s, 10, 32)`.
fn parse_port(p: &str) -> Option<i64> {
    let digits = p.strip_prefix(['+', '-']).unwrap_or(p);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p.parse::<i64>()
        .ok()
        .filter(|n| (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(n))
}

/// `serverHost` and, when the port parses, `serverPort` (SerializeConnection order).
pub fn host_kv(kv: &mut Kv, addr: &str) {
    let (h, p) = host_port(addr);
    kv.push(("serverHost", V::S(h)));
    if let Some(p) = p {
        kv.push(("serverPort", V::I(p)));
    }
}

/// `primitive.NewObjectID()`: seconds since the epoch, a per-process random value and a
/// counter that starts at a random value.
pub fn new_object_id() -> [u8; 12] {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU32, Ordering};
    static PROCESS: OnceLock<[u8; 5]> = OnceLock::new();
    static COUNTER: OnceLock<AtomicU32> = OnceLock::new();
    let process = PROCESS.get_or_init(|| {
        let mut b = [0u8; 5];
        let _ = getrandom::getrandom(&mut b);
        b
    });
    let counter = COUNTER.get_or_init(|| {
        let mut b = [0u8; 4];
        let _ = getrandom::getrandom(&mut b);
        AtomicU32::new(u32::from_le_bytes(b))
    });
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32);
    let n = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    let mut id = [0u8; 12];
    id[..4].copy_from_slice(&secs.to_be_bytes());
    id[4..9].copy_from_slice(process);
    id[9..].copy_from_slice(&n.to_be_bytes()[1..]);
    id
}

/// An ObjectID's `Hex()`.
pub fn hex(id: &[u8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// `Duration.Milliseconds()`.
pub fn millis(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// The two loggers of a client.
pub struct Loggers {
    /// The topology's (topology, server selection, connection components).
    pub topology: Logger,
    /// The client's (command component); `None` without component variables.
    pub client: Option<Logger>,
}

impl Loggers {
    /// Loggers that log nothing (tests and the topology unit tests).
    pub fn off() -> Loggers {
        Loggers {
            topology: Logger {
                levels: [Level::Off; 5],
                sink: Sink::Stderr,
                max_document_length: 1000,
            },
            client: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_and_truncation() {
        assert_eq!(parse_level("DEBUG".as_ref()), Level::Debug);
        assert_eq!(parse_level("Trace".as_ref()), Level::Debug);
        assert_eq!(parse_level("notice".as_ref()), Level::Info);
        assert_eq!(parse_level("verbose".as_ref()), Level::Off);
        assert_eq!(format_message("", 5), "{}");
        assert_eq!(format_message("abcdef", 3), "abc...");
        assert_eq!(format_message("abc", 0), "");
        // A cut inside "é" (2 bytes) drops the partial sequence.
        assert_eq!(format_message("aé", 2), "a...");
        // Go steps back to the lead byte of the last whole character too (`truncate`).
        assert_eq!(format_message("aéb", 3), "a...");
        assert_eq!(
            host_port("localhost:27017"),
            ("localhost".into(), Some(27017))
        );
        assert_eq!(
            host_port("/tmp/mongodb-27017.sock"),
            ("/tmp/mongodb-27017.sock".into(), None)
        );
        assert_eq!(host_port("[::1]:27017"), ("::1".into(), Some(27017)));
    }

    #[test]
    fn json_lines_sorted_and_escaped() {
        let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let l = Logger::memory(
            [Level::Off, Level::Off, Level::Debug, Level::Off, Level::Off],
            lines.clone(),
        );
        assert!(l.enabled(Level::Debug, Component::Topology));
        assert!(!l.enabled(Level::Info, Component::Command));
        l.print(
            Level::Debug,
            Component::Topology,
            "Starting topology monitoring",
            vec![
                ("topologyId", "a<b>&".into()),
                ("zeta", V::Null),
                ("awaited", true.into()),
            ],
        );
        l.print(Level::Debug, Component::Command, "not logged", vec![]);
        let got = lines.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        let line = &got[0];
        assert!(line.starts_with(
            "{\"awaited\":true,\"message\":\"Starting topology monitoring\",\"timestamp\":"
        ));
        assert!(line.ends_with(",\"topologyId\":\"a\\u003cb\\u003e\\u0026\",\"zeta\":null}\n"));
    }
}
