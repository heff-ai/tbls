//! lib/pq `conn.go`, `ssl.go`, `error.go` and `rows.go` for one connection: dial (several
//! hosts, `hostaddr`, `connect_timeout`), SSL negotiation (`postgres` or `direct`) and TLS
//! (Go's `crypto/tls` and `crypto/x509` from `gohttp`), startup and authentication,
//! `target_session_attrs`, `Ping`, and queries with the simple protocol (no arguments) or the
//! extended protocol (`$n` arguments, or lib/pq's binary-parameters mode), with lib/pq's
//! result decoding (`decode`, text and binary formats), exactly as lib/pq sends and reads them.
//!
//! [`Db`] is database/sql's `*sql.DB` as tbls uses it: a pool of these connections (at most
//! two idle, the most recently used first) and `Query` with database/sql's bounded retries
//! when lib/pq reports `driver.ErrBadConn` (two attempts on a pooled or new connection, then
//! one on a new connection; `driver: bad connection` when all fail). `Ping` is not retried.

use gonet::unix::UnixStream;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use schema_rs::{Error, Result};

use gohttp::tls;

use crate::pq::buf::ReadBuf;
use crate::pq::config::{Config, Env, new_config, pq_home};
use crate::pq::scram;
use crate::pq::ssl::{from_http, tls_upgrade};
use crate::pq::value::{self, Session, Value};
use crate::pq::{crash, go, go_text, quote};

/// lib/pq `ErrSSLNotSupported`.
const ERR_SSL_NOT_SUPPORTED: &str = "pq: SSL is not enabled on the server";

/// `driver.ErrBadConn`.
pub const ERR_BAD_CONN: &str = "driver: bad connection";

/// lib/pq `proto.MaxErrlen`.
const MAX_ERRLEN: usize = 30_000;

/// Type OIDs lib/pq reads in binary format from prepared statements (`decideColumnFormats`).
const BINARY_RESULT_OIDS: &[u32] = &[17, 20, 23, 21, 2950];

/// An `ErrorResponse` (lib/pq `*pq.Error`, the fields its `Error()` uses). The texts are Go's
/// bytes (escaped where not UTF-8, ADR-018).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgError {
    pub severity: String,
    pub code: String,
    pub message: String,
    pub position: String,
}

impl PgError {
    /// lib/pq `parseError`; `Err` is the value lib/pq's `readBuf` panics with when a field
    /// has no NUL terminator or the final NUL is missing.
    pub fn parse(body: &[u8]) -> std::result::Result<PgError, String> {
        let mut r = ReadBuf::new(body);
        let mut e = PgError::default();
        loop {
            let t = r.byte()?;
            if t == 0 {
                break;
            }
            let msg = go_text(r.string()?);
            match t {
                b'S' => e.severity = msg,
                b'C' => e.code = msg,
                b'M' => e.message = msg,
                b'P' => e.position = msg,
                _ => {}
            }
        }
        Ok(e)
    }

    /// lib/pq `(*Error).Fatal()`.
    pub fn fatal(&self) -> bool {
        self.severity == "FATAL"
    }

    /// lib/pq `(*Error).Error()`; `query` is set when the error went through
    /// `handleError(err, query)`.
    pub fn text(&self, query: &str) -> String {
        let mut msg = self.message.clone();
        if !query.is_empty()
            && !self.position.is_empty()
            && let Ok(pos) = self.position.parse::<i64>()
        {
            let lines: Vec<&str> = query.split('\n').collect();
            let (line, col) = pos_to_line(pos, &lines);
            if lines.len() == 1 {
                msg.push_str(&format!(" at column {col}"));
            } else {
                msg.push_str(&format!(" at position {line}:{col}"));
            }
        }
        if !self.code.is_empty() {
            return format!("pq: {msg} ({})", self.code);
        }
        format!("pq: {msg}")
    }
}

/// lib/pq `posToLine`.
fn pos_to_line(pos: i64, lines: &[&str]) -> (i64, i64) {
    let mut read: i64 = 0;
    let mut line: i64 = 0;
    let mut col: i64 = 0;
    for l in lines {
        line += 1;
        let ll = l.chars().count() as i64 + 1;
        if read + ll >= pos {
            col = (pos - read).max(1);
            break;
        }
        read += ll;
    }
    (line, col)
}

/// How a lib/pq call failed, before `handleError` decides what database/sql sees.
#[derive(Debug)]
pub(crate) enum Fail {
    /// An error lib/pq returns as is (its `fmt.Errorf` texts).
    Go(String),
    /// `io.EOF` or `io.ErrUnexpectedEOF` (`handleError`: `driver.ErrBadConn`).
    Eof(&'static str),
    /// A `*net.OpError` (`handleError` marks the connection bad and returns it).
    Net(String),
    /// A write that sent nothing (`safeRetryError`: `driver.ErrBadConn`).
    SafeRetry(String),
    /// An `ErrorResponse` (`driver.ErrBadConn` when FATAL).
    Server(PgError),
    /// Go panics (lib/pq's `readBuf` on a malformed message, `textDecode` of an empty bool).
    Panic(String),
    /// Another crate's answer, carried as is.
    Err(Error),
}

type R<T> = std::result::Result<T, Fail>;

impl From<String> for Fail {
    /// A `readBuf` panic.
    fn from(p: String) -> Fail {
        Fail::Panic(p)
    }
}

impl Fail {
    /// The error `Connector.open` sees while connecting (no `handleError` there).
    fn connecting(self) -> Error {
        match self {
            Fail::Go(t) | Fail::Net(t) | Fail::SafeRetry(t) => go(t),
            Fail::Eof(t) => go(t),
            Fail::Server(e) => go(e.text("")),
            Fail::Panic(p) => crash(p),
            Fail::Err(e) => e,
        }
    }
}

/// A TCP stream with Go's connection deadline (`SetDeadline`, set while connecting when
/// `connect_timeout` is given): every read and write gets the time left.
#[derive(Debug)]
pub(crate) struct DeadlineTcp {
    stream: TcpStream,
    addrs: Option<(SocketAddr, SocketAddr)>,
    deadline: Option<Instant>,
}

impl DeadlineTcp {
    fn new(stream: TcpStream) -> DeadlineTcp {
        let addrs = match (stream.local_addr(), stream.peer_addr()) {
            (Ok(l), Ok(r)) => Some((l, r)),
            _ => None,
        };
        DeadlineTcp {
            stream,
            addrs,
            deadline: None,
        }
    }

    /// Sets the socket timeouts to what is left before the deadline; `Err` when it passed.
    fn arm(&self) -> std::io::Result<()> {
        let Some(d) = self.deadline else {
            return Ok(());
        };
        let left = d.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.set_write_timeout(Some(left))
    }

    fn set_deadline(&mut self, d: Option<Instant>) -> std::io::Result<()> {
        self.deadline = d;
        if d.is_none() {
            self.stream.set_read_timeout(None)?;
            self.stream.set_write_timeout(None)?;
        }
        Ok(())
    }
}

impl Read for DeadlineTcp {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineTcp {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// The stream under TLS: TCP, or a UNIX socket (lib/pq upgrades whatever `net.Conn` it
/// dialed when the server answers `S`).
#[derive(Debug)]
pub(crate) enum Plain {
    Tcp(DeadlineTcp),
    Unix(UnixStream, String),
}

impl Plain {
    fn set_deadline(&mut self, d: Option<Instant>) -> std::io::Result<()> {
        match self {
            Plain::Tcp(s) => s.set_deadline(d),
            Plain::Unix(s, _) => {
                let left = d.map(|d| {
                    d.saturating_duration_since(Instant::now())
                        .max(Duration::from_nanos(1))
                });
                s.set_read_timeout(left)?;
                s.set_write_timeout(left)
            }
        }
    }

    /// Go's `net.OpError` prefix (`read tcp L->R`, `read unix @->/path`).
    fn op_prefix(&self, op: &str) -> String {
        match self {
            Plain::Tcp(s) => match s.addrs {
                Some((l, r)) => format!(
                    "{op} tcp {}->{}",
                    gonet::ip::sockaddr_string(&l),
                    gonet::ip::sockaddr_string(&r)
                ),
                None => format!("{op} tcp"),
            },
            // An unnamed client socket: linux reports the local name `@`.
            Plain::Unix(_, path) if cfg!(target_os = "linux") => format!("{op} unix @->{path}"),
            Plain::Unix(_, path) => format!("{op} unix {path}"),
        }
    }
}

impl Read for Plain {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Plain::Tcp(s) => s.read(buf),
            Plain::Unix(s, _) => s.read(buf),
        }
    }
}

impl Write for Plain {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Plain::Tcp(s) => s.write(buf),
            Plain::Unix(s, _) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Plain::Tcp(s) => s.flush(),
            Plain::Unix(s, _) => s.flush(),
        }
    }
}

impl tls::Socket for Plain {
    fn addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        match self {
            Plain::Tcp(s) => s.addrs,
            Plain::Unix(..) => None,
        }
    }
}

enum Stream {
    Plain(Plain),
    Tls(Box<tls::Conn<Plain>>),
    /// Only while the stream moves under TLS.
    Closed,
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Stream::Plain(Plain::Tcp(_)) => "Tcp",
            Stream::Plain(Plain::Unix(..)) => "Unix",
            Stream::Tls(_) => "Tls",
            Stream::Closed => "Closed",
        })
    }
}

fn closed() -> std::io::Error {
    std::io::Error::other("use of closed network connection")
}

impl Stream {
    fn set_deadline(&mut self, d: Option<Instant>) -> std::io::Result<()> {
        match self {
            Stream::Plain(p) => p.set_deadline(d),
            Stream::Tls(s) => s.get_mut().set_deadline(d),
            Stream::Closed => Err(closed()),
        }
    }

    fn plain(&self) -> Option<&Plain> {
        match self {
            Stream::Plain(p) => Some(p),
            Stream::Tls(s) => Some(s.get_ref()),
            Stream::Closed => None,
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(p) => p.read(buf),
            Stream::Tls(s) => s.read(buf),
            Stream::Closed => Err(closed()),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(p) => p.write(buf),
            Stream::Tls(s) => s.write(buf),
            Stream::Closed => Err(closed()),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Plain(p) => p.flush(),
            Stream::Tls(s) => s.flush(),
            Stream::Closed => Err(closed()),
        }
    }
}

/// lib/pq `proto.ResponseCode.String()`.
fn response_code(t: u8) -> String {
    let name = match t {
        b'1' => "ParseComplete",
        b'2' => "BindComplete",
        b'3' => "CloseComplete",
        b'A' => "NotificationResponse",
        b'C' => "CommandComplete",
        b'D' => "DataRow",
        b'E' => "ErrorResponse",
        b'G' => "CopyInResponse",
        b'H' => "CopyOutResponse",
        b'I' => "EmptyQueryResponse",
        b'K' => "BackendKeyData",
        b'N' => "NoticeResponse",
        b'R' => "AuthRequest",
        b'S' => "ParamStatus",
        b'T' => "RowDescription",
        b'V' => "FunctionCallResponse",
        b'W' => "CopyBothResponse",
        b'Z' => "ReadyForQuery",
        b'n' => "NoData",
        b's' => "PortalSuspended",
        b't' => "ParamDescription",
        b'v' => "NegotiateProtocolVersion",
        b'c' => "CopyDone",
        b'd' => "CopyData",
        _ => "<unknown>",
    };
    let c = if t <= 0x1f || t == 0x7f {
        format!("0x{t:02x}")
    } else {
        // Go `string(r)` of a byte: the rune U+00XX.
        char::from(t).to_string()
    };
    format!("({c}) {name}")
}

/// `%q` of a `proto.ResponseCode` (it has a `String` method).
fn q_response_code(t: u8) -> String {
    quote(&response_code(t)).unwrap_or_default()
}

/// lib/pq `proto.AuthCode.String()`.
fn auth_code(code: i32) -> String {
    let name = match code {
        0 => "ok",
        1 => "krb4",
        2 => "krb5",
        3 => "password",
        4 => "crypt",
        5 => "md5",
        7 => "GDD",
        8 => "GSSCont",
        9 => "SSPI",
        10 => "SASL",
        11 => "SASLCont",
        12 => "SASLFin",
        _ => "<unknown>",
    };
    format!("{name} ({code})")
}

/// A lib/pq connection.
#[derive(Debug)]
pub struct Conn {
    r: BufReader<Stream>,
    /// A TLS handshake error Go only sees when `startup` first writes (lib/pq's upgrade
    /// returns `tls.Client` without a handshake unless it verifies the CA itself).
    deferred: Option<Error>,
    /// While connecting (`ssl` and `startup`) errors go to `Connector.open` as they are;
    /// afterwards through lib/pq's `handleError`.
    connecting: bool,
    /// `in_hot_standby` and `default_transaction_read_only` from ParameterStatus.
    in_hot_standby: Option<bool>,
    default_transaction_read_only: Option<bool>,
    /// lib/pq `binary_parameters` and `disable_prepared_binary_result`.
    binary_parameters: bool,
    disable_prepared_binary_result: bool,
    /// `parameterStatus.currentLocation` (the session `TimeZone`).
    session: Session,
    /// lib/pq `cn.err` is set: database/sql closes the connection when it comes back.
    bad: bool,
    /// The last error this connection reported was `driver.ErrBadConn` (database/sql
    /// retries the call on another connection).
    bad_conn: bool,
    /// The configuration and environment this connection was opened with: database/sql
    /// opens more pooled connections with them ([`Db`]).
    origin: Option<Box<(Config, Env)>>,
}

/// Where the `.pgpass` warnings go: stderr, like lib/pq's `pqutil.WarnFD`, unless a caller
/// asked to collect them ([`defer_warnings`]).
static WARNINGS: std::sync::Mutex<Option<Vec<String>>> = std::sync::Mutex::new(None);

/// Collect lib/pq's stderr warnings instead of printing them; [`take_warnings`] returns
/// them.
pub fn defer_warnings() {
    if let Ok(mut w) = WARNINGS.lock() {
        w.get_or_insert_with(Vec::new);
    }
}

/// The warnings collected since [`defer_warnings`] (each ends with a newline).
pub fn take_warnings() -> Vec<String> {
    WARNINGS
        .lock()
        .ok()
        .and_then(|mut w| w.as_mut().map(std::mem::take))
        .unwrap_or_default()
}

/// lib/pq's `fmt.Fprintf(pqutil.WarnFD, ...)` (only the unix permission warning uses it): Go's write to stderr (gostdio), after the
/// init-time log lines Go prints first.
#[cfg_attr(not(unix), allow(dead_code))]
fn warn(msg: &str) {
    if let Ok(mut w) = WARNINGS.lock()
        && let Some(v) = w.as_mut()
    {
        v.push(msg.to_string());
        return;
    }
    goslog::prelude::flush();
    gostdio::print(gostdio::Stream::Stderr, &schema_rs::gostr::unescape(msg));
}

/// `bufio.Scanner.Text()` lines as lib/pq's `pgpass.splitFields` sees them: `for range`
/// over a line yields U+FFFD for each byte that is not UTF-8, and `string(f)` encodes it.
fn rune_text(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    let mut rest = b;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.push_str(s);
                break;
            }
            Err(e) => {
                let (ok, bad) = rest.split_at(e.valid_up_to());
                out.push_str(std::str::from_utf8(ok).unwrap_or_default());
                out.push('\u{FFFD}');
                rest = &bad[1..];
            }
        }
    }
    out
}

/// lib/pq `pqutil.Pgpass` + `pgpass.PasswordFromPgpass`; a permission warning is printed.
fn password_from_pgpass(cfg: &Config, env: &Env) -> Result<String> {
    if !cfg.password.is_empty() {
        return Ok(cfg.password.clone());
    }
    let passfile = if cfg.passfile.is_empty() {
        let home = pq_home(env, false)?;
        if home.is_empty() {
            return Ok(String::new());
        }
        gosys::filepath::join(&[&home, ".pgpass"])
    } else {
        cfg.passfile.clone()
    };
    let os_path = gosys_path(&passfile);
    // Go checks `Perm() & 0x77` (sic: hex) and warns on stderr; not on windows ("the
    // directory is protected").
    #[cfg(unix)]
    let Ok(meta) = std::fs::metadata(&os_path) else {
        return Ok(String::new());
    };
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0x77 != 0 {
        let w = format!(
            "WARNING: password file {} has group or world access; permissions should be u=rw (0600) or less\n",
            quote(&passfile)?
        );
        warn(&w);
        return Ok(String::new());
    }
    let Ok(data) = std::fs::read(&os_path) else {
        return Ok(String::new());
    };
    let host = cfg.host.as_str();
    let port = cfg.port.to_string();
    let socket = host.is_empty() || gosys::filepath::is_abs(host) || host.starts_with('@');
    // `scan.Scan()` stops at a line too long for its buffer (the error is not checked).
    let (lines, _) = crate::pq::config::scan_lines(&data);
    for raw in lines {
        if raw.is_empty() || raw[0] == b'#' {
            continue;
        }
        let line = rune_text(raw);
        let split = split_fields(&line);
        if split.len() != 5 {
            continue;
        }
        let eq = |field: &str, v: &str| field.as_bytes() == &*schema_rs::gostr::unescape(v);
        if (split[0] == "*" || eq(&split[0], host) || (split[0] == "localhost" && socket))
            && (split[1] == "*" || split[1] == port)
            && (split[2] == "*" || eq(&split[2], &cfg.database))
            && (split[3] == "*" || eq(&split[3], &cfg.user))
        {
            return Ok(split[4].clone());
        }
    }
    Ok(String::new())
}

/// The OS path of a Go string (its bytes on unix).
fn gosys_path(p: &str) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&schema_rs::gostr::unescape(p)))
    }
    #[cfg(not(unix))]
    {
        std::path::PathBuf::from(p)
    }
}

/// lib/pq `pgpass.splitFields`.
fn split_fields(s: &str) -> Vec<String> {
    let mut fs = Vec::new();
    let mut f = String::new();
    let mut esc = false;
    for c in s.chars() {
        if esc {
            f.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == ':' {
            fs.push(std::mem::take(&mut f));
        } else {
            f.push(c);
        }
    }
    fs.push(f);
    fs
}

/// The `connect_timeout` as a `Duration` (none when zero or negative).
fn connect_timeout(cfg: &Config) -> Option<Duration> {
    (cfg.connect_timeout_ns > 0)
        .then(|| Duration::from_nanos(u64::try_from(cfg.connect_timeout_ns).unwrap_or(0)))
}

/// lib/pq `dial`: the stream (the deadline is set by the caller).
fn dial(cfg: &Config) -> Result<Stream> {
    let timeout = connect_timeout(cfg);
    let (network, address) = cfg.network();
    if network == "unix" {
        // `net.Dial("unix", address)` (gonet: abstract `@` names on linux and windows).
        return match gonet::unix::dial(&address) {
            Ok(Ok(s)) => Ok(Stream::Plain(Plain::Unix(s, address))),
            Ok(Err(t)) => Err(go(format!("dial unix {address}: {t}"))),
            Err(gonet::Error::Go(t)) => Err(go(t)),
            Err(gonet::Error::Unsupported(t)) => Err(Error::Unsupported(t)),
        };
    }
    // `net.Dialer{}.DialContext` (with the `connect_timeout` context): Go's resolver,
    // address order and `net.OpError` texts, from gonet (`hostaddr` with an IPv6 zone
    // included: `[fe80::1%eth0]:5432`).
    match gonet::dial_tcp(&address, timeout) {
        Ok(s) => Ok(Stream::Plain(Plain::Tcp(DeadlineTcp::new(s)))),
        Err(gonet::Error::Go(t)) => Err(go(t)),
        Err(gonet::Error::Unsupported(t)) => Err(Error::Unsupported(t)),
    }
}

/// A result column (lib/pq `fieldDesc` + name + format).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub oid: u32,
    /// lib/pq `format`: 0 text, 1 binary (anything else panics when decoded).
    pub format: u16,
}

/// The rows of one query as Go's `rows.Next()` loop sees them.
#[derive(Debug, Clone, Default)]
pub struct Rows {
    pub columns: Vec<Column>,
    /// The values `rows.Next` decoded (`driver.Value`s), row by row.
    pub rows: Vec<Vec<Value>>,
    /// The error that ended `rows.Next()` early (Go's `rows.Err()`): a server error after
    /// the first row, a value lib/pq could not decode. tbls' driver never checks it, so the
    /// rows read so far are all it sees.
    pub err: Option<Error>,
    /// Go panics in `rows.Next` after [`Rows::rows`] (a malformed DataRow, an empty bool):
    /// [`Rows::end`] raises it where Go's loop reaches it.
    pub crash: Option<String>,
}

impl Rows {
    /// Where Go's `for rows.Next()` loop asks for the row after the last one: a panic lib/pq
    /// meets there ends Go (ADR-024).
    pub fn end(&self) -> Result<()> {
        match &self.crash {
            Some(p) => Err(crash(p.clone())),
            None => Ok(()),
        }
    }
}

/// One backend message.
struct Msg {
    t: u8,
    body: Vec<u8>,
}

/// lib/pq `writeBuf.string`: the bytes and a NUL, whatever they hold.
fn put_cstr(b: &mut Vec<u8>, s: &str) {
    b.extend_from_slice(&schema_rs::gostr::unescape(s));
    b.push(0);
}

/// lib/pq `writeBuf.wrap`: the type and a 32-bit length (Go's `uint32` conversion).
fn frame(t: u8, body: &[u8]) -> Vec<u8> {
    let len = (body.len() as u64 + 4) as u32;
    let mut m = Vec::with_capacity(body.len() + 5);
    m.push(t);
    m.extend_from_slice(&len.to_be_bytes());
    m.extend_from_slice(body);
    m
}

/// `parsePortalRowDescribe` (`portal`, the server's format codes) or
/// `parseStatementRowDescribe`.
fn row_description(body: &[u8], portal: bool) -> std::result::Result<Vec<Column>, String> {
    let mut r = ReadBuf::new(body);
    let n = r.int16()?;
    let mut cols = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        let name = go_text(r.string()?);
        r.next(6)?;
        let oid = r.oid()?;
        r.int16()?;
        r.int32()?;
        let format = if portal {
            r.int16()? as u16
        } else {
            r.next(2)?;
            0
        };
        cols.push(Column { name, oid, format });
    }
    Ok(cols)
}

impl Conn {
    /// `sql.Open("postgres", dsn)` + `db.Ping()` with lib/pq: parse the DSN, connect
    /// (`Connector.open`), then `Ping` (`simpleQuery(";")`) with database/sql's retries.
    pub fn open(dsn: &str) -> Result<Conn> {
        let env = Env::current()?;
        Self::open_with_env(dsn, &env)
    }

    /// [`Conn::open`] with an explicit environment.
    pub fn open_with_env(dsn: &str, env: &Env) -> Result<Conn> {
        let cfg = new_config(dsn, env)?;
        // db.PingContext: `retry` covers getting the connection only (a new one: none is
        // idle yet); a failing Ping is the answer.
        let mut conn = Self::connect(&cfg, env)?;
        conn.origin = Some(Box::new((cfg, env.clone())));
        conn.ping()?;
        Ok(conn)
    }

    /// lib/pq `conn.Ping`: any failure of `simpleQuery(";")` is `driver.ErrBadConn`.
    fn ping(&mut self) -> Result<()> {
        match self.simple_query(";") {
            Ok(_) => Ok(()),
            Err(Fail::Panic(p)) => Err(crash(p)),
            Err(Fail::Err(e)) => Err(e),
            Err(_) => {
                self.bad = true;
                Err(go(ERR_BAD_CONN))
            }
        }
    }

    /// lib/pq `Connector.open`: every host in turn, with `sslmode` prefer/allow retries and
    /// `target_session_attrs`.
    fn connect(cfg: &Config, env: &Env) -> Result<Conn> {
        let mut tsa = cfg.target_session_attrs.clone();
        let mut rounds = 0;
        loop {
            rounds += 1;
            // (host, port, error) of each failed attempt.
            let mut errs: Vec<(String, u16, String)> = Vec::new();
            for host in cfg.hosts() {
                match Self::connect_host(&host, env, &tsa)? {
                    Ok(conn) => return Ok(conn),
                    Err(e) => errs.push((host.host.clone(), host.port, e)),
                }
            }
            // prefer-standby is treated as standby in checkTSA; no host was a standby:
            // try again in any mode. lib/pq checks c.cfg.TargetSessionAttrs (still
            // prefer-standby), not tsa, so when no host connects at all Go repeats
            // `restartAll` for ever; the port stops after the round in any mode and
            // reports its errors (deterministic, ADR-024 class G).
            if cfg.target_session_attrs == "prefer-standby" && rounds < 2 {
                tsa = "any".into();
                continue;
            }
            if cfg.multi.is_empty() {
                // errors.Unwrap(errs[0]): the error without "connecting to ...".
                let e = errs.into_iter().next().map(|(_, _, e)| e);
                return Err(go(e.unwrap_or_default()));
            }
            let lines: Vec<String> = errs
                .iter()
                .map(|(h, p, e)| format!("connecting to {h}:{p}: {e}"))
                .collect();
            return Err(go(format!(
                "pq: could not connect to any of the hosts:\n{}",
                lines.join("\n")
            )));
        }
    }

    /// One host of `Connector.open` (`restartHost` included): `Ok(Err(text))` when this
    /// host failed with Go's error.
    fn connect_host(
        cfg: &Config,
        env: &Env,
        tsa: &str,
    ) -> Result<std::result::Result<Conn, String>> {
        let mut mode = cfg.ssl_mode.clone();
        loop {
            let mut cfg = cfg.clone();
            cfg.password = password_from_pgpass(&cfg, env)?;
            let timeout = connect_timeout(&cfg);
            // Go takes the deadline before dialing.
            let deadline = timeout.map(|t| Instant::now() + t);
            let mut stream = match dial(&cfg) {
                Ok(s) => s,
                Err(Error::Go(e)) => return Ok(Err(e)),
                Err(e) => return Err(e),
            };
            if deadline.is_some()
                && let Err(e) = stream.set_deadline(deadline)
            {
                return Ok(Err(e.to_string()));
            }
            let mut conn = Conn {
                r: BufReader::new(stream),
                deferred: None,
                connecting: true,
                in_hot_standby: None,
                default_transaction_read_only: None,
                binary_parameters: cfg.binary_parameters,
                disable_prepared_binary_result: cfg.disable_prepared_binary_result,
                session: Session::default(),
                bad: false,
                bad_conn: false,
                origin: None,
            };
            match conn.ssl(&cfg, &mode, env) {
                Err(Error::Go(_)) if mode == "prefer" => {
                    // lib/pq leaves this connection open; the server sees it go away.
                    mode = "disable".into();
                    continue;
                }
                Err(Error::Go(e)) => return Ok(Err(e)),
                Err(e) => return Err(e),
                Ok(()) => {}
            }
            match conn.startup(&cfg).map_err(Fail::connecting) {
                Err(Error::Go(_)) if mode == "allow" => {
                    mode = "require".into();
                    continue;
                }
                Err(Error::Go(e)) => return Ok(Err(e)),
                Err(e) => return Err(e),
                Ok(()) => {}
            }
            conn.connecting = false;
            if let Err(e) = conn.r.get_mut().set_deadline(None) {
                return Ok(Err(e.to_string()));
            }
            match conn.check_tsa(tsa)? {
                Ok(()) => return Ok(Ok(conn)),
                Err(e) => return Ok(Err(e)),
            }
        }
    }

    /// lib/pq `getBool`: the first value of a one-row result, `true` for a `bool` column
    /// that is true or a string column that is `on`; `Ok(Err(text))` is Go's error.
    fn get_bool(&mut self, q: &str) -> Result<std::result::Result<bool, String>> {
        let rows = match self.simple_query(q) {
            Ok(r) => r,
            Err(Fail::Panic(p)) => return Err(crash(p)),
            Err(Fail::Err(e)) => return Err(e),
            Err(f) => return Ok(Err(self.handle(f, q).to_string())),
        };
        // `res.Next(v)` reads the first row (or `io.EOF`).
        let Some(row) = rows.rows.first() else {
            rows.end()?;
            return Ok(Err(rows
                .err
                .as_ref()
                .map_or_else(|| "EOF".to_string(), ToString::to_string)));
        };
        Ok(match row.first() {
            Some(Value::Bool(b)) => Ok(*b),
            Some(Value::Str(s)) => Ok(s.as_slice() == b"on"),
            v => {
                let v = v.cloned().unwrap_or(Value::Nil);
                Err(format!(
                    "parseBool: unknown type {}: {}",
                    v.go_type(),
                    go_text(&v.sprint_v())
                ))
            }
        })
    }

    /// lib/pq `checkTSA`: `Ok(Err(text))` when this server does not qualify.
    fn check_tsa(&mut self, tsa: &str) -> Result<std::result::Result<(), String>> {
        let fail = |s: &str| Ok(Err(s.to_string()));
        macro_rules! get {
            ($e:expr) => {
                match $e? {
                    Ok(b) => b,
                    Err(t) => return Ok(Err(t)),
                }
            };
        }
        match tsa {
            "" | "any" => Ok(Ok(())),
            "read-write" | "read-only" => {
                // getro, then (lib/pq asks twice when the server did not report it).
                let mut readonly = match self.default_transaction_read_only {
                    Some(b) => b,
                    None => get!(self.get_bool("show transaction_read_only")),
                };
                if self.default_transaction_read_only.is_none() {
                    readonly = get!(self.get_bool("show transaction_read_only"));
                }
                if tsa == "read-only" {
                    return if readonly {
                        Ok(Ok(()))
                    } else {
                        fail("session is not read-only")
                    };
                }
                if readonly {
                    return fail("session is read-only");
                }
                let hs = match self.in_hot_standby {
                    Some(b) => b,
                    None => get!(self.get_bool("select pg_catalog.pg_is_in_recovery()")),
                };
                if hs {
                    return fail("server is in hot standby mode");
                }
                Ok(Ok(()))
            }
            "primary" | "standby" | "prefer-standby" => {
                let hs = match self.in_hot_standby {
                    Some(b) => b,
                    None => get!(self.get_bool("select pg_catalog.pg_is_in_recovery()")),
                };
                if (tsa == "standby" || tsa == "prefer-standby") && !hs {
                    return fail("server is not in hot standby mode");
                }
                if tsa == "primary" && hs {
                    return fail("server is in hot standby mode");
                }
                Ok(Ok(()))
            }
            // NewConfig accepts only the values above; Go's `default: panic("unreachable")`.
            _ => Err(crash("unreachable")),
        }
    }

    /// lib/pq `processParameterStatus`.
    fn parameter_status(&mut self, body: &[u8]) -> R<()> {
        let mut r = ReadBuf::new(body);
        let name = r.string()?;
        match name {
            b"server_version" => {
                r.string()?;
            }
            b"TimeZone" => {
                let tz = r.string()?;
                self.session.set_time_zone(tz);
            }
            b"in_hot_standby" | b"default_transaction_read_only" => {
                let value = r.string()?;
                let b = match std::str::from_utf8(value) {
                    Ok(v) => crate::pq::strconv::parse_bool(v).map_err(Fail::Err)?.ok(),
                    Err(_) => None,
                };
                if b.is_some() {
                    if name == b"in_hot_standby" {
                        self.in_hot_standby = b;
                    } else {
                        self.default_transaction_read_only = b;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// lib/pq `conn.ssl`: `ssl(cfg, mode)` builds the `tls.Config` (certificate files are
    /// read and checked first), the SSLRequest is answered (unless `sslnegotiation=direct`),
    /// then the stream moves under TLS.
    fn ssl(&mut self, cfg: &Config, mode: &str, env: &Env) -> Result<()> {
        let Some(up) = tls_upgrade(cfg, mode, env)? else {
            return Ok(());
        };
        if cfg.ssl_negotiation != "direct" {
            let mut req = Vec::with_capacity(8);
            req.extend_from_slice(&8i32.to_be_bytes());
            req.extend_from_slice(&80_877_103i32.to_be_bytes());
            self.send(&req).map_err(Fail::connecting)?;
            // `io.ReadFull(cn.c, scratch[:1])`: one byte from the connection itself, so
            // whatever follows is the TLS layer's.
            let mut b = [0u8; 1];
            loop {
                match self.r.get_mut().read(&mut b) {
                    Ok(0) => return Err(go("EOF")),
                    Ok(_) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(self.read_error(e, 0).connecting()),
                }
            }
            if b[0] != b'S' {
                return Err(go(ERR_SSL_NOT_SUPPORTED));
            }
        }
        let Stream::Plain(plain) = std::mem::replace(self.r.get_mut(), Stream::Closed) else {
            return Err(crate::pq::internal("TLS over TLS"));
        };
        // ADR-031: when the server shares no cipher suite with rustls, a second connection
        // (dial, deadline, SSLRequest again) for Go's ClientHello.
        let deadline = match &plain {
            Plain::Tcp(s) => s.deadline,
            Plain::Unix(..) => connect_timeout(cfg).map(|t| Instant::now() + t),
        };
        let direct = cfg.ssl_negotiation == "direct";
        let mut redial = |_: &tls::HandshakeError| {
            let as_http = |e: Error| match e {
                Error::Go(t) => gohttp::Error::Go(t),
                Error::Unsupported(t) => gohttp::Error::Unsupported(t),
            };
            let again = || -> std::result::Result<Plain, gohttp::Error> {
                let Stream::Plain(mut p) = dial(cfg).map_err(as_http)? else {
                    return Err(gohttp::Error::Go("pq: TLS over TLS".into()));
                };
                p.set_deadline(deadline)
                    .map_err(|e| gohttp::Error::Go(e.to_string()))?;
                if !direct {
                    let mut req = Vec::with_capacity(8);
                    req.extend_from_slice(&8i32.to_be_bytes());
                    req.extend_from_slice(&80_877_103i32.to_be_bytes());
                    // `net.OpError` texts of the second socket.
                    let (w, r) = (p.op_prefix("write"), p.op_prefix("read"));
                    p.write_all(&req)
                        .map_err(|e| gohttp::Error::Go(format!("{w}: {e}")))?;
                    let mut b = [0u8; 1];
                    p.read_exact(&mut b).map_err(|e| match e.kind() {
                        std::io::ErrorKind::UnexpectedEof => gohttp::Error::Go("EOF".into()),
                        _ => gohttp::Error::Go(format!("{r}: {e}")),
                    })?;
                    if b[0] != b'S' {
                        return Err(gohttp::Error::Go(ERR_SSL_NOT_SUPPORTED.into()));
                    }
                }
                Ok(p)
            };
            Some(again())
        };
        let r = tls::client_redial(plain, &up.cfg, None, &mut redial).map_err(|h| h.error);
        let conn = match r {
            Ok(c) => c,
            // `tls.Client` does not handshake: Go sees this error when `startup` writes,
            // unless the upgrade verifies the CA itself (it handshakes first then).
            Err(e) if !up.verify_ca_only => {
                self.deferred = Some(from_http(e));
                return Ok(());
            }
            Err(e) => return Err(from_http(e)),
        };
        if up.verify_ca_only {
            let certs = conn.peer_certificates();
            let Some((leaf, rest)) = certs.split_first() else {
                // `certs[0]` of an empty slice.
                return Err(crash("runtime error: index out of range [0] with length 0"));
            };
            let mut opts = gohttp::x509::VerifyOptions {
                roots: up.cfg.root_cas.clone(),
                ..Default::default()
            };
            for der in rest {
                opts.intermediates
                    .add_cert(gohttp::x509::parse_certificate(der).map_err(from_http)?);
            }
            let leaf = gohttp::x509::parse_certificate(leaf).map_err(from_http)?;
            gohttp::x509::verify(&leaf, &opts).map_err(from_http)?;
        }
        *self.r.get_mut() = Stream::Tls(Box::new(conn));
        Ok(())
    }

    /// A read error. `got` is how many bytes of the current `io.ReadFull` had arrived: Go
    /// returns `EOF` for none and `unexpected EOF` for some (an end of the stream is `Ok(0)`
    /// from every stream, TLS at a record boundary included).
    fn read_error(&self, e: std::io::Error, got: usize) -> Fail {
        if e.kind() == std::io::ErrorKind::UnexpectedEof && e.get_ref().is_none() {
            return Fail::Eof(if got == 0 { "EOF" } else { "unexpected EOF" });
        }
        match self.op_error("read", e) {
            t if t == "EOF" => Fail::Eof("EOF"),
            t if t == "unexpected EOF" => Fail::Eof("unexpected EOF"),
            t => Fail::Net(t),
        }
    }

    /// Go's `net.OpError` text of an I/O error (or the TLS layer's own text).
    fn op_error(&self, op: &str, e: std::io::Error) -> String {
        let stream = self.r.get_ref();
        let prefix = stream
            .plain()
            .map_or_else(|| op.to_string(), |p| p.op_prefix(op));
        if let Stream::Tls(_) = stream
            && let gohttp::Error::Go(t) = gohttp::tls::go_error_of(&e)
        {
            return t;
        }
        if gonet::is_deadline_error(&e) {
            return format!("{prefix}: i/o timeout");
        }
        match e.raw_os_error() {
            Some(n) => format!(
                "{prefix}: {}: {}",
                gonet::io_syscall(op),
                gonet::errno::errno_text(n)
            ),
            None => format!("{prefix}: {e}"),
        }
    }

    /// lib/pq `send` (`cn.c.Write`): a write that sent nothing is a `safeRetryError`.
    fn send(&mut self, b: &[u8]) -> R<()> {
        let mut n = 0;
        while n < b.len() {
            match self.r.get_mut().write(&b[n..]) {
                Ok(0) => {
                    let t =
                        self.op_error("write", std::io::Error::from(std::io::ErrorKind::WriteZero));
                    return Err(if n == 0 {
                        Fail::SafeRetry(t)
                    } else {
                        Fail::Net(t)
                    });
                }
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    let t = self.op_error("write", e);
                    return Err(if n == 0 {
                        Fail::SafeRetry(t)
                    } else {
                        Fail::Net(t)
                    });
                }
            }
        }
        if let Err(e) = self.r.get_mut().flush() {
            return Err(Fail::Net(self.op_error("write", e)));
        }
        Ok(())
    }

    /// `io.ReadFull` of `buf`, with the number of bytes read for Go's EOF texts.
    fn read_full(&mut self, buf: &mut [u8]) -> std::result::Result<(), (std::io::Error, usize)> {
        let mut got = 0;
        while got < buf.len() {
            match self.r.read(&mut buf[got..]) {
                Ok(0) => {
                    return Err((std::io::Error::from(std::io::ErrorKind::UnexpectedEof), got));
                }
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err((e, got)),
            }
        }
        Ok(())
    }

    /// lib/pq `recvMessage`.
    fn recv_message(&mut self) -> R<Msg> {
        let mut hdr = [0u8; 5];
        if let Err((e, got)) = self.read_full(&mut hdr) {
            return Err(self.read_error(e, got));
        }
        let t = hdr[0];
        // Go: int(binary.BigEndian.Uint32(x[1:])) - 4 on a 64-bit int.
        let n = i64::from(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])) - 4;
        if t == b'E' && !(4..=MAX_ERRLEN as i64).contains(&n) {
            // "Ecould not fork new process [..]": plain text up to a NUL
            // (`cn.buf.ReadString('\x00')`, its error ignored).
            let mut msg = Vec::new();
            loop {
                let mut b = [0u8; 1];
                match self.r.read(&mut b) {
                    Ok(0) => break,
                    Ok(_) if b[0] == 0 => break,
                    Ok(_) => msg.push(b[0]),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let mut text = hdr[1..].to_vec();
            text.extend_from_slice(&msg);
            return Err(Fail::Go(format!("pq: server error: {}", go_text(&text))));
        }
        if n < 0 {
            // `cn.scratch[:n]` with a negative n.
            return Err(Fail::Panic(format!(
                "runtime error: slice bounds out of range [:{n}]"
            )));
        }
        // Go allocates `n` bytes and reads them all; read as they come (no allocation up
        // front for a length the stream may not hold).
        let want = n as u64;
        let mut body = Vec::with_capacity(usize::try_from(want.min(1 << 20)).unwrap_or(0));
        let mut got = 0u64;
        let mut chunk = vec![0u8; 1 << 16];
        while got < want {
            let k = usize::try_from((want - got).min(chunk.len() as u64)).unwrap_or(0);
            match self.r.read(&mut chunk[..k]) {
                Ok(0) => {
                    let e = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
                    return Err(self.read_error(e, usize::try_from(got).unwrap_or(1)));
                }
                Ok(m) => {
                    body.extend_from_slice(&chunk[..m]);
                    got += m as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(self.read_error(e, usize::try_from(got).unwrap_or(1))),
            }
        }
        Ok(Msg { t, body })
    }

    /// lib/pq `recv`: an ErrorResponse becomes the error, notices are skipped.
    fn recv(&mut self) -> R<Msg> {
        loop {
            let m = self.recv_message()?;
            match m.t {
                b'E' => return Err(Fail::Server(PgError::parse(&m.body)?)),
                b'N' | b'A' => {}
                _ => return Ok(m),
            }
        }
    }

    /// lib/pq `recv1`: every asynchronous message is skipped, ErrorResponse included in
    /// the returned messages.
    fn recv1(&mut self) -> R<Msg> {
        loop {
            let m = self.recv_message()?;
            match m.t {
                b'N' | b'A' => {}
                b'S' => self.parameter_status(&m.body)?,
                _ => return Ok(m),
            }
        }
    }

    /// lib/pq `startup` and `auth`.
    fn startup(&mut self, cfg: &Config) -> R<()> {
        if let Some(e) = self.deferred.take() {
            return Err(Fail::Err(e));
        }
        let mut b = Vec::new();
        b.extend_from_slice(&cfg.max_protocol().to_be_bytes());
        if !cfg.user.is_empty() {
            put_cstr(&mut b, "user");
            put_cstr(&mut b, &cfg.user);
        }
        if !cfg.database.is_empty() {
            put_cstr(&mut b, "database");
            put_cstr(&mut b, &cfg.database);
        }
        if !cfg.options.is_empty() {
            put_cstr(&mut b, "options");
            put_cstr(&mut b, &cfg.options);
        }
        if !cfg.application_name.is_empty() {
            put_cstr(&mut b, "application_name");
            put_cstr(&mut b, &cfg.application_name);
        }
        put_cstr(&mut b, "client_encoding");
        put_cstr(&mut b, &cfg.client_encoding);
        put_cstr(&mut b, "datestyle");
        put_cstr(&mut b, &cfg.datestyle);
        // Go ranges over a map (random order); the port sends the names in byte order
        // (ADR-026, D8), one of Go's orders.
        for (k, v) in &cfg.runtime {
            put_cstr(&mut b, k);
            put_cstr(&mut b, v);
        }
        b.push(0);
        let len = (b.len() as u64 + 4) as u32;
        let mut pkt = len.to_be_bytes().to_vec();
        pkt.extend_from_slice(&b);
        self.send(&pkt)?;
        loop {
            let m = self.recv()?;
            let mut r = ReadBuf::new(&m.body);
            match m.t {
                b'K' => {
                    r.int32()?;
                    if r.len() > 256 {
                        return Err(Fail::Go(format!(
                            "pq: cancellation key longer than 256 bytes: {} bytes",
                            r.len()
                        )));
                    }
                }
                b'S' => self.parameter_status(&m.body)?,
                b'R' => self.auth(&m.body, cfg)?,
                b'v' => {
                    let newest_minor = r.int32()?;
                    let server = (196_608 & !0xFFFF) | newest_minor;
                    if server < cfg.min_protocol() {
                        return Err(Fail::Go(format!(
                            "pq: protocol version mismatch: min_protocol_version={}; server supports up to 3.{newest_minor}",
                            cfg.min_protocol_version
                        )));
                    }
                }
                b'Z' => {
                    r.byte()?;
                    return Ok(());
                }
                t => {
                    return Err(Fail::Go(format!(
                        "pq: unknown response for startup: {}",
                        q_response_code(t)
                    )));
                }
            }
        }
    }

    fn auth(&mut self, body: &[u8], cfg: &Config) -> R<()> {
        let mut r = ReadBuf::new(body);
        match r.int32()? {
            0 => Ok(()),
            3 => {
                let mut p = Vec::new();
                put_cstr(&mut p, &cfg.password);
                self.send(&frame(b'p', &p))
            }
            5 => {
                let salt = r.next(4)?;
                if crate::pq::fips140_only() {
                    // md5s: `h.Sum(nil)` of crypto/md5 under GODEBUG=fips140=only.
                    return Err(Fail::Panic(
                        "crypto/md5: use of MD5 is not allowed in FIPS 140-only mode".into(),
                    ));
                }
                let mut inner = schema_rs::gostr::unescape(&cfg.password).into_owned();
                inner.extend_from_slice(&schema_rs::gostr::unescape(&cfg.user));
                let mut outer = scram::md5s(&inner).into_bytes();
                outer.extend_from_slice(salt);
                let h = format!("md5{}", scram::md5s(&outer));
                let mut p = Vec::new();
                put_cstr(&mut p, &h);
                self.send(&frame(b'p', &p))
            }
            code @ (1 | 2 | 4 | 9) => Err(Fail::Go(format!(
                "pq: unsupported authentication method: {}",
                auth_code(code)
            ))),
            // GSSAPI: tbls does not import lib/pq/auth/kerberos, so the reference build has
            // no GSS provider and prints this.
            7 => Err(Fail::Go(
                "pq: kerberos error: no GSSAPI provider registered (import github.com/lib/pq/auth/kerberos)".into(),
            )),
            8 => Err(Fail::Go("pq: GSSAPI protocol error".into())),
            10 => self.scram(cfg),
            code => Err(Fail::Go(format!(
                "pq: unknown authentication response: {}",
                auth_code(code)
            ))),
        }
    }

    /// lib/pq's SASL branch of `auth` (SCRAM-SHA-256, the password as given).
    fn scram(&mut self, cfg: &Config) -> R<()> {
        let user = schema_rs::gostr::unescape(&cfg.user).into_owned();
        let password = schema_rs::gostr::unescape(&cfg.password).into_owned();
        let mut sc = scram::Client::new_bytes(&user, &password);
        sc.step(&[]);
        if let Some(e) = sc.err() {
            return Err(Fail::Go(format!("pq: SCRAM-SHA-256 error: {e}")));
        }
        let mut p = Vec::new();
        put_cstr(&mut p, "SCRAM-SHA-256");
        let first = sc.out().to_vec();
        p.extend_from_slice(&(first.len() as u32).to_be_bytes());
        p.extend_from_slice(&first);
        self.send(&frame(b'p', &p))?;
        for want in [11, 12] {
            let m = self.recv()?;
            if m.t != b'R' {
                return Err(Fail::Go(format!(
                    "pq: unexpected password response: {}",
                    q_response_code(m.t)
                )));
            }
            let mut r = ReadBuf::new(&m.body);
            if r.int32()? != want {
                return Err(Fail::Go(format!(
                    "pq: unexpected authentication response: {}",
                    q_response_code(m.t)
                )));
            }
            let data = r.rest();
            sc.step(data);
            if let Some(e) = sc.err() {
                return Err(Fail::Go(format!("pq: SCRAM-SHA-256 error: {e}")));
            }
            if want == 11 && password.len() < 14 && crate::pq::fips140_only() {
                // saltPassword: `hmac.New(sha256.New, password)` under GODEBUG=fips140=only.
                return Err(Fail::Panic(
                    "crypto/hmac: use of keys shorter than 112 bits is not allowed in FIPS 140-only mode"
                        .into(),
                ));
            }
            if want == 11 {
                let out = sc.out().to_vec();
                self.send(&frame(b'p', &out))?;
            }
        }
        Ok(())
    }

    /// lib/pq `handleError(err, query)`: what the caller (database/sql) sees, with the
    /// connection marked bad as lib/pq marks it.
    fn handle(&mut self, f: Fail, query: &str) -> Error {
        self.bad_conn = false;
        match f {
            Fail::Net(t) => {
                self.bad = true;
                go(t)
            }
            Fail::Eof(_) | Fail::SafeRetry(_) => {
                self.bad = true;
                self.bad_conn = true;
                go(ERR_BAD_CONN)
            }
            Fail::Server(e) if e.fatal() => {
                self.bad = true;
                self.bad_conn = true;
                go(ERR_BAD_CONN)
            }
            Fail::Server(e) => go(e.text(query)),
            Fail::Go(t) => go(t),
            Fail::Panic(p) => crash(p),
            Fail::Err(e) => e,
        }
    }

    /// lib/pq `readReadyForQuery`.
    fn read_ready_for_query(&mut self) -> R<()> {
        let m = self.recv1()?;
        match m.t {
            b'Z' => {
                ReadBuf::new(&m.body).byte()?;
                Ok(())
            }
            b'E' => {
                let e = PgError::parse(&m.body)?;
                self.bad = true;
                Err(Fail::Server(e))
            }
            t => {
                self.bad = true;
                Err(Fail::Go(format!(
                    "pq: unexpected message {}; expected ReadyForQuery",
                    q_response_code(t)
                )))
            }
        }
    }

    /// An ErrorResponse to Parse/Describe/Bind: lib/pq reads up to ReadyForQuery (its
    /// error ignored) and returns the first error.
    fn error_then_ready(&mut self, body: &[u8]) -> R<Fail> {
        let e = PgError::parse(body)?;
        match self.read_ready_for_query() {
            Err(Fail::Panic(p)) => Err(Fail::Panic(p)),
            _ => Ok(Fail::Server(e)),
        }
    }

    /// lib/pq `parseComplete` (only its failures matter here).
    fn parse_complete(&mut self, body: &[u8]) -> R<()> {
        let mut r = ReadBuf::new(body);
        let tag = r.string()?;
        let mut affected: Option<&[u8]> = None;
        for p in [
            &b"SELECT "[..],
            b"UPDATE ",
            b"DELETE ",
            b"FETCH ",
            b"MOVE ",
            b"COPY ",
        ] {
            if let Some(rest) = tag.strip_prefix(p) {
                affected = Some(rest);
                break;
            }
        }
        if affected.is_none() && tag.starts_with(b"INSERT ") {
            let parts: Vec<&[u8]> = tag.split(|&b| b == b' ').collect();
            if parts.len() != 3 {
                self.bad = true;
                return Err(Fail::Go(format!(
                    "pq: unexpected INSERT command tag {}",
                    go_text(tag)
                )));
            }
            affected = parts.last().copied();
        }
        if let Some(a) = affected
            && let Err(e) = value::parse_int_text(a)
        {
            self.bad = true;
            return Err(Fail::Go(format!("pq: could not parse commandTag: {e}")));
        }
        Ok(())
    }

    /// lib/pq's `binary_parameters` mode of `conn.query` (`sendBinaryModeQuery`: Parse,
    /// Bind, Describe portal, Execute and Sync at once, every result column in text).
    fn binary_mode_query(&mut self, q: &str, args: &[&str]) -> R<Rows> {
        if args.len() >= 65536 {
            return Err(Fail::Go(format!(
                "pq: got {} parameters but PostgreSQL only supports 65535 parameters",
                args.len()
            )));
        }
        let mut p = Vec::new();
        put_cstr(&mut p, "");
        put_cstr(&mut p, q);
        p.extend_from_slice(&0i16.to_be_bytes());
        let mut msg = frame(b'P', &p);
        let mut b = vec![0u8, 0u8];
        // No []byte argument: no parameter format codes.
        b.extend_from_slice(&0i16.to_be_bytes());
        b.extend_from_slice(&(args.len() as u16).to_be_bytes());
        for a in args {
            b.extend_from_slice(&(a.len() as u32).to_be_bytes());
            b.extend_from_slice(a.as_bytes());
        }
        b.extend_from_slice(&0i16.to_be_bytes());
        msg.extend(frame(b'B', &b));
        msg.extend(frame(b'D', b"P\0"));
        let mut e = vec![0u8];
        e.extend_from_slice(&0i32.to_be_bytes());
        msg.extend(frame(b'E', &e));
        msg.extend(frame(b'S', &[]));
        self.send(&msg)?;

        // readParseResponse, readBindResponse
        for (want, what) in [(b'1', "Parse"), (b'2', "Bind")] {
            let m = self.recv1()?;
            match m.t {
                t if t == want => {}
                b'E' => return Err(self.error_then_ready(&m.body)?),
                t => {
                    self.bad = true;
                    return Err(Fail::Go(format!(
                        "pq: unexpected {what} response {}",
                        q_response_code(t)
                    )));
                }
            }
        }
        // readPortalDescribeResponse
        let m = self.recv1()?;
        let columns = match m.t {
            b'T' => row_description(&m.body, true)?,
            b'n' => Vec::new(),
            b'E' => return Err(self.error_then_ready(&m.body)?),
            t => {
                self.bad = true;
                return Err(Fail::Go(format!(
                    "pq: unexpected Describe response {}",
                    q_response_code(t)
                )));
            }
        };
        self.post_execute(columns)
    }

    /// `db.Query(q)` or `db.Query(q, args...)` with lib/pq (`conn.query`) on this connection,
    /// then the `rows.Next()` loop and `rows.Close()`; the arguments are already encoded as
    /// lib/pq encodes them in text format.
    pub fn query(&mut self, q: &str, args: &[&str]) -> Result<Rows> {
        self.bad_conn = false;
        if self.bad {
            // `cn.err.get()`.
            self.bad_conn = true;
            return Err(go(ERR_BAD_CONN));
        }
        let r = if args.is_empty() {
            self.simple_query(q)
        } else if self.binary_parameters {
            self.binary_mode_query(q, args)
        } else {
            self.extended_query(q, args)
        };
        r.map_err(|f| self.handle(f, q))
    }

    /// lib/pq `simpleQuery` followed by the `rows.Next()` loop.
    fn simple_query(&mut self, q: &str) -> R<Rows> {
        let mut b = Vec::new();
        put_cstr(&mut b, q);
        self.send(&frame(b'Q', &b))?;
        // `res` with whether a RowDescription was seen (Go `res.colNames != nil`).
        let mut res: Option<(Rows, bool)> = None;
        let mut res_err: Option<PgError> = None;
        loop {
            let m = self.recv1()?;
            match m.t {
                b'C' | b'I' => {
                    if res_err.is_some() {
                        self.bad = true;
                        return Err(Fail::Go(format!(
                            "pq: unexpected message {} in simple query execution",
                            q_response_code(m.t)
                        )));
                    }
                    let described = res.get_or_insert_with(|| (Rows::default(), false)).1;
                    if m.t == b'C' {
                        self.parse_complete(&m.body)?;
                        if described {
                            // A SELECT with no rows: Next reads the ReadyForQuery.
                            let (mut r, _) = res.take().unwrap_or_default();
                            self.next_rows(&mut r, None)?;
                            return Ok(r);
                        }
                    }
                }
                b'Z' => {
                    ReadBuf::new(&m.body).byte()?;
                    if let Some(e) = res_err {
                        return Err(Fail::Server(e));
                    }
                    return Ok(res.map(|(r, _)| r).unwrap_or_default());
                }
                b'E' => {
                    res = None;
                    res_err = Some(PgError::parse(&m.body)?);
                }
                b'D' => {
                    let Some((mut r, _)) = res.take() else {
                        self.bad = true;
                        return Err(Fail::Go(
                            "pq: unexpected DataRow in simple query execution".into(),
                        ));
                    };
                    self.next_rows(&mut r, Some(m))?;
                    return Ok(r);
                }
                b'T' => {
                    res = Some((
                        Rows {
                            columns: row_description(&m.body, true)?,
                            ..Default::default()
                        },
                        true,
                    ));
                }
                t => {
                    self.bad = true;
                    return Err(Fail::Go(format!(
                        "pq: unknown response for simple query: {}",
                        q_response_code(t)
                    )));
                }
            }
        }
    }

    /// The `rows.Next()` loop until it returns false (lib/pq `rows.Next`), then
    /// `rows.Close()` (which reads up to ReadyForQuery), starting with a message already
    /// read. Errors of `rows.Next` end the rows ([`Rows::err`]); a panic is kept for
    /// [`Rows::end`].
    fn next_rows(&mut self, r: &mut Rows, mut first: Option<Msg>) -> R<()> {
        // database/sql's `lastcols`: one slice reused for every row.
        let mut last = vec![Value::Nil; r.columns.len()];
        let mut res_err: Option<PgError> = None;
        // `rows.Next` returned something else than a row: Close drains (`Next(nil)`).
        let mut stopped = false;
        let end = |r: &mut Rows, stopped: &mut bool, e: Error| {
            if !*stopped {
                r.err = Some(e);
                *stopped = true;
            }
        };
        loop {
            let m = match first.take() {
                Some(m) => m,
                None => match self.recv1() {
                    Ok(m) => m,
                    Err(Fail::Panic(p)) => {
                        r.crash.get_or_insert(p);
                        return Ok(());
                    }
                    Err(f) => {
                        let e = self.handle(f, "");
                        end(r, &mut stopped, e);
                        return Ok(());
                    }
                },
            };
            let mut rb = ReadBuf::new(&m.body);
            let step: R<()> = (|| {
                match m.t {
                    b'E' => res_err = Some(PgError::parse(&m.body)?),
                    b'C' => self.parse_complete(&m.body)?,
                    b'I' => {}
                    b'Z' => {
                        rb.byte()?;
                        return Err(Fail::Eof("done"));
                    }
                    b'D' => {
                        let n = rb.int16()?;
                        if let Some(e) = &res_err {
                            self.bad = true;
                            return Err(Fail::Go(format!(
                                "pq: unexpected DataRow after error {}",
                                e.text("")
                            )));
                        }
                        if stopped {
                            return Ok(());
                        }
                        for i in 0..n.min(last.len()) {
                            let l = rb.int32()?;
                            if l == -1 {
                                last[i] = Value::Nil;
                                continue;
                            }
                            let v = rb.next(i64::from(l))?;
                            let c = &r.columns[i];
                            let binary = match c.format {
                                0 => false,
                                1 => true,
                                _ => return Err(Fail::Panic("unreachable".into())),
                            };
                            match value::decode(&self.session, v, c.oid, binary) {
                                Ok(v) => last[i] = v,
                                Err(e) => match e.strip_prefix(value::PANIC) {
                                    Some(p) => return Err(Fail::Panic(p.to_string())),
                                    None => return Err(Fail::Go(e)),
                                },
                            }
                        }
                        r.rows.push(last.clone());
                    }
                    // Another result set: this one ends (`io.EOF`), Close reads the rest.
                    b'T' => {
                        row_description(&m.body, true)?;
                        stopped = true;
                    }
                    t => {
                        return Err(Fail::Go(format!(
                            "pq: unexpected message after execute: {}",
                            q_response_code(t)
                        )));
                    }
                }
                Ok(())
            })();
            match step {
                Ok(()) => {}
                Err(Fail::Eof("done")) => {
                    if let Some(e) = res_err.take() {
                        let e = self.handle(Fail::Server(e), "");
                        end(r, &mut stopped, e);
                    }
                    return Ok(());
                }
                Err(Fail::Panic(p)) => {
                    r.crash.get_or_insert(p);
                    return Ok(());
                }
                Err(f) => {
                    let e = self.handle(f, "");
                    end(r, &mut stopped, e);
                }
            }
        }
    }

    /// lib/pq `prepareTo(q, "")` + `stmt.exec(args)` + the `rows.Next()` loop.
    fn extended_query(&mut self, q: &str, args: &[&str]) -> R<Rows> {
        // Parse + Describe(statement) + Sync
        let mut p = Vec::new();
        put_cstr(&mut p, "");
        put_cstr(&mut p, q);
        p.extend_from_slice(&0i16.to_be_bytes());
        let mut msg = frame(b'P', &p);
        let mut d = vec![b'S'];
        put_cstr(&mut d, "");
        msg.extend(frame(b'D', &d));
        msg.extend(frame(b'S', &[]));
        self.send(&msg)?;

        // readParseResponse
        let m = self.recv1()?;
        match m.t {
            b'1' => {}
            b'E' => return Err(self.error_then_ready(&m.body)?),
            t => {
                self.bad = true;
                return Err(Fail::Go(format!(
                    "pq: unexpected Parse response {}",
                    q_response_code(t)
                )));
            }
        }
        // readStatementDescribeResponse
        let mut nparams = 0usize;
        let mut columns;
        loop {
            let m = self.recv1()?;
            match m.t {
                b't' => {
                    let mut r = ReadBuf::new(&m.body);
                    nparams = r.int16()?;
                    for _ in 0..nparams {
                        r.oid()?;
                    }
                }
                b'n' => {
                    columns = Vec::new();
                    break;
                }
                b'T' => {
                    columns = row_description(&m.body, false)?;
                    break;
                }
                b'E' => return Err(self.error_then_ready(&m.body)?),
                t => {
                    self.bad = true;
                    return Err(Fail::Go(format!(
                        "pq: unexpected Describe statement response {}",
                        q_response_code(t)
                    )));
                }
            }
        }
        // decideColumnFormats
        let mut fmt_data: Vec<u8> = 0i16.to_be_bytes().to_vec();
        if !self.disable_prepared_binary_result && !columns.is_empty() {
            for c in &mut columns {
                if BINARY_RESULT_OIDS.contains(&c.oid) {
                    c.format = 1;
                }
            }
            let all_binary = columns.iter().all(|c| c.format == 1);
            let all_text = columns.iter().all(|c| c.format == 0);
            if all_binary {
                fmt_data = vec![0, 1, 0, 1];
            } else if !all_text {
                if columns.len() > 65535 {
                    return Err(Fail::Go(format!(
                        "pq: too many columns ({} > math.MaxUint16)",
                        columns.len()
                    )));
                }
                fmt_data = (columns.len() as u16).to_be_bytes().to_vec();
                for c in &columns {
                    fmt_data.extend_from_slice(&c.format.to_be_bytes());
                }
            }
        }
        self.read_ready_for_query()?;

        // stmt.exec
        if args.len() >= 65536 {
            return Err(Fail::Go(format!(
                "pq: got {} parameters but PostgreSQL only supports 65535 parameters",
                args.len()
            )));
        }
        if args.len() != nparams {
            return Err(Fail::Go(format!(
                "pq: got {} parameters but the statement requires {nparams}",
                args.len()
            )));
        }
        let mut b = Vec::new();
        put_cstr(&mut b, "");
        put_cstr(&mut b, "");
        b.extend_from_slice(&0i16.to_be_bytes());
        b.extend_from_slice(&(args.len() as u16).to_be_bytes());
        for a in args {
            b.extend_from_slice(&(a.len() as u32).to_be_bytes());
            b.extend_from_slice(a.as_bytes());
        }
        b.extend_from_slice(&fmt_data);
        let mut msg = frame(b'B', &b);
        let mut e = Vec::new();
        put_cstr(&mut e, "");
        e.extend_from_slice(&0i32.to_be_bytes());
        msg.extend(frame(b'E', &e));
        msg.extend(frame(b'S', &[]));
        self.send(&msg)?;

        // readBindResponse
        let m = self.recv1()?;
        match m.t {
            b'2' => {}
            b'E' => return Err(self.error_then_ready(&m.body)?),
            t => {
                self.bad = true;
                return Err(Fail::Go(format!(
                    "pq: unexpected Bind response {}",
                    q_response_code(t)
                )));
            }
        }
        self.post_execute(columns)
    }

    /// lib/pq `postExecuteWorkaround`, then the `rows.Next()` loop.
    fn post_execute(&mut self, columns: Vec<Column>) -> R<Rows> {
        let m = self.recv1()?;
        match m.t {
            b'E' => Err(self.error_then_ready(&m.body)?),
            b'C' | b'D' | b'I' => {
                let mut r = Rows {
                    columns,
                    ..Default::default()
                };
                self.next_rows(&mut r, Some(m))?;
                Ok(r)
            }
            t => {
                self.bad = true;
                Err(Fail::Go(format!(
                    "pq: unexpected message during extended query execution: {}",
                    q_response_code(t)
                )))
            }
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        // lib/pq `conn.Close` sends Terminate.
        let m = frame(b'X', &[]);
        let s = self.r.get_mut();
        let _ = s.write_all(&m);
        let _ = s.flush();
    }
}

/// database/sql's `*sql.DB` over lib/pq as tbls uses it: idle connections (at most two,
/// `defaultMaxIdleConns`; the most recently returned is used first), new ones from the
/// same configuration (`Connector.Connect`, no Ping), and `Query` with `db.retry`.
#[derive(Debug)]
pub struct Db {
    free: Vec<Conn>,
    origin: Option<Box<(Config, Env)>>,
}

impl Db {
    /// `sql.Open` + `db.Ping()`: the pinged connection is the first idle one.
    pub fn open(dsn: &str) -> Result<Db> {
        Ok(Db::from_conn(Conn::open(dsn)?))
    }

    /// A pool whose first idle connection is `conn` (opened with [`Conn::open`]).
    pub fn from_conn(mut conn: Conn) -> Db {
        let origin = conn.origin.take();
        conn.origin.clone_from(&origin);
        Db {
            free: vec![conn],
            origin,
        }
    }

    /// `db.conn(ctx, strategy)`.
    fn conn(&mut self, always_new: bool) -> Result<Conn> {
        if !always_new && let Some(c) = self.free.pop() {
            return Ok(c);
        }
        let Some(origin) = self.origin.as_deref() else {
            return Err(crate::pq::internal(
                "connection opened without a configuration",
            ));
        };
        let (cfg, env) = origin;
        let mut c = Conn::connect(cfg, env)?;
        c.origin = Some(Box::new((cfg.clone(), env.clone())));
        Ok(c)
    }

    /// `putConn`: a bad connection is closed, at most two stay idle.
    pub fn release(&mut self, c: Conn) {
        if !c.bad && self.free.len() < 2 {
            self.free.push(c);
        }
    }

    /// `db.Query(q, args...)`, every row read, the connection kept busy (as Go keeps it
    /// while the rows are open) until [`Db::release`].
    pub fn query_held(&mut self, q: &str, args: &[&str]) -> Result<(Rows, Conn)> {
        // db.retry: two attempts with a pooled or new connection, then a new one.
        for attempt in 0..3 {
            let mut c = self.conn(attempt == 2)?;
            match c.query(q, args) {
                Ok(rows) => return Ok((rows, c)),
                Err(e) => {
                    let retry = c.bad_conn && attempt < 2;
                    self.release(c);
                    if !retry {
                        return Err(e);
                    }
                }
            }
        }
        Err(go(ERR_BAD_CONN))
    }

    /// `db.Query(q, args...)` with its rows read and closed.
    pub fn query(&mut self, q: &str, args: &[&str]) -> Result<Rows> {
        let (rows, c) = self.query_held(q, args)?;
        self.release(c);
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_text_like_lib_pq() {
        let e = PgError {
            severity: "ERROR".into(),
            code: "42703".into(),
            message: "column \"x\" does not exist".into(),
            position: "8".into(),
        };
        assert_eq!(
            e.text("SELECT x FROM t"),
            "pq: column \"x\" does not exist at column 8 (42703)"
        );
        assert_eq!(
            e.text("\nSELECT\n  x"),
            "pq: column \"x\" does not exist at position 2:7 (42703)"
        );
        assert_eq!(e.text(""), "pq: column \"x\" does not exist (42703)");
        let e = PgError {
            message: "m".into(),
            ..Default::default()
        };
        assert_eq!(e.text("q"), "pq: m");
    }

    #[test]
    fn malformed_server_errors_panic_like_go() {
        assert!(PgError::parse(b"SFATAL\0C28000\0Mm\0\0").is_ok());
        assert!(PgError::parse(b"\0").is_ok());
        // a field without its terminator: readBuf.string panics
        assert_eq!(
            PgError::parse(b"SFATAL\0C28000\0Mno terminator"),
            Err("pq: invalid message format; expected string terminator".into())
        );
        // no final NUL: readBuf.byte reads past the end (scratch capacity 512)
        assert_eq!(
            PgError::parse(b"SFATAL\0Mm\0"),
            Err("runtime error: slice bounds out of range [1:0]".into())
        );
        assert_eq!(
            PgError::parse(b""),
            Err("runtime error: slice bounds out of range [1:0]".into())
        );
    }

    #[test]
    fn non_utf8_server_errors_keep_go_bytes() {
        // Go keeps the raw bytes of a message in a legacy encoding (e.g. lc_messages in
        // LATIN1 before client_encoding applies): carried as escapes (ADR-018).
        let e = PgError::parse(b"SFATAL\0C28P01\0Mf\xfcr\0\0").unwrap();
        assert!(e.fatal());
        assert_eq!(
            &*schema_rs::gostr::unescape(&e.text("")),
            b"pq: f\xfcr (28P01)"
        );
        let e = PgError::parse("SFATAL\0C28P01\0Mf\u{fc}r\0\0".as_bytes()).unwrap();
        assert_eq!(e.text(""), "pq: f\u{fc}r (28P01)");
    }

    #[test]
    fn warnings_are_collected_when_deferred() {
        defer_warnings();
        warn("w1\n");
        assert_eq!(take_warnings(), vec!["w1\n".to_string()]);
        *WARNINGS.lock().unwrap() = None;
    }

    #[test]
    fn pos_to_line_like_lib_pq() {
        assert_eq!(pos_to_line(1, &["ab", "cd"]), (1, 1));
        assert_eq!(pos_to_line(3, &["ab", "cd"]), (1, 3));
        assert_eq!(pos_to_line(4, &["ab", "cd"]), (2, 1));
        assert_eq!(pos_to_line(4, &["日本", "cd"]), (2, 1));
        assert_eq!(pos_to_line(99, &["ab"]), (1, 0));
    }

    #[test]
    fn pgpass_fields() {
        assert_eq!(split_fields("a:b\\:c:d"), ["a", "b:c", "d"]);
        // `for range` yields one U+FFFD per invalid byte.
        assert_eq!(rune_text(b"a\xe6\x97b"), "a\u{fffd}\u{fffd}b");
    }

    #[test]
    fn response_codes_like_go() {
        assert_eq!(q_response_code(b'D'), "\"(D) DataRow\"");
        assert_eq!(q_response_code(0x01), "\"(0x01) <unknown>\"");
    }
}
