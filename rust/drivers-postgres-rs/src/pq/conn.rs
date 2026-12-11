//! lib/pq `conn.go`, `ssl.go`, `error.go` and `rows.go` for one connection: dial (several
//! hosts, `hostaddr`, `connect_timeout`), SSL negotiation (`postgres` or `direct`) and TLS
//! (Go's `crypto/tls` and `crypto/x509` from `gohttp`), startup and authentication,
//! `target_session_attrs`, `Ping`, and queries with the simple protocol (no arguments) or the
//! extended protocol (`$n` arguments, or lib/pq's binary-parameters mode), all results in
//! text format, exactly as lib/pq sends and reads them.

use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use schema_rs::{Error, Result};

use gohttp::tls;

use crate::pq::config::{Config, Env, new_config, pq_home};
use crate::pq::scram;
use crate::pq::ssl::{from_http, tls_upgrade};
use crate::pq::{go, quote, unsupported};

/// lib/pq `ErrSSLNotSupported`.
const ERR_SSL_NOT_SUPPORTED: &str = "pq: SSL is not enabled on the server";

/// lib/pq `proto.MaxErrlen`.
const MAX_ERRLEN: usize = 30_000;

/// Type OIDs lib/pq reads in binary format from prepared statements (`decideColumnFormats`).
const BINARY_RESULT_OIDS: &[u32] = &[17, 20, 23, 21, 2950];

/// An `ErrorResponse` (lib/pq `*pq.Error`, the fields its `Error()` uses).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgError {
    pub severity: String,
    pub code: String,
    pub message: String,
    pub position: String,
    /// A field Go keeps as raw bytes was not UTF-8 (a server whose messages are in a
    /// legacy encoding before `client_encoding` applies); a Rust `String` cannot hold it.
    pub non_utf8: bool,
    /// A field without its NUL terminator, or no final NUL: lib/pq's `readBuf` panics
    /// (`pq: invalid message format; expected string terminator`, or a slice bounds
    /// `runtime.Error`), which ends Go with a stack trace while connecting.
    pub malformed: bool,
}

impl PgError {
    fn parse(body: &[u8]) -> PgError {
        let mut e = PgError::default();
        let mut i = 0;
        while i < body.len() && body[i] != 0 {
            let t = body[i];
            i += 1;
            let end = match body[i..].iter().position(|&b| b == 0) {
                Some(p) => i + p,
                None => {
                    e.malformed = true;
                    body.len()
                }
            };
            let raw = &body[i..end];
            let msg = String::from_utf8_lossy(raw).into_owned();
            if matches!(t, b'S' | b'C' | b'M' | b'P') && std::str::from_utf8(raw).is_err() {
                e.non_utf8 = true;
            }
            i = end + 1;
            match t {
                b'S' => e.severity = msg,
                b'C' => e.code = msg,
                b'M' => e.message = msg,
                b'P' => e.position = msg,
                _ => {}
            }
        }
        if i >= body.len() {
            // `for t := r.byte(); t != 0; ...` reads past the end.
            e.malformed = true;
        }
        e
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

/// A server error after `handleError(err, query)`: a FATAL one makes lib/pq return
/// `driver.ErrBadConn`, which database/sql answers by retrying on a new connection.
fn server_error(e: &PgError, query: &str) -> Error {
    if e.malformed {
        return unsupported("malformed ErrorResponse (lib/pq's readBuf panics)");
    }
    if e.non_utf8 {
        return unsupported("server error text is not UTF-8 (Go prints the raw bytes)");
    }
    if e.severity == "FATAL" {
        return unsupported(format!(
            "FATAL server error (database/sql retries): {}",
            e.text(query)
        ));
    }
    go(e.text(query))
}

fn io_err(e: std::io::Error) -> Error {
    unsupported(format!("postgres connection I/O: {e}"))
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

impl tls::Socket for DeadlineTcp {
    fn addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.addrs
    }
}

enum Stream {
    Tcp(DeadlineTcp),
    Unix(UnixStream),
    Tls(Box<tls::Conn<DeadlineTcp>>),
    /// Only while the TCP stream moves under TLS.
    Closed,
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Stream::Tcp(_) => "Tcp",
            Stream::Unix(_) => "Unix",
            Stream::Tls(_) => "Tls",
            Stream::Closed => "Closed",
        })
    }
}

fn closed() -> std::io::Error {
    std::io::Error::other("closed")
}

impl Stream {
    fn set_deadline(&mut self, d: Option<Instant>) -> std::io::Result<()> {
        match self {
            Stream::Tcp(s) => s.set_deadline(d),
            Stream::Tls(s) => s.get_mut().set_deadline(d),
            Stream::Unix(s) => {
                let left = d.map(|d| {
                    d.saturating_duration_since(Instant::now())
                        .max(Duration::from_nanos(1))
                });
                s.set_read_timeout(left)?;
                s.set_write_timeout(left)
            }
            Stream::Closed => Err(closed()),
        }
    }

    /// Go's `net.OpError` prefix of a plain TCP stream (`read tcp L->R`).
    fn op_prefix(&self, op: &str) -> Option<String> {
        let Stream::Tcp(s) = self else { return None };
        let (l, r) = s.addrs?;
        Some(format!(
            "{op} tcp {}->{}",
            gonet::ip::sockaddr_string(&l),
            gonet::ip::sockaddr_string(&r)
        ))
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            Stream::Unix(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
            Stream::Closed => Err(closed()),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            Stream::Unix(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
            Stream::Closed => Err(closed()),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Tcp(s) => s.flush(),
            Stream::Unix(s) => s.flush(),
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
fn q_response_code(t: u8) -> Result<String> {
    quote(&response_code(t))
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
    /// While connecting (`ssl` and `startup`), Go's I/O error texts are reproduced for a
    /// plain TCP stream; afterwards lib/pq's `errRecover` and database/sql's retries take
    /// over, which this port declines.
    connecting: bool,
    /// `in_hot_standby` and `default_transaction_read_only` from ParameterStatus.
    in_hot_standby: Option<bool>,
    default_transaction_read_only: Option<bool>,
    /// lib/pq `binary_parameters`.
    binary_parameters: bool,
    /// The configuration and environment this connection was opened with: database/sql
    /// opens another pooled connection with them ([`Conn::open_another`]).
    origin: Option<Box<(Config, Env)>>,
    /// Which server this connection reached: the index of the host in the configuration's
    /// host list and the peer address (TCP) or socket path (UNIX).
    server: (usize, String),
}

/// Go `net.OpError` text for a failed connect (`syscall.Errno` text, from gonet).
fn errno_text(e: &std::io::Error) -> Option<String> {
    e.raw_os_error().map(gonet::errno::errno_text)
}

/// Where the `.pgpass` warnings go: stderr, like lib/pq's `pqutil.WarnFD`, unless a caller
/// asked to collect them ([`defer_warnings`]).
static WARNINGS: std::sync::Mutex<Option<Vec<String>>> = std::sync::Mutex::new(None);

/// Collect lib/pq's stderr warnings instead of printing them, so that a caller that may still
/// decline (and run the Go original, which prints them itself) can print them only when it
/// answers; [`take_warnings`] returns them.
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

/// Run `f` (a `Connector.open`) with lib/pq's warnings held back: they are printed when it
/// answers (a connection or Go's error) and dropped when it declines, since the Go original
/// then runs and prints them itself. Inside a caller's [`defer_warnings`] they stay collected.
fn hold_warnings<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    let outer = WARNINGS.lock().map(|w| w.is_some()).unwrap_or(true);
    if outer {
        return f();
    }
    defer_warnings();
    let r = f();
    let held = WARNINGS
        .lock()
        .ok()
        .and_then(|mut w| w.take())
        .unwrap_or_default();
    if !matches!(r, Err(Error::Unsupported(_))) {
        for w in held {
            warn(&w);
        }
    }
    r
}

fn warn(msg: &str) {
    if let Ok(mut w) = WARNINGS.lock()
        && let Some(v) = w.as_mut()
    {
        v.push(msg.to_string());
        return;
    }
    goslog::prelude::flush();
    let mut e = std::io::stderr().lock();
    let _ = e.write_all(msg.as_bytes());
    let _ = e.flush();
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
        datasource_rs::gopath::join(&[&home, ".pgpass"])
    } else {
        cfg.passfile.clone()
    };
    let Ok(meta) = std::fs::metadata(&passfile) else {
        return Ok(String::new());
    };
    // Go checks `Perm() & 0x77` (sic: hex) and warns on stderr.
    if meta.permissions().mode() & 0x77 != 0 {
        let w = format!(
            "WARNING: password file {} has group or world access; permissions should be u=rw (0600) or less\n",
            quote(&passfile)?
        );
        warn(&w);
        return Ok(String::new());
    }
    let Ok(data) = std::fs::read(&passfile) else {
        return Ok(String::new());
    };
    let host = cfg.host.as_str();
    let port = cfg.port.to_string();
    let socket = host.is_empty() || host.starts_with('/') || host.starts_with('@');
    let mut rest: &[u8] = &data;
    while !rest.is_empty() {
        let (raw, next) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        rest = next;
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        if raw.len() >= 64 * 1024 - 1 {
            return Err(unsupported(
                ".pgpass line longer than bufio.Scanner's limit",
            ));
        }
        let line = std::str::from_utf8(raw).map_err(|_| unsupported(".pgpass is not UTF-8"))?;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let split = split_fields(line);
        if split.len() != 5 {
            continue;
        }
        if (split[0] == "*" || split[0] == host || (split[0] == "localhost" && socket))
            && (split[1] == "*" || split[1] == port)
            && (split[2] == "*" || split[2] == cfg.database)
            && (split[3] == "*" || split[3] == cfg.user)
        {
            return Ok(split[4].clone());
        }
    }
    Ok(String::new())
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

#[cfg(target_os = "linux")]
fn connect_abstract(name: &str) -> std::io::Result<UnixStream> {
    use std::os::linux::net::SocketAddrExt;
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
    UnixStream::connect_addr(&addr)
}

#[cfg(not(target_os = "linux"))]
fn connect_abstract(_name: &str) -> std::io::Result<UnixStream> {
    Err(std::io::Error::from_raw_os_error(22))
}

/// lib/pq `dial`: the stream (the deadline is set by the caller).
fn dial(cfg: &Config) -> Result<Stream> {
    let timeout = connect_timeout(cfg);
    let (network, address) = cfg.network();
    if network == "unix" {
        let r = if let Some(name) = address.strip_prefix('@') {
            if !cfg!(target_os = "linux") {
                return Err(unsupported("abstract UNIX sockets outside Linux"));
            }
            connect_abstract(name)
        } else {
            UnixStream::connect(&address)
        };
        return match r {
            Ok(s) => Ok(Stream::Unix(s)),
            Err(e) => match errno_text(&e) {
                Some(t) => Err(go(format!("dial unix {address}: connect: {t}"))),
                None => Err(unsupported(format!("dial unix {address}: {e}"))),
            },
        };
    }
    if cfg.hostaddr.as_ref().is_some_and(|a| !a.zone().is_empty()) {
        return Err(unsupported("hostaddr with an IPv6 zone"));
    }
    // `net.Dialer{}.DialContext` (with the `connect_timeout` context): Go's resolver,
    // address order and `net.OpError` texts, from gonet.
    match gonet::dial_tcp(&address, timeout) {
        Ok(s) => Ok(Stream::Tcp(DeadlineTcp::new(s))),
        Err(gonet::Error::Go(t)) => Err(go(t)),
        Err(gonet::Error::Unsupported(t)) => Err(unsupported(t)),
    }
}

/// A result column (lib/pq `fieldDesc` + name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub oid: u32,
}

/// The rows of one query as Go's `rows.Next()` loop sees them.
#[derive(Debug, Clone, Default)]
pub struct Rows {
    pub columns: Vec<Column>,
    /// Text-format values; `None` is SQL NULL.
    pub rows: Vec<Vec<Option<Vec<u8>>>>,
    /// The error that ended `rows.Next()` early (Go's `rows.Err()`): a server error after
    /// the first row. tbls' driver never checks it, so the rows read so far are all it sees.
    pub err: Option<Error>,
}

/// One backend message.
struct Msg {
    t: u8,
    body: Vec<u8>,
}

fn put_cstr(b: &mut Vec<u8>, s: &str) -> Result<()> {
    if s.contains('\0') {
        return Err(unsupported("NUL in a protocol string"));
    }
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    Ok(())
}

fn frame(t: u8, body: &[u8]) -> Result<Vec<u8>> {
    let len = i32::try_from(body.len() + 4).map_err(|_| unsupported("message too long"))?;
    let mut m = Vec::with_capacity(body.len() + 5);
    m.push(t);
    m.extend_from_slice(&len.to_be_bytes());
    m.extend_from_slice(body);
    Ok(m)
}

fn be_i32(b: &[u8], at: usize) -> Result<i32> {
    b.get(at..at + 4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(i32::from_be_bytes)
        .ok_or_else(|| unsupported("short message"))
}

fn be_i16(b: &[u8], at: usize) -> Result<i16> {
    b.get(at..at + 2)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(i16::from_be_bytes)
        .ok_or_else(|| unsupported("short message"))
}

fn cstr(b: &[u8], at: &mut usize) -> Result<Vec<u8>> {
    let rest = b.get(*at..).ok_or_else(|| unsupported("short message"))?;
    let end = rest
        .iter()
        .position(|&c| c == 0)
        .ok_or_else(|| unsupported("unterminated string in message"))?;
    let s = rest[..end].to_vec();
    *at += end + 1;
    Ok(s)
}

fn utf8(b: Vec<u8>) -> Result<String> {
    String::from_utf8(b).map_err(|_| unsupported("protocol text is not UTF-8"))
}

/// Parse a RowDescription (names and type OIDs).
fn row_description(body: &[u8]) -> Result<Vec<Column>> {
    let n = usize::try_from(be_i16(body, 0)?).map_err(|_| unsupported("bad RowDescription"))?;
    let mut at = 2;
    let mut cols = Vec::with_capacity(n);
    for _ in 0..n {
        let name = utf8(cstr(body, &mut at)?)?;
        let oid = be_i32(body, at + 6)?;
        at += 18;
        cols.push(Column {
            name,
            oid: u32::from_be_bytes(oid.to_be_bytes()),
        });
    }
    Ok(cols)
}

fn data_row(body: &[u8]) -> Result<Vec<Option<Vec<u8>>>> {
    let n = usize::try_from(be_i16(body, 0)?).map_err(|_| unsupported("bad DataRow"))?;
    let mut at = 2;
    let mut row = Vec::with_capacity(n);
    for _ in 0..n {
        let l = be_i32(body, at)?;
        at += 4;
        if l < 0 {
            row.push(None);
            continue;
        }
        let l = usize::try_from(l).map_err(|_| unsupported("bad DataRow"))?;
        let v = body
            .get(at..at + l)
            .ok_or_else(|| unsupported("short DataRow"))?;
        row.push(Some(v.to_vec()));
        at += l;
    }
    Ok(row)
}

/// One failed attempt of `Connector.open`: Go's error, or a decline.
enum Attempt {
    Failed(String),
}

impl Conn {
    /// `sql.Open("postgres", dsn)` + `db.Ping()` with lib/pq: parse the DSN, connect
    /// (`Connector.open`), then `Ping` (`simpleQuery(";")`).
    pub fn open(dsn: &str) -> Result<Conn> {
        let env = Env::current()?;
        Self::open_with_env(dsn, &env)
    }

    /// [`Conn::open`] with an explicit environment.
    pub fn open_with_env(dsn: &str, env: &Env) -> Result<Conn> {
        hold_warnings(|| Self::open_and_ping(dsn, env))
    }

    fn open_and_ping(dsn: &str, env: &Env) -> Result<Conn> {
        let cfg = new_config(dsn, env)?;
        let mut conn = Self::connect(&cfg, env)?;
        if conn.simple_query(";").is_err() {
            return Err(unsupported(
                "Ping failed: database/sql retries (driver.ErrBadConn)",
            ));
        }
        conn.origin = Some(Box::new((cfg, env.clone())));
        Ok(conn)
    }

    /// What database/sql does when a query needs a connection while this one is busy (Go
    /// queries each table while the table list is still open): `Connector.Connect` again,
    /// without a Ping. Its `.pgpass` warnings are printed again, and a server that admits
    /// only one connection (`CONNECTION LIMIT 1`, `max_connections`) fails it with the
    /// error Go returns from that query.
    pub fn open_another(&self) -> Result<Conn> {
        let Some(origin) = self.origin.as_deref() else {
            return Err(unsupported("connection opened without a configuration"));
        };
        let (cfg, env) = origin;
        let mut conn = hold_warnings(|| {
            let conn = Self::connect(cfg, env)?;
            // The port reads every result on the first connection; Go runs the per-table
            // queries on this one. With several hosts (a host that admits one connection
            // of the role, a failover), it can be another server with other answers.
            if conn.server != self.server {
                return Err(unsupported(format!(
                    "database/sql's second pooled connection reached another server \
                     (host #{} {}, the first is host #{} {})",
                    conn.server.0, conn.server.1, self.server.0, self.server.1
                )));
            }
            Ok(conn)
        })?;
        conn.origin = Some(Box::new((cfg.clone(), env.clone())));
        Ok(conn)
    }

    /// lib/pq `Connector.open`: every host in turn, with `sslmode` prefer/allow retries and
    /// `target_session_attrs`.
    fn connect(cfg: &Config, env: &Env) -> Result<Conn> {
        if cfg.load_balance_hosts == "random" && !cfg.multi.is_empty() {
            return Err(unsupported(
                "load_balance_hosts=random (Go shuffles the hosts at random)",
            ));
        }
        // Go sends the run-time parameters in map order; the server compares names without
        // regard to ASCII case, so the last of two such names wins at random.
        let mut seen = std::collections::BTreeSet::new();
        if cfg
            .runtime
            .keys()
            .any(|k| !seen.insert(k.to_ascii_lowercase()))
        {
            return Err(unsupported(
                "two run-time parameters differ only in case (Go sends them in random order)",
            ));
        }
        let mut tsa = cfg.target_session_attrs.clone();
        loop {
            // (host, port, error) of each failed attempt.
            let mut errs: Vec<(String, u16, String)> = Vec::new();
            for (i, host) in cfg.hosts().into_iter().enumerate() {
                match Self::connect_host(&host, env, &tsa)? {
                    Ok(mut conn) => {
                        conn.server.0 = i;
                        return Ok(conn);
                    }
                    Err(Attempt::Failed(e)) => {
                        errs.push((host.host.clone(), host.port, e));
                    }
                }
            }
            // prefer-standby is treated as standby in checkTSA; no host was a standby:
            // try again in any mode.
            if cfg.target_session_attrs == "prefer-standby" {
                if tsa != "any" {
                    tsa = "any".into();
                    continue;
                }
                // lib/pq checks c.cfg.TargetSessionAttrs (still prefer-standby), not tsa, so
                // `goto restartAll` repeats forever and Go never returns.
                return Err(unsupported(
                    "target_session_attrs=prefer-standby and no host connects: lib/pq \
                     retries every host forever",
                ));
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

    /// One host of `Connector.open` (`restartHost` included).
    fn connect_host(
        cfg: &Config,
        env: &Env,
        tsa: &str,
    ) -> Result<std::result::Result<Conn, Attempt>> {
        let mut mode = cfg.ssl_mode.clone();
        loop {
            let mut cfg = cfg.clone();
            cfg.password = password_from_pgpass(&cfg, env)?;
            let timeout = connect_timeout(&cfg);
            // Go takes the deadline before dialing.
            let deadline = timeout.map(|t| Instant::now() + t);
            let mut stream = match dial(&cfg) {
                Ok(s) => s,
                Err(Error::Go(e)) => return Ok(Err(Attempt::Failed(e))),
                Err(e) => return Err(e),
            };
            if deadline.is_some() {
                stream.set_deadline(deadline).map_err(io_err)?;
            }
            let peer = match &stream {
                Stream::Tcp(t) => t.addrs.map(|(_, r)| r.to_string()).unwrap_or_default(),
                _ => cfg.network().1,
            };
            let mut conn = Conn {
                r: BufReader::new(stream),
                deferred: None,
                connecting: true,
                in_hot_standby: None,
                default_transaction_read_only: None,
                binary_parameters: cfg.binary_parameters,
                origin: None,
                server: (0, peer),
            };
            match conn.ssl(&cfg, &mode, env) {
                Err(Error::Go(_)) if mode == "prefer" => {
                    // lib/pq leaves this connection open; the server sees it go away.
                    mode = "disable".into();
                    continue;
                }
                Err(Error::Go(e)) => return Ok(Err(Attempt::Failed(e))),
                Err(e) => return Err(e),
                Ok(()) => {}
            }
            match conn.startup(&cfg) {
                Err(Error::Go(_)) if cfg.runtime.len() > 1 => {
                    return Err(unsupported(
                        "startup failed with several run-time parameters (Go sends them in \
                         random map order; the server names the first one it rejects)",
                    ));
                }
                Err(Error::Go(_)) if mode == "allow" => {
                    mode = "require".into();
                    continue;
                }
                Err(Error::Go(e)) => return Ok(Err(Attempt::Failed(e))),
                Err(e) => return Err(e),
                Ok(()) => {}
            }
            conn.connecting = false;
            conn.r.get_mut().set_deadline(None).map_err(io_err)?;
            match conn.check_tsa(tsa)? {
                Ok(()) => return Ok(Ok(conn)),
                Err(e) => return Ok(Err(Attempt::Failed(e))),
            }
        }
    }

    /// lib/pq `getBool`: the first value of a one-row result, `true` for a `bool` column
    /// that is true or a text column that is `on`.
    fn get_bool(&mut self, q: &str) -> Result<bool> {
        let rows = self.simple_query(q).map_err(|e| match e {
            Error::Go(t) => unsupported(format!("{q}: {t} (lib/pq's simpleQuery path)")),
            e => e,
        })?;
        if rows.err.is_some() {
            return Err(unsupported(format!("{q}: error after the first row")));
        }
        let Some(row) = rows.rows.first() else {
            return Err(unsupported(format!(
                "{q}: no rows (rows.Next returns io.EOF)"
            )));
        };
        let (Some(col), Some(v)) = (rows.columns.first(), row.first()) else {
            return Err(unsupported(format!("{q}: no column")));
        };
        let Some(v) = v else {
            return Err(unsupported(format!("{q}: NULL (parseBool of <nil>)")));
        };
        match col.oid {
            16 => Ok(v.as_slice() == b"t"),
            25 | 1043 | 19 | 1042 => Ok(v.as_slice() == b"on"),
            o => Err(unsupported(format!("{q}: a column of type oid {o}"))),
        }
    }

    /// lib/pq `checkTSA`: `Ok(Err(text))` when this server does not qualify.
    fn check_tsa(&mut self, tsa: &str) -> Result<std::result::Result<(), String>> {
        let fail = |s: &str| Ok(Err(s.to_string()));
        match tsa {
            "" | "any" => Ok(Ok(())),
            "read-write" | "read-only" => {
                // getro, then (lib/pq asks twice when the server did not report it).
                let mut readonly = match self.default_transaction_read_only {
                    Some(b) => b,
                    None => self.get_bool("show transaction_read_only")?,
                };
                if self.default_transaction_read_only.is_none() {
                    readonly = self.get_bool("show transaction_read_only")?;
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
                    None => self.get_bool("select pg_catalog.pg_is_in_recovery()")?,
                };
                if hs {
                    return fail("server is in hot standby mode");
                }
                Ok(Ok(()))
            }
            "primary" | "standby" | "prefer-standby" => {
                let hs = match self.in_hot_standby {
                    Some(b) => b,
                    None => self.get_bool("select pg_catalog.pg_is_in_recovery()")?,
                };
                if (tsa == "standby" || tsa == "prefer-standby") && !hs {
                    return fail("server is not in hot standby mode");
                }
                if tsa == "primary" && hs {
                    return fail("server is in hot standby mode");
                }
                Ok(Ok(()))
            }
            other => Err(unsupported(format!("target_session_attrs {other}"))),
        }
    }

    /// lib/pq `processParameterStatus` (the parameters this port uses).
    fn parameter_status(&mut self, body: &[u8]) -> Result<()> {
        let mut at = 0;
        let name = cstr(body, &mut at)?;
        let value = cstr(body, &mut at)?;
        let b = match std::str::from_utf8(&value) {
            Ok(v) => crate::pq::strconv::parse_bool(v)?.ok(),
            Err(_) => None,
        };
        match name.as_slice() {
            b"in_hot_standby" if b.is_some() => self.in_hot_standby = b,
            b"default_transaction_read_only" if b.is_some() => {
                self.default_transaction_read_only = b;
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
            self.send(&req)?;
            let mut b = [0u8; 1];
            if let Err(e) = self.r.read_exact(&mut b) {
                return Err(self.read_error(e, 0));
            }
            if b[0] != b'S' {
                return Err(go(ERR_SSL_NOT_SUPPORTED));
            }
            if !self.r.buffer().is_empty() {
                return Err(unsupported("bytes after the SSLRequest answer"));
            }
        }
        let Stream::Tcp(tcp) = std::mem::replace(self.r.get_mut(), Stream::Closed) else {
            return Err(unsupported("TLS over a non-TCP stream"));
        };
        let conn = match tls::client(tcp, &up.cfg) {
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
                return Err(unsupported(
                    "verify-ca without peer certificates (Go panics)",
                ));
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

    /// A read error while connecting. `got` is how many bytes of the current `io.ReadFull`
    /// had arrived: Go returns `EOF` for none and `unexpected EOF` for some (an end of the
    /// stream is `Ok(0)` from every stream, TLS at a record boundary included).
    fn read_error(&self, e: std::io::Error, got: usize) -> Error {
        if !self.connecting {
            return io_err(e);
        }
        if e.kind() == std::io::ErrorKind::UnexpectedEof && e.get_ref().is_none() {
            return go(if got == 0 { "EOF" } else { "unexpected EOF" });
        }
        self.op_error("read", e)
    }

    /// Go's `net.OpError` for a plain TCP stream while connecting.
    fn op_error(&self, op: &str, e: std::io::Error) -> Error {
        if let Stream::Tls(_) = self.r.get_ref() {
            // gohttp's TLS stream carries Go's texts (alerts, `unexpected EOF`, timeouts).
            return match gohttp::tls::go_error_of(&e) {
                gohttp::Error::Go(t) if self.connecting => go(t),
                _ => io_err(e),
            };
        }
        let Some(prefix) = self.r.get_ref().op_prefix(op) else {
            return io_err(e);
        };
        if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) && e.raw_os_error().is_none_or(|n| n == 11)
        {
            return go(format!("{prefix}: i/o timeout"));
        }
        match e.raw_os_error() {
            Some(n) if self.connecting => {
                go(format!("{prefix}: {op}: {}", gonet::errno::errno_text(n)))
            }
            _ => io_err(e),
        }
    }

    fn send(&mut self, b: &[u8]) -> Result<()> {
        let s = self.r.get_mut();
        let r = s.write_all(b).and_then(|()| s.flush());
        match r {
            Ok(()) => Ok(()),
            // The deferred TLS handshake runs on the first write.
            Err(e) if self.connecting => Err(self.op_error("write", e)),
            Err(e) => Err(io_err(e)),
        }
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

    fn recv_message(&mut self) -> Result<Msg> {
        let mut hdr = [0u8; 5];
        if let Err((e, got)) = self.read_full(&mut hdr) {
            return Err(self.read_error(e, got));
        }
        let t = hdr[0];
        // Go: int(binary.BigEndian.Uint32(x[1:])) - 4 on a 64-bit int.
        let n = i64::from(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])) - 4;
        if t == b'E' && !(4..=MAX_ERRLEN as i64).contains(&n) {
            // "Ecould not fork new process [..]": plain text up to a NUL.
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
            let text = String::from_utf8(text)
                .map_err(|_| unsupported("pq: server error text is not UTF-8"))?;
            return Err(go(format!("pq: server error: {text}")));
        }
        let n = usize::try_from(n).map_err(|_| unsupported("negative message length"))?;
        if n > 64 << 20 {
            // Go allocates and reads it all; only the end of the stream is reproduced.
            let mut left = n;
            let mut sink = vec![0u8; 1 << 16];
            let mut got = 0usize;
            while left > 0 {
                let k = left.min(sink.len());
                match self.r.read(&mut sink[..k]) {
                    Ok(0) => {
                        let e = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
                        return Err(self.read_error(e, got));
                    }
                    Ok(m) => {
                        left -= m;
                        got += m;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(self.read_error(e, got)),
                }
            }
            return Err(unsupported("a message longer than 64 MiB arrived whole"));
        }
        let mut body = vec![0u8; n];
        if let Err((e, got)) = self.read_full(&mut body) {
            return Err(self.read_error(e, got));
        }
        Ok(Msg { t, body })
    }

    /// lib/pq `recv`: an ErrorResponse becomes the error, notices are skipped.
    fn recv(&mut self) -> Result<Msg> {
        loop {
            let m = self.recv_message()?;
            match m.t {
                b'E' => {
                    let e = PgError::parse(&m.body);
                    if e.malformed {
                        return Err(unsupported(
                            "malformed ErrorResponse while connecting (lib/pq panics)",
                        ));
                    }
                    if e.non_utf8 {
                        return Err(unsupported(
                            "server error text is not UTF-8 (Go prints the raw bytes)",
                        ));
                    }
                    return Err(go(e.text("")));
                }
                b'N' | b'A' => {}
                _ => return Ok(m),
            }
        }
    }

    /// lib/pq `recv1`: every asynchronous message is skipped, ErrorResponse included in
    /// the returned messages.
    fn recv1(&mut self) -> Result<Msg> {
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
    fn startup(&mut self, cfg: &Config) -> Result<()> {
        if let Some(e) = self.deferred.take() {
            return Err(e);
        }
        let mut b = Vec::new();
        b.extend_from_slice(&cfg.max_protocol().to_be_bytes());
        if !cfg.user.is_empty() {
            put_cstr(&mut b, "user")?;
            put_cstr(&mut b, &cfg.user)?;
        }
        if !cfg.database.is_empty() {
            put_cstr(&mut b, "database")?;
            put_cstr(&mut b, &cfg.database)?;
        }
        if !cfg.options.is_empty() {
            put_cstr(&mut b, "options")?;
            put_cstr(&mut b, &cfg.options)?;
        }
        if !cfg.application_name.is_empty() {
            put_cstr(&mut b, "application_name")?;
            put_cstr(&mut b, &cfg.application_name)?;
        }
        put_cstr(&mut b, "client_encoding")?;
        put_cstr(&mut b, &cfg.client_encoding)?;
        put_cstr(&mut b, "datestyle")?;
        put_cstr(&mut b, &cfg.datestyle)?;
        for (k, v) in &cfg.runtime {
            put_cstr(&mut b, k)?;
            put_cstr(&mut b, v)?;
        }
        b.push(0);
        let len = i32::try_from(b.len() + 4).map_err(|_| unsupported("startup too long"))?;
        let mut pkt = len.to_be_bytes().to_vec();
        pkt.extend_from_slice(&b);
        self.send(&pkt)?;
        loop {
            let m = self.recv()?;
            match m.t {
                b'K' => {
                    if m.body.len() < 4 {
                        return Err(unsupported("short BackendKeyData (Go panics)"));
                    }
                    if m.body.len() > 4 + 256 {
                        return Err(go(format!(
                            "pq: cancellation key longer than 256 bytes: {} bytes",
                            m.body.len() - 4
                        )));
                    }
                }
                b'S' => self.parameter_status(&m.body)?,
                b'R' => self.auth(&m.body, cfg)?,
                b'v' => {
                    let newest_minor = be_i32(&m.body, 0)?;
                    let server = (196_608 & !0xFFFF) | newest_minor;
                    if server < cfg.min_protocol() {
                        return Err(go(format!(
                            "pq: protocol version mismatch: min_protocol_version={}; server supports up to 3.{newest_minor}",
                            cfg.min_protocol_version
                        )));
                    }
                }
                b'Z' => return Ok(()),
                t => {
                    return Err(go(format!(
                        "pq: unknown response for startup: {}",
                        q_response_code(t)?
                    )));
                }
            }
        }
    }

    fn auth(&mut self, body: &[u8], cfg: &Config) -> Result<()> {
        match be_i32(body, 0)? {
            0 => Ok(()),
            3 => {
                let mut p = Vec::new();
                put_cstr(&mut p, &cfg.password)?;
                let m = frame(b'p', &p)?;
                self.send(&m)
            }
            5 => {
                let salt = body
                    .get(4..8)
                    .ok_or_else(|| unsupported("short MD5 salt"))?;
                let mut inner = cfg.password.as_bytes().to_vec();
                inner.extend_from_slice(cfg.user.as_bytes());
                let mut outer = scram::md5s(&inner).into_bytes();
                outer.extend_from_slice(salt);
                let h = format!("md5{}", scram::md5s(&outer));
                let mut p = Vec::new();
                put_cstr(&mut p, &h)?;
                let m = frame(b'p', &p)?;
                self.send(&m)
            }
            code @ (1 | 2 | 4 | 9) => Err(go(format!(
                "pq: unsupported authentication method: {}",
                auth_code(code)
            ))),
            7 => Err(go(
                "pq: kerberos error: no GSSAPI provider registered (import github.com/lib/pq/auth/kerberos)",
            )),
            8 => Err(go("pq: GSSAPI protocol error")),
            10 => self.scram(cfg),
            code => Err(go(format!(
                "pq: unknown authentication response: {}",
                auth_code(code)
            ))),
        }
    }

    /// lib/pq's SASL branch of `auth` (SCRAM-SHA-256, the password as given).
    fn scram(&mut self, cfg: &Config) -> Result<()> {
        let mut sc = scram::Client::new(&cfg.user, &cfg.password);
        sc.step(&[]);
        if let Some(e) = sc.err() {
            return Err(go(format!("pq: SCRAM-SHA-256 error: {e}")));
        }
        let mut p = Vec::new();
        put_cstr(&mut p, "SCRAM-SHA-256")?;
        let first = sc.out().to_vec();
        let n = i32::try_from(first.len()).map_err(|_| unsupported("SCRAM message"))?;
        p.extend_from_slice(&n.to_be_bytes());
        p.extend_from_slice(&first);
        let m = frame(b'p', &p)?;
        self.send(&m)?;
        for want in [11, 12] {
            let m = self.recv()?;
            if m.t != b'R' {
                return Err(go(format!(
                    "pq: unexpected password response: {}",
                    q_response_code(m.t)?
                )));
            }
            if be_i32(&m.body, 0)? != want {
                return Err(go(format!(
                    "pq: unexpected authentication response: {}",
                    q_response_code(m.t)?
                )));
            }
            let data = &m.body[4..];
            if want == 12 && data.starts_with(b"e=") && std::str::from_utf8(data).is_err() {
                return Err(unsupported(
                    "SCRAM server error text is not UTF-8 (Go prints the raw bytes)",
                ));
            }
            sc.step(data);
            if let Some(e) = sc.err() {
                return Err(go(format!("pq: SCRAM-SHA-256 error: {e}")));
            }
            if want == 11 {
                let m = frame(b'p', sc.out())?;
                self.send(&m)?;
            }
        }
        Ok(())
    }

    /// Read up to ReadyForQuery (lib/pq `readReadyForQuery` after an error).
    fn read_ready_for_query(&mut self) -> Result<()> {
        let m = self.recv1()?;
        if m.t == b'Z' {
            return Ok(());
        }
        Err(unsupported(format!(
            "pq: unexpected message {:?}; expected ReadyForQuery",
            m.t as char
        )))
    }

    /// lib/pq's `binary_parameters` mode of `conn.query` (`sendBinaryModeQuery`: Parse,
    /// Bind, Describe portal, Execute and Sync at once, every result column in text).
    fn binary_mode_query(&mut self, q: &str, args: &[&str]) -> Result<Rows> {
        if args.len() >= 65536 {
            return Err(go(format!(
                "pq: got {} parameters but PostgreSQL only supports 65535 parameters",
                args.len()
            )));
        }
        let mut p = Vec::new();
        put_cstr(&mut p, "")?;
        put_cstr(&mut p, q)?;
        p.extend_from_slice(&0i16.to_be_bytes());
        let mut msg = frame(b'P', &p)?;
        let mut b = vec![0u8, 0u8];
        // No []byte argument: no parameter format codes.
        b.extend_from_slice(&0i16.to_be_bytes());
        let n = i16::try_from(args.len()).unwrap_or(-1);
        b.extend_from_slice(&n.to_be_bytes());
        for a in args {
            let l = i32::try_from(a.len()).map_err(|_| unsupported("parameter too long"))?;
            b.extend_from_slice(&l.to_be_bytes());
            b.extend_from_slice(a.as_bytes());
        }
        b.extend_from_slice(&0i16.to_be_bytes());
        msg.extend(frame(b'B', &b)?);
        msg.extend(frame(b'D', b"P\0")?);
        let mut e = vec![0u8];
        e.extend_from_slice(&0i32.to_be_bytes());
        msg.extend(frame(b'E', &e)?);
        msg.extend(frame(b'S', &[])?);
        self.send(&msg)?;

        // readParseResponse, readBindResponse
        for (want, what) in [(b'1', "Parse"), (b'2', "Bind")] {
            let m = self.recv1()?;
            match m.t {
                t if t == want => {}
                b'E' => {
                    let e = PgError::parse(&m.body);
                    self.read_ready_for_query()?;
                    return Err(server_error(&e, q));
                }
                t => {
                    return Err(unsupported(format!(
                        "pq: unexpected {what} response {:?}",
                        t as char
                    )));
                }
            }
        }
        // readPortalDescribeResponse
        let m = self.recv1()?;
        let columns = match m.t {
            b'T' => row_description(&m.body)?,
            b'n' => Vec::new(),
            b'E' => {
                let e = PgError::parse(&m.body);
                self.read_ready_for_query()?;
                return Err(server_error(&e, q));
            }
            t => {
                return Err(unsupported(format!(
                    "pq: unexpected Describe response {:?}",
                    t as char
                )));
            }
        };
        self.post_execute(q, columns)
    }

    /// `db.Query(q)` or `db.Query(q, args...)` with lib/pq (`conn.query`); the arguments
    /// are already encoded as lib/pq encodes them in text format.
    pub fn query(&mut self, q: &str, args: &[&str]) -> Result<Rows> {
        if args.is_empty() {
            self.simple_query(q)
        } else {
            self.extended_query(q, args)
        }
    }

    /// lib/pq `simpleQuery` followed by the `rows.Next()` loop.
    fn simple_query(&mut self, q: &str) -> Result<Rows> {
        let mut b = Vec::new();
        put_cstr(&mut b, q)?;
        let m = frame(b'Q', &b)?;
        self.send(&m)?;
        // `res` with whether a RowDescription was seen (Go `res.colNames != nil`).
        let mut res: Option<(Rows, bool)> = None;
        let mut res_err: Option<PgError> = None;
        loop {
            let m = self.recv1()?;
            match m.t {
                b'C' | b'I' => {
                    if res_err.is_some() {
                        return Err(unsupported(
                            "pq: unexpected message in simple query execution",
                        ));
                    }
                    let described = res.get_or_insert_with(|| (Rows::default(), false)).1;
                    if m.t == b'C' && described {
                        // A SELECT with no rows: Next reads the ReadyForQuery.
                        let (mut r, _) = res.take().unwrap_or_default();
                        self.next_rows(&mut r, None)?;
                        return Ok(r);
                    }
                }
                b'Z' => {
                    if let Some(e) = res_err {
                        return Err(server_error(&e, q));
                    }
                    return Ok(res.map(|(r, _)| r).unwrap_or_default());
                }
                b'E' => {
                    res = None;
                    res_err = Some(PgError::parse(&m.body));
                }
                b'D' => {
                    let Some((mut r, _)) = res.take() else {
                        return Err(unsupported(
                            "pq: unexpected DataRow in simple query execution",
                        ));
                    };
                    self.next_rows(&mut r, Some(m))?;
                    return Ok(r);
                }
                b'T' => {
                    res = Some((
                        Rows {
                            columns: row_description(&m.body)?,
                            ..Default::default()
                        },
                        true,
                    ));
                }
                t => {
                    return Err(unsupported(format!(
                        "pq: unknown response for simple query: {:?}",
                        t as char
                    )));
                }
            }
        }
    }

    /// The `rows.Next()` loop until it returns false (lib/pq `rows.Next`), starting with a
    /// message already read.
    fn next_rows(&mut self, r: &mut Rows, mut first: Option<Msg>) -> Result<()> {
        let mut res_err: Option<PgError> = None;
        loop {
            let m = match first.take() {
                Some(m) => m,
                None => self.recv1()?,
            };
            match m.t {
                b'E' => res_err = Some(PgError::parse(&m.body)),
                b'C' | b'I' => {}
                b'Z' => {
                    if let Some(e) = res_err {
                        r.err = Some(server_error(&e, ""));
                    }
                    return Ok(());
                }
                b'D' => {
                    if res_err.is_some() {
                        return Err(unsupported("pq: unexpected DataRow after error"));
                    }
                    r.rows.push(data_row(&m.body)?);
                }
                b'T' => return Err(unsupported("multiple result sets are not ported")),
                t => {
                    return Err(unsupported(format!(
                        "pq: unexpected message after execute: {:?}",
                        t as char
                    )));
                }
            }
        }
    }

    /// lib/pq `prepareTo(q, "")` + `stmt.exec(args)` + the `rows.Next()` loop.
    fn extended_query(&mut self, q: &str, args: &[&str]) -> Result<Rows> {
        if self.binary_parameters {
            return self.binary_mode_query(q, args);
        }
        // Parse + Describe(statement) + Sync
        let mut p = Vec::new();
        put_cstr(&mut p, "")?;
        put_cstr(&mut p, q)?;
        p.extend_from_slice(&0i16.to_be_bytes());
        let mut msg = frame(b'P', &p)?;
        let mut d = vec![b'S'];
        put_cstr(&mut d, "")?;
        msg.extend(frame(b'D', &d)?);
        msg.extend(frame(b'S', &[])?);
        self.send(&msg)?;

        // readParseResponse
        let m = self.recv1()?;
        match m.t {
            b'1' => {}
            b'E' => {
                let e = PgError::parse(&m.body);
                self.read_ready_for_query()?;
                return Err(server_error(&e, q));
            }
            t => {
                return Err(unsupported(format!(
                    "pq: unexpected Parse response {:?}",
                    t as char
                )));
            }
        }
        // readStatementDescribeResponse
        let mut nparams = 0usize;
        let columns;
        loop {
            let m = self.recv1()?;
            match m.t {
                b't' => {
                    nparams = usize::try_from(be_i16(&m.body, 0)?)
                        .map_err(|_| unsupported("bad ParameterDescription"))?;
                }
                b'n' => {
                    columns = Vec::new();
                    break;
                }
                b'T' => {
                    columns = row_description(&m.body)?;
                    break;
                }
                b'E' => {
                    let e = PgError::parse(&m.body);
                    self.read_ready_for_query()?;
                    return Err(server_error(&e, q));
                }
                t => {
                    return Err(unsupported(format!(
                        "pq: unexpected Describe statement response {:?}",
                        t as char
                    )));
                }
            }
        }
        // decideColumnFormats: every column this port reads is text.
        if columns.iter().any(|c| BINARY_RESULT_OIDS.contains(&c.oid)) {
            return Err(unsupported("a result column lib/pq reads in binary format"));
        }
        self.read_ready_for_query()?;

        // stmt.exec
        if args.len() != nparams {
            return Err(go(format!(
                "pq: got {} parameters but the statement requires {nparams}",
                args.len()
            )));
        }
        let mut b = Vec::new();
        put_cstr(&mut b, "")?;
        put_cstr(&mut b, "")?;
        b.extend_from_slice(&0i16.to_be_bytes());
        let n = i16::try_from(args.len()).map_err(|_| unsupported("too many parameters"))?;
        b.extend_from_slice(&n.to_be_bytes());
        for a in args {
            let l = i32::try_from(a.len()).map_err(|_| unsupported("parameter too long"))?;
            b.extend_from_slice(&l.to_be_bytes());
            b.extend_from_slice(a.as_bytes());
        }
        // colFmtDataAllText: zero result format codes.
        b.extend_from_slice(&0i16.to_be_bytes());
        let mut msg = frame(b'B', &b)?;
        let mut e = Vec::new();
        put_cstr(&mut e, "")?;
        e.extend_from_slice(&0i32.to_be_bytes());
        msg.extend(frame(b'E', &e)?);
        msg.extend(frame(b'S', &[])?);
        self.send(&msg)?;

        // readBindResponse
        let m = self.recv1()?;
        match m.t {
            b'2' => {}
            b'E' => {
                let e = PgError::parse(&m.body);
                self.read_ready_for_query()?;
                return Err(server_error(&e, q));
            }
            t => {
                return Err(unsupported(format!(
                    "pq: unexpected Bind response {:?}",
                    t as char
                )));
            }
        }
        self.post_execute(q, columns)
    }

    /// lib/pq `postExecuteWorkaround`, then the `rows.Next()` loop.
    fn post_execute(&mut self, q: &str, columns: Vec<Column>) -> Result<Rows> {
        let m = self.recv1()?;
        match m.t {
            b'E' => {
                let e = PgError::parse(&m.body);
                self.read_ready_for_query()?;
                Err(server_error(&e, q))
            }
            b'C' | b'D' | b'I' => {
                let mut r = Rows {
                    columns,
                    ..Default::default()
                };
                self.next_rows(&mut r, Some(m))?;
                Ok(r)
            }
            t => Err(unsupported(format!(
                "pq: unexpected message during extended query execution: {:?}",
                t as char
            ))),
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        // lib/pq `conn.Close` sends Terminate.
        if let Ok(m) = frame(b'X', &[]) {
            let s = self.r.get_mut();
            let _ = s.write_all(&m);
            let _ = s.flush();
        }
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
            non_utf8: false,
            malformed: false,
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
    fn malformed_server_errors_decline() {
        assert!(!PgError::parse(b"SFATAL\0C28000\0Mm\0\0").malformed);
        assert!(!PgError::parse(b"\0").malformed);
        // a field without its terminator: readBuf.string panics
        assert!(PgError::parse(b"SFATAL\0C28000\0Mno terminator").malformed);
        // no final NUL: readBuf.byte reads past the end
        assert!(PgError::parse(b"SFATAL\0Mm\0").malformed);
        assert!(PgError::parse(b"").malformed);
        assert!(matches!(
            server_error(&PgError::parse(b"SERROR\0Mm"), "q"),
            Error::Unsupported(_)
        ));
    }

    #[test]
    fn non_utf8_server_errors_decline() {
        // Go keeps the raw bytes of a message in a legacy encoding (e.g. lc_messages in
        // LATIN1 before client_encoding applies); a String cannot hold them.
        let e = PgError::parse(b"SFATAL\0C28P01\0Mf\xfcr\0\0");
        assert!(e.non_utf8);
        assert!(matches!(server_error(&e, ""), Error::Unsupported(_)));
        let e = PgError::parse("SFATAL\0C28P01\0Mf\u{fc}r\0\0".as_bytes());
        assert!(!e.non_utf8);
        assert_eq!(e.text(""), "pq: f\u{fc}r (28P01)");
        // Fields lib/pq's Error() does not print may be anything.
        assert!(!PgError::parse(b"SERROR\0Dd\xfc\0Mm\0\0").non_utf8);
    }

    #[test]
    fn warnings_of_a_declined_open_are_dropped() {
        // Inside a caller's defer_warnings: kept for the caller, whatever happens.
        defer_warnings();
        let r: Result<()> = hold_warnings(|| {
            warn("w1\n");
            Err(unsupported("x"))
        });
        assert!(r.is_err());
        assert_eq!(take_warnings(), vec!["w1\n".to_string()]);
        *WARNINGS.lock().unwrap() = None;
        // On its own: a decline drops them (the Go original prints them itself) and leaves
        // warnings undeferred.
        let r: Result<()> = hold_warnings(|| {
            warn("w2\n");
            Err(unsupported("x"))
        });
        assert!(r.is_err());
        assert!(WARNINGS.lock().unwrap().is_none());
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
    }
}
