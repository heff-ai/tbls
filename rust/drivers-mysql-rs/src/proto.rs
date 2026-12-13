//! The MySQL client/server protocol as go-sql-driver/mysql v1.10.1 speaks it
//! (`connector.go`, `packets.go`, `auth.go`, `connection.go`, `compress.go`,
//! `statement.go`), so the server sees the same session and answers the same way:
//!
//! - TCP (`tcp`, `tcp4`, `tcp6` through gonet) or unix sockets, `timeout`, `readTimeout`,
//!   `writeTimeout` (a deadline that passes is Go's `i/o timeout`);
//! - handshake v10, the same client capability flags (`clientFoundRows`, `compress`,
//!   `multiStatements`), the `collation` id, connection attributes, TLS after the SSL
//!   request packet (`crate::tls`);
//! - authentication: `mysql_native_password` (`allowNativePasswords`),
//!   `caching_sha2_password` (fast path; full path in clear text over TLS or a unix socket,
//!   else with the server's RSA public key, RSA-OAEP), `sha256_password`,
//!   `mysql_clear_password` (`allowCleartextPasswords`), `mysql_old_password`
//!   (`allowOldPasswords`), MariaDB `client_ed25519`, the plugin switch request, unknown
//!   plugins (with go-sql-driver's log lines);
//! - zlib compression (`compress=true`), `maxAllowedPacket` (also `SELECT
//!   @@max_allowed_packet`), `SET NAMES <charset> [COLLATE <collation>]`, the system
//!   variables of the DSN (`SET k = v, ...`);
//! - `COM_PING`, `COM_QUERY` (text result sets) for queries without arguments or with
//!   `interpolateParams`, `COM_STMT_PREPARE` / `COM_STMT_EXECUTE` / `COM_STMT_CLOSE`
//!   (binary result sets) for queries with arguments, `COM_QUIT` on drop.
//!
//! Server errors become `Error::Go` with `MySQLError.Error()`'s text (`Error 1045 (28000):
//! ...`); a connection the server closes prints go-sql-driver's log line and `invalid
//! connection`; I/O errors carry Go's `net.OpError` texts; a packet shorter than what
//! go-sql-driver reads from it is Go's slice panic (ADR-024).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

use gohttp::tls;

use schema_rs::{Error, Result};

use crate::auth;
use crate::dsn::{Config, split_host_port};
use crate::golog;
use crate::tls::{TlsSetup, from_http, verify_server_certificate};
use crate::unixsock::{self, UnixSock, UnixStream};

const MAX_PACKET_SIZE: usize = (1 << 24) - 1;

const I_OK: u8 = 0x00;
const I_AUTH_MORE_DATA: u8 = 0x01;
const I_LOCAL_IN_FILE: u8 = 0xfb;
const I_EOF: u8 = 0xfe;
const I_ERR: u8 = 0xff;

const CLIENT_MYSQL: u32 = 1;
const CLIENT_LONG_FLAG: u32 = 1 << 2;
const CLIENT_CONNECT_WITH_DB: u32 = 1 << 3;
const CLIENT_LOCAL_FILES: u32 = 1 << 7;
const CLIENT_PROTOCOL_41: u32 = 1 << 9;
const CLIENT_SSL: u32 = 1 << 11;
const CLIENT_TRANSACTIONS: u32 = 1 << 13;
const CLIENT_SECURE_CONN: u32 = 1 << 15;
const CLIENT_MULTI_RESULTS: u32 = 1 << 17;
const CLIENT_PLUGIN_AUTH: u32 = 1 << 19;
const CLIENT_CONNECT_ATTRS: u32 = 1 << 20;
const CLIENT_PLUGIN_AUTH_LEN_ENC_CLIENT_DATA: u32 = 1 << 21;
const CLIENT_DEPRECATE_EOF: u32 = 1 << 24;

const COM_QUIT: u8 = 0x01;
const COM_QUERY: u8 = 0x03;
const COM_PING: u8 = 0x0e;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_CLOSE: u8 = 0x19;

const STATUS_MORE_RESULTS_EXISTS: u16 = 0x0008;

const CACHING_SHA2_REQUEST_PUBLIC_KEY: u8 = 2;
const CACHING_SHA2_FAST_AUTH_SUCCESS: u8 = 3;
const CACHING_SHA2_PERFORM_FULL_AUTHENTICATION: u8 = 4;

const DEFAULT_AUTH_PLUGIN: &str = "mysql_native_password";

const FIELD_TYPE_DECIMAL: u8 = 0x00;
const FIELD_TYPE_TINY: u8 = 0x01;
const FIELD_TYPE_SHORT: u8 = 0x02;
const FIELD_TYPE_LONG: u8 = 0x03;
const FIELD_TYPE_FLOAT: u8 = 0x04;
const FIELD_TYPE_DOUBLE: u8 = 0x05;
const FIELD_TYPE_NULL: u8 = 0x06;
const FIELD_TYPE_TIMESTAMP: u8 = 0x07;
const FIELD_TYPE_LONG_LONG: u8 = 0x08;
const FIELD_TYPE_INT24: u8 = 0x09;
const FIELD_TYPE_DATE: u8 = 0x0a;
const FIELD_TYPE_TIME: u8 = 0x0b;
const FIELD_TYPE_DATE_TIME: u8 = 0x0c;
const FIELD_TYPE_YEAR: u8 = 0x0d;
const FIELD_TYPE_NEW_DATE: u8 = 0x0e;
const FIELD_TYPE_VARCHAR: u8 = 0x0f;
const FIELD_TYPE_BIT: u8 = 0x10;
const FIELD_TYPE_VECTOR: u8 = 0xf2;
const FIELD_TYPE_JSON: u8 = 0xf5;
const FIELD_TYPE_NEW_DECIMAL: u8 = 0xf6;
const FIELD_TYPE_GEOMETRY: u8 = 0xff;
const FIELD_TYPE_STRING: u8 = 0xfe;

const FLAG_UNSIGNED: u16 = 32;

/// A value as go-sql-driver hands it to `database/sql` (`driver.Value`).
#[derive(Debug, Clone)]
pub(crate) enum Value {
    Null,
    /// `[]byte`.
    Bytes(Vec<u8>),
    /// `int64`.
    Int(i64),
    /// `uint64`.
    Uint(u64),
    /// `float32`.
    Float32(f32),
    /// `float64`.
    Float64(f64),
    /// `time.Time` (`parseTime=true`).
    Time(Box<tbls_expr::gotime::Time>),
}

/// One column of a result set (`mysqlField`).
#[derive(Debug, Clone)]
pub(crate) struct Field {
    pub(crate) name: String,
    field_type: u8,
    flags: u16,
    decimals: u8,
}

/// A whole result set, read eagerly.
#[derive(Debug, Clone)]
pub(crate) struct Rows {
    pub(crate) columns: Vec<String>,
    pub(crate) rows: Vec<Vec<Value>>,
    /// The error that ended `rows.Next()` early (the Go driver never checks `rows.Err()`).
    pub(crate) err: Option<Error>,
    /// go-sql-driver's log lines of the read that ended the rows early: Go prints them when
    /// `rows.Next()` reaches that read, i.e. after the rows before it were processed (and
    /// never when processing them fails first): see [`Rows::finish`].
    pub(crate) logs: Vec<String>,
}

impl Rows {
    /// The last `rows.Next()`: prints the log lines of the read that ended the rows.
    pub(crate) fn finish(&mut self) {
        for l in self.logs.drain(..) {
            golog::print(&l);
        }
    }
}

/// A socket option the OS refused (`SetDeadline`-style calls Go makes without failing).
fn io_err(e: std::io::Error) -> Error {
    Error::Go(e.to_string())
}

/// A packet shorter than what go-sql-driver slices from it: Go panics (ADR-024).
fn short(end: usize, len: usize) -> Error {
    Error::Unsupported(godiag::crash::slice_bounds(format!(
        "[:{end}] with capacity {len}"
    )))
}

fn malformed() -> Error {
    Error::Unsupported(godiag::crash::slice_bounds("[:1] with capacity 0"))
}

/// A cursor over a packet.
struct Buf<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Buf<'a> {
    fn new(data: &'a [u8]) -> Self {
        Buf { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.saturating_add(n);
        let s = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| short(end, self.data.len()))?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    /// `readLengthEncodedInteger`: (value, is NULL).
    fn lenenc_int(&mut self) -> Result<(u64, bool)> {
        let first = self.u8()?;
        Ok(match first {
            0xfb => (0, true),
            0xfc => (u64::from(self.u16()?), false),
            0xfd => {
                let b = self.take(3)?;
                (
                    u64::from(b[0]) | u64::from(b[1]) << 8 | u64::from(b[2]) << 16,
                    false,
                )
            }
            0xfe => (self.u64()?, false),
            n => (u64::from(n), false),
        })
    }
    /// `readLengthEncodedString`: `None` for NULL.
    fn lenenc_str(&mut self) -> Result<Option<&'a [u8]>> {
        let (n, null) = self.lenenc_int()?;
        if null {
            return Ok(None);
        }
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        self.take(n).map(Some)
    }
}

fn append_lenenc_int(b: &mut Vec<u8>, n: u64) {
    match n {
        0..=250 => b.push(n as u8),
        251..=0xffff => {
            b.push(0xfc);
            b.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xff_ffff => {
            b.push(0xfd);
            b.extend_from_slice(&(n as u32).to_le_bytes()[..3]);
        }
        _ => {
            b.push(0xfe);
            b.extend_from_slice(&n.to_le_bytes());
        }
    }
}

fn append_lenenc_str(b: &mut Vec<u8>, s: &[u8]) {
    append_lenenc_int(b, s.len() as u64);
    b.extend_from_slice(s);
}

/// `MySQLError.Error()` (the message is Go's bytes; an all-zero SQL state is no state).
fn mysql_error(errno: u16, sql_state: Option<&[u8]>, message: &[u8]) -> Error {
    let message = crate::gobytes::go_text(message);
    match sql_state {
        Some(state) if state.iter().any(|&b| b != 0) => Error::Go(format!(
            "Error {errno} ({}): {message}",
            crate::gobytes::go_text(state)
        )),
        _ => Error::Go(format!("Error {errno}: {message}")),
    }
}

/// `handleErrorPacket` (without `rejectReadOnly`, see `Conn::error_packet`).
fn handle_error_packet(data: &[u8]) -> Error {
    if data.first() != Some(&I_ERR) {
        return Error::Go(ERR_MALFORM_PKT.into());
    }
    // `data[1:3]`, `data[3]`, `data[4:4+5]`: Go's slice and index panics.
    if data.len() < 3 {
        return short(3, data.len());
    }
    let errno = u16::from_le_bytes([data[1], data[2]]);
    let Some(&marker) = data.get(3) else {
        return Error::Unsupported(godiag::crash::index_out_of_range(3, data.len()));
    };
    let (state, msg) = if marker == 0x23 {
        match (data.get(4..9), data.get(9..)) {
            (Some(state), Some(msg)) => (Some(state), msg),
            _ => return short(9, data.len()),
        }
    } else {
        (None, &data[3..])
    };
    mysql_error(errno, state, msg)
}

/// `Read + Write + Send` (the TLS stream).
trait RwStream: Read + Write + Send {}
impl<T: Read + Write + Send> RwStream for T {}

/// The connection's stream: TCP, a unix socket, or TLS over either.
enum Stream {
    Tcp(TcpStream),
    Unix(UnixStream),
    Tls(Box<dyn RwStream>),
    /// Only while the socket moves under TLS.
    Closed,
}

/// A duplicate of the connection's socket (the raw socket under TLS too), for
/// go-sql-driver's `connCheck`.
#[cfg_attr(not(unix), allow(dead_code))]
enum RawSock {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl RawSock {
    /// go-sql-driver `connCheck` (`conncheck.go`): one non-blocking read on the raw socket;
    /// `Err` holds Go's error text (`EOF`, `unexpected read from socket`, an errno text).
    #[cfg(unix)]
    fn conn_check(
        &self,
        read_timeout: Option<std::time::Duration>,
    ) -> std::result::Result<(), String> {
        let mut b = [0u8; 1];
        let r = match self {
            RawSock::Tcp(s) => s
                .set_nonblocking(true)
                .and_then(|()| s.peek(&mut b))
                .and_then(|n| s.set_nonblocking(false).map(|()| n)),
            // gonet's unix stream has no non-blocking mode: the shortest read timeout.
            RawSock::Unix(s) => {
                let mut s2 = match s.try_clone() {
                    Ok(c) => c,
                    Err(e) => return Err(e.to_string()),
                };
                let r = s2
                    .set_read_timeout(Some(std::time::Duration::from_micros(1)))
                    .and_then(|()| s2.read(&mut b));
                let _ = s2.set_read_timeout(read_timeout);
                r
            }
        };
        match r {
            Ok(0) => Err("EOF".into()),
            Ok(_) => Err("unexpected read from socket".into()),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock || gonet::is_deadline_error(&e) =>
            {
                if let RawSock::Tcp(s) = self {
                    let _ = s.set_nonblocking(false);
                }
                Ok(())
            }
            Err(e) => Err(match e.raw_os_error() {
                Some(n) => gonet::errno::errno_text(n),
                None => e.to_string(),
            }),
        }
    }

    /// `conncheck_dummy.go`: no check outside Unix.
    #[cfg(not(unix))]
    fn conn_check(&self, _: Option<std::time::Duration>) -> std::result::Result<(), String> {
        Ok(())
    }
}

impl Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            Stream::Unix(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
            Stream::Closed => Err(std::io::Error::other("closed")),
        }
    }

    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            Stream::Unix(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf).and_then(|n| s.flush().map(|()| n)),
            Stream::Closed => Err(std::io::Error::other("closed")),
        }
    }

    #[allow(dead_code)]
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Stream::Tcp(s) => s.write_all(buf),
            Stream::Unix(s) => s.write_all(buf),
            Stream::Tls(s) => s.write_all(buf).and_then(|()| s.flush()),
            Stream::Closed => Err(std::io::Error::other("closed")),
        }
    }
}

/// Why a read failed.
enum ReadFail {
    /// The peer closed the stream (Go: `io.ErrUnexpectedEOF` from `buffer.fill`).
    Eof,
    Io(std::io::Error),
    /// Another error of the read (decompression), with Go's text.
    Msg(String),
}

/// `ErrPktTooLarge`.
const ERR_PKT_TOO_LARGE: &str =
    "packet for query is too large. Try adjusting the `Config.MaxAllowedPacket`";
/// `driver.ErrBadConn`: `database/sql` closes the connection and retries the operation.
pub(crate) const ERR_BAD_CONN: &str = "driver: bad connection";
/// `ErrInvalidConn`.
const ERR_INVALID_CONN: &str = "invalid connection";
/// `ErrMalformPkt`.
const ERR_MALFORM_PKT: &str = "malformed packet";
/// `ErrPktSync`, `ErrPktSyncMul`.
const ERR_PKT_SYNC: &str = "commands out of sync. You can't run this command now";
const ERR_PKT_SYNC_MUL: &str = "commands out of sync. Did you run multiple statements at once?";
/// Read and write timeouts below this are deadlines that have passed (see `raw_read_exact`).
const MIN_DEADLINE: std::time::Duration = std::time::Duration::from_millis(1);
/// `errBadConnNoWrite`.
const ERR_BAD_CONN_NO_WRITE: &str = "bad connection";

const STATUS_NO_BACKSLASH_ESCAPES: u16 = 0x0200;
const CLIENT_FOUND_ROWS: u32 = 1 << 1;
const CLIENT_COMPRESS: u32 = 1 << 5;
const CLIENT_MULTI_STATEMENTS: u32 = 1 << 16;
/// `minCompressLength`.
const MIN_COMPRESS_LENGTH: usize = 150;
/// `maxPayloadLen`.
const MAX_PAYLOAD_LEN: usize = MAX_PACKET_SIZE - 4;

/// An open connection (go-sql-driver `mysqlConn`).
pub struct Conn {
    stream: Stream,
    cfg: Config,
    /// `mc.cfg.TLS` (cleared when the server has no TLS and fallback is allowed).
    tls: Option<TlsSetup>,
    /// (local, remote) of a TCP connection, for Go's `read tcp L->R` texts.
    tcp_addrs: Option<(SocketAddr, SocketAddr)>,
    /// The unix socket path, for Go's `read unix @->path` texts.
    unix_addr: Option<String>,
    sequence: u8,
    compress_sequence: u8,
    compress: bool,
    /// Decompressed bytes not read yet (`compIO.buff`).
    comp_buf: Vec<u8>,
    comp_pos: usize,
    capabilities: u32,
    /// `mc.status` (server status flags of the last OK / EOF packet).
    status: u16,
    /// `mc.maxAllowedPacket` (Go's `int`: may be negative after `max_allowed_packet - 1`).
    max_allowed_packet: i64,
    closed: bool,
    /// The raw socket for `ResetSession`'s liveness check.
    raw: Option<RawSock>,
    /// go-sql-driver log lines not printed yet: printed when the operation ends.
    logs: Vec<String>,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("capabilities", &self.capabilities)
            .finish_non_exhaustive()
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        if !self.closed {
            // `db.Close()`: COM_QUIT; errors are ignored like Go's deferred `_ = db.Close()`.
            let _ = self.write_command(COM_QUIT, &[]);
            self.closed = true;
        }
        self.flush_logs();
    }
}

impl Conn {
    /// `connector.Connect` with go-sql-driver's log lines left pending (in the connection,
    /// or with the error).
    fn connect_unsettled(cfg: &Config) -> std::result::Result<Conn, (Error, Vec<String>)> {
        Self::dial(cfg)
            .map_err(|e| (e, Vec::new()))
            .and_then(Self::finish_connect)
    }

    /// Dial and wrap the stream.
    fn dial(cfg: &Config) -> Result<Conn> {
        let stream = match cfg.net.as_str() {
            "tcp" | "tcp4" | "tcp6" => {
                let s = gonet::Dialer {
                    timeout: cfg.timeout,
                    ..gonet::Dialer::default()
                }
                .dial(&cfg.net, &cfg.addr)
                .map_err(|e| match e {
                    gonet::Error::Go(t) => Error::Go(t),
                    gonet::Error::Unsupported(t) => Error::Unsupported(t),
                })?;
                let _ = s.set_nodelay(true);
                s.set_read_timeout(cfg.read_timeout).map_err(io_err)?;
                s.set_write_timeout(cfg.write_timeout).map_err(io_err)?;
                Stream::Tcp(s)
            }
            "unix" => {
                let s = unixsock::dial(&cfg.addr)?;
                s.set_read_timeout(cfg.read_timeout).map_err(io_err)?;
                s.set_write_timeout(cfg.write_timeout).map_err(io_err)?;
                Stream::Unix(s)
            }
            // Go dials these (the MySQL handshake then never arrives: Go waits for ever or
            // fails at the first read); a stream protocol is needed, so the port answers at
            // once with an error (deterministic, ADR-024 class G).
            n if n.starts_with("ip")
                || n.contains(':')
                || matches!(n, "udp" | "udp4" | "udp6" | "unixgram" | "unixpacket") =>
            {
                return Err(Error::Go(format!(
                    "dial {n} {}: the MySQL protocol needs a stream network (tcp or unix)",
                    cfg.addr
                )));
            }
            n => return Err(Error::Go(format!("dial {n}: unknown network {n}"))),
        };
        let tcp_addrs = match &stream {
            Stream::Tcp(s) => match (s.local_addr(), s.peer_addr()) {
                (Ok(l), Ok(r)) => Some((l, r)),
                _ => None,
            },
            _ => None,
        };
        let unix_addr = matches!(stream, Stream::Unix(_)).then(|| cfg.addr.clone());
        let raw = match &stream {
            Stream::Tcp(s) => Some(RawSock::Tcp(s.try_clone().map_err(io_err)?)),
            Stream::Unix(s) => Some(RawSock::Unix(unixsock::try_clone(s).map_err(io_err)?)),
            _ => None,
        };
        Ok(Conn {
            stream,
            raw,
            cfg: cfg.clone(),
            tls: cfg.tls_setup.clone(),
            tcp_addrs,
            unix_addr,
            sequence: 0,
            compress_sequence: 0,
            compress: false,
            comp_buf: Vec::new(),
            comp_pos: 0,
            capabilities: 0,
            status: 0,
            max_allowed_packet: MAX_PACKET_SIZE as i64,
            closed: false,
            logs: Vec::new(),
        })
    }

    /// Handshake and session setup; on error the pending log lines go with it.
    fn finish_connect(mut mc: Conn) -> std::result::Result<Conn, (Error, Vec<String>)> {
        match mc.handshake() {
            Ok(()) => Ok(mc),
            Err(e) => {
                let logs = std::mem::take(&mut mc.logs);
                Err((e, logs))
            }
        }
    }

    /// `connector.Connect`: dial (`net.Dialer{}.DialContext(ctx, net, addr)`; TCP through
    /// gonet: Go's resolver and `net.OpError` texts), handshake, authenticate, then the
    /// session setup (`max_allowed_packet`, `SET NAMES`, system variables). go-sql-driver's
    /// log lines are printed.
    pub fn connect(cfg: &Config) -> Result<Conn> {
        match Self::connect_unsettled(cfg) {
            Ok(mut mc) => {
                mc.flush_logs();
                Ok(mc)
            }
            Err((e, logs)) => {
                for l in logs {
                    golog::print(&l);
                }
                Err(e)
            }
        }
    }

    /// Prints the pending log lines (Go has printed them when the operation ends).
    fn settle<T>(&mut self, r: Result<T>) -> Result<T> {
        if matches!(r, Err(Error::Unsupported(_))) {
            // A Go panic: nothing more reaches the server.
            self.closed = true;
        }
        self.flush_logs();
        r
    }

    fn flush_logs(&mut self) {
        for l in self.logs.drain(..) {
            golog::print(&l);
        }
    }

    /// `mc.log(...)` / `Logger.Print(...)`.
    fn log(&mut self, msg: &str) -> Result<()> {
        let l = golog::line(msg)?;
        self.logs.push(l);
        Ok(())
    }

    fn handshake(&mut self) -> Result<()> {
        let r = self.handshake_auth();
        if r.is_err() {
            // `mc.cleanup()`: close without COM_QUIT.
            self.closed = true;
            return r;
        }
        // From here on errors `mc.Close()` (COM_QUIT).
        if self.capabilities & CLIENT_COMPRESS != 0 {
            self.compress = true;
        }
        if self.cfg.max_allowed_packet > 0 {
            self.max_allowed_packet = self.cfg.max_allowed_packet;
        } else {
            let v = self.get_system_var("max_allowed_packet")?;
            let n = crate::dsn::atoi(&v).map_err(|e| match e {
                Error::Go(t) => Error::Go(format!(
                    "invalid max_allowed_packet value ({}): {t}",
                    crate::dsn::go_quote(&v)
                )),
                u => u,
            })?;
            self.max_allowed_packet = n.wrapping_sub(1);
        }
        if !self.cfg.charsets.is_empty() {
            // Every charset in turn until one works (`err` is the last one's error).
            let charsets = self.cfg.charsets.clone();
            let mut err = None;
            for cs in &charsets {
                let q = if self.cfg.collation.is_empty() {
                    format!("SET NAMES {cs}")
                } else {
                    format!("SET NAMES {cs} COLLATE {}", self.cfg.collation)
                };
                match self.exec_inner(&q) {
                    Ok(()) => {
                        err = None;
                        break;
                    }
                    Err(e @ Error::Unsupported(_)) => return Err(e),
                    Err(e) => err = Some(e),
                }
            }
            if let Some(e) = err {
                return Err(e);
            }
        }
        self.handle_params()
    }

    /// `mc.handleParams`: one `SET k = v, ...` for the system variables. Go builds it in map
    /// order (random); the port uses the names' byte order (ADR-026, D8), one of Go's orders.
    fn handle_params(&mut self) -> Result<()> {
        let params = self.cfg.params.clone();
        if params.is_empty() {
            return Ok(());
        }
        let set = params
            .iter()
            .map(|(k, v)| format!("{k} = {v}"))
            .collect::<Vec<_>>()
            .join(", ");
        self.exec_inner(&format!("SET {set}"))
    }

    /// `mc.getSystemVar(name)`: the first column of the first row as bytes (the column is
    /// read as a VARCHAR whatever its type), `EOF` without a row.
    fn get_system_var(&mut self, name: &str) -> Result<String> {
        let rows = self.query_inner(&format!("SELECT @@{name}"))?;
        let Some(row) = rows.rows.first() else {
            return Err(rows.err.unwrap_or_else(|| Error::Go("EOF".into())));
        };
        Ok(match row.first() {
            Some(Value::Bytes(b)) => crate::gobytes::go_text(b),
            Some(Value::Int(n)) => n.to_string(),
            Some(Value::Uint(n)) => n.to_string(),
            Some(Value::Float32(f)) => crate::gobytes::format_float(f64::from(*f), 32),
            Some(Value::Float64(f)) => crate::gobytes::format_float(*f, 64),
            Some(Value::Time(t)) => {
                crate::gobytes::go_text(&t.format(b"2006-01-02T15:04:05.999999999Z07:00"))
            }
            // `dest[0].([]byte)` of a nil value: Go's type-assertion panic.
            Some(Value::Null) | None => {
                return Err(Error::Unsupported(godiag::crash::panic(
                    "interface conversion: driver.Value is nil, not []uint8",
                )));
            }
        })
    }

    /// From the handshake packet to the end of authentication.
    fn handshake_auth(&mut self) -> Result<()> {
        let (auth_data, server_caps, mut plugin) = self.read_handshake_packet()?;
        if plugin.is_empty() {
            plugin = DEFAULT_AUTH_PLUGIN.to_string();
        }
        let auth_resp = match self.auth(&auth_data, &plugin, true) {
            Ok(r) => r,
            Err(Error::Go(t)) => {
                self.log(&format!(
                    "could not use requested auth plugin '{plugin}': {t}"
                ))?;
                plugin = DEFAULT_AUTH_PLUGIN.to_string();
                self.auth(&auth_data, &plugin, true)?
            }
            Err(e) => return Err(e),
        };
        // initCapabilities
        let mut client = CLIENT_MYSQL
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONN
            | CLIENT_TRANSACTIONS
            | CLIENT_PLUGIN_AUTH_LEN_ENC_CLIENT_DATA
            | CLIENT_LOCAL_FILES
            | CLIENT_PLUGIN_AUTH
            | CLIENT_MULTI_RESULTS
            | CLIENT_CONNECT_ATTRS
            | CLIENT_DEPRECATE_EOF;
        if self.cfg.client_found_rows {
            client |= CLIENT_FOUND_ROWS;
        }
        if self.cfg.compress {
            client |= CLIENT_COMPRESS;
        }
        if self.tls.is_some() {
            client |= CLIENT_SSL;
        }
        if self.cfg.multi_statements {
            client |= CLIENT_MULTI_STATEMENTS;
        }
        if !self.cfg.db_name.is_empty() {
            client |= CLIENT_CONNECT_WITH_DB;
        }
        self.capabilities = client & server_caps;
        // The scramble of a second connection the TLS handshake made (ADR-031), if any.
        let redialed = self.write_handshake_response(&auth_resp, &plugin)?;
        self.handle_auth_result(redialed.unwrap_or(auth_data), &plugin)
    }

    /// `readHandshakePacket`: (scramble, server capabilities, plugin).
    fn read_handshake_packet(&mut self) -> Result<(Vec<u8>, u32, String)> {
        let data = self.read_packet()?;
        if data.first() == Some(&I_ERR) {
            return Err(self.error_packet(&data));
        }
        let mut b = Buf::new(&data);
        let proto = b.u8()?;
        if proto < 10 {
            return Err(Error::Go(format!(
                "unsupported protocol version {proto}. Version 10 or higher is required"
            )));
        }
        // `1 + bytes.IndexByte(data[1:], 0x00) + 1 + 4` (IndexByte -1 without a NUL).
        let nul = data
            .get(1..)
            .and_then(|d| d.iter().position(|&c| c == 0))
            .map_or(-1, |p| p as i64);
        b.pos = (1 + nul + 1 + 4) as usize;
        let mut auth_data = b.take(8)?.to_vec();
        b.pos += 1;
        let mut caps = u32::from(b.u16()?);
        if caps & CLIENT_PROTOCOL_41 == 0 {
            return Err(Error::Go(
                "MySQL server does not support required protocol 41+".into(),
            ));
        }
        if caps & CLIENT_SSL == 0 && self.tls.is_some() {
            if self.tls.as_ref().is_some_and(|t| t.fallback) {
                self.tls = None;
            } else {
                return Err(Error::Go(
                    "TLS requested but server does not support TLS".into(),
                ));
            }
        }
        let mut plugin = String::new();
        if data.len() > b.pos {
            b.pos += 3;
            caps |= u32::from(b.u16()?) << 16;
            b.pos += 7 + 4;
            auth_data.extend_from_slice(b.take(12)?);
            b.pos += 1;
            let tail = data.get(b.pos..).ok_or_else(malformed)?;
            let end = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
            plugin = crate::gobytes::go_text(&tail[..end]);
        }
        Ok((auth_data, caps, plugin))
    }

    /// `mc.auth`: the auth response for a plugin.
    /// `handshake`: `auth_data` is the handshake's memory-safe copy (an 8- or 20-byte array,
    /// so its capacity is its length); otherwise it is a slice of the connection's read
    /// buffer.
    fn auth(&mut self, auth_data: &[u8], plugin: &str, handshake: bool) -> Result<Vec<u8>> {
        let passwd = self.cfg.passwd.clone();
        match plugin {
            "caching_sha2_password" => Ok(auth::scramble_sha256_password(auth_data, &passwd)),
            "mysql_old_password" => {
                if !self.cfg.allow_old_passwords {
                    return Err(Error::Go("this user requires old password authentication. If you still want to use it, please add 'allowOldPasswords=1' to your DSN. See also https://github.com/go-sql-driver/mysql/wiki/old_passwords".into()));
                }
                if passwd.is_empty() {
                    return Ok(Vec::new());
                }
                let s = scramble_prefix(auth_data, 8, handshake)?;
                let mut r = auth::scramble_old_password(&s, &passwd);
                r.push(0);
                Ok(r)
            }
            "mysql_clear_password" => {
                if !self.cfg.allow_cleartext_passwords {
                    return Err(Error::Go("this user requires clear text authentication. If you still want to use it, please add 'allowCleartextPasswords=1' to your DSN".into()));
                }
                let mut p = crate::gobytes::wire(&passwd).into_owned();
                p.push(0);
                Ok(p)
            }
            "mysql_native_password" => {
                if !self.cfg.allow_native_passwords {
                    return Err(Error::Go(
                        "this user requires mysql native password authentication".into(),
                    ));
                }
                let s = scramble_prefix(auth_data, 20, handshake)?;
                auth::scramble_password(&s, &passwd)
            }
            "sha256_password" => {
                if passwd.is_empty() {
                    return Ok(vec![0]);
                }
                if self.tls.is_some() {
                    // cleartext over TLS
                    let mut p = crate::gobytes::wire(&passwd).into_owned();
                    p.push(0);
                    return Ok(p);
                }
                // No registered server key (tbls never registers one): request it.
                Ok(vec![1])
            }
            "client_ed25519" => {
                if auth_data.len() != 32 {
                    return Err(Error::Go(ERR_MALFORM_PKT.into()));
                }
                Ok(auth::auth_ed25519(auth_data, &passwd))
            }
            other => {
                self.log(&format!("auth.go:341 unknown auth plugin:{other}"))?;
                Err(Error::Go(
                    "this authentication plugin is not supported".into(),
                ))
            }
        }
    }

    /// `writeHandshakeResponsePacket`: with TLS, the first 32 bytes go first as the SSL
    /// request packet, then the handshake, then the whole packet over TLS. When the TLS
    /// handshake needed a second connection (ADR-031), the auth response is made again for
    /// that connection's scramble, which is returned.
    fn write_handshake_response(
        &mut self,
        auth_resp: &[u8],
        plugin: &str,
    ) -> Result<Option<Vec<u8>>> {
        let mut auth_resp = std::borrow::Cow::Borrowed(auth_resp);
        let mut redialed = None;
        let mut data = Vec::with_capacity(128);
        data.extend_from_slice(&self.capabilities.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.push(crate::dsn::handshake_collation(&self.cfg)?);
        // filler (23 bytes; for MariaDB 19 bytes + extended capabilities, none requested)
        data.extend_from_slice(&[0u8; 23]);
        if self.tls.is_some() {
            self.write_packet(&data)?;
            if let Some(scramble) = self.start_tls(&data)? {
                auth_resp = std::borrow::Cow::Owned(self.auth(&scramble, plugin, true)?);
                redialed = Some(scramble);
            }
        }
        data.extend_from_slice(&crate::gobytes::wire(&self.cfg.user));
        data.push(0);
        append_lenenc_int(&mut data, auth_resp.len() as u64);
        data.extend_from_slice(&auth_resp);
        if self.capabilities & CLIENT_CONNECT_WITH_DB != 0 {
            data.extend_from_slice(&crate::gobytes::wire(&self.cfg.db_name));
            data.push(0);
        }
        data.extend_from_slice(plugin.as_bytes());
        data.push(0);
        if self.capabilities & CLIENT_CONNECT_ATTRS != 0 {
            let attrs = self.connection_attributes();
            append_lenenc_int(&mut data, attrs.len() as u64);
            data.extend_from_slice(&attrs);
        }
        self.write_packet(&data)?;
        Ok(redialed)
    }

    /// `encodeConnectionAttributes`.
    fn connection_attributes(&self) -> Vec<u8> {
        let mut attrs = Vec::new();
        let pid = std::process::id().to_string();
        for (k, v) in [
            ("_client_name", "tbls-drivers-mysql-rs"),
            ("_os", std::env::consts::OS),
            ("_platform", std::env::consts::ARCH),
            ("_pid", pid.as_str()),
        ] {
            append_lenenc_str(&mut attrs, k.as_bytes());
            append_lenenc_str(&mut attrs, v.as_bytes());
        }
        if let Some((host, _)) = split_host_port(&self.cfg.addr)
            && !host.is_empty()
        {
            append_lenenc_str(&mut attrs, b"_server_host");
            append_lenenc_str(&mut attrs, &crate::gobytes::wire(&host));
        }
        for a in self.cfg.connection_attributes.split(',') {
            if let Some((k, v)) = a.split_once(':') {
                append_lenenc_str(&mut attrs, &crate::gobytes::wire(k));
                append_lenenc_str(&mut attrs, &crate::gobytes::wire(v));
            }
        }
        attrs
    }

    /// `tls.Client(mc.netConn, mc.cfg.TLS).Handshake()` (and `VerifyConnection`). When the
    /// server shares no cipher suite with rustls (ADR-031), a second connection is dialed,
    /// its handshake packet read and `ssl_request` sent again before Go's ClientHello; its
    /// scramble is returned.
    fn start_tls(&mut self, ssl_request: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(setup) = self.tls.clone() else {
            return Ok(None);
        };
        let cfg = self.cfg.clone();
        // (scramble, raw socket) of the second connection.
        let mut fresh: Option<(Vec<u8>, Option<RawSock>)> = None;
        let mut again = || -> std::result::Result<Stream, gohttp::Error> {
            let (stream, scramble, raw) =
                Self::redial_preamble(&cfg, ssl_request).map_err(|e| match e {
                    Error::Go(t) => gohttp::Error::Go(t),
                    Error::Unsupported(t) => gohttp::Error::Unsupported(t),
                })?;
            fresh = Some((scramble, raw));
            Ok(stream)
        };
        let (stream, peer) = match std::mem::replace(&mut self.stream, Stream::Closed) {
            Stream::Tcp(tcp) => {
                let mut redial = |_: &tls::HandshakeError| {
                    Some(again().and_then(|s| match s {
                        Stream::Tcp(t) => Ok(tls::TcpConn::new(t)),
                        _ => Err(gohttp::Error::Go("internal error: TLS over TLS".into())),
                    }))
                };
                let conn =
                    tls::client_redial(tls::TcpConn::new(tcp), &setup.cfg, None, &mut redial)
                        .map_err(|h| from_http(h.error))?;
                let peer = conn.peer_certificates();
                (Stream::Tls(Box::new(conn)), peer)
            }
            Stream::Unix(u) => {
                let mut redial = |_: &tls::HandshakeError| {
                    Some(again().and_then(|s| match s {
                        Stream::Unix(u) => Ok(UnixSock(u)),
                        _ => Err(gohttp::Error::Go("internal error: TLS over TLS".into())),
                    }))
                };
                let conn = tls::client_redial(UnixSock(u), &setup.cfg, None, &mut redial)
                    .map_err(|h| from_http(h.error))?;
                let peer = conn.peer_certificates();
                (Stream::Tls(Box::new(conn)), peer)
            }
            // write_handshake_response starts TLS once, on the plain socket.
            _ => return Err(Error::Go("internal error: TLS over TLS".into())),
        };
        if let Some(pool) = &setup.verify_ca {
            verify_server_certificate(pool, &peer)?;
        }
        self.stream = stream;
        self.tcp_addrs = None;
        Ok(fresh.map(|(scramble, raw)| {
            self.raw = raw;
            scramble
        }))
    }

    /// The second connection of [`Conn::start_tls`]: dial with the same settings, read the
    /// server's handshake packet, send the same SSL request packet (sequence 1). The socket,
    /// the new scramble and the raw socket for liveness checks.
    fn redial_preamble(
        cfg: &Config,
        ssl_request: &[u8],
    ) -> Result<(Stream, Vec<u8>, Option<RawSock>)> {
        let mut mc = Self::dial(cfg)?;
        let r = (|| {
            let (scramble, _, _) = mc.read_handshake_packet()?;
            if mc.tls.is_none() {
                return Err(Error::Go(
                    "TLS requested but server does not support TLS".into(),
                ));
            }
            mc.write_packet(ssl_request)?;
            Ok(scramble)
        })();
        // Nothing of this connection reaches `COM_QUIT` (its socket moves to TLS).
        mc.closed = true;
        let scramble = r?;
        let stream = std::mem::replace(&mut mc.stream, Stream::Closed);
        Ok((stream, scramble, mc.raw.take()))
    }

    /// `readAuthResult`: (auth data, new plugin).
    fn read_auth_result(&mut self) -> Result<(Option<Vec<u8>>, String)> {
        let data = self.read_packet()?;
        match data.first() {
            Some(&I_OK) => {
                self.handle_ok_packet(&data)?;
                Ok((None, String::new()))
            }
            Some(&I_AUTH_MORE_DATA) => Ok((Some(data[1..].to_vec()), String::new())),
            Some(&I_EOF) => {
                if data.len() == 1 {
                    return Ok((None, "mysql_old_password".to_string()));
                }
                let Some(end) = data.iter().position(|&c| c == 0) else {
                    return Err(Error::Go(ERR_MALFORM_PKT.into()));
                };
                let plugin = crate::gobytes::go_text(&data[1..end]);
                let mut auth_data = data[end + 1..].to_vec();
                if auth_data.last() == Some(&0) {
                    auth_data.pop();
                }
                Ok((Some(auth_data), plugin))
            }
            _ => Err(self.error_packet(&data)),
        }
    }

    /// `handleOkPacket`: the server status.
    fn handle_ok_packet(&mut self, data: &[u8]) -> Result<()> {
        let mut b = Buf::new(data);
        b.pos = 1;
        b.lenenc_int()?;
        b.lenenc_int()?;
        self.status = b.u16()?;
        Ok(())
    }

    /// `readResultOK`.
    fn read_result_ok(&mut self) -> Result<()> {
        let data = self.read_packet()?;
        if data.first() == Some(&I_OK) {
            return self.handle_ok_packet(&data);
        }
        Err(self.error_packet(&data))
    }

    /// `handleErrorPacket`, with `rejectReadOnly`.
    fn error_packet(&mut self, data: &[u8]) -> Error {
        if data.first() == Some(&I_ERR) && data.len() >= 3 && self.cfg.reject_read_only {
            let errno = u16::from_le_bytes([data[1], data[2]]);
            if matches!(errno, 1792 | 1290 | 1836) {
                // `mc.Close()` (COM_QUIT) and driver.ErrBadConn: database/sql retries on a
                // new connection.
                if !self.closed {
                    let _ = self.write_command(COM_QUIT, &[]);
                    self.closed = true;
                }
                return Error::Go(ERR_BAD_CONN.into());
            }
        }
        handle_error_packet(data)
    }

    /// The public key a `caching_sha2_password` / `sha256_password` server sent:
    /// `pem.Decode` + `x509.ParsePKIXPublicKey`.
    fn pem_public_key(data: &[u8], no_pem: &str, whole: bool) -> Result<auth::RsaPublicKey> {
        let (block, rest) = gohttp::pem::decode(data);
        let Some(block) = block else {
            let shown = if whole { data } else { rest };
            return Err(Error::Go(format!(
                "{no_pem}{}",
                crate::gobytes::go_text(shown)
            )));
        };
        auth::parse_pkix_rsa(&block.bytes)
    }

    /// `handleAuthResult`.
    fn handle_auth_result(&mut self, mut old_auth_data: Vec<u8>, plugin: &str) -> Result<()> {
        let (mut auth_data, new_plugin) = self.read_auth_result()?;
        let mut plugin = plugin.to_string();
        if !new_plugin.is_empty() {
            // `authData` nil: the handshake's copy (capacity = length); otherwise a slice of
            // the read buffer.
            let (data, handshake) = match auth_data {
                None => (old_auth_data.clone(), true),
                Some(d) => {
                    // copy(oldAuthData, authData)
                    let n = d.len().min(old_auth_data.len());
                    old_auth_data[..n].copy_from_slice(&d[..n]);
                    (d, false)
                }
            };
            plugin = new_plugin;
            let auth_resp = self.auth(&data, &plugin, handshake)?;
            self.write_packet(&auth_resp)?;
            let (d, p) = self.read_auth_result()?;
            if !p.is_empty() {
                return Err(Error::Go(ERR_MALFORM_PKT.into()));
            }
            auth_data = d;
        }
        let auth_data = auth_data.unwrap_or_default();
        match plugin.as_str() {
            "caching_sha2_password" => match auth_data.as_slice() {
                [] => Ok(()),
                [CACHING_SHA2_FAST_AUTH_SUCCESS] => self.read_result_ok(),
                [CACHING_SHA2_PERFORM_FULL_AUTHENTICATION] => {
                    if self.tls.is_some() || self.cfg.net == "unix" {
                        // cleartext auth packet
                        let mut p = crate::gobytes::wire(&self.cfg.passwd).into_owned();
                        p.push(0);
                        self.write_packet(&p)?;
                    } else {
                        // No registered server key: request the public key.
                        self.write_packet(&[CACHING_SHA2_REQUEST_PUBLIC_KEY])?;
                        let data = self.read_packet()?;
                        if data.first() != Some(&I_AUTH_MORE_DATA) {
                            return Err(Error::Go("unexpected resp from server for caching_sha2_password, perform full authentication".into()));
                        }
                        let pub_key =
                            Self::pem_public_key(&data[1..], "no pem data found, data: ", false)?;
                        let enc =
                            auth::encrypt_password(&self.cfg.passwd, &old_auth_data, &pub_key)?;
                        self.write_packet(&enc)?;
                    }
                    self.read_result_ok()
                }
                _ => Err(Error::Go(ERR_MALFORM_PKT.into())),
            },
            "sha256_password" => {
                if auth_data.is_empty() {
                    return Ok(());
                }
                let pub_key = Self::pem_public_key(&auth_data, "no Pem data found, data: ", true)?;
                let enc = auth::encrypt_password(&self.cfg.passwd, &old_auth_data, &pub_key)?;
                self.write_packet(&enc)?;
                self.read_result_ok()
            }
            _ => Ok(()),
        }
    }

    /// Go's `net.OpError` text of an I/O error on this connection (`read tcp L->R: ...`,
    /// `write unix @->path: ...`, `i/o timeout`), or the TLS layer's own text.
    fn op_error_text(&self, op: &str, e: &std::io::Error) -> String {
        if matches!(self.stream, Stream::Tls(_))
            && let gohttp::Error::Go(t) = gohttp::tls::go_error_of(e)
        {
            return t;
        }
        let prefix = match (&self.tcp_addrs, &self.unix_addr) {
            (Some((l, r)), _) => format!(
                "{op} tcp {}->{}",
                gonet::ip::sockaddr_string(l),
                gonet::ip::sockaddr_string(r)
            ),
            (None, Some(p)) if cfg!(target_os = "linux") => format!("{op} unix @->{p}"),
            (None, Some(p)) => format!("{op} unix {p}"),
            (None, None) => op.to_string(),
        };
        if gonet::is_deadline_error(e) {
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

    /// The error for a failed read (`readPacket`: `mc.close()`, `mc.log(err)` at
    /// `packets.go:<line>`, `ErrInvalidConn`).
    fn read_error(&mut self, f: ReadFail, line: u32) -> Error {
        self.closed = true;
        let text = match f {
            ReadFail::Eof => "unexpected EOF".to_string(),
            ReadFail::Msg(t) => t,
            ReadFail::Io(e) => self.op_error_text("read", &e),
        };
        match self.log(&format!("packets.go:{line} {text}")) {
            Ok(()) => Error::Go(ERR_INVALID_CONN.into()),
            Err(e) => e,
        }
    }

    /// Read exactly `buf.len()` bytes from the stream.
    fn raw_read_exact(&mut self, buf: &mut [u8]) -> std::result::Result<(), ReadFail> {
        if self.cfg.read_timeout.is_some_and(|t| t < MIN_DEADLINE) {
            // `SetReadDeadline(time.Now().Add(t))`: below the OS timer granularity (socket
            // timeouts round up to a scheduler tick), a deadline this short has passed before
            // the server's answer arrives; the port treats it as passed (deterministic, where
            // Go depends on timing).
            return Err(ReadFail::Io(std::io::Error::from(
                std::io::ErrorKind::TimedOut,
            )));
        }
        let mut n = 0;
        while n < buf.len() {
            match self.stream.read(&mut buf[n..]) {
                Ok(0) => return Err(ReadFail::Eof),
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(ReadFail::Io(e)),
            }
        }
        Ok(())
    }

    /// `mc.readNext(n)` / `compIO.readNext(n)`.
    fn read_next(&mut self, n: usize) -> std::result::Result<Vec<u8>, ReadFail> {
        if !self.compress {
            let mut b = vec![0u8; n];
            self.raw_read_exact(&mut b)?;
            return Ok(b);
        }
        while self.comp_buf.len() - self.comp_pos < n {
            self.read_compressed_packet()?;
        }
        let out = self.comp_buf[self.comp_pos..self.comp_pos + n].to_vec();
        self.comp_pos += n;
        if self.comp_pos == self.comp_buf.len() {
            self.comp_buf.clear();
            self.comp_pos = 0;
        }
        Ok(out)
    }

    /// `compIO.readCompressedPacket`.
    fn read_compressed_packet(&mut self) -> std::result::Result<(), ReadFail> {
        let mut header = [0u8; 7];
        self.raw_read_exact(&mut header)?;
        let compr_len =
            usize::from(header[0]) | usize::from(header[1]) << 8 | usize::from(header[2]) << 16;
        self.compress_sequence = header[3].wrapping_add(1);
        let uncompr_len =
            usize::from(header[4]) | usize::from(header[5]) << 8 | usize::from(header[6]) << 16;
        let mut data = vec![0u8; compr_len];
        self.raw_read_exact(&mut data)?;
        if uncompr_len == 0 {
            self.comp_buf.extend_from_slice(&data);
            return Ok(());
        }
        let out = miniz_oxide::inflate::decompress_to_vec_zlib(&data).map_err(|e| {
            use miniz_oxide::inflate::TINFLStatus as S;
            // Go's compress/zlib and compress/flate texts.
            ReadFail::Msg(match e.status {
                S::FailedCannotMakeProgress => "unexpected EOF".to_string(),
                S::Adler32Mismatch => "zlib: invalid checksum".to_string(),
                _ if data.len() < 2
                    || (u16::from(data[0]) << 8 | u16::from(data[1])) % 31 != 0
                    || data[0] & 0x0f != 8 =>
                {
                    "zlib: invalid header".to_string()
                }
                _ => "flate: corrupt input before offset 2".to_string(),
            })
        })?;
        if out.len() != uncompr_len {
            return Err(ReadFail::Msg(format!(
                "invalid compressed packet: uncompressed length in header is {uncompr_len}, actual {}",
                out.len()
            )));
        }
        self.comp_buf.extend_from_slice(&out);
        Ok(())
    }

    /// `readPacket`.
    fn read_packet(&mut self) -> Result<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        let mut first = true;
        let mut invalid_sequence = false;
        loop {
            let header = match self.read_next(4) {
                Ok(h) => h,
                Err(f) => return Err(self.read_error(f, 58)),
            };
            let len =
                usize::from(header[0]) | usize::from(header[1]) << 8 | usize::from(header[2]) << 16;
            if header[3] != self.sequence {
                self.log(&format!(
                    "packets.go:68 [warn] unexpected sequence nr: expected {}, got {}",
                    self.sequence, header[3]
                ))?;
                if !self.compress {
                    if !first {
                        self.closed = true;
                        return Err(Error::Go(ERR_PKT_SYNC_MUL.into()));
                    }
                    invalid_sequence = true;
                }
            }
            self.sequence = header[3].wrapping_add(1);
            if len == 0 {
                if first {
                    self.log(&format!("packets.go:86 {ERR_MALFORM_PKT}"))?;
                    self.closed = true;
                    return Err(Error::Go(ERR_INVALID_CONN.into()));
                }
                return Ok(out);
            }
            let body = match self.read_next(len) {
                Ok(b) => b,
                Err(f) => return Err(self.read_error(f, 100)),
            };
            out.extend_from_slice(&body);
            if len < MAX_PACKET_SIZE {
                if invalid_sequence {
                    self.closed = true;
                    // Error packets may have a wrong sequence number.
                    if out.first() != Some(&I_ERR) {
                        return Err(Error::Go(ERR_PKT_SYNC.into()));
                    }
                }
                return Ok(out);
            }
            first = false;
        }
    }

    /// Write bytes to the stream (`mc.writeWithTimeout`): `Err((written, Go's text))`.
    fn write_bytes(&mut self, b: &[u8]) -> std::result::Result<(), (usize, String)> {
        let fail =
            |this: &Self, n: usize, e: std::io::Error| Err((n, this.op_error_text("write", &e)));
        if self.closed {
            // `mc.cleanup()` closed the socket: Go's poll returns ErrNetClosing.
            let e = std::io::Error::other("use of closed network connection");
            return fail(self, 0, e);
        }
        if self.cfg.write_timeout.is_some_and(|t| t < MIN_DEADLINE) {
            // `SetWriteDeadline(time.Now().Add(t))`: see `raw_read_exact`.
            return fail(self, 0, std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        let mut n = 0;
        while n < b.len() {
            match self.stream.write(&b[n..]) {
                Ok(0) => return fail(self, n, std::io::Error::from(std::io::ErrorKind::WriteZero)),
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return fail(self, n, e),
            }
        }
        Ok(())
    }

    /// Write one packet (header included) to the stream, compressed when compression is on
    /// (`compIO.writePackets`): `Err((written, Go's text))`.
    fn write_raw(&mut self, pkt: &[u8]) -> std::result::Result<(), (usize, String)> {
        if !self.compress {
            return self.write_bytes(pkt);
        }
        let mut rest = pkt;
        let mut written = 0;
        while !rest.is_empty() {
            let n = rest.len().min(MAX_PAYLOAD_LEN);
            let payload = &rest[..n];
            let mut body: Vec<u8> = Vec::new();
            let mut uncompr_len = 0usize;
            if n >= MIN_COMPRESS_LENGTH {
                let z = miniz_oxide::deflate::compress_to_vec_zlib(payload, 2);
                if 7 + z.len() < n {
                    body = z;
                    uncompr_len = n;
                }
            }
            if uncompr_len == 0 {
                body = payload.to_vec();
            }
            let mut out = Vec::with_capacity(7 + body.len());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes()[..3]);
            out.push(self.compress_sequence);
            out.extend_from_slice(&(uncompr_len as u32).to_le_bytes()[..3]);
            out.extend_from_slice(&body);
            self.compress_sequence = self.compress_sequence.wrapping_add(1);
            self.write_bytes(&out)
                .map_err(|(k, t)| (written + k.min(n), t))?;
            written += n;
            rest = &rest[n..];
        }
        Ok(())
    }

    /// `writePacket`: a write that sent nothing of the first packet is logged and
    /// `errBadConnNoWrite` (`bad connection`); any failure closes the connection.
    fn write_packet(&mut self, mut data: &[u8]) -> Result<()> {
        if data.len() as i64 > self.max_allowed_packet {
            return Err(Error::Go(ERR_PKT_TOO_LARGE.into()));
        }
        let mut first = true;
        loop {
            let size = data.len().min(MAX_PACKET_SIZE);
            let mut pkt = Vec::with_capacity(size + 4);
            pkt.extend_from_slice(&(size as u32).to_le_bytes()[..3]);
            pkt.push(self.sequence);
            pkt.extend_from_slice(&data[..size]);
            if let Err((n, text)) = self.write_raw(&pkt) {
                self.closed = true;
                if n == 0 && first {
                    self.log(&format!("packets.go:155 {text}"))?;
                    return Err(Error::Go(ERR_BAD_CONN_NO_WRITE.into()));
                }
                return Err(Error::Go(text));
            }
            first = false;
            self.sequence = self.sequence.wrapping_add(1);
            if size != MAX_PACKET_SIZE {
                return Ok(());
            }
            data = &data[size..];
        }
    }

    /// `writeCommandPacket*`: reset the sequences, write, `syncSequence`; the error as
    /// `markBadConn` returns it (`errBadConnNoWrite` becomes `driver.ErrBadConn`).
    fn write_command(&mut self, command: u8, arg: &[u8]) -> Result<()> {
        self.sequence = 0;
        self.compress_sequence = 0;
        let mut data = Vec::with_capacity(1 + arg.len());
        data.push(command);
        data.extend_from_slice(arg);
        let r = self.write_packet(&data);
        if self.compress {
            self.sequence = self.compress_sequence;
            self.comp_buf.clear();
            self.comp_pos = 0;
        }
        match r {
            Err(Error::Go(t)) if t == ERR_BAD_CONN_NO_WRITE => Err(Error::Go(ERR_BAD_CONN.into())),
            r => r,
        }
    }

    /// The configuration the connection was opened with.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Whether the connection was closed (go-sql-driver `mc.closed`: after a read error, ...);
    /// `database/sql` discards such a connection when it is released (`IsValid`).
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// `mysqlConn.ResetSession`, which `database/sql` calls when it takes the connection
    /// from its pool again: with `checkConnLiveness` (the default) a non-blocking read on
    /// the raw socket. When the server has closed the idle connection (or sent anything),
    /// Go logs `closing bad idle connection: ...` and returns `driver.ErrBadConn`:
    /// `database/sql` closes it and retries (`Pool::query` in `mysql.rs`).
    pub fn reset_session(&mut self) -> Result<()> {
        if self.closed {
            return Err(Error::Go(ERR_BAD_CONN.into()));
        }
        if !self.cfg.check_conn_liveness {
            return Ok(());
        }
        let check = match self.raw.as_ref() {
            Some(raw) => raw.conn_check(self.cfg.read_timeout),
            None => Ok(()),
        };
        if let Err(t) = check {
            self.closed = true;
            self.log(&format!(
                "connection.go:803 closing bad idle connection: {t}"
            ))?;
            self.flush_logs();
            return Err(Error::Go(ERR_BAD_CONN.into()));
        }
        Ok(())
    }

    /// `mysqlConn.Ping`.
    pub fn ping(&mut self) -> Result<()> {
        let r = self
            .write_command(COM_PING, &[])
            .and_then(|()| self.read_result_ok());
        self.settle(r)
    }

    /// `readResultSetHeaderPacket`: the column count (0 for an OK packet, or after a LOCAL
    /// INFILE request was answered).
    fn read_result_set_header(&mut self) -> Result<usize> {
        let data = self.read_packet()?;
        match data.first() {
            Some(&I_OK) => {
                self.handle_ok_packet(&data)?;
                Ok(0)
            }
            Some(&I_ERR) => Err(self.error_packet(&data)),
            Some(&I_LOCAL_IN_FILE) => {
                let name = crate::gobytes::go_text(&data[1..]);
                self.handle_in_file_request(&name)?;
                Ok(0)
            }
            _ => {
                let (n, _, _) = go_lenenc_int(&data)?;
                Ok(usize::try_from(n).unwrap_or(usize::MAX))
            }
        }
    }

    /// `okHandler.handleInFileRequest`: tbls registers no file or reader, so a file is sent
    /// only with `allowAllFiles=true` (in packets of at most 16 KiB), as go-sql-driver does.
    fn handle_in_file_request(&mut self, name: &str) -> Result<()> {
        let max_write = if self.cfg.max_allowed_packet > 0 {
            self.max_allowed_packet
        } else {
            MAX_PACKET_SIZE as i64 - 1
        };
        let mut packet_size = usize::try_from(max_write.min(16 * 1024)).unwrap_or(0);
        let mut err: Option<String> = None;
        let mut content: Option<Vec<u8>> = None;
        let reader_at = name.find("Reader::");
        if let Some(i) = reader_at.filter(|&i| i == 0 || name.as_bytes()[i - 1] == b'/') {
            err = Some(format!("reader '{}' is not registered", &name[i + 8..]));
        } else {
            let file = name.trim_matches('"');
            if self.cfg.allow_all_files {
                match gosys::osfile::read_file(file) {
                    Ok(d) => {
                        packet_size = packet_size.min(d.len());
                        content = Some(d);
                    }
                    Err(gosys::osfile::FileError::Go(t)) => err = Some(t),
                    Err(gosys::osfile::FileError::Unsupported(r)) => {
                        err = Some(format!("open {file}: {r}"));
                    }
                }
            } else {
                err = Some(format!("local file '{file}' is not registered"));
            }
        }
        if let (None, Some(d)) = (&err, &content)
            && packet_size > 0
        {
            for chunk in d.chunks(packet_size) {
                self.write_packet(chunk)?;
            }
        }
        self.write_packet(&[])?;
        if self.compress {
            self.sequence = self.compress_sequence;
            self.comp_buf.clear();
            self.comp_pos = 0;
        }
        match err {
            None => self.read_result_ok(),
            Some(e) => {
                let _ = self.read_packet();
                Err(Error::Go(e))
            }
        }
    }

    /// `readColumns` (with `skipEof`) and `rows.Columns()` names (`columnsWithAlias`).
    fn read_columns(&mut self, count: usize) -> Result<Vec<Field>> {
        let mut columns = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let data = self.read_packet()?;
            let mut b = Buf::new(&data);
            b.lenenc_str()?; // catalog
            b.lenenc_str()?; // database
            let table = b.lenenc_str()?.unwrap_or_default();
            b.lenenc_str()?; // original table
            let name = b.lenenc_str()?.unwrap_or_default();
            let mut name = crate::gobytes::go_text(name);
            if self.cfg.columns_with_alias && !table.is_empty() {
                name = format!("{}.{name}", crate::gobytes::go_text(table));
            }
            b.lenenc_str()?; // original name
            b.take(1)?; // filler
            b.take(2)?; // charset
            b.take(4)?; // length
            let field_type = b.u8()?;
            let flags = b.u16()?;
            let decimals = b.u8()?;
            columns.push(Field {
                name,
                field_type,
                flags,
                decimals,
            });
        }
        self.skip_eof()?;
        Ok(columns)
    }

    fn skip_eof(&mut self) -> Result<()> {
        if self.capabilities & CLIENT_DEPRECATE_EOF == 0 {
            self.read_packet()?;
        }
        Ok(())
    }

    /// The status of the EOF / OK packet that ends a result set (`readStatus`).
    fn end_status(&self, data: &[u8]) -> Result<u16> {
        let tail = if self.capabilities & CLIENT_DEPRECATE_EOF == 0 {
            data.get(3..).ok_or_else(|| short(3, data.len()))?
        } else {
            let rest = data.get(1..).unwrap_or_default();
            let (_, _, n) = go_lenenc_int(rest)?;
            let rest = rest.get(n..).ok_or_else(|| short(n, rest.len()))?;
            let (_, _, m) = go_lenenc_int(rest)?;
            rest.get(m..).ok_or_else(|| short(m, rest.len()))?
        };
        match tail {
            [a, b, ..] => Ok(u16::from(*a) | u16::from(*b) << 8),
            _ => Err(Error::Unsupported(godiag::crash::index_out_of_range(
                tail.len().min(1),
                tail.len(),
            ))),
        }
    }

    /// Read the rows of a result set until its EOF, as `rows.Next()` and `rows.Close()` do:
    /// an error ends the rows (`rows.Next()` returns false and the Go driver ignores
    /// `rows.Err()`): a server error, a value go-sql-driver cannot convert (the rest is
    /// skipped), or a read error (the connection is closed then; `database/sql` discards it
    /// when the rows end, and the next query runs on another connection).
    fn read_rows(&mut self, fields: &[Field], binary: bool) -> Result<Rows> {
        let mut rows = Vec::new();
        let mut err = None;
        let mut logs = Vec::new();
        loop {
            let data = match self.read_packet() {
                Ok(d) => d,
                Err(Error::Go(t)) => {
                    if err.is_none() {
                        err = Some(Error::Go(t));
                    }
                    logs = std::mem::take(&mut self.logs);
                    break;
                }
                Err(e) => return Err(e),
            };
            let first = data.first().copied().unwrap_or(0);
            let is_end = if binary {
                first == I_EOF
            } else {
                first == I_EOF && data.len() <= MAX_PACKET_SIZE
            };
            if is_end {
                self.status = self.end_status(&data)?;
                break;
            }
            if first == I_ERR {
                let e = self.error_packet(&data);
                if let Error::Unsupported(r) = e {
                    return Err(Error::Unsupported(r));
                }
                if err.is_none() {
                    err = Some(e);
                }
                break;
            }
            if err.is_some() {
                // `rows.Close()`: `skipRows` reads up to the EOF.
                continue;
            }
            let row = if binary {
                if first != I_OK {
                    err = Some(Error::Go(ERR_MALFORM_PKT.into()));
                    continue;
                }
                self.binary_row(&data, fields)?
            } else {
                self.text_row(&data, fields)?
            };
            match row {
                Ok(r) => rows.push(r),
                Err(e) => err = Some(Error::Go(e)),
            }
        }
        // More result sets (`multiStatements`): `rows.Close()` discards them.
        if self.status & STATUS_MORE_RESULTS_EXISTS != 0 && !self.closed {
            let _ = self.discard_results();
        }
        Ok(Rows {
            columns: fields.iter().map(|f| f.name.clone()).collect(),
            rows,
            err,
            logs,
        })
    }

    /// `okHandler.discardResults`.
    fn discard_results(&mut self) -> Result<()> {
        while self.status & STATUS_MORE_RESULTS_EXISTS != 0 {
            let n = self.read_result_set_header()?;
            if n > 0 {
                for _ in 0..n {
                    self.read_packet()?;
                }
                self.skip_eof()?;
                loop {
                    let data = self.read_packet()?;
                    match data.first() {
                        Some(&I_EOF) => {
                            self.status = self.end_status(&data)?;
                            break;
                        }
                        Some(&I_ERR) => return Err(self.error_packet(&data)),
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    /// `textRows.readRow`: `Ok(Err(text))` is the error `rows.Next` ends with.
    fn text_row(
        &self,
        data: &[u8],
        fields: &[Field],
    ) -> Result<std::result::Result<Vec<Value>, String>> {
        let mut out = Vec::with_capacity(fields.len());
        let mut pos = 0usize;
        for f in fields {
            // `data[pos:]`
            let rest = data.get(pos..).ok_or_else(|| short_low(pos, data.len()))?;
            let (buf, n) = match go_lenenc_str(rest)? {
                (LenencStr::Null, n) => {
                    pos += n;
                    out.push(Value::Null);
                    continue;
                }
                (LenencStr::Eof, _) => return Ok(Err("EOF".into())),
                (LenencStr::Some(b), n) => (b, n),
            };
            pos += n;
            let v = match f.field_type {
                FIELD_TYPE_TIMESTAMP | FIELD_TYPE_DATE_TIME | FIELD_TYPE_DATE
                | FIELD_TYPE_NEW_DATE => {
                    if self.cfg.parse_time {
                        match parse_date_time(buf, &self.cfg.loc) {
                            Ok(t) => t,
                            Err(e) => return Ok(Err(e)),
                        }
                    } else {
                        Value::Bytes(buf.to_vec())
                    }
                }
                FIELD_TYPE_TINY | FIELD_TYPE_SHORT | FIELD_TYPE_INT24 | FIELD_TYPE_YEAR
                | FIELD_TYPE_LONG => match go_parse_int(buf) {
                    Ok(n) => Value::Int(n),
                    Err(e) => return Ok(Err(e)),
                },
                FIELD_TYPE_LONG_LONG if f.flags & FLAG_UNSIGNED != 0 => match go_parse_uint(buf) {
                    Ok(n) => Value::Uint(n),
                    Err(e) => return Ok(Err(e)),
                },
                FIELD_TYPE_LONG_LONG => match go_parse_int(buf) {
                    Ok(n) => Value::Int(n),
                    Err(e) => return Ok(Err(e)),
                },
                FIELD_TYPE_FLOAT => match go_parse_float(buf, 32) {
                    Ok(f) => Value::Float32(f as f32),
                    Err(e) => return Ok(Err(e)),
                },
                FIELD_TYPE_DOUBLE => match go_parse_float(buf, 64) {
                    Ok(f) => Value::Float64(f),
                    Err(e) => return Ok(Err(e)),
                },
                _ => Value::Bytes(buf.to_vec()),
            };
            out.push(v);
        }
        Ok(Ok(out))
    }

    /// `binaryRows.readRow`: `Ok(Err(text))` is the error `rows.Next` ends with.
    fn binary_row(
        &self,
        data: &[u8],
        fields: &[Field],
    ) -> Result<std::result::Result<Vec<Value>, String>> {
        let mut b = Buf::new(data);
        b.pos = 1;
        let null_mask = b.take((fields.len() + 7 + 2) >> 3)?;
        let mut out = Vec::with_capacity(fields.len());
        for (i, f) in fields.iter().enumerate() {
            if (null_mask[(i + 2) >> 3] >> ((i + 2) & 7)) & 1 == 1 {
                out.push(Value::Null);
                continue;
            }
            let unsigned = f.flags & FLAG_UNSIGNED != 0;
            out.push(match f.field_type {
                FIELD_TYPE_NULL => Value::Null,
                FIELD_TYPE_TINY => {
                    let v = b.u8()?;
                    if unsigned {
                        Value::Int(i64::from(v))
                    } else {
                        Value::Int(i64::from(v as i8))
                    }
                }
                FIELD_TYPE_SHORT | FIELD_TYPE_YEAR => {
                    let v = b.u16()?;
                    if unsigned {
                        Value::Int(i64::from(v))
                    } else {
                        Value::Int(i64::from(v as i16))
                    }
                }
                FIELD_TYPE_INT24 | FIELD_TYPE_LONG => {
                    let v = b.u32()?;
                    if unsigned {
                        Value::Int(i64::from(v))
                    } else {
                        Value::Int(i64::from(v as i32))
                    }
                }
                FIELD_TYPE_LONG_LONG => {
                    let v = b.u64()?;
                    if unsigned {
                        if v > i64::MAX as u64 {
                            Value::Uint(v)
                        } else {
                            Value::Int(v as i64)
                        }
                    } else {
                        Value::Int(v as i64)
                    }
                }
                FIELD_TYPE_FLOAT => Value::Float32(f32::from_bits(b.u32()?)),
                FIELD_TYPE_DOUBLE => Value::Float64(f64::from_bits(b.u64()?)),
                FIELD_TYPE_DECIMAL
                | FIELD_TYPE_NEW_DECIMAL
                | FIELD_TYPE_VARCHAR
                | FIELD_TYPE_BIT
                | 0xf7..=0xfd
                | FIELD_TYPE_STRING
                | FIELD_TYPE_GEOMETRY
                | FIELD_TYPE_JSON
                | FIELD_TYPE_VECTOR => {
                    let rest = data.get(b.pos..).unwrap_or_default();
                    match go_lenenc_str(rest)? {
                        (LenencStr::Null, n) => {
                            b.pos += n;
                            Value::Null
                        }
                        (LenencStr::Eof, _) => return Ok(Err("EOF".into())),
                        (LenencStr::Some(s), n) => {
                            b.pos += n;
                            Value::Bytes(s.to_vec())
                        }
                    }
                }
                FIELD_TYPE_DATE | FIELD_TYPE_NEW_DATE | FIELD_TYPE_TIME | FIELD_TYPE_TIMESTAMP
                | FIELD_TYPE_DATE_TIME => {
                    let rest = data.get(b.pos..).unwrap_or_default();
                    let (num, null, n) = go_lenenc_int(rest)?;
                    b.pos += n;
                    if null {
                        Value::Null
                    } else {
                        let num = usize::try_from(num).unwrap_or(usize::MAX);
                        let r = if f.field_type == FIELD_TYPE_TIME {
                            let dstlen = match f.decimals {
                                0x00 | 0x1f => 8,
                                d @ 1..=6 => 9 + d,
                                d => {
                                    return Ok(Err(format!(
                                        "protocol error, illegal decimals value {d}"
                                    )));
                                }
                            };
                            let src = b.take(num)?;
                            format_binary_time(src, dstlen)
                        } else if self.cfg.parse_time {
                            let src = data.get(b.pos..).unwrap_or_default();
                            let r = parse_binary_date_time(num, src, &self.cfg.loc)?;
                            b.pos += num;
                            r
                        } else {
                            let dstlen = if f.field_type == FIELD_TYPE_DATE {
                                10
                            } else {
                                match f.decimals {
                                    0x00 | 0x1f => 19,
                                    d @ 1..=6 => 20 + d,
                                    d => {
                                        return Ok(Err(format!(
                                            "protocol error, illegal decimals value {d}"
                                        )));
                                    }
                                }
                            };
                            let src = b.take(num)?;
                            format_binary_date_time(src, dstlen)
                        };
                        match r {
                            Ok(v) => v,
                            // A Go panic recorded while formatting.
                            Err(e) if e.starts_with('\u{0}') => {
                                return Err(Error::Unsupported(e[1..].to_string()));
                            }
                            Err(e) => return Ok(Err(e)),
                        }
                    }
                }
                t => return Ok(Err(format!("unknown field type {t}"))),
            });
        }
        Ok(Ok(out))
    }

    /// `db.Query(query)` without arguments: `COM_QUERY` and a text result set.
    pub(crate) fn query(&mut self, query: &str) -> Result<Rows> {
        let r = self.query_inner(query);
        self.settle(r)
    }

    fn query_inner(&mut self, query: &str) -> Result<Rows> {
        if self.closed {
            return Err(Error::Go(ERR_BAD_CONN.into()));
        }
        self.write_command(COM_QUERY, &crate::gobytes::wire(query))?;
        self.result_set(false)
    }

    /// The header of a result set, then its columns and rows; an OK packet with more
    /// result sets to come moves on to the first that has columns (`NextResultSet`).
    fn result_set(&mut self, binary: bool) -> Result<Rows> {
        loop {
            let n = self.read_result_set_header()?;
            if n == 0 {
                if self.status & STATUS_MORE_RESULTS_EXISTS != 0 {
                    continue;
                }
                return Ok(Rows {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    err: None,
                    logs: Vec::new(),
                });
            }
            let fields = self.read_columns(n)?;
            return self.read_rows(&fields, binary);
        }
    }

    /// `db.Exec(query)` without arguments, results discarded.
    pub fn exec(&mut self, query: &str) -> Result<()> {
        let r = self.exec_inner(query);
        self.settle(r)
    }

    /// `mc.exec(query)`.
    fn exec_inner(&mut self, query: &str) -> Result<()> {
        let mut rows = self.query_inner(query)?;
        self.logs.append(&mut rows.logs);
        match rows.err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// `db.Query(query, args...)` with string arguments: with `interpolateParams` the
    /// arguments are interpolated into a `COM_QUERY` (`mc.interpolateParams`); otherwise (or
    /// when interpolation returns `driver.ErrSkip`) `database/sql` prepares the statement,
    /// executes it (binary result set) and closes it.
    pub(crate) fn query_args(&mut self, query: &str, args: &[&str]) -> Result<Rows> {
        if args.is_empty() {
            return self.query(query);
        }
        if self.cfg.interpolate_params
            && let Some(q) = self.interpolate_params(query, args)
        {
            return self.query(&q);
        }
        let r = self.prepared_query(query, args);
        self.settle(r)
    }

    fn prepared_query(&mut self, query: &str, args: &[&str]) -> Result<Rows> {
        if self.closed {
            return Err(Error::Go(ERR_BAD_CONN.into()));
        }
        if 1 + query.len() as i64 > self.max_allowed_packet {
            return self.prepare_too_large();
        }
        if let Err(e) = self.write_command(COM_STMT_PREPARE, &crate::gobytes::wire(query)) {
            // `mc.Prepare`: logs the write error and returns driver.ErrBadConn.
            if let Error::Go(t) = &e {
                let t = if t == ERR_BAD_CONN {
                    ERR_BAD_CONN_NO_WRITE
                } else {
                    t.as_str()
                };
                self.log(&format!("connection.go:215 {t}"))?;
                return Err(Error::Go(ERR_BAD_CONN.into()));
            }
            return Err(e);
        }
        let data = self.read_packet()?;
        if data.first() != Some(&I_OK) {
            return Err(self.error_packet(&data));
        }
        let mut b = Buf::new(&data);
        b.pos = 1;
        let stmt_id = b.u32()?;
        let column_count = usize::from(b.u16()?);
        let param_count = usize::from(b.u16()?);
        if param_count > 0 {
            for _ in 0..param_count {
                self.read_packet()?;
            }
            self.skip_eof()?;
        }
        if column_count > 0 {
            for _ in 0..column_count {
                self.read_packet()?;
            }
            self.skip_eof()?;
        }
        let result = self.execute(stmt_id, param_count, args);
        if matches!(result, Err(Error::Unsupported(_))) {
            return result;
        }
        // Closing the statement (`COM_STMT_CLOSE` has no response); after a read error
        // `mysqlStmt.Close` only returns `driver.ErrBadConn`, which `database/sql` ignores.
        if self.closed {
            return result;
        }
        let closed = self.write_command(COM_STMT_CLOSE, &stmt_id.to_le_bytes());
        let rows = result?;
        closed?;
        Ok(rows)
    }

    /// `mc.Prepare` of a statement larger than `maxAllowedPacket`: it logs the error and
    /// returns `driver.ErrBadConn`; `database/sql` closes the connection and retries (see
    /// `Pool::query` in `mysql.rs`).
    fn prepare_too_large(&mut self) -> Result<Rows> {
        self.log(&format!("connection.go:215 {ERR_PKT_TOO_LARGE}"))?;
        Err(Error::Go(ERR_BAD_CONN.into()))
    }

    /// `writeExecutePacket` (arguments of `longDataSize` bytes or more go first as
    /// `COM_STMT_SEND_LONG_DATA`) + the result set.
    fn execute(&mut self, stmt_id: u32, param_count: usize, args: &[&str]) -> Result<Rows> {
        if args.len() != param_count {
            return Err(Error::Go(format!(
                "sql: expected {param_count} arguments, got {}",
                args.len()
            )));
        }
        let long_data_size = (self.max_allowed_packet / (param_count as i64 + 1)).max(64);
        self.sequence = 0;
        self.compress_sequence = 0;
        let mut data = Vec::new();
        data.extend_from_slice(&stmt_id.to_le_bytes());
        data.push(0x00); // CURSOR_TYPE_NO_CURSOR
        data.extend_from_slice(&1u32.to_le_bytes());
        if !args.is_empty() {
            data.extend(std::iter::repeat_n(0u8, args.len().div_ceil(8)));
            data.push(0x01); // new params bound
            for _ in args {
                data.push(FIELD_TYPE_STRING);
                data.push(0x00);
            }
            for (i, a) in args.iter().enumerate() {
                if (a.len() as i64) < long_data_size {
                    append_lenenc_str(&mut data, &crate::gobytes::wire(a));
                } else {
                    self.write_long_data(stmt_id, i, &crate::gobytes::wire(a))?;
                }
            }
        }
        let mut cmd = vec![COM_STMT_EXECUTE];
        cmd.extend_from_slice(&data);
        self.sequence = 0;
        let r = self.write_packet(&cmd);
        if self.compress {
            self.sequence = self.compress_sequence;
            self.comp_buf.clear();
            self.comp_pos = 0;
        }
        match r {
            Err(Error::Go(t)) if t == ERR_BAD_CONN_NO_WRITE => {
                return Err(Error::Go(ERR_BAD_CONN.into()));
            }
            r => r?,
        }
        self.result_set(true)
    }

    /// `writeCommandLongData`: the argument in `COM_STMT_SEND_LONG_DATA` packets of at most
    /// `maxAllowedPacket - 1` bytes, each with a new sequence.
    fn write_long_data(&mut self, stmt_id: u32, param: usize, arg: &[u8]) -> Result<()> {
        let max_len = usize::try_from(self.max_allowed_packet - 1)
            .unwrap_or(0)
            .max(8);
        for chunk in arg.chunks(max_len - 7) {
            let mut p = Vec::with_capacity(7 + chunk.len());
            p.push(0x18);
            p.extend_from_slice(&stmt_id.to_le_bytes());
            p.extend_from_slice(&(param as u16).to_le_bytes());
            p.extend_from_slice(chunk);
            let r = self.write_packet(&p);
            self.sequence = 0;
            self.compress_sequence = 0;
            r?;
        }
        Ok(())
    }

    /// `mc.interpolateParams` for string arguments (`None`: `driver.ErrSkip`).
    fn interpolate_params(&self, query: &str, args: &[&str]) -> Option<String> {
        #[derive(PartialEq, Clone, Copy)]
        enum St {
            Normal,
            String,
            Escape,
            EolComment,
            SlashStarComment,
            Backtick,
        }
        let no_backslash_escapes = self.status & STATUS_NO_BACKSLASH_ESCAPES != 0;
        let qb = crate::gobytes::wire(query);
        let q: &[u8] = &qb;
        let mut buf: Vec<u8> = Vec::with_capacity(q.len() + 64);
        let mut state = St::Normal;
        let mut single_quotes = false;
        let mut last_char = 0u8;
        let mut arg_pos = 0;
        let mut last_idx = 0;
        let mut i = 0;
        while i < q.len() {
            let c = q[i];
            if state == St::Escape
                && !((c == b'\'' && single_quotes) || (c == b'"' && !single_quotes))
            {
                state = St::String;
                last_char = c;
                i += 1;
                continue;
            }
            match c {
                b'*' => {
                    if state == St::Normal && last_char == b'/' {
                        state = St::SlashStarComment;
                    }
                }
                b'/' => {
                    if state == St::SlashStarComment && last_char == b'*' {
                        state = St::Normal;
                        last_char = 0;
                        i += 1;
                        continue;
                    }
                }
                b'#' => {
                    if state == St::Normal {
                        state = St::EolComment;
                    }
                }
                b'-' => {
                    if state == St::Normal && last_char == b'-' {
                        match q.get(i + 1) {
                            Some(b' ' | b'\t' | b'\n' | b'\r') | None => state = St::EolComment,
                            Some(_) => {}
                        }
                    }
                }
                b'\n' => {
                    if state == St::EolComment {
                        state = St::Normal;
                    }
                }
                b'"' => {
                    if state == St::Normal {
                        state = St::String;
                        single_quotes = false;
                    } else if state == St::String && !single_quotes {
                        state = St::Normal;
                    } else if state == St::Escape {
                        state = St::String;
                    }
                }
                b'\'' => {
                    if state == St::Normal {
                        state = St::String;
                        single_quotes = true;
                    } else if state == St::String && single_quotes {
                        state = St::Normal;
                    } else if state == St::Escape {
                        state = St::String;
                    }
                }
                b'\\' => {
                    if state == St::String && !no_backslash_escapes {
                        state = St::Escape;
                    }
                }
                b'?' => {
                    if state == St::Normal {
                        let arg = args.get(arg_pos)?;
                        buf.extend_from_slice(&q[last_idx..i]);
                        arg_pos += 1;
                        buf.push(b'\'');
                        for &b in crate::gobytes::wire(arg).iter() {
                            if no_backslash_escapes {
                                if b == b'\'' {
                                    buf.extend_from_slice(b"''");
                                } else {
                                    buf.push(b);
                                }
                            } else {
                                let esc = match b {
                                    0 => b'0',
                                    b'\n' => b'n',
                                    b'\r' => b'r',
                                    0x1a => b'Z',
                                    b'\'' | b'"' | b'\\' => b,
                                    _ => 0,
                                };
                                if esc != 0 {
                                    buf.push(b'\\');
                                    buf.push(esc);
                                } else {
                                    buf.push(b);
                                }
                            }
                        }
                        buf.push(b'\'');
                        if (buf.len() + 4) as i64 > self.max_allowed_packet {
                            return None;
                        }
                        last_idx = i + 1;
                    }
                }
                b'`' => {
                    if state == St::Backtick {
                        state = St::Normal;
                    } else if state == St::Normal {
                        state = St::Backtick;
                    }
                }
                _ => {}
            }
            last_char = c;
            i += 1;
        }
        buf.extend_from_slice(&q[last_idx..]);
        if arg_pos != args.len() {
            return None;
        }
        String::from_utf8(buf).ok()
    }
}

/// `data[low:]` with `low` beyond the length: Go's slice panic (ADR-024).
fn short_low(low: usize, len: usize) -> Error {
    Error::Unsupported(godiag::crash::slice_bounds(format!("[{low}:{len}]")))
}

/// `readLengthEncodedInteger`: (value, is NULL, bytes used); a truncated multi-byte length
/// is Go's index panic.
fn go_lenenc_int(b: &[u8]) -> Result<(u64, bool, usize)> {
    let Some(&first) = b.first() else {
        return Ok((0, true, 1));
    };
    let need = |k: usize| -> Result<()> {
        let rest = b.len() - 1;
        if rest < k {
            return Err(Error::Unsupported(godiag::crash::index_out_of_range(
                k - 1,
                rest,
            )));
        }
        Ok(())
    };
    Ok(match first {
        0xfb => (0, true, 1),
        0xfc => {
            need(2)?;
            (u64::from(u16::from_le_bytes([b[1], b[2]])), false, 3)
        }
        0xfd => {
            need(3)?;
            (
                u64::from(b[1]) | u64::from(b[2]) << 8 | u64::from(b[3]) << 16,
                false,
                4,
            )
        }
        0xfe => {
            need(8)?;
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[1..9]);
            (u64::from_le_bytes(a), false, 9)
        }
        n => (u64::from(n), false, 1),
    })
}

/// What `readLengthEncodedString` returns.
enum LenencStr<'a> {
    Null,
    /// `io.EOF`: the string is longer than the packet.
    Eof,
    Some(&'a [u8]),
}

/// `readLengthEncodedString`: the string and the bytes used.
fn go_lenenc_str(b: &[u8]) -> Result<(LenencStr<'_>, usize)> {
    let (num, null, n) = go_lenenc_int(b)?;
    if num < 1 {
        // `b[n:n]` (the read buffer's slices have capacity = length).
        if n > b.len() {
            return Err(short(n, b.len()));
        }
        return Ok((
            if null {
                LenencStr::Null
            } else {
                LenencStr::Some(&[])
            },
            n,
        ));
    }
    let end = usize::try_from(num).ok().and_then(|k| k.checked_add(n));
    match end.and_then(|e| b.get(n..e)) {
        Some(s) => Ok((LenencStr::Some(s), end.unwrap_or(0))),
        None => Ok((LenencStr::Eof, end.unwrap_or(usize::MAX))),
    }
}

/// Go `strconv.Quote` of bytes.
fn go_quote_bytes(b: &[u8]) -> String {
    gojson::quote::quote_bytes_str(b)
}

/// `strconv.ParseInt(string(b), 10, 64)` with its error text.
fn go_parse_int(b: &[u8]) -> std::result::Result<i64, String> {
    let (neg, digits) = match b.first() {
        Some(b'+') => (false, &b[1..]),
        Some(b'-') => (true, &b[1..]),
        _ => (false, b),
    };
    let err = |why: &str| format!("strconv.ParseInt: parsing {}: {why}", go_quote_bytes(b));
    let un = go_parse_uint_digits(digits).map_err(|r| {
        err(if r {
            "value out of range"
        } else {
            "invalid syntax"
        })
    })?;
    let cutoff = 1u64 << 63;
    if (!neg && un >= cutoff) || (neg && un > cutoff) {
        return Err(err("value out of range"));
    }
    Ok(if neg {
        (un as i64).wrapping_neg()
    } else {
        un as i64
    })
}

/// `strconv.ParseUint(string(b), 10, 64)` with its error text.
fn go_parse_uint(b: &[u8]) -> std::result::Result<u64, String> {
    go_parse_uint_digits(b).map_err(|r| {
        format!(
            "strconv.ParseUint: parsing {}: {}",
            go_quote_bytes(b),
            if r {
                "value out of range"
            } else {
                "invalid syntax"
            }
        )
    })
}

/// Decimal digits as a `uint64`; `Err(true)` out of range, `Err(false)` invalid syntax
/// (Go reports the range error as soon as it overflows).
fn go_parse_uint_digits(b: &[u8]) -> std::result::Result<u64, bool> {
    if b.is_empty() {
        return Err(false);
    }
    let mut n: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return Err(false);
        }
        if n > u64::MAX / 10 {
            return Err(true);
        }
        n *= 10;
        n = n.checked_add(u64::from(c - b'0')).ok_or(true)?;
    }
    Ok(n)
}

/// `strconv.ParseFloat(string(b), bits)` for the decimal texts a server sends.
fn go_parse_float(b: &[u8], bits: u32) -> std::result::Result<f64, String> {
    let err = |why: &str| format!("strconv.ParseFloat: parsing {}: {why}", go_quote_bytes(b));
    let t = std::str::from_utf8(b).map_err(|_| err("invalid syntax"))?;
    let (sign, rest) = match t.as_bytes().first() {
        Some(b'+') => (1.0, &t[1..]),
        Some(b'-') => (-1.0, &t[1..]),
        _ => (1.0, t),
    };
    if rest.eq_ignore_ascii_case("inf") || rest.eq_ignore_ascii_case("infinity") {
        return Ok(sign * f64::INFINITY);
    }
    if rest.eq_ignore_ascii_case("nan") && rest.len() == t.len() {
        return Ok(f64::NAN);
    }
    let ok = !rest.is_empty()
        && rest
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-'))
        && rest
            .bytes()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == b'.');
    let f: f64 = match (ok, t.parse::<f64>()) {
        (true, Ok(f)) => f,
        _ => return Err(err("invalid syntax")),
    };
    let out_of_range = if bits == 32 {
        (f as f32).is_infinite()
    } else {
        f.is_infinite()
    };
    if out_of_range {
        return Err(err("value out of range"));
    }
    Ok(if bits == 32 { f64::from(f as f32) } else { f })
}

/// The `loc` DSN parameter as a location (`UTC` by default).
fn location(name: &str) -> std::sync::Arc<tbls_expr::gotime::Location> {
    tbls_expr::gotime::load_location_named(&schema_rs::gostr::unescape(name))
        .unwrap_or_else(|_| tbls_expr::gotime::utc_loc())
}

/// `time.Time{}`.
fn zero_time() -> Value {
    Value::Time(Box::new(tbls_expr::gotime::Time::zero()))
}

/// `parseDateTime` (text protocol, `parseTime=true`).
fn parse_date_time(b: &[u8], loc: &str) -> std::result::Result<Value, String> {
    const BASE: &[u8] = b"0000-00-00 00:00:00.000000";
    if !matches!(b.len(), 10 | 19 | 21..=26) {
        return Err(format!(
            "invalid time bytes: {}",
            crate::gobytes::go_text(b)
        ));
    }
    if b == &BASE[..b.len()] {
        return Ok(zero_time());
    }
    let d = |c: u8| -> std::result::Result<i64, String> {
        if c.is_ascii_digit() {
            Ok(i64::from(c - b'0'))
        } else {
            Err("not [0-9]".into())
        }
    };
    let two = |i: usize| -> std::result::Result<i64, String> { Ok(d(b[i])? * 10 + d(b[i + 1])?) };
    let sep = |i: usize, c: u8| -> std::result::Result<(), String> {
        if b[i] == c {
            Ok(())
        } else {
            Err(format!("bad value for field: `{}`", char::from(b[i])))
        }
    };
    let mut year = 0;
    for &c in &b[..4] {
        year = year * 10 + d(c)?;
    }
    sep(4, b'-')?;
    let month = two(5)?;
    sep(7, b'-')?;
    let day = two(8)?;
    let loc = location(loc);
    let date = |h, mi, s, ns| {
        Value::Time(Box::new(tbls_expr::gotime::date(
            year, month, day, h, mi, s, ns, &loc,
        )))
    };
    if b.len() == 10 {
        return Ok(date(0, 0, 0, 0));
    }
    sep(10, b' ')?;
    let hour = two(11)?;
    sep(13, b':')?;
    let min = two(14)?;
    sep(16, b':')?;
    let sec = two(17)?;
    if b.len() == 19 {
        return Ok(date(hour, min, sec, 0));
    }
    sep(19, b'.')?;
    let mut ns = 0;
    let mut digit = 100_000;
    for &c in &b[20..] {
        ns += d(c)? * digit;
        digit /= 10;
    }
    Ok(date(hour, min, sec, ns * 1000))
}

/// `parseBinaryDateTime` (binary protocol, `parseTime=true`); a short value is Go's panic.
fn parse_binary_date_time(
    num: usize,
    data: &[u8],
    loc: &str,
) -> Result<std::result::Result<Value, String>> {
    let need = |k: usize| -> Result<()> {
        if data.len() < k {
            return Err(short(k, data.len()));
        }
        Ok(())
    };
    let loc = location(loc);
    let year = |data: &[u8]| i64::from(u16::from_le_bytes([data[0], data[1]]));
    let t = match num {
        0 => return Ok(Ok(zero_time())),
        4 => {
            need(4)?;
            tbls_expr::gotime::date(
                year(data),
                i64::from(data[2]),
                i64::from(data[3]),
                0,
                0,
                0,
                0,
                &loc,
            )
        }
        7 => {
            need(7)?;
            tbls_expr::gotime::date(
                year(data),
                i64::from(data[2]),
                i64::from(data[3]),
                i64::from(data[4]),
                i64::from(data[5]),
                i64::from(data[6]),
                0,
                &loc,
            )
        }
        11 => {
            need(11)?;
            let us = u32::from_le_bytes([data[7], data[8], data[9], data[10]]);
            tbls_expr::gotime::date(
                year(data),
                i64::from(data[2]),
                i64::from(data[3]),
                i64::from(data[4]),
                i64::from(data[5]),
                i64::from(data[6]),
                i64::from(us) * 1000,
                &loc,
            )
        }
        n => return Ok(Err(format!("invalid DATETIME packet length {n}"))),
    };
    Ok(Ok(Value::Time(Box::new(t))))
}

const DIGITS01: &[u8] = b"0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789";
const DIGITS10: &[u8] = b"0000000000111111111122222222223333333333444444444455555555556666666666777777777788888888889999999999";
const ZERO_DATE_TIME: &[u8] = b"0000-00-00 00:00:00.000000";

/// `digits10[p], digits01[p]` (Go's index panic for a byte above 99).
fn two_digits(dst: &mut Vec<u8>, p: u8) -> Result<()> {
    let i = usize::from(p);
    if i >= 100 {
        return Err(Error::Unsupported(godiag::crash::index_out_of_range(
            i, 100,
        )));
    }
    dst.push(DIGITS10[i]);
    dst.push(DIGITS01[i]);
    Ok(())
}

/// `appendMicrosecs`.
fn append_microsecs(dst: &mut Vec<u8>, src: &[u8], decimals: i64) -> Result<()> {
    if decimals <= 0 {
        return Ok(());
    }
    if src.is_empty() {
        dst.extend_from_slice(&b".000000"[..(decimals as usize + 1).min(7)]);
        return Ok(());
    }
    if src.len() < 4 {
        return Err(short(4, src.len()));
    }
    let mut us = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
    let p1 = (us / 10000) as u8;
    us -= 10000 * u32::from(p1);
    let p2 = (us / 100) as u8;
    us -= 100 * u32::from(p2);
    let p3 = us as u8;
    dst.push(b'.');
    let mut d = Vec::new();
    two_digits(&mut d, p1)?;
    two_digits(&mut d, p2)?;
    two_digits(&mut d, p3)?;
    let k = match decimals {
        1..=5 => decimals as usize,
        _ => 6,
    };
    dst.extend_from_slice(&d[..k]);
    Ok(())
}

/// `formatBinaryDateTime` (`parseTime=false`).
fn format_binary_date_time(src: &[u8], length: u8) -> std::result::Result<Value, String> {
    let kind = if length > 10 { "DATETIME" } else { "DATE" };
    if src.is_empty() {
        return Ok(Value::Bytes(ZERO_DATE_TIME[..usize::from(length)].to_vec()));
    }
    if !matches!(length, 10 | 19 | 21..=26) {
        return Err(format!("illegal {kind} length {length}"));
    }
    if !matches!(src.len(), 4 | 7 | 11) {
        return Err(format!("illegal {kind} packet length {}", src.len()));
    }
    let r = (|| -> Result<Vec<u8>> {
        let mut dst = Vec::with_capacity(usize::from(length));
        let year = u16::from_le_bytes([src[0], src[1]]);
        let pt = (year / 100) as u8;
        let p1 = (year - 100 * u16::from(pt)) as u8;
        two_digits(&mut dst, pt)?;
        two_digits(&mut dst, p1)?;
        dst.push(b'-');
        two_digits(&mut dst, src[2])?;
        dst.push(b'-');
        two_digits(&mut dst, src[3])?;
        if length == 10 {
            return Ok(dst);
        }
        if src.len() == 4 {
            dst.extend_from_slice(&ZERO_DATE_TIME[10..usize::from(length)]);
            return Ok(dst);
        }
        dst.push(b' ');
        two_digits(&mut dst, src[4])?;
        dst.push(b':');
        two_digits(&mut dst, src[5])?;
        dst.push(b':');
        two_digits(&mut dst, src[6])?;
        append_microsecs(&mut dst, &src[7..], i64::from(length) - 20)?;
        Ok(dst)
    })();
    match r {
        Ok(d) => Ok(Value::Bytes(d)),
        // A Go panic was recorded: carried up as the row's end (the caller stops there).
        Err(Error::Unsupported(p)) => Err(format!("\u{0}{p}")),
        Err(Error::Go(t)) => Err(t),
    }
}

/// `formatBinaryTime` (`TIME` columns of the binary protocol).
fn format_binary_time(src: &[u8], length: u8) -> std::result::Result<Value, String> {
    if src.is_empty() {
        return Ok(Value::Bytes(
            ZERO_DATE_TIME[11..11 + usize::from(length)].to_vec(),
        ));
    }
    if !matches!(length, 8 | 10..=15) {
        return Err(format!("illegal TIME length {length}"));
    }
    if !matches!(src.len(), 8 | 12) {
        return Err(format!("invalid TIME packet length {}", src.len()));
    }
    let r = (|| -> Result<Vec<u8>> {
        let mut dst = Vec::with_capacity(usize::from(length) + 2);
        if src[0] == 1 {
            dst.push(b'-');
        }
        let days = u32::from_le_bytes([src[1], src[2], src[3], src[4]]);
        let hours = i64::from(days) * 24 + i64::from(src[5]);
        if hours >= 100 {
            dst.extend_from_slice(hours.to_string().as_bytes());
        } else {
            two_digits(&mut dst, hours as u8)?;
        }
        dst.push(b':');
        two_digits(&mut dst, src[6])?;
        dst.push(b':');
        two_digits(&mut dst, src[7])?;
        append_microsecs(&mut dst, &src[8..], i64::from(length) - 9)?;
        Ok(dst)
    })();
    match r {
        Ok(d) => Ok(Value::Bytes(d)),
        Err(Error::Unsupported(p)) => Err(format!("\u{0}{p}")),
        Err(Error::Go(t)) => Err(t),
    }
}

/// go-sql-driver `authData[:n]`. A short scramble only comes from a broken server. Go slices
/// up to the capacity: the handshake's copy has capacity = length, so Go panics there (ADR-024:
/// first line, exit 2); an auth-switch scramble is a slice of the read buffer, whose capacity
/// is larger, so Go reads whatever stale bytes follow it in the buffer. The port uses zero
/// bytes there instead (deterministic; the server rejects the scramble either way, ADR-024).
fn scramble_prefix(auth_data: &[u8], n: usize, handshake: bool) -> Result<Vec<u8>> {
    if let Some(s) = auth_data.get(..n) {
        return Ok(s.to_vec());
    }
    if handshake {
        return Err(Error::Unsupported(godiag::crash::slice_bounds(format!(
            "[:{n}] with capacity {}",
            auth_data.len()
        ))));
    }
    let mut v = auth_data.to_vec();
    v.resize(n, 0);
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_packets_like_go() {
        let mut p = vec![0xff, 0x15, 0x04, b'#'];
        p.extend_from_slice(b"28000Access denied for user 'root'@'x' (using password: YES)");
        assert_eq!(
            handle_error_packet(&p),
            Error::Go(
                "Error 1045 (28000): Access denied for user 'root'@'x' (using password: YES)"
                    .into()
            )
        );
        let mut p = vec![0xff, 0x6a, 0x04];
        p.extend_from_slice(b"Host 'x' is not allowed to connect to this MySQL server");
        assert_eq!(
            handle_error_packet(&p),
            Error::Go("Error 1130: Host 'x' is not allowed to connect to this MySQL server".into())
        );
    }

    #[test]
    fn lenenc() {
        for n in [
            0u64,
            250,
            251,
            0xffff,
            0x1_0000,
            0xff_ffff,
            0x100_0000,
            u64::MAX,
        ] {
            let mut b = Vec::new();
            append_lenenc_int(&mut b, n);
            let got = Buf::new(&b).lenenc_int().ok();
            assert_eq!(got, Some((n, false)), "{n}");
        }
        assert_eq!(Buf::new(&[0xfb]).lenenc_int().ok(), Some((0, true)));
    }

    /// go-sql-driver `connCheck` on an idle connection: nothing pending passes; data or
    /// the peer's close fails with Go's texts (Unix builds; `conncheck_dummy.go` elsewhere).
    #[test]
    fn conn_check_like_go() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr");
        let c = TcpStream::connect(addr).expect("connect");
        let (mut srv, _) = l.accept().expect("accept");
        let raw = RawSock::Tcp(c.try_clone().expect("clone"));
        assert_eq!(raw.conn_check(None), Ok(()));
        srv.write_all(b"x").expect("write");
        srv.flush().expect("flush");
        std::thread::sleep(std::time::Duration::from_millis(50));
        let want = |t: &str| {
            if cfg!(unix) {
                Err(t.to_string())
            } else {
                Ok(())
            }
        };
        assert_eq!(raw.conn_check(None), want("unexpected read from socket"));
        // The byte is still there (peek) and the socket is blocking again.
        let mut b = [0u8; 1];
        (&c).read_exact(&mut b).expect("read");
        assert_eq!(&b, b"x");
        drop(srv);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(raw.conn_check(None), want("EOF"));
    }

    /// go-sql-driver's temporal formatting of binary-protocol values (`parseTime=false`).
    #[test]
    fn binary_temporal_values_like_go() {
        let b = |v: std::result::Result<Value, String>| match v {
            Ok(Value::Bytes(b)) => Ok(String::from_utf8(b).unwrap_or_default()),
            Ok(other) => Err(format!("{other:?}")),
            Err(e) => Err(e),
        };
        assert_eq!(
            b(format_binary_date_time(&[0xe8, 0x07, 12, 11, 7, 8, 9], 19)),
            Ok("2024-12-11 07:08:09".into())
        );
        assert_eq!(
            b(format_binary_date_time(&[0xe8, 0x07, 12, 11], 19)),
            Ok("2024-12-11 00:00:00".into())
        );
        assert_eq!(
            b(format_binary_date_time(
                &[0xe8, 0x07, 12, 11, 7, 8, 9, 0x40, 0xe2, 0x01, 0],
                26
            )),
            Ok("2024-12-11 07:08:09.123456".into())
        );
        assert_eq!(b(format_binary_date_time(&[], 10)), Ok("0000-00-00".into()));
        assert_eq!(
            b(format_binary_date_time(&[1, 2, 3], 19)),
            Err("illegal DATETIME packet length 3".into())
        );
        assert_eq!(
            b(format_binary_time(&[1, 2, 0, 0, 0, 3, 4, 5], 8)),
            Ok("-51:04:05".into())
        );
        assert_eq!(b(format_binary_time(&[], 8)), Ok("00:00:00".into()));
    }

    #[test]
    fn text_values_like_go() {
        assert_eq!(go_parse_int(b"-12"), Ok(-12));
        assert_eq!(
            go_parse_int(b"1x"),
            Err("strconv.ParseInt: parsing \"1x\": invalid syntax".into())
        );
        assert_eq!(
            go_parse_uint(b"18446744073709551616"),
            Err("strconv.ParseUint: parsing \"18446744073709551616\": value out of range".into())
        );
        assert_eq!(go_parse_float(b"1.5", 64), Ok(1.5));
        assert_eq!(
            go_parse_float(b"1e39", 32),
            Err("strconv.ParseFloat: parsing \"1e39\": value out of range".into())
        );
        let t = |b: &[u8]| match parse_date_time(b, "UTC") {
            Ok(Value::Time(t)) => Ok(String::from_utf8(
                t.format(b"2006-01-02T15:04:05.999999999Z07:00"),
            )
            .unwrap_or_default()),
            Ok(v) => Err(format!("{v:?}")),
            Err(e) => Err(e),
        };
        assert_eq!(
            t(b"2024-12-11 07:08:09.5"),
            Ok("2024-12-11T07:08:09.5Z".into())
        );
        assert_eq!(t(b"0000-00-00"), Ok("0001-01-01T00:00:00Z".into()));
        assert_eq!(t(b"2024/12/11"), Err("bad value for field: `/`".into()));
        assert_eq!(t(b"2024"), Err("invalid time bytes: 2024".into()));
        // A truncated length-encoded string is `io.EOF` (the rows end), a truncated
        // multi-byte length Go's index panic.
        assert!(matches!(go_lenenc_str(b"\x05ab"), Ok((LenencStr::Eof, _))));
        assert!(matches!(
            go_lenenc_int(b"\xfc\x01"),
            Err(Error::Unsupported(_))
        ));
    }
}
