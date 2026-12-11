//! The MySQL client/server protocol as go-sql-driver/mysql v1.10.1 speaks it
//! (`connector.go`, `packets.go`, `auth.go`, `connection.go`, `compress.go`,
//! `statement.go`), so the server sees the same session and answers the same way:
//!
//! - TCP (`tcp`, `tcp4`, `tcp6` through gonet) or unix sockets, `timeout`, `readTimeout`,
//!   `writeTimeout` (a timeout that fires declines);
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
//! connection`. Whatever go-sql-driver would report with a text this module does not
//! reproduce (other I/O errors, malformed packets, LOCAL INFILE, multiple result sets) is
//! `Unsupported`.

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
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    /// `[]byte`.
    Bytes(Vec<u8>),
    /// `int64`.
    Int(i64),
    /// `uint64`.
    Uint(u64),
    /// A value whose conversion to a Go string this crate does not reproduce (floats,
    /// `time.Time`, temporal values formatted by the driver).
    Other(String),
}

/// One column of a result set (`mysqlField`).
#[derive(Debug, Clone)]
pub(crate) struct Field {
    pub(crate) name: String,
    field_type: u8,
    flags: u16,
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
            goslog::prelude::flush();
            eprintln!("{l}");
        }
    }
}

fn io_err(e: std::io::Error) -> Error {
    Error::Unsupported(format!("MySQL connection I/O error: {e}"))
}

fn malformed() -> Error {
    Error::Unsupported("malformed MySQL packet".into())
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
        let end = self.pos.checked_add(n).ok_or_else(malformed)?;
        let s = self.data.get(self.pos..end).ok_or_else(malformed)?;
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
        let n = usize::try_from(n).map_err(|_| malformed())?;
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

/// `MySQLError.Error()`.
fn mysql_error(errno: u16, sql_state: Option<&[u8]>, message: &[u8]) -> Error {
    let message = String::from_utf8_lossy(message);
    match sql_state {
        Some(state) => Error::Go(format!(
            "Error {errno} ({}): {message}",
            String::from_utf8_lossy(state)
        )),
        None => Error::Go(format!("Error {errno}: {message}")),
    }
}

/// `handleErrorPacket` (without `rejectReadOnly`, see `Conn::error_packet`).
fn handle_error_packet(data: &[u8]) -> Error {
    if data.first() != Some(&I_ERR) || data.len() < 4 {
        return malformed();
    }
    let errno = u16::from_le_bytes([data[1], data[2]]);
    let (state, msg) = if data[3] == 0x23 {
        match (data.get(4..9), data.get(9..)) {
            (Some(state), Some(msg)) => (Some(state), msg),
            _ => return malformed(),
        }
    } else {
        (None, &data[3..])
    };
    if std::str::from_utf8(msg).is_err() || state.is_some_and(|s| std::str::from_utf8(s).is_err()) {
        // Go prints the raw bytes; only valid UTF-8 messages are reproduced.
        return Error::Unsupported("MySQL error message is not valid UTF-8".into());
    }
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
enum RawSock {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl RawSock {
    /// go-sql-driver `connCheck` (`conncheck.go`): one non-blocking read on the raw socket;
    /// `Err` holds Go's error text (`EOF`, `unexpected read from socket`, an errno text).
    #[cfg(unix)]
    fn conn_check(&self) -> std::result::Result<(), String> {
        let mut b = [0u8; 1];
        let r = match self {
            RawSock::Tcp(s) => s
                .set_nonblocking(true)
                .and_then(|()| s.peek(&mut b))
                .and_then(|n| s.set_nonblocking(false).map(|()| n)),
            RawSock::Unix(s) => s
                .set_nonblocking(true)
                .and_then(|()| (&*s).read(&mut b))
                .and_then(|n| s.set_nonblocking(false).map(|()| n)),
        };
        match r {
            Ok(0) => Err("EOF".into()),
            Ok(_) => Err("unexpected read from socket".into()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let _ = match self {
                    RawSock::Tcp(s) => s.set_nonblocking(false),
                    RawSock::Unix(s) => s.set_nonblocking(false),
                };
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
    fn conn_check(&self) -> std::result::Result<(), String> {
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
    Other(Error),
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
    /// (local, remote) of a plain TCP connection, for Go's `read tcp L->R` texts.
    tcp_addrs: Option<(SocketAddr, SocketAddr)>,
    sequence: u8,
    compress_sequence: u8,
    compress: bool,
    /// Decompressed bytes not read yet (`compIO.buff`).
    comp_buf: Vec<u8>,
    comp_pos: usize,
    capabilities: u32,
    /// `mc.status` (server status flags of the last OK / EOF packet).
    status: u16,
    /// `mc.maxAllowedPacket`.
    max_allowed_packet: usize,
    closed: bool,
    /// The raw socket for `ResetSession`'s liveness check.
    raw: Option<RawSock>,
    /// go-sql-driver log lines not printed yet: printed when the operation ends with a
    /// result Go also reaches, dropped when it declines (Go prints them itself then).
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
            self.closed = true;
            // `db.Close()`: COM_QUIT; errors are ignored like Go's deferred `_ = db.Close()`.
            let _ = self.write_command(COM_QUIT, &[]);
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
        // Go sets a deadline of now + timeout before each read / write: one shorter than
        // the code path to the syscall has already passed (Go fails at random).
        for t in [cfg.read_timeout, cfg.write_timeout].into_iter().flatten() {
            if t < std::time::Duration::from_millis(1) {
                return Err(Error::Unsupported(format!(
                    "I/O timeout {t:?} shorter than 1ms: Go's deadline races the syscall"
                )));
            }
        }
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
            n if n.starts_with("ip")
                || matches!(n, "udp" | "udp4" | "udp6" | "unixgram" | "unixpacket") =>
            {
                return Err(Error::Unsupported(format!("network {n}")));
            }
            n if n.contains(':') => {
                return Err(Error::Unsupported(format!("network {n}")));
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
            sequence: 0,
            compress_sequence: 0,
            compress: false,
            comp_buf: Vec::new(),
            comp_pos: 0,
            capabilities: 0,
            status: 0,
            max_allowed_packet: MAX_PACKET_SIZE,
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
    /// log lines are printed unless it declines.
    pub fn connect(cfg: &Config) -> Result<Conn> {
        match Self::connect_unsettled(cfg) {
            Ok(mut mc) => {
                mc.flush_logs();
                Ok(mc)
            }
            Err((e, logs)) => {
                if !matches!(e, Error::Unsupported(_)) {
                    for l in logs {
                        goslog::prelude::flush();
                        eprintln!("{l}");
                    }
                }
                Err(e)
            }
        }
    }

    /// Prints the pending log lines unless `r` declines.
    fn settle<T>(&mut self, r: Result<T>) -> Result<T> {
        if matches!(r, Err(Error::Unsupported(_))) {
            self.logs.clear();
            // Go reruns everything: nothing more may reach the server from this side.
            self.closed = true;
        } else {
            self.flush_logs();
        }
        r
    }

    fn flush_logs(&mut self) {
        for l in self.logs.drain(..) {
            goslog::prelude::flush();
            eprintln!("{l}");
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
            self.max_allowed_packet = usize::try_from(self.cfg.max_allowed_packet)
                .map_err(|_| Error::Unsupported("maxAllowedPacket".into()))?;
        } else {
            let v = self.get_system_var("max_allowed_packet")?;
            let n = crate::dsn::atoi(&v).map_err(|e| match e {
                Error::Go(t) => Error::Go(format!(
                    "invalid max_allowed_packet value ({}): {t}",
                    crate::dsn::go_quote(&v)
                )),
                u => u,
            })?;
            self.max_allowed_packet = usize::try_from(n - 1)
                .map_err(|_| Error::Unsupported(format!("max_allowed_packet {n}")))?;
        }
        if !self.cfg.charsets.is_empty() {
            let charsets = self.cfg.charsets.clone();
            let mut err = None;
            for (i, cs) in charsets.iter().enumerate() {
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
                    Err(Error::Go(t)) if t.starts_with("Error ") || i + 1 == charsets.len() => {
                        err = Some(Error::Go(t));
                    }
                    Err(Error::Go(t)) => {
                        return Err(Error::Unsupported(format!(
                            "SET NAMES failed without a server error ({t}), more charsets follow"
                        )));
                    }
                    Err(e) => return Err(e),
                }
            }
            if let Some(e) = err {
                return Err(e);
            }
        }
        self.handle_params()
    }

    /// `mc.handleParams`: one `SET k = v, ...` for the system variables. Go builds it in
    /// random map order: with two or more variables an error (it names the first failing
    /// one) or a pair whose order matters (character set and collation variables) declines.
    fn handle_params(&mut self) -> Result<()> {
        let params = self.cfg.params.clone();
        if params.is_empty() {
            return Ok(());
        }
        if params.len() > 1 {
            let order_sensitive = params
                .iter()
                .filter(|(k, _)| {
                    let k = k.to_ascii_lowercase();
                    k.starts_with("character_set") || k.starts_with("collation") || k == "names"
                })
                .count();
            if order_sensitive > 1 {
                return Err(Error::Unsupported(
                    "several charset/collation system variables: Go sets them in random order"
                        .into(),
                ));
            }
        }
        let set = params
            .iter()
            .map(|(k, v)| format!("{k} = {v}"))
            .collect::<Vec<_>>()
            .join(", ");
        match self.exec_inner(&format!("SET {set}")) {
            Err(Error::Go(t)) if params.len() > 1 => Err(Error::Unsupported(format!(
                "SET of several system variables failed ({t}); Go's order is random"
            ))),
            r => r,
        }
    }

    /// `mc.getSystemVar(name)`.
    fn get_system_var(&mut self, name: &str) -> Result<String> {
        let rows = self.query_inner(&format!("SELECT @@{name}"))?;
        let Some(row) = rows.rows.first() else {
            return Err(rows
                .err
                .unwrap_or_else(|| Error::Unsupported("SELECT @@var returned no row".into())));
        };
        match row.first() {
            Some(Value::Bytes(b)) => String::from_utf8(b.clone())
                .map_err(|_| Error::Unsupported("system variable is not UTF-8".into())),
            Some(Value::Int(n)) => Ok(n.to_string()),
            Some(Value::Uint(n)) => Ok(n.to_string()),
            _ => Err(Error::Unsupported("system variable value".into())),
        }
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
        self.write_handshake_response(&auth_resp, &plugin)?;
        self.handle_auth_result(auth_data, &plugin)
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
        let nul = data[1..]
            .iter()
            .position(|&c| c == 0)
            .ok_or_else(malformed)?;
        b.pos = 1 + nul + 1 + 4;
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
            plugin = String::from_utf8(tail[..end].to_vec())
                .map_err(|_| Error::Unsupported("auth plugin name is not UTF-8".into()))?;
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
                let mut p = passwd.into_bytes();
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
                Ok(auth::scramble_password(&s, &passwd))
            }
            "sha256_password" => {
                if passwd.is_empty() {
                    return Ok(vec![0]);
                }
                if self.tls.is_some() {
                    // cleartext over TLS
                    let mut p = passwd.into_bytes();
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
    /// request packet, then the handshake, then the whole packet over TLS.
    fn write_handshake_response(&mut self, auth_resp: &[u8], plugin: &str) -> Result<()> {
        let mut data = Vec::with_capacity(128);
        data.extend_from_slice(&self.capabilities.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.push(crate::dsn::handshake_collation(&self.cfg)?);
        // filler (23 bytes; for MariaDB 19 bytes + extended capabilities, none requested)
        data.extend_from_slice(&[0u8; 23]);
        if self.tls.is_some() {
            self.write_packet(&data)?;
            self.start_tls()?;
        }
        data.extend_from_slice(self.cfg.user.as_bytes());
        data.push(0);
        append_lenenc_int(&mut data, auth_resp.len() as u64);
        data.extend_from_slice(auth_resp);
        if self.capabilities & CLIENT_CONNECT_WITH_DB != 0 {
            data.extend_from_slice(self.cfg.db_name.as_bytes());
            data.push(0);
        }
        data.extend_from_slice(plugin.as_bytes());
        data.push(0);
        if self.capabilities & CLIENT_CONNECT_ATTRS != 0 {
            let attrs = self.connection_attributes();
            append_lenenc_int(&mut data, attrs.len() as u64);
            data.extend_from_slice(&attrs);
        }
        self.write_packet(&data)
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
            append_lenenc_str(&mut attrs, host.as_bytes());
        }
        for a in self.cfg.connection_attributes.split(',') {
            if let Some((k, v)) = a.split_once(':') {
                append_lenenc_str(&mut attrs, k.as_bytes());
                append_lenenc_str(&mut attrs, v.as_bytes());
            }
        }
        attrs
    }

    /// `tls.Client(mc.netConn, mc.cfg.TLS).Handshake()` (and `VerifyConnection`).
    fn start_tls(&mut self) -> Result<()> {
        let Some(setup) = self.tls.clone() else {
            return Ok(());
        };
        let (stream, peer) = match std::mem::replace(&mut self.stream, Stream::Closed) {
            Stream::Tcp(tcp) => {
                let conn = tls::client(tls::TcpConn::new(tcp), &setup.cfg).map_err(from_http)?;
                let peer = conn.peer_certificates();
                (Stream::Tls(Box::new(conn)), peer)
            }
            Stream::Unix(u) => {
                let conn = tls::client(UnixSock(u), &setup.cfg).map_err(from_http)?;
                let peer = conn.peer_certificates();
                (Stream::Tls(Box::new(conn)), peer)
            }
            _ => return Err(Error::Unsupported("TLS over TLS".into())),
        };
        if let Some(pool) = &setup.verify_ca {
            verify_server_certificate(pool, &peer)?;
        }
        self.stream = stream;
        self.tcp_addrs = None;
        Ok(())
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
                let plugin = String::from_utf8(data[1..end].to_vec())
                    .map_err(|_| Error::Unsupported("auth plugin name is not UTF-8".into()))?;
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
                // driver.ErrBadConn: database/sql retries on new connections.
                return Error::Unsupported(format!("rejectReadOnly error {errno}"));
            }
        }
        handle_error_packet(data)
    }

    /// The public key a `caching_sha2_password` / `sha256_password` server sent:
    /// `pem.Decode` + `x509.ParsePKIXPublicKey`.
    fn pem_public_key(data: &[u8], no_pem: &str, whole: bool) -> Result<rsa::RsaPublicKey> {
        let (block, rest) = gohttp::pem::decode(data);
        let Some(block) = block else {
            let shown = if whole { data } else { rest };
            return Err(match std::str::from_utf8(shown) {
                Ok(d) => Error::Go(format!("{no_pem}{d}")),
                Err(_) => Error::Unsupported("server public key data is not UTF-8".into()),
            });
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
                        let mut p = self.cfg.passwd.as_bytes().to_vec();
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

    /// The error for a failed read (`readPacket`: `mc.log(err)` at `packets.go:<line>`,
    /// `ErrInvalidConn`), where Go's text is reproduced; `Unsupported` otherwise.
    fn read_error(&mut self, f: ReadFail, line: u32) -> Error {
        self.closed = true;
        let text = match f {
            ReadFail::Other(e) => return e,
            ReadFail::Eof => "unexpected EOF".to_string(),
            ReadFail::Io(e) => {
                if matches!(self.stream, Stream::Tls(_)) {
                    // gohttp's Go text of the TLS read error.
                    match gohttp::tls::go_error_of(&e) {
                        gohttp::Error::Go(t) => t,
                        u => return from_http(u),
                    }
                } else {
                    match (e.raw_os_error(), self.tcp_addrs) {
                        // EAGAIN: a read timeout (Go's deadline races ours): decline.
                        (Some(n), Some((l, r))) if n != 11 && n != 4 => format!(
                            "read tcp {}->{}: read: {}",
                            gonet::ip::sockaddr_string(&l),
                            gonet::ip::sockaddr_string(&r),
                            gonet::errno::errno_text(n)
                        ),
                        _ => {
                            return Error::Unsupported(format!("MySQL connection I/O error: {e}"));
                        }
                    }
                }
            }
        };
        match self.log(&format!("packets.go:{line} {text}")) {
            Ok(()) => Error::Go(ERR_INVALID_CONN.into()),
            Err(e) => e,
        }
    }

    /// Read exactly `buf.len()` bytes from the stream.
    fn raw_read_exact(&mut self, buf: &mut [u8]) -> std::result::Result<(), ReadFail> {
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
            ReadFail::Other(Error::Unsupported(format!("zlib decompression: {e:?}")))
        })?;
        if out.len() != uncompr_len {
            return Err(ReadFail::Other(Error::Unsupported(
                "invalid compressed packet length".into(),
            )));
        }
        self.comp_buf.extend_from_slice(&out);
        Ok(())
    }

    /// `readPacket`.
    fn read_packet(&mut self) -> Result<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        let mut first = true;
        loop {
            let header = match self.read_next(4) {
                Ok(h) => h,
                Err(f) => return Err(self.read_error(f, 58)),
            };
            let len =
                usize::from(header[0]) | usize::from(header[1]) << 8 | usize::from(header[2]) << 16;
            if header[3] != self.sequence {
                // Go logs a warning and fails later (or, compressed, goes on).
                return Err(Error::Unsupported("MySQL packet out of sequence".into()));
            }
            self.sequence = self.sequence.wrapping_add(1);
            if len == 0 {
                if first {
                    self.closed = true;
                    self.log(&format!("packets.go:86 {ERR_MALFORM_PKT}"))?;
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
                return Ok(out);
            }
            first = false;
        }
    }

    /// Write one packet (header included) to the stream, compressed when compression is on
    /// (`compIO.writePackets`).
    fn write_raw(&mut self, pkt: &[u8]) -> Result<()> {
        if !self.compress {
            return self.stream.write_all(pkt).map_err(io_err);
        }
        let mut rest = pkt;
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
            self.stream.write_all(&out).map_err(io_err)?;
            rest = &rest[n..];
        }
        Ok(())
    }

    /// `writePacket`.
    fn write_packet(&mut self, mut data: &[u8]) -> Result<()> {
        if data.len() > self.max_allowed_packet {
            return Err(Error::Go(ERR_PKT_TOO_LARGE.into()));
        }
        loop {
            let size = data.len().min(MAX_PACKET_SIZE);
            let mut pkt = Vec::with_capacity(size + 4);
            pkt.extend_from_slice(&(size as u32).to_le_bytes()[..3]);
            pkt.push(self.sequence);
            pkt.extend_from_slice(&data[..size]);
            self.write_raw(&pkt)?;
            self.sequence = self.sequence.wrapping_add(1);
            if size != MAX_PACKET_SIZE {
                return Ok(());
            }
            data = &data[size..];
        }
    }

    /// `writeCommandPacket*`: reset the sequences, write, `syncSequence`.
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
        r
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
    /// Go logs `closing bad idle connection: ...` and retries on another connection of the
    /// pool or a new one: that declines (the liveness of a connection depends on timing).
    pub fn reset_session(&mut self) -> Result<()> {
        if self.closed {
            return Err(Error::Unsupported(
                "reuse of a closed MySQL connection (database/sql retries)".into(),
            ));
        }
        if !self.cfg.check_conn_liveness {
            return Ok(());
        }
        match self.raw.as_ref().map(RawSock::conn_check) {
            Some(Err(t)) => {
                self.closed = true;
                Err(Error::Unsupported(format!(
                    "closing bad idle connection: {t} (database/sql retries on another connection)"
                )))
            }
            _ => Ok(()),
        }
    }

    /// `mysqlConn.Ping`.
    pub fn ping(&mut self) -> Result<()> {
        let r = self
            .write_command(COM_PING, &[])
            .and_then(|()| self.read_result_ok());
        self.settle(r)
    }

    /// `readResultSetHeaderPacket`: the column count (0 for an OK packet).
    fn read_result_set_header(&mut self) -> Result<usize> {
        let data = self.read_packet()?;
        match data.first() {
            Some(&I_OK) => {
                self.handle_ok_packet(&data)?;
                if self.status & STATUS_MORE_RESULTS_EXISTS != 0 {
                    return Err(Error::Unsupported("multiple result sets".into()));
                }
                Ok(0)
            }
            Some(&I_ERR) => Err(self.error_packet(&data)),
            Some(&I_LOCAL_IN_FILE) => Err(Error::Unsupported("LOCAL INFILE request".into())),
            _ => {
                let (n, _) = Buf::new(&data).lenenc_int()?;
                usize::try_from(n).map_err(|_| malformed())
            }
        }
    }

    /// `readColumns` (with `skipEof`) and `rows.Columns()` names (`columnsWithAlias`).
    fn read_columns(&mut self, count: usize) -> Result<Vec<Field>> {
        let mut columns = Vec::with_capacity(count);
        for _ in 0..count {
            let data = self.read_packet()?;
            let mut b = Buf::new(&data);
            b.lenenc_str()?; // catalog
            b.lenenc_str()?; // database
            let table = b.lenenc_str()?.unwrap_or_default();
            b.lenenc_str()?; // original table
            let name = b.lenenc_str()?.unwrap_or_default();
            let mut name = String::from_utf8(name.to_vec())
                .map_err(|_| Error::Unsupported("column name is not valid UTF-8".into()))?;
            if self.cfg.columns_with_alias && !table.is_empty() {
                let table = std::str::from_utf8(table)
                    .map_err(|_| Error::Unsupported("table name is not valid UTF-8".into()))?;
                name = format!("{table}.{name}");
            }
            b.lenenc_str()?; // original name
            b.take(1)?; // filler
            b.take(2)?; // charset
            b.take(4)?; // length
            let field_type = b.u8()?;
            let flags = b.u16()?;
            columns.push(Field {
                name,
                field_type,
                flags,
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

    /// The status of the EOF / OK packet that ends a result set.
    fn end_status(&self, data: &[u8]) -> Result<u16> {
        let mut b = Buf::new(data);
        b.pos = 1;
        if self.capabilities & CLIENT_DEPRECATE_EOF == 0 {
            b.take(2)?;
        } else {
            b.lenenc_int()?;
            b.lenenc_int()?;
        }
        b.u16()
    }

    /// Read the rows of a result set until its EOF; a mid-stream error ends them
    /// (`rows.Next()` returns false and the Go driver ignores `rows.Err()`): a server error,
    /// or a read error (the connection is closed then; `database/sql` discards it when the
    /// rows end, and the next query runs on another connection).
    fn read_rows(&mut self, fields: &[Field], binary: bool) -> Result<Rows> {
        let mut rows = Vec::new();
        let mut err = None;
        let mut logs = Vec::new();
        loop {
            let data = match self.read_packet() {
                Ok(d) => d,
                Err(Error::Go(t)) if self.closed => {
                    err = Some(Error::Go(t));
                    logs = std::mem::take(&mut self.logs);
                    break;
                }
                Err(e) => return Err(e),
            };
            let first = data.first().copied().ok_or_else(malformed)?;
            let is_end = if binary {
                first == I_EOF
            } else {
                first == I_EOF && data.len() <= MAX_PACKET_SIZE
            };
            if is_end {
                self.status = self.end_status(&data)?;
                if self.status & STATUS_MORE_RESULTS_EXISTS != 0 {
                    return Err(Error::Unsupported("multiple result sets".into()));
                }
                break;
            }
            if first == I_ERR {
                err = Some(self.error_packet(&data));
                if let Some(Error::Unsupported(r)) = err {
                    return Err(Error::Unsupported(r));
                }
                break;
            }
            if binary && first != I_OK {
                return Err(malformed());
            }
            let row = if binary {
                self.binary_row(&data, fields)?
            } else {
                self.text_row(&data, fields)?
            };
            rows.push(row);
        }
        Ok(Rows {
            columns: fields.iter().map(|f| f.name.clone()).collect(),
            rows,
            err,
            logs,
        })
    }

    /// `textRows.readRow`.
    fn text_row(&self, data: &[u8], fields: &[Field]) -> Result<Vec<Value>> {
        let mut b = Buf::new(data);
        let mut out = Vec::with_capacity(fields.len());
        for f in fields {
            let Some(buf) = b.lenenc_str()? else {
                out.push(Value::Null);
                continue;
            };
            let parse_int = || -> Result<i64> {
                std::str::from_utf8(buf)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                    .ok_or_else(|| Error::Unsupported("integer column parse".into()))
            };
            out.push(match f.field_type {
                FIELD_TYPE_TIMESTAMP | FIELD_TYPE_DATE_TIME | FIELD_TYPE_DATE
                | FIELD_TYPE_NEW_DATE => {
                    if self.cfg.parse_time {
                        Value::Other("time.Time".into())
                    } else {
                        Value::Bytes(buf.to_vec())
                    }
                }
                FIELD_TYPE_TINY | FIELD_TYPE_SHORT | FIELD_TYPE_INT24 | FIELD_TYPE_YEAR
                | FIELD_TYPE_LONG => Value::Int(parse_int()?),
                FIELD_TYPE_LONG_LONG => {
                    if f.flags & FLAG_UNSIGNED != 0 {
                        Value::Uint(
                            std::str::from_utf8(buf)
                                .ok()
                                .and_then(|s| s.parse::<u64>().ok())
                                .ok_or_else(|| Error::Unsupported("integer column parse".into()))?,
                        )
                    } else {
                        Value::Int(parse_int()?)
                    }
                }
                FIELD_TYPE_FLOAT | FIELD_TYPE_DOUBLE => Value::Other("float".into()),
                _ => Value::Bytes(buf.to_vec()),
            });
        }
        Ok(out)
    }

    /// `binaryRows.readRow`.
    fn binary_row(&self, data: &[u8], fields: &[Field]) -> Result<Vec<Value>> {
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
                FIELD_TYPE_FLOAT => {
                    b.take(4)?;
                    Value::Other("float32".into())
                }
                FIELD_TYPE_DOUBLE => {
                    b.take(8)?;
                    Value::Other("float64".into())
                }
                FIELD_TYPE_DECIMAL
                | FIELD_TYPE_NEW_DECIMAL
                | FIELD_TYPE_VARCHAR
                | FIELD_TYPE_BIT
                | 0xf7..=0xfd
                | FIELD_TYPE_STRING
                | FIELD_TYPE_GEOMETRY
                | FIELD_TYPE_JSON
                | FIELD_TYPE_VECTOR => match b.lenenc_str()? {
                    Some(s) => Value::Bytes(s.to_vec()),
                    None => Value::Null,
                },
                FIELD_TYPE_DATE | FIELD_TYPE_NEW_DATE | FIELD_TYPE_TIME | FIELD_TYPE_TIMESTAMP
                | FIELD_TYPE_DATE_TIME => {
                    let n = usize::from(b.u8()?);
                    b.take(n)?;
                    Value::Other("temporal value".into())
                }
                t => {
                    return Err(Error::Unsupported(format!("unknown field type {t}")));
                }
            });
        }
        Ok(out)
    }

    /// `db.Query(query)` without arguments: `COM_QUERY` and a text result set.
    pub(crate) fn query(&mut self, query: &str) -> Result<Rows> {
        let r = self.query_inner(query);
        self.settle(r)
    }

    fn query_inner(&mut self, query: &str) -> Result<Rows> {
        self.write_command(COM_QUERY, query.as_bytes())?;
        let n = self.read_result_set_header()?;
        if n == 0 {
            return Ok(Rows {
                columns: Vec::new(),
                rows: Vec::new(),
                err: None,
                logs: Vec::new(),
            });
        }
        let fields = self.read_columns(n)?;
        self.read_rows(&fields, false)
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
        if 1 + query.len() > self.max_allowed_packet {
            return self.prepare_too_large();
        }
        self.write_command(COM_STMT_PREPARE, query.as_bytes())?;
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

    /// `writeExecutePacket` + the result set.
    fn execute(&mut self, stmt_id: u32, param_count: usize, args: &[&str]) -> Result<Rows> {
        if args.len() != param_count {
            return Err(Error::Go(format!(
                "sql: expected {param_count} arguments, got {}",
                args.len()
            )));
        }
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
            for a in args {
                if a.len() >= self.max_allowed_packet / (args.len() + 1) {
                    return Err(Error::Unsupported("long data parameter".into()));
                }
                append_lenenc_str(&mut data, a.as_bytes());
            }
        }
        if data.len() + 1 > self.max_allowed_packet {
            return Err(Error::Unsupported(
                "execute packet larger than maxAllowedPacket".into(),
            ));
        }
        self.write_command(COM_STMT_EXECUTE, &data)?;
        let n = self.read_result_set_header()?;
        if n == 0 {
            return Ok(Rows {
                columns: Vec::new(),
                rows: Vec::new(),
                err: None,
                logs: Vec::new(),
            });
        }
        let fields = self.read_columns(n)?;
        self.read_rows(&fields, true)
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
        let q = query.as_bytes();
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
                        for &b in arg.as_bytes() {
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
                        if buf.len() + 4 > self.max_allowed_packet {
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
        assert_eq!(raw.conn_check(), Ok(()));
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
        assert_eq!(raw.conn_check(), want("unexpected read from socket"));
        // The byte is still there (peek) and the socket is blocking again.
        let mut b = [0u8; 1];
        (&c).read_exact(&mut b).expect("read");
        assert_eq!(&b, b"x");
        drop(srv);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(raw.conn_check(), want("EOF"));
    }
}
