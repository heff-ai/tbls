//! The parts of clickhouse-go v2.51.0's native TCP protocol client (`conn.go`,
//! `conn_handshake.go`, `conn_ping.go`, `conn_query.go`, `conn_send_query.go`,
//! `conn_process.go`, `lib/proto`) that `database/sql` + tbls use: dial, hello,
//! addendum, ping, and a query whose result blocks are read to the end.
//!
//! Protocol revision 54460 (`DBMS_TCP_PROTOCOL_VERSION` of clickhouse-go); LZ4 / LZ4HC /
//! ZSTD compression, TLS, and the `debug=true` log lines of these steps.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use schema_rs::{Error, Result};

use crate::column::{ColData, ColType, GoVal};
use crate::dsn::{Method, Options, SettingValue};
use crate::slog::{Logger, Val};
use crate::wire::{Buffer, Reader};

/// `ClientTCPProtocolVersion` (`proto.DBMS_TCP_PROTOCOL_VERSION`).
pub const CLIENT_TCP_PROTOCOL_VERSION: u64 = 54460;
/// clickhouse-go v2.51.0.
pub const CLIENT_VERSION: (u64, u64, u64) = (2, 51, 0);

const REV_CLIENT_INFO: u64 = 54032;
const REV_SERVER_TIMEZONE: u64 = 54058;
const REV_QUOTA_KEY_IN_CLIENT_INFO: u64 = 54060;
const REV_SERVER_DISPLAY_NAME: u64 = 54372;
const REV_VERSION_PATCH: u64 = 54401;
const REV_CLIENT_WRITE_INFO: u64 = 54420;
const REV_SETTINGS_AS_STRINGS: u64 = 54429;
const REV_INTERSERVER_SECRET: u64 = 54441;
const REV_OPENTELEMETRY: u64 = 54442;
const REV_DISTRIBUTED_DEPTH: u64 = 54448;
const REV_INITIAL_QUERY_START_TIME: u64 = 54449;
const REV_PARALLEL_REPLICAS: u64 = 54453;
const REV_CUSTOM_SERIALIZATION: u64 = 54454;
const REV_ADDENDUM: u64 = 54458;
const REV_PARAMETERS: u64 = 54459;
const REV_SERVER_QUERY_TIME_IN_PROGRESS: u64 = 54460;

const CLIENT_HELLO: u8 = 0;
const CLIENT_QUERY: u8 = 1;
const CLIENT_DATA: u8 = 2;
const CLIENT_PING: u8 = 4;

const SERVER_HELLO: u8 = 0;
const SERVER_DATA: u8 = 1;
const SERVER_EXCEPTION: u8 = 2;
const SERVER_PROGRESS: u8 = 3;
const SERVER_PONG: u8 = 4;
const SERVER_END_OF_STREAM: u8 = 5;
const SERVER_PROFILE_INFO: u8 = 6;
const SERVER_TOTALS: u8 = 7;
const SERVER_EXTREMES: u8 = 8;
const SERVER_LOG: u8 = 10;
const SERVER_TABLE_COLUMNS: u8 = 11;
const SERVER_PROFILE_EVENTS: u8 = 14;

/// What the server said in its hello (`proto.ServerHandshake`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerInfo {
    pub name: String,
    pub display_name: String,
    pub revision: u64,
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub timezone: String,
}

/// One decoded data block: (column name, column type, values) and the row count, and the
/// packet it came in (`Data`, `Totals`, `Extremes`).
#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub(crate) columns: Vec<(String, String, ColData)>,
    pub(crate) rows: usize,
    pub(crate) packet: u8,
}

/// The result of a query: the header (first block) and every block with rows, in order.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryResult {
    pub(crate) header: Vec<(String, String)>,
    pub(crate) blocks: Vec<Block>,
}

impl QueryResult {
    /// Column names (`rows.Columns()`).
    pub fn columns(&self) -> Vec<&str> {
        self.header.iter().map(|(n, _)| n.as_str()).collect()
    }

    /// Number of rows.
    pub fn len(&self) -> usize {
        self.blocks.iter().map(|b| b.rows).sum()
    }

    /// No rows.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The row count of every block with rows, in order.
    pub fn block_rows(&self) -> Vec<usize> {
        self.blocks.iter().map(|b| b.rows).collect()
    }

    /// Column `idx` of every row scanned into Go strings.
    pub fn string_column(&self, idx: usize) -> Result<Vec<String>> {
        self.rows()
            .map(|(block, i)| Row { block, i }.string(idx))
            .collect()
    }

    /// The rows in order, as (block, row index).
    pub(crate) fn rows(&self) -> impl Iterator<Item = (&Block, usize)> {
        self.blocks
            .iter()
            .flat_map(|b| (0..b.rows).map(move |i| (b, i)))
    }

    /// What `rows.Next` iterates: data and extremes blocks until a totals block with rows
    /// (`rows.Next` stops there and keeps it for `NextResultSet`).
    fn truncate_at_totals(mut self) -> QueryResult {
        if let Some(i) = self.blocks.iter().position(|b| b.packet == SERVER_TOTALS) {
            self.blocks.truncate(i);
        }
        self
    }
}

/// The socket: plain TCP or TLS (`tls.DialWithDialer`), shared by the reader and writer.
enum Net {
    Tcp(TcpStream),
    Tls(Box<gohttp::tls::Conn<gohttp::tls::TcpConn>>),
}

impl Net {
    fn tcp(&self) -> &TcpStream {
        match self {
            Net::Tcp(s) => s,
            Net::Tls(s) => s.get_ref().get_ref(),
        }
    }
}

#[derive(Clone)]
struct Shared(Arc<Mutex<Net>>);

impl Shared {
    fn with<T>(&self, f: impl FnOnce(&mut Net) -> std::io::Result<T>) -> std::io::Result<T> {
        // A poisoned lock only means another use of this connection panicked; the socket
        // itself is still usable as Go's would be.
        let mut g = match self.0.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        f(&mut g)
    }
}

impl Read for Shared {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.with(|n| match n {
            Net::Tcp(s) => s.read(buf),
            Net::Tls(s) => s.read(buf),
        })
    }
}

/// A clickhouse-go native connection.
pub struct Conn {
    net: Shared,
    reader: Reader,
    revision: u64,
    server: ServerInfo,
    local_addr: String,
    remote: String,
    conn_id: u64,
    client_name: String,
    settings: BTreeMap<String, SettingValue>,
    compression: Method,
    log: Logger,
    connected_at: Instant,
    lifetime_ns: i64,
    read_timeout: Option<Duration>,
    closed: bool,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("revision", &self.revision)
            .field("server", &self.server)
            .finish()
    }
}

fn from_gohttp(e: gohttp::Error) -> Error {
    match e {
        gohttp::Error::Go(t) => Error::Go(t),
        gohttp::Error::Unsupported(t) => Error::Unsupported(t),
    }
}

/// `net.DialTimeout("tcp", addr, timeout)`: Go's resolver, dialer and `net.OpError` texts
/// (gonet).
fn dial(addr: &str, timeout: Duration) -> Result<TcpStream> {
    gonet::dial_tcp(addr, Some(timeout)).map_err(|e| match e {
        gonet::Error::Go(t) => Error::Go(t),
        gonet::Error::Unsupported(t) => Error::Unsupported(t),
    })
}

/// A dial timeout that has already passed (a negative `dial_timeout`): the shortest one.
const PAST: Duration = Duration::from_nanos(1);

/// `os.Hostname()` on Linux.
fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim_end_matches('\n').to_string())
        .unwrap_or_default()
}

/// `proto.Exception.Decode` + `Error()`: `code: <code>, message: <message>` of the first
/// exception of the chain, its message without the `<name>:` prefix, trimmed.
fn read_exception(r: &mut Reader) -> Result<(i32, Error)> {
    let mut first: Option<(i32, String)> = None;
    loop {
        let code = r.i32()?;
        let name = r.string()?;
        // Go prints the server's bytes (`code: 81, message: Database `db\xff` ...`): bytes
        // that are not UTF-8 are carried as `gostr` escapes (printed as Go's bytes).
        let message = schema_rs::gostr::from_go_bytes(&r.str_bytes()?).into_owned();
        let _stack = r.str_bytes()?;
        let nested = r.bool()?;
        let message = message
            .strip_prefix(&format!("{name}:"))
            .unwrap_or(&message)
            .trim()
            .to_string();
        if first.is_none() {
            first = Some((code, message));
        }
        if !nested {
            break;
        }
    }
    // The loop runs at least once, so `first` is set.
    let (code, message) = first.unwrap_or_default();
    Ok((code, Error::Go(format!("code: {code}, message: {message}"))))
}

/// clickhouse-go's `timezone.Load(name)` (the server's time zone in the native hello and in
/// the HTTP hello query): `Fixed/UTC±HH:MM:SS` names, else `time.LoadLocation` (`ZONEINFO`,
/// the system's zoneinfo, Go's embedded tzdata). `Ok` is the location's `String()`.
pub(crate) fn load_timezone(name: &str) -> std::result::Result<String, String> {
    let fixed = |s: &str| -> bool {
        let Some(rest) = s
            .strip_prefix("Fixed/UTC+")
            .or_else(|| s.strip_prefix("Fixed/UTC-"))
        else {
            return false;
        };
        let b = rest.as_bytes();
        b.len() == 8
            && b[2] == b':'
            && b[5] == b':'
            && [0, 1, 3, 4, 6, 7].iter().all(|&i| b[i].is_ascii_digit())
            && b[3] <= b'5'
            && b[6] <= b'5'
    };
    if fixed(name) {
        return Ok(name.to_string());
    }
    tbls_expr::gotime::load_location_named(name.as_bytes()).map(|l| l.name().to_string())
}

/// Go's `TCPAddr.String()`.
fn addr_text(a: &SocketAddr) -> String {
    gonet::ip::sockaddr_string(a)
}

/// Go's `time.Duration.String()`.
pub(crate) fn duration_string(d: i64) -> String {
    if d == 0 {
        return "0s".into();
    }
    let neg = d < 0;
    let u = d.unsigned_abs();
    let mut s = String::new();
    if u < 1_000_000_000 {
        let (unit, div) = if u < 1_000 {
            ("ns", 1u64)
        } else if u < 1_000_000 {
            ("µs", 1_000)
        } else {
            ("ms", 1_000_000)
        };
        s.push_str(&frac_text(u, div));
        s.push_str(unit);
    } else {
        let secs_total = u / 1_000_000_000;
        let h = secs_total / 3600;
        let m = secs_total % 3600 / 60;
        let sec = u - (h * 3600 + m * 60) * 1_000_000_000;
        if h > 0 {
            s.push_str(&format!("{h}h"));
        }
        if h > 0 || m > 0 {
            s.push_str(&format!("{m}m"));
        }
        s.push_str(&frac_text(sec, 1_000_000_000));
        s.push('s');
    }
    if neg {
        s.insert(0, '-');
    }
    s
}

fn frac_text(v: u64, div: u64) -> String {
    let int = v / div;
    let frac = v % div;
    if frac == 0 {
        return int.to_string();
    }
    let width = div.to_string().len() - 1;
    let f = format!("{frac:0width$}");
    format!("{int}.{}", f.trim_end_matches('0'))
}

/// `time.Duration.Round(m)` (half away from zero).
pub(crate) fn duration_round(d: i64, m: i64) -> i64 {
    let r = d % m;
    if d < 0 {
        let r = -r;
        if r + r < m { d + r } else { d - m + r }
    } else if r + r < m {
        d - r
    } else {
        d + m - r
    }
}

/// A failed write: Go's `net.OpError` text (`write tcp L->R: write: broken pipe`) and its
/// `errno`.
fn write_error(local: &str, remote: &str, e: &std::io::Error) -> (String, Option<i32>) {
    let op = format!("write tcp {local}->{remote}");
    if gonet::is_deadline_error(e) {
        return (format!("{op}: i/o timeout"), None);
    }
    match e.raw_os_error() {
        Some(n) => (
            format!(
                "{op}: {}: {}",
                gonet::WRITE_SYSCALL,
                gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| e.to_string())
            ),
            Some(n),
        ),
        None => (format!("{op}: {e}"), None),
    }
}

/// What a step of the connection failed with: the error and whether database/sql sees
/// `driver.ErrBadConn` for it (`isConnBrokenError`: `io.EOF`, `EPIPE`, `ECONNRESET`, a
/// `net.OpError`).
#[derive(Debug)]
pub(crate) struct ConnError {
    pub(crate) err: Error,
    pub(crate) broken: bool,
}

impl From<Error> for ConnError {
    fn from(err: Error) -> ConnError {
        ConnError { err, broken: false }
    }
}

impl Conn {
    /// `dial` (`conn.go`) for one address: connect (TLS when `secure`), hello, addendum.
    /// `conn_id` is the `stdConnOpener` connection number (1 for tbls' first connection).
    pub fn open(opt: &Options, addr: &str, conn_id: u64) -> Result<Conn> {
        Self::open_logged(opt, addr, conn_id, &Logger::new(opt.debug))
    }

    pub(crate) fn open_logged(
        opt: &Options,
        addr: &str,
        conn_id: u64,
        base: &Logger,
    ) -> Result<Conn> {
        let dial_timeout = if opt.dial_timeout_negative {
            PAST
        } else {
            opt.dial_timeout
        };
        let net = match &opt.tls {
            None => Net::Tcp(dial(addr, dial_timeout)?),
            Some(t) => {
                let cfg = gohttp::tls::Config {
                    server_name: t.server_name.clone(),
                    insecure_skip_verify: t.skip_verify,
                    ..Default::default()
                };
                let conn = gohttp::tls::dial("tcp", addr, &cfg, Some(dial_timeout))
                    .map_err(from_gohttp)?;
                Net::Tls(Box::new(conn))
            }
        };
        // A connected socket has both addresses (getsockname/getpeername cannot fail on
        // it); the unspecified address stands in should the OS refuse.
        let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
        let tcp_local = net.tcp().local_addr().unwrap_or(unspecified);
        let remote = net.tcp().peer_addr().unwrap_or(unspecified);
        let compression = match opt.compression.map(|c| c.method) {
            None => Method::None,
            Some(m @ (Method::None | Method::Lz4 | Method::Lz4Hc | Method::Zstd)) => m,
            Some(_) => {
                return Err(Error::Go(
                    "unsupported compression method for native protocol".into(),
                ));
            }
        };
        let remote_text = addr_text(&remote);
        let log = base.with(&[
            ("conn_id", Val::from(conn_id)),
            ("remote_addr", Val::from(&remote_text)),
            ("protocol", Val::from("native")),
        ]);
        let shared = Shared(Arc::new(Mutex::new(net)));
        let local_text = addr_text(&tcp_local);
        let mut c = Conn {
            net: shared.clone(),
            reader: Reader::new(shared).with_addrs(format!("{local_text}->{remote_text}")),
            revision: CLIENT_TCP_PROTOCOL_VERSION,
            server: ServerInfo::default(),
            local_addr: local_text,
            remote: remote_text,
            conn_id,
            client_name: crate::dsn::client_name(&opt.products),
            settings: opt.settings.clone(),
            compression,
            log,
            connected_at: Instant::now(),
            lifetime_ns: opt.conn_max_lifetime_ns,
            read_timeout: (!opt.read_timeout_negative).then_some(opt.read_timeout),
            closed: false,
        };
        // handshake: SetDeadline(now + DialTimeout) overrides the read deadline.
        c.set_deadline(Some(dial_timeout));
        c.handshake(opt, conn_id)?;
        if c.revision >= REV_ADDENDUM {
            let mut b = Buffer::default();
            b.string(""); // quota key
            c.flush(&b)
                .map_err(|e| Error::Go(format!("write: {}", e.0)))?;
        }
        // warn only on the first connection in the pool
        if conn_id == 1 && !version_at_least(&c.server, MIN_SUPPORTED) {
            c.log.warn(
                "unsupported clickhouse version",
                &[
                    ("version", Val::from(version_text(&c.server))),
                    (
                        "minimum_supported_version",
                        Val::from(format!(
                            "{}.{}.{}",
                            MIN_SUPPORTED.0, MIN_SUPPORTED.1, MIN_SUPPORTED.2
                        )),
                    ),
                ],
            );
        }
        Ok(c)
    }

    /// The read deadline for the next exchange (`SetReadDeadline(now + d)`); `None` is a
    /// deadline already past.
    fn set_deadline(&mut self, d: Option<Duration>) {
        match d {
            Some(t) => {
                self.reader.set_past_deadline(false);
                // A zero timeout is "no timeout" for the socket; Go's deadline would be now.
                let t = if t.is_zero() { PAST } else { t };
                let _ = self.net.with(|n| n.tcp().set_read_timeout(Some(t)));
            }
            None => self.reader.set_past_deadline(true),
        }
    }

    /// The server's hello.
    pub fn server(&self) -> &ServerInfo {
        &self.server
    }

    /// The negotiated protocol revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// `c.conn.Write`: the error text (a `net.OpError`) and its errno.
    fn flush(&mut self, b: &Buffer) -> std::result::Result<(), (String, Option<i32>)> {
        let (local, remote) = (self.local_addr.clone(), self.remote.clone());
        self.net
            .with(|n| match n {
                Net::Tcp(s) => s.write_all(&b.buf).and_then(|_| s.flush()),
                Net::Tls(s) => s.write_all(&b.buf).and_then(|_| s.flush()),
            })
            .map_err(|e| write_error(&local, &remote, &e))
    }

    fn handshake(&mut self, opt: &Options, conn_id: u64) -> Result<()> {
        self.log.debug(
            "handshake: sending client hello",
            &[
                (
                    "protocol_version",
                    Val::from(CLIENT_TCP_PROTOCOL_VERSION as i64),
                ),
                ("client_name", Val::from(&self.client_name)),
            ],
        );
        let remote = self.remote.clone();
        let mut b = Buffer::default();
        b.byte(CLIENT_HELLO);
        b.string(&self.client_name);
        b.uvarint(CLIENT_VERSION.0);
        b.uvarint(CLIENT_VERSION.1);
        b.uvarint(CLIENT_TCP_PROTOCOL_VERSION);
        b.string(&opt.database);
        b.string(&opt.username);
        b.string(&opt.password);
        self.flush(&b).map_err(|e| {
            Error::Go(format!(
                "handshake: failed to send hello to {remote} (conn_id={conn_id}): write: {}",
                e.0
            ))
        })?;
        let packet = self.reader.byte().map_err(|e| {
            Error::Go(format!(
                "handshake: failed to read packet from {remote} (conn_id={conn_id}, auth_db={}): {e}",
                opt.database
            ))
        })?;
        match packet {
            SERVER_EXCEPTION => return Err(self.exception()?),
            SERVER_HELLO => {
                let decode_err = |what: &str, e: Error| {
                    Error::Go(format!(
                        "handshake: failed to decode server hello from {remote} (conn_id={conn_id}): {what}: {e}"
                    ))
                };
                let r = &mut self.reader;
                let mut s = ServerInfo {
                    name: r
                        .string()
                        .map_err(|e| decode_err("could not read server name", e))?,
                    major: r
                        .uvarint()
                        .map_err(|e| decode_err("could not read server major version", e))?,
                    minor: r
                        .uvarint()
                        .map_err(|e| decode_err("could not read server minor version", e))?,
                    revision: r
                        .uvarint()
                        .map_err(|e| decode_err("could not read server revision", e))?,
                    ..Default::default()
                };
                if s.revision >= REV_SERVER_TIMEZONE {
                    let name = r
                        .string()
                        .map_err(|e| decode_err("could not read server timezone", e))?;
                    s.timezone = load_timezone(&name)
                        .map_err(|e| decode_err("could not load time location", Error::Go(e)))?;
                }
                if s.revision >= REV_SERVER_DISPLAY_NAME {
                    s.display_name = r
                        .string()
                        .map_err(|e| decode_err("could not read server display name", e))?;
                }
                if s.revision >= REV_VERSION_PATCH {
                    s.patch = r
                        .uvarint()
                        .map_err(|e| decode_err("could not read server patch", e))?;
                } else {
                    s.patch = s.revision;
                }
                self.server = s;
            }
            // Go returns from the handshake without an error and without the revision
            // check: the connection keeps revision 54460 and an empty server hello.
            SERVER_END_OF_STREAM => {
                self.log.debug("handshake: received end of stream", &[]);
                return Ok(());
            }
            p => {
                return Err(Error::Go(format!(
                    "[handshake] unexpected packet [{p}] from server"
                )));
            }
        }
        if self.server.revision < REV_CLIENT_INFO {
            return Err(Error::Go("clickhouse: unsupported server revision".into()));
        }
        if self.revision > self.server.revision {
            self.revision = self.server.revision;
            // Go logs after the assignment: both numbers are the server's.
            self.log.debug(
                "handshake: downgrading client protocol",
                &[
                    ("from_revision", Val::from(self.revision)),
                    ("to_revision", Val::from(self.server.revision)),
                ],
            );
        }
        self.log.debug(
            "handshake complete",
            &[
                ("server_name", Val::from(&self.server.name)),
                ("server_version", Val::from(version_text(&self.server))),
                ("server_revision", Val::from(self.server.revision)),
                (
                    "server_timezone",
                    Val::from(if self.server.timezone.is_empty() {
                        "UTC".to_string()
                    } else {
                        self.server.timezone.clone()
                    }),
                ),
            ],
        );
        Ok(())
    }

    /// `connect.exception`: decode, log, and return the exception.
    fn exception(&mut self) -> Result<Error> {
        let (code, e) = read_exception(&mut self.reader)?;
        self.log.warn(
            "server exception received",
            &[
                ("error", Val::from(e.to_string())),
                ("code", Val::from(i64::from(code))),
            ],
        );
        Ok(e)
    }

    /// `connect.healthCheck`: why the connection is unusable (`None`: healthy).
    pub(crate) fn health_check(&mut self) -> Option<String> {
        if self.closed {
            return Some("clickhouse: connection is closed".into());
        }
        let age = i64::try_from(self.connected_at.elapsed().as_nanos()).unwrap_or(i64::MAX);
        if age >= self.lifetime_ns {
            return Some(format!(
                "clickhouse: connection max lifetime exceeded: age {} exceeds max lifetime {}",
                duration_string(duration_round(age, 1_000_000)),
                duration_string(self.lifetime_ns)
            ));
        }
        self.conn_check()
            .map(|e| format!("clickhouse: connection check failed: {e}"))
    }

    /// `connCheck`: a non-blocking read of one byte from the socket (TLS: the TCP socket
    /// under it).
    fn conn_check(&mut self) -> Option<String> {
        let r = self.net.with(|n| {
            let s = n.tcp();
            s.set_nonblocking(true)?;
            let mut b = [0u8; 1];
            let r = s.peek(&mut b);
            s.set_nonblocking(false)?;
            r
        });
        match r {
            Ok(0) => Some("EOF".into()),
            Ok(_) => Some("unexpected read from socket".into()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
            Err(e) => Some(match e.raw_os_error() {
                Some(n) => gosys::errno::errno_text(i64::from(n)).unwrap_or_else(|| e.to_string()),
                None => e.to_string(),
            }),
        }
    }

    /// `connect.ping` (`database/sql` `Ping`).
    pub fn ping(&mut self) -> Result<()> {
        self.ping_conn().map_err(|e| e.err)
    }

    pub(crate) fn ping_conn(&mut self) -> std::result::Result<(), ConnError> {
        let rt = self.read_timeout;
        self.set_deadline(rt);
        self.log.debug("ping: sending", &[]);
        let mut b = Buffer::default();
        b.byte(CLIENT_PING);
        let (remote, id) = (self.remote.clone(), self.conn_id);
        if let Err(e) = self.flush(&b) {
            return Err(ConnError {
                err: Error::Go(format!(
                    "ping: failed to send ping to {remote} (conn_id={id}): write: {}",
                    e.0
                )),
                broken: true,
            });
        }
        loop {
            let packet = match self.reader.byte() {
                Ok(p) => p,
                Err(e) => {
                    let age =
                        i64::try_from(self.connected_at.elapsed().as_nanos()).unwrap_or(i64::MAX);
                    return Err(ConnError {
                        err: Error::Go(format!(
                            "ping: failed to read packet from {remote} (conn_id={id}, age={}): {e}",
                            duration_string(duration_round(age, 1_000_000_000))
                        )),
                        broken: self.reader.broken,
                    });
                }
            };
            match packet {
                SERVER_EXCEPTION => return Err(self.exception()?.into()),
                SERVER_PROGRESS => self.progress()?,
                SERVER_PONG => {
                    self.log.debug("ping: received pong", &[]);
                    return Ok(());
                }
                p => return Err(Error::Go(format!("unexpected packet {p}")).into()),
            }
        }
    }

    fn progress(&mut self) -> Result<()> {
        let r = &mut self.reader;
        let rows = r.uvarint()?;
        let bytes = r.uvarint()?;
        let total_rows = r.uvarint()?;
        if self.revision >= REV_CLIENT_WRITE_INFO {
            r.uvarint()?;
            r.uvarint()?;
        }
        if self.revision >= REV_SERVER_QUERY_TIME_IN_PROGRESS {
            r.uvarint()?; // elapsed ns
        }
        self.log.debug(
            "query progress",
            &[
                ("rows", Val::from(rows)),
                ("bytes", Val::from(bytes)),
                ("total_rows", Val::from(total_rows)),
            ],
        );
        Ok(())
    }

    /// `sendQuery` (`conn_send_query.go`) with no parameters, query id or external tables,
    /// followed by the empty data block (`sendData`, which flushes both).
    fn send_query(&mut self, body: &str) -> std::result::Result<(), ConnError> {
        self.log.debug(
            "sending query",
            &[
                ("compression", Val::from(self.compression.name())),
                ("query", Val::from(body)),
            ],
        );
        let rev = self.revision;
        let mut b = Buffer::default();
        b.byte(CLIENT_QUERY);
        b.string(""); // query id
        // client info
        b.byte(1); // ClientQueryInitial
        b.string(""); // initial user
        b.string(""); // initial query id
        b.string(&self.local_addr); // initial address
        if rev >= REV_INITIAL_QUERY_START_TIME {
            b.i64(0);
        }
        b.byte(1); // interface: TCP
        b.string(&std::env::var("USER").unwrap_or_default());
        b.string(&hostname());
        b.string(&self.client_name);
        b.uvarint(CLIENT_VERSION.0);
        b.uvarint(CLIENT_VERSION.1);
        b.uvarint(CLIENT_TCP_PROTOCOL_VERSION);
        if rev >= REV_QUOTA_KEY_IN_CLIENT_INFO {
            b.string("");
        }
        if rev >= REV_DISTRIBUTED_DEPTH {
            b.uvarint(0);
        }
        if rev >= REV_VERSION_PATCH {
            b.uvarint(0);
        }
        if rev >= REV_OPENTELEMETRY {
            b.byte(0);
        }
        if rev >= REV_PARALLEL_REPLICAS {
            b.uvarint(0);
            b.uvarint(0);
            b.uvarint(0);
        }
        // settings (Go: map order, here sorted by name: one of Go's orders, ADR-026), then
        // the end marker. Each is "important" (flag 1) with its fmt.Sprint text; servers
        // older than revision 54429 take integers only (`Setting.encode`).
        for (k, v) in &self.settings {
            b.string(k);
            if rev <= REV_SETTINGS_AS_STRINGS {
                match v {
                    SettingValue::Int(n) => b.uvarint(*n as u64),
                    SettingValue::Str(_) => {
                        return Err(Error::Go(format!(
                            "query setting {k} has unsupported data type"
                        ))
                        .into());
                    }
                }
            } else {
                b.uvarint(1);
                b.string(&v.text());
            }
        }
        b.string("");
        if rev >= REV_INTERSERVER_SECRET {
            b.string("");
        }
        b.byte(2); // StateComplete
        b.bool(self.compression != Method::None);
        b.string(body);
        if rev >= REV_PARAMETERS {
            b.string("");
        }
        // sendData(proto.NewBlock(), "")
        self.log.debug(
            "sending data block",
            &[
                ("compression", Val::from(self.compression.name())),
                ("columns", Val::from(0i64)),
                ("rows", Val::from(0i64)),
            ],
        );
        b.byte(CLIENT_DATA);
        b.string("");
        let mut block = Buffer::default();
        if rev > 0 {
            block.uvarint(1);
            block.bool(false);
            block.uvarint(2);
            block.i32(-1);
            block.uvarint(0);
        }
        block.uvarint(0); // columns
        block.uvarint(0); // rows
        if self.compression != Method::None {
            b.extend(&crate::compress::frame_lz4(&block.buf));
        } else {
            b.extend(&block.buf);
        }
        if let Err((text, errno)) = self.flush(&b) {
            self.closed = true;
            let (remote, id) = (self.remote.clone(), self.conn_id);
            let wrapped = format!("write: {text}");
            let (msg, what) = if errno == Some(EPIPE) {
                (
                    "connection broken: pipe error",
                    "connection broken (EPIPE) to",
                )
            } else {
                ("connection broken: write error", "write error to")
            };
            self.log.error(
                msg,
                &[
                    ("error", Val::from(&wrapped)),
                    ("block_columns", Val::from(0i64)),
                    ("block_rows", Val::from(0i64)),
                ],
            );
            return Err(ConnError {
                err: Error::Go(format!(
                    "send data: {what} {remote} (conn_id={id}, block_cols=0, block_rows=0): {wrapped}"
                )),
                broken: true,
            });
        }
        Ok(())
    }

    /// `readData` + `Block.Decode`; Data, Totals and Extremes blocks are compressed when
    /// the connection is.
    fn read_block(
        &mut self,
        packet: u8,
        compressible: bool,
    ) -> std::result::Result<Block, ConnError> {
        let (remote, id) = (self.remote.clone(), self.conn_id);
        if let Err(e) = self.reader.str_bytes() {
            self.log.error(
                "read data failed: cannot read block name",
                &[("error", Val::from(e.to_string()))],
            );
            return Err(ConnError {
                err: Error::Go(format!(
                    "read data: failed to read block name from {remote} (conn_id={id}): {e}"
                )),
                broken: self.reader.broken,
            });
        }
        let on = compressible && self.compression != Method::None;
        self.reader.broken = false;
        let r = if on {
            self.reader
                .set_compressed(true)
                .and_then(|_| decode_block(&mut self.reader, self.revision, &self.server.timezone))
                .and_then(|b| self.reader.set_compressed(false).map(|_| b))
        } else {
            decode_block(&mut self.reader, self.revision, &self.server.timezone)
        };
        if on {
            let _ = self.reader.set_compressed(false);
        }
        match r {
            Ok(mut b) => {
                b.packet = packet;
                self.log.debug(
                    "data block received",
                    &[
                        ("compression", Val::from(self.compression.name())),
                        ("columns", Val::from(b.columns.len())),
                        ("rows", Val::from(b.rows)),
                    ],
                );
                Ok(b)
            }
            Err(e) => {
                self.log.error(
                    "read data failed: decode error",
                    &[
                        ("error", Val::from(e.to_string())),
                        ("compression", Val::from(self.compression.name())),
                    ],
                );
                Err(ConnError {
                    err: Error::Go(format!(
                        "read data: failed to decode block from {remote} (conn_id={id}, compression={}): {e}",
                        self.compression.name()
                    )),
                    broken: self.reader.broken,
                })
            }
        }
    }
}

/// The oldest server clickhouse-go v2.51.0 supports without its warning
/// (`resources.MinSupportedVersion`).
const MIN_SUPPORTED: (u64, u64, u64) = (25, 8, 0);

const EPIPE: i32 = 32;

fn version_at_least(s: &ServerInfo, v: (u64, u64, u64)) -> bool {
    (s.major, s.minor, s.patch) >= v
}

/// `proto.Version.String()`.
fn version_text(s: &ServerInfo) -> String {
    format!("{}.{}.{}", s.major, s.minor, s.patch)
}

/// `Block.Decode` (after the block name), in the server's time zone `tz`.
pub(crate) fn decode_block(r: &mut Reader, revision: u64, tz: &str) -> Result<Block> {
    if revision > 0 {
        r.uvarint()?;
        r.bool()?;
        r.uvarint()?;
        r.i32()?;
        r.uvarint()?;
    }
    let num_cols = r.uvarint()?;
    let num_rows = r.uvarint()?;
    if num_rows > 1_000_000_000 {
        return Err(Error::Go(
            "clickhouse [Decode]:  more than 1 billion rows in block - suspiciously big - preventing OOM"
                .into(),
        ));
    }
    let rows = num_rows as usize;
    let mut columns = Vec::new();
    for _ in 0..num_cols {
        let name = r.string()?;
        let ty = r.string()?;
        let ct = ColType::parse(&ty)?;
        if revision >= REV_CUSTOM_SERIALIZATION && r.bool()? {
            return Err(Error::Go(format!(
                "clickhouse [Decode]:  custom serialization for column {name}. not supported by clickhouse-go driver"
            )));
        }
        let data = if rows != 0 {
            let wrap = |e: Error| match e {
                Error::Go(t) => Error::Go(format!("clickhouse [Decode]: {name} {t}")),
                other => other,
            };
            ct.read_prefix(r).map_err(wrap)?;
            ct.decode(r, rows, tz).map_err(wrap)?
        } else {
            Vec::new()
        };
        columns.push((name, ty, data));
    }
    Ok(Block {
        columns,
        rows,
        packet: SERVER_DATA,
    })
}

impl Conn {
    /// The packets `connect.handle` reads and drops (besides data and exceptions).
    fn skip_packet(&mut self, packet: u8) -> std::result::Result<(), ConnError> {
        match packet {
            SERVER_PROGRESS => self.progress().map_err(Into::into),
            SERVER_PROFILE_INFO => {
                let r = &mut self.reader;
                let rows = r.uvarint()?;
                let blocks = r.uvarint()?;
                let bytes = r.uvarint()?;
                r.bool()?;
                r.uvarint()?;
                r.bool()?;
                self.log.debug(
                    "profile info received",
                    &[
                        ("rows", Val::from(rows)),
                        ("blocks", Val::from(blocks)),
                        ("bytes", Val::from(bytes)),
                    ],
                );
                Ok(())
            }
            SERVER_TABLE_COLUMNS => {
                self.reader.str_bytes()?;
                self.reader.str_bytes()?;
                self.log.debug("table columns received", &[]);
                Ok(())
            }
            SERVER_PROFILE_EVENTS => {
                let b = self.read_block(packet, false)?;
                self.log
                    .debug("profile events received", &[("rows", Val::from(b.rows))]);
                self.log.debug("profile events: skipping scan", &[]);
                Ok(())
            }
            SERVER_LOG => {
                let b = self.read_block(packet, false)?;
                self.log
                    .debug("server logs received", &[("rows", Val::from(b.rows))]);
                Ok(())
            }
            p => Err(Error::Go(format!("clickhouse [process]: unexpected packet {p}")).into()),
        }
    }

    /// `db.Query(query, args...)` read to the end the way tbls reads it (`for rows.Next()`,
    /// no `rows.Err()`).
    ///
    /// An error before the first block is the query's error. After it, Go's `rows.Next`
    /// picks at random between the error and the blocks still buffered, and tbls never
    /// looks at `rows.Err()`: every Go outcome is a shorter result without an error. The
    /// port keeps every block read before the error (one of those outcomes, ADR-026).
    pub fn query(&mut self, query: &str, args: &[&str]) -> Result<QueryResult> {
        self.query_conn(query, args).map_err(|e| e.err)
    }

    pub(crate) fn query_conn(
        &mut self,
        query: &str,
        args: &[&str],
    ) -> std::result::Result<QueryResult, ConnError> {
        let body = match crate::bind::bind(query, args) {
            Ok(b) => b,
            Err(e) => {
                self.log.error(
                    "failed to bind query parameters",
                    &[("error", Val::from(e.to_string()))],
                );
                return Err(e.into());
            }
        };
        self.send_query(&body)?;
        let rt = self.read_timeout;
        self.set_deadline(rt);
        let first = match self.first_block() {
            Ok(b) => b,
            Err(e) => {
                self.log.error(
                    "failed to get first block",
                    &[("error", Val::from(e.err.to_string()))],
                );
                return Err(e);
            }
        };
        let header = first
            .columns
            .iter()
            .map(|(n, t, _)| (n.clone(), t.clone()))
            .collect();
        let mut blocks = Vec::new();
        if first.rows != 0 {
            blocks.push(first);
        }
        // process
        self.set_deadline(rt);
        if let Err(e) = self.process(&mut blocks) {
            self.log.error(
                "query processing failed",
                &[("error", Val::from(e.err.to_string()))],
            );
        }
        Ok(QueryResult { header, blocks }.truncate_at_totals())
    }

    /// `firstBlockImpl`.
    fn first_block(&mut self) -> std::result::Result<Block, ConnError> {
        let (remote, id) = (self.remote.clone(), self.conn_id);
        loop {
            let p = self.reader.byte().map_err(|e| ConnError {
                err: Error::Go(format!(
                    "query processing: failed to read first block packet from {remote} (conn_id={id}): {e}"
                )),
                broken: self.reader.broken,
            })?;
            match p {
                SERVER_DATA => return self.read_block(p, true),
                SERVER_END_OF_STREAM => {
                    // io.EOF: database/sql sees a broken connection.
                    self.log.debug("end of stream received", &[]);
                    return Err(ConnError {
                        err: Error::Go("EOF".into()),
                        broken: true,
                    });
                }
                SERVER_EXCEPTION => return Err(self.exception()?.into()),
                // Before the first block, data from totals/extremes is dropped (no handler
                // yet).
                SERVER_TOTALS | SERVER_EXTREMES => {
                    self.read_block(p, true)?;
                }
                p => self.skip_packet(p)?,
            }
        }
    }

    /// `processImpl`: every packet to the end of the stream; blocks with rows are kept.
    fn process(&mut self, blocks: &mut Vec<Block>) -> std::result::Result<(), ConnError> {
        let (remote, id) = (self.remote.clone(), self.conn_id);
        loop {
            let p = self.reader.byte().map_err(|e| ConnError {
                err: Error::Go(format!(
                    "query processing: failed to read packet from {remote} (conn_id={id}): {e}"
                )),
                broken: self.reader.broken,
            })?;
            match p {
                SERVER_END_OF_STREAM => {
                    self.log.debug("end of stream received", &[]);
                    return Ok(());
                }
                SERVER_DATA | SERVER_TOTALS | SERVER_EXTREMES => {
                    let b = self.read_block(p, true)?;
                    if b.rows != 0 {
                        blocks.push(b);
                    }
                }
                SERVER_EXCEPTION => return Err(self.exception()?.into()),
                p => self.skip_packet(p)?,
            }
        }
    }

    /// Run a statement (no arguments) and read its answer to the end, dropping any data
    /// (`conn.exec`; used by the tests to build their databases).
    pub fn exec(&mut self, query: &str) -> Result<()> {
        self.send_query(query).map_err(|e| e.err)?;
        loop {
            match self.reader.byte()? {
                SERVER_END_OF_STREAM => return Ok(()),
                SERVER_EXCEPTION => return Err(read_exception(&mut self.reader)?.1),
                p @ (SERVER_DATA | SERVER_TOTALS | SERVER_EXTREMES) => {
                    self.read_block(p, true).map_err(|e| e.err)?;
                }
                p => self.skip_packet(p).map_err(|e| e.err)?,
            }
        }
    }
}

thread_local! {
    static SAW_GO_BYTES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Go's string of `b` (ADR-018: bytes that are not UTF-8 are escaped and noted).
fn go_value(b: &[u8]) -> String {
    let s = schema_rs::gostr::from_go_bytes(b);
    if let std::borrow::Cow::Owned(_) = s {
        SAW_GO_BYTES.with(|c| c.set(true));
    }
    s.into_owned()
}

/// Whether a scanned value held Go bytes since the last call (and resets the note).
pub(crate) fn take_go_bytes() -> bool {
    SAW_GO_BYTES.with(|c| c.replace(false))
}

/// A row of a [`QueryResult`], scanned the way `database/sql` `convertAssign` does into the
/// destination types tbls uses.
pub(crate) struct Row<'a> {
    pub(crate) block: &'a Block,
    pub(crate) i: usize,
}

impl Row<'_> {
    /// Column `idx`'s value (a scan of `idx` < the width checked by the caller).
    fn val(&self, idx: usize) -> (&str, &GoVal) {
        static NIL: GoVal = GoVal::Nil;
        match self.block.columns.get(idx) {
            Some((name, _, data)) => (name.as_str(), data.get(self.i).unwrap_or(&NIL)),
            None => ("", &NIL),
        }
    }

    fn scan_error(&self, idx: usize, name: &str, e: String) -> Error {
        Error::Go(format!(
            "sql: Scan error on column index {idx}, name {}: {e}",
            gojson::quote::quote_bytes_str(name.as_bytes())
        ))
    }

    /// Scan into a Go `string` (`convertAssign`).
    pub(crate) fn string(&self, idx: usize) -> Result<String> {
        let (name, v) = self.val(idx);
        let r = match v {
            GoVal::Str(b) => Ok(go_value(b)),
            GoVal::Bool(_) | GoVal::Int(..) | GoVal::Uint(..) | GoVal::Float(..) => Ok(v.text()),
            GoVal::Time { secs, nanos, off } => {
                Ok(crate::column::rfc3339_nano(*secs, *nanos, *off))
            }
            GoVal::Nil => Err("converting NULL to string is unsupported".to_string()),
            other => Err(format!(
                "unsupported Scan, storing driver.Value type {} into type *string",
                other.type_name()
            )),
        };
        r.map_err(|e| self.scan_error(idx, name, e))
    }

    /// Scan into a Go `bool` (`driver.Bool.ConvertValue`).
    pub(crate) fn bool(&self, idx: usize) -> Result<bool> {
        let (name, v) = self.val(idx);
        let r = match v {
            GoVal::Bool(b) => Ok(*b),
            GoVal::Str(b) => {
                let s = String::from_utf8_lossy(b);
                match s.as_ref() {
                    "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
                    "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
                    _ => Err(format!(
                        "sql/driver: couldn't convert {} into type bool",
                        gojson::quote::quote_bytes_str(b)
                    )),
                }
            }
            GoVal::Int(n, _) if *n == 0 || *n == 1 => Ok(*n == 1),
            GoVal::Int(n, _) => Err(format!("sql/driver: couldn't convert {n} into type bool")),
            GoVal::Uint(n, _) if *n <= 1 => Ok(*n == 1),
            GoVal::Uint(n, _) => Err(format!("sql/driver: couldn't convert {n} into type bool")),
            other => Err(format!(
                "sql/driver: couldn't convert {} ({}) into type bool",
                other.text(),
                other.type_name()
            )),
        };
        r.map_err(|e| self.scan_error(idx, name, e))
    }

    /// Scan into a Go `uint32` (clickhouse-go's own `ScanRow`, the HTTP hello's revision).
    pub(crate) fn u32(&self, idx: usize) -> Result<u32> {
        let (name, v) = self.val(idx);
        match v {
            GoVal::Uint(n, "uint32") => Ok(*n as u32),
            other => Err(Error::Go(format!(
                "clickhouse [ScanRow]: ({name}) converting {} to *uint32 is unsupported",
                other.type_name()
            ))),
        }
    }

    /// Scan into a Go `[]string`.
    pub(crate) fn strings(&self, idx: usize) -> Result<Vec<String>> {
        let (name, v) = self.val(idx);
        match v {
            GoVal::Strings(items) => Ok(items.iter().map(|b| go_value(b)).collect()),
            other => Err(self.scan_error(
                idx,
                name,
                format!(
                    "unsupported Scan, storing driver.Value type {} into type *[]string",
                    other.type_name()
                ),
            )),
        }
    }

    /// The number of columns.
    pub(crate) fn width(&self) -> usize {
        self.block.columns.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_text() {
        // 01234567-89ab-cdef-0011-223344556677 on the wire
        let wire: [u8; 16] = [
            0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
            0x11, 0x00,
        ];
        assert_eq!(
            crate::column::format_uuid(&wire),
            "01234567-89ab-cdef-0011-223344556677"
        );
    }

    #[test]
    fn exception_text() {
        let mut b = Buffer::default();
        b.i32(81);
        b.string("DB::Exception");
        b.string("DB::Exception: Database nope does not exist. ");
        b.string("stack");
        b.bool(true);
        b.i32(1);
        b.string("x");
        b.string("nested");
        b.string("");
        b.bool(false);
        let mut r = Reader::new(std::io::Cursor::new(b.buf));
        assert_eq!(
            read_exception(&mut r).ok(),
            Some((
                81,
                Error::Go("code: 81, message: Database nope does not exist.".into())
            ))
        );
    }

    #[test]
    fn durations_like_go() {
        assert_eq!(duration_string(0), "0s");
        assert_eq!(duration_string(1), "1ns");
        assert_eq!(duration_string(1_500), "1.5µs");
        assert_eq!(duration_string(2_000_000), "2ms");
        assert_eq!(duration_string(500_000_000), "500ms");
        assert_eq!(duration_string(3_600_000_000_000), "1h0m0s");
        assert_eq!(duration_string(61_500_000_000), "1m1.5s");
        assert_eq!(duration_string(-1_000_000_000), "-1s");
        assert_eq!(duration_round(1_499_999, 1_000_000), 1_000_000);
        assert_eq!(duration_round(1_500_000, 1_000_000), 2_000_000);
        assert_eq!(duration_round(400_000_000, 1_000_000_000), 0);
    }

    #[test]
    fn time_zones_like_go() {
        assert_eq!(load_timezone("UTC").as_deref(), Ok("UTC"));
        assert_eq!(load_timezone("").as_deref(), Ok("UTC"));
        assert_eq!(load_timezone("Asia/Tokyo").as_deref(), Ok("Asia/Tokyo"));
        assert_eq!(
            load_timezone("Fixed/UTC+05:30:15").as_deref(),
            Ok("Fixed/UTC+05:30:15")
        );
        assert_eq!(
            load_timezone("Nowhere/Land"),
            Err("unknown time zone Nowhere/Land".to_string())
        );
    }

    #[test]
    fn scans_like_database_sql() {
        let block = Block {
            columns: vec![
                ("s".into(), "String".into(), vec![GoVal::Str(b"x".to_vec())]),
                ("n".into(), "Nullable(String)".into(), vec![GoVal::Nil]),
                ("u".into(), "UInt8".into(), vec![GoVal::Uint(2, "uint8")]),
                ("b".into(), "Bool".into(), vec![GoVal::Bool(true)]),
                (
                    "a".into(),
                    "Array(Nullable(String))".into(),
                    vec![GoVal::Other {
                        ty: "[]*string".into(),
                        text: "[]".into(),
                    }],
                ),
                (
                    "t".into(),
                    "DateTime".into(),
                    vec![GoVal::Time {
                        secs: 0,
                        nanos: 0,
                        off: 0,
                    }],
                ),
            ],
            rows: 1,
            packet: SERVER_DATA,
        };
        let r = Row {
            block: &block,
            i: 0,
        };
        assert_eq!(r.string(0).ok().as_deref(), Some("x"));
        assert_eq!(
            r.string(1).err(),
            Some(Error::Go(
                "sql: Scan error on column index 1, name \"n\": converting NULL to string is unsupported".into()
            ))
        );
        assert_eq!(r.string(2).ok().as_deref(), Some("2"));
        assert_eq!(
            r.bool(2).err(),
            Some(Error::Go(
                "sql: Scan error on column index 2, name \"u\": sql/driver: couldn't convert 2 into type bool".into()
            ))
        );
        assert_eq!(r.bool(3).ok(), Some(true));
        assert_eq!(r.string(3).ok().as_deref(), Some("true"));
        assert_eq!(
            r.strings(4).err(),
            Some(Error::Go(
                "sql: Scan error on column index 4, name \"a\": unsupported Scan, storing driver.Value type []*string into type *[]string".into()
            ))
        );
        assert_eq!(r.string(5).ok().as_deref(), Some("1970-01-01T00:00:00Z"));
    }
}
