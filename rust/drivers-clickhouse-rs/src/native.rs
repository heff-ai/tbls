//! The parts of clickhouse-go v2.51.0's native TCP protocol client (`conn.go`,
//! `conn_handshake.go`, `conn_ping.go`, `conn_query.go`, `conn_send_query.go`,
//! `conn_process.go`, `lib/proto`) that `database/sql` + tbls use: dial, hello,
//! addendum, ping, and a query whose result blocks are read to the end.
//!
//! Protocol revision 54460 (`DBMS_TCP_PROTOCOL_VERSION` of clickhouse-go), no compression
//! (clickhouse-go's default for the native protocol), no TLS.

use std::io::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use schema_rs::{Error, Result};

use crate::column::{ColData, ColType};
use crate::dsn::Options;
use crate::wire::{Buffer, Reader};

/// `ClientTCPProtocolVersion` (`proto.DBMS_TCP_PROTOCOL_VERSION`).
pub const CLIENT_TCP_PROTOCOL_VERSION: u64 = 54460;
/// clickhouse-go v2.51.0.
pub const CLIENT_VERSION: (u64, u64, u64) = (2, 51, 0);
/// `ClientInfo.String()` for a `database/sql` connection built with go1.27.3 on Linux.
pub const CLIENT_NAME: &str = "clickhouse-go/2.51.0 (database/sql; lv:go/1.27.3; os:linux)";

const REV_CLIENT_INFO: u64 = 54032;
const REV_SERVER_TIMEZONE: u64 = 54058;
const REV_QUOTA_KEY_IN_CLIENT_INFO: u64 = 54060;
const REV_SERVER_DISPLAY_NAME: u64 = 54372;
const REV_VERSION_PATCH: u64 = 54401;
const REV_CLIENT_WRITE_INFO: u64 = 54420;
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

/// `Options.DialTimeout` default.
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
/// `Options.ReadTimeout` default.
const READ_TIMEOUT: Duration = Duration::from_secs(300);

fn unsupported(msg: impl Into<String>) -> Error {
    Error::Unsupported(msg.into())
}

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

/// One decoded data block: (column name, column type, values) and the row count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub(crate) columns: Vec<(String, String, ColData)>,
    pub(crate) rows: usize,
}

/// The result of a query: the header (first block) and every block with rows, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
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

    /// Column `idx` of every row scanned into Go strings (`String` and `UUID` columns).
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
}

/// A clickhouse-go native connection.
#[derive(Debug)]
pub struct Conn {
    stream: TcpStream,
    reader: Reader,
    revision: u64,
    server: ServerInfo,
    local_addr: String,
}

/// Go's text for an errno `connect` reports (`syscall.Errno.Error()`), for the errors a
/// local connection gives.
fn errno_text(e: &std::io::Error) -> Option<&'static str> {
    match e.raw_os_error()? {
        111 => Some("connection refused"),
        101 => Some("network is unreachable"),
        113 => Some("no route to host"),
        _ => None,
    }
}

/// `net.DialTimeout("tcp", addr, 30s)`.
fn dial(addr: &str) -> Result<TcpStream> {
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for a in addr
        .to_socket_addrs()
        .map_err(|e| unsupported(format!("resolving {addr}: {e}")))?
    {
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    let mut first_err = None;
    for a in &addrs {
        match TcpStream::connect_timeout(a, DIAL_TIMEOUT) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    // Go's resolver and dialer pick and report addresses in their own order; only the
    // single-address case is certain.
    match (addrs.as_slice(), first_err) {
        ([a], Some(e)) => match (a, errno_text(&e)) {
            (SocketAddr::V6(v6), _) if v6.scope_id() != 0 => {
                Err(unsupported(format!("dial tcp {a}: {e}")))
            }
            (_, Some(t)) => Err(Error::Go(format!("dial tcp {a}: connect: {t}"))),
            _ => Err(unsupported(format!("dial tcp {a}: {e}"))),
        },
        (_, e) => Err(unsupported(format!("dial tcp {addr}: {e:?}"))),
    }
}

/// `os.Hostname()` on Linux.
fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim_end_matches('\n').to_string())
        .unwrap_or_default()
}

/// `proto.Exception.Decode` + `Error()`: `code: <code>, message: <message>` of the first
/// exception of the chain, its message without the `<name>:` prefix, trimmed.
fn read_exception(r: &mut Reader) -> Result<Error> {
    let mut first: Option<(i32, String)> = None;
    loop {
        let code = r.i32()?;
        let name = r.string()?;
        let message = r.string()?;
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
    let (code, message) = first.ok_or_else(|| unsupported("empty exception"))?;
    Ok(Error::Go(format!("code: {code}, message: {message}")))
}

impl Conn {
    /// `dial` (`conn.go`): connect, hello, addendum. What `stdDriver.Open` does for the
    /// first connection of the pool.
    pub fn open(opt: &Options) -> Result<Conn> {
        let stream = dial(&opt.addr)?;
        stream
            .set_read_timeout(Some(READ_TIMEOUT))
            .map_err(|e| unsupported(format!("set read timeout: {e}")))?;
        let local_addr = stream
            .local_addr()
            .map(|a| a.to_string())
            .map_err(|e| unsupported(format!("local address: {e}")))?;
        let read_half = stream
            .try_clone()
            .map_err(|e| unsupported(format!("clone stream: {e}")))?;
        let mut c = Conn {
            stream,
            reader: Reader::new(read_half),
            revision: CLIENT_TCP_PROTOCOL_VERSION,
            server: ServerInfo::default(),
            local_addr,
        };
        c.handshake(opt)?;
        if c.revision >= REV_ADDENDUM {
            let mut b = Buffer::default();
            b.string(""); // quota key
            c.flush(&b)?;
        }
        Ok(c)
    }

    /// The server's hello.
    pub fn server(&self) -> &ServerInfo {
        &self.server
    }

    /// The negotiated protocol revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn flush(&mut self, b: &Buffer) -> Result<()> {
        self.stream
            .write_all(&b.buf)
            .and_then(|_| self.stream.flush())
            .map_err(|e| unsupported(format!("writing to the server: {e}")))
    }

    fn handshake(&mut self, opt: &Options) -> Result<()> {
        let mut b = Buffer::default();
        b.byte(CLIENT_HELLO);
        b.string(CLIENT_NAME);
        b.uvarint(CLIENT_VERSION.0);
        b.uvarint(CLIENT_VERSION.1);
        b.uvarint(CLIENT_TCP_PROTOCOL_VERSION);
        b.string(&opt.database);
        b.string(&opt.username);
        b.string(&opt.password);
        self.flush(&b)?;
        let packet = self.reader.byte()?;
        match packet {
            SERVER_EXCEPTION => return Err(read_exception(&mut self.reader)?),
            SERVER_HELLO => {
                let r = &mut self.reader;
                let mut s = ServerInfo {
                    name: r.string()?,
                    major: r.uvarint()?,
                    minor: r.uvarint()?,
                    revision: r.uvarint()?,
                    ..Default::default()
                };
                if s.revision >= REV_SERVER_TIMEZONE {
                    // Go loads it with timezone.Load (tzdata is embedded in tbls).
                    s.timezone = r.string()?;
                }
                if s.revision >= REV_SERVER_DISPLAY_NAME {
                    s.display_name = r.string()?;
                }
                if s.revision >= REV_VERSION_PATCH {
                    s.patch = r.uvarint()?;
                } else {
                    s.patch = s.revision;
                }
                self.server = s;
            }
            SERVER_END_OF_STREAM => {
                return Err(unsupported("end of stream in the handshake"));
            }
            p => {
                return Err(Error::Go(format!(
                    "[handshake] unexpected packet [{p}] from server"
                )));
            }
        }
        if self.server.revision < REV_CLIENT_INFO {
            return Err(unsupported("unsupported server revision"));
        }
        if self.revision > self.server.revision {
            self.revision = self.server.revision;
        }
        Ok(())
    }

    /// `connect.ping` (`database/sql` `Ping`).
    ///
    /// An exception here (e.g. `Database x does not exist`, which ClickHouse 24 sends after
    /// the addendum and then closes the connection) is `Unsupported`: in Go it races with
    /// `stdDriver.Ping`'s `healthCheck`, which sees the unread exception and answers
    /// `driver.ErrBadConn`, so tbls prints either the exception or, after database/sql's
    /// retries, `driver: bad connection`.
    pub fn ping(&mut self) -> Result<()> {
        let mut b = Buffer::default();
        b.byte(CLIENT_PING);
        self.flush(&b)?;
        loop {
            match self.reader.byte()? {
                SERVER_EXCEPTION => {
                    let e = read_exception(&mut self.reader)?;
                    return Err(unsupported(format!(
                        "exception answering the ping (Go races it with its health check): {e}"
                    )));
                }
                SERVER_PROGRESS => self.progress()?,
                SERVER_PONG => return Ok(()),
                p => return Err(Error::Go(format!("unexpected packet {p}"))),
            }
        }
    }

    fn progress(&mut self) -> Result<()> {
        let r = &mut self.reader;
        r.uvarint()?; // rows
        r.uvarint()?; // bytes
        r.uvarint()?; // total rows
        if self.revision >= REV_CLIENT_WRITE_INFO {
            r.uvarint()?;
            r.uvarint()?;
        }
        if self.revision >= REV_SERVER_QUERY_TIME_IN_PROGRESS {
            r.uvarint()?; // elapsed ns
        }
        Ok(())
    }

    /// `sendQuery` (`conn_send_query.go`) with no settings, parameters, query id or
    /// external tables, followed by the empty data block.
    fn send_query(&mut self, body: &str) -> Result<()> {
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
        b.string(CLIENT_NAME);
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
        // settings: none, then the end marker
        b.string("");
        if rev >= REV_INTERSERVER_SECRET {
            b.string("");
        }
        b.byte(2); // StateComplete
        b.bool(false); // compression
        b.string(body);
        if rev >= REV_PARAMETERS {
            b.string("");
        }
        // sendData(proto.NewBlock(), "")
        b.byte(CLIENT_DATA);
        b.string("");
        if rev > 0 {
            b.uvarint(1);
            b.bool(false);
            b.uvarint(2);
            b.i32(-1);
            b.uvarint(0);
        }
        b.uvarint(0); // columns
        b.uvarint(0); // rows
        self.flush(&b)
    }

    /// `readData` + `Block.Decode`.
    fn read_block(&mut self) -> Result<Block> {
        let r = &mut self.reader;
        let _name = r.str_bytes()?;
        if self.revision > 0 {
            r.uvarint()?;
            r.bool()?;
            r.uvarint()?;
            r.i32()?;
            r.uvarint()?;
        }
        let num_cols = r.uvarint()?;
        let num_rows = r.uvarint()?;
        if num_rows > 1_000_000_000 || num_cols > 100_000 {
            return Err(unsupported("suspiciously big block"));
        }
        let rows = usize::try_from(num_rows).map_err(|_| unsupported("block too big"))?;
        let mut columns = Vec::new();
        for _ in 0..num_cols {
            let name = r.string()?;
            let ty = r.string()?;
            let ct = ColType::parse(&ty)?;
            if self.revision >= REV_CUSTOM_SERIALIZATION && r.bool()? {
                return Err(unsupported(format!(
                    "custom serialization for column {name}. not supported by clickhouse-go driver"
                )));
            }
            let data = if rows != 0 {
                ct.read_prefix(r)?;
                ct.decode(r, rows)?
            } else {
                ColData::Skipped(0)
            };
            if data.len() != rows {
                return Err(unsupported("column length differs from the block's rows"));
            }
            columns.push((name, ty, data));
        }
        Ok(Block { columns, rows })
    }

    /// The packets `connect.handle` reads and drops (besides data and exceptions).
    fn skip_packet(&mut self, packet: u8) -> Result<()> {
        match packet {
            SERVER_PROGRESS => self.progress(),
            SERVER_PROFILE_INFO => {
                let r = &mut self.reader;
                r.uvarint()?;
                r.uvarint()?;
                r.uvarint()?;
                r.bool()?;
                r.uvarint()?;
                r.bool()?;
                Ok(())
            }
            SERVER_TABLE_COLUMNS => {
                self.reader.str_bytes()?;
                self.reader.str_bytes()?;
                Ok(())
            }
            SERVER_PROFILE_EVENTS | SERVER_LOG => self.read_block().map(|_| ()),
            p => Err(unsupported(format!("unexpected packet {p}"))),
        }
    }

    /// `db.Query(query, args...)` read to the end the way tbls reads it (`for rows.Next()`).
    ///
    /// An exception before the first block is the query's error (`Error::Go`). An exception
    /// after it is `Unsupported`: Go's `rows.Next` then picks at random between the error
    /// and the blocks still buffered, so how many rows tbls sees is not determined.
    pub fn query(&mut self, query: &str, args: &[&str]) -> Result<QueryResult> {
        let body = crate::bind::bind_positional(query, args)?;
        self.send_query(&body)?;
        // firstBlock
        let first = loop {
            let p = self.reader.byte()?;
            match p {
                SERVER_DATA => break self.read_block()?,
                SERVER_END_OF_STREAM => {
                    return Err(unsupported("end of stream before the first block (io.EOF)"));
                }
                SERVER_EXCEPTION => return Err(read_exception(&mut self.reader)?),
                SERVER_TOTALS | SERVER_EXTREMES => {
                    self.read_block()?;
                }
                p => self.skip_packet(p)?,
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
        loop {
            let p = self.reader.byte()?;
            match p {
                SERVER_END_OF_STREAM => break,
                SERVER_DATA => {
                    let b = self.read_block()?;
                    if b.rows != 0 {
                        blocks.push(b);
                    }
                }
                SERVER_TOTALS | SERVER_EXTREMES => {
                    let b = self.read_block()?;
                    if b.rows != 0 {
                        return Err(unsupported("totals or extremes in a result"));
                    }
                }
                SERVER_EXCEPTION => {
                    let e = read_exception(&mut self.reader)?;
                    return Err(unsupported(format!(
                        "server exception after the first block (Go's rows.Next drops a random number of rows): {e}"
                    )));
                }
                p => self.skip_packet(p)?,
            }
        }
        Ok(QueryResult { header, blocks })
    }

    /// Run a statement (no arguments) and read its answer to the end, dropping any data
    /// (`conn.exec`; used by the tests to build their databases).
    pub fn exec(&mut self, query: &str) -> Result<()> {
        self.send_query(query)?;
        loop {
            match self.reader.byte()? {
                SERVER_END_OF_STREAM => return Ok(()),
                SERVER_EXCEPTION => return Err(read_exception(&mut self.reader)?),
                SERVER_DATA | SERVER_TOTALS | SERVER_EXTREMES => {
                    self.read_block()?;
                }
                p => self.skip_packet(p)?,
            }
        }
    }
}

/// A row of a [`QueryResult`], scanned the way `database/sql` `convertAssign` does into the
/// destination types tbls uses.
pub(crate) struct Row<'a> {
    pub(crate) block: &'a Block,
    pub(crate) i: usize,
}

impl Row<'_> {
    fn col(&self, idx: usize) -> Result<&(String, String, ColData)> {
        self.block
            .columns
            .get(idx)
            .ok_or_else(|| unsupported(format!("no column {idx}")))
    }

    /// Scan into a Go `string`.
    pub(crate) fn string(&self, idx: usize) -> Result<String> {
        let (name, ty, data) = self.col(idx)?;
        match data {
            ColData::Strings(v) => {
                let b = v.get(self.i).ok_or_else(|| unsupported("short column"))?;
                String::from_utf8(b.clone())
                    .map_err(|_| unsupported(format!("column {name}: a value is not UTF-8")))
            }
            ColData::Uuid(v) => {
                let b = v.get(self.i).ok_or_else(|| unsupported("short column"))?;
                Ok(format_uuid(b))
            }
            _ => Err(unsupported(format!(
                "scanning {ty} column {name} into a string is not ported"
            ))),
        }
    }

    /// Scan into a Go `bool` (`driver.Bool.ConvertValue`).
    pub(crate) fn bool(&self, idx: usize) -> Result<bool> {
        let (name, ty, data) = self.col(idx)?;
        match data {
            ColData::UInt8(v) | ColData::Bool(v) => {
                match v.get(self.i).ok_or_else(|| unsupported("short column"))? {
                    0 => Ok(false),
                    1 => Ok(true),
                    n => Err(unsupported(format!(
                        "column {name}: {n} is not a bool (sql/driver: couldn't convert)"
                    ))),
                }
            }
            _ => Err(unsupported(format!(
                "scanning {ty} column {name} into a bool is not ported"
            ))),
        }
    }

    /// Scan into a Go `[]string`.
    pub(crate) fn strings(&self, idx: usize) -> Result<Vec<String>> {
        let (name, ty, data) = self.col(idx)?;
        match data {
            ColData::ArrayStrings(v) => {
                let a = v.get(self.i).ok_or_else(|| unsupported("short column"))?;
                a.iter()
                    .map(|b| {
                        String::from_utf8(b.clone()).map_err(|_| {
                            unsupported(format!("column {name}: a value is not UTF-8"))
                        })
                    })
                    .collect()
            }
            _ => Err(unsupported(format!(
                "scanning {ty} column {name} into a []string is not ported"
            ))),
        }
    }

    /// The number of columns.
    pub(crate) fn width(&self) -> usize {
        self.block.columns.len()
    }
}

/// google/uuid `UUID.String()` of a ClickHouse UUID (two little-endian 64-bit halves).
fn format_uuid(b: &[u8; 16]) -> String {
    let mut bytes = [0u8; 16];
    for (i, x) in bytes.iter_mut().enumerate() {
        // high half first, each half little-endian on the wire
        *x = if i < 8 { b[7 - i] } else { b[23 - i] };
    }
    let h: String = bytes.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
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
        assert_eq!(format_uuid(&wire), "01234567-89ab-cdef-0011-223344556677");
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
            Some(Error::Go(
                "code: 81, message: Database nope does not exist.".into()
            ))
        );
    }
}
