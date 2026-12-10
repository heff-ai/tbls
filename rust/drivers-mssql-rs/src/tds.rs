//! A pure-Rust TDS 7.4 client written after go-mssqldb v1.11.2, so the server sees the
//! session tbls' Go build opens: PRELOGIN with go-mssqldb's fields, TLS for the login
//! packet only (`encrypt` not given) or for the whole session (`encrypt=true`), or none
//! (`encrypt=disable`), LOGIN7 with go-mssqldb's flags (`fUseDB | fSetLang`, `fODBC`),
//! `select 1;` for `db.Ping()`, SQL batches for queries without arguments and
//! `sp_executesql` RPCs for queries with arguments, `RESETCONNECTION` on every request after
//! the first (what `database/sql` does when it reuses the pooled connection).
//!
//! Responses are read whole and interpreted the way go-mssqldb's token processor and
//! `Rows` do: errors are collected until a `DONE` / `DONEPROC`, the first result set is
//! returned, `DONEINPROC` errors are not checked.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConnection, StreamOwned};
use schema_rs::{Error, Result};

use crate::dsn::{Config, Encryption};
use crate::tls;

const PACK_SQL_BATCH: u8 = 1;
const PACK_RPC_REQUEST: u8 = 3;
const PACK_REPLY: u8 = 4;
const PACK_LOGIN7: u8 = 16;
const PACK_PRELOGIN: u8 = 18;

const ENCRYPT_OFF: u8 = 0;
const ENCRYPT_ON: u8 = 1;
const ENCRYPT_NOT_SUP: u8 = 2;

const DEFAULT_PACKET_SIZE: usize = 4096;
const DRIVER_VERSION: u32 = (1 << 24) | (11 << 16) | 2; // getDriverVersion("v1.11.2")
const VER_TDS74: u32 = 0x7400_0004;

const DONE_ERROR: u16 = 2;
const DONE_SRV_ERROR: u16 = 0x100;

fn malformed(what: &str) -> Error {
    Error::Unsupported(format!("unexpected TDS stream: {what}"))
}

fn io_err(e: std::io::Error) -> Error {
    Error::Unsupported(format!("I/O error (Go prints a net.OpError): {e}"))
}

/// A value as go-mssqldb hands it to `database/sql`.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    /// `int64` (tinyint, smallint, int, bigint).
    Int(i64),
    /// `bool` (bit).
    Bool(bool),
    /// `string` ((n)char, (n)varchar).
    Str(String),
    /// A type this crate does not decode.
    Other(&'static str),
}

/// A go-mssqldb `Error` (one ERROR token).
#[derive(Debug, Clone, PartialEq)]
pub struct ServerMessage {
    pub number: i32,
    pub message: String,
}

/// Go `mssql.Error.Error()` of the error `doneStruct.getError()` builds from `errs`.
fn go_error(errs: &[ServerMessage], prefix_last: &str) -> String {
    if errs.is_empty() {
        // getError: Error{Message: "Request failed but didn't provide reason"}, All empty.
        return format!("mssql: {prefix_last}Request failed but didn't provide reason (0)");
    }
    // All is copied before the message is prefixed, and Error() prints All.
    errs.iter()
        .map(|e| format!("mssql: {} ({})", e.message, e.number))
        .collect::<Vec<_>>()
        .join("\n")
}

/// One result set as `database/sql` iterates it.
#[derive(Debug, Clone, Default)]
pub struct Rows {
    /// `rows.Columns()`.
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    /// What `rows.Err()` returns after the last row.
    pub err: Option<Error>,
}

enum Transport {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
    /// Go's `crypto/tls` (verifying setups), from `gohttp`.
    GoTls(Box<gohttp::tls::Conn<TdsSock>>),
    Closed,
}

/// go-mssqldb's `passthroughConn` over `tlsHandshakeConn`: during the handshake TLS
/// records travel in PRELOGIN packets (a write starts a packet, the next read sends it);
/// afterwards (`raw`) they go straight over TCP.
pub(crate) struct TdsSock {
    tcp: Option<TcpStream>,
    packet_size: usize,
    raw: bool,
    pending: Option<Vec<u8>>,
    inbuf: Vec<u8>,
    inpos: usize,
}

impl TdsSock {
    fn tcp(&mut self) -> std::io::Result<&mut TcpStream> {
        self.tcp
            .as_mut()
            .ok_or_else(|| std::io::Error::other("connection closed"))
    }

    /// `tlsHandshakeConn.FinishPacket`: send the pending PRELOGIN packet(s).
    fn finish_packet(&mut self) -> std::io::Result<()> {
        let Some(data) = self.pending.take() else {
            return Ok(());
        };
        let max = self.packet_size.saturating_sub(8).max(1);
        let mut chunks: Vec<&[u8]> = data.chunks(max).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let n = chunks.len();
        let mut out = Vec::new();
        for (i, chunk) in chunks.into_iter().enumerate() {
            out.push(PACK_PRELOGIN);
            out.push(u8::from(i + 1 == n));
            out.extend_from_slice(&((chunk.len() + 8) as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0]);
            out.push((i + 1) as u8);
            out.push(0);
            out.extend_from_slice(chunk);
        }
        let tcp = self.tcp()?;
        tcp.write_all(&out)?;
        tcp.flush()
    }
}

impl Read for TdsSock {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.raw {
            return self.tcp()?.read(buf);
        }
        self.finish_packet()?;
        if self.inpos >= self.inbuf.len() {
            let packet_size = self.packet_size;
            let tcp = self.tcp()?;
            let mut h = [0u8; 8];
            // A clean EOF before the header: `cannot read handshake packet: EOF`, which
            // crypto/tls passes through.
            let first = loop {
                match tcp.read(&mut h) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    r => break r?,
                }
            };
            if first == 0 {
                return Err(std::io::Error::other(gohttp::tls::GoIoError(
                    gohttp::Error::Go("cannot read handshake packet: EOF".into()),
                )));
            }
            tcp.read_exact(&mut h[first..])?;
            let size = usize::from(u16::from_be_bytes([h[2], h[3]]));
            if !(8..=packet_size).contains(&size) || (h[0] != PACK_PRELOGIN && h[0] != PACK_REPLY) {
                return Err(std::io::Error::other("unexpected TLS handshake packet"));
            }
            let mut body = vec![0u8; size - 8];
            tcp.read_exact(&mut body)?;
            self.inbuf = body;
            self.inpos = 0;
        }
        let rest = &self.inbuf[self.inpos..];
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        self.inpos += n;
        Ok(n)
    }
}

impl Write for TdsSock {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.raw {
            return self.tcp()?.write(buf);
        }
        self.pending
            .get_or_insert_with(Vec::new)
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if self.raw {
            return self.tcp()?.flush();
        }
        Ok(())
    }
}

impl gohttp::tls::Socket for TdsSock {
    fn set_read_timeout(&self, t: Option<std::time::Duration>) -> std::io::Result<()> {
        match &self.tcp {
            Some(s) => s.set_read_timeout(t),
            None => Ok(()),
        }
    }
    fn set_write_timeout(&self, t: Option<std::time::Duration>) -> std::io::Result<()> {
        match &self.tcp {
            Some(s) => s.set_write_timeout(t),
            None => Ok(()),
        }
    }
}

impl Transport {
    fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        match self {
            Transport::Plain(s) => s.write_all(b).and_then(|_| s.flush()),
            Transport::Tls(s) => s.write_all(b).and_then(|_| s.flush()),
            Transport::GoTls(s) => s.write_all(b).and_then(|_| s.flush()),
            Transport::Closed => Err(std::io::Error::other("connection closed")),
        }
    }

    fn read_exact(&mut self, b: &mut [u8]) -> std::io::Result<()> {
        match self {
            Transport::Plain(s) => s.read_exact(b),
            Transport::Tls(s) => s.read_exact(b),
            Transport::GoTls(s) => s.read_exact(b),
            Transport::Closed => Err(std::io::Error::other("connection closed")),
        }
    }
}

/// The TLS a connection negotiated in PRELOGIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Negotiated {
    /// No TLS (`encrypt=disable`, or a server without encryption).
    None,
    /// TLS for the LOGIN7 packet only (go-mssqldb's default, `ENCRYPT_OFF`).
    LoginOnly,
    /// TLS for the whole session (`encrypt=true`, or a server that requires it).
    Full,
}

/// A failed packet read: go-mssqldb's own packet-size errors (whose wrapping depends on
/// where the read happens), or anything else.
enum ReadError {
    Packet(&'static str),
    Other(Error),
}

impl ReadError {
    /// Reads whose Go error text this crate does not reproduce (`net.OpError` wrapping,
    /// `StreamError`).
    fn unsupported(self) -> Error {
        match self {
            ReadError::Packet(m) => Error::Unsupported(format!("packet read: {m}")),
            ReadError::Other(e) => e,
        }
    }
}

/// A TDS connection.
pub struct Conn {
    transport: Transport,
    packet_size: usize,
    /// After the login packet, TLS is turned off (`encrypt` negotiated `ENCRYPT_OFF`).
    downgrade_after_first: bool,
    /// database/sql's `ResetSession` on the next request.
    reset_session: bool,
    negotiated: Negotiated,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("packet_size", &self.packet_size)
            .finish_non_exhaustive()
    }
}

fn ucs2(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// go-mssqldb `ucs22str` (invalid surrogates become U+FFFD, as `utf16.Decode` does).
fn ucs22str(b: &[u8]) -> Result<String> {
    if !b.len().is_multiple_of(2) {
        return Err(malformed("odd UCS-2 length"));
    }
    let units = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    Ok(char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect())
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let state = RandomState::new();
    let mut i: u64 = 0;
    while out.len() < n {
        let mut h = state.build_hasher();
        h.write_u64(i);
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        out.extend_from_slice(&h.finish().to_le_bytes());
        i += 1;
    }
    out.truncate(n);
    out
}

/// A byte cursor over a whole TDS message.
struct Cursor<'a> {
    b: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(malformed("truncated message"));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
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
    fn b_varchar(&mut self) -> Result<String> {
        let n = usize::from(self.u8()?);
        ucs22str(self.take(n * 2)?)
    }
    fn us_varchar(&mut self) -> Result<String> {
        let n = usize::from(self.u16()?);
        ucs22str(self.take(n * 2)?)
    }
}

/// TYPE_INFO of a column.
#[derive(Debug, Clone, Copy)]
enum TypeInfo {
    /// Fixed-length types.
    Fixed { id: u8, size: usize },
    /// BYTELEN types (INTN, BITN, GUID, DECIMALN, DATEN, TIMEN, ...).
    ByteLen { id: u8 },
    /// USHORTLEN types ((N)(VAR)CHAR, (VAR)BINARY); `plp` for `(max)`.
    UShortLen { id: u8, plp: bool },
    /// XML and UDT (always PLP).
    Plp,
}

#[derive(Debug, Clone)]
struct Column {
    name: String,
    ti: TypeInfo,
}

fn read_type_info(c: &mut Cursor<'_>) -> Result<TypeInfo> {
    let id = c.u8()?;
    Ok(match id {
        0x1F => TypeInfo::Fixed { id, size: 0 },
        0x30 | 0x32 => TypeInfo::Fixed { id, size: 1 },
        0x34 => TypeInfo::Fixed { id, size: 2 },
        0x38 | 0x3A | 0x3B | 0x7A => TypeInfo::Fixed { id, size: 4 },
        0x3C | 0x3D | 0x3E | 0x7F => TypeInfo::Fixed { id, size: 8 },
        0x24 | 0x26 | 0x68 | 0x6D | 0x6E | 0x6F => {
            c.u8()?; // size
            TypeInfo::ByteLen { id }
        }
        0x6A | 0x6C | 0x37 | 0x3F => {
            c.u8()?; // size
            c.u8()?; // precision
            c.u8()?; // scale
            TypeInfo::ByteLen { id }
        }
        0x28 => TypeInfo::ByteLen { id },
        0x29..=0x2B => {
            c.u8()?; // scale
            TypeInfo::ByteLen { id }
        }
        0xA5 | 0xAD => {
            let size = c.u16()?;
            TypeInfo::UShortLen {
                id,
                plp: size == 0xFFFF,
            }
        }
        0xA7 | 0xAF | 0xE7 | 0xEF => {
            let size = c.u16()?;
            c.take(5)?; // collation
            TypeInfo::UShortLen {
                id,
                plp: size == 0xFFFF,
            }
        }
        0xF1 => {
            if c.u8()? != 0 {
                c.b_varchar()?; // dbname
                c.b_varchar()?; // owning schema
                c.us_varchar()?; // xml schema collection
            }
            TypeInfo::Plp
        }
        0xF0 => {
            c.u16()?; // max length
            c.b_varchar()?; // db
            c.b_varchar()?; // schema
            c.b_varchar()?; // type
            c.us_varchar()?; // assembly qualified name
            TypeInfo::Plp
        }
        other => {
            return Err(Error::Unsupported(format!(
                "TDS column type 0x{other:02x} (text, ntext, image, sql_variant, ...)"
            )));
        }
    })
}

fn read_plp(c: &mut Cursor<'_>) -> Result<Option<Vec<u8>>> {
    let total = c.u64()?;
    if total == u64::MAX {
        return Ok(None);
    }
    let mut out = Vec::new();
    loop {
        let n = c.u32()? as usize;
        if n == 0 {
            break;
        }
        out.extend_from_slice(c.take(n)?);
    }
    Ok(Some(out))
}

fn char_value(id: u8, b: &[u8]) -> Result<Value> {
    match id {
        0xE7 | 0xEF => Ok(Value::Str(ucs22str(b)?)),
        0xA7 | 0xAF => {
            if b.is_ascii() {
                Ok(Value::Str(String::from_utf8_lossy(b).into_owned()))
            } else {
                Err(Error::Unsupported(
                    "non-ASCII varchar (go-mssqldb decodes it with the collation's code page)"
                        .into(),
                ))
            }
        }
        _ => Ok(Value::Other("binary")),
    }
}

fn read_value(c: &mut Cursor<'_>, ti: TypeInfo) -> Result<Value> {
    match ti {
        TypeInfo::Fixed { id, size } => {
            let b = c.take(size)?;
            Ok(match id {
                0x1F => Value::Null,
                0x30 => Value::Int(i64::from(b[0])),
                0x32 => Value::Bool(b[0] != 0),
                0x34 => Value::Int(i64::from(i16::from_le_bytes([b[0], b[1]]))),
                0x38 => Value::Int(i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))),
                0x7F => {
                    let mut a = [0u8; 8];
                    a.copy_from_slice(b);
                    Value::Int(i64::from_le_bytes(a))
                }
                _ => Value::Other("fixed-length"),
            })
        }
        TypeInfo::ByteLen { id } => {
            let n = usize::from(c.u8()?);
            let b = c.take(n)?;
            if n == 0 {
                return Ok(Value::Null);
            }
            Ok(match (id, n) {
                (0x26, 1) => Value::Int(i64::from(b[0])),
                (0x26, 2) => Value::Int(i64::from(i16::from_le_bytes([b[0], b[1]]))),
                (0x26, 4) => Value::Int(i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))),
                (0x26, 8) => {
                    let mut a = [0u8; 8];
                    a.copy_from_slice(b);
                    Value::Int(i64::from_le_bytes(a))
                }
                (0x26, _) => return Err(malformed("INTN size")),
                (0x68, 1) => Value::Bool(b[0] != 0),
                (0x68, _) => return Err(malformed("BITN size")),
                _ => Value::Other("byte-length"),
            })
        }
        TypeInfo::UShortLen { id, plp: false } => {
            let n = c.u16()?;
            if n == 0xFFFF {
                return Ok(Value::Null);
            }
            let b = c.take(usize::from(n))?;
            char_value(id, b)
        }
        TypeInfo::UShortLen { id, plp: true } => match read_plp(c)? {
            None => Ok(Value::Null),
            Some(b) => char_value(id, &b),
        },
        TypeInfo::Plp => match read_plp(c)? {
            None => Ok(Value::Null),
            Some(_) => Ok(Value::Other("xml/udt")),
        },
    }
}

fn read_colmetadata(c: &mut Cursor<'_>) -> Result<Vec<Column>> {
    let count = c.u16()?;
    if count == 0xFFFF {
        return Ok(Vec::new());
    }
    let mut cols = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        c.u32()?; // user type
        let flags = c.u16()?;
        if flags & 0x0800 != 0 {
            return Err(Error::Unsupported("encrypted column".into()));
        }
        let ti = read_type_info(c)?;
        let name = c.b_varchar()?;
        cols.push(Column { name, ti });
    }
    Ok(cols)
}

/// A token of a response, as go-mssqldb's reader goroutine sends it.
#[derive(Debug)]
enum Token {
    Columns(Vec<String>),
    Row(Vec<Value>),
    /// DONE / DONEPROC: `doneStruct` with the errors collected so far.
    Done {
        status: u16,
        errors: Vec<ServerMessage>,
    },
    /// A DONE with `doneSrvError`: go-mssqldb sends `ServerError` and stops.
    ServerError,
    LoginAck,
}

/// Parse one response message (go-mssqldb `processSingleResponse`).
fn parse_response(msg: &[u8], packet_size: &mut usize) -> Result<Vec<Token>> {
    let mut c = Cursor { b: msg };
    let mut toks = Vec::new();
    let mut columns: Vec<Column> = Vec::new();
    let mut errs: Vec<ServerMessage> = Vec::new();
    while !c.b.is_empty() {
        let token = c.u8()?;
        match token {
            0x79 => {
                c.u32()?; // RETURNSTATUS
            }
            0xAD => {
                let n = c.u16()?;
                c.take(usize::from(n))?;
                toks.push(Token::LoginAck);
            }
            0xAE => loop {
                // FEATUREEXTACK
                let id = c.u8()?;
                if id == 0xFF {
                    break;
                }
                let n = c.u32()? as usize;
                c.take(n)?;
            },
            0xA4 | 0xA5 | 0xA9 => {
                // TABNAME, COLINFO, ORDER
                let n = c.u16()?;
                c.take(usize::from(n))?;
            }
            0xFF => {
                // DONEINPROC: not checked for errors.
                let status = c.u16()?;
                c.u16()?;
                c.u64()?;
                if status & 1 == 0 {
                    return Ok(toks);
                }
            }
            0xFD | 0xFE => {
                let status = c.u16()?;
                c.u16()?; // cur cmd
                c.u64()?; // row count
                if status & DONE_SRV_ERROR != 0 {
                    toks.push(Token::ServerError);
                    return Ok(toks);
                }
                toks.push(Token::Done {
                    status,
                    errors: errs.clone(),
                });
                if status & 1 == 0 {
                    return Ok(toks);
                }
            }
            0x81 => {
                columns = read_colmetadata(&mut c)?;
                toks.push(Token::Columns(
                    columns.iter().map(|c| c.name.clone()).collect(),
                ));
            }
            0xD1 => {
                let mut row = Vec::with_capacity(columns.len());
                for col in &columns {
                    row.push(read_value(&mut c, col.ti)?);
                }
                toks.push(Token::Row(row));
            }
            0xD2 => {
                let bitmap = c.take(columns.len().div_ceil(8))?.to_vec();
                let mut row = Vec::with_capacity(columns.len());
                for (i, col) in columns.iter().enumerate() {
                    if bitmap[i / 8] & (1 << (i % 8)) != 0 {
                        row.push(Value::Null);
                    } else {
                        row.push(read_value(&mut c, col.ti)?);
                    }
                }
                toks.push(Token::Row(row));
            }
            0xE3 => {
                let n = usize::from(c.u16()?);
                let data = c.take(n)?;
                let mut e = Cursor { b: data };
                match e.u8()? {
                    4 => {
                        let new = e.b_varchar()?;
                        match new.parse::<usize>() {
                            Ok(v) => *packet_size = v,
                            Err(_) => return Err(malformed("packet size envchange")),
                        }
                    }
                    20 => {
                        return Err(Error::Unsupported(
                            "routing ENVCHANGE (redirected connection)".into(),
                        ));
                    }
                    _ => {}
                }
            }
            0xAA | 0xAB => {
                c.u16()?; // length
                let number = c.u32()? as i32;
                c.u8()?; // state
                c.u8()?; // class
                let message = c.us_varchar()?;
                c.b_varchar()?; // server
                c.b_varchar()?; // proc
                c.u32()?; // line
                if token == 0xAA {
                    errs.push(ServerMessage { number, message });
                }
            }
            0xAC => return Err(Error::Unsupported("RETURNVALUE token".into())),
            0xED | 0xEE => return Err(Error::Unsupported("SSPI / FEDAUTHINFO token".into())),
            other => {
                return Err(malformed(&format!("unknown token 0x{other:02x}")));
            }
        }
    }
    Ok(toks)
}

/// The result of go-mssqldb `processQueryResponse` + `Rows.Next` on one response.
fn query_result(toks: Vec<Token>) -> Result<Rows> {
    let mut it = toks.into_iter();
    let mut columns = None;
    for t in it.by_ref() {
        match t {
            Token::Columns(c) => {
                columns = Some(c);
                break;
            }
            Token::Done { status, errors } => {
                if status & DONE_ERROR != 0 || !errors.is_empty() {
                    return Err(Error::Go(go_error(&errors, "")));
                }
            }
            Token::ServerError => {
                return Err(Error::Go("SQL Server had internal error".into()));
            }
            Token::Row(_) | Token::LoginAck => {}
        }
    }
    let mut rows = Rows {
        columns: columns.unwrap_or_default(),
        ..Default::default()
    };
    for t in it {
        match t {
            Token::Row(r) => rows.rows.push(r),
            Token::Columns(_) => break,
            Token::Done { status, errors } => {
                if status & DONE_ERROR != 0 || !errors.is_empty() {
                    rows.err = Some(Error::Go(go_error(&errors, "")));
                    break;
                }
            }
            Token::ServerError => {
                rows.err = Some(Error::Go("SQL Server had internal error".into()));
                break;
            }
            Token::LoginAck => {}
        }
    }
    Ok(rows)
}

/// go-mssqldb `tcpDialer.DialSqlConnection` with the `dial timeout` context: the host as
/// an IP (`net.ParseIP`) or `net.LookupIP` (its `DNSError` returned as is), then each
/// address with `net.Dialer.DialContext` (in turn, or all at once with
/// `multiSubnetFailover` and several addresses); failure is `wrapConnErr`. Resolver,
/// dialer and error texts come from gonet.
fn dial(cfg: &Config) -> Result<TcpStream> {
    let port = if cfg.port == 0 { 1433 } else { cfg.port };
    let timeout = if cfg.dial_timeout.is_zero() {
        Duration::from_secs(15)
    } else {
        cfg.dial_timeout
    };
    let deadline = std::time::Instant::now() + timeout;
    let gonet_err = |e: gonet::Error| match e {
        gonet::Error::Go(t) => Error::Go(t),
        gonet::Error::Unsupported(t) => Error::Unsupported(t),
    };
    let ips = match gonet::ip::parse_addr(&cfg.host) {
        Some((ip, zone)) if zone.is_empty() => vec![ip],
        _ => gonet::Dialer::default()
            .lookup_ip(&cfg.host)
            .map_err(gonet_err)?,
    };
    let dialer = || gonet::Dialer {
        timeout: Some(deadline.saturating_duration_since(std::time::Instant::now())),
        ..gonet::Dialer::default()
    };
    let addr = |ip: &gonet::ip::Ip| gonet::ip::join_host_port(&ip.go_string(), &port.to_string());
    let wrap = |t: &str| {
        Error::Go(format!(
            "unable to open tcp connection with host '{}:{port}': {t}",
            cfg.host
        ))
    };
    if ips.len() <= 1 || !cfg.multi_subnet_failover {
        // (No address: Go's parallel branch runs no dial and wraps the nil error too.)
        let mut last = None;
        for ip in &ips {
            match dialer().dial("tcp", &addr(ip)) {
                Ok(s) => return Ok(s),
                Err(gonet::Error::Go(t)) => last = Some(t),
                Err(gonet::Error::Unsupported(t)) => return Err(Error::Unsupported(t)),
            }
        }
        // `%w` of a nil error when there was no address.
        return Err(wrap(last.as_deref().unwrap_or("%!w(<nil>)")));
    }
    // Parallel dials: the first connection wins; Go reports the error that arrives last,
    // so only an outcome every order agrees on is reproduced.
    let (tx, rx) = std::sync::mpsc::channel();
    for ip in &ips {
        let (tx, d, a) = (tx.clone(), dialer(), addr(ip));
        std::thread::spawn(move || {
            let _ = tx.send(d.dial("tcp", &a));
        });
    }
    drop(tx);
    let mut errs = Vec::new();
    for r in rx {
        match r {
            Ok(s) => return Ok(s),
            Err(e) => errs.push(e),
        }
    }
    match errs.first() {
        Some(gonet::Error::Go(t)) if errs.iter().all(|e| e == &gonet::Error::Go(t.clone())) => {
            Err(wrap(t))
        }
        _ => Err(Error::Unsupported(
            "parallel dials (multiSubnetFailover) failed differently: Go reports the last".into(),
        )),
    }
}

impl Conn {
    /// Dial, PRELOGIN, TLS, LOGIN7 (go-mssqldb `connect`), then `select 1;` (`db.Ping()`).
    pub fn connect(cfg: &Config) -> Result<Conn> {
        let stream = dial(cfg)?;
        let _ = stream.set_nodelay(true);
        if !cfg.conn_timeout.is_zero() {
            stream
                .set_read_timeout(Some(cfg.conn_timeout))
                .map_err(io_err)?;
            stream
                .set_write_timeout(Some(cfg.conn_timeout))
                .map_err(io_err)?;
        }
        let packet_size = if cfg.packet_size == 0 {
            DEFAULT_PACKET_SIZE
        } else {
            usize::from(cfg.packet_size)
        };
        let mut conn = Conn {
            transport: Transport::Plain(stream),
            packet_size,
            downgrade_after_first: false,
            reset_session: false,
            negotiated: Negotiated::None,
        };

        // PRELOGIN
        let encrypt = match cfg.encryption {
            Encryption::Disabled => ENCRYPT_NOT_SUP,
            Encryption::Required => ENCRYPT_ON,
            Encryption::Off => ENCRYPT_OFF,
        };
        let v = DRIVER_VERSION;
        let mut instance = cfg.instance.as_bytes().to_vec();
        instance.push(0);
        let mut fields: Vec<(u8, Vec<u8>)> = vec![
            (
                0,
                vec![
                    v as u8,
                    (v >> 8) as u8,
                    (v >> 16) as u8,
                    (v >> 24) as u8,
                    0,
                    0,
                ],
            ),
            (1, vec![encrypt]),
            (2, instance),
            (3, vec![0, 0, 0, 0]),
            (4, vec![0]),
        ];
        if !cfg.no_trace_id {
            let mut trace = random_bytes(32);
            trace.extend_from_slice(&[0, 0, 0, 0]);
            fields.push((5, trace));
        }
        let mut body = Vec::new();
        let mut offset = (5 * fields.len() + 1) as u16;
        for (k, v) in &fields {
            body.push(*k);
            body.extend_from_slice(&offset.to_be_bytes());
            body.extend_from_slice(&(v.len() as u16).to_be_bytes());
            offset += v.len() as u16;
        }
        body.push(0xFF);
        for (_, v) in &fields {
            body.extend_from_slice(v);
        }
        conn.send_message(PACK_PRELOGIN, &body)?;
        let (ptype, resp) = conn.read_message().map_err(|e| match e {
            ReadError::Packet(m) => Error::Go(m.to_string()),
            ReadError::Other(e) => e,
        })?;
        if ptype != PACK_REPLY {
            return Err(malformed("PRELOGIN response type"));
        }
        let server_encrypt = prelogin_encryption(&resp)?;
        if cfg.encryption == Encryption::Required
            && (server_encrypt == ENCRYPT_NOT_SUP || server_encrypt == ENCRYPT_OFF)
        {
            return Err(Error::Go("server does not support encryption".into()));
        }
        if server_encrypt != ENCRYPT_NOT_SUP {
            if cfg.encryption == Encryption::Disabled {
                return Err(Error::Unsupported(
                    "a server requiring TLS with encrypt=disable".into(),
                ));
            }
            if cfg.trust_server_certificate {
                conn.tls_handshake(&cfg.host, cfg.tls13_only)?;
            } else {
                conn.go_tls_handshake(cfg)?;
            }
            if server_encrypt == ENCRYPT_OFF {
                conn.downgrade_after_first = true;
                conn.negotiated = Negotiated::LoginOnly;
            } else {
                conn.negotiated = Negotiated::Full;
            }
        }

        // LOGIN7
        let login = login_packet(cfg, packet_size)?;
        conn.send_message(PACK_LOGIN7, &login)?;
        let mut logged_in = false;
        while !logged_in {
            let (_, msg) = conn.read_message().map_err(ReadError::unsupported)?;
            let toks = parse_response(&msg, &mut conn.packet_size)?;
            if toks.is_empty() {
                return Err(Error::Unsupported("login response without LOGINACK".into()));
            }
            for t in toks {
                match t {
                    Token::LoginAck => logged_in = true,
                    Token::Done { status, errors } => {
                        if status & DONE_ERROR != 0 || !errors.is_empty() {
                            return Err(Error::Go(go_error(&errors, "login error: ")));
                        }
                    }
                    // nextToken turns the ServerError token into the returned error.
                    Token::ServerError => {
                        return Err(Error::Go("SQL Server had internal error".into()));
                    }
                    Token::Columns(_) | Token::Row(_) => {}
                }
            }
        }

        // db.Ping(): `select 1;` through Exec.
        conn.exec("select 1;")?;
        Ok(conn)
    }

    /// The handshake of a verifying setup (`SetupTLS(certificate, "", false, host, tlsmin)`)
    /// with Go's `crypto/tls`: errors are `TLS Handshake failed: <crypto/tls error>`.
    fn go_tls_handshake(&mut self, cfg: &Config) -> Result<()> {
        if self.packet_size < DEFAULT_PACKET_SIZE {
            return Err(Error::Unsupported(
                "TLS handshake with a packet size below 4096 (go-mssqldb fails nondeterministically)"
                    .into(),
            ));
        }
        let mut t = gohttp::tls::Config {
            server_name: cfg.host.clone(),
            min_version: if cfg.tls13_only {
                gohttp::tls::VERSION_TLS13
            } else {
                0
            },
            ..gohttp::tls::Config::default()
        };
        if let Some(pem) = &cfg.certificate_pem {
            let mut pool = gohttp::x509::CertPool::new();
            pool.append_certs_from_pem(pem);
            t.root_cas = Some(pool);
        }
        let tcp = match std::mem::replace(&mut self.transport, Transport::Closed) {
            Transport::Plain(s) => s,
            _ => return Err(malformed("TLS over TLS")),
        };
        let sock = TdsSock {
            tcp: Some(tcp),
            packet_size: self.packet_size,
            raw: false,
            pending: None,
            inbuf: Vec::new(),
            inpos: 0,
        };
        let mut c = gohttp::tls::client(sock, &t).map_err(|e| match e {
            gohttp::Error::Go(m) => Error::Go(format!("TLS Handshake failed: {m}")),
            gohttp::Error::Unsupported(r) => Error::Unsupported(format!("TLS handshake: {r}")),
        })?;
        // The client's last flight (go-mssqldb's FinishPacket after Handshake).
        c.get_mut().finish_packet().map_err(io_err)?;
        c.get_mut().raw = true;
        self.transport = Transport::GoTls(Box::new(c));
        Ok(())
    }

    fn tls_handshake(&mut self, host: &str, tls13_only: bool) -> Result<()> {
        if self.packet_size < DEFAULT_PACKET_SIZE {
            // The server's handshake packets are up to 4096 bytes: go-mssqldb then fails
            // with "invalid packet size, it is longer than buffer size", or, when its
            // ClientHello is split over several small packets, with "EOF", depending on
            // how the server receives them.
            return Err(Error::Unsupported(
                "TLS handshake with a packet size below 4096 (go-mssqldb fails nondeterministically)"
                    .into(),
            ));
        }
        let config = tls::skip_verify_config(tls13_only)?;
        let name = tls::server_name(host)?;
        let mut tls = ClientConnection::new(Arc::clone(&config), name)
            .map_err(|e| Error::Unsupported(format!("TLS: {e}")))?;
        let tls_err = |e: &dyn std::fmt::Display| {
            Error::Unsupported(format!(
                "TLS handshake (Go prints its own crypto/tls error): {e}"
            ))
        };
        while tls.is_handshaking() {
            if tls.wants_write() {
                let mut out = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut out).map_err(|e| tls_err(&e))?;
                }
                self.send_message(PACK_PRELOGIN, &out)?;
                continue;
            }
            let (ptype, msg) = self.read_message().map_err(|e| match e {
                ReadError::Packet(m) => Error::Go(format!(
                    "TLS Handshake failed: cannot read handshake packet: {m}"
                )),
                ReadError::Other(e) => e,
            })?;
            if ptype != PACK_PRELOGIN && ptype != PACK_REPLY {
                return Err(malformed("TLS handshake packet type"));
            }
            let mut rd = &msg[..];
            while !rd.is_empty() {
                tls.read_tls(&mut rd).map_err(|e| tls_err(&e))?;
                tls.process_new_packets().map_err(|e| tls_err(&e))?;
            }
        }
        // The client's last flight (go-mssqldb's FinishPacket after Handshake).
        if tls.wants_write() {
            let mut out = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut out).map_err(|e| tls_err(&e))?;
            }
            self.send_message(PACK_PRELOGIN, &out)?;
        }
        let sock = match std::mem::replace(&mut self.transport, Transport::Closed) {
            Transport::Plain(s) => s,
            _ => return Err(malformed("TLS over TLS")),
        };
        self.transport = Transport::Tls(Box::new(StreamOwned::new(tls, sock)));
        Ok(())
    }

    /// Write one message as TDS packets of `packet_size` (go-mssqldb `tdsBuffer`).
    fn send_message(&mut self, ptype: u8, payload: &[u8]) -> Result<()> {
        let status = if self.reset_session && (ptype == PACK_SQL_BATCH || ptype == PACK_RPC_REQUEST)
        {
            0x08
        } else {
            0
        };
        let max = self.packet_size.saturating_sub(8).max(1);
        let mut chunks: Vec<&[u8]> = payload.chunks(max).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let n = chunks.len();
        for (i, chunk) in chunks.into_iter().enumerate() {
            let last = i + 1 == n;
            let mut pkt = Vec::with_capacity(chunk.len() + 8);
            pkt.push(ptype);
            pkt.push(if last { status | 1 } else { status });
            pkt.extend_from_slice(&((chunk.len() + 8) as u16).to_be_bytes());
            pkt.extend_from_slice(&[0, 0]);
            pkt.push((i + 1) as u8);
            pkt.push(0);
            pkt.extend_from_slice(chunk);
            self.transport.write_all(&pkt).map_err(io_err)?;
            if self.downgrade_after_first {
                self.downgrade_after_first = false;
                match std::mem::replace(&mut self.transport, Transport::Closed) {
                    Transport::Tls(s) => {
                        let (_, sock) = s.into_parts();
                        self.transport = Transport::Plain(sock);
                    }
                    Transport::GoTls(mut s) => {
                        if let Some(sock) = s.get_mut().tcp.take() {
                            self.transport = Transport::Plain(sock);
                        }
                    }
                    other => self.transport = other,
                }
            }
        }
        Ok(())
    }

    /// Read one message (packets until a non-zero status, as go-mssqldb does). Packets
    /// larger than the packet size fail like go-mssqldb's fixed-size read buffer.
    fn read_message(&mut self) -> std::result::Result<(u8, Vec<u8>), ReadError> {
        let mut out = Vec::new();
        let mut ptype = None;
        loop {
            let mut h = [0u8; 8];
            self.transport
                .read_exact(&mut h)
                .map_err(|e| ReadError::Other(io_err(e)))?;
            let size = usize::from(u16::from_be_bytes([h[2], h[3]]));
            if size > self.packet_size {
                return Err(ReadError::Packet(
                    "invalid packet size, it is longer than buffer size",
                ));
            }
            if size < 8 {
                return Err(ReadError::Packet(
                    "invalid packet size, it is shorter than header size",
                ));
            }
            let mut body = vec![0u8; size - 8];
            self.transport
                .read_exact(&mut body)
                .map_err(|e| ReadError::Other(io_err(e)))?;
            ptype.get_or_insert(h[0]);
            out.extend_from_slice(&body);
            if h[1] != 0 {
                break;
            }
        }
        Ok((ptype.unwrap_or(0), out))
    }

    fn request(&mut self, ptype: u8, payload: &[u8]) -> Result<Vec<Token>> {
        self.send_message(ptype, payload)?;
        // database/sql returns the connection to its pool after every query and calls
        // ResetSession when it takes it again.
        self.reset_session = true;
        let (ptype, msg) = self.read_message().map_err(ReadError::unsupported)?;
        if ptype != PACK_REPLY {
            return Err(malformed("reply packet type"));
        }
        parse_response(&msg, &mut self.packet_size)
    }

    fn all_headers() -> Vec<u8> {
        // ALL_HEADERS with the transaction descriptor header (tranid 0, 1 request).
        let mut h = Vec::with_capacity(22);
        h.extend_from_slice(&22u32.to_le_bytes());
        h.extend_from_slice(&18u32.to_le_bytes());
        h.extend_from_slice(&2u16.to_le_bytes());
        h.extend_from_slice(&0u64.to_le_bytes());
        h.extend_from_slice(&1u32.to_le_bytes());
        h
    }

    /// The TLS negotiated at connect time.
    pub fn negotiated(&self) -> Negotiated {
        self.negotiated
    }

    /// `db.Exec(sql)` without arguments: one SQL batch, the first error of the response.
    pub fn exec(&mut self, sql: &str) -> Result<()> {
        let mut p = Self::all_headers();
        p.extend_from_slice(&ucs2(sql));
        let toks = self.request(PACK_SQL_BATCH, &p)?;
        // Stmt.exec: iterateResponse returns the first error.
        for t in toks {
            match t {
                Token::Done { status, errors } => {
                    if status & DONE_ERROR != 0 || !errors.is_empty() {
                        return Err(Error::Go(go_error(&errors, "")));
                    }
                }
                Token::ServerError => {
                    return Err(Error::Go("SQL Server had internal error".into()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// `db.Query(sql, args...)` with string arguments (go-mssqldb `sendQuery`): an SQL batch
    /// without arguments, `sp_executesql` with `@p1 nvarchar(n), ...` otherwise. `sql` must
    /// be SQL text, not a bare procedure name (go-mssqldb `isProc`), as every query of
    /// `drivers/mssql` is.
    pub fn query(&mut self, sql: &str, args: &[&str]) -> Result<Rows> {
        let mut p = Self::all_headers();
        let ptype = if args.is_empty() {
            p.extend_from_slice(&ucs2(sql));
            PACK_SQL_BATCH
        } else {
            p.extend_from_slice(&0xFFFFu16.to_le_bytes());
            p.extend_from_slice(&10u16.to_le_bytes()); // sp_executesql
            p.extend_from_slice(&0u16.to_le_bytes()); // flags
            let decls: Vec<String> = args
                .iter()
                .enumerate()
                .map(|(i, a)| {
                    let n = ucs2(a).len();
                    if n > 8000 || n == 0 {
                        format!("@p{} nvarchar(max)", i + 1)
                    } else {
                        format!("@p{} nvarchar({})", i + 1, n / 2)
                    }
                })
                .collect();
            let decl = decls.join(",");
            write_nvarchar_param(&mut p, "", sql)?;
            write_nvarchar_param(&mut p, "", &decl)?;
            for (i, a) in args.iter().enumerate() {
                write_nvarchar_param(&mut p, &format!("@p{}", i + 1), a)?;
            }
            PACK_RPC_REQUEST
        };
        let toks = self.request(ptype, &p)?;
        query_result(toks)
    }
}

/// An RPC parameter: name, flags 0, NVARCHAR TYPE_INFO (zero collation), value.
fn write_nvarchar_param(p: &mut Vec<u8>, name: &str, value: &str) -> Result<()> {
    let n = name.encode_utf16().count();
    p.push(u8::try_from(n).map_err(|_| malformed("parameter name"))?);
    p.extend_from_slice(&ucs2(name));
    p.push(0); // flags
    p.push(0xE7);
    let v = ucs2(value);
    if v.len() > 8000 || v.is_empty() {
        // writePLPType
        p.extend_from_slice(&0xFFFFu16.to_le_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, 0]);
        p.extend_from_slice(&(u64::MAX - 1).to_le_bytes()); // _UNKNOWN_PLP_LEN
        if !v.is_empty() {
            p.extend_from_slice(&(v.len() as u32).to_le_bytes());
            p.extend_from_slice(&v);
        }
        p.extend_from_slice(&0u32.to_le_bytes());
    } else {
        p.extend_from_slice(&(v.len() as u16).to_le_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, 0]);
        p.extend_from_slice(&(v.len() as u16).to_le_bytes());
        p.extend_from_slice(&v);
    }
    Ok(())
}

/// The ENCRYPTION option of a PRELOGIN response.
fn prelogin_encryption(b: &[u8]) -> Result<u8> {
    if b.is_empty() {
        return Err(malformed("empty PRELOGIN response"));
    }
    let mut off = 0;
    let mut encryption = None;
    loop {
        let Some(&token) = b.get(off) else {
            return Err(malformed("PRELOGIN option"));
        };
        if token == 0xFF {
            break;
        }
        if off + 5 >= b.len() {
            return Err(malformed("PRELOGIN option"));
        }
        let start = usize::from(u16::from_be_bytes([b[off + 1], b[off + 2]]));
        let len = usize::from(u16::from_be_bytes([b[off + 3], b[off + 4]]));
        if token == 6 {
            return Err(Error::Unsupported("FEDAUTHREQUIRED in PRELOGIN".into()));
        }
        if token == 1 {
            encryption = b.get(start..start + len).and_then(|v| v.first().copied());
        }
        off += 5;
    }
    // interpretPreloginResponse
    encryption.ok_or_else(|| Error::Go("encrypt negotiation failed".into()))
}

/// go-mssqldb `sendLogin` with the `prepareLogin` of SQL Server authentication.
fn login_packet(cfg: &Config, packet_size: usize) -> Result<Vec<u8>> {
    let server_name = if cfg.instance.is_empty() {
        cfg.host.clone()
    } else {
        format!("{}\\{}", cfg.host, cfg.instance)
    };
    let fields = [
        cfg.workstation.as_str(),
        cfg.user.as_str(),
        cfg.password.as_str(),
        cfg.app_name.as_str(),
        server_name.as_str(),
        "go-mssqldb",
        "",
        cfg.database.as_str(),
    ];
    // Go writes rune counts as lengths: only equal to UTF-16 lengths within the BMP.
    if fields
        .iter()
        .any(|f| f.chars().any(|c| u32::from(c) > 0xFFFF))
    {
        return Err(Error::Unsupported(
            "login strings outside the BMP (go-mssqldb writes rune counts)".into(),
        ));
    }
    let len16 = |s: &str| -> Result<u16> {
        u16::try_from(s.chars().count()).map_err(|_| malformed("login field too long"))
    };
    let mangle = |s: &str| -> Vec<u8> {
        ucs2(s)
            .into_iter()
            .map(|ch| ch.rotate_right(4) ^ 0xA5) // swap the nibbles, xor 0xA5
            .collect()
    };
    let hostname = ucs2(fields[0]);
    let username = ucs2(fields[1]);
    let password = mangle(fields[2]);
    let appname = ucs2(fields[3]);
    let servername = ucs2(fields[4]);
    let ctlintname = ucs2(fields[5]);
    let language = ucs2(fields[6]);
    let database = ucs2(fields[7]);

    const HDR: usize = 94;
    let mut offset = HDR;
    let mut offs = Vec::new();
    for f in [
        &hostname,
        &username,
        &password,
        &appname,
        &servername,
        &ctlintname,
        &language,
        &database,
    ] {
        offs.push(u16::try_from(offset).map_err(|_| malformed("login too long"))?);
        offset += f.len();
    }
    let sspi_off = u16::try_from(offset).map_err(|_| malformed("login too long"))?;
    let length = offset as u32;

    let mut h = Vec::with_capacity(offset);
    h.extend_from_slice(&length.to_le_bytes());
    h.extend_from_slice(&VER_TDS74.to_le_bytes());
    h.extend_from_slice(&(packet_size as u32).to_le_bytes());
    h.extend_from_slice(&DRIVER_VERSION.to_le_bytes());
    h.extend_from_slice(&std::process::id().to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes()); // connection id
    h.push(0x20 | 0x80); // fUseDB | fSetLang
    h.push(2); // fODBC
    h.push(if cfg.read_only_intent { 32 } else { 0 });
    h.push(0); // option flags 3
    h.extend_from_slice(&0i32.to_le_bytes()); // client time zone
    h.extend_from_slice(&0u32.to_le_bytes()); // client LCID
    let pair = |h: &mut Vec<u8>, off: u16, len: u16| {
        h.extend_from_slice(&off.to_le_bytes());
        h.extend_from_slice(&len.to_le_bytes());
    };
    pair(&mut h, offs[0], len16(fields[0])?);
    pair(&mut h, offs[1], len16(fields[1])?);
    pair(&mut h, offs[2], len16(fields[2])?);
    pair(&mut h, offs[3], len16(fields[3])?);
    pair(&mut h, offs[4], len16(fields[4])?);
    pair(&mut h, 0, 0); // extension
    pair(&mut h, offs[5], len16(fields[5])?);
    pair(&mut h, offs[6], len16(fields[6])?);
    pair(&mut h, offs[7], len16(fields[7])?);
    h.extend_from_slice(&[0u8; 6]); // client id
    pair(&mut h, sspi_off, 0); // SSPI
    pair(&mut h, sspi_off, 0); // attach db file
    pair(&mut h, sspi_off, 0); // change password
    h.extend_from_slice(&0u32.to_le_bytes()); // SSPI long length
    debug_assert_eq!(h.len(), HDR);
    for f in [
        hostname, username, password, appname, servername, ctlintname, language, database,
    ] {
        h.extend_from_slice(&f);
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ucs2_roundtrip_and_bad_surrogates() {
        assert_eq!(ucs22str(&ucs2("abc日本😀")).unwrap(), "abc日本😀");
        assert_eq!(ucs22str(&[0x00, 0xD8, 0x41, 0x00]).unwrap(), "\u{FFFD}A");
        assert!(ucs22str(&[0x41]).is_err());
    }

    #[test]
    fn mangled_password() {
        // manglePassword("a"): 0x61 -> swap nibbles 0x16 ^ 0xA5 = 0xB3; 0x00 -> 0xA5
        let cfg = crate::dsn::parse("sqlserver://u:a@h:1/?workstation+id=w").unwrap();
        let p = login_packet(&cfg, 4096).unwrap();
        let off = usize::from(u16::from_le_bytes([p[44], p[45]]));
        assert_eq!(&p[off..off + 2], &[0xB3, 0xA5]);
        assert_eq!(p.len() as u32, u32::from_le_bytes([p[0], p[1], p[2], p[3]]));
    }

    #[test]
    fn errors_print_like_go() {
        let e = vec![
            ServerMessage {
                number: 4060,
                message: "a".into(),
            },
            ServerMessage {
                number: 18456,
                message: "b".into(),
            },
        ];
        assert_eq!(
            go_error(&e, "login error: "),
            "mssql: a (4060)\nmssql: b (18456)"
        );
        assert_eq!(
            go_error(&[], "login error: "),
            "mssql: login error: Request failed but didn't provide reason (0)"
        );
    }

    #[test]
    fn prelogin_response() {
        // VERSION (6 bytes) then ENCRYPTION = 0
        let b = [0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xFF, 1, 2, 3, 4, 5, 6, 0];
        assert_eq!(prelogin_encryption(&b).unwrap(), 0);
    }
}
