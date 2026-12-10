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

use schema_rs::{Error, Result};

use crate::connect::Transport;
pub use crate::connect::{FedAuth, TokenProvider};

pub(crate) const PACK_SQL_BATCH: u8 = 1;
pub(crate) const PACK_RPC_REQUEST: u8 = 3;
pub(crate) const PACK_REPLY: u8 = 4;
pub(crate) const PACK_FEDAUTH_TOKEN: u8 = 8;
pub(crate) const PACK_LOGIN7: u8 = 16;
pub(crate) const PACK_SSPI: u8 = 17;
pub(crate) const PACK_PRELOGIN: u8 = 18;

pub(crate) const ENCRYPT_OFF: u8 = 0;
pub(crate) const ENCRYPT_ON: u8 = 1;
pub(crate) const ENCRYPT_NOT_SUP: u8 = 2;
pub(crate) const ENCRYPT_STRICT: u8 = 4;

pub(crate) const DEFAULT_PACKET_SIZE: usize = 4096;
pub(crate) const DRIVER_VERSION: u32 = (1 << 24) | (11 << 16) | 2; // getDriverVersion("v1.11.2")
pub(crate) const VER_TDS74: u32 = 0x7400_0004;
pub(crate) const VER_TDS80: u32 = 0x0800_0000;

pub(crate) const DONE_ERROR: u16 = 2;
const DONE_SRV_ERROR: u16 = 0x100;

pub(crate) fn malformed(what: &str) -> Error {
    Error::Unsupported(format!("unexpected TDS stream: {what}"))
}

pub(crate) fn io_err(e: std::io::Error) -> Error {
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
pub(crate) fn go_error(errs: &[ServerMessage], prefix_last: &str) -> String {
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
pub(crate) enum ReadError {
    Packet(&'static str),
    Other(Error),
}

impl ReadError {
    /// Reads whose Go error text this crate does not reproduce (`net.OpError` wrapping,
    /// `StreamError`).
    pub(crate) fn unsupported(self) -> Error {
        match self {
            ReadError::Packet(m) => Error::Unsupported(format!("packet read: {m}")),
            ReadError::Other(e) => e,
        }
    }
}

/// A TDS connection.
pub struct Conn {
    pub(crate) transport: Transport,
    pub(crate) packet_size: usize,
    /// After the login packet, TLS is turned off (`encrypt` negotiated `ENCRYPT_OFF`).
    pub(crate) downgrade_after_first: bool,
    /// database/sql's `ResetSession` on the next request.
    pub(crate) reset_session: bool,
    pub(crate) negotiated: Negotiated,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("packet_size", &self.packet_size)
            .finish_non_exhaustive()
    }
}

pub(crate) fn ucs2(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// go-mssqldb `ucs22str` (invalid surrogates become U+FFFD, as `utf16.Decode` does).
pub(crate) fn ucs22str(b: &[u8]) -> Result<String> {
    if !b.len().is_multiple_of(2) {
        return Err(malformed("odd UCS-2 length"));
    }
    let units = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    Ok(char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect())
}

pub(crate) fn random_bytes(n: usize) -> Vec<u8> {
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
pub(crate) struct Cursor<'a> {
    pub(crate) b: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(malformed("truncated message"));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    pub(crate) fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub(crate) fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    pub(crate) fn b_varchar(&mut self) -> Result<String> {
        let n = usize::from(self.u8()?);
        ucs22str(self.take(n * 2)?)
    }
    pub(crate) fn us_varchar(&mut self) -> Result<String> {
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
    /// USHORTLEN types ((N)(VAR)CHAR, (VAR)BINARY); `plp` for `(max)`, with the collation
    /// of character types.
    UShortLen {
        id: u8,
        plp: bool,
        collation: crate::cp::Collation,
    },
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
                collation: crate::cp::Collation::default(),
            }
        }
        0xA7 | 0xAF | 0xE7 | 0xEF => {
            let size = c.u16()?;
            let lcid_and_flags = c.u32()?;
            let sort_id = c.u8()?;
            TypeInfo::UShortLen {
                id,
                plp: size == 0xFFFF,
                collation: crate::cp::Collation {
                    lcid_and_flags,
                    sort_id,
                },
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

fn char_value(id: u8, b: &[u8], collation: crate::cp::Collation) -> Result<Value> {
    match id {
        0xE7 | 0xEF => Ok(Value::Str(ucs22str(b)?)),
        // decodeChar: cp.CharsetToUTF8 with the column's collation.
        0xA7 | 0xAF => Ok(Value::Str(crate::cp::charset_to_utf8(collation, b)?)),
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
        TypeInfo::UShortLen {
            id,
            plp: false,
            collation,
        } => {
            let n = c.u16()?;
            if n == 0xFFFF {
                return Ok(Value::Null);
            }
            let b = c.take(usize::from(n))?;
            char_value(id, b, collation)
        }
        TypeInfo::UShortLen {
            id,
            plp: true,
            collation,
        } => match read_plp(c)? {
            None => Ok(Value::Null),
            Some(b) => char_value(id, &b, collation),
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
pub(crate) enum Token {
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
    /// SSPI (`sspiMsg`): processing of the message stops here.
    Sspi(Vec<u8>),
    /// FEDAUTHINFO: processing of the message stops here.
    FedAuthInfo {
        sts_url: String,
        spn: String,
    },
}

/// What ENVCHANGE tokens change in go-mssqldb's `tdsSession`.
#[derive(Debug, Default)]
pub(crate) struct SessionState {
    pub(crate) packet_size: usize,
    /// `routedServer`, `routedPort`.
    pub(crate) routed: Option<(String, u16)>,
}

/// Parse one response message (go-mssqldb `processSingleResponse`).
pub(crate) fn parse_response(msg: &[u8], sess: &mut SessionState) -> Result<Vec<Token>> {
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
                            Ok(v) => sess.packet_size = v,
                            Err(_) => return Err(malformed("packet size envchange")),
                        }
                    }
                    20 => {
                        // RoutingData: ValueLength, Protocol (TCP = 0), port, server.
                        e.u16()?;
                        if e.u8()? != 0 {
                            return Err(malformed("routing protocol"));
                        }
                        let port = e.u16()?;
                        let server = e.us_varchar()?;
                        e.u16()?; // old value
                        sess.routed = Some((server, port));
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
            0xED => {
                let n = usize::from(c.u16()?);
                toks.push(Token::Sspi(c.take(n)?.to_vec()));
                return Ok(toks);
            }
            0xEE => {
                toks.push(parse_fed_auth_info(&mut c)?);
                return Ok(toks);
            }
            other => {
                return Err(malformed(&format!("unknown token 0x{other:02x}")));
            }
        }
    }
    Ok(toks)
}

/// go-mssqldb `parseFedAuthInfo`.
fn parse_fed_auth_info(c: &mut Cursor<'_>) -> Result<Token> {
    let size = c.u32()?;
    let count = c.u32()?;
    let mut offset: u32 = 4;
    let mut opts = Vec::new();
    for _ in 0..count {
        let id = c.u8()?;
        let len = c.u32()?;
        let off = c.u32()?;
        offset = offset.wrapping_add(9);
        opts.push((id, len, off));
    }
    let data = c.take(
        size.checked_sub(offset)
            .ok_or_else(|| malformed("FEDAUTHINFO size"))? as usize,
    )?;
    let (mut sts_url, mut spn) = (String::new(), String::new());
    for (id, len, off) in opts {
        if off < offset || u64::from(off) + u64::from(len) > u64::from(size) {
            return Err(malformed("FEDAUTHINFO option bounds"));
        }
        let v = &data[(off - offset) as usize..(off - offset + len) as usize];
        match id {
            1 => sts_url = ucs22str(v)?,
            2 => spn = ucs22str(v)?,
            _ => return Err(malformed("FEDAUTHINFO option id")),
        }
    }
    Ok(Token::FedAuthInfo { sts_url, spn })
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
            Token::Row(_) | Token::LoginAck | Token::Sspi(_) | Token::FedAuthInfo { .. } => {}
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
            Token::LoginAck | Token::Sspi(_) | Token::FedAuthInfo { .. } => {}
        }
    }
    Ok(rows)
}

impl Conn {
    /// Write one message as TDS packets of `packet_size` (go-mssqldb `tdsBuffer`).
    pub(crate) fn send_message(&mut self, ptype: u8, payload: &[u8]) -> Result<()> {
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
                self.transport.downgrade();
            }
        }
        Ok(())
    }

    /// Read one message (packets until a non-zero status, as go-mssqldb does). Packets
    /// larger than the packet size fail like go-mssqldb's fixed-size read buffer.
    pub(crate) fn read_message(&mut self) -> std::result::Result<(u8, Vec<u8>), ReadError> {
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
        let mut sess = SessionState {
            packet_size: self.packet_size,
            routed: None,
        };
        let toks = parse_response(&msg, &mut sess);
        self.packet_size = sess.packet_size;
        toks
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
}
