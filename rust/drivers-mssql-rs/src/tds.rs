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

/// go-mssqldb's `StreamError` (`badStreamPanic`, recovered by the token reader): a stream
/// that does not follow the protocol.
pub(crate) fn malformed(what: &str) -> Error {
    Error::Go(format!("Invalid TDS stream: {what}"))
}

/// A socket error without the connection at hand (setting a timeout).
pub(crate) fn io_err(e: std::io::Error) -> Error {
    match e.raw_os_error() {
        Some(n) => Error::Go(gonet::errno::errno_text(n)),
        None => Error::Go(e.to_string()),
    }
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
    /// The error as go-mssqldb returns it from a packet read (its own size checks, or
    /// the read's error).
    pub(crate) fn unsupported(self) -> Error {
        match self {
            ReadError::Packet(m) => Error::Go(m.to_string()),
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
    /// Always Encrypted is on for the session (`columnencryption` acknowledged).
    pub(crate) always_encrypted: bool,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("packet_size", &self.packet_size)
            .finish_non_exhaustive()
    }
}

pub(crate) fn ucs2(s: &str) -> Vec<u8> {
    go_utf16(s).into_iter().flat_map(u16::to_le_bytes).collect()
}

/// Go `utf16.Encode([]rune(s))` (go-mssqldb `str2ucs2`, `utf16le`) of a driver string:
/// a DSN part holding bytes that are not UTF-8 (`gostr` escapes, one per byte) is Go's
/// bytes, each byte `utf8.DecodeRune` rejects one U+FFFD.
pub(crate) fn go_utf16(s: &str) -> Vec<u16> {
    if !schema_rs::gostr::has_escapes(s) {
        return s.encode_utf16().collect();
    }
    let b = schema_rs::gostr::unescape(s);
    let mut out = Vec::with_capacity(b.len());
    let mut rest: &[u8] = &b;
    while !rest.is_empty() {
        let (valid, skip) = match std::str::from_utf8(rest) {
            Ok(v) => (v, 0),
            Err(e) => (
                std::str::from_utf8(&rest[..e.valid_up_to()]).unwrap_or_default(),
                1,
            ),
        };
        out.extend(valid.encode_utf16());
        rest = &rest[valid.len()..];
        if skip == 1 && !rest.is_empty() {
            out.push(0xFFFD);
            rest = &rest[1..];
        }
    }
    out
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
    /// LONGLEN types: TEXT, NTEXT (with the collation), IMAGE.
    LongLen {
        id: u8,
        collation: crate::cp::Collation,
    },
    /// SQL_VARIANT.
    Variant,
}

#[derive(Debug, Clone)]
struct Column {
    name: String,
    ti: TypeInfo,
    /// An Always Encrypted column (its values are ciphertext, `varbinary`).
    encrypted: bool,
    /// What `decryptColumn` reports for a value of it: the key store name of
    /// `entries[ordinal].cekValues[ordinal]` (go-mssqldb indexes both with the CEK ordinal),
    /// or the index error of that lookup.
    cek_store: std::result::Result<String, (usize, usize)>,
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
        0x23 | 0x63 | 0x22 => {
            c.u32()?; // size
            let collation = if id == 0x22 {
                crate::cp::Collation::default()
            } else {
                crate::cp::Collation {
                    lcid_and_flags: c.u32()?,
                    sort_id: c.u8()?,
                }
            };
            // the table name parts, ignored
            for _ in 0..c.u8()? {
                c.us_varchar()?;
            }
            TypeInfo::LongLen { id, collation }
        }
        0x62 => {
            c.u32()?; // size
            TypeInfo::Variant
        }
        other => {
            // readTypeInfo: badStreamPanicf("Invalid type %d", typeId).
            return Err(malformed(&format!("Invalid type {other}")));
        }
    })
}

/// `readVariantType`: the base type's value, as go-mssqldb hands it to database/sql.
fn read_variant(c: &mut Cursor<'_>) -> Result<Value> {
    let size = c.u32()? as usize;
    if size == 0 {
        return Ok(Value::Null);
    }
    let body = c.take(size)?;
    let mut v = Cursor { b: body };
    let vartype = v.u8()?;
    let propbytes = usize::from(v.u8()?);
    let int = |b: &[u8]| -> i64 {
        let mut a = [0u8; 8];
        a[..b.len()].copy_from_slice(b);
        let n = i64::from_le_bytes(a);
        // sign-extend from the value's width
        let shift = 64 - 8 * b.len() as u32;
        if shift == 64 {
            0
        } else {
            (n << shift) >> shift
        }
    };
    Ok(match vartype {
        0x30 => Value::Int(i64::from(v.u8()?)),
        0x34 | 0x38 | 0x7F => {
            let w = match vartype {
                0x34 => 2,
                0x38 => 4,
                _ => 8,
            };
            Value::Int(int(v.take(w)?))
        }
        0x32 => Value::Bool(v.u8()? != 0),
        0xA7 | 0xAF => {
            let collation = crate::cp::Collation {
                lcid_and_flags: v.u32()?,
                sort_id: v.u8()?,
            };
            v.u16()?; // max length
            Value::Str(crate::cp::charset_to_utf8(collation, v.b)?)
        }
        0xE7 | 0xEF => {
            v.take(5)?; // collation
            v.u16()?;
            Value::Str(ucs22str(v.b)?)
        }
        0x3B | 0x3E => Value::Other("float64"),
        0x7A | 0x3C | 0x3D | 0x3A | 0x28 | 0x29 | 0x2A | 0x2B => Value::Other("time.Time"),
        0x6A | 0x6C => Value::Other("[]uint8"),
        0xA5 | 0xAD | 0x24 => {
            let _ = propbytes;
            Value::Other("[]uint8")
        }
        other => return Err(malformed(&format!("Invalid variant typeid {other}"))),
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
        // readLongLenType: text pointer, timestamp, then the data.
        TypeInfo::LongLen { id, collation } => {
            let ptr = usize::from(c.u8()?);
            if ptr == 0 {
                return Ok(Value::Null);
            }
            c.take(ptr)?;
            c.u64()?; // timestamp
            let size = c.u32()?;
            if size == u32::MAX {
                return Ok(Value::Null);
            }
            let b = c.take(size as usize)?;
            match id {
                0x23 => Ok(Value::Str(crate::cp::charset_to_utf8(collation, b)?)),
                0x63 => Ok(Value::Str(ucs22str(b)?)),
                _ => Ok(Value::Other("[]uint8")),
            }
        }
        TypeInfo::Variant => read_variant(c),
    }
}

/// `readCekTable`: the column encryption keys of an Always Encrypted result (the key store
/// names of each entry's values).
fn read_cek_table(c: &mut Cursor<'_>) -> Result<Vec<Vec<String>>> {
    let n = c.u16()?;
    let mut entries = Vec::with_capacity(usize::from(n));
    for _ in 0..n {
        c.take(4 + 4 + 4 + 8)?; // database id, CEK id, version, metadata version
        let values = c.u8()?;
        let mut stores = Vec::with_capacity(usize::from(values));
        for _ in 0..values {
            let len = usize::from(c.u16()?);
            c.take(len)?; // encrypted CEK
            let store = usize::from(c.u8()?);
            let name = c.take(store * 2)?;
            let units: Vec<u16> = name
                .chunks_exact(2)
                .map(|u| u16::from_le_bytes([u[0], u[1]]))
                .collect();
            stores.push(String::from_utf16_lossy(&units));
            let path = usize::from(c.u16()?);
            c.take(path * 2)?;
            let alg = usize::from(c.u8()?);
            c.take(alg * 2)?;
        }
        entries.push(stores);
    }
    Ok(entries)
}

/// `parseCryptoMetadata`: ordinal, user type, base TYPE_INFO, algorithm (+ name when 0),
/// encryption type, normalization version.
fn read_crypto_metadata(c: &mut Cursor<'_>) -> Result<u16> {
    let ordinal = c.u16()?;
    c.u32()?; // user type
    c.u16()?; // flags
    read_type_info(c)?;
    let alg = c.u8()?;
    if alg == 0 {
        c.b_varchar()?;
    }
    c.u8()?; // encryption type
    c.u8()?; // normalization version
    Ok(ordinal)
}

fn read_colmetadata(c: &mut Cursor<'_>, always_encrypted: bool) -> Result<Vec<Column>> {
    let count = c.u16()?;
    if count == 0xFFFF {
        return Ok(Vec::new());
    }
    let cek_table = if always_encrypted {
        read_cek_table(c)?
    } else {
        Vec::new()
    };
    let mut cols = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        c.u32()?; // user type
        let flags = c.u16()?;
        let ti = read_type_info(c)?;
        let encrypted = flags & 0x0800 != 0 && always_encrypted;
        let mut cek_store = Ok(String::new());
        if encrypted {
            let o = usize::from(read_crypto_metadata(c)?);
            let Some(values) = cek_table.get(o) else {
                // badStreamPanicf, recovered as the query's error.
                return Err(Error::Go(format!(
                    "invalid ordinal, cekTable only has {} entries",
                    cek_table.len()
                )));
            };
            cek_store = values.get(o).cloned().ok_or((o, values.len()));
        }
        let name = c.b_varchar()?;
        cols.push(Column {
            name,
            ti,
            encrypted,
            cek_store,
        });
    }
    Ok(cols)
}

/// A non-NULL value of an Always Encrypted column: go-mssqldb decrypts it with the column
/// master key provider of its key store, and tbls registers none (`decryptColumn` panics,
/// `processSingleResponse` recovers the panic as the query's error). tbls' catalog queries
/// never return such a column.
fn encrypted_value(col: &Column) -> Result<()> {
    if col.encrypted {
        return Err(Error::Go(match &col.cek_store {
            Ok(store) => format!("Unable to find provider {store} to decrypt CEK"),
            Err((i, n)) => format!("runtime error: index out of range [{i}] with length {n}"),
        }));
    }
    Ok(())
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
    /// `sess.alwaysEncrypted`: the server acknowledged COLUMNENCRYPTION (version 1 or 2);
    /// COLMETADATA then carries a CEK table.
    pub(crate) always_encrypted: bool,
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
                let data = c.take(n)?;
                // colAckStruct: version 1 or 2 turns Always Encrypted on.
                if id == 0x04 && data.first().is_some_and(|v| (1..=2).contains(v)) {
                    sess.always_encrypted = true;
                }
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
                columns = read_colmetadata(&mut c, sess.always_encrypted)?;
                toks.push(Token::Columns(
                    columns.iter().map(|c| c.name.clone()).collect(),
                ));
            }
            0xD1 => {
                let mut row = Vec::with_capacity(columns.len());
                for col in &columns {
                    row.push(read_value(&mut c, col.ti)?);
                    encrypted_value(col)?;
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
                        encrypted_value(col)?;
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
            0xAC => {
                // RETURNVALUE (an output parameter): parsed and dropped (go-mssqldb stores it
                // in the statement's outs, which tbls never asks for).
                c.u16()?; // ordinal
                c.b_varchar()?; // name
                c.u8()?; // status
                c.u32()?; // user type
                let flags = c.u16()?;
                let ti = read_type_info(&mut c)?;
                if flags & 0x0800 != 0 && sess.always_encrypted {
                    read_crypto_metadata(&mut c)?;
                }
                read_value(&mut c, ti)?;
            }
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
            if let Err(e) = self.transport.write_all(&pkt) {
                return Err(self.transport.io_error("write", &e));
            }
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
            self.transport.read_full(&mut h).map_err(ReadError::Other)?;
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
                .read_full(&mut body)
                .map_err(ReadError::Other)?;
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
            always_encrypted: self.always_encrypted,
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
            if self.always_encrypted {
                // Stmt.encryptArgs: sp_describe_parameter_encryption first. It takes the
                // pending session reset; the query itself is sent without one.
                self.describe_parameter_encryption(sql, &decls.join(", "))?;
                self.reset_session = false;
            }
            p.extend_from_slice(&0xFFFFu16.to_le_bytes());
            p.extend_from_slice(&10u16.to_le_bytes()); // sp_executesql
            p.extend_from_slice(&0u16.to_le_bytes()); // flags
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

    /// go-mssqldb `encryptArgs` for an Always Encrypted session: an RPC to
    /// `sp_describe_parameter_encryption` (`@tsql`, `@params`). Parameters over catalog
    /// views need no encryption (an empty first result set); a parameter that does needs
    /// its column master key provider (`decryptCek`), and tbls registers none.
    fn describe_parameter_encryption(&mut self, sql: &str, params: &str) -> Result<()> {
        const PROC: &str = "sp_describe_parameter_encryption";
        let mut p = Self::all_headers();
        p.extend_from_slice(&(PROC.encode_utf16().count() as u16).to_le_bytes());
        p.extend_from_slice(&ucs2(PROC));
        p.extend_from_slice(&0u16.to_le_bytes()); // flags
        write_nvarchar_param(&mut p, "@tsql", sql)?;
        write_nvarchar_param(&mut p, "@params", params)?;
        let toks = self.request(PACK_RPC_REQUEST, &p)?;
        let rows = query_result(toks)?;
        if let Some(e) = rows.err {
            return Err(e);
        }
        if let Some(row) = rows.rows.first() {
            let store = match row.get(6) {
                Some(Value::Str(s)) => s.clone(),
                _ => String::new(),
            };
            return Err(Error::Go(format!(
                "no provider found for key store {store}"
            )));
        }
        Ok(())
    }
}

/// An RPC parameter: name, flags 0, NVARCHAR TYPE_INFO (zero collation), value.
fn write_nvarchar_param(p: &mut Vec<u8>, name: &str, value: &str) -> Result<()> {
    let n = go_utf16(name).len();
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
    /// Integration pass: a DSN part holding bytes that are not UTF-8 (escapes) is encoded as
    /// go-mssqldb does (`utf16.Encode([]rune(s))`: one U+FFFD per invalid byte).
    #[test]
    fn ucs2_of_go_bytes() {
        assert_eq!(go_utf16("a\u{10FFFF}b"), vec![0x61, 0xFFFD, 0x62]);
        // A truncated 3-byte sequence is two invalid bytes in Go.
        assert_eq!(go_utf16("\u{10FFE2}\u{10FF82}"), vec![0xFFFD, 0xFFFD]);
        // A real character of the escape range is carried byte by byte and comes back.
        assert_eq!(
            go_utf16("\u{10FFF4}\u{10FF8F}\u{10FFBE}\u{10FF80}"),
            "\u{10FF80}".encode_utf16().collect::<Vec<_>>()
        );
        assert_eq!(ucs2("ab"), vec![0x61, 0, 0x62, 0]);
    }

    use super::*;

    #[test]
    fn ucs2_roundtrip_and_bad_surrogates() {
        assert_eq!(ucs22str(&ucs2("abc日本😀")).unwrap(), "abc日本😀");
        assert_eq!(ucs22str(&[0x00, 0xD8, 0x41, 0x00]).unwrap(), "\u{FFFD}A");
        assert!(ucs22str(&[0x41]).is_err());
    }

    fn sess(ae: bool) -> SessionState {
        SessionState {
            packet_size: 4096,
            routed: None,
            always_encrypted: ae,
        }
    }

    fn us(b: &mut Vec<u8>, s: &str) {
        b.extend_from_slice(&(s.encode_utf16().count() as u16).to_le_bytes());
        b.extend_from_slice(&ucs2(s));
    }

    fn bv(b: &mut Vec<u8>, s: &str) {
        b.push(s.encode_utf16().count() as u8);
        b.extend_from_slice(&ucs2(s));
    }

    #[test]
    fn long_len_and_variant_columns() {
        // COLMETADATA: ntext, text (Latin1 collation), image, sql_variant; then a row.
        let mut m = vec![0x81];
        m.extend_from_slice(&4u16.to_le_bytes());
        for (id, coll) in [(0x63u8, true), (0x23, true), (0x22, false)] {
            m.extend_from_slice(&0u32.to_le_bytes()); // user type
            m.extend_from_slice(&0u16.to_le_bytes()); // flags
            m.push(id);
            m.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
            if coll {
                m.extend_from_slice(&[0x09, 0x04, 0xD0, 0x00, 0x34]); // Latin1_General
            }
            m.push(1); // table name parts
            us(&mut m, "t");
            bv(&mut m, &format!("c{id}"));
        }
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes());
        m.push(0x62);
        m.extend_from_slice(&8016u32.to_le_bytes());
        bv(&mut m, "v");
        // ROW
        m.push(0xD1);
        let text = |m: &mut Vec<u8>, data: &[u8]| {
            m.push(16);
            m.extend_from_slice(&[0; 16]);
            m.extend_from_slice(&[0; 8]);
            m.extend_from_slice(&(data.len() as u32).to_le_bytes());
            m.extend_from_slice(data);
        };
        text(&mut m, &ucs2("日本"));
        text(&mut m, b"abc");
        text(&mut m, &[1, 2]);
        // sql_variant holding an int (base type 0x38, no properties)
        m.extend_from_slice(&6u32.to_le_bytes());
        m.extend_from_slice(&[0x38, 0]);
        m.extend_from_slice(&(-7i32).to_le_bytes());
        // RETURNVALUE (an int output parameter), then DONE
        m.push(0xAC);
        m.extend_from_slice(&1u16.to_le_bytes());
        bv(&mut m, "@o");
        m.push(1);
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes());
        m.extend_from_slice(&[0x26, 4, 4]);
        m.extend_from_slice(&5i32.to_le_bytes());
        m.push(0xFD);
        m.extend_from_slice(&0u16.to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes());
        m.extend_from_slice(&0u64.to_le_bytes());
        let toks = parse_response(&m, &mut sess(false)).expect("parsed");
        let rows = query_result(toks).expect("rows");
        assert_eq!(
            rows.rows,
            vec![vec![
                Value::Str("日本".into()),
                Value::Str("abc".into()),
                Value::Other("[]uint8"),
                Value::Int(-7)
            ]]
        );
    }

    #[test]
    fn always_encrypted_metadata() {
        // FEATUREEXTACK with COLUMNENCRYPTION version 1 turns it on.
        let mut ack = vec![0xAE, 0x04];
        ack.extend_from_slice(&1u32.to_le_bytes());
        ack.extend_from_slice(&[1, 0xFF]);
        let mut st = sess(false);
        parse_response(&ack, &mut st).expect("ack");
        assert!(st.always_encrypted);
        // COLMETADATA with an empty CEK table and one plain int column.
        let mut m = vec![0x81];
        m.extend_from_slice(&1u16.to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes()); // CEK table
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes());
        m.push(0x38);
        bv(&mut m, "id");
        m.push(0xD1);
        m.extend_from_slice(&9i32.to_le_bytes());
        let rows = query_result(parse_response(&m, &mut st).expect("parsed")).expect("rows");
        assert_eq!(rows.rows, vec![vec![Value::Int(9)]]);
    }

    #[test]
    fn encrypted_values_fail_like_go() {
        // decryptColumn without a key store provider: go-mssqldb's recovered panic texts.
        let meta = |entries: &[&[&str]], ordinal: u16| {
            let mut m = vec![0x81];
            m.extend_from_slice(&1u16.to_le_bytes());
            m.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            for stores in entries {
                m.extend_from_slice(&[0; 20]);
                m.push(stores.len() as u8);
                for st in *stores {
                    m.extend_from_slice(&2u16.to_le_bytes());
                    m.extend_from_slice(&[7, 7]);
                    m.push(st.len() as u8);
                    m.extend(st.encode_utf16().flat_map(u16::to_le_bytes));
                    m.extend_from_slice(&0u16.to_le_bytes()); // key path
                    m.push(0); // algorithm name
                }
            }
            m.extend_from_slice(&0u32.to_le_bytes());
            m.extend_from_slice(&0x0800u16.to_le_bytes());
            m.extend_from_slice(&[0xA5, 0x40, 0x00]); // varbinary(64)
            m.extend_from_slice(&ordinal.to_le_bytes());
            m.extend_from_slice(&0u32.to_le_bytes());
            m.extend_from_slice(&0u16.to_le_bytes());
            m.push(0x38); // int
            m.extend_from_slice(&[2, 1, 1]); // algorithm, encryption type, normalization
            bv(&mut m, "secret");
            m.push(0xD1);
            m.extend_from_slice(&2u16.to_le_bytes());
            m.extend_from_slice(&[1, 2]);
            m
        };
        let err = |m: Vec<u8>| {
            let mut st = sess(false);
            st.always_encrypted = true;
            match parse_response(&m, &mut st).and_then(query_result) {
                Err(Error::Go(t)) => t,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(
            err(meta(&[&["MSSQL_CERTIFICATE_STORE"]], 0)),
            "Unable to find provider MSSQL_CERTIFICATE_STORE to decrypt CEK"
        );
        assert_eq!(
            err(meta(&[&["A"], &["B"]], 1)),
            "runtime error: index out of range [1] with length 1"
        );
        assert_eq!(
            err(meta(&[&["A"]], 3)),
            "invalid ordinal, cekTable only has 1 entries"
        );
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
