//! A minimal MySQL client/server protocol implementation, written after go-sql-driver/mysql
//! v1.10.1 (`connector.go`, `packets.go`, `auth.go`, `connection.go`, `statement.go`) so the
//! server sees the same session and answers the same way:
//!
//! - handshake v10, the same client capability flags, collation id 45
//!   (`utf8mb4_general_ci`), TLS after the SSL request packet (`crate::tls`);
//! - authentication: `mysql_native_password`, `caching_sha2_password` (fast path, and the
//!   full path over plain TCP by requesting the server's RSA public key and sending the
//!   password RSA-OAEP encrypted, exactly as go-sql-driver does), `sha256_password` (same
//!   public-key request; MySQL 8.4 switches unknown users to it), the plugin switch request;
//! - `COM_PING`, `COM_QUERY` (text result sets) for queries without arguments,
//!   `COM_STMT_PREPARE` / `COM_STMT_EXECUTE` / `COM_STMT_CLOSE` (binary result sets) for
//!   queries with arguments, as `database/sql` does with go-sql-driver's default
//!   `interpolateParams=false`, `COM_QUIT` on drop.
//!
//! Server errors become `Error::Go` with `MySQLError.Error()`'s text (`Error 1045 (28000):
//! ...`). Anything go-sql-driver would report with a text this module does not reproduce
//! (I/O errors, malformed packets, other auth plugins, LOCAL INFILE) is `Unsupported`.

use std::io::{Read, Write};
use std::net::TcpStream;

use gohttp::tls;

use schema_rs::{Error, Result};

use crate::auth;
use crate::dsn::{Config, split_host_port};
use crate::tls::{TlsSetup, from_http, verify_server_certificate};

const MAX_PACKET_SIZE: usize = (1 << 24) - 1;
const DEFAULT_COLLATION_ID: u8 = 45; // utf8mb4_general_ci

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
    fn rest(&mut self) -> &'a [u8] {
        let s = self.data.get(self.pos..).unwrap_or_default();
        self.pos = self.data.len();
        s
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

/// `handleErrorPacket` (rejectReadOnly is never set here).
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

/// The connection's stream: TCP, or TLS over it.
enum Stream {
    Tcp(TcpStream),
    Tls(Box<tls::Conn<tls::TcpConn>>),
    /// Only while the TCP stream moves under TLS.
    Closed,
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
            Stream::Closed => Err(std::io::Error::other("closed")),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
            Stream::Closed => Err(std::io::Error::other("closed")),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Tcp(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
            Stream::Closed => Err(std::io::Error::other("closed")),
        }
    }
}

/// An open connection (go-sql-driver `mysqlConn`).
pub struct Conn {
    stream: Stream,
    /// `mc.cfg.TLS` (cleared when `tls=preferred` falls back to plain text).
    tls: Option<TlsSetup>,
    sequence: u8,
    capabilities: u32,
    parse_time: bool,
    passwd: String,
    closed: bool,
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
    }
}

impl Conn {
    /// `connector.Connect`: dial (`net.Dialer{}.DialContext(ctx, "tcp", addr)`, through
    /// gonet: Go's resolver and `net.OpError` texts), handshake, authenticate.
    pub fn connect(cfg: &Config) -> Result<Conn> {
        let tls = cfg.tls.setup(&cfg.addr)?;
        let stream = gonet::dial_tcp(&cfg.addr, None).map_err(|e| match e {
            gonet::Error::Go(t) => Error::Go(t),
            gonet::Error::Unsupported(t) => Error::Unsupported(t),
        })?;
        let (host, _) = split_host_port(&cfg.addr)
            .ok_or_else(|| Error::Unsupported(format!("address {:?}", cfg.addr)))?;
        let _ = stream.set_nodelay(true);
        let mut mc = Conn {
            stream: Stream::Tcp(stream),
            tls,
            sequence: 0,
            capabilities: 0,
            parse_time: cfg.parse_time,
            passwd: cfg.passwd.clone(),
            closed: false,
        };
        let r = mc.handshake(cfg, &host);
        if r.is_err() {
            // `mc.cleanup()`: close without COM_QUIT.
            mc.closed = true;
        }
        r.map(|()| mc)
    }

    fn handshake(&mut self, cfg: &Config, server_host: &str) -> Result<()> {
        let (auth_data, server_caps, mut plugin) = self.read_handshake_packet()?;
        if server_caps & CLIENT_SSL == 0 && self.tls.is_some() {
            if self.tls.as_ref().is_some_and(|t| t.fallback) {
                self.tls = None;
            } else {
                return Err(Error::Go(
                    "TLS requested but server does not support TLS".into(),
                ));
            }
        }
        if plugin.is_empty() {
            plugin = DEFAULT_AUTH_PLUGIN.to_string();
        }
        let auth_resp = self.auth(&auth_data, &plugin)?;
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
        if self.tls.is_some() {
            client |= CLIENT_SSL;
        }
        if !cfg.db_name.is_empty() {
            client |= CLIENT_CONNECT_WITH_DB;
        }
        self.capabilities = client & server_caps;
        self.write_handshake_response(cfg, server_host, &auth_resp, &plugin)?;
        self.handle_auth_result(auth_data, &plugin)
    }

    /// `readHandshakePacket`: (20-byte scramble, server capabilities, plugin).
    fn read_handshake_packet(&mut self) -> Result<(Vec<u8>, u32, String)> {
        let data = self.read_packet()?;
        if data.first() == Some(&I_ERR) {
            return Err(handle_error_packet(&data));
        }
        let mut b = Buf::new(&data);
        let proto = b.u8()?;
        if proto < 10 {
            return Err(Error::Unsupported(format!("protocol version {proto}")));
        }
        let rest = &data[1..];
        let nul = rest.iter().position(|&c| c == 0).ok_or_else(malformed)?;
        b.pos = 1 + nul + 1 + 4;
        let mut auth_data = b.take(8)?.to_vec();
        b.pos += 1;
        let mut caps = u32::from(b.u16()?);
        if caps & CLIENT_PROTOCOL_41 == 0 {
            return Err(Error::Unsupported(
                "server does not speak protocol 4.1".into(),
            ));
        }
        let mut plugin = String::new();
        if data.len() > b.pos {
            b.pos += 3;
            caps |= u32::from(b.u16()?) << 16;
            b.pos += 7 + 4;
            auth_data.extend_from_slice(b.take(12)?);
            b.pos += 1;
            let tail = b.rest();
            let end = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
            plugin = String::from_utf8_lossy(&tail[..end]).into_owned();
        }
        Ok((auth_data, caps, plugin))
    }

    /// `mc.auth`: the auth response for a plugin. Plugins other than the two the test
    /// servers use are `Unsupported` (go-sql-driver logs and retries with the default
    /// plugin, or fails with texts this crate does not reproduce).
    fn auth(&self, auth_data: &[u8], plugin: &str) -> Result<Vec<u8>> {
        match plugin {
            "caching_sha2_password" => Ok(auth::scramble_sha256_password(auth_data, &self.passwd)),
            "sha256_password" => {
                if self.passwd.is_empty() {
                    return Ok(vec![0]);
                }
                if self.tls.is_some() {
                    // cleartext over TLS
                    let mut p = self.passwd.as_bytes().to_vec();
                    p.push(0);
                    return Ok(p);
                }
                // No configured server key: request the public key.
                Ok(vec![1])
            }
            "mysql_native_password" => {
                let s = auth_data.get(..20).ok_or_else(malformed)?;
                Ok(auth::scramble_password(s, &self.passwd))
            }
            other => Err(Error::Unsupported(format!(
                "MySQL auth plugin {other:?} is not ported"
            ))),
        }
    }

    /// `writeHandshakeResponsePacket`: with TLS, the first 32 bytes go first as the SSL
    /// request packet, then the handshake, then the whole packet over TLS.
    fn write_handshake_response(
        &mut self,
        cfg: &Config,
        server_host: &str,
        auth_resp: &[u8],
        plugin: &str,
    ) -> Result<()> {
        let mut data = Vec::with_capacity(128);
        data.extend_from_slice(&self.capabilities.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.push(DEFAULT_COLLATION_ID);
        // filler (23 bytes; for MariaDB 19 bytes + extended capabilities, none requested)
        data.extend_from_slice(&[0u8; 23]);
        if self.tls.is_some() {
            self.write_packet(&data)?;
            self.start_tls()?;
        }
        data.extend_from_slice(cfg.user.as_bytes());
        data.push(0);
        append_lenenc_int(&mut data, auth_resp.len() as u64);
        data.extend_from_slice(auth_resp);
        if self.capabilities & CLIENT_CONNECT_WITH_DB != 0 {
            data.extend_from_slice(cfg.db_name.as_bytes());
            data.push(0);
        }
        data.extend_from_slice(plugin.as_bytes());
        data.push(0);
        if self.capabilities & CLIENT_CONNECT_ATTRS != 0 {
            let mut attrs = Vec::new();
            for (k, v) in [
                ("_client_name", "tbls-drivers-mysql-rs"),
                ("_os", std::env::consts::OS),
                ("_platform", std::env::consts::ARCH),
                ("_pid", &std::process::id().to_string()),
                ("_server_host", server_host),
            ] {
                if k == "_server_host" && v.is_empty() {
                    continue;
                }
                append_lenenc_str(&mut attrs, k.as_bytes());
                append_lenenc_str(&mut attrs, v.as_bytes());
            }
            append_lenenc_int(&mut data, attrs.len() as u64);
            data.extend_from_slice(&attrs);
        }
        self.write_packet(&data)
    }

    /// `tls.Client(mc.netConn, mc.cfg.TLS).Handshake()` (and `VerifyConnection`).
    fn start_tls(&mut self) -> Result<()> {
        let Some(setup) = self.tls.clone() else {
            return Ok(());
        };
        let Stream::Tcp(tcp) = std::mem::replace(&mut self.stream, Stream::Closed) else {
            return Err(Error::Unsupported("TLS over a non-TCP stream".into()));
        };
        let conn = tls::client(tls::TcpConn::new(tcp), &setup.cfg).map_err(from_http)?;
        if let Some(pool) = &setup.verify_ca {
            verify_server_certificate(pool, &conn.peer_certificates())?;
        }
        self.stream = Stream::Tls(Box::new(conn));
        Ok(())
    }

    /// `readAuthResult`: (auth data, new plugin).
    fn read_auth_result(&mut self) -> Result<(Option<Vec<u8>>, String)> {
        let data = self.read_packet()?;
        match data.first() {
            Some(&I_OK) => Ok((None, String::new())),
            Some(&I_AUTH_MORE_DATA) => Ok((Some(data[1..].to_vec()), String::new())),
            Some(&I_EOF) => {
                if data.len() == 1 {
                    return Err(Error::Unsupported(
                        "old password authentication requested".into(),
                    ));
                }
                let end = data.iter().position(|&c| c == 0).ok_or_else(malformed)?;
                let plugin = String::from_utf8_lossy(&data[1..end]).into_owned();
                let mut auth_data = data[end + 1..].to_vec();
                if auth_data.last() == Some(&0) {
                    auth_data.pop();
                }
                Ok((Some(auth_data), plugin))
            }
            _ => Err(handle_error_packet(&data)),
        }
    }

    /// `readResultOK`.
    fn read_result_ok(&mut self) -> Result<()> {
        let data = self.read_packet()?;
        if data.first() == Some(&I_OK) {
            return Ok(());
        }
        Err(handle_error_packet(&data))
    }

    /// `handleAuthResult`.
    fn handle_auth_result(&mut self, mut old_auth_data: Vec<u8>, plugin: &str) -> Result<()> {
        let (mut auth_data, new_plugin) = self.read_auth_result()?;
        let mut plugin = plugin.to_string();
        if !new_plugin.is_empty() {
            let data = match auth_data {
                None => old_auth_data.clone(),
                Some(d) => {
                    // copy(oldAuthData, authData)
                    let n = d.len().min(old_auth_data.len());
                    old_auth_data[..n].copy_from_slice(&d[..n]);
                    d
                }
            };
            plugin = new_plugin;
            let auth_resp = self.auth(&data, &plugin)?;
            self.write_packet(&auth_resp)?;
            let (d, p) = self.read_auth_result()?;
            if !p.is_empty() {
                return Err(malformed());
            }
            auth_data = d;
        }
        if plugin == "sha256_password" {
            let auth_data = auth_data.unwrap_or_default();
            if auth_data.is_empty() {
                return Ok(());
            }
            if !auth_data.windows(10).any(|w| w == b"-----BEGIN") {
                return Err(match std::str::from_utf8(&auth_data) {
                    Ok(d) => Error::Go(format!("no Pem data found, data: {d}")),
                    Err(_) => Error::Unsupported("sha256_password: no PEM data".into()),
                });
            }
            let pub_key = auth::parse_public_key(&auth_data)?;
            let enc = auth::encrypt_password(&self.passwd, &old_auth_data, &pub_key)?;
            self.write_packet(&enc)?;
            return self.read_result_ok();
        }
        if plugin != "caching_sha2_password" {
            return Ok(());
        }
        let auth_data = auth_data.unwrap_or_default();
        match auth_data.as_slice() {
            [] => Ok(()),
            [CACHING_SHA2_FAST_AUTH_SUCCESS] => self.read_result_ok(),
            [CACHING_SHA2_PERFORM_FULL_AUTHENTICATION] if self.tls.is_some() => {
                // cleartext over TLS
                let mut p = self.passwd.as_bytes().to_vec();
                p.push(0);
                self.write_packet(&p)?;
                self.read_result_ok()
            }
            [CACHING_SHA2_PERFORM_FULL_AUTHENTICATION] => {
                // Plain TCP without a configured server key: request the public key.
                self.write_packet(&[CACHING_SHA2_REQUEST_PUBLIC_KEY])?;
                let data = self.read_packet()?;
                if data.first() != Some(&I_AUTH_MORE_DATA) {
                    return Err(Error::Go("unexpected resp from server for caching_sha2_password, perform full authentication".into()));
                }
                let pub_key = auth::parse_public_key(&data[1..])?;
                let enc = auth::encrypt_password(&self.passwd, &old_auth_data, &pub_key)?;
                self.write_packet(&enc)?;
                self.read_result_ok()
            }
            _ => Err(malformed()),
        }
    }

    /// `readPacket`.
    fn read_packet(&mut self) -> Result<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        let mut first = true;
        loop {
            let mut header = [0u8; 4];
            self.stream.read_exact(&mut header).map_err(io_err)?;
            let len =
                usize::from(header[0]) | usize::from(header[1]) << 8 | usize::from(header[2]) << 16;
            if header[3] != self.sequence {
                return Err(Error::Unsupported("MySQL packet out of sequence".into()));
            }
            self.sequence = self.sequence.wrapping_add(1);
            if len == 0 {
                if first {
                    return Err(Error::Unsupported("empty MySQL packet".into()));
                }
                return Ok(out);
            }
            let start = out.len();
            out.resize(start + len, 0);
            self.stream.read_exact(&mut out[start..]).map_err(io_err)?;
            if len < MAX_PACKET_SIZE {
                return Ok(out);
            }
            first = false;
        }
    }

    /// `writePacket`.
    fn write_packet(&mut self, mut data: &[u8]) -> Result<()> {
        loop {
            let size = data.len().min(MAX_PACKET_SIZE);
            let mut pkt = Vec::with_capacity(size + 4);
            pkt.extend_from_slice(&(size as u32).to_le_bytes()[..3]);
            pkt.push(self.sequence);
            pkt.extend_from_slice(&data[..size]);
            self.stream.write_all(&pkt).map_err(io_err)?;
            self.sequence = self.sequence.wrapping_add(1);
            if size != MAX_PACKET_SIZE {
                return Ok(());
            }
            data = &data[size..];
        }
    }

    fn write_command(&mut self, command: u8, arg: &[u8]) -> Result<()> {
        self.sequence = 0;
        let mut data = Vec::with_capacity(1 + arg.len());
        data.push(command);
        data.extend_from_slice(arg);
        self.write_packet(&data)
    }

    /// `mysqlConn.Ping`.
    pub fn ping(&mut self) -> Result<()> {
        self.write_command(COM_PING, &[])?;
        self.read_result_ok()
    }

    /// `readResultSetHeaderPacket`: the column count (0 for an OK packet).
    fn read_result_set_header(&mut self) -> Result<usize> {
        let data = self.read_packet()?;
        match data.first() {
            Some(&I_OK) => {
                let mut b = Buf::new(&data[1..]);
                b.lenenc_int()?;
                b.lenenc_int()?;
                let status = b.u16()?;
                if status & STATUS_MORE_RESULTS_EXISTS != 0 {
                    return Err(Error::Unsupported("multiple result sets".into()));
                }
                Ok(0)
            }
            Some(&I_ERR) => Err(handle_error_packet(&data)),
            Some(&I_LOCAL_IN_FILE) => Err(Error::Unsupported("LOCAL INFILE request".into())),
            _ => {
                let (n, _) = Buf::new(&data).lenenc_int()?;
                usize::try_from(n).map_err(|_| malformed())
            }
        }
    }

    /// `readColumns` (with `skipEof`).
    fn read_columns(&mut self, count: usize) -> Result<Vec<Field>> {
        let mut columns = Vec::with_capacity(count);
        for _ in 0..count {
            let data = self.read_packet()?;
            let mut b = Buf::new(&data);
            b.lenenc_str()?; // catalog
            b.lenenc_str()?; // database
            b.lenenc_str()?; // table
            b.lenenc_str()?; // original table
            let name = b.lenenc_str()?.unwrap_or_default();
            let name = String::from_utf8(name.to_vec())
                .map_err(|_| Error::Unsupported("column name is not valid UTF-8".into()))?;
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
    /// (`rows.Next()` returns false and the Go driver ignores `rows.Err()`).
    fn read_rows(&mut self, fields: &[Field], binary: bool) -> Result<Rows> {
        let mut rows = Vec::new();
        let mut err = None;
        loop {
            let data = self.read_packet()?;
            let first = data.first().copied().ok_or_else(malformed)?;
            let is_end = if binary {
                first != I_OK && first == I_EOF
            } else {
                first == I_EOF && data.len() <= MAX_PACKET_SIZE
            };
            if is_end {
                let status = self.end_status(&data)?;
                if status & STATUS_MORE_RESULTS_EXISTS != 0 {
                    return Err(Error::Unsupported("multiple result sets".into()));
                }
                break;
            }
            if first == I_ERR {
                err = Some(handle_error_packet(&data));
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
                    if self.parse_time {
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
        self.write_command(COM_QUERY, query.as_bytes())?;
        let n = self.read_result_set_header()?;
        if n == 0 {
            return Ok(Rows {
                columns: Vec::new(),
                rows: Vec::new(),
                err: None,
            });
        }
        let fields = self.read_columns(n)?;
        self.read_rows(&fields, false)
    }

    /// `db.Exec(query)` without arguments, results discarded.
    pub fn exec(&mut self, query: &str) -> Result<()> {
        let rows = self.query(query)?;
        match rows.err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// `db.Query(query, args...)` with string arguments: `database/sql` prepares the
    /// statement (go-sql-driver returns `driver.ErrSkip` for queries with arguments unless
    /// `interpolateParams`), executes it (binary result set) and closes it.
    pub(crate) fn query_args(&mut self, query: &str, args: &[&str]) -> Result<Rows> {
        self.write_command(COM_STMT_PREPARE, query.as_bytes())?;
        let data = self.read_packet()?;
        if data.first() != Some(&I_OK) {
            return Err(handle_error_packet(&data));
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
        // Closing the statement (`COM_STMT_CLOSE` has no response).
        let mut id = Vec::new();
        id.extend_from_slice(&stmt_id.to_le_bytes());
        let closed = self.write_command(COM_STMT_CLOSE, &id);
        let rows = result?;
        closed?;
        Ok(rows)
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
                if a.len() >= (64 << 20) / (args.len() + 1) {
                    return Err(Error::Unsupported("long data parameter".into()));
                }
                append_lenenc_str(&mut data, a.as_bytes());
            }
        }
        self.write_command(COM_STMT_EXECUTE, &data)?;
        let n = self.read_result_set_header()?;
        if n == 0 {
            return Ok(Rows {
                columns: Vec::new(),
                rows: Vec::new(),
                err: None,
            });
        }
        let fields = self.read_columns(n)?;
        self.read_rows(&fields, true)
    }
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
}
