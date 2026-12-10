//! lib/pq `conn.go`, `ssl.go`, `error.go` and `rows.go` for one connection: dial, SSL
//! negotiation (without TLS), startup and authentication, `Ping`, and queries with the
//! simple protocol (no arguments) or the extended protocol (`$n` arguments), all results in
//! text format, exactly as lib/pq sends and reads them.

use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use postgres_protocol::authentication::md5_hash;
use postgres_protocol::authentication::sasl::{ChannelBinding, ScramSha256};
use schema_rs::{Error, Result};

use crate::pq::config::{Config, Env, new_config};
use crate::pq::{go, unsupported};

/// lib/pq `ErrSSLNotSupported`.
const ERR_SSL_NOT_SUPPORTED: &str = "pq: SSL is not enabled on the server";

/// Type OIDs lib/pq reads in binary format from prepared statements (`decideColumnFormats`).
const BINARY_RESULT_OIDS: &[u32] = &[17, 20, 23, 21, 2950];

/// An `ErrorResponse` (lib/pq `*pq.Error`, the fields its `Error()` uses).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgError {
    pub severity: String,
    pub code: String,
    pub message: String,
    pub position: String,
}

impl PgError {
    fn parse(body: &[u8]) -> PgError {
        let mut e = PgError::default();
        let mut i = 0;
        while i < body.len() && body[i] != 0 {
            let t = body[i];
            i += 1;
            let end = body[i..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| i + p)
                .unwrap_or(body.len());
            let msg = String::from_utf8_lossy(&body[i..end]).into_owned();
            i = end + 1;
            match t {
                b'S' => e.severity = msg,
                b'C' => e.code = msg,
                b'M' => e.message = msg,
                b'P' => e.position = msg,
                _ => {}
            }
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

#[derive(Debug)]
enum Stream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Stream {
    fn set_timeouts(&self, t: Option<Duration>) -> std::io::Result<()> {
        match self {
            Stream::Tcp(s) => {
                s.set_read_timeout(t)?;
                s.set_write_timeout(t)
            }
            Stream::Unix(s) => {
                s.set_read_timeout(t)?;
                s.set_write_timeout(t)
            }
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            Stream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            Stream::Unix(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Tcp(s) => s.flush(),
            Stream::Unix(s) => s.flush(),
        }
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

/// A lib/pq connection.
#[derive(Debug)]
pub struct Conn {
    r: BufReader<Stream>,
}

/// Go `net.OpError` text for a failed connect, when the errno is one this port knows.
fn errno_text(e: &std::io::Error) -> Option<&'static str> {
    Some(match e.raw_os_error()? {
        2 => "no such file or directory",
        13 => "permission denied",
        101 => "network is unreachable",
        110 => "connection timed out",
        111 => "connection refused",
        113 => "no route to host",
        _ => return None,
    })
}

fn home(env: &Env) -> Result<String> {
    let h = env
        .vars
        .iter()
        .rev()
        .find(|(k, _)| k == "HOME")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    if h.is_empty() {
        return Err(unsupported(
            "home directory from os/user.Current is not ported",
        ));
    }
    Ok(h)
}

/// lib/pq `pqutil.Pgpass` + `pgpass.PasswordFromPgpass`.
fn password_from_pgpass(cfg: &Config, env: &Env) -> Result<String> {
    if !cfg.password.is_empty() {
        return Ok(cfg.password.clone());
    }
    let passfile = if cfg.passfile.is_empty() {
        datasource_rs::gopath::join(&[&home(env)?, ".pgpass"])
    } else {
        cfg.passfile.clone()
    };
    let Ok(meta) = std::fs::metadata(&passfile) else {
        return Ok(String::new());
    };
    // Go checks `Perm() & 0x77` (sic: hex) and warns on stderr.
    if meta.permissions().mode() & 0x77 != 0 {
        return Err(unsupported(
            "lib/pq prints a .pgpass permission warning (not ported)",
        ));
    }
    let Ok(data) = std::fs::read(&passfile) else {
        return Ok(String::new());
    };
    let host = cfg.host.as_str();
    let port = cfg.port.to_string();
    let socket = host.is_empty() || host.starts_with('/') || host.starts_with('@');
    for raw in data.split(|&b| b == b'\n') {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        if raw.len() > 64 * 1024 {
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

fn dial(cfg: &Config) -> Result<Stream> {
    let timeout = (cfg.connect_timeout_secs > 0)
        .then(|| Duration::from_secs(u64::try_from(cfg.connect_timeout_secs).unwrap_or(0)));
    let (network, address) = cfg.network();
    if network == "unix" {
        if cfg.abstract_socket() {
            return Err(unsupported("abstract UNIX sockets are not ported"));
        }
        return match UnixStream::connect(&address) {
            Ok(s) => Ok(Stream::Unix(s)),
            Err(e) => match errno_text(&e) {
                Some(t) => Err(go(format!("dial unix {address}: connect: {t}"))),
                None => Err(unsupported(format!("dial unix {address}: {e}"))),
            },
        };
    }
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for a in address
        .to_socket_addrs()
        .map_err(|e| unsupported(format!("resolving {address}: {e}")))?
    {
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    let mut first_err = None;
    for a in &addrs {
        let r = match timeout {
            Some(t) => TcpStream::connect_timeout(a, t),
            None => TcpStream::connect(a),
        };
        match r {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(Stream::Tcp(s));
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
            (_, Some(t)) => Err(go(format!("dial tcp {a}: connect: {t}"))),
            _ => Err(unsupported(format!("dial tcp {a}: {e}"))),
        },
        (_, e) => Err(unsupported(format!("dial tcp {address}: {e:?}"))),
    }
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

impl Conn {
    /// `sql.Open("postgres", dsn)` + `db.Ping()` with lib/pq: parse the DSN, connect
    /// (`Connector.open`), then `Ping` (`simpleQuery(";")`).
    pub fn open(dsn: &str) -> Result<Conn> {
        let env = Env::current()?;
        Self::open_with_env(dsn, &env)
    }

    /// [`Conn::open`] with an explicit environment.
    pub fn open_with_env(dsn: &str, env: &Env) -> Result<Conn> {
        let cfg = new_config(dsn, env)?;
        let mut conn = Self::connect(&cfg, env)?;
        if conn.simple_query(";").is_err() {
            return Err(unsupported(
                "Ping failed: database/sql retries (driver.ErrBadConn)",
            ));
        }
        Ok(conn)
    }

    /// lib/pq `Connector.open` for a single host.
    fn connect(cfg: &Config, env: &Env) -> Result<Conn> {
        let mut mode = cfg.ssl_mode.clone();
        loop {
            let mut cfg = cfg.clone();
            cfg.password = password_from_pgpass(&cfg, env)?;
            let stream = dial(&cfg)?;
            let timeout = (cfg.connect_timeout_secs > 0)
                .then(|| Duration::from_secs(u64::try_from(cfg.connect_timeout_secs).unwrap_or(0)));
            stream.set_timeouts(timeout).map_err(io_err)?;
            let mut conn = Conn {
                r: BufReader::new(stream),
            };
            match conn.ssl(&cfg, &mode, env) {
                Err(Error::Go(_)) if mode == "prefer" => {
                    mode = "disable".into();
                    continue;
                }
                Err(e) => return Err(e),
                Ok(()) => {}
            }
            match conn.startup(&cfg) {
                Err(Error::Go(_)) if mode == "allow" => {
                    mode = "require".into();
                    continue;
                }
                Err(e) => return Err(e),
                Ok(()) => {}
            }
            conn.r.get_ref().set_timeouts(None).map_err(io_err)?;
            return Ok(conn);
        }
    }

    /// lib/pq `conn.ssl` without TLS: the SSLRequest is answered; a server that agrees
    /// would need TLS, which is not ported (`Unsupported`).
    fn ssl(&mut self, cfg: &Config, mode: &str, env: &Env) -> Result<()> {
        if mode == "disable" || mode == "allow" {
            return Ok(());
        }
        // `ssl()` builds the tls.Config first: certificate files may be read (and fail).
        if cfg.ssl_inline || !cfg.ssl_root_cert.is_empty() || !cfg.ssl_key.is_empty() {
            return Err(unsupported(
                "TLS certificate settings need TLS (not ported)",
            ));
        }
        let pgdir = datasource_rs::gopath::join(&[&home(env)?, ".postgresql"]);
        let use_ssl = matches!(mode, "prefer" | "require" | "verify-ca" | "verify-full");
        let root = datasource_rs::gopath::join(&[&pgdir, "root.crt"]);
        if use_ssl && std::fs::metadata(&root).is_ok() {
            return Err(unsupported("~/.postgresql/root.crt needs TLS (not ported)"));
        }
        let cert = if cfg.ssl_cert.is_empty() {
            datasource_rs::gopath::join(&[&pgdir, "postgresql.crt"])
        } else {
            cfg.ssl_cert.clone()
        };
        match std::fs::metadata(&cert) {
            Ok(_) => return Err(unsupported("client certificate needs TLS (not ported)")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(20) => {}
            Err(e) => return Err(unsupported(format!("stat {cert}: {e}"))),
        }
        let mut req = Vec::with_capacity(8);
        req.extend_from_slice(&8i32.to_be_bytes());
        req.extend_from_slice(&80_877_103i32.to_be_bytes());
        self.send(&req)?;
        let mut b = [0u8; 1];
        self.r.read_exact(&mut b).map_err(io_err)?;
        if b[0] != b'S' {
            return Err(go(ERR_SSL_NOT_SUPPORTED));
        }
        Err(unsupported(
            "the server accepts SSL: TLS is not ported (pure-Rust TLS not wired)",
        ))
    }

    fn send(&mut self, b: &[u8]) -> Result<()> {
        let s = self.r.get_mut();
        s.write_all(b).map_err(io_err)?;
        s.flush().map_err(io_err)
    }

    fn recv_message(&mut self) -> Result<Msg> {
        let mut hdr = [0u8; 5];
        self.r.read_exact(&mut hdr).map_err(io_err)?;
        let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let len = usize::try_from(len)
            .ok()
            .and_then(|l| l.checked_sub(4))
            .ok_or_else(|| unsupported("bad message length"))?;
        let mut body = vec![0u8; len];
        self.r.read_exact(&mut body).map_err(io_err)?;
        Ok(Msg { t: hdr[0], body })
    }

    /// lib/pq `recv`: an ErrorResponse becomes the error, notices are skipped.
    fn recv(&mut self) -> Result<Msg> {
        loop {
            let m = self.recv_message()?;
            match m.t {
                b'E' => return Err(go(PgError::parse(&m.body).text(""))),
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
                b'N' | b'A' | b'S' => {}
                _ => return Ok(m),
            }
        }
    }

    /// lib/pq `startup` and `auth`.
    fn startup(&mut self, cfg: &Config) -> Result<()> {
        let mut b = Vec::new();
        b.extend_from_slice(&196_608i32.to_be_bytes());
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
                    if m.body.len() > 4 + 256 {
                        return Err(go(format!(
                            "pq: cancellation key longer than 256 bytes: {} bytes",
                            m.body.len() - 4
                        )));
                    }
                }
                b'S' => {}
                b'R' => self.auth(&m.body, cfg)?,
                b'Z' => return Ok(()),
                b'v' => {
                    return Err(unsupported(
                        "NegotiateProtocolVersion during startup is not ported",
                    ));
                }
                t => {
                    return Err(unsupported(format!(
                        "pq: unknown response for startup: {t:?}"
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
                let salt: [u8; 4] = body
                    .get(4..8)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| unsupported("short MD5 salt"))?;
                let h = md5_hash(cfg.user.as_bytes(), cfg.password.as_bytes(), salt);
                let mut p = Vec::new();
                put_cstr(&mut p, &h)?;
                let m = frame(b'p', &p)?;
                self.send(&m)
            }
            7 => Err(go(
                "pq: kerberos error: no GSSAPI provider registered (import github.com/lib/pq/auth/kerberos)",
            )),
            8 => Err(go("pq: GSSAPI protocol error")),
            10 => self.scram(cfg),
            code => Err(unsupported(format!(
                "authentication request {code} is not ported"
            ))),
        }
    }

    fn scram(&mut self, cfg: &Config) -> Result<()> {
        // lib/pq does not SASLprep the password; postgres-protocol does (and falls back to
        // the raw password when SASLprep fails). They differ only when SASLprep succeeds
        // and changes the password.
        if let Ok(prepped) = stringprep::saslprep(&cfg.password)
            && prepped != cfg.password.as_str()
        {
            return Err(unsupported(
                "SCRAM with a password SASLprep changes (lib/pq skips SASLprep)",
            ));
        }
        let mut sc = ScramSha256::new(cfg.password.as_bytes(), ChannelBinding::unsupported());
        let mut p = Vec::new();
        put_cstr(&mut p, "SCRAM-SHA-256")?;
        let first = sc.message().to_vec();
        let n = i32::try_from(first.len()).map_err(|_| unsupported("SCRAM message"))?;
        p.extend_from_slice(&n.to_be_bytes());
        p.extend_from_slice(&first);
        let m = frame(b'p', &p)?;
        self.send(&m)?;
        let m = self.recv()?;
        if m.t != b'R' || be_i32(&m.body, 0)? != 11 {
            return Err(unsupported("unexpected SCRAM response"));
        }
        sc.update(&m.body[4..])
            .map_err(|e| unsupported(format!("pq: SCRAM-SHA-256 error: {e}")))?;
        let m = frame(b'p', sc.message())?;
        self.send(&m)?;
        let m = self.recv()?;
        if m.t != b'R' || be_i32(&m.body, 0)? != 12 {
            return Err(unsupported("unexpected SCRAM final response"));
        }
        sc.finish(&m.body[4..])
            .map_err(|e| unsupported(format!("pq: SCRAM-SHA-256 error: {e}")))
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
        // postExecuteWorkaround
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
