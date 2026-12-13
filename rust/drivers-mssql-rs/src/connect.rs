//! go-mssqldb v1.11.2's `connect` (tds.go): dialing (SQL Server Browser instance lookup,
//! `tcpDialer.DialSqlConnection`), PRELOGIN, TLS (inside PRELOGIN packets, or first with
//! `encrypt=strict`), LOGIN7 with SQL Server, NTLM or federated (Azure AD) authentication,
//! routing ENVCHANGEs and the failover partner (`Driver.connect`), then `db.Ping()`.
//!
//! TLS is Go's `crypto/tls` from `crates/gohttp` (rustls on RustCrypto); the
//! `VerifyConnection` / `VerifyPeerCertificate` callbacks go-mssqldb installs
//! (`setupTLSCommonName`, `servercertificate`) are checked right after the handshake, with
//! Go's error texts.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use schema_rs::{Error, Result};

use crate::dsn::{Config, Encryption, Protocol, TlsSetup, quote};
use crate::ntlm;
use crate::tds::{
    Conn, DEFAULT_PACKET_SIZE, DRIVER_VERSION, ENCRYPT_NOT_SUP, ENCRYPT_OFF, ENCRYPT_ON,
    ENCRYPT_STRICT, Negotiated, PACK_FEDAUTH_TOKEN, PACK_LOGIN7, PACK_PRELOGIN, PACK_REPLY,
    PACK_SSPI, ReadError, SessionState, Token, VER_TDS74, VER_TDS80, go_error, io_err, malformed,
    parse_response, random_bytes, ucs2,
};

/// The byte stream under the TDS packets.
pub(crate) enum Transport {
    Plain(TcpStream),
    /// Go's `crypto/tls` from `gohttp` (verifying setups).
    GoTls(Box<gohttp::tls::Conn<TdsSock>>),
    /// rustls with `InsecureSkipVerify` semantics (`crate::tls`).
    Rustls(Box<rustls::StreamOwned<rustls::ClientConnection, TdsSock>>),
    Closed,
}

impl Transport {
    pub(crate) fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        match self {
            Transport::Plain(s) => s.write_all(b).and_then(|_| s.flush()),
            Transport::GoTls(s) => s.write_all(b).and_then(|_| s.flush()),
            Transport::Rustls(s) => s.write_all(b).and_then(|_| s.flush()),
            Transport::Closed => Err(std::io::Error::other("connection closed")),
        }
    }

    /// outbuf.afterFirst: back to the raw TCP connection.
    pub(crate) fn downgrade(&mut self) {
        let sock = match std::mem::replace(self, Transport::Closed) {
            Transport::GoTls(mut s) => s.get_mut().tcp.take(),
            Transport::Rustls(mut s) => s.sock.tcp.take(),
            other => {
                *self = other;
                return;
            }
        };
        if let Some(sock) = sock {
            *self = Transport::Plain(sock);
        }
    }

    fn read_some(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Transport::Plain(s) => s.read(b),
            Transport::GoTls(s) => s.read(b),
            Transport::Rustls(s) => s.read(b),
            Transport::Closed => Ok(0),
        }
    }

    /// The TCP socket's addresses (under TLS too).
    fn addrs(&self) -> Addrs {
        match self {
            Transport::Plain(s) => addrs_of(s),
            Transport::GoTls(s) => s.get_ref().addrs,
            Transport::Rustls(s) => s.sock.addrs,
            Transport::Closed => None,
        }
    }

    /// Go's text of a failed `op` (`read` / `write`) on the connection: the text a Go
    /// layer below put in (`GoIoError`), else the socket's `net.OpError`.
    pub(crate) fn io_error(&self, op: &str, e: &std::io::Error) -> Error {
        if let Some(g) = e
            .get_ref()
            .and_then(|x| x.downcast_ref::<gohttp::tls::GoIoError>())
        {
            return match &g.0 {
                gohttp::Error::Go(t) => Error::Go(t.clone()),
                gohttp::Error::Unsupported(r) => Error::Unsupported(r.clone()),
            };
        }
        if let Some(t) = crate::tls::handshake_error_text(e) {
            return Error::Go(t);
        }
        op_error(self.addrs(), op, e)
    }

    /// `io.ReadFull` with Go's texts: `EOF` when nothing was read, `unexpected EOF` when
    /// part was, the socket's error otherwise.
    pub(crate) fn read_full(&mut self, b: &mut [u8]) -> std::result::Result<(), Error> {
        let mut got = 0;
        while got < b.len() {
            match self.read_some(&mut b[got..]) {
                Ok(0) => {
                    return Err(Error::Go(
                        if got == 0 { "EOF" } else { "unexpected EOF" }.into(),
                    ));
                }
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(self.io_error("read", &e)),
            }
        }
        Ok(())
    }
}

/// The ADAL token provider: (server SPN, STS URL) -> access token, or Go's error.
pub type TokenProvider = Box<dyn FnMut(&str, &str) -> Result<String>>;

/// Federated authentication (go-mssqldb `featureExtFedAuth` with the connector's provider).
pub enum FedAuth {
    /// `FedAuthLibrarySecurityToken`: the token goes in LOGIN7.
    SecurityToken(String),
    /// `FedAuthLibraryADAL` with its workflow: the provider gets the server SPN and the STS
    /// URL of the server's FEDAUTHINFO and returns the access token (or Go's error).
    Adal {
        workflow: u8,
        provider: TokenProvider,
    },
}

impl std::fmt::Debug for FedAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FedAuth::SecurityToken(_) => f.write_str("FedAuth::SecurityToken"),
            FedAuth::Adal { workflow, .. } => write!(f, "FedAuth::Adal({workflow})"),
        }
    }
}

const FED_AUTH_LIBRARY_SECURITY_TOKEN: u8 = 0x01;
const FED_AUTH_LIBRARY_ADAL: u8 = 0x02;

type Addrs = Option<(std::net::SocketAddr, std::net::SocketAddr)>;

fn addrs_of(tcp: &TcpStream) -> Addrs {
    Some((tcp.local_addr().ok()?, tcp.peer_addr().ok()?))
}

/// Go's `net.OpError` text of a failed read or write on a connection with these addresses.
/// (A connected socket always has both addresses: getsockname/getpeername on it cannot
/// fail; the unspecified address stands in should the OS refuse.)
fn op_error(addrs: Addrs, op: &str, e: &std::io::Error) -> Error {
    let unspecified = std::net::SocketAddr::from(([0, 0, 0, 0], 0));
    let (l, r) = addrs.unwrap_or((unspecified, unspecified));
    let prefix = format!(
        "{op} tcp {}->{}",
        gonet::ip::sockaddr_string(&l),
        gonet::ip::sockaddr_string(&r)
    );
    if gonet::is_deadline_error(e) {
        return Error::Go(format!("{prefix}: i/o timeout"));
    }
    match e.raw_os_error() {
        Some(n) => Error::Go(format!(
            "{prefix}: {}: {}",
            gonet::io_syscall(op),
            gonet::errno::errno_text(n)
        )),
        None => Error::Go(format!("{prefix}: {e}")),
    }
}

fn go_io(e: Error) -> std::io::Error {
    let g = match e {
        Error::Go(m) => gohttp::Error::Go(m),
        Error::Unsupported(r) => gohttp::Error::Unsupported(r),
    };
    std::io::Error::other(gohttp::tls::GoIoError(g))
}

/// go-mssqldb's `passthroughConn` over `tlsHandshakeConn` (a `tdsBuffer`): during the
/// handshake TLS records travel in PRELOGIN packets (a write starts a packet, the next read
/// sends it; a read reads within one TDS message); `raw` afterwards, or from the start with
/// `encrypt=strict`.
pub(crate) struct TdsSock {
    pub(crate) tcp: Option<TcpStream>,
    pub(crate) addrs: Addrs,
    packet_size: usize,
    pub(crate) raw: bool,
    pending: Option<Vec<u8>>,
    continue_read: bool,
    inbuf: Vec<u8>,
    inpos: usize,
    final_packet: bool,
    /// The plaintext handshake messages, while the `tls-unique` channel binding is computed
    /// (`cbt`).
    pub(crate) transcript: Option<crate::cbt::Transcript>,
}

impl TdsSock {
    fn new(tcp: TcpStream, packet_size: usize, raw: bool) -> TdsSock {
        TdsSock {
            addrs: addrs_of(&tcp),
            tcp: Some(tcp),
            packet_size,
            raw,
            pending: None,
            continue_read: false,
            inbuf: Vec::new(),
            inpos: 0,
            final_packet: false,
            transcript: None,
        }
    }

    fn tcp(&mut self) -> std::io::Result<&mut TcpStream> {
        self.tcp
            .as_mut()
            .ok_or_else(|| std::io::Error::other("connection closed"))
    }

    /// `tlsHandshakeConn.FinishPacket`: send the pending PRELOGIN packet(s).
    pub(crate) fn finish_packet(&mut self) -> std::io::Result<bool> {
        let Some(data) = self.pending.take() else {
            return Ok(false);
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
        let addrs = self.addrs;
        let tcp = self.tcp()?;
        if let Err(e) = tcp.write_all(&out).and_then(|_| tcp.flush()) {
            return Err(go_io(op_error(addrs, "write", &e)));
        }
        Ok(true)
    }

    /// `tdsBuffer.readNextPacket`: Go's error (an `io.ReadFull` error or a size check).
    fn read_next_packet(&mut self) -> std::result::Result<u8, Error> {
        let packet_size = self.packet_size;
        let tcp = self
            .tcp
            .as_mut()
            // Only after the handshake hands the socket on; no read follows then.
            .ok_or_else(|| Error::Go("use of closed network connection".into()))?;
        let addrs = self.addrs;
        let mut h = [0u8; 8];
        read_full(tcp, addrs, &mut h)?;
        let size = usize::from(u16::from_be_bytes([h[2], h[3]]));
        if size > packet_size {
            return Err(Error::Go(
                "invalid packet size, it is longer than buffer size".into(),
            ));
        }
        if size < 8 {
            return Err(Error::Go(
                "invalid packet size, it is shorter than header size".into(),
            ));
        }
        let mut body = vec![0u8; size - 8];
        read_full(tcp, addrs, &mut body)?;
        self.inbuf = body;
        self.inpos = 0;
        self.final_packet = h[1] != 0;
        Ok(h[0])
    }
}

/// `io.ReadFull` on a TCP connection with Go's error texts.
fn read_full(tcp: &mut TcpStream, addrs: Addrs, buf: &mut [u8]) -> std::result::Result<(), Error> {
    let mut got = 0;
    while got < buf.len() {
        match tcp.read(&mut buf[got..]) {
            Ok(0) => {
                return Err(Error::Go(
                    if got == 0 { "EOF" } else { "unexpected EOF" }.into(),
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(op_error(addrs, "read", &e)),
        }
    }
    Ok(())
}

impl Read for TdsSock {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.read_tls(buf)?;
        if let Some(t) = &mut self.transcript {
            t.feed(true, &buf[..n]);
        }
        Ok(n)
    }
}

impl TdsSock {
    fn read_tls(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.raw {
            // Raw errors: gohttp formats them with `addrs` as Go's net.OpError.
            return self.tcp()?.read(buf);
        }
        // Go's crypto/tls buffers its handshake writes until it has read the server's whole
        // flight (one TDS message); rustls writes as it goes (e.g. TLS 1.3's compatibility
        // ChangeCipherSpec), so a write is only sent once the message is consumed.
        let consumed = !self.continue_read || self.inpos >= self.inbuf.len();
        if consumed && self.finish_packet()? {
            self.continue_read = false;
        }
        if !self.continue_read {
            let ptype = self.read_next_packet().map_err(|e| match e {
                Error::Go(m) => go_io(Error::Go(format!("cannot read handshake packet: {m}"))),
                u => go_io(u),
            })?;
            // Older endpoints send back header type 4 instead of 18.
            if ptype != PACK_PRELOGIN && ptype != PACK_REPLY {
                return Err(go_io(Error::Go(format!(
                    "unexpected packet {ptype}, expecting prelogin"
                ))));
            }
            self.continue_read = true;
        }
        // tdsBuffer.Read: within the message, EOF after its last packet.
        if self.inpos >= self.inbuf.len() {
            if self.final_packet {
                return Ok(0);
            }
            self.read_next_packet().map_err(go_io)?;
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
            let n = self.tcp()?.write(buf)?;
            if let Some(t) = &mut self.transcript {
                t.feed(false, &buf[..n]);
            }
            return Ok(n);
        }
        if let Some(t) = &mut self.transcript {
            t.feed(false, buf);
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
    fn addrs(&self) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
        self.addrs
    }
    fn set_read_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        match &self.tcp {
            Some(s) => s.set_read_timeout(t),
            None => Ok(()),
        }
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> std::io::Result<()> {
        match &self.tcp {
            Some(s) => s.set_write_timeout(t),
            None => Ok(()),
        }
    }
}

fn gonet_err(e: gonet::Error) -> Error {
    match e {
        gonet::Error::Go(t) => Error::Go(t),
        gonet::Error::Unsupported(t) => Error::Unsupported(t),
    }
}

/// go-mssqldb `tcpDialer.DialSqlConnection` within the dial context (`deadline`): the host
/// as an IP (`net.ParseIP`) or `net.LookupIP` (its `DNSError` returned as is), then each
/// address with `net.Dialer.DialContext` (in turn, or all at once with
/// `multiSubnetFailover` and several addresses); failure is `wrapConnErr`.
fn dial_tcp(cfg: &Config, deadline: Instant) -> Result<TcpStream> {
    let port = if cfg.port == 0 { 1433 } else { cfg.port };
    let ips = match gonet::ip::parse_addr(&cfg.host) {
        Some((ip, zone)) if zone.is_empty() => vec![ip],
        _ => gonet::Dialer::default()
            .lookup_ip(&cfg.host)
            .map_err(gonet_err)?,
    };
    let dialer = || gonet::Dialer {
        timeout: Some(deadline.saturating_duration_since(Instant::now())),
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
    // Parallel dials: the first connection wins. Go reports the error that arrives last
    // (a race); the port reports the error of the last address in dial order, one of Go's
    // outcomes (deterministic, ADR-026).
    let (tx, rx) = std::sync::mpsc::channel();
    for (i, ip) in ips.iter().enumerate() {
        let (tx, d, a) = (tx.clone(), dialer(), addr(ip));
        std::thread::spawn(move || {
            let _ = tx.send((i, d.dial("tcp", &a)));
        });
    }
    drop(tx);
    let mut errs = Vec::new();
    for (i, r) in rx {
        match r {
            Ok(s) => return Ok(s),
            Err(e) => errs.push((i, e)),
        }
    }
    errs.sort_by_key(|(i, _)| *i);
    match errs.pop() {
        Some((_, gonet::Error::Go(t))) => Err(wrap(&t)),
        Some((_, gonet::Error::Unsupported(t))) => Err(Error::Unsupported(t)),
        None => Err(wrap("%!w(<nil>)")),
    }
}

/// Go `strconv.QuoteToASCII` of a byte string.
fn quote_to_ascii(s: &[u8]) -> String {
    let mut out = String::from("\"");
    let mut i = 0;
    while i < s.len() {
        let (c, w) = match std::str::from_utf8(&s[i..(i + 4).min(s.len())])
            .map(|t| t.chars().next())
            .or_else(|e| std::str::from_utf8(&s[i..i + e.valid_up_to()]).map(|t| t.chars().next()))
        {
            Ok(Some(c)) => (Some(c), c.len_utf8()),
            _ => (None, 1),
        };
        match c {
            None => out.push_str(&format!("\\x{:02x}", s[i])),
            Some('"') => out.push_str("\\\""),
            Some('\\') => out.push_str("\\\\"),
            Some('\x07') => out.push_str("\\a"),
            Some('\x08') => out.push_str("\\b"),
            Some('\x0c') => out.push_str("\\f"),
            Some('\n') => out.push_str("\\n"),
            Some('\r') => out.push_str("\\r"),
            Some('\t') => out.push_str("\\t"),
            Some('\x0b') => out.push_str("\\v"),
            Some(c) if (' '..='~').contains(&c) => out.push(c),
            Some(c) if (c as u32) < 0x80 => out.push_str(&format!("\\x{:02x}", c as u32)),
            Some(c) if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            Some(c) => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
        i += w;
    }
    out.push('"');
    out
}

/// `stringForInstanceNameComparison`.
fn instance_key(s: &[u8]) -> String {
    quote_to_ascii(s)
        .replace("\\u00", "\\x")
        .replace("\\u", "\\x")
}

/// Go `strings.ToUpper` (simple per-rune mapping, as Go's tables give it).
fn go_to_upper(s: &str) -> Result<String> {
    Ok(azidentity::gostr::to_upper(s))
}

/// `strings.ToUpper` of Go bytes: each byte that does not start a valid UTF-8 sequence
/// becomes U+FFFD (`strings.Map`), the rest is upper-cased rune by rune.
fn go_to_upper_bytes(b: &[u8]) -> Result<Vec<u8>> {
    if let Ok(t) = std::str::from_utf8(b) {
        return Ok(go_to_upper(t)?.into_bytes());
    }
    let mut s = String::with_capacity(b.len() + 8);
    let mut i = 0;
    while i < b.len() {
        let w = match b[i] {
            0x00..=0x7f => 1,
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => 0,
        };
        match b.get(i..i + w).and_then(|c| std::str::from_utf8(c).ok()) {
            Some(c) if w > 0 => {
                s.push_str(c);
                i += w;
            }
            _ => {
                s.push(char::REPLACEMENT_CHARACTER);
                i += 1;
            }
        }
    }
    Ok(go_to_upper(&s)?.into_bytes())
}

/// The SQL Server Browser reply (`parseInstances` / `parseDAC`): instance name -> port.
type BrowserData = Vec<(Vec<u8>, Option<Vec<u8>>)>;

/// `getInstances`: a UDP query to `host:1434`; every failure gives no instances (go-mssqldb
/// only logs it).
fn get_instances(cfg: &Config, deadline: Instant) -> Result<BrowserData> {
    let dac = cfg.protocol == Protocol::Admin;
    // DialContext("udp", JoinHostPort(host, "1434")): a zoned IPv6 literal keeps its zone.
    let (ip, zone) = match gonet::ip::parse_addr(&cfg.host) {
        Some((ip, zone)) => (ip, zone),
        None => match gonet::Dialer::default().lookup_ip(&cfg.host) {
            Ok(ips) => match ips.into_iter().next() {
                Some(ip) => (ip, String::new()),
                None => return Ok(Vec::new()),
            },
            Err(gonet::Error::Go(_)) => return Ok(Vec::new()),
            Err(gonet::Error::Unsupported(t)) => return Err(Error::Unsupported(t)),
        },
    };
    let target = gonet::ip::socket_addr(&ip, &zone, 1434);
    let bind: std::net::SocketAddr = if ip.is4() {
        "0.0.0.0:0".parse().map_err(|_| malformed("bind"))?
    } else {
        "[::]:0".parse().map_err(|_| malformed("bind"))?
    };
    let Ok(sock) = UdpSocket::bind(bind) else {
        return Ok(Vec::new());
    };
    if sock.connect(target).is_err() {
        return Ok(Vec::new());
    }
    let msg: Vec<u8> = if dac {
        let mut m = vec![0x0f, 1];
        m.extend_from_slice(cfg.instance.as_bytes());
        m.push(0);
        m
    } else {
        vec![0x03]
    };
    if sock.send(&msg).is_err() {
        return Ok(Vec::new());
    }
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() || sock.set_read_timeout(Some(left)).is_err() {
        return Ok(Vec::new());
    }
    let mut resp = vec![0u8; if dac { 7 } else { 16 * 1024 - 1 }];
    let n = loop {
        match sock.recv(&mut resp) {
            Ok(n) => break n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Ok(Vec::new()),
        }
    };
    let msg = &resp[..n];
    if dac {
        // parseDAC
        if msg.len() == 6 && msg[0] == 5 && u16::from_le_bytes([msg[1], msg[2]]) == 6 && msg[3] == 1
        {
            let port = u16::from_le_bytes([msg[4], msg[5]]);
            if port != 0 {
                let name = go_to_upper(&cfg.instance)?.into_bytes();
                return Ok(vec![(name, Some(port.to_string().into_bytes()))]);
            }
        }
        return Ok(Vec::new());
    }
    // parseInstances: `InstanceName;x;tcp;1433;;...`, keyed by the upper-cased name.
    let mut results: BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, Vec<u8>>> = BTreeMap::new();
    if msg.len() > 3 && msg[0] == 5 {
        let mut dict: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut name: Option<Vec<u8>> = None;
        for token in msg[3..].split(|&b| b == b';') {
            if let Some(k) = name.take() {
                dict.insert(k, token.to_vec());
            } else {
                if token.is_empty() {
                    if dict.is_empty() {
                        break;
                    }
                    let inst = dict.get(&b"InstanceName"[..]).cloned().unwrap_or_default();
                    let key = go_to_upper_bytes(&inst)?;
                    results.insert(key, std::mem::take(&mut dict));
                    continue;
                }
                name = Some(token.to_vec());
            }
        }
    }
    Ok(results
        .into_values()
        .filter_map(|d| {
            let inst = d.get(&b"InstanceName"[..])?.clone();
            Some((inst, d.get(&b"tcp"[..]).cloned()))
        })
        .chain(std::iter::empty())
        .collect())
}

/// `tcpDialer.ParseBrowserData` over the instances (a map whose entries lacking
/// `InstanceName` never match).
fn parse_browser_data(data: &BrowserData, cfg: &mut Config) -> Result<()> {
    let mut port_text = None;
    if !data.is_empty() {
        cfg.instance = go_to_upper(&cfg.instance)?;
        let want = instance_key(cfg.instance.as_bytes());
        for (inst, tcp) in data {
            if instance_key(inst) == want {
                port_text = Some(tcp.clone().unwrap_or_default());
                break;
            }
        }
    }
    let Some(text) = port_text else {
        return Err(Error::Go(format!(
            "no instance matching '{}' returned from host '{}'",
            cfg.instance, cfg.host
        )));
    };
    // A port that is not UTF-8 fails ParseUint like any other bad text; its bytes are
    // printed as Go prints them (ADR-018 escapes).
    let text = schema_rs::gostr::from_go_bytes(&text).into_owned();
    match crate::dsn::parse_uint(&text, true, 16)? {
        Ok(p) => {
            cfg.port = p as u16;
            Ok(())
        }
        Err(e) => Err(Error::Go(format!(
            "invalid tcp port returned from Sql Server Browser '{text}': {e}"
        ))),
    }
}

/// `dialConnection` for the tcp / admin protocol.
fn dial_connection(cfg: &mut Config, deadline: Instant) -> Result<TcpStream> {
    if !cfg.instance.is_empty() && cfg.port == 0 {
        let data = get_instances(cfg, deadline)?;
        parse_browser_data(&data, cfg)?;
    }
    dial_tcp(cfg, deadline)
}

/// The fields of a PRELOGIN response (`readPrelogin`), with Go's errors.
fn read_prelogin(conn: &mut Conn) -> Result<BTreeMap<u8, Vec<u8>>> {
    let (ptype, b) = conn.read_message().map_err(|e| match e {
        ReadError::Packet(m) => Error::Go(m.to_string()),
        ReadError::Other(e) => e,
    })?;
    if ptype != PACK_REPLY {
        return Err(Error::Go(
            "invalid respones, expected packet type 4, PRELOGIN RESPONSE".into(),
        ));
    }
    if b.is_empty() {
        return Err(Error::Go(
            "invalid empty PRELOGIN response, it must contain at least one byte".into(),
        ));
    }
    let bad = || Error::Go("invalid buffer, invalid prelogin option".into());
    let mut off = 0;
    let mut out = BTreeMap::new();
    loop {
        let Some(&token) = b.get(off) else {
            return Err(bad());
        };
        if token == 0xFF {
            break;
        }
        if off + 5 >= b.len() {
            return Err(bad());
        }
        let start = usize::from(u16::from_be_bytes([b[off + 1], b[off + 2]]));
        let len = usize::from(u16::from_be_bytes([b[off + 3], b[off + 4]]));
        if token != 5 {
            if start + len > b.len() || start >= b.len() {
                return Err(bad());
            }
            out.insert(token, b[start..start + len].to_vec());
        }
        off += 5;
    }
    Ok(out)
}

impl Conn {
    /// Dial, PRELOGIN, TLS, LOGIN7 (go-mssqldb `Driver.connect`), then `select 1;`
    /// (`db.Ping()`), with SQL Server or NTLM (`DOMAIN\user`) authentication.
    pub fn connect(cfg: &Config) -> Result<Conn> {
        Self::connect_with(cfg, None)
    }

    /// [`Conn::connect`] with federated authentication (go-mssqldb's `Connector` from
    /// `NewSecurityTokenConnector` / `NewActiveDirectoryTokenConnector`).
    pub fn connect_with(cfg: &Config, mut fedauth: Option<&mut FedAuth>) -> Result<Conn> {
        let mut conn = match connect_session(cfg.clone(), fedauth.as_deref_mut()) {
            Ok(c) => c,
            Err(Error::Go(e)) if !cfg.failover_partner.is_empty() => {
                // failoverPartnerParams: the partner host (and port), same TLS config.
                let _ = e;
                let mut fo = cfg.clone();
                fo.host.clone_from(&cfg.failover_partner);
                if cfg.failover_port != 0 {
                    fo.port = cfg.failover_port;
                }
                connect_session(fo, fedauth)?
            }
            Err(e) => return Err(e),
        };
        conn.exec("select 1;")?;
        Ok(conn)
    }
}

/// go-mssqldb `connect`: one session, following routing ENVCHANGEs.
fn connect_session(mut p: Config, mut fedauth: Option<&mut FedAuth>) -> Result<Conn> {
    let packet_size = match p.packet_size {
        0 => DEFAULT_PACKET_SIZE,
        n => usize::from(n.clamp(512, 32767)),
    };
    // ADR-031: after a rustls handshake the server refused for lack of a shared cipher suite
    // (a TLS 1.2 server with only CBC suites, which Go's ClientHello offers), the session is
    // opened again (dial, PRELOGIN) and the handshake made with Go's ClientHello (tlskit).
    // Go makes one connection; the server sees two.
    let mut force_tlskit = false;
    loop {
        let dt = if p.dial_timeout.is_zero() {
            Duration::from_secs(15)
        } else {
            p.dial_timeout
        };
        let deadline = Instant::now() + dt;
        let stream = dial_connection(&mut p, deadline)?;
        let _ = stream.set_nodelay(true);
        if !p.conn_timeout.is_zero() {
            stream
                .set_read_timeout(Some(p.conn_timeout))
                .map_err(io_err)?;
            stream
                .set_write_timeout(Some(p.conn_timeout))
                .map_err(io_err)?;
        }
        let mut conn = Conn {
            transport: Transport::Plain(stream),
            packet_size,
            downgrade_after_first: false,
            reset_session: false,
            negotiated: Negotiated::None,
            always_encrypted: false,
        };
        let mut tls_version = 0u16;
        let mut tls_unique: Option<[u8; 12]> = None;
        let strict = p.encryption == Encryption::Strict;
        if strict {
            let setup = p.tls.clone().unwrap_or_else(|| default_tls(&p.host));
            let mut again = false;
            match conn.tls_handshake(&setup, true, force_tlskit, &mut again) {
                Ok(v) => (tls_version, tls_unique) = v,
                Err(_) if again => {
                    force_tlskit = true;
                    continue;
                }
                Err(e) => return Err(e),
            }
            conn.negotiated = Negotiated::Full;
        }

        // PRELOGIN
        let encrypt = match p.encryption {
            Encryption::Disabled => ENCRYPT_NOT_SUP,
            Encryption::Required => ENCRYPT_ON,
            Encryption::Off => ENCRYPT_OFF,
            Encryption::Strict => ENCRYPT_STRICT,
        };
        let v = DRIVER_VERSION;
        let mut instance = p.instance.as_bytes().to_vec();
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
        if !p.no_trace_id {
            let mut trace = random_bytes(32);
            trace.extend_from_slice(&[0, 0, 0, 0]);
            fields.push((5, trace));
        }
        if fedauth.is_some() {
            fields.push((6, vec![1]));
        }
        let mut body = Vec::new();
        let mut offset = (5 * fields.len() + 1) as u16;
        for (k, v) in &fields {
            body.push(*k);
            body.extend_from_slice(&offset.to_be_bytes());
            body.extend_from_slice(&(v.len() as u16).to_be_bytes());
            offset = offset.wrapping_add(v.len() as u16);
        }
        body.push(0xFF);
        for (_, v) in &fields {
            body.extend_from_slice(v);
        }
        conn.send_message(PACK_PRELOGIN, &body)?;
        let resp = read_prelogin(&mut conn)?;

        // interpretPreloginResponse
        let mut fed_auth_echo = false;
        if let Some(f) = resp.get(&6) {
            if f.len() != 1 {
                return Err(Error::Go(format!(
                    "federated authentication flag length should be 1: is {}",
                    f.len()
                )));
            }
            fed_auth_echo = f[0] != 0;
        } else if matches!(fedauth.as_deref(), Some(FedAuth::Adal { workflow, .. }) if *workflow > 0)
        {
            return Err(Error::Go(
                "federated authentication is not supported by the server".into(),
            ));
        }
        let Some(enc) = resp.get(&1) else {
            return Err(Error::Go("encrypt negotiation failed".into()));
        };
        // resp[PreloginENCRYPTION][0] of an empty option: Go panics (D7).
        let Some(&server_encrypt) = enc.first() else {
            return Err(Error::Unsupported(godiag::crash::index_out_of_range(0, 0)));
        };
        if p.encryption == Encryption::Required
            && (server_encrypt == ENCRYPT_NOT_SUP || server_encrypt == ENCRYPT_OFF)
        {
            return Err(Error::Go("server does not support encryption".into()));
        }
        if !strict && server_encrypt != ENCRYPT_NOT_SUP {
            let setup = p.tls.clone().unwrap_or_else(|| default_tls(&p.host));
            let mut again = false;
            match conn.tls_handshake(&setup, false, force_tlskit, &mut again) {
                Ok(v) => (tls_version, tls_unique) = v,
                Err(_) if again => {
                    force_tlskit = true;
                    continue;
                }
                Err(e) => return Err(e),
            }
            if server_encrypt == ENCRYPT_OFF {
                conn.downgrade_after_first = true;
                conn.negotiated = Negotiated::LoginOnly;
            } else {
                conn.negotiated = Negotiated::Full;
            }
        }

        // integratedauth.GetIntegratedAuthenticator
        let mut auth = match p.params.get("authenticator").map(String::as_str) {
            None => ntlm::get_auth(&p.user, &p.password, &p.workstation).ok(),
            Some("ntlm") => Some(ntlm::get_auth(&p.user, &p.password, &p.workstation)?),
            Some(other) => return Err(Error::Go(format!("provider {other} not found"))),
        };
        // GenerateCBTFromTLSConnState + SetChannelBinding: TLS 1.2 binds `tls-unique` (TLS 1.3
        // and no TLS bind nothing, as in go-mssqldb).
        if let Some(a) = auth.as_mut().filter(|_| p.epa_enabled)
            && tls_version != 0
            && tls_version != 0x0304
        {
            // Every handshake gives the master secret (rustls' or gohttp's key log), so
            // `tls_unique` is known for TLS 1.0-1.2; an empty one is Go's for a resumed
            // session (never: no session cache).
            a.channel_binding = crate::cbt::ntlm_binding(&tls_unique.unwrap_or_default());
        }

        // prepareLogin + sendLogin
        let mut feature_ext = Vec::new();
        let mut sspi = Vec::new();
        let mut sql_auth = true;
        match fedauth.as_deref() {
            Some(FedAuth::SecurityToken(token)) => {
                let tok = ucs2(token);
                let mut d = vec![(FED_AUTH_LIBRARY_SECURITY_TOKEN << 1) | u8::from(fed_auth_echo)];
                d.extend_from_slice(&(tok.len() as u32).to_le_bytes());
                d.extend_from_slice(&tok);
                feature_ext = d;
                sql_auth = false;
            }
            Some(FedAuth::Adal { workflow, .. }) => {
                feature_ext = vec![
                    (FED_AUTH_LIBRARY_ADAL << 1) | u8::from(fed_auth_echo),
                    *workflow,
                ];
                sql_auth = false;
            }
            None => {
                if let Some(a) = &auth {
                    sspi = a.initial_bytes();
                    sql_auth = false;
                }
            }
        }
        // featureExts: FEDAUTH (its data above) and, with columnencryption, COLUMNENCRYPTION.
        let mut exts: Vec<(u8, &[u8])> = Vec::new();
        if fedauth.is_some() {
            exts.push((0x02, &feature_ext));
        }
        if p.column_encryption {
            exts.push((FEATURE_COLUMN_ENCRYPTION, &[0x01]));
        }
        let feature_ext = if exts.is_empty() {
            Vec::new()
        } else {
            feature_exts(&exts)
        };
        let login = login_packet(&p, packet_size, sql_auth, &sspi, &feature_ext)?;
        conn.send_message(PACK_LOGIN7, &login)?;

        let mut sess = SessionState {
            packet_size: conn.packet_size,
            routed: None,
            always_encrypted: false,
        };
        let mut logged_in = false;
        while !logged_in {
            let (_, msg) = conn.read_message().map_err(ReadError::unsupported)?;
            let toks = parse_response(&msg, &mut sess)?;
            conn.packet_size = sess.packet_size;
            for t in toks {
                match t {
                    Token::LoginAck => logged_in = true,
                    Token::Done { status, errors } => {
                        if status & crate::tds::DONE_ERROR != 0 || !errors.is_empty() {
                            return Err(Error::Go(go_error(&errors, "login error: ")));
                        }
                    }
                    // nextToken turns the ServerError token into the returned error.
                    Token::ServerError => {
                        return Err(Error::Go("SQL Server had internal error".into()));
                    }
                    Token::Sspi(challenge) => {
                        // auth.NextBytes on a nil authenticator: Go panics (D7).
                        let Some(a) = &auth else {
                            return Err(Error::Unsupported(godiag::crash::nil_dereference()));
                        };
                        let reply = a.next_bytes(&challenge)?;
                        if !reply.is_empty() {
                            conn.send_message(PACK_SSPI, &reply)?;
                        }
                    }
                    Token::FedAuthInfo { sts_url, spn } => {
                        if let Some(FedAuth::Adal { provider, .. }) = fedauth.as_deref_mut() {
                            let token = provider(&spn, &sts_url)?;
                            let tok = ucs2(&token);
                            let mut d = ((4 + tok.len()) as u32).to_le_bytes().to_vec();
                            d.extend_from_slice(&(tok.len() as u32).to_le_bytes());
                            d.extend_from_slice(&tok);
                            conn.send_message(PACK_FEDAUTH_TOKEN, &d)?;
                        }
                    }
                    Token::Columns(_) | Token::Row(_) => {}
                }
            }
        }
        conn.always_encrypted = sess.always_encrypted;
        let Some((server, port)) = sess.routed else {
            return Ok(conn);
        };
        // Routed: reconnect to `server` (`host\instance`) and `port`.
        drop(conn);
        match server.split_once('\\') {
            Some((h, i)) => {
                p.host = h.to_string();
                p.instance = i.to_string();
            }
            None => p.host = server,
        }
        p.port = port;
        if !p.host_in_certificate_provided
            && let Some(t) = p.tls.as_mut()
        {
            t.server_name.clone_from(&p.host);
        }
    }
}

/// `msdsn.SetupTLS("", "", false, host, "")`: the config when `encrypt=disable` left none.
fn default_tls(host: &str) -> TlsSetup {
    TlsSetup {
        server_name: host.to_string(),
        ..TlsSetup::default()
    }
}

/// One FEDAUTH feature extension and the terminator (`featureExts.toBytes`).
#[cfg(test)]
fn fed_auth_feature(data: &[u8]) -> Vec<u8> {
    feature_exts(&[(0x02, data)])
}

/// `featureExts.toBytes`: each (id, data), then the terminator. Go ranges over a map; the
/// port writes FEDAUTH before COLUMNENCRYPTION (one of Go's orders, ADR-026).
fn feature_exts(exts: &[(u8, &[u8])]) -> Vec<u8> {
    let mut d = Vec::new();
    for (id, data) in exts {
        d.push(*id);
        d.extend_from_slice(&(data.len() as u32).to_le_bytes());
        d.extend_from_slice(data);
    }
    d.push(0xFF);
    d
}

/// `featExtCOLUMNENCRYPTION` and its data (version 1: no enclave computations).
const FEATURE_COLUMN_ENCRYPTION: u8 = 0x04;

impl Conn {
    /// The TLS handshake (`tls.Client(..).Handshake()`), in PRELOGIN packets or, with
    /// `strict`, directly on TCP with ALPN `tds/8.0`; then go-mssqldb's verification
    /// callbacks. Returns the negotiated TLS version. `tlskit`: the second session of ADR-031
    /// (Go's ClientHello through gohttp's tlskit engine, for every setup). `again` is set
    /// (with an error) when the server refused rustls' offer for lack of a shared cipher
    /// suite or version and Go's offer has more: the session is then opened again with
    /// `tlskit`.
    fn tls_handshake(
        &mut self,
        setup: &TlsSetup,
        strict: bool,
        tlskit: bool,
        again: &mut bool,
    ) -> Result<(u16, Option<[u8; 12]>)> {
        if !strict && self.packet_size < DEFAULT_PACKET_SIZE {
            // The server's handshake packets are up to 4096 bytes: go-mssqldb then fails
            // with "invalid packet size, it is longer than buffer size", or, when its
            // ClientHello is split over several small packets, with "EOF", depending on
            // how the server receives them. The port reports the first, Go's usual outcome.
            return Err(Error::Go(
                "TLS Handshake failed: cannot read handshake packet: invalid packet size, it is longer than buffer size"
                    .into(),
            ));
        }
        let tcp = match std::mem::replace(&mut self.transport, Transport::Closed) {
            Transport::Plain(s) => s,
            _ => return Err(malformed("TLS over TLS")),
        };
        let sock = TdsSock::new(tcp, self.packet_size, strict);
        let failed = |m: String| Error::Go(format!("TLS Handshake failed: {m}"));
        let mut tls_unique = None;
        // `tlsmin=1.0|1.1`: Go's ClientHello also offers TLS 1.0/1.1 (and CBC suites), which
        // only gohttp's legacy path (tlskit, ADR-030) speaks; outside FIPS 140-3 mode, where Go
        // drops them, those setups go through gohttp, also with InsecureSkipVerify.
        let legacy = setup.min_version != 0
            && setup.min_version < 0x0303
            && gohttp::fips140_mode().is_none();
        let (peers, version, transport) = if setup.insecure_skip_verify && !legacy && !tlskit {
            let alpn: &[&str] = if strict { &["tds/8.0"] } else { &[] };
            let config = crate::tls::skip_verify_config(setup.min_version, alpn)?;
            // The master secret for `tls-unique` (`epa enabled`).
            let secret = crate::cbt::MasterSecret::new();
            let mut config = (*config).clone();
            config.key_log = secret.clone();
            let name = crate::tls::server_name(&setup.server_name)?;
            let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name)
                .map_err(|e| failed(format!("tls: {e}")))?;
            let mut sock = sock;
            sock.transcript = Some(crate::cbt::Transcript::default());
            let mut st = rustls::StreamOwned::new(conn, sock);
            // A socket error carries Go's text (`GoIoError`); a TLS failure gets crypto/tls's.
            let hs_err = |e: &std::io::Error| match crate::tls::handshake_error_text(e) {
                Some(t) => failed(t),
                None => match gohttp::tls::go_error_of(e) {
                    gohttp::Error::Go(m) => failed(m),
                    gohttp::Error::Unsupported(r) => Error::Unsupported(r),
                },
            };
            while st.conn.is_handshaking() {
                if let Err(e) = st.conn.complete_io(&mut st.sock) {
                    // ADR-031: no shared cipher suite / version with rustls' offer.
                    let negotiation = e
                        .get_ref()
                        .and_then(|r| r.downcast_ref::<rustls::Error>())
                        .is_some_and(|r| {
                            gohttp::tls::negotiation_failure(
                                r,
                                st.conn.protocol_version().is_some(),
                            )
                        });
                    let go_cfg = gohttp::tls::Config {
                        min_version: setup.min_version,
                        ..gohttp::tls::Config::default()
                    };
                    if negotiation && gohttp::tls::retry_permitted(&go_cfg) {
                        *again = true;
                    }
                    return Err(hs_err(&e));
                }
            }
            if st.conn.wants_write() {
                st.conn.complete_io(&mut st.sock).map_err(|e| hs_err(&e))?;
            }
            let peers: Vec<Vec<u8>> = st
                .conn
                .peer_certificates()
                .unwrap_or_default()
                .iter()
                .map(|c| c.as_ref().to_vec())
                .collect();
            let version = match st.conn.protocol_version() {
                Some(rustls::ProtocolVersion::TLSv1_3) => 0x0304,
                _ => 0x0303,
            };
            if let Some(t) = st.sock.transcript.take() {
                tls_unique = crate::cbt::tls_unique(st.conn.negotiated_cipher_suite(), &secret, &t);
            }
            (peers, version, Transport::Rustls(Box::new(st)))
        } else {
            let mut t = gohttp::tls::Config {
                server_name: setup.server_name.clone(),
                insecure_skip_verify: setup.insecure_skip_verify,
                min_version: setup.min_version,
                ..gohttp::tls::Config::default()
            };
            if strict {
                t.next_protos = vec!["tds/8.0".to_string()];
            }
            if let Some(pem) = &setup.root_cas {
                let mut pool = gohttp::x509::CertPool::new();
                pool.append_certs_from_pem(pem);
                t.root_cas = Some(pool);
            }
            // The master secret and the handshake messages for `tls-unique` (`epa enabled`).
            let secret = crate::cbt::MasterSecret::new();
            t.key_log_writer = Some(crate::cbt::key_log_writer(&secret));
            let mut sock = sock;
            sock.transcript = Some(crate::cbt::Transcript::default());
            let mut retry = false;
            let r = if tlskit {
                gohttp::tls::client_tlskit(sock, &t, None)
            } else {
                // The second connection is a new session (`Hs::Tlskit`), not a new socket.
                gohttp::tls::client_redial(sock, &t, None, &mut |_| {
                    retry = true;
                    None
                })
            };
            *again = retry;
            let mut c = r.map_err(|h| match h.error {
                gohttp::Error::Go(m) => failed(m),
                gohttp::Error::Unsupported(r) => Error::Unsupported(r),
            })?;
            if let Some(tr) = c.get_mut().transcript.take() {
                tls_unique = crate::cbt::tls_unique_of(c.version(), c.cipher_suite(), &secret, &tr);
            }
            (
                c.peer_certificates(),
                c.version(),
                Transport::GoTls(Box::new(c)),
            )
        };
        // VerifyPeerCertificate (servercertificate) / VerifyConnection (setupTLSCommonName).

        if let Some(expected) = &setup.server_certificate {
            match peers.first() {
                None => return Err(failed("no peer certificates provided".into())),
                Some(leaf) if leaf != expected => {
                    return Err(failed(
                        "server certificate doesn't match the provided certificate".into(),
                    ));
                }
                Some(_) => {}
            }
        }
        if let Some(pem) = &setup.common_name_intermediates {
            let Some(leaf) = peers.first() else {
                // `cs.PeerCertificates[0]`: Go panics (ADR-024). crypto/tls rejects an empty
                // certificate chain before VerifyConnection, so this is a guard.
                return Err(Error::Unsupported(godiag::crash::index_out_of_range(0, 0)));
            };
            // crypto/tls parsed the chain during the handshake (and failed it there).
            let leaf = gohttp::x509::parse_certificate(leaf).map_err(|e| {
                failed(format!("tls: failed to parse certificate from server: {e}"))
            })?;
            if leaf.subject_common_name != setup.server_name {
                return Err(failed(format!(
                    "invalid certificate name {}, expected {}",
                    quote(&leaf.subject_common_name)?,
                    quote(&setup.server_name)?
                )));
            }
            let mut intermediates = gohttp::x509::CertPool::new();
            intermediates.append_certs_from_pem(pem);
            let opts = gohttp::x509::VerifyOptions {
                dns_name: String::new(),
                intermediates,
                roots: None,
                current_time: None,
                key_usages: Vec::new(),
                local_offset: None,
            };
            gohttp::x509::verify(&leaf, &opts).map_err(|e| match e {
                gohttp::Error::Go(m) => failed(m),
                gohttp::Error::Unsupported(r) => Error::Unsupported(r),
            })?;
        }
        self.transport = transport;
        if !strict {
            // The client's last flight (FinishPacket after Handshake).
            let sock = match &mut self.transport {
                Transport::GoTls(c) => c.get_mut(),
                Transport::Rustls(c) => &mut c.sock,
                _ => return Err(malformed("TLS transport")),
            };
            sock.finish_packet()
                .map_err(|e| match gohttp::tls::go_error_of(&e) {
                    gohttp::Error::Go(m) => Error::Go(format!("TLS Handshake flush failed: {m}")),
                    gohttp::Error::Unsupported(r) => Error::Unsupported(r),
                })?;
            sock.raw = true;
        }
        Ok((version, tls_unique))
    }
}

/// go-mssqldb `sendLogin` of the login `prepareLogin` builds. Lengths are rune counts and
/// offsets byte counts, both truncated to 16 bits, as in Go.
fn login_packet(
    cfg: &Config,
    packet_size: usize,
    sql_auth: bool,
    sspi: &[u8],
    feature_ext: &[u8],
) -> Result<Vec<u8>> {
    let server_name = if cfg.instance.is_empty() {
        cfg.host.clone()
    } else {
        format!("{}\\{}", cfg.host, cfg.instance)
    };
    let (user, password) = if sql_auth {
        (cfg.user.as_str(), cfg.password.as_str())
    } else {
        ("", "")
    };
    let mangle = |s: &str| -> Vec<u8> {
        ucs2(s)
            .into_iter()
            .map(|ch| ch.rotate_right(4) ^ 0xA5) // swap the nibbles, xor 0xA5
            .collect()
    };
    let strings: [(&str, Vec<u8>); 8] = [
        (cfg.workstation.as_str(), ucs2(&cfg.workstation)),
        (user, ucs2(user)),
        (password, mangle(password)),
        (cfg.app_name.as_str(), ucs2(&cfg.app_name)),
        (server_name.as_str(), ucs2(&server_name)),
        ("go-mssqldb", ucs2("go-mssqldb")),
        ("", Vec::new()),
        (cfg.database.as_str(), ucs2(&cfg.database)),
    ];
    let change = mangle(&cfg.change_password);
    let runes = |s: &str| s.chars().count() as u16;

    const HDR: u16 = 94;
    let mut offset = HDR;
    let mut offs = Vec::new();
    for (_, b) in &strings {
        offs.push(offset);
        offset = offset.wrapping_add(b.len() as u16);
    }
    let sspi_off = offset;
    offset = offset.wrapping_add(sspi.len() as u16);
    let atch_off = offset;
    let change_off = offset;
    offset = offset.wrapping_add(change.len() as u16);
    let mut flags3 = 0u8;
    let mut ext_off = 0u16;
    let mut ext_len = 0u16;
    let mut feature_off = 0u32;
    if !feature_ext.is_empty() {
        flags3 |= 0x10; // fExtension
        ext_off = offset;
        ext_len = 4;
        offset = offset.wrapping_add(4);
        feature_off = u32::from(offset);
    }
    if !change.is_empty() {
        flags3 |= 0x01; // fChangePassword
    }
    let length = u32::from(offset) + feature_ext.len() as u32;

    let mut h = Vec::new();
    h.extend_from_slice(&length.to_le_bytes());
    let tds = if cfg.encryption == Encryption::Strict {
        VER_TDS80
    } else {
        VER_TDS74
    };
    h.extend_from_slice(&tds.to_le_bytes());
    h.extend_from_slice(&(packet_size as u32).to_le_bytes());
    h.extend_from_slice(&DRIVER_VERSION.to_le_bytes());
    h.extend_from_slice(&std::process::id().to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes()); // connection id
    h.push(0x20 | 0x80); // fUseDB | fSetLang
    h.push(if sspi.is_empty() { 2 } else { 2 | 0x80 }); // fODBC (| fIntSecurity)
    h.push(if cfg.read_only_intent { 32 } else { 0 });
    h.push(flags3);
    h.extend_from_slice(&0i32.to_le_bytes()); // client time zone
    h.extend_from_slice(&0u32.to_le_bytes()); // client LCID
    let pair = |h: &mut Vec<u8>, off: u16, len: u16| {
        h.extend_from_slice(&off.to_le_bytes());
        h.extend_from_slice(&len.to_le_bytes());
    };
    for (i, (s, _)) in strings.iter().enumerate().take(5) {
        pair(&mut h, offs[i], runes(s));
    }
    pair(&mut h, ext_off, ext_len);
    for (i, (s, _)) in strings.iter().enumerate().skip(5) {
        pair(&mut h, offs[i], runes(s));
    }
    h.extend_from_slice(&[0u8; 6]); // client id
    pair(&mut h, sspi_off, sspi.len() as u16);
    pair(&mut h, atch_off, 0); // attach db file
    pair(&mut h, change_off, runes(&cfg.change_password));
    h.extend_from_slice(&0u32.to_le_bytes()); // SSPI long length
    debug_assert_eq!(h.len(), usize::from(HDR));
    for (_, b) in &strings {
        h.extend_from_slice(b);
    }
    h.extend_from_slice(sspi);
    h.extend_from_slice(&change);
    if feature_off > 0 {
        h.extend_from_slice(&feature_off.to_le_bytes());
        h.extend_from_slice(feature_ext);
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upper_cases_go_bytes() {
        assert_eq!(
            go_to_upper_bytes(b"sql\xffx").ok(),
            Some("SQL\u{fffd}X".as_bytes().to_vec())
        );
        assert_eq!(
            go_to_upper_bytes(b"\xe2\x82").ok(),
            Some("\u{fffd}\u{fffd}".as_bytes().to_vec())
        );
        assert_eq!(
            go_to_upper_bytes(b"\xc3\xa9").ok(),
            Some("\u{c9}".as_bytes().to_vec())
        );
    }

    #[test]
    fn mangled_password() {
        // manglePassword("a"): 0x61 -> swap nibbles 0x16 ^ 0xA5 = 0xB3; 0x00 -> 0xA5
        let cfg = crate::dsn::parse("sqlserver://u:a@h:1/?workstation+id=w").unwrap();
        let p = login_packet(&cfg, 4096, true, &[], &[]).unwrap();
        let off = usize::from(u16::from_le_bytes([p[44], p[45]]));
        assert_eq!(&p[off..off + 2], &[0xB3, 0xA5]);
        assert_eq!(p.len() as u32, u32::from_le_bytes([p[0], p[1], p[2], p[3]]));
        let p = login_packet(&cfg, 4096, false, &[], &fed_auth_feature(&[5, 1])).unwrap();
        assert_eq!(p.len() as u32, u32::from_le_bytes([p[0], p[1], p[2], p[3]]));
        assert_eq!(p[27], 0x10);
        assert_eq!(&p[p.len() - 8..], &[0x02, 2, 0, 0, 0, 5, 1, 0xFF]);
    }

    #[test]
    fn browser_names() {
        assert_eq!(instance_key("TJUTVÅ".as_bytes()), "\"TJUTV\\xc5\"");
        assert_eq!(instance_key(b"TJUTV\xc5"), "\"TJUTV\\xc5\"");
        let mut cfg = crate::dsn::parse("sqlserver://h/inst").unwrap();
        let data = vec![(b"INST".to_vec(), Some(b"0x10".to_vec()))];
        parse_browser_data(&data, &mut cfg).unwrap();
        assert_eq!((cfg.instance.as_str(), cfg.port), ("INST", 16));
        let mut cfg = crate::dsn::parse("sqlserver://h/inst").unwrap();
        assert_eq!(
            parse_browser_data(&Vec::new(), &mut cfg).unwrap_err(),
            Error::Go("no instance matching 'inst' returned from host 'h'".into())
        );
    }
}
