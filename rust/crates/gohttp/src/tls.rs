//! Go's `crypto/tls` client (Go 1.27.3) over rustls with the pure-Rust RustCrypto provider:
//! `tls.Client(conn, cfg).Handshake()`, `tls.DialWithDialer`, `X509KeyPair`, with Go's error
//! texts for record-layer, alert, verification and I/O failures.
//!
//! Go's record-layer checks on the first records (`first record does not look like a TLS
//! handshake`, `oversized record received ...`, EOF at/inside a record) are done here, record
//! by record, before rustls sees the bytes. Certificate verification is Go's
//! (`crate::verify`), not webpki's. A server that refuses rustls' offer for lack of a shared
//! cipher suite or version gets a second connection with tlskit and Go's ClientHello
//! ([`client_redial`], ADR-031); configurations permitting TLS 1.0/1.1 run on tlskit
//! (`legacy`, ADR-030).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, SignatureScheme};

use crate::goasn1;
use crate::x509::{self, CertPool, PublicKeyAlgorithm, VerifyOptions};
use crate::{Error, Result, pem};

// TLS 1.0/1.1 and TLS 1.2 CBC (configurations permitting TLS 1.0/1.1): tlskit, ADR-030.
mod legacy;
pub use legacy::Conn;

pub const VERSION_TLS10: u16 = 0x0301;
pub const VERSION_TLS11: u16 = 0x0302;
pub const VERSION_TLS12: u16 = 0x0303;
pub const VERSION_TLS13: u16 = 0x0304;

// The server's handshake signature as Go checks it (schemes offered, ECDSA/RSA/Ed25519/ML-DSA).
mod hsig;
// ML-DSA client keys (Go 1.27 `tls.X509KeyPair`, TLS 1.3 CertificateVerify) and verification.
mod mldsa;
pub(crate) use mldsa::verify as mldsa_verify;

/// Go's `mldsa.Parameters.String()` of an ML-DSA key's SPKI AlgorithmIdentifier (content).
pub(crate) fn mldsa_parameters(spki_alg: &[u8]) -> Option<&'static str> {
    mldsa::Level::of_spki_alg(spki_alg).map(mldsa::Level::name)
}

// Client certificates whose key is held elsewhere (a `crypto.Signer` callback).
mod remote;
pub use remote::{SignFn, SignHash, SignerOpts};

/// A `tls.Certificate`: a chain (leaf first) and its private key.
#[derive(Debug)]
pub struct Certificate {
    /// DER certificates, leaf first.
    pub certificate: Vec<Vec<u8>>,
    key: PrivateKeyDer<'static>,
    /// The parsed leaf.
    pub leaf: x509::Certificate,
    /// A remote key (`PrivateKey` is a `crypto.Signer` that is not a local key): `key` is
    /// then unused.
    remote: Option<remote::Remote>,
}

impl Clone for Certificate {
    fn clone(&self) -> Certificate {
        Certificate {
            certificate: self.certificate.clone(),
            key: self.key.clone_key(),
            leaf: self.leaf.clone(),
            remote: self.remote.clone(),
        }
    }
}

impl Certificate {
    /// A `tls.Certificate{Certificate: chain, PrivateKey: signer}` whose `Sign(rand, digest,
    /// opts)` is `sign` (the public key, as crypto/tls reads it from `Public()`, is the
    /// leaf's).
    pub fn with_signer(chain: Vec<Vec<u8>>, sign: Arc<SignFn>) -> Result<Certificate> {
        let leaf = remote::parse_leaf(&chain)?;
        let remote = remote::Remote::new(&leaf, sign);
        Ok(Certificate {
            certificate: chain,
            key: PrivateKeyDer::Pkcs8(Vec::new().into()),
            leaf,
            remote: Some(remote),
        })
    }

    /// The signing key rustls (and the legacy path, `conn` = `None`) uses; `conn` gives a
    /// remote key the negotiated version and keeps its signer's Go error.
    fn signing_key(
        &self,
        provider: &rustls::crypto::CryptoProvider,
        conn: Option<Arc<GoVerifier>>,
    ) -> std::result::Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        match &self.remote {
            Some(r) => Ok(Arc::new(r.key(conn))),
            None => match mldsa::from_pkcs8(self.key.secret_der()) {
                // rustls-rustcrypto has no ML-DSA keys.
                Some((level, seed)) => Ok(Arc::new(mldsa::MlDsaKey::new(level, seed))),
                None => provider.key_provider.load_private_key(self.key.clone_key()),
            },
        }
    }
}

/// A `tls.Config` (the fields tbls' drivers set).
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// `ServerName` ("" -> the dialed host, where Go infers it).
    pub server_name: String,
    /// `InsecureSkipVerify`.
    pub insecure_skip_verify: bool,
    /// `RootCAs` (`None`: the system roots).
    pub root_cas: Option<CertPool>,
    /// `Certificates` (client certificates).
    pub certificates: Vec<Certificate>,
    /// `NextProtos` (ALPN).
    pub next_protos: Vec<String>,
    /// `MinVersion` (0: TLS 1.2).
    pub min_version: u16,
    /// `MaxVersion` (0: TLS 1.3).
    pub max_version: u16,
    /// `certificates[0]` comes from a `GetClientCertificate` callback (lib/pq, tbls' MySQL
    /// dsn.tls): sent whenever the server asks, whatever CAs it lists.
    pub get_client_certificate: bool,
    /// `VerifyPeerCertificate` (gosnowflake's OCSP and CRL checks).
    pub verify_peer_certificate: Option<VerifyPeerCertificate>,
    /// `KeyLogWriter`: receives the connection's secrets in NSS key log form (go-mssqldb's
    /// `tls-unique` channel binding for `epa enabled` reads the TLS 1.2 master secret).
    pub key_log_writer: Option<KeyLogWriter>,
}

/// `tls.Config.KeyLogWriter`: called as crypto/tls writes NSS key log lines, with the label,
/// the ClientHello random and the secret: `CLIENT_RANDOM` and the master secret for TLS
/// 1.0-1.2, `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`,
/// `CLIENT_TRAFFIC_SECRET_0` and `SERVER_TRAFFIC_SECRET_0` for TLS 1.3. The secrets are keys:
/// for a key log the caller asked for and nothing else. [`KeyLogWriter::nss_line`] formats
/// Go's line.
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct KeyLogWriter(pub Arc<dyn Fn(&str, &[u8], &[u8]) + Send + Sync>);

impl std::fmt::Debug for KeyLogWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyLogWriter(..)")
    }
}

impl KeyLogWriter {
    /// crypto/tls's line: `<label> <client random hex> <secret hex>\n`.
    pub fn nss_line(label: &str, client_random: &[u8], secret: &[u8]) -> String {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        format!("{label} {} {}\n", hex(client_random), hex(secret))
    }

    /// Go's labels only (rustls also logs `EXPORTER_SECRET`, which crypto/tls does not).
    pub(crate) fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        if matches!(
            label,
            "CLIENT_RANDOM"
                | "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
                | "SERVER_HANDSHAKE_TRAFFIC_SECRET"
                | "CLIENT_TRAFFIC_SECRET_0"
                | "SERVER_TRAFFIC_SECRET_0"
        ) {
            (self.0)(label, client_random, secret);
        }
    }
}

impl rustls::KeyLog for KeyLogWriter {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        KeyLogWriter::log(self, label, client_random, secret);
    }

    fn will_log(&self, _label: &str) -> bool {
        true
    }
}

/// `tls.Config.VerifyPeerCertificate`: called after Go's verification (and the public key
/// type check) with the server's raw certificates (DER, leaf first) and the verified chains
/// (DER, leaf first; empty with `insecure_skip_verify`). Its error fails the handshake as
/// is (Go sends a bad_certificate alert and returns the callback's error). Not called on
/// resumed sessions (resumption is off, as in Go without a `ClientSessionCache`).
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub struct VerifyPeerCertificate(
    pub Arc<dyn Fn(&[Vec<u8>], &[Vec<Vec<u8>>]) -> Result<()> + Send + Sync>,
);

impl std::fmt::Debug for VerifyPeerCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifyPeerCertificate(..)")
    }
}

/// The socket under a TLS connection: what Go's `net.Conn` gives the error texts.
pub trait Socket: Read + Write {
    /// (local, remote) addresses for `read tcp L->R: ...` texts (`None`: unknown; the
    /// texts then name no addresses).
    fn addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        None
    }
    /// Sets the read timeout (deadlines); a no-op by default.
    fn set_read_timeout(&self, _t: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
    /// Sets the write timeout; a no-op by default.
    fn set_write_timeout(&self, _t: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
}

/// A TCP connection with the addresses Go's `net.Conn` keeps from the dial (used in error
/// texts even after the peer reset the connection).
#[derive(Debug)]
pub struct TcpConn {
    stream: TcpStream,
    addrs: Option<(SocketAddr, SocketAddr)>,
}

impl TcpConn {
    /// Wraps a connected stream, recording its local and remote addresses.
    pub fn new(stream: TcpStream) -> TcpConn {
        let addrs = match (stream.local_addr(), stream.peer_addr()) {
            (Ok(l), Ok(r)) => Some((l, r)),
            _ => None,
        };
        TcpConn { stream, addrs }
    }

    /// The stream.
    pub fn get_ref(&self) -> &TcpStream {
        &self.stream
    }

    /// The stream.
    pub fn into_inner(self) -> TcpStream {
        self.stream
    }
}

impl Read for TcpConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for TcpConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Socket for TcpConn {
    fn addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.addrs
    }
    fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(t)
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.stream.set_write_timeout(t)
    }
}

impl Socket for TcpStream {
    fn addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        Some((self.local_addr().ok()?, self.peer_addr().ok()?))
    }
    fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, t)
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, t)
    }
}

impl<T: Socket + ?Sized> Socket for Box<T> {
    fn addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        (**self).addrs()
    }
    fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        (**self).set_read_timeout(t)
    }
    fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        (**self).set_write_timeout(t)
    }
}

/// An `io::Error` that carries the Go error a read or write returns.
#[derive(Debug)]
pub struct GoIoError(pub Error);

impl std::fmt::Display for GoIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for GoIoError {}

/// The Go error inside an `io::Error` from this crate (other errors: their own text).
pub fn go_error_of(e: &io::Error) -> Error {
    if let Some(g) = e.get_ref().and_then(|x| x.downcast_ref::<GoIoError>()) {
        return g.0.clone();
    }
    // An I/O error from outside this crate: its own text.
    Error::Go(e.to_string())
}

pub(crate) fn io_err(e: Error) -> io::Error {
    io::Error::other(GoIoError(e))
}

fn addr_text(a: &SocketAddr) -> String {
    gonet::ip::sockaddr_string(a)
}

/// Go's `net.OpError` text for a failed read/write on `sock` (`read tcp L->R: ...`).
pub(crate) fn net_op_error<S: Socket + ?Sized>(sock: &S, op: &str, e: &io::Error) -> Error {
    // A socket that already returns Go's error (a `net.Conn` wrapper such as go-mssqldb's
    // TDS framing, or a TLS connection under another): crypto/tls returns it unchanged.
    if let Some(g) = e.get_ref().and_then(|x| x.downcast_ref::<GoIoError>()) {
        return g.0.clone();
    }
    // Go keeps both addresses from the dial; a socket that reports none prints the bare
    // operation (`OpError` without Source and Addr).
    let prefix = match sock.addrs() {
        Some((l, r)) => format!("{op} tcp {}->{}", addr_text(&l), addr_text(&r)),
        None => format!("{op} tcp"),
    };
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

/// `tls.X509KeyPair`.
pub fn x509_key_pair(cert_pem: &[u8], key_pem: &[u8]) -> Result<Certificate> {
    let mut chain = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut rest = cert_pem;
    loop {
        let (b, r) = pem::decode(rest);
        rest = r;
        let Some(b) = b else { break };
        if b.type_ == "CERTIFICATE" {
            chain.push(b.bytes);
        } else {
            skipped.push(b.type_);
        }
    }
    if chain.is_empty() {
        if skipped.is_empty() {
            return Err(Error::Go(
                "tls: failed to find any PEM data in certificate input".into(),
            ));
        }
        if skipped.len() == 1 && skipped.first().is_some_and(|t| t.ends_with("PRIVATE KEY")) {
            return Err(Error::Go("tls: failed to find certificate PEM data in certificate input, but did find a private key; PEM inputs may have been switched".into()));
        }
        return Err(Error::Go(format!(
            "tls: failed to find \"CERTIFICATE\" PEM block in certificate input after skipping PEM blocks of the following types: [{}]",
            skipped.join(" ")
        )));
    }
    skipped.clear();
    let mut rest = key_pem;
    let key_block = loop {
        let (b, r) = pem::decode(rest);
        rest = r;
        let Some(b) = b else {
            if skipped.is_empty() {
                return Err(Error::Go(
                    "tls: failed to find any PEM data in key input".into(),
                ));
            }
            if skipped.len() == 1 && skipped.first().is_some_and(|t| t == "CERTIFICATE") {
                return Err(Error::Go(
                    "tls: found a certificate rather than a key in the PEM for the private key"
                        .into(),
                ));
            }
            return Err(Error::Go(format!(
                "tls: failed to find PEM block with type ending in \"PRIVATE KEY\" in key input after skipping PEM blocks of the following types: [{}]",
                skipped.join(" ")
            )));
        };
        if b.type_ == "PRIVATE KEY" || b.type_.ends_with(" PRIVATE KEY") {
            break b;
        }
        skipped.push(b.type_);
    };
    let leaf_der = chain.first().cloned().unwrap_or_default();
    let leaf = x509::parse_certificate(&leaf_der)?;
    let (key, kind) = parse_private_key(&key_block.bytes)?;
    let pub_ok = match (leaf.public_key_algorithm, &kind) {
        (PublicKeyAlgorithm::Rsa, KeyKind::Rsa { n, e }) => {
            // A key Go's parser would already have rejected does not match either.
            rsa_public_matches(&leaf.public_key, n, e).unwrap_or(false)
        }
        (PublicKeyAlgorithm::Ecdsa, KeyKind::Ec { curve, public }) => {
            let Some(public) = public else {
                // An invalid scalar: Go's parsers all reject the key.
                return Err(Error::Go(format!(
                    "tls: failed to parse private key: {}",
                    pkcs8_error(&key_block.bytes)
                )));
            };
            leaf.spki_alg.ends_with(curve) && &leaf.public_key == public
        }
        (PublicKeyAlgorithm::Ed25519, KeyKind::Ed25519 { public }) => &leaf.public_key == public,
        // `*mldsa.PublicKey`: the parameter set and the key must match.
        (_, KeyKind::MlDsa { level, public })
            if mldsa::Level::of_spki_alg(&leaf.spki_alg).is_some() =>
        {
            mldsa::Level::of_spki_alg(&leaf.spki_alg) == Some(*level) && &leaf.public_key == public
        }
        (_, _) if mldsa::Level::of_spki_alg(&leaf.spki_alg).is_some() => {
            return Err(Error::Go(
                "tls: private key type does not match public key type".into(),
            ));
        }
        (PublicKeyAlgorithm::Rsa | PublicKeyAlgorithm::Ecdsa | PublicKeyAlgorithm::Ed25519, _) => {
            return Err(Error::Go(
                "tls: private key type does not match public key type".into(),
            ));
        }
        _ => return Err(Error::Go("tls: unknown public key algorithm".into())),
    };
    if !pub_ok {
        return Err(Error::Go(
            "tls: private key does not match public key".into(),
        ));
    }
    Ok(Certificate {
        certificate: chain,
        key,
        leaf,
        remote: None,
    })
}

/// `tls.LoadX509KeyPair`.
pub fn load_x509_key_pair(cert_file: &str, key_file: &str) -> Result<Certificate> {
    // `os.ReadFile` with the running OS's `*PathError` texts (`gosys`).
    let read = |p: &str| -> Result<Vec<u8>> {
        gosys::osfile::read_file(p).map_err(|e| match e {
            gosys::osfile::FileError::Go(t) => Error::Go(t),
            gosys::osfile::FileError::Unsupported(r) => Error::Go(r),
        })
    };
    let c = read(cert_file)?;
    let k = read(key_file)?;
    x509_key_pair(&c, &k)
}

enum KeyKind {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    Ec {
        curve: Vec<u8>,
        public: Option<Vec<u8>>,
    },
    Ed25519 {
        public: Vec<u8>,
    },
    MlDsa {
        level: mldsa::Level,
        public: Vec<u8>,
    },
}

/// Minimal DER walking for private keys: (tag, content, rest).
fn der_next(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *d.first()?;
    let l0 = *d.get(1)?;
    let (len, hdr) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*d.get(2 + i)?);
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, d.get(hdr..end)?, d.get(end..)?))
}

fn strip_int(b: &[u8]) -> &[u8] {
    let mut b = b;
    while let [0, rest @ ..] = b {
        if rest.is_empty() {
            break;
        }
        b = rest;
    }
    b
}

fn rsa_public_matches(spki_key: &[u8], n: &[u8], e: &[u8]) -> Option<bool> {
    let (t, seq, _) = der_next(spki_key)?;
    if t != 0x30 {
        return None;
    }
    let (t1, pn, r) = der_next(seq)?;
    let (t2, pe, _) = der_next(r)?;
    if t1 != 0x02 || t2 != 0x02 {
        return None;
    }
    Some(strip_int(pn) == strip_int(n) && strip_int(pe) == strip_int(e))
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

fn parse_pkcs1(der: &[u8]) -> Option<KeyKind> {
    let (t, seq, rest) = der_next(der)?;
    if t != 0x30 || !rest.is_empty() {
        return None;
    }
    let (_, _ver, r) = der_next(seq)?;
    let (t1, n, r) = der_next(r)?;
    let (t2, e, _) = der_next(r)?;
    (t1 == 2 && t2 == 2).then(|| KeyKind::Rsa {
        n: n.to_vec(),
        e: e.to_vec(),
    })
}

fn parse_ec(der: &[u8], curve_from_alg: Option<&[u8]>) -> Option<KeyKind> {
    let (t, seq, _) = der_next(der)?;
    if t != 0x30 {
        return None;
    }
    let (_, _ver, mut r) = der_next(seq)?;
    let (t, private, r2) = der_next(r)?;
    if t != 0x04 {
        return None;
    }
    r = r2;
    let mut curve = curve_from_alg.map(<[u8]>::to_vec);
    let mut public = None;
    while !r.is_empty() {
        let (t, c, r2) = der_next(r)?;
        r = r2;
        match t {
            0xa0 => {
                let (t, oid, _) = der_next(c)?;
                if t == 0x06 {
                    // Full OID TLV, as it ends the SPKI AlgorithmIdentifier.
                    let mut tlv = vec![0x06, u8::try_from(oid.len()).ok()?];
                    tlv.extend_from_slice(oid);
                    curve = Some(tlv);
                }
            }
            0xa1 => {
                let (t, bits, _) = der_next(c)?;
                if t != 0x03 {
                    return None;
                }
                public = Some(bits.get(1..)?.to_vec());
            }
            _ => {}
        }
    }
    let curve = curve?;
    // `ParseECPrivateKey` derives the public key when the optional field is absent.
    let public = public.or_else(|| ec_public_from_private(&curve, private));
    Some(KeyKind::Ec { curve, public })
}

/// The uncompressed public point of a private scalar on the curve named by `curve_tlv`
/// (an OID TLV).
fn ec_public_from_private(curve_tlv: &[u8], private: &[u8]) -> Option<Vec<u8>> {
    let oid = curve_tlv.get(2..)?;
    macro_rules! derive {
        ($c:ident) => {{
            let sk = $c::SecretKey::from_slice(private).ok()?;
            Some(sk.public_key().to_sec1_bytes().to_vec())
        }};
    }
    match oid {
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => derive!(p256),
        [0x2b, 0x81, 0x04, 0x00, 0x22] => derive!(p384),
        [0x2b, 0x81, 0x04, 0x00, 0x23] => derive!(p521),
        [0x2b, 0x81, 0x04, 0x00, 0x21] => derive!(p224),
        _ => None,
    }
}

fn parse_pkcs8(der: &[u8]) -> Option<KeyKind> {
    // Data after the structure is ignored, as x509.ParsePKCS8PrivateKey does.
    let (t, seq, _) = der_next(der)?;
    if t != 0x30 {
        return None;
    }
    let (_, _ver, r) = der_next(seq)?;
    let (t, alg, r) = der_next(r)?;
    if t != 0x30 {
        return None;
    }
    let (t, key, _) = der_next(r)?;
    if t != 0x04 {
        return None;
    }
    let (t, oid, params) = der_next(alg)?;
    if t != 0x06 {
        return None;
    }
    if oid == OID_RSA {
        return parse_pkcs1(key);
    }
    if oid == OID_EC {
        return parse_ec(key, Some(params));
    }
    if let Some(level) = mldsa::Level::of_oid(oid) {
        let seed = mldsa::parse_private(params, key).ok()?;
        return Some(KeyKind::MlDsa {
            level,
            public: mldsa::public_of(level, &seed),
        });
    }
    if oid == OID_ED25519 {
        let (t, seed, _) = der_next(key)?;
        if t != 0x04 || seed.len() != 32 {
            return None;
        }
        let seed: [u8; 32] = seed.try_into().ok()?;
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        return Some(KeyKind::Ed25519 {
            public: sk.verifying_key().to_bytes().to_vec(),
        });
    }
    None
}

/// Go's `parsePrivateKey` (PKCS#8, then PKCS#1, then SEC 1); when none reads the key,
/// Go's `tls: failed to parse private key: <PKCS#8 error>`.
fn parse_private_key(der: &[u8]) -> Result<(PrivateKeyDer<'static>, KeyKind)> {
    if let Some(k) = parse_pkcs8(der) {
        // x509.ParsePKCS8PrivateKey ignores data after the structure.
        let end = goasn1::unmarshal(der, goasn1::PKCS8).unwrap_or(der.len());
        let key = der.get(..end).unwrap_or(der);
        return Ok((PrivateKeyDer::Pkcs8(key.to_vec().into()), k));
    }
    if let Some(k) = parse_pkcs1(der) {
        return Ok((PrivateKeyDer::Pkcs1(der.to_vec().into()), k));
    }
    if let Some(k) = parse_ec(der, None) {
        return Ok((PrivateKeyDer::Sec1(der.to_vec().into()), k));
    }
    Err(Error::Go(format!(
        "tls: failed to parse private key: {}",
        pkcs8_error(der)
    )))
}

/// The error `x509.ParsePKCS8PrivateKey` returns for DER no key parser accepted
/// (`pkcs8Err` in Go's `parsePrivateKey`).
fn pkcs8_error(der: &[u8]) -> String {
    let Err(e) = goasn1::unmarshal(der, goasn1::PKCS8) else {
        // The PKCS#8 structure decodes; the embedded key or its algorithm does not.
        let alg = der_next(der)
            .and_then(|(_, seq, _)| der_next(seq))
            .and_then(|(_, _, r)| der_next(r))
            .and_then(|(_, alg, _)| der_next(alg))
            .map(|(_, oid, _)| oid);
        if let Some(e) = alg
            .and_then(mldsa::Level::of_oid)
            .and_then(|_| mldsa_pkcs8_error(der))
        {
            return e;
        }
        return match alg {
            Some(OID_RSA) => "x509: failed to parse RSA private key embedded in PKCS#8".into(),
            Some(OID_EC) => "x509: failed to parse EC private key embedded in PKCS#8".into(),
            Some(OID_ED25519) => "x509: invalid Ed25519 private key".into(),
            Some(oid) => format!(
                "x509: PKCS#8 wrapping contained private key with unknown algorithm: {}",
                oid_dotted(oid)
            ),
            None => "x509: failed to parse private key".into(),
        };
    };
    if goasn1::unmarshal(der, goasn1::EC_PRIVATE_KEY).is_ok() {
        return "x509: failed to parse private key (use ParseECPrivateKey instead for this key format)".into();
    }
    if goasn1::unmarshal(der, goasn1::PKCS1_PRIVATE_KEY).is_ok() {
        return "x509: failed to parse private key (use ParsePKCS1PrivateKey instead for this key format)".into();
    }
    e
}

/// Go's ML-DSA PKCS #8 error text of `der` (`None`: the key parses).
fn mldsa_pkcs8_error(der: &[u8]) -> Option<String> {
    let (_, seq, _) = der_next(der)?;
    let (_, _ver, r) = der_next(seq)?;
    let (_, alg, r) = der_next(r)?;
    let (_, key, _) = der_next(r)?;
    let (_, _oid, params) = der_next(alg)?;
    mldsa::parse_private(params, key).err()
}

/// `asn1.ObjectIdentifier.String` of OID content bytes.
fn oid_dotted(b: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut v: u64 = 0;
    for &c in b {
        v = (v << 7) | u64::from(c & 0x7f);
        if c & 0x80 == 0 {
            if arcs.is_empty() {
                let (a, r) = if v < 80 {
                    (v / 40, v % 40)
                } else {
                    (2, v - 80)
                };
                arcs.push(a);
                arcs.push(r);
            } else {
                arcs.push(v);
            }
            v = 0;
        }
    }
    arcs.iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// Go's verification, run by rustls during the handshake; its outcome is kept for the
/// error text.
#[derive(Debug)]
struct GoVerifier {
    cfg: Config,
    outcome: Mutex<Option<Error>>,
    /// `ConnectionState().VerifiedChains` (DER) and `OCSPResponse`, from the handshake.
    state: Mutex<HandshakeState>,
    /// The server signed a TLS 1.2 ServerKeyExchange (the version, for remote client keys).
    tls12: std::sync::atomic::AtomicBool,
}

/// DER chains (leaf first) and the stapled OCSP response.
type HandshakeState = (Vec<Vec<Vec<u8>>>, Vec<u8>);

impl GoVerifier {
    fn fail(&self, e: Error) -> rustls::Error {
        if let Ok(mut o) = self.outcome.lock() {
            *o = Some(e);
        }
        // Go sends a bad_certificate alert when it rejects the server's certificates
        // (rustls sends what this error maps to: BadEncoding -> bad_certificate).
        rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
    }

    fn take(&self) -> Option<Error> {
        self.outcome.lock().ok().and_then(|mut o| o.take())
    }
}

impl ServerCertVerifier for GoVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        // Go parses every certificate first: `tls: failed to parse certificate from server: ...`.
        let parse = |der: &[u8]| {
            x509::parse_certificate(der).map_err(|e| {
                let inner = x509::parse_error_text(der).unwrap_or_else(|| e.to_string());
                Error::Go(format!(
                    "tls: failed to parse certificate from server: {inner}"
                ))
            })
        };
        let leaf = match parse(end_entity) {
            Ok(c) => c,
            Err(e) => return Err(self.fail(e)),
        };
        let mut pool = CertPool::new();
        for der in intermediates {
            match parse(der) {
                Ok(c) => pool.add_cert(c),
                Err(e) => return Err(self.fail(e)),
            }
        }
        if !self.cfg.insecure_skip_verify {
            let opts = VerifyOptions {
                dns_name: self.cfg.server_name.clone(),
                intermediates: pool,
                roots: self.cfg.root_cas.clone(),
                current_time: None,
                key_usages: Vec::new(),
                local_offset: None,
            };
            match x509::verify_chains(&leaf, &opts) {
                Ok(chains) => {
                    if let Ok(mut st) = self.state.lock() {
                        st.0 = chains
                            .iter()
                            .map(|ch| ch.iter().map(|c| c.raw.clone()).collect())
                            .collect();
                    }
                }
                Err(e) => return Err(self.fail(e.wrap("tls: failed to verify certificate: "))),
            }
        }
        if let Ok(mut st) = self.state.lock() {
            st.1 = ocsp.to_vec();
        }
        // ML-DSA leaves (TLS 1.3 only: checked with the TLS 1.2 signature, where the
        // version is known) and the three classical key types.
        if !matches!(
            leaf.public_key_algorithm,
            PublicKeyAlgorithm::Rsa
                | PublicKeyAlgorithm::Ecdsa
                | PublicKeyAlgorithm::Ed25519
                | PublicKeyAlgorithm::MlDsa
        ) {
            let ty = match leaf.public_key_algorithm {
                PublicKeyAlgorithm::Dsa => "*dsa.PublicKey",
                PublicKeyAlgorithm::X25519 => "*ecdh.PublicKey",
                _ => "*mldsa.PublicKey",
            };
            return Err(self.fail(Error::Go(format!(
                "tls: server's certificate contains an unsupported type of public key: {ty}"
            ))));
        }
        if let Some(cb) = &self.cfg.verify_peer_certificate {
            let raw: Vec<Vec<u8>> = std::iter::once(end_entity.as_ref().to_vec())
                .chain(intermediates.iter().map(|c| c.as_ref().to_vec()))
                .collect();
            let chains = self.state.lock().map(|st| st.0.clone()).unwrap_or_default();
            if let Err(e) = (cb.0)(&raw, &chains) {
                return Err(self.fail(e));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.tls12.store(true, std::sync::atomic::Ordering::Relaxed);
        let leaf = x509::parse_certificate(cert).map_err(|e| self.fail(e))?;
        if leaf.public_key_algorithm == PublicKeyAlgorithm::MlDsa {
            // verifyServerCertificate (alert illegal_parameter).
            return Err(self.fail(Error::Go(
                "tls: server's certificate uses ML-DSA, which requires TLS 1.3".into(),
            )));
        }
        let offered = self.supported_verify_schemes();
        hsig::verify_tls12(
            &leaf,
            u16::from(dss.scheme),
            &offered,
            message,
            dss.signature(),
        )
        .map(|()| HandshakeSignatureValid::assertion())
        .map_err(|e| self.fail(Error::Go(e)))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let leaf = x509::parse_certificate(cert).map_err(|e| self.fail(e))?;
        hsig::verify_tls13(&leaf, u16::from(dss.scheme), message, dss.signature())
            .map(|()| HandshakeSignatureValid::assertion())
            .map_err(|e| self.fail(Error::Go(e)))
    }

    /// Go's `signature_algorithms` (ML-DSA only when TLS 1.3 can be negotiated).
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        hsig::go_schemes(self.cfg.max_version == 0 || self.cfg.max_version >= 0x0304)
    }
}

/// Go's `getClientCertificate` for `Config.Certificates`: the first certificate whose key
/// suits an offered signature scheme and whose chain is issued by an acceptable CA (when
/// the server lists any); none: an empty Certificate message.
#[derive(Debug)]
struct GoClientCert {
    certs: Vec<(Certificate, Arc<CertifiedKey>)>,
    always_first: bool,
}

impl ResolvesClientCert for GoClientCert {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if self.always_first {
            return self.certs.first().map(|(_, ck)| ck.clone());
        }
        for (c, ck) in &self.certs {
            let key_ok = match c.leaf.public_key_algorithm {
                PublicKeyAlgorithm::Rsa => sigschemes.iter().any(|s| {
                    matches!(
                        s,
                        SignatureScheme::RSA_PKCS1_SHA256
                            | SignatureScheme::RSA_PKCS1_SHA384
                            | SignatureScheme::RSA_PKCS1_SHA512
                            | SignatureScheme::RSA_PSS_SHA256
                            | SignatureScheme::RSA_PSS_SHA384
                            | SignatureScheme::RSA_PSS_SHA512
                    )
                }),
                PublicKeyAlgorithm::Ecdsa => ck.key.choose_scheme(sigschemes).is_some(),
                PublicKeyAlgorithm::Ed25519 => sigschemes.contains(&SignatureScheme::ED25519),
                // ML-DSA (Go 1.27): the key's own scheme (`mldsa::MlDsaKey`).
                _ if mldsa::Level::of_spki_alg(&c.leaf.spki_alg).is_some() => {
                    ck.key.choose_scheme(sigschemes).is_some()
                }
                _ => false,
            };
            if !key_ok {
                continue;
            }
            if root_hint_subjects.is_empty() {
                return Some(ck.clone());
            }
            let issued = c.certificate.iter().any(|der| {
                x509::parse_certificate(der)
                    .is_ok_and(|p| root_hint_subjects.contains(&p.raw_issuer.as_slice()))
            });
            if issued {
                return Some(ck.clone());
            }
        }
        None
    }

    fn has_certs(&self) -> bool {
        !self.certs.is_empty()
    }
}

/// `hostnameInSNI`.
fn hostname_in_sni(name: &str) -> String {
    let mut host = name;
    if host.len() >= 2 && host.starts_with('[') && host.ends_with(']') {
        host = host.get(1..host.len() - 1).unwrap_or_default();
    }
    if let Some(i) = host.rfind('%')
        && i > 0
    {
        host = host.get(..i).unwrap_or_default();
    }
    if gonet::ip::parse_addr(host).is_some() {
        return String::new();
    }
    let mut name = name;
    while let Some(n) = name.strip_suffix('.') {
        name = n;
    }
    name.to_string()
}

/// The RustCrypto provider with Go 1.27.3's default key exchanges (`crate::kx`).
/// Cipher suites in Go's preference order (`cipherSuitesPreferenceOrder`, or `...NoAES`
/// without AES-GCM hardware); Go's CBC suites have no rustls implementation.
pub(crate) fn go_provider() -> rustls::crypto::CryptoProvider {
    use rustls_rustcrypto as rc;
    let mut p = rc::provider();
    if crate::fips140_enabled() {
        // FIPS 140-3 mode: only approved key exchanges and AES-GCM suites (Go's
        // ClientHello under `GODEBUG=fips140=on`: no X25519, no ChaCha20-Poly1305, AES
        // order whatever the hardware).
        p.kx_groups = crate::kx::go_fips_groups();
        p.cipher_suites = vec![
            rc::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            rc::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            rc::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            rc::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            rc::TLS13_AES_128_GCM_SHA256,
            rc::TLS13_AES_256_GCM_SHA384,
        ];
        return p;
    }
    p.kx_groups = crate::kx::go_default_groups();
    let aes = [
        rc::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        rc::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        rc::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        rc::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ];
    let chacha = [
        rc::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        rc::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    let (tls12, tls13) = if aes_gcm_hardware() {
        (
            [aes.as_slice(), chacha.as_slice()].concat(),
            vec![
                rc::TLS13_AES_128_GCM_SHA256,
                rc::TLS13_AES_256_GCM_SHA384,
                rc::TLS13_CHACHA20_POLY1305_SHA256,
            ],
        )
    } else {
        (
            [chacha.as_slice(), aes.as_slice()].concat(),
            vec![
                rc::TLS13_CHACHA20_POLY1305_SHA256,
                rc::TLS13_AES_128_GCM_SHA256,
                rc::TLS13_AES_256_GCM_SHA384,
            ],
        )
    };
    p.cipher_suites = [tls12, tls13].concat();
    p
}

/// Go's `hasAESGCMHardwareSupport` (amd64: AES, PCLMULQDQ, SSE4.1, SSSE3; arm64: AES, PMULL).
fn aes_gcm_hardware() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

fn build_rustls(
    cfg: &Config,
) -> Result<(rustls::ClientConfig, Arc<GoVerifier>, ServerName<'static>)> {
    if cfg.server_name.is_empty() && !cfg.insecure_skip_verify {
        return Err(Error::Go(
            "tls: either ServerName or InsecureSkipVerify must be specified in the tls.Config"
                .into(),
        ));
    }
    // makeClientHello's checks, in Go's order.
    let mut next_protos_len = 0usize;
    for p in &cfg.next_protos {
        if p.is_empty() || p.len() > 255 {
            return Err(Error::Go("tls: invalid NextProtos value".into()));
        }
        next_protos_len += 1 + p.len();
    }
    if next_protos_len > 0xffff {
        return Err(Error::Go("tls: NextProtos values too large".into()));
    }
    // Config.supportedVersions(roleClient).
    let any_version = [0x0304u16, 0x0303, 0x0302, 0x0301].into_iter().any(|v| {
        !(cfg.min_version == 0 && v < VERSION_TLS12)
            && !(cfg.min_version != 0 && v < cfg.min_version)
            && !(cfg.max_version != 0 && v > cfg.max_version)
    });
    if !any_version {
        return Err(Error::Go(
            "tls: no supported versions satisfy MinVersion and MaxVersion".into(),
        ));
    }
    let min = if cfg.min_version == 0 {
        VERSION_TLS12
    } else {
        cfg.min_version
    };
    let max = if cfg.max_version == 0 {
        VERSION_TLS13
    } else {
        cfg.max_version
    };
    let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
    if min <= VERSION_TLS13 && max >= VERSION_TLS13 {
        versions.push(&rustls::version::TLS13);
    }
    if min <= VERSION_TLS12 && max >= VERSION_TLS12 {
        versions.push(&rustls::version::TLS12);
    }
    if versions.is_empty() || max < VERSION_TLS12 {
        // Configurations permitting TLS 1.0/1.1 take the legacy path (`legacy::wanted`)
        // before this, except in FIPS 140-3 mode, where Go offers only TLS 1.2 and 1.3.
        return Err(Error::Go(
            "tls: no supported versions satisfy MinVersion and MaxVersion".into(),
        ));
    }
    let verifier = Arc::new(GoVerifier {
        cfg: cfg.clone(),
        outcome: Mutex::new(None),
        state: Mutex::new((Vec::new(), Vec::new())),
        tls12: std::sync::atomic::AtomicBool::new(false),
    });
    // Go lists only the suites of the versions it offers (a TLS 1.2-only hello has no
    // TLS 1.3 suites).
    let mut provider = go_provider();
    provider
        .cipher_suites
        .retain(|cs| versions.iter().any(|v| v.version == cs.version().version));
    let provider = Arc::new(provider);
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&versions)
        .map_err(|e| Error::Go(format!("tls: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone());
    let mut certs = Vec::new();
    for c in &cfg.certificates {
        let key = c
            .signing_key(&provider, Some(verifier.clone()))
            .map_err(|e| Error::Go(format!("tls: failed to load client key: {e}")))?;
        let chain = c
            .certificate
            .iter()
            .map(|d| CertificateDer::from(d.clone()))
            .collect();
        certs.push((c.clone(), Arc::new(CertifiedKey::new(chain, key))));
    }
    let mut rc = builder.with_client_cert_resolver(Arc::new(GoClientCert {
        certs,
        always_first: cfg.get_client_certificate,
    }));
    rc.resumption = Resumption::disabled();
    if let Some(w) = &cfg.key_log_writer {
        rc.key_log = Arc::new(w.clone());
    }
    rc.enable_sni = true;
    rc.alpn_protocols = cfg
        .next_protos
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
    let sni = hostname_in_sni(&cfg.server_name);
    let name = if sni.is_empty() {
        // An IP-address ServerName makes rustls send no SNI, as Go does here.
        ServerName::IpAddress(std::net::IpAddr::from([0u8, 0, 0, 0]).into())
    } else {
        ServerName::try_from(sni.clone())
            .map_err(|_| Error::Go(format!("tls: invalid server name {sni:?}")))?
    };
    Ok((rc, verifier, name))
}

/// A record-at-a-time reader with Go's record header checks.
struct Records<S> {
    sock: S,
    buf: Vec<u8>,
}

/// Why reading a record failed.
enum RecErr {
    /// A Go error; `header` is the record header for `tls.RecordHeaderError`s.
    Go(Error, Option<[u8; 5]>),
}

impl<S: Socket> Records<S> {
    /// Reads until `buf` holds `n` bytes: `Ok(false)` on EOF before.
    fn fill(&mut self, n: usize) -> std::result::Result<bool, io::Error> {
        let mut chunk = [0u8; 16 * 1024 + 2048 + 5];
        while self.buf.len() < n {
            let want = (n - self.buf.len()).max(5).min(chunk.len());
            let got = match self.sock.read(chunk.get_mut(..want).unwrap_or_default()) {
                Ok(g) => g,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if got == 0 {
                return Ok(false);
            }
            self.buf
                .extend_from_slice(chunk.get(..got).unwrap_or_default());
        }
        Ok(true)
    }

    /// `readRecordOrCCS`'s header reading and checks; returns one whole record.
    fn read_record(
        &mut self,
        have_vers: Option<u16>,
        handshake_complete: bool,
    ) -> std::result::Result<Vec<u8>, RecErr> {
        let io = |s: &Self, e: io::Error| RecErr::Go(net_op_error(&s.sock, "read", &e), None);
        match self.fill(5) {
            Ok(true) => {}
            Ok(false) => {
                let t = if self.buf.is_empty() {
                    "EOF"
                } else {
                    "unexpected EOF"
                };
                return Err(RecErr::Go(Error::Go(t.into()), None));
            }
            Err(e) => return Err(io(self, e)),
        }
        let mut hdr = [0u8; 5];
        for (i, h) in hdr.iter_mut().enumerate() {
            *h = self.buf.get(i).copied().unwrap_or(0);
        }
        let typ = hdr[0];
        if !handshake_complete && typ == 0x80 {
            return Err(RecErr::Go(
                Error::Go("tls: unsupported SSLv2 handshake received".into()),
                Some(hdr),
            ));
        }
        let vers = u16::from_be_bytes([hdr[1], hdr[2]]);
        let n = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        match have_vers {
            Some(v) => {
                let expected = if v == VERSION_TLS13 { VERSION_TLS12 } else { v };
                if vers != expected {
                    return Err(RecErr::Go(
                        Error::Go(format!(
                            "tls: received record with version {vers:x} when expecting version {expected:x}"
                        )),
                        Some(hdr),
                    ));
                }
            }
            None => {
                if (typ != 21 && typ != 22) || vers >= 0x1000 {
                    return Err(RecErr::Go(
                        Error::Go("tls: first record does not look like a TLS handshake".into()),
                        Some(hdr),
                    ));
                }
            }
        }
        let max = if have_vers == Some(VERSION_TLS13) {
            16384 + 256
        } else {
            16384 + 2048
        };
        if n > max {
            return Err(RecErr::Go(
                Error::Go(format!("tls: oversized record received with length {n}")),
                Some(hdr),
            ));
        }
        match self.fill(5 + n) {
            Ok(true) => {}
            Ok(false) => return Err(RecErr::Go(Error::Go("unexpected EOF".into()), None)),
            Err(e) => return Err(io(self, e)),
        }
        let rec: Vec<u8> = self.buf.drain(..5 + n).collect();
        Ok(rec)
    }
}

/// A TLS client connection on rustls (every configuration that does not permit TLS 1.0/1.1).
struct RustlsConn<S: Socket> {
    rec: Records<S>,
    tls: rustls::ClientConnection,
    verifier: Arc<GoVerifier>,
    /// A sticky read error (Go's `c.in.err`).
    read_err: Option<Error>,
    eof: bool,
    /// The handshake failed because the server shares no cipher suite or version with
    /// rustls' offer (ADR-031 point 1: a second connection with Go's full offer may follow).
    negotiation_failed: bool,
}

impl<S: Socket> std::fmt::Debug for RustlsConn<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("tls::Conn").finish_non_exhaustive()
    }
}

/// A handshake failure with the record header Go's `RecordHeaderError` carries.
#[derive(Debug, Clone)]
pub struct HandshakeError {
    pub error: Error,
    /// `tls.RecordHeaderError.RecordHeader`, when the failure is one.
    pub record_header: Option<[u8; 5]>,
}

fn alert_text(a: u8) -> String {
    let t = match a {
        0 => "close notify",
        10 => "unexpected message",
        20 => "bad record MAC",
        21 => "decryption failed",
        22 => "record overflow",
        30 => "decompression failure",
        40 => "handshake failure",
        42 => "bad certificate",
        43 => "unsupported certificate",
        44 => "revoked certificate",
        45 => "expired certificate",
        46 => "unknown certificate",
        47 => "illegal parameter",
        48 => "unknown certificate authority",
        49 => "access denied",
        50 => "error decoding message",
        51 => "error decrypting message",
        60 => "export restriction",
        70 => "protocol version not supported",
        71 => "insufficient security level",
        80 => "internal error",
        86 => "inappropriate fallback",
        90 => "user canceled",
        100 => "no renegotiation",
        109 => "missing extension",
        110 => "unsupported extension",
        111 => "certificate unobtainable",
        112 => "unrecognized name",
        113 => "bad certificate status response",
        114 => "bad certificate hash value",
        115 => "unknown PSK identity",
        116 => "certificate required",
        120 => "no application protocol",
        121 => "encrypted client hello required",
        _ => return format!("tls: alert({a})"),
    };
    format!("tls: {t}")
}

impl<S: Socket> RustlsConn<S> {
    fn map_tls_error(&self, e: rustls::Error) -> Error {
        if let Some(v) = self.verifier.take() {
            return v;
        }
        match e {
            // Go's text for the server's alert. (A server that only accepts Go's TLS 1.0/1.1
            // or CBC offers alerts here where Go would connect: README, user decision.)
            rustls::Error::AlertReceived(a) => {
                Error::Go(format!("remote error: {}", alert_text(u8::from(a))))
            }
            // Other handshake failures of the TLS stack: a meaningful `tls:` text.
            other => Error::Go(format!("tls: {other}")),
        }
    }

    fn write_out(&mut self) -> std::result::Result<(), Error> {
        while self.tls.wants_write() {
            let mut out = Vec::new();
            if let Err(e) = self.tls.write_tls(&mut out) {
                return Err(Error::Go(format!("tls: {e}")));
            }
            if let Err(e) = self.rec.sock.write_all(&out) {
                return Err(net_op_error(&self.rec.sock, "write", &e));
            }
        }
        if let Err(e) = self.rec.sock.flush() {
            return Err(net_op_error(&self.rec.sock, "write", &e));
        }
        Ok(())
    }

    /// Reads one record into rustls and processes it.
    fn read_one(&mut self) -> std::result::Result<(), HandshakeError> {
        let have_vers = self.tls.protocol_version().map(u16::from);
        let complete = !self.tls.is_handshaking();
        let rec = self.rec.read_record(have_vers, complete).map_err(
            |RecErr::Go(error, record_header)| HandshakeError {
                error,
                record_header,
            },
        )?;
        let mut r: &[u8] = &rec;
        while !r.is_empty() {
            if let Err(e) = self.tls.read_tls(&mut r) {
                return Err(HandshakeError {
                    error: Error::Go(format!("tls: {e}")),
                    record_header: None,
                });
            }
        }
        if let Err(e) = self.tls.process_new_packets() {
            self.negotiation_failed |=
                legacy::negotiation_failure(&e, self.tls.protocol_version().is_some());
            // Flush any alert rustls queued, as Go sends one.
            let _ = self.write_out();
            return Err(HandshakeError {
                error: self.map_tls_error(e),
                record_header: None,
            });
        }
        Ok(())
    }

    fn handshake(&mut self) -> std::result::Result<(), HandshakeError> {
        let he = |error| HandshakeError {
            error,
            record_header: None,
        };
        while self.tls.is_handshaking() {
            self.write_out().map_err(he)?;
            if !self.tls.is_handshaking() {
                break;
            }
            self.read_one()?;
        }
        self.write_out().map_err(he)?;
        Ok(())
    }

    /// `ConnectionState().NegotiatedProtocol`.
    pub fn negotiated_protocol(&self) -> Option<String> {
        self.tls
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned())
    }

    /// `ConnectionState().Version`.
    pub fn version(&self) -> u16 {
        self.tls.protocol_version().map_or(0, u16::from)
    }

    /// `ConnectionState().PeerCertificates` (DER, leaf first).
    pub fn peer_certificates(&self) -> Vec<Vec<u8>> {
        self.tls
            .peer_certificates()
            .map(|c| c.iter().map(|d| d.to_vec()).collect())
            .unwrap_or_default()
    }

    /// `ConnectionState().VerifiedChains`: each chain leaf first, as DER (empty with
    /// `InsecureSkipVerify`, as in Go). Parse with `x509::parse_certificate`.
    pub fn verified_chains(&self) -> Vec<Vec<Vec<u8>>> {
        self.verifier
            .state
            .lock()
            .map(|s| s.0.clone())
            .unwrap_or_default()
    }

    /// `ConnectionState().OCSPResponse`: the stapled OCSP response the server sent with its
    /// certificate (status_request in TLS 1.2, the leaf's CertificateEntry in TLS 1.3);
    /// empty when none. Check it with `crate::ocsp`.
    pub fn ocsp_response(&self) -> Vec<u8> {
        self.verifier
            .state
            .lock()
            .map(|s| s.1.clone())
            .unwrap_or_default()
    }

    /// The underlying socket.
    pub fn get_ref(&self) -> &S {
        &self.rec.sock
    }

    /// The underlying socket.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.rec.sock
    }

    /// `Close()`: sends close_notify.
    pub fn close(&mut self) -> io::Result<()> {
        self.tls.send_close_notify();
        self.write_out().map_err(io_err)
    }
}

impl<S: Socket> Read for RustlsConn<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.tls.reader().read(buf) {
                Ok(n) if n > 0 => return Ok(n),
                Ok(_) => return Ok(0), // close_notify
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(io_err(Error::Go("unexpected EOF".into())));
                }
                Err(e) => return Err(io_err(Error::Go(format!("tls: {e}")))),
            }
            if self.eof {
                return Ok(0);
            }
            if let Some(e) = &self.read_err {
                return Err(io_err(e.clone()));
            }
            match self.read_one() {
                Ok(()) => {
                    // Post-handshake messages (tickets, key updates) may need replies.
                    if let Err(e) = self.write_out() {
                        return Err(io_err(e));
                    }
                }
                Err(h) => {
                    if h.error == Error::Go("EOF".into()) {
                        // EOF at a record boundary without close_notify: Go accepts it.
                        self.eof = true;
                        return Ok(0);
                    }
                    self.read_err = Some(h.error.clone());
                    return Err(io_err(h.error));
                }
            }
        }
    }
}

impl<S: Socket> Write for RustlsConn<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.tls.writer().write(buf)?;
        self.write_out().map_err(io_err)?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.write_out().map_err(io_err)
    }
}

/// `tls.Client(conn, cfg)` then `Handshake()`; the error is Go's handshake error.
pub fn client<S: Socket>(conn: S, cfg: &Config) -> Result<Conn<S>> {
    client_detailed(conn, cfg, None).map_err(|h| h.error)
}

/// [`client`] with the record header of a `RecordHeaderError` and an optional handshake
/// deadline (Go's `HandshakeContext` with a context deadline: `context deadline exceeded`).
///
/// Without a way to open a second connection, a server that rejects rustls' offer for lack of
/// a shared cipher suite (a TLS 1.2 server with only CBC suites, which Go's ClientHello also
/// offers) gets the rustls error; [`client_redial`] retries such a handshake (ADR-031).
pub fn client_detailed<S: Socket>(
    conn: S,
    cfg: &Config,
    deadline: Option<Instant>,
) -> std::result::Result<Conn<S>, HandshakeError> {
    client_redial(conn, cfg, deadline, &mut |_| None)
}

/// [`client_detailed`] that may make a second connection (ADR-031 point 1, the user's
/// qualified decision of 2026-12-13): rustls stays the engine of the first handshake. Only
/// when it fails because the server shares no cipher suite or protocol version with rustls'
/// offer (the server's `handshake_failure`, `insufficient_security` or `protocol_version`
/// alert in answer to the ClientHello, before any ServerHello; a ServerHello with a version
/// or suite rustls did not offer) and Go's ClientHello offers more (CBC suites: outside FIPS
/// 140-3 mode, with TLS 1.2 allowed) is `redial` called for a new socket, on which tlskit
/// sends Go's ClientHello for the same configuration: the same versions (TLS 1.0/1.1 only when
/// `min_version` permits them, as Go), roots, server name, ALPN, client certificates and
/// verification. Certificate, host name, authentication and every other failure are returned
/// as they are, without a second connection. `redial` gets the first attempt's error and
/// returns `None` to keep it (no retry), or the new socket (or the error opening it, which is
/// returned).
pub fn client_redial<S: Socket>(
    conn: S,
    cfg: &Config,
    deadline: Option<Instant>,
    redial: &mut dyn FnMut(&HandshakeError) -> Option<Result<S>>,
) -> std::result::Result<Conn<S>, HandshakeError> {
    if legacy::wanted(cfg) {
        return legacy::client_detailed(conn, cfg, deadline);
    }
    match rustls_client(conn, cfg, deadline) {
        Ok(c) => Ok(c),
        Err((h, negotiation)) => {
            if !negotiation || !legacy::retry_permitted(cfg) {
                return Err(h);
            }
            match redial(&h) {
                None => Err(h),
                Some(Ok(sock)) => legacy::client_detailed(sock, cfg, deadline),
                Some(Err(error)) => Err(HandshakeError {
                    error,
                    record_header: None,
                }),
            }
        }
    }
}

/// The second connection of [`client_redial`] for callers that open it themselves (a driver
/// whose TLS starts after its own protocol preamble): tlskit with Go's ClientHello for `cfg`.
/// Use it only after a first handshake failed as [`negotiation_failure`] says, and when
/// [`retry_permitted`] holds.
pub fn client_tlskit<S: Socket>(
    conn: S,
    cfg: &Config,
    deadline: Option<Instant>,
) -> std::result::Result<Conn<S>, HandshakeError> {
    legacy::client_detailed(conn, cfg, deadline)
}

pub use legacy::{negotiation_failure, retry_permitted};

/// The rustls handshake; the flag tells whether it failed for lack of a shared cipher suite or
/// version ([`client_redial`]).
fn rustls_client<S: Socket>(
    conn: S,
    cfg: &Config,
    deadline: Option<Instant>,
) -> std::result::Result<Conn<S>, (HandshakeError, bool)> {
    let he = |error| HandshakeError {
        error,
        record_header: None,
    };
    let (rc, verifier, name) = build_rustls(cfg).map_err(|e| (he(e), false))?;
    let tls = rustls::ClientConnection::new(Arc::new(rc), name)
        .map_err(|e| (he(Error::Go(format!("tls: {e}"))), false))?;
    let mut c = RustlsConn {
        rec: Records {
            sock: conn,
            buf: Vec::new(),
        },
        tls,
        verifier,
        read_err: None,
        eof: false,
        negotiation_failed: false,
    };
    if let Some(d) = deadline {
        let left = d.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err((he(Error::Go("context deadline exceeded".into())), false));
        }
        let _ = c.rec.sock.set_read_timeout(Some(left));
        let _ = c.rec.sock.set_write_timeout(Some(left));
    }
    let r = c.handshake();
    if deadline.is_some() {
        let _ = c.rec.sock.set_read_timeout(None);
        let _ = c.rec.sock.set_write_timeout(None);
    }
    match r {
        Ok(()) => Ok(Conn::from_rustls(c)),
        Err(mut h) => {
            if let Some(d) = deadline
                && Instant::now() >= d
            {
                // The context's watcher closed the connection; Go returns ctx.Err().
                return Err((he(Error::Go("context deadline exceeded".into())), false));
            }
            if c.negotiation_failed {
                // The retry's outcome (Go's ClientHello) decides the error, not rustls'.
                h.record_header = None;
            }
            Err((h, c.negotiation_failed))
        }
    }
}

/// `tls.DialWithDialer(&net.Dialer{Timeout: timeout}, network, addr, cfg)`.
pub fn dial(
    network: &str,
    addr: &str,
    cfg: &Config,
    timeout: Option<Duration>,
) -> Result<Conn<TcpConn>> {
    let deadline = timeout.map(|t| Instant::now() + t);
    let raw = gonet::Dialer {
        timeout,
        ..gonet::Dialer::default()
    }
    .dial(network, addr)?;
    let colon = addr.rfind(':').unwrap_or(addr.len());
    let mut cfg = cfg.clone();
    if cfg.server_name.is_empty() {
        cfg.server_name = addr.get(..colon).unwrap_or_default().to_string();
    }
    // A second connection to the same address when rustls and the server share no cipher
    // suite (ADR-031), within the same deadline.
    let mut redial = |_: &HandshakeError| {
        let timeout = deadline.map(|d| d.saturating_duration_since(Instant::now()));
        if timeout.is_some_and(|t| t.is_zero()) {
            return Some(Err(Error::Go("context deadline exceeded".into())));
        }
        Some(
            gonet::Dialer {
                timeout,
                ..gonet::Dialer::default()
            }
            .dial(network, addr)
            .map(TcpConn::new)
            .map_err(Error::from),
        )
    };
    client_redial(TcpConn::new(raw), &cfg, deadline, &mut redial).map_err(|h| h.error)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod key_tests {
    /// `ParseECPrivateKey` without the optional public key: derived from the scalar.
    #[test]
    fn ec_public_key_derived() {
        let p256 = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        let pk = super::ec_public_from_private(&p256, &[1u8; 32]).unwrap_or_default();
        assert_eq!(pk.len(), 65);
        assert_eq!(pk.first(), Some(&0x04));
        let p224 = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x21];
        let pk = super::ec_public_from_private(&p224, &[1u8; 28]).unwrap_or_default();
        assert_eq!(pk.len(), 57);
    }

    #[test]
    fn pkcs8_error_texts_and_trailing_data() {
        // A SEC 1 shaped structure no parser accepts: Go's hint text.
        assert_eq!(
            super::pkcs8_error(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x04, 0x01, 0x00]),
            "x509: failed to parse private key (use ParseECPrivateKey instead for this key format)"
        );
        let unknown = [
            0x30, 0x0a, 0x02, 0x01, 0x00, 0x30, 0x03, 0x06, 0x01, 0x2a, 0x04, 0x00,
        ];
        assert_eq!(
            super::pkcs8_error(&unknown),
            "x509: PKCS#8 wrapping contained private key with unknown algorithm: 1.2"
        );
        // x509.ParsePKCS8PrivateKey ignores data after the structure.
        let mut ed = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        ed.extend_from_slice(&[7u8; 32]);
        ed.extend_from_slice(&[0, 0]);
        let (der, _) = super::parse_private_key(&ed).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(der.secret_der().len(), 48);
    }
}
