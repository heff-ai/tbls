//! The legacy TLS path: Go's ClientHello when the configuration permits TLS 1.0 or 1.1
//! (`MinVersion` below TLS 1.2), run by `tlskit` (pure Rust, no dependencies; ADR-030).
//!
//! Go 1.27.3 sends one ClientHello offering every version `MinVersion`..`MaxVersion` allows,
//! with its default suites (AEAD first, then the four `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_{128,256}_CBC_SHA`
//! CBC suites, no RSA key exchange, no 3DES, no RC4), and continues with whatever the server
//! picks. rustls has neither TLS 1.0/1.1 nor CBC suites, and a handshake cannot move from one
//! engine to another after the ClientHello, so a configuration that permits TLS 1.0/1.1 is
//! handled here entirely (also when the server then picks TLS 1.2 AEAD or TLS 1.3); every other
//! configuration stays on rustls (`super::build_rustls`). Under `GODEBUG=fips140=on|only` Go
//! offers only TLS 1.2 and 1.3, so this path is not used then.
//!
//! Certificates are verified by this crate's port of Go's verifier (`GoVerifier`, the same as on
//! the rustls path: chain, host name, `VerifyPeerCertificate`, public key type), then the
//! server's handshake signature (`ServerKeyExchange` or `CertificateVerify`) against the leaf's
//! key. Records are read with the rustls path's record reader (Go's record header checks and
//! texts).

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tlskit::Alert;
use tlskit::auth::{
    Authenticator, ClientCredential, ClientSigner, ProtocolVersion as TkVersion, ServerAuth,
    SignatureScheme as TkScheme, Verdict,
};
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls::{Client, Config as TkConfig, Event, ExtendedMainSecret, Random, RandomError};

use super::{
    Config, GoVerifier, HandshakeError, RecErr, Records, RustlsConn, Socket, VERSION_TLS10,
    VERSION_TLS11, VERSION_TLS12, VERSION_TLS13, alert_text, der_next, hostname_in_sni, io_err,
    net_op_error, strip_int,
};
use crate::x509::{self, PublicKeyAlgorithm};
use crate::{Error, Result};

// The TLS 1.0/1.1 client signature (vendored tlskit patch, ADR-031 point 2).
mod key;

/// Whether Go's `Config.supportedVersions(roleClient)` contains TLS 1.0 or TLS 1.1 (and Go is
/// not in FIPS 140-3 mode, which drops them): the configuration must then be handled here.
pub(super) fn wanted(cfg: &Config) -> bool {
    !crate::fips140_enabled() && !versions(cfg).iter().all(|v| *v >= VERSION_TLS12)
}

/// `Config.supportedVersions(roleClient)`, highest first.
fn versions(cfg: &Config) -> Vec<u16> {
    [VERSION_TLS13, VERSION_TLS12, VERSION_TLS11, VERSION_TLS10]
        .into_iter()
        .filter(|&v| {
            !(cfg.min_version == 0 && v < VERSION_TLS12)
                && !(cfg.min_version != 0 && v < cfg.min_version)
                && !(cfg.max_version != 0 && v > cfg.max_version)
        })
        .collect()
}

/// Whether a rustls handshake that failed for lack of a shared cipher suite or version may be
/// retried with Go's full ClientHello (ADR-031 point 1): Go's offer then has more than rustls'
/// (its four ECDHE CBC suites, offered whenever TLS 1.2 is), and Go is not in FIPS 140-3 mode
/// (which offers AES-GCM only, as rustls does).
pub fn retry_permitted(cfg: &Config) -> bool {
    !crate::fips140_enabled() && versions(cfg).contains(&VERSION_TLS12)
}

/// Whether a rustls client handshake error means the server shares no cipher suite or
/// protocol version with rustls' offer (ADR-031 point 1, as the user qualified it): the
/// server's `handshake_failure`, `insufficient_security` or `protocol_version` alert before
/// any ServerHello (`server_hello_seen`: rustls has a negotiated version), or a ServerHello
/// that picks a version or suite rustls did not offer. Never certificate, host name,
/// authentication or other failures: a server alert after the ServerHello (for example about
/// the client certificate) is not one.
pub fn negotiation_failure(e: &rustls::Error, server_hello_seen: bool) -> bool {
    use rustls::{AlertDescription as A, PeerIncompatible as PI, PeerMisbehaved as PM};
    match e {
        rustls::Error::AlertReceived(
            A::HandshakeFailure | A::InsufficientSecurity | A::ProtocolVersion,
        ) => !server_hello_seen,
        rustls::Error::PeerIncompatible(
            PI::ServerTlsVersionIsDisabledByOurConfig | PI::ServerDoesNotSupportTls12Or13,
        ) => true,
        rustls::Error::PeerMisbehaved(PM::SelectedUnofferedCipherSuite) => true,
        _ => false,
    }
}

fn tk_version(v: u16) -> TkVersion {
    match v {
        VERSION_TLS10 => TkVersion::Tls10,
        VERSION_TLS11 => TkVersion::Tls11,
        VERSION_TLS12 => TkVersion::Tls12,
        _ => TkVersion::Tls13,
    }
}

fn wire_version(v: TkVersion) -> u16 {
    match v {
        TkVersion::Tls10 => VERSION_TLS10,
        TkVersion::Tls11 => VERSION_TLS11,
        TkVersion::Tls12 => VERSION_TLS12,
        TkVersion::Tls13 => VERSION_TLS13,
    }
}

/// Go's ClientHello cipher suites for these versions (`cipherSuitesPreferenceOrder` or
/// `...NoAES`, minus `disabledCipherSuites`; the TLS 1.2-only AEAD suites only when TLS 1.2 is
/// offered; the TLS 1.3 suites last, when TLS 1.3 is offered).
fn go_suites(max: u16) -> Vec<u16> {
    let aes = [0xc02b, 0xc02f, 0xc02c, 0xc030];
    let chacha = [0xcca9, 0xcca8];
    let cbc = [0xc009, 0xc013, 0xc00a, 0xc014];
    let hw = super::aes_gcm_hardware();
    let mut out = Vec::new();
    if max >= VERSION_TLS12 {
        if hw {
            out.extend(aes);
            out.extend(chacha);
        } else {
            out.extend(chacha);
            out.extend(aes);
        }
    }
    out.extend(cbc);
    if max >= VERSION_TLS13 {
        if hw {
            out.extend([0x1301, 0x1302, 0x1303]);
        } else {
            out.extend([0x1303, 0x1301, 0x1302]);
        }
    }
    out
}

/// The OS random source (`crypto/rand`).
struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, out: &mut [u8]) -> std::result::Result<(), RandomError> {
        getrandom::fill(out).map_err(|_| RandomError)
    }
}

/// What the handshake learned that the connection keeps after it (`GoVerifier` keeps the Go
/// error and the verified chains; the Authenticator is gone once a handshake fails).
struct Shared {
    verifier: Arc<GoVerifier>,
}

/// The Authenticator: Go's certificate verification, then the handshake signature.
struct GoAuth {
    shared: Arc<Shared>,
}

impl GoAuth {
    fn check(&self, a: &ServerAuth<'_>) -> std::result::Result<(), (Error, Alert)> {
        let v = &self.shared.verifier;
        let Some(leaf) = a.certificates.first() else {
            return Err((
                Error::Go("tls: received empty certificates message".into()),
                Alert::DecodeError,
            ));
        };
        let ee = CertificateDer::from(leaf.to_vec());
        let inter: Vec<CertificateDer<'static>> = a
            .certificates
            .iter()
            .skip(1)
            .map(|c| CertificateDer::from(c.to_vec()))
            .collect();
        // GoVerifier ignores the name argument (it checks `cfg.server_name`).
        let any = ServerName::IpAddress(std::net::IpAddr::from([0u8, 0, 0, 0]).into());
        if v.verify_server_cert(&ee, &inter, &any, &[], UnixTime::now())
            .is_err()
        {
            let e = v
                .take()
                .unwrap_or_else(|| Error::Go("tls: bad certificate".into()));
            return Err((e, Alert::BadCertificate));
        }
        let cert = x509::parse_certificate(leaf).map_err(|e| (e, Alert::BadCertificate))?;
        verify_signature(&cert, a).map_err(|e| (e, Alert::DecryptError))
    }
}

impl Authenticator for GoAuth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        match self.check(a) {
            Ok(()) => Verdict::Accept,
            Err((e, alert)) => {
                if let Ok(mut o) = self.shared.verifier.outcome.lock() {
                    *o = Some(e);
                }
                Verdict::Reject(alert)
            }
        }
    }
}

/// The server's handshake signature against the leaf's key; Go's
/// `tls: invalid signature by the server certificate: ...` texts.
fn verify_signature(cert: &x509::Certificate, a: &ServerAuth<'_>) -> Result<()> {
    let bad = |inner: &str| {
        Error::Go(format!(
            "tls: invalid signature by the server certificate: {inner}"
        ))
    };
    match cert.public_key_algorithm {
        PublicKeyAlgorithm::MlDsa if a.version < TkVersion::Tls13 => Err(Error::Go(
            "tls: server's certificate uses ML-DSA, which requires TLS 1.3".into(),
        )),
        // TLS 1.2: Go's checks (scheme offered, ECDSA over the key's own curve with the
        // scheme's hash, key/scheme type texts); TLS 1.3 never runs here with ML-DSA.
        _ if a.version >= TkVersion::Tls12 => {
            let offered = super::hsig::go_schemes(false);
            let r = if a.version == TkVersion::Tls12 {
                super::hsig::verify_tls12(cert, a.scheme.0, &offered, a.signed_content, a.signature)
            } else {
                super::hsig::verify_tls13(cert, a.scheme.0, a.signed_content, a.signature)
            };
            r.map_err(Error::Go)
        }
        PublicKeyAlgorithm::Rsa => {
            let (n, e) = rsa_components(&cert.public_key)
                .ok_or_else(|| bad("crypto/rsa: verification error"))?;
            let key = PublicKeyMaterial::Rsa {
                modulus: n,
                exponent: e,
            };
            sigverify::verify(a.scheme, &key, a.signed_content, a.signature, a.version)
                .map_err(|_| bad("crypto/rsa: verification error"))
        }
        PublicKeyAlgorithm::Ecdsa => {
            let key = PublicKeyMaterial::Ec(&cert.public_key);
            sigverify::verify(a.scheme, &key, a.signed_content, a.signature, a.version)
                .map_err(|_| bad("ECDSA verification failure"))
        }
        PublicKeyAlgorithm::Ed25519 => {
            let fail = || bad("Ed25519 verification failure");
            if a.scheme != TkScheme(0x0807) || a.version < TkVersion::Tls12 {
                return Err(fail());
            }
            let pk: [u8; 32] = cert.public_key.as_slice().try_into().map_err(|_| fail())?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|_| fail())?;
            let sig = ed25519_dalek::Signature::from_slice(a.signature).map_err(|_| fail())?;
            ed25519_dalek::Verifier::verify(&vk, a.signed_content, &sig).map_err(|_| fail())
        }
        // GoVerifier already refused the other key types with Go's text.
        _ => Err(Error::Go(
            "tls: server's certificate contains an unsupported type of public key".into(),
        )),
    }
}

/// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
fn rsa_components(spki_key: &[u8]) -> Option<(&[u8], &[u8])> {
    let (t, seq, _) = der_next(spki_key)?;
    if t != 0x30 {
        return None;
    }
    let (t1, n, r) = der_next(seq)?;
    let (t2, e, _) = der_next(r)?;
    (t1 == 0x02 && t2 == 0x02).then(|| (strip_int(n), strip_int(e)))
}

/// A client certificate key as a tlskit signer: the rustls-rustcrypto signing key the rustls
/// path uses (TLS 1.2/1.3 schemes), and for TLS 1.0/1.1 the key itself (`key::LegacyKey`) or
/// the remote signer.
struct GoSigner {
    key: Option<Arc<dyn rustls::sign::SigningKey>>,
    schemes: Vec<TkScheme>,
    legacy: LegacySigner,
    /// From a `GetClientCertificate` callback: sent whatever the request lists.
    callback: bool,
    /// Where a signer's Go error goes for the handshake's error text.
    shared: Arc<Shared>,
}

enum LegacySigner {
    Local(key::LegacyKey),
    Remote(super::remote::Remote),
}

impl GoSigner {
    fn new(
        c: &super::Certificate,
        key: Option<Arc<dyn rustls::sign::SigningKey>>,
        callback: bool,
        shared: Arc<Shared>,
    ) -> GoSigner {
        // Go's `signatureSchemesForCertificate` order for the key.
        let candidates = [
            0x0804u16, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0807,
            0x0904, 0x0905, 0x0906,
        ];
        let schemes = match &key {
            Some(key) => candidates
                .into_iter()
                .filter(|s| {
                    key.choose_scheme(&[rustls::SignatureScheme::from(*s)])
                        .is_some()
                })
                .map(TkScheme)
                .collect(),
            None => Vec::new(),
        };
        let legacy = match &c.remote {
            Some(r) => LegacySigner::Remote(r.clone()),
            None => LegacySigner::Local(key::LegacyKey::of(c)),
        };
        GoSigner {
            key,
            schemes,
            legacy,
            callback,
            shared,
        }
    }

    fn fail(&self, text: String) -> tlskit::Error {
        if let Ok(mut o) = self.shared.verifier.outcome.lock() {
            *o = Some(Error::Go(text));
        }
        tlskit::Error::Invalid("client certificate signature")
    }
}

impl ClientSigner for GoSigner {
    fn schemes(&self) -> &[TkScheme] {
        &self.schemes
    }

    fn sign(
        &mut self,
        scheme: TkScheme,
        content: &[u8],
    ) -> std::result::Result<Vec<u8>, tlskit::Error> {
        let signer = self
            .key
            .as_ref()
            .and_then(|k| k.choose_scheme(&[rustls::SignatureScheme::from(scheme.0)]))
            .ok_or(tlskit::Error::Unsupported("signature scheme"))?;
        signer
            .sign(content)
            .map_err(|_| tlskit::Error::Invalid("client certificate signature"))
    }

    fn legacy_fits(&self, certificate_types: &[u8]) -> bool {
        let t = match &self.legacy {
            LegacySigner::Local(k) => k.certificate_type(),
            LegacySigner::Remote(r) => r.legacy_type(),
        };
        key::fits(t, certificate_types, self.callback)
    }

    fn sign_legacy(&mut self, md5_sha1: &[u8; 36]) -> std::result::Result<Vec<u8>, tlskit::Error> {
        let r = match &self.legacy {
            LegacySigner::Local(k) => k.sign(md5_sha1),
            LegacySigner::Remote(r) => r.sign_legacy(md5_sha1),
        };
        r.map_err(|e| self.fail(e))
    }
}

/// A TLS client connection on the legacy path.
pub(super) struct LegacyConn<S: Socket> {
    rec: Records<S>,
    tls: Client<GoAuth>,
    shared: Arc<Shared>,
    /// Decrypted application data not yet read.
    app: VecDeque<u8>,
    /// A sticky read error (Go's `c.in.err`).
    read_err: Option<Error>,
    eof: bool,
    /// The configured minimum and maximum versions (Go's `supportedVersion`).
    allowed: Vec<u16>,
    /// The server's plaintext handshake bytes before its ChangeCipherSpec (to see the
    /// ServerHello version and a CertificateRequest).
    hs: Vec<u8>,
    hs_done: bool,
    /// The version the ServerHello selected.
    sh_version: Option<u16>,
    /// `KeyLogWriter` and the ClientHello random it is given.
    key_log: Option<super::KeyLogWriter>,
    client_random: Vec<u8>,
}

impl<S: Socket> LegacyConn<S> {
    fn have_vers(&self) -> Option<u16> {
        self.tls.version().map(wire_version)
    }

    fn write_out(&mut self) -> Result<()> {
        let out = self.tls.take_output();
        if self.client_random.is_empty() {
            // The first record is the ClientHello: header (5), type and length (4), version
            // (2), then the random.
            self.client_random = out.get(11..43).unwrap_or_default().to_vec();
        }
        if !out.is_empty() {
            if let Err(e) = self.rec.sock.write_all(&out) {
                return Err(net_op_error(&self.rec.sock, "write", &e));
            }
            if let Err(e) = self.rec.sock.flush() {
                return Err(net_op_error(&self.rec.sock, "write", &e));
            }
        }
        Ok(())
    }

    /// Sends a plaintext fatal alert (before any keys), as Go's `sendAlert` does then.
    fn send_plain_alert(&mut self, desc: u8) {
        let _ = self
            .rec
            .sock
            .write_all(&[21, 0x03, 0x01, 0x00, 0x02, 0x02, desc]);
        let _ = self.rec.sock.flush();
    }

    /// Looks at the server's plaintext handshake messages: Go's version check of the
    /// ServerHello.
    fn inspect(&mut self, rec: &[u8]) -> Result<()> {
        let typ = rec.first().copied().unwrap_or(0);
        if self.hs_done {
            return Ok(());
        }
        if typ == 20 {
            self.hs_done = true;
            return Ok(());
        }
        if typ != 22 {
            return Ok(());
        }
        self.hs.extend_from_slice(rec.get(5..).unwrap_or_default());
        loop {
            let Some(len) = be24(&self.hs, 1) else {
                return Ok(());
            };
            if self.hs.len() < 4 + len {
                return Ok(());
            }
            let msg: Vec<u8> = self.hs.drain(..4 + len).collect();
            let body = msg.get(4..).unwrap_or_default();
            match msg.first().copied() {
                Some(2) if self.sh_version.is_none() => {
                    self.sh_version = server_hello_version(body);
                    if let Some(v) = self.sh_version
                        && !self.allowed.contains(&v)
                    {
                        // Go: sendAlert(alertProtocolVersion) + this text.
                        self.send_plain_alert(70);
                        return Err(Error::Go(format!(
                            "tls: server selected unsupported protocol version {v:x}"
                        )));
                    }
                    if self.sh_version.is_some_and(|v| v >= VERSION_TLS13) {
                        // TLS 1.3: the rest of the handshake is encrypted.
                        self.hs_done = true;
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
    }

    /// Reads one record, checks it as Go does and feeds it to tlskit; then flushes what tlskit
    /// queued (its answer, or the alert of a failure) and collects its events.
    fn read_one(&mut self, complete: bool) -> std::result::Result<(), HandshakeError> {
        let he = |error| HandshakeError {
            error,
            record_header: None,
        };
        let have = self.have_vers();
        let rec =
            self.rec
                .read_record(have, complete)
                .map_err(|RecErr::Go(error, record_header)| HandshakeError {
                    error,
                    record_header,
                })?;
        self.inspect(&rec).map_err(he)?;
        let typ = rec.first().copied().unwrap_or(0);
        let fed = self.tls.handle_input(&rec);
        let flushed = self.write_out();
        let events = self.drain_events();
        if let Err(e) = fed {
            // The server's (encrypted, TLS 1.3) alert: `remote error: ...`, as Go reports it,
            // unless Go's verification failed first.
            if let Some(v) = self.shared.verifier.take() {
                return Err(he(v));
            }
            if let Err(remote) = events {
                return Err(he(remote));
            }
            return Err(he(self.map_error(&e, typ, &rec)));
        }
        events.map_err(he)?;
        flushed.map_err(he)
    }

    fn drain_events(&mut self) -> Result<()> {
        while let Some(ev) = self.tls.poll_event() {
            match ev {
                Event::ApplicationData(d) => self.app.extend(d),
                Event::PeerClosed => self.eof = true,
                Event::AlertReceived(a) => {
                    return Err(Error::Go(format!(
                        "remote error: {}",
                        alert_text(a.to_u8())
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Go's text for a failure tlskit reported.
    fn map_error(&self, e: &tlskit::Error, typ: u8, rec: &[u8]) -> Error {
        if let Some(v) = self.shared.verifier.take() {
            return v;
        }
        // A plaintext alert from the server (before its keys): `remote error: tls: ...`.
        if typ == 21 && rec.len() == 7 {
            return Error::Go(format!(
                "remote error: {}",
                alert_text(rec.get(6).copied().unwrap_or(0))
            ));
        }
        match e {
            tlskit::Error::Alert(a) if typ == 21 => {
                Error::Go(format!("remote error: {}", alert_text(a.to_u8())))
            }
            tlskit::Error::Alert(a) => Error::Go(alert_text(a.to_u8())),
            // RFC 8446 4.1.3 sentinel (tlskit refuses it with illegal_parameter, as Go does).
            tlskit::Error::Invalid(why) if why.contains("downgrade sentinel") => Error::Go(
                "tls: downgrade attempt detected, possibly due to a MitM attack or a broken middlebox"
                    .into(),
            ),
            other => Error::Go(format!("tls: {other}")),
        }
    }

    fn handshake(&mut self) -> std::result::Result<(), HandshakeError> {
        let he = |error| HandshakeError {
            error,
            record_header: None,
        };
        self.write_out().map_err(he)?;
        while !self.tls.is_established() {
            if self.eof {
                return Err(he(Error::Go("EOF".into())));
            }
            self.read_one(false)?;
        }
        self.log_keys();
        Ok(())
    }

    /// `KeyLogWriter` entries of the completed handshake (crypto/tls writes them while it
    /// derives the secrets; every one is known once the handshake is complete).
    fn log_keys(&self) {
        let Some(w) = &self.key_log else { return };
        let cr = &self.client_random;
        if let Some(ms) = self
            .tls
            .tls12_main_secret()
            .or_else(|| self.tls.legacy_main_secret())
        {
            w.log("CLIENT_RANDOM", cr, ms);
        } else if let Some(s) = self.tls.tls13_secrets() {
            for (label, secret) in [
                (
                    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                    s.client_handshake_traffic_secret(),
                ),
                (
                    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                    s.server_handshake_traffic_secret(),
                ),
                (
                    "CLIENT_TRAFFIC_SECRET_0",
                    s.client_application_traffic_secret(),
                ),
                (
                    "SERVER_TRAFFIC_SECRET_0",
                    s.server_application_traffic_secret(),
                ),
            ] {
                if let Some(secret) = secret {
                    w.log(label, cr, secret);
                }
            }
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.app.is_empty() {
                let n = buf.len().min(self.app.len());
                for (b, v) in buf.iter_mut().zip(self.app.drain(..n)) {
                    *b = v;
                }
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            if let Some(e) = &self.read_err {
                return Err(io_err(e.clone()));
            }
            if let Err(h) = self.read_one(true) {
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

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tls
            .send_application_data(buf)
            .map_err(|e| io_err(Error::Go(format!("tls: {e}"))))?;
        self.write_out().map_err(io_err)?;
        Ok(buf.len())
    }
}

/// The version a ServerHello selects: `supported_versions` when present, else
/// `server_version`.
fn server_hello_version(body: &[u8]) -> Option<u16> {
    let legacy = be16(body, 0)?;
    let sid_len = usize::from(*body.get(34)?);
    let mut p = 35 + sid_len + 3;
    let Some(ext_len) = be16(body, p) else {
        return Some(legacy);
    };
    let end = p + 2 + usize::from(ext_len);
    p += 2;
    while p + 4 <= end {
        let (t, l) = (be16(body, p)?, usize::from(be16(body, p + 2)?));
        if t == 0x002b && l == 2 {
            return be16(body, p + 4);
        }
        p += 4 + l;
    }
    Some(legacy)
}

/// A big-endian `u16` at `at`.
fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// A big-endian 24-bit length at `at`.
fn be24(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(*b.get(at)?) << 16 | usize::from(be16(b, at + 1)?))
}

/// Engines behind a [`Conn`] (the rustls one inline: it is the common case, and `Conn` keeps
/// the size it had before the legacy path).
#[allow(clippy::large_enum_variant)]
pub(super) enum Engine<S: Socket> {
    Rustls(RustlsConn<S>),
    Legacy(Box<LegacyConn<S>>),
}

/// A TLS client connection (`*tls.Conn`).
pub struct Conn<S: Socket> {
    engine: Engine<S>,
}

impl<S: Socket> std::fmt::Debug for Conn<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("tls::Conn").finish_non_exhaustive()
    }
}

impl<S: Socket> Conn<S> {
    pub(super) fn from_rustls(c: RustlsConn<S>) -> Conn<S> {
        Conn {
            engine: Engine::Rustls(c),
        }
    }

    /// `ConnectionState().NegotiatedProtocol`.
    pub fn negotiated_protocol(&self) -> Option<String> {
        match &self.engine {
            Engine::Rustls(c) => c.negotiated_protocol(),
            Engine::Legacy(c) => c
                .tls
                .alpn_protocol()
                .map(|p| String::from_utf8_lossy(&p).into_owned()),
        }
    }

    /// `ConnectionState().Version`.
    pub fn version(&self) -> u16 {
        match &self.engine {
            Engine::Rustls(c) => c.version(),
            Engine::Legacy(c) => c.have_vers().unwrap_or(0),
        }
    }

    /// `ConnectionState().CipherSuite` (0 before the handshake).
    pub fn cipher_suite(&self) -> u16 {
        match &self.engine {
            Engine::Rustls(c) => c
                .tls
                .negotiated_cipher_suite()
                .map_or(0, |s| u16::from(s.suite())),
            Engine::Legacy(c) => c.tls.cipher_suite().unwrap_or(0),
        }
    }

    /// `ConnectionState().PeerCertificates` (DER, leaf first).
    pub fn peer_certificates(&self) -> Vec<Vec<u8>> {
        match &self.engine {
            Engine::Rustls(c) => c.peer_certificates(),
            Engine::Legacy(c) => c.tls.peer_certificates().to_vec(),
        }
    }

    /// `ConnectionState().VerifiedChains`: each chain leaf first, as DER (empty with
    /// `InsecureSkipVerify`, as in Go). Parse with `x509::parse_certificate`.
    pub fn verified_chains(&self) -> Vec<Vec<Vec<u8>>> {
        match &self.engine {
            Engine::Rustls(c) => c.verified_chains(),
            Engine::Legacy(c) => c
                .shared
                .verifier
                .state
                .lock()
                .map(|s| s.0.clone())
                .unwrap_or_default(),
        }
    }

    /// `ConnectionState().OCSPResponse`: the stapled OCSP response (always empty on the
    /// legacy path: tlskit does not send `status_request`).
    pub fn ocsp_response(&self) -> Vec<u8> {
        match &self.engine {
            Engine::Rustls(c) => c.ocsp_response(),
            Engine::Legacy(_) => Vec::new(),
        }
    }

    /// The underlying socket.
    pub fn get_ref(&self) -> &S {
        match &self.engine {
            Engine::Rustls(c) => c.get_ref(),
            Engine::Legacy(c) => &c.rec.sock,
        }
    }

    /// The underlying socket.
    pub fn get_mut(&mut self) -> &mut S {
        match &mut self.engine {
            Engine::Rustls(c) => c.get_mut(),
            Engine::Legacy(c) => &mut c.rec.sock,
        }
    }

    /// `Close()`: sends close_notify.
    pub fn close(&mut self) -> io::Result<()> {
        match &mut self.engine {
            Engine::Rustls(c) => c.close(),
            Engine::Legacy(c) => {
                let _ = c.tls.close();
                c.write_out().map_err(io_err)
            }
        }
    }
}

impl<S: Socket> Read for Conn<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.engine {
            Engine::Rustls(c) => c.read(buf),
            Engine::Legacy(c) => c.read(buf),
        }
    }
}

impl<S: Socket> Write for Conn<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.engine {
            Engine::Rustls(c) => c.write(buf),
            Engine::Legacy(c) => c.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.engine {
            Engine::Rustls(c) => c.flush(),
            Engine::Legacy(c) => c.write_out().map_err(io_err),
        }
    }
}

/// The tlskit configuration of Go's ClientHello for `cfg` (which permits TLS 1.0 or 1.1).
fn tk_config(cfg: &Config, allowed: &[u16]) -> Result<TkConfig> {
    let max = allowed.first().copied().unwrap_or(VERSION_TLS12);
    let min = allowed.last().copied().unwrap_or(VERSION_TLS10);
    let mut b = TkConfig::builder();
    b.ceiling = tk_version(max);
    b.cipher_suites = go_suites(max);
    // Go's groups that tlskit implements (no ML-KEM hybrids): X25519, P-256, P-384, P-521
    // (the vendored tlskit's TLS 1.0/1.1 engine has P-521 too, PATCHES.md tlskit 3).
    b.groups = vec![0x001d, 0x0017, 0x0018, 0x0019];
    // Go's signature_algorithms (Ed25519 and P-521 included; tlskit's default list has
    // neither). ML-DSA is TLS 1.3 only and never reached here: rustls handles TLS 1.3.
    b.signature_schemes = super::hsig::go_schemes(false)
        .into_iter()
        .map(|s| TkScheme(u16::from(s)))
        .collect();
    let sni = hostname_in_sni(&cfg.server_name);
    b.server_name = (!sni.is_empty()).then_some(sni);
    b.alpn = cfg
        .next_protos
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
    // Go offers extended_master_secret and connects without it (outside FIPS mode).
    b.extended_main_secret = ExtendedMainSecret::OfferedAndTolerated;
    // TLS 1.0/1.1 only when the configuration permits them (the ADR-031 retry of a default
    // configuration offers TLS 1.3 and 1.2, with Go's CBC suites).
    let mut b = if min < VERSION_TLS12 {
        b.with_legacy_tls(tk_version(min))
    } else {
        b
    };
    // with_legacy_tls appends the CBC suites it supports when missing: keep Go's list.
    b.cipher_suites = go_suites(max);
    b.build()
        .map_err(|e| Error::Go(format!("tls: invalid configuration: {e:?}")))
}

/// [`super::client_detailed`] for a configuration that permits TLS 1.0 or 1.1.
pub(super) fn client_detailed<S: Socket>(
    conn: S,
    cfg: &Config,
    deadline: Option<Instant>,
) -> std::result::Result<Conn<S>, HandshakeError> {
    let he = |error| HandshakeError {
        error,
        record_header: None,
    };
    // makeClientHello's checks, in Go's order.
    if cfg.server_name.is_empty() && !cfg.insecure_skip_verify {
        return Err(he(Error::Go(
            "tls: either ServerName or InsecureSkipVerify must be specified in the tls.Config"
                .into(),
        )));
    }
    let mut next_protos_len = 0usize;
    for p in &cfg.next_protos {
        if p.is_empty() || p.len() > 255 {
            return Err(he(Error::Go("tls: invalid NextProtos value".into())));
        }
        next_protos_len += 1 + p.len();
    }
    if next_protos_len > 0xffff {
        return Err(he(Error::Go("tls: NextProtos values too large".into())));
    }
    let allowed = versions(cfg);
    let tkcfg = tk_config(cfg, &allowed).map_err(he)?;
    let verifier = Arc::new(GoVerifier {
        cfg: cfg.clone(),
        outcome: Mutex::new(None),
        state: Mutex::new((Vec::new(), Vec::new())),
        tls12: std::sync::atomic::AtomicBool::new(true),
    });
    let shared = Arc::new(Shared { verifier });
    let mut tls = Client::new(
        tkcfg,
        Box::new(OsRandom),
        GoAuth {
            shared: shared.clone(),
        },
    )
    .map_err(|e| he(Error::Go(format!("tls: {e}"))))?;
    if !cfg.certificates.is_empty() {
        let provider = super::go_provider();
        let mut creds = Vec::new();
        for c in &cfg.certificates {
            // A key the rustls provider cannot load (P-224) still signs TLS 1.0/1.1.
            let key = c.signing_key(&provider, None).ok();
            let signer = GoSigner::new(c, key, cfg.get_client_certificate, shared.clone());
            let mut cred = ClientCredential::new(
                c.certificate.clone(),
                Box::new(signer) as Box<dyn ClientSigner + Send>,
            );
            if !cfg.get_client_certificate {
                // Go's getClientCertificate: a chain is acceptable when one of its
                // certificates is issued by a CA the server lists.
                cred.issuers = c
                    .certificate
                    .iter()
                    .filter_map(|der| x509::parse_certificate(der).ok())
                    .map(|p| p.raw_issuer)
                    .collect();
            }
            creds.push(cred);
            if cfg.get_client_certificate {
                break;
            }
        }
        tls.set_client_credentials(creds);
    }
    let mut c = LegacyConn {
        rec: Records {
            sock: conn,
            buf: Vec::new(),
        },
        tls,
        shared,
        app: VecDeque::new(),
        read_err: None,
        eof: false,
        allowed,
        hs: Vec::new(),
        hs_done: false,
        sh_version: None,
        key_log: cfg.key_log_writer.clone(),
        client_random: Vec::new(),
    };
    if let Some(d) = deadline {
        let left = d.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(he(Error::Go("context deadline exceeded".into())));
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
        Ok(()) => Ok(Conn {
            engine: Engine::Legacy(Box::new(c)),
        }),
        Err(mut h) => {
            if let Some(d) = deadline
                && Instant::now() >= d
            {
                h = he(Error::Go("context deadline exceeded".into()));
            }
            Err(h)
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn cfg(min: u16, max: u16) -> Config {
        Config {
            min_version: min,
            max_version: max,
            ..Config::default()
        }
    }

    #[test]
    fn only_configurations_permitting_tls10_or_11_take_the_legacy_path() {
        assert!(!wanted(&cfg(0, 0)));
        assert!(!wanted(&cfg(VERSION_TLS12, 0)));
        assert!(!wanted(&cfg(VERSION_TLS13, 0)));
        assert!(!wanted(&cfg(0, VERSION_TLS12)));
        assert!(wanted(&cfg(VERSION_TLS10, 0)));
        assert!(wanted(&cfg(VERSION_TLS11, VERSION_TLS13)));
        assert!(wanted(&cfg(VERSION_TLS10, VERSION_TLS10)));
        // MaxVersion below TLS 1.2 with the default MinVersion (1.2): no version at all,
        // Go's makeClientHello error on the rustls path.
        assert!(!wanted(&cfg(0, VERSION_TLS11)));
    }

    /// PATCHES.md tlskit 3: the TLS 1.0/1.1 ClientHello offers P-521 as Go's does, the
    /// patched engine accepts the configuration, a P-521 server key's TLS 1.0/1.1 signature
    /// (ECDSA over SHA-1) verifies, and a P-521 client key signs the SHA-1 half as Go does.
    #[test]
    fn legacy_tls_with_p521() {
        use p521::ecdsa::signature::hazmat::{PrehashSigner as _, PrehashVerifier as _};
        // The patched TLS 1.0/1.1 engine takes secp521r1 (unpatched: "unsupported group").
        let c = Config {
            server_name: "localhost".into(),
            min_version: VERSION_TLS10,
            ..Config::default()
        };
        let mut lc = tlskit::tls10::Config::deprecated_opt_in();
        lc.groups = [0x001d, 0x0017, 0x0018, 0x0019]
            .into_iter()
            .map(tlskit::tls12_msg::NamedGroup)
            .collect();
        let auth = GoAuth {
            shared: Arc::new(Shared {
                verifier: Arc::new(GoVerifier {
                    cfg: c,
                    outcome: Mutex::new(None),
                    state: Mutex::new((Vec::new(), Vec::new())),
                    tls12: std::sync::atomic::AtomicBool::new(true),
                }),
            }),
        };
        let (rng, _) = tlskit::tls::FailClosedRandom::new(Box::new(OsRandom));
        assert!(tlskit::tls10::Client::new(lc, Box::new(rng), auth).is_ok());
        // The server's ServerKeyExchange signature under a P-521 certificate key.
        let mut scalar = [5u8; 66];
        scalar[0] = 1; // below the group order
        let sk = p521::ecdsa::SigningKey::from_slice(&scalar).unwrap_or_else(|e| panic!("{e}"));
        let content = b"client_random || server_random || params";
        let digest = <sha1::Sha1 as sha1::Digest>::digest(content);
        let sig: p521::ecdsa::Signature =
            sk.sign_prehash(&digest).unwrap_or_else(|e| panic!("{e}"));
        let der = sig.to_der();
        let point = sk.verifying_key().to_sec1_point(false);
        assert_eq!(point.as_bytes().len(), 133);
        assert!(
            sigverify::verify(
                sigverify::ECDSA_SHA1,
                &PublicKeyMaterial::Ec(point.as_bytes()),
                content,
                der.as_bytes(),
                tlskit::auth::ProtocolVersion::Tls10,
            )
            .is_ok()
        );
        // The client's CertificateVerify with a P-521 key: ECDSA over the SHA-1 half.
        let md5_sha1: [u8; 36] = std::array::from_fn(|i| (i * 7) as u8);
        let k = key::LegacyKey::P521(sk.clone());
        let sig = p521::ecdsa::Signature::from_der(&k.sign(&md5_sha1).unwrap_or_default())
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            sk.verifying_key()
                .verify_prehash(&md5_sha1[16..], &sig)
                .is_ok()
        );
        assert_eq!(k.certificate_type(), Some(64));
    }

    #[test]
    fn retry_only_for_cipher_suite_or_version_refusals() {
        use rustls::{AlertDescription as A, Error as E, PeerIncompatible as PI};
        // The server's refusal of the ClientHello: retried.
        for a in [
            A::HandshakeFailure,
            A::InsufficientSecurity,
            A::ProtocolVersion,
        ] {
            assert!(negotiation_failure(&E::AlertReceived(a), false));
            // The same alert after the ServerHello (a client certificate refused, ...): not.
            assert!(!negotiation_failure(&E::AlertReceived(a), true));
        }
        assert!(negotiation_failure(
            &E::PeerIncompatible(PI::ServerTlsVersionIsDisabledByOurConfig),
            true
        ));
        assert!(negotiation_failure(
            &E::PeerMisbehaved(rustls::PeerMisbehaved::SelectedUnofferedCipherSuite),
            true
        ));
        // Certificates, authentication and every other failure: never.
        for e in [
            E::AlertReceived(A::BadCertificate),
            E::AlertReceived(A::CertificateRequired),
            E::AlertReceived(A::UnknownCA),
            E::AlertReceived(A::AccessDenied),
            E::AlertReceived(A::DecryptError),
            E::InvalidCertificate(rustls::CertificateError::Expired),
            E::InvalidCertificate(rustls::CertificateError::NotValidForName),
            E::General("x".into()),
        ] {
            assert!(!negotiation_failure(&e, false), "{e:?}");
        }
        // Go offers more than rustls only when TLS 1.2 is offered (CBC suites), outside FIPS.
        assert!(retry_permitted(&cfg(0, 0)));
        assert!(retry_permitted(&cfg(VERSION_TLS12, VERSION_TLS12)));
        assert!(!retry_permitted(&cfg(VERSION_TLS13, 0)));
    }

    #[test]
    fn the_retry_keeps_the_configured_versions() {
        // Default configuration: TLS 1.3 and 1.2 with Go's suites (CBC included), no TLS
        // 1.0/1.1.
        let c = cfg(0, 0);
        let allowed = versions(&c);
        assert_eq!(allowed, vec![VERSION_TLS13, VERSION_TLS12]);
        let tk = tk_config(&c, &allowed).unwrap_or_else(|e| panic!("{e}"));
        assert!(tk.cipher_suites().contains(&0xc013));
        let c = cfg(VERSION_TLS12, VERSION_TLS12);
        assert_eq!(versions(&c), vec![VERSION_TLS12]);
        assert!(tk_config(&c, &versions(&c)).is_ok());
    }

    #[test]
    fn legacy_client_signatures_verify() {
        use rsa::signature::hazmat::PrehashVerifier as _;
        let digest: [u8; 36] = std::array::from_fn(|i| i as u8);
        // RSA: PKCS #1 v1.5 over MD5 || SHA-1, no DigestInfo.
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        let sk = rsa::PrivateKey::new(&mut rng, 1024).unwrap_or_else(|e| panic!("{e}"));
        let k = key::LegacyKey::Rsa(Box::new(sk.clone()));
        let sig = k.sign(&digest).unwrap_or_default();
        let pk = rsa::PublicKey::from(&sk);
        assert!(
            pk.verify(rsa::Pkcs1v15Sign::new_unprefixed(), &digest, &sig)
                .is_ok()
        );
        assert_eq!(k.certificate_type(), Some(1));
        // ECDSA (P-256, P-384): the SHA-1 half; P-384's 20 octets are below half its field.
        let p256 =
            p256::ecdsa::SigningKey::from_slice(&[3u8; 32]).unwrap_or_else(|e| panic!("{e}"));
        let k = key::LegacyKey::P256(p256.clone());
        let sig = p256::ecdsa::Signature::from_der(&k.sign(&digest).unwrap_or_default())
            .unwrap_or_else(|e| panic!("{e}"));
        let mut padded = vec![0u8; 12];
        padded.extend_from_slice(&digest[16..]);
        assert!(p256.verifying_key().verify_prehash(&padded, &sig).is_ok());
        let p384 =
            p384::ecdsa::SigningKey::from_slice(&[4u8; 48]).unwrap_or_else(|e| panic!("{e}"));
        let k = key::LegacyKey::P384(p384.clone());
        let sig = p384::ecdsa::Signature::from_der(&k.sign(&digest).unwrap_or_default())
            .unwrap_or_else(|e| panic!("{e}"));
        let mut padded = vec![0u8; 28];
        padded.extend_from_slice(&digest[16..]);
        assert!(p384.verifying_key().verify_prehash(&padded, &sig).is_ok());
        assert_eq!(k.certificate_type(), Some(64));
        // Go's certificate type check, and the callback that sends whatever was asked.
        assert!(key::fits(Some(64), &[1, 64], false));
        assert!(!key::fits(Some(64), &[1], false));
        assert!(key::fits(None, &[1], true));
        let refused = key::LegacyKey::Refused(
            "tls: Ed25519 public keys are not supported before TLS 1.2".into(),
        );
        assert!(!key::fits(refused.certificate_type(), &[1, 64], false));
        assert_eq!(
            refused.sign(&digest),
            Err("tls: Ed25519 public keys are not supported before TLS 1.2".into())
        );
    }

    #[test]
    fn go_client_hello_suites() {
        let s = go_suites(VERSION_TLS13);
        assert_eq!(s.len(), 13);
        assert!(s.contains(&0xc009) && s.contains(&0xc014));
        let s = go_suites(VERSION_TLS11);
        assert_eq!(s, vec![0xc009, 0xc013, 0xc00a, 0xc014]);
    }

    #[test]
    fn server_hello_version_reads_supported_versions() {
        let mut body = vec![0x03, 0x03];
        body.extend([0u8; 32]);
        body.push(0); // session id
        body.extend([0x13, 0x01, 0x00]); // suite, compression
        body.extend([0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        assert_eq!(server_hello_version(&body), Some(VERSION_TLS13));
        let mut b10 = vec![0x03, 0x01];
        b10.extend([0u8; 32]);
        b10.push(0);
        b10.extend([0xc0, 0x13, 0x00]);
        assert_eq!(server_hello_version(&b10), Some(VERSION_TLS10));
    }

    #[test]
    fn tlskit_accepts_go_configurations() {
        for (min, max) in [
            (VERSION_TLS10, 0),
            (VERSION_TLS10, VERSION_TLS12),
            (VERSION_TLS11, VERSION_TLS11),
            (VERSION_TLS10, VERSION_TLS10),
        ] {
            let c = cfg(min, max);
            let allowed = versions(&c);
            if let Err(e) = tk_config(&c, &allowed) {
                panic!("{min:x}-{max:x}: {e}");
            }
        }
    }
}
