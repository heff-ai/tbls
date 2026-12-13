//! The S2A (Secure Session Agent) client as tbls' Go clients use it with
//! `EXPERIMENTAL_GOOGLE_API_USE_S2A=true` (github.com/google/s2a-go v0.1.11, S2Av2): a
//! `SetUpSession` stream to the S2A service named by the metadata server (plaintext, or mTLS
//! with the MDS credentials under `/run/google-mds-mtls/`), `GetTlsConfigurationReq` for the
//! client side, then a TLS handshake with the API server in which the server's certificate
//! chain is validated by S2A (`ValidatePeerCertificateChainReq`) and the client key's
//! signatures are made by S2A (`OffloadPrivateKeyOperationReq`).
//!
//! The session's `tls::Config` is built by [`Session::client_tls_config`]
//! (`tlsconfigstore.GetTLSConfigurationForClient`).

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::ecp::{Hash, SignOpts};
use crate::h2bidi::Channel;
use crate::pb::{Enc, Msg};

/// `mtlsMDSRoot` / `mtlsMDSKey` (cloud.google.com/go/auth/internal/transport).
pub const MTLS_MDS_ROOT: &str = "/run/google-mds-mtls/root.crt";
pub const MTLS_MDS_KEY: &str = "/run/google-mds-mtls/client.key";

const SET_UP_SESSION: &str = "/s2a.proto.v2.S2AService/SetUpSession";

/// The transport credentials of the S2A connection (`loadMTLSMDSTransportCreds`).
#[derive(Clone)]
pub struct MdsCreds {
    pub roots: gohttp::x509::CertPool,
    pub cert: gohttp::tls::Certificate,
}

impl std::fmt::Debug for MdsCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MdsCreds(..)")
    }
}

fn gohttp_text(e: gohttp::Error) -> String {
    match e {
        gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => t,
    }
}

/// `loadMTLSMDSTransportCreds(root, key)` with Go's errors.
pub fn load_mtls_mds_creds(root: &str, key: &str) -> Result<MdsCreds, String> {
    let pem = crate::gofs::read_file(root, None).map_err(|crate::gofs::FsError::Go(t)| t)?;
    let mut roots = gohttp::x509::CertPool::new();
    if !roots.append_certs_from_pem(&pem) {
        return Err("failed to load MTLS MDS root certificate".into());
    }
    let cert = gohttp::tls::load_x509_key_pair(key, key).map_err(gohttp_text)?;
    Ok(MdsCreds { roots, cert })
}

/// Where the S2A service is (`s2a.ClientOptions{S2AAddress, TransportCreds}`).
#[derive(Debug, Clone)]
pub struct Options {
    pub address: String,
    pub creds: Option<MdsCreds>,
}

/// `v2.GetS2ATimeout()`: `S2A_TIMEOUT` (`time.ParseDuration`), 6 s by default.
pub fn timeout(env: &dyn crate::Env) -> Duration {
    tbls_expr::gotime::parse_duration(env.get("S2A_TIMEOUT").as_bytes())
        .ok()
        .and_then(|ns| u64::try_from(ns).ok())
        .map(Duration::from_nanos)
        .unwrap_or(Duration::from_secs(6))
}

trait Sock: Read + Write + Send {}
impl<T: Read + Write + Send> Sock for T {}

/// `retry.Run`: up to 5 retries with the S2A backoff (100 ms doubling, random pause), while
/// the deadline allows.
pub fn retry<T>(deadline: Instant, mut f: impl FnMut() -> Result<T, String>) -> Result<T, String> {
    let mut cur = Duration::from_millis(100);
    let mut attempts = 0;
    loop {
        let r = f();
        if r.is_ok() || attempts >= 5 {
            return r;
        }
        attempts += 1;
        let pause = Duration::from_nanos(1 + rand_below(cur.as_nanos() as u64));
        cur = (cur * 2).min(Duration::from_secs(30));
        let now = Instant::now();
        if now >= deadline || now + pause > deadline {
            return r;
        }
        std::thread::sleep(pause);
    }
}

fn rand_below(n: u64) -> u64 {
    let mut b = [0u8; 8];
    if getrandom(&mut b).is_err() || n == 0 {
        return n / 2;
    }
    u64::from_le_bytes(b) % n
}

fn getrandom(b: &mut [u8]) -> Result<(), ()> {
    use rand_core::RngCore;
    rand_core::OsRng.try_fill_bytes(b).map_err(|_| ())
}

/// One `SetUpSession` stream (`stream.S2AStream`).
pub struct Session {
    chan: Mutex<Channel<Box<dyn Sock>>>,
    token: Option<String>,
}

/// grpc-go's dial target forms S2A addresses use: `host:port`, `dns:///host:port`,
/// `passthrough:///host:port`.
fn target_addr(a: &str) -> &str {
    for p in ["dns:///", "passthrough:///"] {
        if let Some(r) = a.strip_prefix(p) {
            return r;
        }
    }
    a
}

impl Session {
    /// `createStream`: connects to the S2A service and opens `SetUpSession`. The token of
    /// `S2A_ACCESS_TOKEN`, when set, authenticates the session's configuration requests.
    pub fn connect(
        opts: &Options,
        env: &dyn crate::Env,
        deadline: Instant,
    ) -> Result<Session, String> {
        let addr = target_addr(&opts.address);
        let dial_err = |t: String| {
            crate::h2bidi::rpc_error(
                14,
                &format!("connection error: desc = \"transport: Error while dialing: {t}\""),
            )
        };
        let left = deadline.saturating_duration_since(Instant::now());
        let tcp = gonet::Dialer {
            timeout: Some(left),
            ..gonet::Dialer::default()
        }
        .dial("tcp", addr)
        .map_err(|e| dial_err(e.to_string()))?;
        let sock: Box<dyn Sock> = match &opts.creds {
            None => Box::new(tcp),
            Some(c) => {
                let host = gonet::dial::split_host_port(addr)
                    .map(|(h, _)| h)
                    .unwrap_or_else(|_| addr.to_string());
                let cfg = gohttp::tls::Config {
                    server_name: host,
                    root_cas: Some(c.roots.clone()),
                    certificates: vec![c.cert.clone()],
                    min_version: gohttp::tls::VERSION_TLS13,
                    next_protos: vec!["h2".into()],
                    ..gohttp::tls::Config::default()
                };
                // A second connection when the server shares no cipher suite with rustls
                // (ADR-031; S2A's TLS 1.3 minimum leaves Go's ClientHello nothing more to
                // offer, so `client_redial` does not retry today).
                let mut redial = |_: &gohttp::tls::HandshakeError| {
                    let left = deadline.saturating_duration_since(Instant::now());
                    Some(
                        gonet::Dialer {
                            timeout: Some(left),
                            ..gonet::Dialer::default()
                        }
                        .dial("tcp", addr)
                        .map(gohttp::tls::TcpConn::new)
                        .map_err(gohttp::Error::from),
                    )
                };
                let conn = gohttp::tls::client_redial(
                    gohttp::tls::TcpConn::new(tcp),
                    &cfg,
                    None,
                    &mut redial,
                )
                .map_err(|h| {
                    crate::h2bidi::rpc_error(
                        14,
                        &format!(
                            "connection error: desc = \"transport: authentication handshake failed: {}\"",
                            gohttp_text(h.error)
                        ),
                    )
                })?;
                Box::new(conn)
            }
        };
        let mut chan = Channel::new(sock, addr, opts.creds.is_some())?;
        chan.start(SET_UP_SESSION, &[])?;
        // tokenmanager.NewSingleTokenAccessTokenManager: os.LookupEnv (an empty token counts).
        let token = env.lookup("S2A_ACCESS_TOKEN");
        Ok(Session {
            chan: Mutex::new(chan),
            token,
        })
    }

    /// Sends one `SessionReq` and reads its `SessionResp`.
    fn call(&self, req: &Enc) -> Result<Vec<u8>, String> {
        let mut c = self
            .chan
            .lock()
            .map_err(|_| "S2A session poisoned".to_string())?;
        c.send(&req.0)?;
        c.recv()
    }

    /// `SessionResp.status` when present and not OK: (code, details).
    fn status(resp: &Msg) -> Option<(u64, String)> {
        let s = Msg::parse(resp.bytes(1)?).ok()?;
        let code = s.uint(1);
        (code != 0).then(|| (code, s.string(2)))
    }

    /// `GetTLSConfigurationForClient(serverHostname, ...)`.
    pub fn client_tls_config(self: &Arc<Self>, server_name: &str) -> Result<ClientConfig, String> {
        let mut req = Enc::new();
        if let Some(t) = &self.token {
            req = req.msg(2, &Enc::new().bytes_always(2, t.as_bytes()));
        }
        req = req.msg(3, &Enc::new().uint(1, 1));
        let resp = self.call(&req)?;
        let m = Msg::parse(&resp)?;
        if let Some((code, details)) = Self::status(&m) {
            return Err(format!(
                "failed to get TLS configuration from S2A: {code}, {details}"
            ));
        }
        let gtr = Msg::parse(m.bytes(2).unwrap_or_default())?;
        let cfg = Msg::parse(gtr.bytes(1).unwrap_or_default())?;
        let mut chain = Vec::new();
        for v in cfg.all_bytes(1) {
            let (block, _) = gohttp::pem::decode(v);
            let Some(block) = block else {
                return Err("certificate in CertificateChain obtained from S2Av2 is empty".into());
            };
            let c = gohttp::x509::parse_certificate(&block.bytes).map_err(gohttp_text)?;
            chain.push((block.bytes, c));
        }
        let version = |v: u64, what: &str| match v {
            1 => Ok(gohttp::tls::VERSION_TLS10),
            2 => Ok(gohttp::tls::VERSION_TLS11),
            3 => Ok(gohttp::tls::VERSION_TLS12),
            4 => Ok(gohttp::tls::VERSION_TLS13),
            0 => Err(format!(
                "S2Av2 provided invalid {what}: TLS_VERSION_UNSPECIFIED"
            )),
            n => Err(format!("S2Av2 provided invalid {what}: {n}")),
        };
        let min = version(cfg.uint(2), "MinTlsVersion")?;
        let max = version(cfg.uint(3), "MaxTlsVersion")?;
        if min > max {
            return Err("S2Av2 provided minVersion > maxVersion".into());
        }
        Ok(ClientConfig {
            session: self.clone(),
            server_name: server_name.to_string(),
            chain,
            min_version: min,
            max_version: max,
        })
    }

    /// `remoteSigner.Sign`: the signature S2A makes with the client key for `digest`.
    pub fn sign(
        &self,
        leaf: &gohttp::x509::Certificate,
        digest: &[u8],
        opts: SignOpts,
    ) -> Result<Vec<u8>, String> {
        let alg = signature_algorithm(leaf.public_key_algorithm, opts)?;
        let field = match alg {
            1 | 4 | 7 => 5,
            2 | 5 | 8 => 6,
            _ => 7,
        };
        let op = Enc::new()
            .uint(1, 1)
            .uint(2, alg)
            .bytes_always(field, digest);
        let resp = self.call(&Enc::new().msg(4, &op))?;
        let m = Msg::parse(&resp)?;
        if let Some((code, details)) = Self::status(&m) {
            return Err(format!(
                "failed to offload signing with private key to S2A: {code}, {details}"
            ));
        }
        let r = Msg::parse(m.bytes(3).unwrap_or_default())?;
        Ok(r.bytes(1).unwrap_or_default().to_vec())
    }

    /// `VerifyServerCertificateChain(hostname, UNSPECIFIED, stream, nil)`.
    pub fn verify_server_chain(&self, hostname: &str, raw: &[Vec<u8>]) -> Result<(), String> {
        let mut peer = Enc::new();
        for c in raw {
            peer = peer.bytes_always(1, c);
        }
        peer = peer.bytes(2, hostname.as_bytes());
        let v = Enc::new().msg(3, &peer);
        let resp = self.call(&Enc::new().msg(6, &v))?;
        let m = Msg::parse(&resp)?;
        if let Some((code, details)) = Self::status(&m) {
            return Err(format!(
                "failed to offload server cert verification to S2A: {code}, {details}"
            ));
        }
        let r = Msg::parse(m.bytes(5).unwrap_or_default())?;
        if r.uint(1) != 1 {
            return Err(format!("server cert verification failed: {}", r.string(2)));
        }
        Ok(())
    }
}

/// `getSignatureAlgorithm` (the `SignatureAlgorithm` enum value).
fn signature_algorithm(
    alg: gohttp::x509::PublicKeyAlgorithm,
    opts: SignOpts,
) -> Result<u64, String> {
    use gohttp::x509::PublicKeyAlgorithm as P;
    let unknown = || "unknown signature algorithm".to_string();
    match alg {
        P::Rsa => match opts {
            SignOpts::Pss(Hash::Sha256) => Ok(7),
            SignOpts::Pss(Hash::Sha384) => Ok(8),
            SignOpts::Pss(Hash::Sha512) => Ok(9),
            SignOpts::Hash(Hash::Sha256) => Ok(1),
            SignOpts::Hash(Hash::Sha384) => Ok(2),
            SignOpts::Hash(Hash::Sha512) => Ok(3),
            _ => Err(unknown()),
        },
        P::Ecdsa => match opts {
            SignOpts::Hash(Hash::Sha256) => Ok(4),
            SignOpts::Hash(Hash::Sha384) => Ok(5),
            SignOpts::Hash(Hash::Sha512) => Ok(6),
            _ => Err(unknown()),
        },
        P::Ed25519 => Ok(10),
        p => Err(format!(
            "unknown signature algorithm: {:?}",
            format!("{p:?}")
        )),
    }
}

/// The client TLS configuration S2A gave (`tls.Config` of `GetTLSConfigurationForClient`).
pub struct ClientConfig {
    pub session: Arc<Session>,
    pub server_name: String,
    /// DER and parsed certificates of the client chain, leaf first (empty: no client
    /// certificate).
    pub chain: Vec<(Vec<u8>, gohttp::x509::Certificate)>,
    pub min_version: u16,
    pub max_version: u16,
}

impl ClientConfig {
    /// The `tls.Config`: `InsecureSkipVerify` with S2A's chain validation as
    /// `VerifyPeerCertificate`, the S2A versions, ALPN `h2` (or `next_protos`), no session
    /// tickets, and the client certificate when S2A gave one.
    pub fn tls_config(&self, next_protos: &[String]) -> Result<gohttp::tls::Config, String> {
        // `Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: remoteSigner}}`:
        // the private-key operations are made by S2A over the session.
        let mut certificates = Vec::new();
        if let Some((_, leaf)) = self.chain.first() {
            let session = self.session.clone();
            let leaf = leaf.clone();
            let chain = self.chain.iter().map(|(der, _)| der.clone()).collect();
            let sign =
                move |digest: &[u8], opts| session.sign(&leaf, digest, SignOpts::from_tls(opts));
            certificates.push(
                gohttp::tls::Certificate::with_signer(chain, Arc::new(sign))
                    .map_err(gohttp_text)?,
            );
        }
        let session = self.session.clone();
        let host = self.server_name.clone();
        let verify = gohttp::tls::VerifyPeerCertificate(Arc::new(move |raw, _| {
            session
                .verify_server_chain(&host, raw)
                .map_err(gohttp::Error::Go)
        }));
        Ok(gohttp::tls::Config {
            server_name: self.server_name.clone(),
            insecure_skip_verify: true,
            min_version: self.min_version,
            max_version: self.max_version,
            next_protos: if next_protos.is_empty() {
                vec!["h2".into()]
            } else {
                next_protos.to_vec()
            },
            verify_peer_certificate: Some(verify),
            certificates,
            ..gohttp::tls::Config::default()
        })
    }
}

/// `removeServerNamePort`.
pub fn server_name_of(addr: &str) -> String {
    gonet::dial::split_host_port(addr)
        .map(|(h, _)| h)
        .unwrap_or_else(|_| addr.to_string())
}

/// `NewS2ADialTLSContextFunc(...)(ctx, "tcp", addr)` up to the TLS configuration: a
/// session and the client configuration for `addr`'s host, retried as Go retries
/// (`retry.Run` within `S2A_TIMEOUT`). The caller dials with the returned configuration.
pub fn client_config_for(
    opts: &Options,
    env: &dyn crate::Env,
    addr: &str,
) -> Result<ClientConfig, String> {
    let deadline = Instant::now() + timeout(env);
    let server_name = server_name_of(addr);
    retry(deadline, || {
        let s = Arc::new(Session::connect(opts, env, deadline)?);
        s.client_tls_config(&server_name)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn targets_and_names() {
        assert_eq!(target_addr("dns:///a:1"), "a:1");
        assert_eq!(target_addr("a:1"), "a:1");
        assert_eq!(
            server_name_of("bigquery.mtls.googleapis.com:443"),
            "bigquery.mtls.googleapis.com"
        );
        assert_eq!(server_name_of("x"), "x");
    }

    /// s2a-go's `getSignatureAlgorithm`: crypto/tls's TLS 1.0/1.1 requests (`crypto.MD5SHA1`
    /// for RSA, `crypto.SHA1` for ECDSA) are refused with Go's text, as Go's S2A signer does.
    #[test]
    fn signature_algorithms_as_go() {
        use gohttp::x509::PublicKeyAlgorithm as P;
        let unknown = Err("unknown signature algorithm".to_string());
        assert_eq!(signature_algorithm(P::Rsa, SignOpts::Hash(Hash::Md5Sha1)), unknown);
        assert_eq!(signature_algorithm(P::Ecdsa, SignOpts::Hash(Hash::Sha1)), unknown);
        assert_eq!(signature_algorithm(P::Rsa, SignOpts::Hash(Hash::Sha256)), Ok(1));
        assert_eq!(signature_algorithm(P::Rsa, SignOpts::Pss(Hash::Sha512)), Ok(9));
        assert_eq!(signature_algorithm(P::Ecdsa, SignOpts::Hash(Hash::Sha384)), Ok(5));
    }

    #[test]
    fn mds_creds_errors_as_go() {
        let e = load_mtls_mds_creds("/nonexistent/root.crt", "/nonexistent/k").unwrap_err();
        assert_eq!(e, "open /nonexistent/root.crt: no such file or directory");
    }
}
