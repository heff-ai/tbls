//! Channel bindings for `epa enabled` (go-mssqldb `integratedauth.GenerateCBTFromTLSConnState`)
//! over TLS 1.2: `tls-unique` (RFC 5929), the client's Finished `verify_data` of the full
//! handshake that crypto/tls returns as `ConnectionState().TLSUnique`.
//!
//! rustls does not expose it, so it is computed as crypto/tls does: the TLS 1.2 PRF of the
//! negotiated suite over the master secret (from rustls' `KeyLog`, label `CLIENT_RANDOM`),
//! the label `client finished` and the hash of the handshake messages up to the client's
//! Finished, which [`Transcript`] collects from the plaintext records `TdsSock` carries
//! (handshake records of each direction until its ChangeCipherSpec).

use std::sync::{Arc, Mutex};

/// The handshake messages of a TLS 1.2 handshake as they cross the socket.
#[derive(Debug, Default)]
pub(crate) struct Transcript {
    /// Per direction (0: written by the client, 1: read): unparsed record bytes, and whether
    /// its ChangeCipherSpec was seen (records after it are encrypted).
    pending: [Vec<u8>; 2],
    done: [bool; 2],
    /// The handshake messages in the order they crossed (the flights alternate).
    pub(crate) messages: Vec<u8>,
}

impl Transcript {
    /// Feeds bytes written (`read == false`) or read by the client.
    pub(crate) fn feed(&mut self, read: bool, bytes: &[u8]) {
        let d = usize::from(read);
        if self.done[d] {
            return;
        }
        self.pending[d].extend_from_slice(bytes);
        loop {
            let p = &self.pending[d];
            if p.len() < 5 {
                return;
            }
            let len = usize::from(u16::from_be_bytes([p[3], p[4]]));
            if p.len() < 5 + len {
                return;
            }
            let ctype = p[0];
            let record: Vec<u8> = self.pending[d].drain(..5 + len).collect();
            match ctype {
                22 => self.messages.extend_from_slice(&record[5..]),
                // A (warning) alert: not part of the transcript.
                21 => {}
                // ChangeCipherSpec (or application data): the plaintext handshake of this
                // direction is over; after the client's, so is the transcript of its Finished
                // (a server's NewSessionTicket follows the client's Finished).
                _ => {
                    let ends = if read {
                        &mut self.done[1..]
                    } else {
                        &mut self.done[..]
                    };
                    ends.fill(true);
                    self.pending = Default::default();
                    return;
                }
            }
        }
    }
}

/// rustls' key log for one connection: keeps the TLS 1.2 master secret.
#[derive(Debug, Default)]
pub(crate) struct MasterSecret(Mutex<Option<Vec<u8>>>);

impl rustls::KeyLog for MasterSecret {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if label == "CLIENT_RANDOM"
            && let Ok(mut s) = self.0.lock()
        {
            *s = Some(secret.to_vec());
        }
    }
}

impl MasterSecret {
    pub(crate) fn new() -> Arc<MasterSecret> {
        Arc::new(MasterSecret::default())
    }
    fn get(&self) -> Option<Vec<u8>> {
        self.0.lock().ok().and_then(|s| s.clone())
    }
}

/// `TLSUnique` of a TLS 1.2 connection: `PRF(master_secret, "client finished",
/// Hash(handshake_messages))[..12]` with the suite's PRF and hash. `None` for TLS 1.3 (Go's
/// `GenerateCBTFromTLSConnState` binds nothing there) or a missing secret.
pub(crate) fn tls_unique(
    suite: Option<rustls::SupportedCipherSuite>,
    secret: &MasterSecret,
    transcript: &Transcript,
) -> Option<[u8; 12]> {
    let Some(rustls::SupportedCipherSuite::Tls12(s)) = suite else {
        return None;
    };
    let ms = secret.get()?;
    let hash = s.common.hash_provider.hash(&transcript.messages);
    let mut out = [0u8; 12];
    s.prf_provider
        .for_secret(&mut out, &ms, b"client finished", hash.as_ref());
    Some(out)
}

/// `TLSUnique` of a gohttp connection (certificate verification, `tlsmin` below 1.2, the
/// ADR-031 second connection): the client's Finished `verify_data` from the master secret its
/// `KeyLogWriter` gave (`CLIENT_RANDOM`), the negotiated version and suite, and the handshake
/// messages; crypto/tls's PRF for TLS 1.0/1.1 (MD5 and SHA-1) and TLS 1.2 (SHA-384 for the
/// `*_GCM_SHA384` suites, else SHA-256). `None` for TLS 1.3 or a missing secret.
pub(crate) fn tls_unique_of(
    version: u16,
    suite: u16,
    secret: &MasterSecret,
    transcript: &Transcript,
) -> Option<[u8; 12]> {
    let ms: [u8; 48] = secret.get()?.try_into().ok()?;
    match version {
        0x0301 | 0x0302 => Some(tlskit::tls10::finished_verify_data(
            &ms,
            true,
            &transcript.messages,
        )),
        0x0303 => {
            let prf = if matches!(suite, 0xc02c | 0xc030 | 0x009d) {
                tlskit::tls12_msg::PrfHash::Sha384
            } else {
                tlskit::tls12_msg::PrfHash::Sha256
            };
            Some(tlskit::tls12::finished_verify_data(
                prf,
                &ms,
                true,
                &transcript.messages,
            ))
        }
        _ => None,
    }
}

/// gohttp's `KeyLogWriter` keeping the master secret in `secret`.
pub(crate) fn key_log_writer(secret: &Arc<MasterSecret>) -> gohttp::tls::KeyLogWriter {
    let secret = secret.clone();
    gohttp::tls::KeyLogWriter(Arc::new(move |label, client_random, s| {
        rustls::KeyLog::log(&*secret, label, client_random, s);
    }))
}

/// go-mssqldb's NTLM channel binding of `GenerateCBTFromTLSUnique(tlsUnique)`:
/// `ChannelBindings.Md5Hash()` of `{TLSUnique, 0, nil, 0, nil, "tls-unique:" + tlsUnique}`.
pub(crate) fn ntlm_binding(tls_unique: &[u8]) -> Vec<u8> {
    use md5::Digest;
    let mut app = b"tls-unique:".to_vec();
    app.extend_from_slice(tls_unique);
    let mut b = Vec::with_capacity(20 + app.len());
    for v in [0u32, 0, 0, 0, app.len() as u32] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&app);
    md5::Md5::digest(&b).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_keeps_plaintext_handshake_records() {
        let mut t = Transcript::default();
        // A ClientHello split over two writes, then the server's flight in one read with two
        // records, then CKE + CCS + an encrypted Finished in one write.
        let ch = [22u8, 3, 1, 0, 4, 1, 0, 0, 0];
        t.feed(false, &ch[..3]);
        t.feed(false, &ch[3..]);
        t.feed(true, &[22, 3, 3, 0, 2, 2, 0, 22, 3, 3, 0, 1, 14]);
        t.feed(
            false,
            &[22, 3, 3, 0, 1, 16, 20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 2, 9, 9],
        );
        // The server's NewSessionTicket, CCS and Finished.
        t.feed(
            true,
            &[22, 3, 3, 0, 1, 4, 20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 1, 7],
        );
        assert_eq!(t.messages, vec![1, 0, 0, 0, 2, 0, 14, 16]);
    }

    #[test]
    fn tls_unique_of_gohttp_connections_matches_the_rustls_computation() {
        // Same master secret and messages: the TLS 1.2 PRF by suite (SHA-256 / SHA-384), as
        // for the rustls setups (whose values the Go probe checked).
        let secret = MasterSecret::new();
        rustls::KeyLog::log(&*secret, "CLIENT_RANDOM", &[1; 32], &[0x5a; 48]);
        let t = Transcript {
            messages: b"client hello, server hello, ...".to_vec(),
            ..Transcript::default()
        };
        for (suite, rs) in [
            (
                0xc02f,
                rustls_rustcrypto::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ),
            (
                0xc030,
                rustls_rustcrypto::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ),
        ] {
            assert_eq!(
                tls_unique_of(0x0303, suite, &secret, &t),
                tls_unique(Some(rs), &secret, &t)
            );
        }
        // A TLS 1.2 CBC suite (tlskit): SHA-256 PRF.
        assert_eq!(
            tls_unique_of(0x0303, 0xc013, &secret, &t),
            tls_unique_of(0x0303, 0xc02f, &secret, &t)
        );
        assert!(tls_unique_of(0x0301, 0xc013, &secret, &t).is_some());
        assert_eq!(tls_unique_of(0x0304, 0x1301, &secret, &t), None);
        assert_eq!(
            tls_unique_of(0x0303, 0xc02f, &MasterSecret::default(), &t),
            None
        );
    }

    #[test]
    fn ntlm_binding_like_go() {
        // go-mssqldb: GenerateCBTFromTLSUnique([]byte{1..12}).Md5Hash()
        let tu: Vec<u8> = (1..=12).collect();
        let got = ntlm_binding(&tu);
        assert_eq!(
            got.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            NTLM_BINDING_1_TO_12
        );
    }

    /// A TLS stream over TCP that feeds a [`Transcript`], as `TdsSock` does.
    struct Capture(std::net::TcpStream, Transcript);

    impl std::io::Read for Capture {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1.feed(true, &buf[..n]);
            Ok(n)
        }
    }

    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = self.0.write(buf)?;
            self.1.feed(false, &buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

    /// `tls-unique` and the NTLM binding against crypto/tls' `TLSUnique` and go-mssqldb's
    /// `GenerateCBTFromTLSConnState`: run with the probe's server address in
    /// `TBLS_TLS_UNIQUE_PROBE` and its output file in `TBLS_TLS_UNIQUE_PROBE_OUT`
    /// (`tests/probes/tls_unique.go.txt`); skipped without them.
    #[test]
    fn tls_unique_like_go_probe() {
        use std::io::{Read, Write};
        let (Ok(addr), Ok(out)) = (
            std::env::var("TBLS_TLS_UNIQUE_PROBE"),
            std::env::var("TBLS_TLS_UNIQUE_PROBE_OUT"),
        ) else {
            return;
        };
        let before = std::fs::read_to_string(&out)
            .unwrap_or_default()
            .lines()
            .count();
        let config = crate::tls::skip_verify_config(0, &[]).unwrap();
        let secret = MasterSecret::new();
        let mut config = (*config).clone();
        config.key_log = secret.clone();
        let name = crate::tls::server_name("localhost").unwrap();
        let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let tcp = std::net::TcpStream::connect(&addr).unwrap();
        let mut st = rustls::StreamOwned::new(conn, Capture(tcp, Transcript::default()));
        while st.conn.is_handshaking() {
            st.conn.complete_io(&mut st.sock).unwrap();
        }
        st.flush().unwrap();
        let mut b = [0u8; 1];
        st.read_exact(&mut b).unwrap();
        let tu = tls_unique(st.conn.negotiated_cipher_suite(), &secret, &st.sock.1).unwrap();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let got = format!("{} {}", hex(&tu), hex(&ntlm_binding(&tu)));
        let mut lines = Vec::new();
        for _ in 0..50 {
            lines = std::fs::read_to_string(&out)
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect::<Vec<_>>();
            if lines.len() > before {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(
            lines.get(before),
            Some(&got),
            "{:?}",
            st.conn.negotiated_cipher_suite()
        );
        println!("{got} {:?}", st.conn.negotiated_cipher_suite());
    }

    /// Printed by go-mssqldb v1.11.2's `GenerateCBTFromTLSUnique` + `Md5Hash` (probe
    /// `tests/probes/tls_unique.go.txt`).
    const NTLM_BINDING_1_TO_12: &str = "ebbc2400e4a1660831f1d36d993fa37b";
}
