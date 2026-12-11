//! TLS for the TDS connection: rustls with the pure-Rust RustCrypto provider
//! (`rustls-rustcrypto`: no ring, no aws-lc-rs, no C or assembly).
//!
//! Used for the setups go-mssqldb configures with `InsecureSkipVerify` (`TrustServerCertificate`,
//! the default when `encrypt` is not given, and `servercertificate`): the certificate chain
//! and the host name are not checked, but, as Go's `crypto/tls` still does, the handshake
//! signature is verified with the certificate's public key, also for the v1 certificates SQL
//! Server generates for itself (which `gohttp`'s verifier, used for every verifying setup,
//! does not accept).

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use schema_rs::{Error, Result};

/// The RustCrypto provider with Go's key exchanges and cipher suites, as `gohttp` offers them
/// (`go_provider`): under `GODEBUG=fips140=on|only|debug` (`gohttp::fips140_mode`) only
/// Go's FIPS 140-3 approved set (no X25519, AES-GCM suites only).
fn go_provider() -> rustls::crypto::CryptoProvider {
    use rustls_rustcrypto as rc;
    let mut p = rc::provider();
    if gohttp::fips140_mode().is_some() {
        p.kx_groups = gohttp::kx::go_fips_groups();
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
    p.kx_groups = gohttp::kx::go_default_groups();
    p
}

/// `tls.Config{InsecureSkipVerify: true}` on the RustCrypto provider, TLS 1.2 and 1.3 (Go's
/// client defaults).
pub(crate) fn skip_verify_config(min_version: u16, alpn: &[&str]) -> Result<Arc<ClientConfig>> {
    static TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    static TLS12_13: &[&rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS13, &rustls::version::TLS12];
    let provider = Arc::new(go_provider());
    let algs = provider.signature_verification_algorithms;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(if min_version >= 0x0304 {
            TLS13
        } else {
            TLS12_13
        })
        // The provider has suites for both versions: rustls accepts this configuration.
        .map_err(|e| Error::Go(format!("tls: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipChainVerifier { algs }))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Ok(Arc::new(config))
}

/// The SNI / server name Go puts in `tls.Config.ServerName` (the host).
pub(crate) fn server_name(host: &str) -> Result<ServerName<'static>> {
    // A name rustls cannot put in SNI (not a DNS name): no SNI is sent (an IP address);
    // with InsecureSkipVerify nothing is checked against the name.
    Ok(ServerName::try_from(host.to_string())
        .unwrap_or(ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into())))
}

/// Go's `crypto/tls` text of a handshake failure in the rustls stack of the
/// `InsecureSkipVerify` setups: the server's alert as `remote error: tls: <alert>`, other
/// failures as a `tls:` text.
pub(crate) fn handshake_error_text(e: &std::io::Error) -> Option<String> {
    let r = e.get_ref()?.downcast_ref::<rustls::Error>()?;
    Some(match r {
        rustls::Error::AlertReceived(a) => {
            format!("remote error: {}", alert_text(u8::from(*a)))
        }
        other => format!("tls: {other}"),
    })
}

/// crypto/tls `alert.String()` with its `tls: ` prefix (`alert.Error()`).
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

#[derive(Debug)]
struct SkipChainVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl SkipChainVerifier {
    fn verify(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let bad = || rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature);
        let (alg_id, public_key) = subject_public_key_info(cert.as_ref()).ok_or_else(|| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let candidates = self
            .algs
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == dss.scheme)
            .map(|(_, algs)| *algs)
            .ok_or_else(bad)?;
        for alg in candidates {
            if alg.public_key_alg_id().as_ref() != alg_id {
                continue;
            }
            return alg
                .verify_signature(public_key, message, dss.signature())
                .map(|_| HandshakeSignatureValid::assertion())
                .map_err(|_| bad());
        }
        Err(bad())
    }
}

impl ServerCertVerifier for SkipChainVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        // InsecureSkipVerify: Go still parses the leaf certificate.
        if subject_public_key_info(end_entity.as_ref()).is_none() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.verify(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        use SignatureScheme as S;
        let tls13 = matches!(
            dss.scheme,
            S::ECDSA_NISTP521_SHA512
                | S::ECDSA_NISTP384_SHA384
                | S::ECDSA_NISTP256_SHA256
                | S::RSA_PSS_SHA512
                | S::RSA_PSS_SHA384
                | S::RSA_PSS_SHA256
                | S::ED25519
        );
        if !tls13 {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            ));
        }
        self.verify(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// One DER TLV: (tag, contents, rest).
fn der(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The SubjectPublicKeyInfo of an X.509 certificate (any version): the AlgorithmIdentifier
/// contents and the subjectPublicKey bits.
fn subject_public_key_info(cert: &[u8]) -> Option<(&[u8], &[u8])> {
    let (0x30, cert, _) = der(cert)? else {
        return None;
    };
    let (0x30, tbs, _) = der(cert)? else {
        return None;
    };
    let mut rest = tbs;
    // [0] EXPLICIT version (absent in v1 certificates)
    if rest.first() == Some(&0xa0) {
        rest = der(rest)?.2;
    }
    // serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        rest = der(rest)?.2;
    }
    let (0x30, spki, _) = der(rest)? else {
        return None;
    };
    let (0x30, alg, rest) = der(spki)? else {
        return None;
    };
    let (0x03, bits, _) = der(rest)? else {
        return None;
    };
    let (&unused, key) = bits.split_first()?;
    if unused != 0 {
        return None;
    }
    Some((alg, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_lengths() {
        assert_eq!(
            der(&[0x30, 0x01, 0x05, 0x09]),
            Some((0x30, &[0x05][..], &[0x09][..]))
        );
        assert_eq!(
            der(&[0x30, 0x81, 0x01, 0x05]),
            Some((0x30, &[0x05][..], &[][..]))
        );
        assert_eq!(der(&[0x30, 0x02, 0x05]), None);
        assert_eq!(der(&[0x30, 0x80]), None);
    }

    #[test]
    fn config_builds() {
        assert!(skip_verify_config(0, &[]).is_ok());
        assert!(skip_verify_config(0x0304, &["tds/8.0"]).is_ok());
        assert!(server_name("localhost").is_ok());
        assert!(server_name("127.0.0.1").is_ok());
    }
}
