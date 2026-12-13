//! Enterprise Certificate Proxy client (net/rpc over gob on the signer's stdin/stdout)
//! against enterprise-certificate-proxy v0.3.23's own test signer
//! (`internal/signer/test/signer.go`, built from a scratch copy; see the gcpauth README).
//!
//! `GCPAUTH_ECP_SIGNER=/path/to/signer GCPAUTH_ECP_CERT=/path/to/testcert.pem
//! cargo test --features gohttp --test ecp_probe`. Skipped when unset.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use gcpauth::ecp::{self, Hash, KeyType, SignOpts};
use gcpauth::{Ctx, HttpError, MapEnv, ProcessState, Request, Response, SystemClock, Transport};

struct NoHttp;
impl Transport for NoHttp {
    fn round_trip(&self, _: &Request) -> Result<Response, HttpError> {
        Err(HttpError::NewRequest("no network in this test".into()))
    }
    fn lookup_host(&self, _: &str) -> Result<Vec<String>, gcpauth::http::LookupFailed> {
        Err(gcpauth::http::LookupFailed)
    }
}

#[test]
fn ecp_signer_as_go() {
    let (Ok(signer), Ok(cert)) = (
        std::env::var("GCPAUTH_ECP_SIGNER"),
        std::env::var("GCPAUTH_ECP_CERT"),
    ) else {
        eprintln!("GCPAUTH_ECP_SIGNER / GCPAUTH_ECP_CERT unset: skipped");
        return;
    };
    let dir = std::env::temp_dir().join(format!("gcpauth-ecp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("signer.sh");
    std::fs::write(&script, format!("#!/bin/sh\nexec '{signer}' '{cert}'\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let config = dir.join("certificate_config.json");
    std::fs::write(
        &config,
        format!(
            "{{\"cert_configs\":{{\"test\":{{\"issuer\":\"Test Issuer\"}}}},\"libs\":{{\"ecp\":\"{}\"}}}}",
            script.display()
        ),
    )
    .unwrap();
    let ctx = Ctx {
        http: Arc::new(NoHttp),
        env: Arc::new(MapEnv(Vec::new())),
        clock: Arc::new(SystemClock),
        process: Arc::new(ProcessState::new()),
    };
    let key = ecp::cred(&ctx, config.to_str().unwrap()).unwrap();
    // CertificateChain and Public as the test signer serves them (testcert.pem: one RSA
    // certificate).
    assert_eq!(key.chain.len(), 1);
    assert_eq!(key.key_type, KeyType::Rsa);
    assert!(!key.public_key.is_empty());
    // The test signer's Sign echoes the digest; two calls on one connection (gob types sent
    // once).
    let d = [5u8; 32];
    assert_eq!(key.sign(&d, SignOpts::Hash(Hash::Sha256)).unwrap(), d);
    let d2 = [6u8; 48];
    assert_eq!(key.sign(&d2, SignOpts::Pss(Hash::Sha384)).unwrap(), d2);
    // client.Key.Sign's digest check.
    assert_eq!(
        key.sign(&[1u8; 3], SignOpts::Hash(Hash::Sha256))
            .unwrap_err(),
        "digest length of 3 bytes does not match Hash function size of 32 bytes"
    );
    // No libs.ecp: ErrCredUnavailable.
    let none = dir.join("none.json");
    std::fs::write(&none, "{\"cert_configs\":{}}").unwrap();
    assert!(matches!(
        ecp::cred(&ctx, none.to_str().unwrap()),
        Err(ecp::CredError::Unavailable)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}
