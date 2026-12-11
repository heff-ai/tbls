//! The X.509 workload certificate credential source of `external_account` files
//! (`credential_source.certificate`; cloud.google.com/go/auth
//! `credentials/internal/externalaccount/x509_provider.go`): the subject token is the JSON
//! array of the base64 DER certificates (leaf from the workload `certificate_config.json`,
//! then the trust chain file), and the STS exchange (and the impersonation request) go
//! through a client presenting the workload certificate (`createX509Client`).

use crate::cert::{self, CertConfig, SrcErr};
use crate::{Ctx, Error, go};

/// `x509Provider`.
#[derive(Debug, Clone)]
pub struct X509Source {
    pub trust_chain_path: String,
    pub config_file_path: String,
}

const PEM_CERTIFICATE_HEADER: &str = "-----BEGIN CERTIFICATE-----";

/// `parseCertificate`: the DER of the first PEM block.
fn parse_certificate(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() {
        return Err("credentials: invalid certificate data: empty input".into());
    }
    #[cfg(feature = "gohttp")]
    {
        let (block, _) = gohttp::pem::decode(data);
        let Some(block) = block else {
            return Err(
                "credentials: invalid PEM-encoded certificate data: no PEM block found".into(),
            );
        };
        if block.type_ != "CERTIFICATE" {
            return Err(format!(
                "credentials: invalid PEM-encoded certificate data: expected CERTIFICATE block type, got {}",
                block.type_
            ));
        }
        if let Err(e) = gohttp::x509::parse_certificate(&block.bytes) {
            let t = match e {
                gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => t,
            };
            return Err(format!("credentials: failed to parse certificate: {t}"));
        }
        Ok(block.bytes)
    }
    #[cfg(not(feature = "gohttp"))]
    {
        Err("credentials: X.509 certificates need the gohttp feature of gcpauth".into())
    }
}

fn b64(der: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(der)
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    crate::gofs::read_file(path, None).map_err(|crate::gofs::FsError::Go(t)| t)
}

impl X509Source {
    /// `loadLeafCertificate`.
    fn leaf(&self, config_path: &str) -> Result<Vec<u8>, String> {
        let path = match cert::parse_cert_config(config_path) {
            Ok(CertConfig::Workload { cert_path, .. }) => cert_path,
            Ok(CertConfig::Ecp) => {
                return Err("credentials: failed to get certificate path from config file: enterprise certificate proxy is enabled, certificate path is not available".into());
            }
            Err(e) => {
                return Err(format!(
                    "credentials: failed to get certificate path from config file: {}",
                    e.text()
                ));
            }
        };
        let data = read(&path)
            .map_err(|e| format!("credentials: failed to read leaf certificate file: {e}"))?;
        parse_certificate(&data)
    }

    /// `readTrustChain`.
    fn trust_chain(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut out = Vec::new();
        if self.trust_chain_path.is_empty() {
            return Ok(out);
        }
        let data = match std::fs::metadata(&self.trust_chain_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let t = read(&self.trust_chain_path).err().unwrap_or_else(|| e.to_string());
                return Err(format!("credentials: trust chain file not found: {t}"));
            }
            _ => read(&self.trust_chain_path)
                .map_err(|t| format!("credentials: failed to read trust chain file: {t}"))?,
        };
        let text = String::from_utf8_lossy(&data);
        for block in text.split(PEM_CERTIFICATE_HEADER) {
            let block = crate::external::go_trim_space(block);
            let block = block.as_str();
            if !block.is_empty() {
                let pem = format!("{PEM_CERTIFICATE_HEADER}\n{block}");
                let der = parse_certificate(pem.as_bytes()).map_err(|e| {
                    format!("credentials: error parsing certificate from trust chain file: {e}")
                })?;
                out.push(der);
            }
        }
        Ok(out)
    }

    /// `x509Provider.subjectToken`.
    pub fn subject_token(&self, ctx: &Ctx) -> Result<String, Error> {
        let config_path = cert::config_file_path(ctx, &self.config_file_path);
        if cert::parse_cert_config(&config_path) == Ok(CertConfig::Ecp) {
            // ecpSubjectToken: client.Cred of the signer.
            return match crate::ecp::cred(ctx, &config_path) {
                Ok(k) => {
                    if k.chain.is_empty() {
                        return Err(go("credentials: ECP returned an empty certificate chain"));
                    }
                    let chain: Vec<String> = k.chain.iter().map(|d| b64(d)).collect();
                    Ok(json_strings(&chain))
                }
                Err(crate::ecp::CredError::NotImplemented(_)) => {
                    Err(go(crate::ecp::NOT_IMPLEMENTED))
                }
                Err(crate::ecp::CredError::Unavailable) => Err(go(
                    "credentials: failed to initialize ECP client: cred is unavailable",
                )),
                Err(crate::ecp::CredError::Go(t)) => Err(go(format!(
                    "credentials: failed to initialize ECP client: {t}"
                ))),
            };
        }
        let leaf = self
            .leaf(&config_path)
            .map_err(|e| go(format!("credentials: failed to load leaf certificate: {e}")))?;
        let trust = self
            .trust_chain()
            .map_err(|e| go(format!("credentials: failed to read trust chain: {e}")))?;
        let mut chain = vec![b64(&leaf)];
        if let Some(first) = trust.first() {
            let f = b64(first);
            if chain.first() != Some(&f) {
                chain.push(f);
            }
            for c in trust.iter().skip(1) {
                let e = b64(c);
                if chain.first() == Some(&e) {
                    return Err(go(
                        "credentials: the leaf certificate must be at the top of the trust chain file",
                    ));
                }
                chain.push(e);
            }
        }
        Ok(json_strings(&chain))
    }
}

/// `json.Marshal([]string)` of base64 texts (no character needs escaping).
fn json_strings(v: &[String]) -> String {
    let mut out = String::from("[");
    for (i, s) in v.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        crate::gojson::append_string(&mut out, s);
    }
    out.push(']');
    out
}

/// `createX509Client(location)`'s certificate source (`cert.NewWorkloadX509CertProvider`):
/// errors are Go's (`certificate source is unavailable` when the configuration is missing).
pub fn client_cert(ctx: &Ctx, location: &str) -> Result<cert::ClientCert, Error> {
    cert::new_workload_provider(ctx, location).map_err(|e| match e {
        SrcErr::Unavailable => go(cert::SOURCE_UNAVAILABLE),
        SrcErr::Go(t) => go(t),
    })
}
