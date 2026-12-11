//! [`Transport`] on `crates/gohttp` (Go's `net/http` client port) and `crates/gonet` (the
//! pure-Go resolver), with the `*http.Client` of each [`ClientProfile`] configured as the Go
//! libraries configure theirs.

use std::io::Read;
use std::time::Duration;

use gohttp::http::{Client, Proxy, Request as GoRequest, Transport as GoTransport};

use crate::cert::ClientCert;
use crate::http::{ClientProfile, HttpError, LookupFailed, Request, Response, Transport};

/// The real transport. Create one per process (it pools keep-alive connections).
pub struct GoHttpTransport {
    /// Clients with a client certificate, per profile and certificate (each with its own
    /// connection pool, as Go builds a new `http.Client` for them). The error is the
    /// certificate's load error when it cannot be loaded.
    #[allow(clippy::type_complexity)]
    mtls: std::sync::Mutex<Vec<((ClientProfile, ClientCert), (Client, Option<String>))>>,
    auth_default: Client,
    oauth2_default: Client,
    api_impersonate: Client,
    metadata: Client,
    metadata_1s: Client,
}

impl Default for GoHttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl GoHttpTransport {
    pub fn new() -> Self {
        let default = GoTransport::default();
        let metadata_transport = GoTransport {
            proxy: Proxy::None,
            dial_timeout: Some(Duration::from_secs(2)),
            idle_conn_timeout: Some(Duration::from_secs(60)),
            ..GoTransport::default()
        };
        GoHttpTransport {
            mtls: std::sync::Mutex::new(Vec::new()),
            auth_default: Client {
                transport: default.clone(),
                timeout: Some(Duration::from_secs(30)),
            },
            oauth2_default: Client {
                transport: default.clone(),
                timeout: None,
            },
            api_impersonate: Client {
                transport: GoTransport {
                    max_idle_conns_per_host: 100,
                    ..GoTransport::default()
                },
                timeout: None,
            },
            metadata: Client {
                transport: metadata_transport.clone(),
                timeout: Some(Duration::from_secs(5)),
            },
            metadata_1s: Client {
                transport: metadata_transport,
                timeout: Some(Duration::from_secs(1)),
            },
        }
    }

    fn client(&self, p: ClientProfile) -> &Client {
        match p {
            ClientProfile::AuthDefault => &self.auth_default,
            ClientProfile::Oauth2Default => &self.oauth2_default,
            ClientProfile::ApiImpersonate => &self.api_impersonate,
            ClientProfile::Metadata => &self.metadata,
            ClientProfile::MetadataCtx1s => &self.metadata_1s,
        }
    }
}

/// The error-chain properties Go's callers test, from the `*url.Error` text gohttp
/// produces (gohttp reports texts only; see the README).
fn classify(text: &str) -> (bool, bool, bool) {
    let timeout = text.ends_with("i/o timeout")
        || text.contains("(Client.Timeout exceeded")
        || text.ends_with("context deadline exceeded")
        || text.ends_with("TLS handshake timeout");
    let temporary = timeout;
    let conn = text.ends_with("connection refused") || text.ends_with("connection reset by peer");
    let retryable = conn || temporary || text.ends_with(": unexpected EOF");
    (retryable, timeout, temporary)
}

/// A TLS alert or handshake failure that a missing client certificate causes.
fn missing_cert_failure(text: &str) -> bool {
    text.contains("remote error: tls: certificate required")
        || text.contains("remote error: tls: bad certificate")
        || text.contains("remote error: tls: handshake failure")
        || text.contains("remote error: tls: unknown certificate")
}

impl GoHttpTransport {
    /// The profile's client with `cert` presented when the server asks
    /// (`TLSClientConfig.GetClientCertificate`).
    fn mtls_client(&self, p: ClientProfile, cert: &ClientCert) -> (Client, Option<String>) {
        let Ok(mut m) = self.mtls.lock() else {
            return (self.client(p).clone(), None);
        };
        if let Some((_, c)) = m.iter().find(|((q, k), _)| *q == p && k == cert) {
            return c.clone();
        }
        let base = self.client(p);
        let (certificates, err) = match cert.tls_certificate() {
            Ok(c) => (vec![c], None),
            // Go calls the provider at the handshake and fails it with this error when the
            // server asks for a certificate; gohttp's certificates are fixed per transport,
            // so the error is kept and reported if the handshake fails for want of one.
            Err(e) => (Vec::new(), Some(e)),
        };
        let mut transport = base.transport.clone();
        transport.pool = gohttp::http::ConnPool::default();
        transport.tls_client_config = Some(gohttp::tls::Config {
            certificates,
            get_client_certificate: true,
            ..gohttp::tls::Config::default()
        });
        let c = Client {
            transport,
            timeout: base.timeout,
        };
        m.push(((p, cert.clone()), (c.clone(), err.clone())));
        (c, err)
    }

    fn send(&self, client: &Client, req: &Request) -> Result<Response, HttpError> {
        let mut r = match GoRequest::new(&req.method, &req.url, req.body.clone()) {
            Ok(r) => r,
            Err(gohttp::Error::Go(t)) => return Err(HttpError::NewRequest(t)),
            Err(gohttp::Error::Unsupported(u)) => return Err(HttpError::NewRequest(u)),
        };
        for (k, v) in &req.headers {
            if k == "Content-Length" {
                // Go writes the length from the body, not from the header map.
                continue;
            }
            r.header.add(k, v);
        }
        let mut resp = match client.do_request(r) {
            Ok(resp) => resp,
            Err(gohttp::Error::Go(text)) => {
                let (retryable, timeout, temporary) = classify(&text);
                return Err(HttpError::Do {
                    text,
                    retryable,
                    timeout,
                    temporary,
                });
            }
            Err(gohttp::Error::Unsupported(text)) => {
                let (retryable, timeout, temporary) = classify(&text);
                return Err(HttpError::Do {
                    text,
                    retryable,
                    timeout,
                    temporary,
                });
            }
        };
        let body = match req.body_limit {
            None => match resp.body.read_all() {
                Ok(b) => b,
                Err(gohttp::Error::Go(t)) => return Err(HttpError::ReadBody(t)),
                Err(gohttp::Error::Unsupported(u)) => return Err(HttpError::ReadBody(u)),
            },
            Some(n) => {
                let mut b = Vec::new();
                if let Err(e) = (&mut resp.body).take(n as u64).read_to_end(&mut b) {
                    // gohttp's reader carries Go's text as the error message.
                    return Err(HttpError::ReadBody(e.to_string()));
                }
                b
            }
        };
        let headers = resp
            .header
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| (k.to_string(), v.clone())))
            .collect();
        Ok(Response {
            status_code: resp.status_code,
            status: resp.status.clone(),
            headers,
            body,
        })
    }

}

impl Transport for GoHttpTransport {
    fn round_trip(&self, req: &Request) -> Result<Response, HttpError> {
        self.send(self.client(req.profile), req)
    }

    fn round_trip_cert(&self, req: &Request, cert: &ClientCert) -> Result<Response, HttpError> {
        let (client, load_err) = self.mtls_client(req.profile, cert);
        match (self.send(&client, req), load_err) {
            (Err(HttpError::Do { text, .. }), Some(e)) if missing_cert_failure(&text) => {
                Err(HttpError::Do {
                    text: format!(
                        "{} {}: {e}",
                        crate::http::method_title(&req.method),
                        crate::goquote::quote_str(&req.url)
                    ),
                    retryable: false,
                    timeout: false,
                    temporary: false,
                })
            }
            (r, _) => r,
        }
    }

    fn lookup_host(&self, host: &str) -> Result<Vec<String>, LookupFailed> {
        gonet::Dialer::default()
            .lookup_ip(host)
            .map(|ips| ips.iter().map(|ip| ip.go_string()).collect())
            .map_err(|_| LookupFailed)
    }
}
