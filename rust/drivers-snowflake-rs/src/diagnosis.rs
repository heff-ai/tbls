//! gosnowflake's connectivity diagnosis (`connectivity_diagnosis.go`):
//! `connectionDiagnosticsEnabled=true` checks the hosts of an allowlist file (DNS, HTTP or
//! HTTPS with the certificate chain, optionally the CRLs), logs what it finds and ends the
//! process with exit status 0 without connecting (`os.Exit(0)` in `OpenWithConfig`).

use crate::config::Config;
use crate::log::Logger;

/// `performDiagnosis` and the `os.Exit(0)` after it.
pub fn run(cfg: &Config, lg: &Logger) -> ! {
    let crl = matches!(
        cfg.cert_revocation_check_mode,
        crate::config::CertRevocationCheckMode::Advisory
            | crate::config::CertRevocationCheckMode::Enabled
    );
    lg.info(
        "driver.go:77",
        &format!(
            "Connection diagnostics enabled. Allowlist file specified in config: {}, will download CRLs in certificates: {crl}",
            cfg.connection_diagnostics_allowlist_file
        ),
        None,
    );
    perform(cfg, lg, crl);
    lg.info("driver.go:80", "Connection diagnostics finished.", None);
    lg.warn(
        "driver.go:81",
        "A connection to Snowflake was not created because the driver is running in diagnostics mode. If this is unintended then disable diagnostics check by removing the ConnectionDiagnosticsEnabled connection parameter",
        None,
    );
    goslog::prelude::flush();
    std::process::exit(0)
}

/// `allowlistEntry`.
static ENTRY: crate::gojson::StructDef = crate::gojson::StructDef {
    name: "allowlistEntry",
    type_string: "gosnowflake.allowlistEntry",
    fields: &[
        ("host", crate::gojson::GoType::Str),
        ("port", crate::gojson::GoType::Int("int")),
        ("type", crate::gojson::GoType::Str),
    ],
};
static ENTRY_TYPE: crate::gojson::GoType = crate::gojson::GoType::Struct(&ENTRY);
/// `[]allowlistEntry` (`json.Unmarshal(fileContent, &allowlist.Entries)`).
static ENTRIES_TYPE: crate::gojson::GoType =
    crate::gojson::GoType::Slice(&ENTRY_TYPE, "[]gosnowflake.allowlistEntry");

const SRC: &str = "connectivity_diagnosis.go";

fn at(line: u32) -> String {
    format!("{SRC}:{line}")
}

/// `performDiagnosis`. The remote IP of each new connection (`createDiagnosticDialContext`'s
/// info line) needs a dial hook gohttp does not offer yet: it is not written (crate README).
fn perform(cfg: &Config, lg: &Logger, crl: bool) {
    lg.info(
        &at(365),
        "[performDiagnosis] starting connectivity diagnosis based on allowlist file.",
        None,
    );
    if crl {
        lg.info(
            &at(367),
            "[performDiagnosis] CRLs will be attempted to be downloaded and parsed during https tests.",
            None,
        );
    }
    // createDiagnosticTransport: the Snowflake transport of this configuration (its
    // createTransport log lines, revocation check and proxy), with the peer certificates of
    // each TLS connection kept for doHTTPSGetCerts.
    let peers: Peers = Default::default();
    let transport = match diagnostic_transport(cfg, lg, &peers) {
        Ok(t) => t,
        Err(e) => {
            let m = error_text(&e);
            lg.log(
                crate::log::FATAL,
                &at(103),
                &format!(
                    "[createDiagnosticTransport] failed to get the transport from the config: {m}"
                ),
                None,
            );
            goslog::prelude::flush();
            std::process::exit(1);
        }
    };
    let mut path = cfg.connection_diagnostics_allowlist_file.clone();
    if path.is_empty() {
        lg.info(
            &at(124),
            "[openAndReadAllowlistJSON] allowlist.json location not specified, trying to load from current directory.",
            None,
        );
        path = "allowlist.json".into();
    }
    lg.info(
        &at(127),
        &format!("[openAndReadAllowlistJSON] reading allowlist from {path}."),
        None,
    );
    let fail = |m: String| {
        lg.error(
            &at(374),
            &format!("[performDiagnosis] error opening and parsing allowlist file: {m}"),
            None,
        );
    };
    let data = match std::fs::read(crate::easylog::go_path(&path)) {
        Ok(d) => d,
        Err(e) => return fail(crate::easylog::path_error("open", &path, &e)),
    };
    lg.debug(
        &at(133),
        "[openAndReadAllowlistJSON] parsing allowlist.json",
        None,
    );
    let entries = match crate::gojson::unmarshal_typed(&data, &ENTRIES_TYPE) {
        Ok(serde_json::Value::Array(a)) => a,
        Ok(_) => Vec::new(),
        Err(schema_rs::Error::Go(m)) => return fail(m),
        Err(schema_rs::Error::Unsupported(m)) => return fail(m),
    };
    let timeout = if cfg.client_timeout.is_zero() {
        crate::godur::GoDur::from_std(std::time::Duration::from_secs(900))
    } else {
        cfg.client_timeout
    };
    // connDiagTestedCrls
    let mut tested = std::collections::HashSet::new();
    for e in &entries {
        let host = crate::gojson::field_str(e, &ENTRY, "host");
        let port = crate::gojson::field_i64(e, &ENTRY, "port");
        let typ = crate::gojson::field_str(e, &ENTRY, "type");
        lg.info(
            &at(382),
            &format!("[performDiagnosis] DNS check - resolving {typ} hostname {host}"),
            None,
        );
        resolve_hostname(lg, &host);
        if port == 80 || port == 443 {
            let d = Diag {
                lg,
                t: &transport,
                timeout,
                peers: &peers,
            };
            let _ = d.connectivity_check(&typ, &host, port, crl, &mut tested);
        }
    }
}

/// `resolveHostname` (`net.LookupIP`).
fn resolve_hostname(lg: &Logger, host: &str) {
    match gonet::dial::Dialer::default().lookup_ip(host) {
        Err(e) => {
            let m = match e {
                gonet::Error::Go(m) | gonet::Error::Unsupported(m) => m,
            };
            lg.error(
                &at(142),
                &format!("[resolveHostname] error resolving hostname {host}: {m}"),
                None,
            );
        }
        Ok(ips) => {
            for ip in ips {
                let s = ip.go_string();
                lg.info(
                    &at(146),
                    &format!("[resolveHostname] resolved hostname {host} to {s}"),
                    None,
                );
                let private = match ip.std() {
                    std::net::IpAddr::V4(a) => a.is_private(),
                    std::net::IpAddr::V6(a) => (a.segments()[0] & 0xfe00) == 0xfc00,
                };
                if crate::ocsp::is_private_link_host(host) && !private {
                    lg.error(
                        &at(148),
                        &format!(
                            "[resolveHostname] this hostname {host} should resolve to a private IP, but {s} is public IP. Please, check your DNS configuration."
                        ),
                        None,
                    );
                }
            }
        }
    }
}

/// The peer certificates (DER, leaf first) of the diagnostic transport's last TLS handshake.
type Peers = std::sync::Arc<std::sync::Mutex<Option<Vec<Vec<u8>>>>>;

/// `createDiagnosticTransport`: `createTransport` of the Snowflake transport (its log lines,
/// its OCSP or CRL `VerifyPeerCertificate`, its proxy), here without keep-alives so that the
/// hook that keeps the peer certificates (`resp.TLS.PeerCertificates`) sees every response's
/// connection.
fn diagnostic_transport(
    cfg: &Config,
    lg: &Logger,
    peers: &Peers,
) -> crate::errors::Result<crate::transport::GoHttp> {
    use crate::transport::{DsnProxy, GoHttp, TransportKind};
    crate::transport::log_create_transport(lg, cfg, TransportKind::Snowflake)?;
    crate::conn::check_transport(cfg)?;
    let revocation = crate::crl::revocation_hook(cfg, lg)?;
    let peers = std::sync::Arc::clone(peers);
    let hook = gohttp::tls::VerifyPeerCertificate(std::sync::Arc::new(
        move |raw: &[Vec<u8>], chains: &[Vec<Vec<u8>>]| {
            if let Some(r) = &revocation {
                (r.0)(raw, chains)?;
            }
            if let Ok(mut p) = peers.lock() {
                *p = Some(raw.to_vec());
            }
            Ok(())
        },
    ));
    Ok(GoHttp::with_revocation(
        TransportKind::Snowflake,
        DsnProxy::from_config(cfg).as_ref(),
        Some(hook),
    )?
    .without_keep_alives())
}

/// The `connectivityDiagnoser` of one run.
struct Diag<'a> {
    lg: &'a Logger,
    t: &'a crate::transport::GoHttp,
    timeout: crate::godur::GoDur,
    peers: &'a Peers,
}

fn gohttp_text(e: gohttp::Error) -> String {
    match e {
        gohttp::Error::Go(m) | gohttp::Error::Unsupported(m) => m,
    }
}

fn error_text(e: &crate::errors::Error) -> String {
    match e {
        schema_rs::Error::Go(m) | schema_rs::Error::Unsupported(m) => m.clone(),
    }
}

use crate::crl::utc_string;

/// `fmt.Sprintf("%x", *big.Int)` of an INTEGER's two's-complement content.
fn serial_hex(b: &[u8]) -> String {
    let (neg, mag) = crate::crl::int_magnitude(b);
    let hex: String = mag.iter().map(|x| format!("{x:02x}")).collect();
    let hex = hex.trim_start_matches('0');
    let hex = if hex.is_empty() { "0" } else { hex };
    if neg {
        format!("-{hex}")
    } else {
        hex.to_string()
    }
}

/// `pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})`.
fn pem_certificate(der: &[u8]) -> String {
    use base64::Engine as _;
    let b = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

impl Diag<'_> {
    fn request(
        &self,
        url: &str,
    ) -> std::result::Result<(crate::transport::HttpResponse, String), String> {
        let req = crate::transport::HttpRequest {
            method: "GET".into(),
            url: url.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout: self.timeout.std(),
        };
        match self.t.round_trip_final(&req) {
            Ok(r) => Ok(r),
            Err(crate::transport::TransportError::Go { text, .. })
            | Err(crate::transport::TransportError::Unsupported(text)) => Err(text),
        }
    }

    /// `createRequest`: the info line, then `http.NewRequest`'s URL parse.
    fn create_request(&self, uri: &str) -> std::result::Result<gohttp::url::Url, String> {
        self.lg.info(
            &at(298),
            &format!("[createRequest] creating GET request to {uri}"),
            None,
        );
        gohttp::url::parse(uri).map_err(gohttp_text)
    }

    /// `checkProxy`.
    fn check_proxy(&self, url: &gohttp::url::Url) {
        match self.t.proxy_for(url) {
            Err(e) => self.lg.error(
                &at(318),
                &format!("[checkProxy] problem determining PROXY: {e}"),
                None,
            ),
            Ok(Some(p)) => self.lg.info(
                &at(321),
                &format!("[checkProxy] PROXY detected in the connection: {p}"),
                None,
            ),
            Ok(None) => {}
        }
    }

    /// `performConnectivityCheck` with `doHTTP` / `doHTTPSGetCerts`.
    fn connectivity_check(
        &self,
        typ: &str,
        host: &str,
        port: i64,
        download_crls: bool,
        tested: &mut std::collections::HashSet<String>,
    ) -> Result<(), String> {
        let lg = self.lg;
        let protocol = if port == 80 { "http" } else { "https" };
        let upper = protocol.to_uppercase();
        lg.info(
            &at(338),
            &format!("[performConnectivityCheck] {upper} check for {typ} {host}"),
            None,
        );
        let mut url = match self.create_request(&format!("{protocol}://{host}")) {
            Ok(u) => u,
            Err(m) => {
                lg.error(
                    &at(341),
                    &format!("[performConnectivityCheck] error creating request: {m}"),
                    None,
                );
                return Err(m);
            }
        };
        self.check_proxy(&url);
        let result = if protocol == "http" {
            self.do_http(&mut url)
        } else {
            self.do_https_get_certs(&url, download_crls, tested)
        };
        if let Err(m) = &result {
            lg.error(
                &at(355),
                &format!("[performConnectivityCheck] error performing {upper} check: {m}"),
                None,
            );
        }
        result
    }

    /// `doHTTP`.
    fn do_http(&self, url: &mut gohttp::url::Url) -> Result<(), String> {
        if url.host.starts_with("ocsp.snowflakecomputing.") {
            *url = gohttp::url::parse(&format!("{}/ocsp_response_cache.json", url.string()))
                .map_err(|e| {
                    format!(
                        "failed to parse the full OCSP cache URL: {}",
                        gohttp_text(e)
                    )
                })?;
        }
        let target = url.string();
        self.lg.info(
            &at(213),
            &format!("[doHTTP] testing HTTP connection to {target}"),
            None,
        );
        let (r, _) = self
            .request(&target)
            .map_err(|text| format!("HTTP GET to {target} endpoint failed: {text}"))?;
        if ![200, 403, 400].contains(&r.status) {
            return Err(format!(
                "HTTP response status from {target} endpoint: {}",
                r.status_text
            ));
        }
        self.lg.info(
            &at(229),
            &format!(
                "[doHTTP] Successfully connected to {target}, HTTP response status: {}",
                r.status_text
            ),
            None,
        );
        Ok(())
    }

    /// `doHTTPSGetCerts`.
    fn do_https_get_certs(
        &self,
        url: &gohttp::url::Url,
        download_crls: bool,
        tested: &mut std::collections::HashSet<String>,
    ) -> Result<(), String> {
        let lg = self.lg;
        let target = url.string();
        lg.info(
            &at(234),
            &format!("[doHTTPSGetCerts] connecting to {target}"),
            None,
        );
        if let Ok(mut p) = self.peers.lock() {
            *p = None;
        }
        let (r, final_url) = self
            .request(&target)
            .map_err(|text| format!("failed to connect: {text}"))?;
        let certs = self.peers.lock().ok().and_then(|mut p| p.take());
        if ![200, 403, 400].contains(&r.status) {
            return Err(format!(
                "HTTP response status from {target} endpoint: {}",
                r.status_text
            ));
        }
        lg.info(
            &at(250),
            &format!(
                "[doHTTPSGetCerts] Successfully connected to {target}, HTTP response status: {}",
                r.status_text
            ),
            None,
        );
        lg.debug(
            &at(252),
            "[doHTTPSGetCerts] getting TLS connection state",
            None,
        );
        // resp.TLS: nil when the last request of the redirect chain was plain HTTP.
        if !final_url.starts_with("https:") {
            return Err("no TLS connection state available".into());
        }
        lg.debug(
            &at(258),
            "[doHTTPSGetCerts] getting certificate chain",
            None,
        );
        let certs = certs.unwrap_or_default();
        lg.info(
            &at(260),
            &format!(
                "[doHTTPSGetCerts] Retrieved {} certificate(s).",
                certs.len()
            ),
            None,
        );
        for (i, der) in certs.iter().enumerate() {
            // The handshake parsed every peer certificate with the same parser.
            let Ok(cert) = gohttp::x509::parse_certificate(der) else {
                continue;
            };
            let serial = serial_hex(&cert.serial);
            let name =
                |raw: &[u8]| crate::ocsp::name_string(raw).unwrap_or_else(|e| error_text(&e));
            lg.info(
                &at(264),
                &format!(
                    "[doHTTPSGetCerts] Certificate {}, serial number: {serial}",
                    i + 1
                ),
                None,
            );
            lg.info(
                &at(265),
                &format!("[doHTTPSGetCerts]   Subject: {}", name(&cert.raw_subject)),
                None,
            );
            lg.info(
                &at(266),
                &format!("[doHTTPSGetCerts]   Issuer:  {}", name(&cert.raw_issuer)),
                None,
            );
            lg.info(
                &at(267),
                &format!(
                    "[doHTTPSGetCerts]   Valid:   {} to {}",
                    utc_string(cert.not_before),
                    utc_string(cert.not_after)
                ),
                None,
            );
            lg.info(
                &at(268),
                &format!(
                    "[doHTTPSGetCerts]   For further details, check https://crt.sh/?serial={serial} (non-Snowflake site)"
                ),
                None,
            );
            let dps = crate::crl::crl_distribution_points(&cert).unwrap_or_default();
            if dps.is_empty() {
                lg.info(
                    &at(283),
                    "[doHTTPSGetCerts]   CRL Distribution Points not included in the certificate.",
                    None,
                );
            } else {
                lg.info(
                    &at(272),
                    "[doHTTPSGetCerts]   CRL Distribution Points:",
                    None,
                );
                for dp in &dps {
                    lg.info(&at(274), &format!("[doHTTPSGetCerts]    - {dp}"), None);
                    if download_crls && let Err(e) = self.fetch_crl(dp, tested) {
                        lg.error(
                            &at(278),
                            &format!("[doHTTPSGetCerts]      Failed to fetch or parse CRL: {e}"),
                            None,
                        );
                    }
                }
            }
            lg.debug(&at(291), "[doHTTPSGetCerts]   certificate PEM:", None);
            lg.debug(&at(292), &pem_certificate(der), None);
        }
        Ok(())
    }

    /// `fetchCRL`.
    fn fetch_crl(
        &self,
        uri: &str,
        tested: &mut std::collections::HashSet<String>,
    ) -> Result<(), String> {
        let lg = self.lg;
        if tested.contains(uri) {
            lg.info(
                &at(159),
                &format!("[fetchCRL] CRL for {uri} already fetched and parsed."),
                None,
            );
            return Ok(());
        }
        lg.info(&at(162), &format!("[fetchCRL] fetching {uri}"), None);
        let url = match self.create_request(uri) {
            Ok(u) => u,
            Err(m) => {
                lg.error(
                    &at(165),
                    &format!("[fetchCRL] error creating request: {m}"),
                    None,
                );
                return Err(m);
            }
        };
        let (r, _) = self
            .request(&url.string())
            .map_err(|text| format!("[fetchCRL] HTTP GET to {uri} endpoint failed: {text}"))?;
        if r.status != 200 {
            return Err(format!(
                "[fetchCRL] HTTP response status from endpoint: {}",
                r.status_text
            ));
        }
        if let Some(e) = &r.body_err {
            return Err(format!(
                "[fetchCRL] failed to read response body: {}",
                error_text(e)
            ));
        }
        lg.info(
            &at(189),
            &format!(
                "[fetchCRL] {uri} retrieved successfully ({} bytes)",
                r.body.len()
            ),
            None,
        );
        lg.info(
            &at(190),
            &format!("[fetchCRL] Parsing CRL fetched from {uri}"),
            None,
        );
        // x509.ParseRevocationList; where it fails, its texts name the part of the DER it
        // rejected (Go-internal detail): one text for every such CRL here.
        let (issuer, this_update, next_update, revoked) =
            match crate::crl::diagnosis_summary(&r.body) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    return Err("[fetchCRL] Failed to parse CRL: x509: malformed crl".into());
                }
                Err(e) => {
                    return Err(format!(
                        "[fetchCRL] Failed to parse CRL: {}",
                        error_text(&e)
                    ));
                }
            };
        let issuer = crate::ocsp::name_string(&issuer).unwrap_or_else(|e| error_text(&e));
        lg.info(&at(195), &format!("    CRL Issuer: {issuer}"), None);
        lg.info(
            &at(196),
            &format!("    This Update: {}", utc_string(this_update)),
            None,
        );
        lg.info(
            &at(197),
            &format!("    Next Update: {}", utc_string(next_update)),
            None,
        );
        lg.info(
            &at(198),
            &format!("    Revoked Certificates#: {revoked}"),
            None,
        );
        tested.insert(uri.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's `time.Time.String()` of x509 times, `%x` of serials, `pem.EncodeToMemory`.
    #[test]
    fn formats_match_go() {
        assert_eq!(utc_string(0), "1970-01-01 00:00:00 +0000 UTC");
        assert_eq!(utc_string(-62_135_596_800), "0001-01-01 00:00:00 +0000 UTC");
        assert_eq!(utc_string(951_782_400), "2000-02-29 00:00:00 +0000 UTC");
        assert_eq!(utc_string(253_402_300_799), "9999-12-31 23:59:59 +0000 UTC");
        assert_eq!(utc_string(1_796_980_482), "2026-12-11 09:14:42 +0000 UTC");
        assert_eq!(serial_hex(&[0x00, 0xc0, 0xff, 0xee, 0x12]), "c0ffee12");
        assert_eq!(serial_hex(&[0x01, 0x00]), "100");
        assert_eq!(serial_hex(&[0x00]), "0");
        assert_eq!(serial_hex(&[0xff]), "-1");
        assert_eq!(serial_hex(&[0x80]), "-80");
        let pem = pem_certificate(&[0u8; 60]);
        let lines: Vec<&str> = pem.lines().collect();
        assert_eq!(lines[0], "-----BEGIN CERTIFICATE-----");
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines[2].len(), 16);
        assert_eq!(lines[3], "-----END CERTIFICATE-----");
        assert!(pem.ends_with("-----\n"));
    }

    /// `fetchCRL` over HTTP: Go's info lines for a parsed CRL, the "already fetched" line
    /// for the same URL, and the error texts of a non-200 answer and of bytes that are not
    /// a CRL.
    #[test]
    fn fetch_crl_lines() {
        use std::io::{Read as _, Write as _};
        let crl = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/diag_ca.crl"
        ))
        .unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let (status, body): (&str, Vec<u8>) = if req.starts_with("GET /ca.crl ") {
                    ("200 OK", crl.clone())
                } else if req.starts_with("GET /bad.crl ") {
                    ("200 OK", b"not a crl".to_vec())
                } else {
                    ("404 Not Found", Vec::new())
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(&body);
            }
        });
        let (lg, lines) = Logger::capture();
        lg.set_log_level("info").unwrap();
        let peers: Peers = Default::default();
        let t = crate::transport::GoHttp::with(crate::transport::TransportKind::Snowflake, None)
            .unwrap()
            .without_keep_alives();
        let d = Diag {
            lg: &lg,
            t: &t,
            timeout: crate::godur::GoDur::from_std(std::time::Duration::from_secs(10)),
            peers: &peers,
        };
        let mut tested = std::collections::HashSet::new();
        let base = format!("http://127.0.0.1:{port}");
        assert_eq!(d.fetch_crl(&format!("{base}/ca.crl"), &mut tested), Ok(()));
        assert_eq!(d.fetch_crl(&format!("{base}/ca.crl"), &mut tested), Ok(()));
        assert_eq!(
            d.fetch_crl(&format!("{base}/missing.crl"), &mut tested),
            Err("[fetchCRL] HTTP response status from endpoint: 404 Not Found".into())
        );
        assert_eq!(
            d.fetch_crl(&format!("{base}/bad.crl"), &mut tested),
            Err("[fetchCRL] Failed to parse CRL: x509: malformed crl".into())
        );
        let l = lines.lock().unwrap();
        let msgs: Vec<String> = l
            .iter()
            .map(|x| {
                x.split(" msg=")
                    .nth(1)
                    .unwrap_or_default()
                    .trim_end()
                    .to_string()
            })
            .collect();
        let want = [
            format!("\"[fetchCRL] fetching {base}/ca.crl\""),
            format!("\"[createRequest] creating GET request to {base}/ca.crl\""),
            format!("\"[fetchCRL] {base}/ca.crl retrieved successfully (262 bytes)\""),
            format!("\"[fetchCRL] Parsing CRL fetched from {base}/ca.crl\""),
            "\"    CRL Issuer: CN=Probe Root CA,OU=Unit A,O=Probe Org,C=JP\"".into(),
            "\"    This Update: 2026-12-11 09:14:42 +0000 UTC\"".into(),
            "\"    Next Update: 2027-01-10 09:14:42 +0000 UTC\"".into(),
            "\"    Revoked Certificates#: 0\"".into(),
            format!("\"[fetchCRL] CRL for {base}/ca.crl already fetched and parsed.\""),
        ];
        assert_eq!(&msgs[..want.len()], &want[..], "{l:?}");
    }

    /// A missing allowlist file is an error line (shown at gosnowflake's default level).
    #[test]
    fn missing_allowlist() {
        let (lg, lines) = Logger::capture();
        let cfg = Config {
            connection_diagnostics_allowlist_file: "/nonexistent-dir/allowlist.json".into(),
            ..Config::default()
        };
        perform(&cfg, &lg, false);
        let l = lines.lock().unwrap();
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(
            l[0].contains("[performDiagnosis] error opening and parsing allowlist file: open /nonexistent-dir/allowlist.json: no such file or directory"),
            "{}",
            l[0]
        );
    }
}
