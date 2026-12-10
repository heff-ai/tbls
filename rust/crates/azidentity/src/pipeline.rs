//! azcore v1.23.1's HTTP pipeline as azidentity builds it (`azcore.NewClient` with default
//! options): the telemetry policy's `User-Agent`, the retry policy, the body download, over
//! azcore's default transport (`http.ProxyFromEnvironment`, TLS 1.2+, HTTP/2 attempted).

use std::time::{Duration, Instant};

use gohttp::http::{Client, Request, Transport};

use crate::{Error, Result, unsupported};

/// `policy.RetryOptions` after `setDefaults`.
#[derive(Debug, Clone)]
pub(crate) struct Retry {
    pub(crate) max_retries: u32,
    pub(crate) delay: Duration,
    pub(crate) max_delay: Duration,
    pub(crate) codes: &'static [u16],
}

pub(crate) const DEFAULT_RETRY: Retry = Retry {
    max_retries: 3,
    delay: Duration::from_millis(800),
    max_delay: Duration::from_secs(60),
    codes: &[408, 429, 500, 502, 503, 504],
};

/// `setIMDSRetryOptionDefaults`.
pub(crate) const IMDS_RETRY: Retry = Retry {
    max_retries: 6,
    delay: Duration::from_secs(2),
    max_delay: Duration::from_secs(25),
    codes: &[
        404, 410, 429, 500, 501, 502, 503, 504, 505, 506, 507, 508, 510, 511,
    ],
};

/// `MaxRetries: -1` (the IMDS probe).
pub(crate) const NO_RETRY: Retry = Retry {
    max_retries: 0,
    delay: Duration::from_millis(800),
    max_delay: Duration::from_secs(60),
    codes: &[408, 429, 500, 502, 503, 504],
};

/// A response with its body read (azcore's body download policy).
#[derive(Debug, Clone)]
pub(crate) struct Resp {
    pub(crate) status_code: u16,
    /// `resp.Status` ("401 Unauthorized").
    pub(crate) status: String,
    pub(crate) header: gohttp::http::Header,
    pub(crate) body: Vec<u8>,
    pub(crate) method: String,
    pub(crate) scheme: String,
    pub(crate) host: String,
    pub(crate) path: String,
}

/// A request as azidentity's `doForClient` hands it to the pipeline.
pub(crate) struct Req<'a> {
    pub(crate) method: &'a str,
    pub(crate) url: String,
    pub(crate) headers: Vec<(&'static str, String)>,
    /// The body and its `Content-Type`.
    pub(crate) body: Option<(Vec<u8>, &'static str)>,
}

pub(crate) struct Pipeline {
    client: Client,
    retry: Retry,
}

fn user_agent() -> String {
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    };
    format!("azsdk-go-azidentity/v1.14.1 (go1.27.3; {os})")
}

/// `shared.RetryAfter`: `retry-after-ms`, `x-ms-retry-after-ms`, then `Retry-After`
/// seconds; zero when absent.
fn retry_after(h: &gohttp::http::Header) -> Result<Duration> {
    for k in ["Retry-After-Ms", "X-Ms-Retry-After-Ms"] {
        let v = h.get(k);
        if !v.is_empty() {
            return match v.parse::<i64>() {
                Ok(ms) if ms > 0 => Ok(Duration::from_millis(ms as u64)),
                Ok(_) => Ok(Duration::ZERO),
                Err(_) => unsupported(format!("{k}: {v}")),
            };
        }
    }
    let v = h.get("Retry-After");
    if v.is_empty() {
        return Ok(Duration::ZERO);
    }
    match v.parse::<i64>() {
        Ok(s) if s > 0 => Ok(Duration::from_secs(s as u64)),
        Ok(_) => Ok(Duration::ZERO),
        Err(_) => unsupported(format!("Retry-After as an HTTP date: {v}")),
    }
}

/// `calcDelay` with azcore's jitter (0.8 to 1.3).
fn calc_delay(r: &Retry, attempt: u32) -> Duration {
    let factor = (1u64 << attempt.min(62)) - 1;
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    let jitter = 0.8 + (u64::from_le_bytes(b) as f64 / u64::MAX as f64) / 2.0;
    let d = r.delay.as_secs_f64() * factor as f64 * jitter;
    Duration::from_secs_f64(d).min(r.max_delay)
}

impl Pipeline {
    pub(crate) fn new(retry: Retry) -> Pipeline {
        let transport = Transport {
            tls_client_config: Some(gohttp::tls::Config {
                min_version: gohttp::tls::VERSION_TLS12,
                ..gohttp::tls::Config::default()
            }),
            force_attempt_http2: true,
            max_idle_conns_per_host: 10,
            ..Transport::default()
        };
        Pipeline {
            client: Client {
                transport,
                timeout: None,
            },
            retry,
        }
    }

    /// The pipeline's `Do`: the response (any status), or the transport's `*url.Error`
    /// after the retries.
    pub(crate) fn send(&self, req: &Req<'_>) -> Result<Resp> {
        let started = Instant::now();
        let mut attempt = 1u32;
        loop {
            let mut r = Request::new(
                req.method,
                &req.url,
                req.body.as_ref().map(|(b, _)| b.clone()),
            )?;
            for (k, v) in &req.headers {
                r.header.set(k, v);
            }
            if let Some((_, ct)) = &req.body {
                r.header.set("Content-Type", ct);
            }
            r.header.set("User-Agent", &user_agent());
            let scheme = r.url.scheme.clone();
            let host = r.url.host.clone();
            let path = r.url.path.clone();
            let outcome = match self.client.do_request(r) {
                Ok(mut resp) => {
                    let body = resp.body.read_all()?;
                    Ok(Resp {
                        status_code: resp.status_code,
                        status: resp.status.clone(),
                        header: resp.header.clone(),
                        body,
                        method: req.method.to_string(),
                        scheme,
                        host,
                        path,
                    })
                }
                Err(gohttp::Error::Go(t)) => Err(t),
                Err(e) => return Err(e.into()),
            }
            .map_err(Error::Go);
            if started.elapsed() > Duration::from_secs(25) {
                // MSAL gives each call a 30 s context: its expiry is not reproduced.
                return unsupported("an Azure AD request that took longer than 25 s");
            }
            let retriable = match &outcome {
                Ok(resp) => self.retry.codes.contains(&resp.status_code),
                Err(_) => true,
            };
            if !retriable || attempt == self.retry.max_retries + 1 {
                return outcome;
            }
            let mut delay = match &outcome {
                Ok(resp) => retry_after(&resp.header)?,
                Err(_) => Duration::ZERO,
            };
            if delay.is_zero() {
                delay = calc_delay(&self.retry, attempt);
            } else if delay > self.retry.max_delay {
                return outcome;
            }
            std::thread::sleep(delay);
            attempt += 1;
        }
    }
}
