//! azcore v1.23.1's HTTP pipeline as azidentity builds it (`azcore.NewClient` with default
//! options): the telemetry policy's `User-Agent`, the retry policy, the body download, over
//! azcore's default transport (`http.ProxyFromEnvironment`, TLS 1.2+, HTTP/2 attempted).

use std::time::{Duration, Instant};

use gohttp::http::{Client, Request, Transport};

use crate::{Error, Result};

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
/// (`strconv.Atoi` seconds, else an RFC 1123 date: the time until then); the first header
/// that gives a positive delay wins; zero when none does. The product is Go's
/// `time.Duration` arithmetic (wrapping int64 nanoseconds).
fn retry_after(h: &gohttp::http::Header, now: std::time::SystemTime) -> i64 {
    for (k, unit) in [
        ("Retry-After-Ms", 1_000_000i64),
        ("X-Ms-Retry-After-Ms", 1_000_000),
        ("Retry-After", 1_000_000_000),
    ] {
        let v = h.get(k);
        if v.is_empty() {
            continue;
        }
        let n = crate::msal::atoi(v).unwrap_or(0);
        if n > 0 {
            return n.wrapping_mul(unit);
        }
        if k == "Retry-After"
            && let Ok(t) = tbls_expr::gotime::parse(b"Mon, 02 Jan 2006 15:04:05 MST", v.as_bytes())
        {
            let now_ns = now
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            let d = t
                .unix()
                .saturating_mul(1_000_000_000)
                .saturating_sub(now_ns);
            if d > 0 {
                return d;
            }
        }
    }
    0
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

/// Strips the `Client.Timeout` note Go's client adds: the deadline here is a context
/// deadline (MSAL's 30 s, the IMDS probe's 1 s), whose errors carry none.
fn context_text(t: String) -> String {
    t.replace(" (Client.Timeout exceeded while awaiting headers)", "")
        .replace(
            " (Client.Timeout or context cancellation while reading body)",
            "",
        )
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

    /// The pipeline's `Do` without a context deadline.
    pub(crate) fn send(&self, req: &Req<'_>) -> Result<Resp> {
        self.send_until(req, None)
    }

    /// The pipeline's `Do` under a context that ends at `deadline` (MSAL gives each of its
    /// calls 30 s): the response (any status), or the transport's `*url.Error` after the
    /// retries, or `context deadline exceeded` once the deadline passed.
    pub(crate) fn send_until(&self, req: &Req<'_>, deadline: Option<Instant>) -> Result<Resp> {
        let started = Instant::now();
        let mut attempt = 1u32;
        loop {
            crate::azlog::write(
                crate::azlog::RETRY,
                &format!(
                    "=====> Try={attempt} for {} {}",
                    req.method,
                    crate::azlog::sanitized_url(&req.url)
                ),
            );
            let mut r = Request::new(
                req.method,
                &req.url,
                req.body.as_ref().map(|(b, _)| b.clone()),
            )?;
            let mut logged: Vec<(String, String)> = Vec::new();
            if let Some((b, ct)) = &req.body {
                r.header.set("Content-Type", ct);
                logged.push(("Content-Length".into(), b.len().to_string()));
                logged.push(("Content-Type".into(), ct.to_string()));
            }
            for (k, v) in &req.headers {
                if !r.header.has(k) {
                    r.header.add(k, v);
                    logged.push((gohttp::http::canonical_header_key(k), v.clone()));
                }
            }
            r.header.set("User-Agent", &user_agent());
            logged.push(("User-Agent".into(), user_agent()));
            let scheme = r.url.scheme.clone();
            let host = r.url.host.clone();
            let path = r.url.path.clone();
            let request_line = format!(
                "   {} {}\n",
                req.method,
                crate::azlog::sanitized_url(&req.url)
            );
            if crate::azlog::enabled() {
                let mut b = format!("==> OUTGOING REQUEST (Try={attempt})\n{request_line}");
                crate::azlog::header_lines(&mut b, &logged);
                crate::azlog::write(crate::azlog::REQUEST, &b);
            }
            let try_start = Instant::now();
            let client = match deadline {
                Some(d) => Client {
                    transport: self.client.transport.clone(),
                    timeout: Some(d.saturating_duration_since(Instant::now())),
                },
                None => self.client.clone(),
            };
            let outcome = match client.do_request(r) {
                Ok(mut resp) => match resp.body.read_all() {
                    Ok(body) => Ok(Resp {
                        status_code: resp.status_code,
                        status: resp.status.clone(),
                        header: resp.header.clone(),
                        body,
                        method: req.method.to_string(),
                        scheme,
                        host,
                        path,
                    }),
                    Err(e) => Err(context_text(e.to_string())),
                },
                Err(e) => Err(context_text(match e {
                    gohttp::Error::Go(t) | gohttp::Error::Unsupported(t) => t,
                })),
            };
            if crate::azlog::enabled() {
                let try_d = try_start.elapsed();
                let op_d = started.elapsed();
                let mut b = format!(
                    "==> REQUEST/RESPONSE (Try={attempt}/{}, OpTime={}) -- {}\n{request_line}",
                    crate::azlog::duration_string(try_d),
                    crate::azlog::duration_string(op_d),
                    if outcome.is_ok() {
                        "RESPONSE RECEIVED"
                    } else {
                        "REQUEST ERROR"
                    }
                );
                crate::azlog::header_lines(&mut b, &logged);
                b.push_str("   --------------------------------------------------------------------------------\n");
                match &outcome {
                    Ok(resp) => {
                        b.push_str(&format!("   RESPONSE Status: {}\n", resp.status));
                        crate::azlog::header_lines(
                            &mut b,
                            &crate::azlog::header_pairs(&resp.header),
                        );
                    }
                    Err(t) => {
                        b.push_str(&format!("   ERROR:\n{}\n", sanitize_in(t, &req.url)));
                    }
                }
                crate::azlog::write(crate::azlog::RESPONSE, &b);
                match &outcome {
                    Ok(resp) => crate::azlog::write(
                        crate::azlog::RETRY,
                        &format!("response {}", resp.status_code),
                    ),
                    Err(t) => crate::azlog::write(crate::azlog::RETRY, &format!("error {t}")),
                }
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                crate::azlog::write(
                    crate::azlog::RETRY,
                    "abort due to context deadline exceeded",
                );
                return Err(Error::Go("context deadline exceeded".into()));
            }
            let retriable = match &outcome {
                Ok(resp) => self.retry.codes.contains(&resp.status_code),
                Err(_) => true,
            };
            if !retriable {
                crate::azlog::write(crate::azlog::RETRY, "exit due to non-retriable status code");
                return outcome.map_err(Error::Go);
            }
            if attempt == self.retry.max_retries + 1 {
                crate::azlog::write(
                    crate::azlog::RETRY,
                    &format!("MaxRetries {} exceeded", self.retry.max_retries),
                );
                return outcome.map_err(Error::Go);
            }
            let ra = match &outcome {
                Ok(resp) => retry_after(&resp.header, std::time::SystemTime::now()),
                Err(_) => 0,
            };
            let delay = if ra <= 0 {
                calc_delay(&self.retry, attempt)
            } else {
                let d = Duration::from_nanos(u64::try_from(ra).unwrap_or(0));
                if d > self.retry.max_delay {
                    crate::azlog::write(
                        crate::azlog::RETRY,
                        &format!(
                            "Retry-After delay {} exceeds MaxRetryDelay of {}",
                            crate::azlog::duration_string(d),
                            crate::azlog::duration_string(self.retry.max_delay)
                        ),
                    );
                    return outcome.map_err(Error::Go);
                }
                d
            };
            crate::azlog::write(
                crate::azlog::RETRY,
                &format!(
                    "End Try #{attempt}, Delay={}",
                    crate::azlog::duration_string(delay)
                ),
            );
            if let Some(d) = deadline
                && Instant::now() + delay >= d
            {
                std::thread::sleep(d.saturating_duration_since(Instant::now()));
                crate::azlog::write(
                    crate::azlog::RETRY,
                    "abort due to context deadline exceeded",
                );
                return Err(Error::Go("context deadline exceeded".into()));
            }
            std::thread::sleep(delay);
            attempt += 1;
        }
    }
}

/// `getSanitizedURLString`: the URL inside an error text with its query redacted.
fn sanitize_in(text: &str, url: &str) -> String {
    let Ok(u) = gohttp::url::parse(url) else {
        return text.to_string();
    };
    if u.raw_query.is_empty() {
        return text.to_string();
    }
    let us = u.string();
    let lower = crate::gostr::to_lower(text);
    match lower.find(&crate::gostr::to_lower(&us)) {
        Some(i) => format!(
            "{}{}{}",
            text.get(..i).unwrap_or_default(),
            crate::azlog::sanitized_url(url),
            text.get(i + us.len()..).unwrap_or_default()
        ),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_as_go() {
        let now = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let h = |pairs: &[(&str, &str)]| {
            let mut h = gohttp::http::Header::new();
            for (k, v) in pairs {
                h.set(k, v);
            }
            h
        };
        assert_eq!(retry_after(&h(&[("Retry-After", "5")]), now), 5_000_000_000);
        assert_eq!(
            retry_after(&h(&[("Retry-After-Ms", "250")]), now),
            250_000_000
        );
        // A bad ms value falls through to the next header.
        assert_eq!(
            retry_after(&h(&[("Retry-After-Ms", "x"), ("Retry-After", "2")]), now),
            2_000_000_000
        );
        // An HTTP date: the time until then (2023-11-14T22:13:30Z is now + 10 s).
        assert_eq!(
            retry_after(&h(&[("Retry-After", "Tue, 14 Nov 2023 22:13:30 GMT")]), now),
            10_000_000_000
        );
        assert_eq!(retry_after(&h(&[("Retry-After", "garbage")]), now), 0);
        assert_eq!(retry_after(&h(&[("Retry-After", "-3")]), now), 0);
        // Go's Duration overflow wraps.
        assert!(retry_after(&h(&[("Retry-After", "9223372036854775807")]), now) < 0);
    }

    #[test]
    fn context_deadline_texts() {
        assert_eq!(
            context_text("Post \"u\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)".into()),
            "Post \"u\": context deadline exceeded"
        );
    }
}
