//! aws-sdk-go-v2's `retry.Attempt` middleware loop with the `retry.Standard` retryer
//! (v1.48.0): attempt / retry tokens of the retry quota bucket, the default retryables and
//! throttles, the jittered exponential backoff (`backoffDelay2026`, or the legacy fixed
//! maximum of `AddWithMaxBackoffDelay`), `X-Amz-Retry-After`, `MaxAttemptsError`, and the
//! clock-skew bookkeeping of clients that record response timing.

use std::cell::Cell;
use std::time::Duration;

use crate::client::{OpError, OpResult};
use crate::goerr::{GoError, Layer, Leaf};
use crate::rt::{Nanos, Runtime, SECOND};

const RETRY_COST: u32 = 14;
const THROTTLE_RETRY_COST: u32 = 5;

const THROTTLE_CODES: &[&str] = &[
    "Throttling",
    "ThrottlingException",
    "ThrottledException",
    "RequestThrottledException",
    "TooManyRequestsException",
    "ProvisionedThroughputExceededException",
    "TransactionInProgressException",
    "RequestLimitExceeded",
    "BandwidthLimitExceeded",
    "LimitExceededException",
    "RequestThrottled",
    "SlowDown",
    "PriorRequestNotComplete",
    "EC2ThrottledException",
];

const CLOCK_SKEW_CODES: &[&str] = &[
    "InvalidSignatureException",
    "SignatureDoesNotMatch",
    "AuthFailure",
    "RequestTimeTooSkewed",
    "AccessDeniedException",
];

/// How retry delays are computed.
#[derive(Debug, Clone, Copy)]
pub enum Backoff {
    /// `newExponentialJitterBackoffWithOptions` (2026 behavior) with a base delay.
    Jitter { base: Nanos },
    /// `AddWithMaxBackoffDelay(r, d)` with `d` = 1s: the legacy backoff returns `d` for every
    /// attempt (`attempt > log2(d/1s)`), without reading the random source.
    FixedMax(Nanos),
}

/// `retry.adaptiveRateLimit` (with its `adaptiveTokenBucket`), on the SDK clock.
#[derive(Debug, Clone)]
pub struct AdaptiveRateLimit {
    enabled: bool,
    fill_rate: f64,
    calculated_rate: f64,
    last_refilled: Option<Nanos>,
    measured_tx_rate: f64,
    last_tx_rate_bucket: f64,
    request_count: i64,
    last_max_rate: f64,
    last_throttle_time: Nanos,
    time_window: f64,
    remaining: f64,
    max_capacity: f64,
}

const SMOOTH: f64 = 0.8;
const BETA: f64 = 0.7;
const SCALE_CONSTANT: f64 = 0.4;
const MIN_FILL_RATE: f64 = 0.5;

fn secs(n: Nanos) -> f64 {
    n as f64 / SECOND as f64
}

impl AdaptiveRateLimit {
    pub fn new(now: Nanos) -> AdaptiveRateLimit {
        AdaptiveRateLimit {
            enabled: false,
            fill_rate: 0.0,
            calculated_rate: 0.0,
            last_refilled: None,
            measured_tx_rate: 0.0,
            last_tx_rate_bucket: secs(now).floor(),
            request_count: 0,
            last_max_rate: 0.0,
            last_throttle_time: now,
            time_window: 0.0,
            remaining: 0.0,
            max_capacity: 0.0,
        }
    }

    fn refill(&mut self, now: Nanos) {
        let Some(last) = self.last_refilled else {
            self.last_refilled = Some(now);
            return;
        };
        let fill = secs(now - last) * self.fill_rate;
        self.remaining = (self.remaining + fill).min(self.max_capacity);
        self.last_refilled = Some(now);
    }

    /// `AcquireToken(amount)`: `None` when acquired, else the wait.
    pub fn acquire(&mut self, now: Nanos, amount: f64) -> Option<Nanos> {
        if !self.enabled {
            return None;
        }
        self.refill(now);
        if amount > self.remaining {
            return Some(((amount - self.remaining) / self.fill_rate * SECOND as f64) as Nanos);
        }
        self.remaining -= amount;
        None
    }

    /// `Update(throttled)`.
    pub fn update(&mut self, now: Nanos, throttled: bool) {
        // updateMeasuredRate
        let bucket = (secs(now) * 2.0).floor() / 2.0;
        self.request_count += 1;
        if bucket > self.last_tx_rate_bucket {
            let current = self.request_count as f64 / (bucket - self.last_tx_rate_bucket);
            self.measured_tx_rate = current * SMOOTH + self.measured_tx_rate * (1.0 - SMOOTH);
            self.request_count = 0;
            self.last_tx_rate_bucket = bucket;
        }
        if throttled {
            let rate = if self.enabled {
                self.measured_tx_rate.min(self.fill_rate)
            } else {
                self.measured_tx_rate
            };
            self.last_max_rate = rate;
            self.calculate_time_window();
            self.last_throttle_time = now;
            self.calculated_rate = rate * BETA;
            self.enabled = true;
        } else {
            self.calculate_time_window();
            let dt = secs(now - self.last_throttle_time);
            self.calculated_rate =
                SCALE_CONSTANT * (dt - self.time_window).powi(3) + self.last_max_rate;
        }
        let new_rate = self.calculated_rate.min(2.0 * self.measured_tx_rate);
        // tokenBucketUpdateRate
        self.refill(now);
        self.fill_rate = new_rate.max(MIN_FILL_RATE);
        self.max_capacity = new_rate.max(1.0);
        self.remaining = self.remaining.min(self.max_capacity);
    }

    fn calculate_time_window(&mut self) {
        self.time_window = ((self.last_max_rate * (1.0 - BETA)) / SCALE_CONSTANT).powf(1.0 / 3.0);
    }
}

/// A `retry.Standard` (possibly wrapped) of one client.
pub struct Retryer {
    pub max_attempts: usize,
    bucket: Cell<u32>,
    /// `retry.AdaptiveMode`'s client-side rate limiter (adaptive retry mode).
    pub adaptive: Option<std::cell::RefCell<AdaptiveRateLimit>>,
    pub backoff: Backoff,
    /// `AddWithErrorCodes` codes of the client (checked before the default retryables).
    pub codes: Vec<String>,
    /// endpointcreds' extra `RetryableHTTPStatusCode{429}` and 429 throttle check.
    pub too_many_requests: bool,
}

/// What one attempt returned and the response metadata the loop reads.
pub struct AttemptOut<T> {
    pub res: OpResult<T>,
    /// `GetAttemptSkew(metadata)`.
    pub skew: Option<Nanos>,
    /// The `X-Amz-Retry-After` header of an error response.
    pub retry_after: Option<String>,
}

impl Retryer {
    pub fn new(max_attempts: usize, backoff: Backoff) -> Retryer {
        Retryer {
            max_attempts,
            bucket: Cell::new(500),
            backoff,
            codes: Vec::new(),
            too_many_requests: false,
            adaptive: None,
        }
    }

    fn refund(&self, n: u32) {
        self.bucket.set((self.bucket.get() + n).min(500));
    }

    fn is_throttle(&self, e: &GoError) -> bool {
        if let Some((code, _)) = e.error_code()
            && THROTTLE_CODES.contains(&code.as_str())
        {
            return true;
        }
        let status = e.http_status();
        if status == Some(429) && e.error_code().is_none_or(|(_, m)| !m) {
            return true;
        }
        self.too_many_requests && status == Some(429)
    }

    fn is_retryable(&self, e: &GoError, op_codes: &[String]) -> bool {
        if let Some((code, _)) = e.error_code()
            && (op_codes.contains(&code) || self.codes.contains(&code))
        {
            return true;
        }
        match standard_retryable(e) {
            Some(b) => b,
            None => self.too_many_requests && e.http_status() == Some(429),
        }
    }

    /// The `Attempt` middleware's loop. `skew`: the client's skew cell (clients that record
    /// response timing and do not disable clock-skew correction). `f(attempt, skew)` runs one
    /// attempt. Errors are not yet wrapped in the operation error.
    pub fn run<T>(
        &self,
        rt: &Runtime,
        op_codes: &[String],
        skew: Option<&Cell<Nanos>>,
        f: &mut dyn FnMut(usize, Nanos) -> AttemptOut<T>,
    ) -> OpResult<T> {
        let mut attempt_skew: Nanos = skew.map(Cell::get).unwrap_or(0);
        let mut attempt = 0usize;
        let mut retry_token: Option<u32> = None;
        loop {
            attempt += 1;
            // AdaptiveMode.GetAttemptToken: wait for the client-side rate limiter.
            if let Some(ad) = &self.adaptive {
                loop {
                    let wait = ad.borrow_mut().acquire(rt.now(), 1.0);
                    match wait {
                        None => break,
                        Some(w) => rt.sleep(Duration::from_nanos(w.max(0) as u64)),
                    }
                }
            }
            let a = f(attempt, attempt_skew);
            let a_skew = a.skew;
            if let Some(ad) = &self.adaptive {
                // handleResponse: the rate limiter sees every attempt's outcome.
                let throttled = match &a.res {
                    Err(OpError::Go(e)) => is_default_throttle(e),
                    _ => false,
                };
                ad.borrow_mut().update(rt.now(), throttled);
            }
            if a.res.is_ok() {
                if let Some(c) = retry_token.take() {
                    self.refund(c);
                }
                if attempt == 1 {
                    self.refund(1);
                }
            }
            let store = || {
                if let (Some(cell), Some(s)) = (skew, a_skew) {
                    cell.set(s);
                }
            };
            let err = match a.res {
                Ok(v) => {
                    store();
                    return Ok(v);
                }
                Err(OpError::Unsupported(u)) => return Err(crate::client::failure(u)),
                Err(OpError::Go(e)) => e,
            };
            let mut err = err;
            if skew.is_some()
                && let Some(cand) = a_skew
                && let Some((code, _)) = err.error_code()
                && CLOCK_SKEW_CODES.contains(&code.as_str())
                && (attempt_skew - cand).abs() > 4 * 60 * SECOND
            {
                err = err.wrap(Layer::ClockSkew);
            }
            if !self.is_retryable(&err, op_codes) {
                store();
                return Err(OpError::Go(err));
            }
            if attempt >= self.max_attempts {
                store();
                return Err(OpError::Go(err.wrap(Layer::MaxAttempts(attempt))));
            }
            let throttle = self.is_throttle(&err);
            let cost = if throttle {
                THROTTLE_RETRY_COST
            } else {
                RETRY_COST
            };
            let avail = self.bucket.get();
            if cost > avail {
                store();
                return Err(OpError::Go(GoError::leaf(Leaf::Join(
                    Box::new(err),
                    Box::new(GoError::text(format!(
                        "failed to get rate limit token, retry quota exceeded, {avail} available, {cost} requested"
                    ))),
                ))));
            }
            self.bucket.set(avail - cost);
            retry_token = Some(cost);
            let mut delay = match self.backoff {
                Backoff::FixedMax(d) => d,
                Backoff::Jitter { base } => {
                    let x = if throttle { SECOND } else { base };
                    let b = rt.float64();
                    let mut delay_secs = x as f64 / SECOND as f64 * 2f64.powi(attempt as i32 - 1);
                    if delay_secs > 20.0 {
                        delay_secs = 20.0;
                    }
                    (b * delay_secs * SECOND as f64) as Nanos
                }
            };
            if let Some(h) = a.retry_after.as_deref()
                && let Ok(ms) = h.parse::<i64>()
                && ms >= 0
            {
                let ra = ms.saturating_mul(1_000_000);
                let max = 5 * SECOND + delay;
                delay = ra.clamp(delay, max.max(delay));
            }
            rt.sleep(Duration::from_nanos(delay.max(0) as u64));
            attempt_skew = a_skew.unwrap_or(0);
        }
    }
}

/// `IsErrorThrottles(DefaultThrottles)`.
fn is_default_throttle(e: &GoError) -> bool {
    if let Some((code, _)) = e.error_code()
        && THROTTLE_CODES.contains(&code.as_str())
    {
        return true;
    }
    e.http_status() == Some(429) && e.error_code().is_none_or(|(_, m)| !m)
}

/// `IsErrorRetryables(DefaultRetryables)` as a ternary (`None`: unknown).
pub fn standard_retryable(e: &GoError) -> Option<bool> {
    if e.canceled() {
        return Some(false);
    }
    if let Some(r) = e.retryable_error() {
        return Some(r);
    }
    // RetryableConnectionError
    if let Some(d) = e.dns_error() {
        if d.not_found {
            return Some(false);
        }
        if d.temporary {
            return Some(true);
        }
    }
    let text = e.to_string();
    if e.connection_error()
        || text.contains("use of closed network connection")
        || text.contains("connection reset")
        || e.url_error()
            .is_some_and(|u| u.contains("connection refused"))
    {
        return Some(true);
    }
    if let Some(s) = e.http_status() {
        if matches!(s, 500 | 502 | 503 | 504) {
            return Some(true);
        }
        if s == 429 && e.error_code().is_none_or(|(_, modeled)| !modeled) {
            return Some(true);
        }
    }
    if let Some((code, _)) = e.error_code()
        && (code == "RequestTimeout"
            || code == "RequestTimeoutException"
            || THROTTLE_CODES.contains(&code.as_str()))
    {
        return Some(true);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api(code: &str, status: u16, modeled: bool) -> GoError {
        GoError::leaf(Leaf::Api {
            code: code.into(),
            message: "m".into(),
            modeled,
        })
        .wrap(Layer::AwsResponse {
            status,
            request_id: String::new(),
        })
    }

    #[test]
    fn adaptive_rate_limit() {
        let mut a = AdaptiveRateLimit::new(10 * SECOND);
        assert_eq!(a.acquire(10 * SECOND, 1.0), None);
        // Two successes, then a throttle a second later: the limiter enables.
        a.update(10 * SECOND, false);
        a.update(11 * SECOND, false);
        a.update(12 * SECOND, true);
        assert!(a.enabled);
        // One token was refilled; the next one needs (1 - 0) / 0.784 seconds.
        assert_eq!(a.acquire(12 * SECOND, 1.0), None);
        assert_eq!(
            a.acquire(12 * SECOND, 1.0),
            Some((1.0 / 0.784 * SECOND as f64) as Nanos)
        );
    }

    #[test]
    fn retryables() {
        let r = Retryer::new(3, Backoff::Jitter { base: 0 });
        assert!(r.is_retryable(&api("InternalServerError", 500, true), &[]));
        assert!(!r.is_retryable(&api("ValidationException", 400, false), &[]));
        assert!(r.is_retryable(&api("ThrottlingException", 400, false), &[]));
        assert!(r.is_retryable(&api("X", 429, false), &[]));
        assert!(!r.is_retryable(&api("X", 429, true), &[]));
        assert!(r.is_retryable(&api("X", 400, true), &["X".into()]));
        assert!(r.is_throttle(&api("X", 429, false)));
    }
}
