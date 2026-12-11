//! What the AWS SDK takes from its environment besides configuration: the clock
//! (`internal/sdk.NowTime`), the random reader (`internal/rand.Reader`, used for invocation
//! ids, retry jitter and credential-cache jitter), sleeping (`internal/sdk.SleepWithContext`),
//! `time.Now` (default role session names) and the standard logger (`SDK <date> <time> ...`
//! on stderr). Tests make all of them deterministic, as the Go probe does.

use std::cell::RefCell;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A point in time: nanoseconds since the Unix epoch (UTC).
pub type Nanos = i64;

pub const SECOND: Nanos = 1_000_000_000;

enum Clock {
    System,
    Fixed(Nanos),
}

enum Rand {
    /// `crypto/rand.Reader`.
    Os,
    /// Bytes 0, 1, 2, ... (mod 256), as the Go probe's reader.
    Counter(u8),
}

/// The SDK's runtime hooks.
pub struct Runtime {
    clock: Clock,
    rand: RefCell<Rand>,
    sleep: bool,
    /// Log to the thread's test sink ([`take_test_log`]) instead of stderr.
    test_log: bool,
}

thread_local! {
    static TEST_LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// The warnings fixed runtimes logged on this thread (drained).
pub fn take_test_log() -> Vec<String> {
    TEST_LOG.with(|l| std::mem::take(&mut *l.borrow_mut()))
}

impl Default for Runtime {
    fn default() -> Self {
        Runtime::system()
    }
}

impl Runtime {
    /// The real clock, OS randomness, real sleeping, logging to stderr.
    pub fn system() -> Runtime {
        Runtime {
            clock: Clock::System,
            rand: RefCell::new(Rand::Os),
            sleep: true,
            test_log: false,
        }
    }

    /// The Go probe's runtime: a fixed clock, the counting random reader, and (with
    /// `sleep == false`) no sleeping; log lines go to [`take_test_log`].
    pub fn fixed(unix_secs: i64, sleep: bool) -> Runtime {
        Runtime {
            clock: Clock::Fixed(unix_secs.saturating_mul(SECOND)),
            rand: RefCell::new(Rand::Counter(0)),
            sleep,
            test_log: true,
        }
    }

    /// `sdk.NowTime()`.
    pub fn now(&self) -> Nanos {
        match self.clock {
            Clock::Fixed(n) => n,
            Clock::System => system_now(),
        }
    }

    /// `time.Now()` (not overridable in Go; the fixed runtime uses its clock).
    pub fn wall_now(&self) -> Nanos {
        self.now()
    }

    /// `io.ReadFull(rand.Reader, buf)`.
    pub fn read(&self, buf: &mut [u8]) {
        let mut r = self.rand.borrow_mut();
        match &mut *r {
            Rand::Counter(n) => {
                for b in buf.iter_mut() {
                    *b = *n;
                    *n = n.wrapping_add(1);
                }
            }
            Rand::Os => os_random(buf),
        }
    }

    /// `smithyrand.NewUUID(rand.Reader).GetUUID()`.
    pub fn uuid(&self) -> String {
        let mut b = [0u8; 16];
        self.read(&mut b);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }

    /// `rand.CryptoRandFloat64()`: `crypto/rand.Int(Reader, 1<<53)` / 2^53.
    pub fn float64(&self) -> f64 {
        let mut b = [0u8; 7];
        self.read(&mut b);
        b[0] &= 0x1f;
        let n = b.iter().fold(0u64, |a, x| a << 8 | u64::from(*x));
        n as f64 / (1u64 << 53) as f64
    }

    /// `sdk.SleepWithContext(ctx, d)`.
    pub fn sleep(&self, d: Duration) {
        if self.sleep && !d.is_zero() {
            std::thread::sleep(d);
        }
    }

    /// `logging.NewStandardLogger(os.Stderr).Logf(Warn, ...)`: `SDK <local date time> WARN <msg>`.
    pub fn warn(&self, msg: &str) {
        if self.test_log {
            TEST_LOG.with(|l| l.borrow_mut().push(format!("WARN {msg}")));
        } else {
            let stamp = log_stamp(system_now());
            goslog::prelude::flush();
            // One `Write` on os.Stderr: the error is dropped (EPIPE kills), as Go's logger does.
            let line = format!("SDK {stamp} WARN {msg}\n");
            gostdio::print(gostdio::Stream::Stderr, line.as_bytes());
        }
    }
}

fn system_now() -> Nanos {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_nanos()).unwrap_or(i64::MAX),
    }
}

/// `log.LstdFlags` (`2006/01/02 15:04:05`) in `time.Local`; UTC when the local zone is not
/// reproduced (the line is a diagnostic whose time Go takes from the wall clock).
fn log_stamp(now: Nanos) -> String {
    let secs = now.div_euclid(SECOND);
    if let Ok(s) = gohttp::gotime::format_local_rfc3339(secs)
        && let Some(d) = s.get(..19)
    {
        return d.replace('-', "/").replacen('T', " ", 1);
    }
    let (y, m, d, hh, mm, ss) = civil(secs);
    format!("{y:04}/{m:02}/{d:02} {hh:02}:{mm:02}:{ss:02}")
}

fn os_random(buf: &mut [u8]) {
    use std::io::Read as _;
    #[cfg(windows)]
    if getrandom::getrandom(buf).is_ok() {
        return;
    }
    if let Ok(mut f) = std::fs::File::open("/dev/urandom")
        && f.read_exact(buf).is_ok()
    {
        return;
    }
    // Fallback: a time-seeded xorshift (only reached where the OS source is missing).
    let mut x = system_now() as u64 | 1;
    for b in buf.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
}

/// (year, month, day, hour, minute, second) of Unix seconds (UTC).
pub fn civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (
        if m <= 2 { y + 1 } else { y },
        m,
        d,
        (rem / 3600) as u32,
        (rem / 60 % 60) as u32,
        (rem % 60) as u32,
    )
}

/// `time.Time{}` (0001-01-01T00:00:00Z) in Unix nanoseconds (saturated).
pub fn civil_zero() -> Nanos {
    (days_from_civil(1, 1, 1) * 86_400).saturating_mul(SECOND)
}

/// Days since 1970-01-01 of a civil date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_uuid_and_float() {
        let rt = Runtime::fixed(0, false);
        // The probe's first invocation id.
        assert_eq!(rt.uuid(), "00010203-0405-4607-8809-0a0b0c0d0e0f");
        // Bytes 16..23: 0x10 & 0x1f = 0x10, then 0x11..0x16.
        let want = (0x10_11_12_13_14_15_16u64) as f64 / (1u64 << 53) as f64;
        assert_eq!(rt.float64(), want);
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(civil(951_782_400), (2000, 2, 29, 0, 0, 0));
        assert_eq!(days_from_civil(2000, 2, 29), 951_782_400 / 86_400);
    }
}
