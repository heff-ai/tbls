//! Go `time.Time` as gosnowflake's conversions build it and `database/sql` formats it
//! (`Format(time.RFC3339Nano)`), with Go's integer arithmetic (wrapping, saturating
//! `addSec`) so that any value gives Go's text.

const SECONDS_PER_DAY: u64 = 86_400;
const ABSOLUTE_YEARS: u64 = 292_277_022_400;
const MARCH_THRU_DECEMBER: i64 = 31 + 30 + 31 + 30 + 31 + 31 + 30 + 31 + 30 + 31;
/// `absoluteToInternal`: -(absoluteYears*365.2425 + marchThruDecember) * secondsPerDay.
const ABSOLUTE_TO_INTERNAL: i64 = -((((ABSOLUTE_YEARS as i128) * 3_652_425 / 10_000) as i64
    + MARCH_THRU_DECEMBER)
    * SECONDS_PER_DAY as i64);
const INTERNAL_TO_ABSOLUTE: i64 = -ABSOLUTE_TO_INTERNAL;
const UNIX_TO_INTERNAL: i64 = (1969 * 365 + 1969 / 4 - 1969 / 100 + 1969 / 400) * 86_400;
const INTERNAL_TO_UNIX: i64 = -UNIX_TO_INTERNAL;

/// A wall-clock `time.Time` (no monotonic reading): seconds since year 1 and nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GoTime {
    pub ext: i64,
    pub nsec: i32,
}

impl GoTime {
    /// `time.Unix(sec, nsec)`.
    pub fn unix(mut sec: i64, mut nsec: i64) -> GoTime {
        if !(0..1_000_000_000).contains(&nsec) {
            let n = nsec / 1_000_000_000;
            sec = sec.wrapping_add(n);
            nsec -= n * 1_000_000_000;
            if nsec < 0 {
                nsec += 1_000_000_000;
                sec = sec.wrapping_sub(1);
            }
        }
        GoTime {
            ext: sec.wrapping_add(UNIX_TO_INTERNAL),
            nsec: nsec as i32,
        }
    }

    /// `t.Add(d)`.
    #[allow(clippy::should_implement_trait)]
    pub fn add(self, d: i64) -> GoTime {
        let mut dsec = d / 1_000_000_000;
        let mut nsec = self.nsec + (d % 1_000_000_000) as i32;
        if nsec >= 1_000_000_000 {
            dsec += 1;
            nsec -= 1_000_000_000;
        } else if nsec < 0 {
            dsec -= 1;
            nsec += 1_000_000_000;
        }
        // addSec: saturating.
        let sum = self.ext.wrapping_add(dsec);
        let ext = if (sum > self.ext) == (dsec > 0) {
            sum
        } else if dsec > 0 {
            i64::MAX
        } else {
            -i64::MAX
        };
        GoTime { ext, nsec }
    }

    /// `t.Unix()`.
    pub fn unix_sec(self) -> i64 {
        self.ext.wrapping_add(INTERNAL_TO_UNIX)
    }

    /// `t.In(zone with offset seconds).Format(time.RFC3339Nano)`.
    pub fn rfc3339_nano(self, offset: i64) -> String {
        let sec = self.unix_sec().wrapping_add(offset);
        let abs = sec.wrapping_add(UNIX_TO_INTERNAL.wrapping_add(INTERNAL_TO_ABSOLUTE)) as u64;
        let (year, month, day) = date(abs / SECONDS_PER_DAY);
        let mut b = String::new();
        append_int(&mut b, year, 4);
        b.push('-');
        append_int(&mut b, i64::from(month), 2);
        b.push('-');
        append_int(&mut b, i64::from(day), 2);
        b.push('T');
        let s = (abs % SECONDS_PER_DAY) as i64;
        append_int(&mut b, s / 3600, 2);
        b.push(':');
        append_int(&mut b, s % 3600 / 60, 2);
        b.push(':');
        append_int(&mut b, s % 60, 2);
        if self.nsec != 0 {
            let f = format!("{:09}", self.nsec);
            b.push('.');
            b.push_str(f.trim_end_matches('0'));
        }
        if offset == 0 {
            b.push('Z');
            return b;
        }
        let mut zone = offset / 60;
        if zone < 0 {
            b.push('-');
            zone = zone.wrapping_neg();
        } else {
            b.push('+');
        }
        append_int(&mut b, zone / 60, 2);
        b.push(':');
        append_int(&mut b, zone % 60, 2);
        b
    }
}

/// `absDays.date()`.
fn date(days: u64) -> (i64, u32, u32) {
    let d = 4u64.wrapping_mul(days).wrapping_add(3);
    let century = d / 146_097;
    let cd = ((d % 146_097) as u32) | 3;
    let prod = 2_939_745u64 * u64::from(cd);
    let cyear = (prod >> 32) as u32;
    let lo = prod as u32;
    let ayday = lo / 2_939_745 / 4;
    let dd = 2141u32.wrapping_mul(ayday).wrapping_add(197_913);
    let amonth = dd >> 16;
    let mday = 1 + (dd & 0xFFFF) / 2141;
    let jan_feb = u32::from(ayday >= MARCH_THRU_DECEMBER as u32);
    let year = (century.wrapping_mul(100).wrapping_sub(ABSOLUTE_YEARS) as i64)
        .wrapping_add(i64::from(cyear))
        .wrapping_add(i64::from(jan_feb));
    let month = amonth.wrapping_sub(jan_feb * 12);
    (year, month, mday)
}

/// The `time` package's `appendInt`.
pub fn append_int(b: &mut String, x: i64, width: usize) {
    let mut u = x as u64;
    if x < 0 {
        b.push('-');
        u = x.wrapping_neg() as u64;
    }
    let digits = u.to_string();
    for _ in digits.len()..width {
        b.push('0');
    }
    b.push_str(&digits);
}

/// `int64(math.Pow10(n))` as Go converts it on this architecture (amd64 gives MinInt64 for
/// values out of range, arm64 saturates).
pub fn pow10_i64(n: i64) -> i64 {
    if n < 0 {
        return 0;
    }
    if n <= 18 {
        return 10i64.pow(n as u32);
    }
    if cfg!(target_arch = "aarch64") {
        i64::MAX
    } else {
        i64::MIN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(GoTime::unix(0, 0).rfc3339_nano(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            GoTime::unix(1_700_000_000, 123_456_789).rfc3339_nano(9 * 3600),
            "2023-11-15T07:13:20.123456789+09:00"
        );
        assert_eq!(
            GoTime::default().add(45_296_789_000_000).rfc3339_nano(0),
            "0001-01-01T12:34:56.789Z"
        );
        assert_eq!(
            GoTime::default().add(-1).rfc3339_nano(0),
            "0000-12-31T23:59:59.999999999Z"
        );
    }
}
