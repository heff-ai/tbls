//! The bits of Go's `time` package go-github's error texts use: `Duration.String`,
//! `Duration.Round`, `time.Until` (saturating like `Time.Sub`), go-github's
//! `formatRateReset`, and `Time.String` of `time.Unix(sec, 0)` in `time.Local` when that is
//! UTC.

use std::time::{SystemTime, UNIX_EPOCH};

/// Nanoseconds since the Unix epoch, now.
pub fn now_ns() -> i128 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i128::try_from(d.as_nanos()).unwrap_or(i128::MAX),
        Err(e) => -i128::try_from(e.duration().as_nanos()).unwrap_or(i128::MAX),
    }
}

/// `time.Until(time.Unix(sec, 0))` at `now` (ns since the epoch), saturating at the
/// Duration range like `Time.Sub`; `reset` `None` is the zero `Time` (year 1). When
/// `time.Unix(sec, 0)` overflows Go's internal seconds (`sec + 62135596800` wraps into the
/// far past), `Sub` saturates at the minimum Duration.
pub fn until(reset: Option<i64>, now: i128) -> i64 {
    let target: i128 = match reset {
        Some(sec) if sec > i64::MAX - 62_135_596_800 => return i64::MIN,
        Some(sec) => i128::from(sec) * 1_000_000_000,
        // The zero Time (January 1, year 1 UTC) is 62135596800 s before the epoch.
        None => -62_135_596_800i128 * 1_000_000_000,
    };
    let d = target - now;
    i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
}

/// [`until`] now.
pub fn until_now(reset: Option<i64>) -> i64 {
    until(reset, now_ns())
}

/// `Duration.Round(time.Second)`.
pub fn round_second(d: i64) -> i64 {
    const M: i64 = 1_000_000_000;
    let less_than_half = |x: i64| (x as u64).wrapping_add(x as u64) < M as u64;
    let mut r = d % M;
    if d < 0 {
        r = -r;
        if less_than_half(r) {
            return d + r;
        }
        return d.checked_sub(M - r).unwrap_or(i64::MIN);
    }
    if less_than_half(r) {
        return d - r;
    }
    d.checked_add(M - r).unwrap_or(i64::MAX)
}

/// `fmtFrac`: the fraction of `v` with `prec` digits (trailing zeros dropped), and `v`
/// divided by 10^prec.
fn fmt_frac(buf: &mut Vec<u8>, mut v: u64, prec: u32) -> u64 {
    let mut print = false;
    for _ in 0..prec {
        let digit = v % 10;
        print = print || digit != 0;
        if print {
            buf.push(b'0' + digit as u8);
        }
        v /= 10;
    }
    if print {
        buf.push(b'.');
    }
    v
}

fn fmt_int(buf: &mut Vec<u8>, mut v: u64) {
    if v == 0 {
        buf.push(b'0');
        return;
    }
    while v > 0 {
        buf.push(b'0' + (v % 10) as u8);
        v /= 10;
    }
}

/// Go `Duration.String`.
pub fn duration_string(d: i64) -> String {
    // Built backwards, reversed at the end.
    let mut buf: Vec<u8> = Vec::new();
    let neg = d < 0;
    let mut u = d.unsigned_abs();
    if u < 1_000_000_000 {
        // Less than one second: ns, µs or ms.
        if u == 0 {
            return "0s".into();
        }
        let (prec, unit): (u32, &str) = if u < 1_000 {
            (0, "ns")
        } else if u < 1_000_000 {
            (3, "µs")
        } else {
            (6, "ms")
        };
        let mut s = String::new();
        let mut tmp = Vec::new();
        let rest = fmt_frac(&mut tmp, u, prec);
        fmt_int(&mut tmp, rest);
        if neg {
            tmp.push(b'-');
        }
        tmp.reverse();
        s.push_str(&String::from_utf8_lossy(&tmp));
        s.push_str(unit);
        return s;
    }
    buf.push(b's');
    u = fmt_frac(&mut buf, u, 9);
    // u is now integer seconds.
    fmt_int(&mut buf, u % 60);
    u /= 60;
    if u > 0 {
        buf.push(b'm');
        fmt_int(&mut buf, u % 60);
        u /= 60;
        if u > 0 {
            buf.push(b'h');
            fmt_int(&mut buf, u);
        }
    }
    if neg {
        buf.push(b'-');
    }
    buf.reverse();
    String::from_utf8_lossy(&buf).into_owned()
}

/// go-github `formatRateReset(d)`.
pub fn format_rate_reset(mut d: i64) -> String {
    let negative = d < 0;
    if negative {
        d = d.wrapping_mul(-1);
    }
    // int(0.5 + d.Seconds()): Seconds() is sec + nsec/1e9 as float64.
    let sec = d / 1_000_000_000;
    let nsec = d % 1_000_000_000;
    let secs = sec as f64 + nsec as f64 / 1e9;
    let total = (0.5 + secs) as i64;
    let minutes = total / 60;
    let seconds = total - minutes * 60;
    let t = if minutes > 0 {
        format!("{minutes}m{seconds:02}s")
    } else {
        format!("{seconds}s")
    };
    if negative {
        format!("[rate limit was reset {t} ago]")
    } else {
        format!("[rate reset in {t}]")
    }
}

/// Whether Go's `time.Local` is UTC with the zone name `UTC`: `TZ` set to "", ":", "UTC" or
/// ":UTC". (Other zones decline: their abbreviations come from tzdata.)
pub fn local_is_utc(tz: Option<&str>) -> bool {
    match tz {
        Some(t) => {
            let t = t.strip_prefix(':').unwrap_or(t);
            t.is_empty() || t == "UTC"
        }
        None => false,
    }
}

/// Days since the epoch -> (year, month, day) (proleptic Gregorian).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `time.Unix(sec, 0).String()` in UTC (`2006-01-02 15:04:05 +0000 UTC`); `None` outside
/// years 1..=9999.
pub fn unix_string_utc(sec: i64) -> Option<String> {
    let days = sec.div_euclid(86_400);
    let rem = sec.rem_euclid(86_400);
    let (y, m, d) = civil(days);
    if !(1..=9999).contains(&y) {
        return None;
    }
    Some(format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} +0000 UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(duration_string(0), "0s");
        assert_eq!(duration_string(60_000_000_000), "1m0s");
        assert_eq!(duration_string(3_600_000_000_000), "1h0m0s");
        assert_eq!(duration_string(i64::MAX), "2562047h47m16.854775807s");
        assert_eq!(duration_string(i64::MIN), "-2562047h47m16.854775808s");
        assert_eq!(duration_string(1_500), "1.5µs");
        assert_eq!(duration_string(-30_000_000_000), "-30s");
        assert_eq!(round_second(i64::MAX), i64::MAX);
        assert_eq!(round_second(1_500_000_000), 2_000_000_000);
        assert_eq!(round_second(1_499_999_999), 1_000_000_000);
    }

    #[test]
    fn rate_reset() {
        assert_eq!(format_rate_reset(2_000_000_000), "[rate reset in 2s]");
        assert_eq!(
            format_rate_reset(5_222_000_000_000),
            "[rate reset in 87m02s]"
        );
        assert_eq!(
            format_rate_reset(-61_000_000_000),
            "[rate limit was reset 1m01s ago]"
        );
        assert_eq!(
            format_rate_reset(i64::MIN),
            "[rate limit was reset -16s ago]"
        );
    }

    #[test]
    fn times() {
        assert_eq!(unix_string_utc(0).unwrap(), "1970-01-01 00:00:00 +0000 UTC");
        for (t, want) in [
            (1_798_000_000, "2026-12-23 04:26:40"),
            (951_782_400, "2000-02-29 00:00:00"),
            (4_102_444_800, "2100-01-01 00:00:00"),
            (253_402_300_799, "9999-12-31 23:59:59"),
            (1_709_164_800, "2024-02-29 00:00:00"),
        ] {
            assert_eq!(unix_string_utc(t).unwrap(), format!("{want} +0000 UTC"));
        }
        assert!(unix_string_utc(253_402_300_800).is_none());
        assert_eq!(
            unix_string_utc(-62_135_596_800).unwrap(),
            "0001-01-01 00:00:00 +0000 UTC"
        );
        assert!(unix_string_utc(-62_135_596_801).is_none());
    }
}
