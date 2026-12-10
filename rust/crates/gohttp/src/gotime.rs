//! The parts of Go's `time` package the X.509 error texts need: `time.Now().Format(RFC3339)`
//! in `time.Local` (`zoneinfo_unix.go` `initLocal`, TZif files) and UTC times.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::{Result, unsupported};

/// Days since 1970-01-01 to (year, month, day) (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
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

/// (year, month, day) to days since 1970-01-01.
pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `t.Format(time.RFC3339)` for unix seconds `secs` at UTC offset `offset` (seconds).
pub(crate) fn rfc3339(secs: i64, offset: i32) -> String {
    let local = secs + i64::from(offset);
    let days = local.div_euclid(86_400);
    let sod = local.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    let zone = if offset == 0 {
        "Z".to_string()
    } else {
        let sign = if offset < 0 { '-' } else { '+' };
        let a = offset.unsigned_abs();
        // RFC3339 uses "Z07:00": seconds of the offset are dropped.
        format!("{sign}{:02}:{:02}", a / 3600, (a / 60) % 60)
    };
    let year = if (0..10_000).contains(&y) {
        format!("{y:04}")
    } else {
        // Go prints years outside 0..9999 differently; never reached for X.509 times
        // (UTCTime/GeneralizedTime are four-digit years).
        format!("{y}")
    };
    format!(
        "{year}-{mo:02}-{d:02}T{:02}:{:02}:{:02}{zone}",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    )
}

/// Now as unix seconds (and nanoseconds), as Go's `time.Now()`.
pub(crate) fn now() -> (i64, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (
            i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
            d.subsec_nanos(),
        ),
        Err(e) => {
            let d = e.duration();
            let s = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
            if d.subsec_nanos() == 0 {
                (-s, 0)
            } else {
                (-s - 1, 1_000_000_000 - d.subsec_nanos())
            }
        }
    }
}

const ZONE_SOURCES: &[&str] = &[
    "/usr/share/zoneinfo/",
    "/usr/share/lib/zoneinfo/",
    "/usr/lib/locale/TZ/",
    "/etc/zoneinfo/",
];

/// The UTC offset of `time.Local` at unix time `secs` (Go's `initLocal`), or Unsupported
/// where Go would use its embedded tzdata or a POSIX TZ rule this port does not evaluate.
pub(crate) fn local_offset(secs: i64) -> Result<i32> {
    let tz = std::env::var_os("TZ").map(|s| s.to_string_lossy().into_owned());
    let candidates: Vec<String> = match tz.as_deref() {
        None => vec!["/etc/localtime".to_string()],
        Some("") => return Ok(0),
        Some(tz) => {
            let tz = tz.strip_prefix(':').unwrap_or(tz);
            if tz.starts_with('/') {
                vec![tz.to_string()]
            } else if tz.is_empty() || tz == "UTC" {
                return Ok(0);
            } else {
                ZONE_SOURCES.iter().map(|s| format!("{s}{tz}")).collect()
            }
        }
    };
    for path in &candidates {
        if let Ok(data) = std::fs::read(path)
            && let Some(off) = tzif_offset(&data, secs)?
        {
            return Ok(off);
        }
    }
    if tz.is_none() {
        // Go: loadLocation("localtime", {"/etc"}) failed; the embedded tzdata has no
        // "localtime", so Local is UTC.
        return Ok(0);
    }
    Err(unsupported(
        "time.Local from the embedded tzdata or an invalid TZ",
    ))
}

fn be32(b: &[u8], at: usize) -> Option<i64> {
    let s = b.get(at..at + 4)?;
    Some(i64::from(i32::from_be_bytes([
        *s.first()?,
        *s.get(1)?,
        *s.get(2)?,
        *s.get(3)?,
    ])))
}

fn be64(b: &[u8], at: usize) -> Option<i64> {
    let s: [u8; 8] = b.get(at..at + 8)?.try_into().ok()?;
    Some(i64::from_be_bytes(s))
}

/// The offset in force at `secs` from TZif `data` (`Ok(None)`: not a TZif file Go would
/// accept; Unsupported: past the last transition with a footer rule).
fn tzif_offset(data: &[u8], secs: i64) -> Result<Option<i32>> {
    let parse = || -> Option<std::result::Result<i32, ()>> {
        if data.get(..4)? != b"TZif" {
            return None;
        }
        let version = *data.get(4)?;
        let counts = |base: usize| -> Option<[usize; 6]> {
            let mut c = [0usize; 6];
            for (i, v) in c.iter_mut().enumerate() {
                *v = usize::try_from(be32(data, base + 20 + i * 4)?).ok()?;
            }
            Some(c)
        };
        let [isutc, isstd, leap, time, typ, chr] = counts(0)?;
        let v1_len = time * 4 + time + typ * 6 + chr + leap * 8 + isstd + isutc;
        let (base, tsize) = if version >= b'2' {
            (44 + v1_len, 8usize)
        } else {
            (0, 4usize)
        };
        let [isutc, isstd, leap, time, typ, chr] = counts(base)?;
        let mut p = base + 44;
        let mut times = Vec::with_capacity(time);
        for i in 0..time {
            times.push(if tsize == 8 {
                be64(data, p + i * 8)?
            } else {
                be32(data, p + i * 4)?
            });
        }
        p += time * tsize;
        let idx: Vec<u8> = data.get(p..p + time)?.to_vec();
        p += time;
        let mut types = Vec::with_capacity(typ);
        for i in 0..typ {
            let off = i32::try_from(be32(data, p + i * 6)?).ok()?;
            types.push(off);
        }
        p += typ * 6 + chr + leap * (tsize + 4) + isstd + isutc;
        let footer = if version >= b'2' {
            let rest = data.get(p..)?;
            let rest = rest.strip_prefix(b"\n")?;
            let end = rest.iter().position(|&c| c == b'\n')?;
            rest.get(..end)?.to_vec()
        } else {
            Vec::new()
        };
        if types.is_empty() {
            return None;
        }
        // Go's lookupFirstZone: before the first transition, the first non-DST type (approx.:
        // the first type); only reached for times before the zone's first transition.
        match times.iter().rposition(|&t| t <= secs) {
            None => Some(Ok(*types.first()?)),
            Some(i) => {
                if i + 1 == times.len() && !footer.is_empty() && footer.contains(&b',') {
                    // A DST rule in the footer governs times after the last transition.
                    return Some(Err(()));
                }
                let t = usize::from(*idx.get(i)?);
                Some(Ok(*types.get(t)?))
            }
        }
    };
    match parse() {
        None => Ok(None),
        Some(Ok(o)) => Ok(Some(o)),
        Some(Err(())) => Err(unsupported("time zone footer rule (POSIX TZ string)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil() {
        assert_eq!(rfc3339(0, 0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_735_689_600, 0), "2025-01-01T00:00:00Z");
        assert_eq!(
            rfc3339(1_735_689_600, 9 * 3600),
            "2025-01-01T09:00:00+09:00"
        );
        assert_eq!(
            rfc3339(1_735_689_600, -(3 * 3600 + 1800)),
            "2024-12-31T20:30:00-03:30"
        );
        assert_eq!(days_from_civil(2025, 1, 1), 1_735_689_600 / 86_400);
        assert_eq!(days_from_civil(1950, 3, 1), -7246);
        assert_eq!(civil_from_days(-7246), (1950, 3, 1));
    }
}
