//! The parts of Go's `time` package the X.509 error texts need: `time.Now().Format(RFC3339)`
//! in `time.Local` (`zoneinfo_unix.go` `initLocal`, TZif files) and UTC times.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::Result;

/// Days since 1970-01-01 to (year, month, day) (proleptic Gregorian).
pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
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

/// The UTC offset of `time.Local` at unix time `secs` (Go's `initLocal`): `TZ`,
/// `/etc/localtime`, the zoneinfo directories, Go's embedded tzdata, else UTC.
pub(crate) fn local_offset(secs: i64) -> Result<i32> {
    let tz = std::env::var_os("TZ").map(|s| s.to_string_lossy().into_owned());
    local_offset_tz(tz, secs)
}

/// [`local_offset`] for the given `TZ` value (`None`: unset).
fn local_offset_tz(tz: Option<String>, secs: i64) -> Result<i32> {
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
    // Not in the zoneinfo directories: Go's embedded tzdata (the release builds link
    // `time/tzdata`), and UTC for a name it does not know either (`tbls_expr::gotime`
    // reproduces both).
    let loc = tbls_expr::gotime::local_for_tz(tz.as_deref());
    Ok(i32::try_from(loc.lookup(secs).1).unwrap_or(0))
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

/// The offset in force at `secs` from TZif `data` (Go's `LoadLocationFromTZData` then
/// `Location.lookup`); `Ok(None)`: not a TZif file Go would accept.
fn tzif_offset(data: &[u8], secs: i64) -> Result<Option<i32>> {
    let Some(z) = parse_tzif(data) else {
        return Ok(None);
    };
    Ok(Some(z.lookup(secs)))
}

struct Zone {
    /// (offset, isDST) per type.
    types: Vec<(i32, bool)>,
    /// (when, type index) per transition.
    tx: Vec<(i64, usize)>,
    extend: String,
}

const ALPHA: i64 = i64::MIN;

fn parse_tzif(data: &[u8]) -> Option<Zone> {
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
        let dst = *data.get(p + i * 6 + 4)? != 0;
        types.push((off, dst));
    }
    p += typ * 6 + chr + leap * (tsize + 4) + isstd + isutc;
    let extend = if version >= b'2' {
        let rest = data.get(p..).unwrap_or_default();
        match rest.strip_prefix(b"\n") {
            Some(r) => {
                let end = r.iter().position(|&c| c == b'\n').unwrap_or(r.len());
                String::from_utf8(r.get(..end)?.to_vec()).ok()?
            }
            None => String::new(),
        }
    } else {
        String::new()
    };
    if types.is_empty() {
        return None;
    }
    let mut tx = Vec::with_capacity(time);
    for (w, i) in times.into_iter().zip(idx) {
        let i = usize::from(i);
        if i >= types.len() {
            return None;
        }
        tx.push((w, i));
    }
    if tx.is_empty() {
        // Go builds a fake transition covering all time.
        tx.push((ALPHA, 0));
    }
    Some(Zone { types, tx, extend })
}

impl Zone {
    fn lookup_first_zone(&self) -> usize {
        let first_used = self.tx.iter().any(|&(_, i)| i == 0);
        if !first_used {
            return 0;
        }
        if let Some(&(_, i0)) = self.tx.first()
            && self.types.get(i0).is_some_and(|t| t.1)
        {
            for zi in (0..i0).rev() {
                if self.types.get(zi).is_some_and(|t| !t.1) {
                    return zi;
                }
            }
        }
        self.types.iter().position(|t| !t.1).unwrap_or(0)
    }

    fn lookup(&self, sec: i64) -> i32 {
        let off = |i: usize| self.types.get(i).map_or(0, |t| t.0);
        match self.tx.first() {
            Some(&(w, _)) if sec >= w => {}
            _ => return off(self.lookup_first_zone()),
        }
        let lo = self.tx.iter().rposition(|&(w, _)| w <= sec).unwrap_or(0);
        let (start, i) = self.tx.get(lo).copied().unwrap_or((ALPHA, 0));
        if lo + 1 == self.tx.len()
            && !self.extend.is_empty()
            && let Some(o) = tzset(&self.extend, start, sec)
        {
            return o;
        }
        off(i)
    }
}

fn tzset_name(s: &str) -> Option<(&str, &str)> {
    if s.is_empty() {
        return None;
    }
    if !s.starts_with('<') {
        for (i, c) in s.char_indices() {
            if c.is_ascii_digit() || matches!(c, ',' | '-' | '+') {
                if i < 3 {
                    return None;
                }
                return Some((s.get(..i)?, s.get(i..)?));
            }
        }
        if s.len() < 3 {
            return None;
        }
        return Some((s, ""));
    }
    let i = s.find('>')?;
    Some((s.get(1..i)?, s.get(i + 1..)?))
}

fn tzset_num(s: &str, min: i64, max: i64) -> Option<(i64, &str)> {
    if s.is_empty() {
        return None;
    }
    let mut num = 0i64;
    for (i, c) in s.char_indices() {
        if !c.is_ascii_digit() {
            if i == 0 || num < min {
                return None;
            }
            return Some((num, s.get(i..)?));
        }
        num = num * 10 + i64::from(c as u8 - b'0');
        if num > max {
            return None;
        }
    }
    if num < min {
        return None;
    }
    Some((num, ""))
}

fn tzset_offset(s: &str) -> Option<(i64, &str)> {
    let (neg, s) = match s.as_bytes().first()? {
        b'+' => (false, s.get(1..)?),
        b'-' => (true, s.get(1..)?),
        _ => (false, s),
    };
    let sign = |o: i64| if neg { -o } else { o };
    let (hours, s) = tzset_num(s, 0, 24 * 7)?;
    let mut off = hours * 3600;
    let Some(s) = s.strip_prefix(':') else {
        return Some((sign(off), s));
    };
    let (mins, s) = tzset_num(s, 0, 59)?;
    off += mins * 60;
    let Some(s) = s.strip_prefix(':') else {
        return Some((sign(off), s));
    };
    let (secs, s) = tzset_num(s, 0, 59)?;
    off += secs;
    Some((sign(off), s))
}

#[derive(Clone, Copy)]
enum Rule {
    Julian(i64),
    Doy(i64),
    MonthWeekDay { mon: i64, week: i64, day: i64 },
}

fn tzset_rule(s: &str) -> Option<((Rule, i64), &str)> {
    let (r, s) = if let Some(rest) = s.strip_prefix('J') {
        let (d, s) = tzset_num(rest, 1, 365)?;
        (Rule::Julian(d), s)
    } else if let Some(rest) = s.strip_prefix('M') {
        let (mon, s) = tzset_num(rest, 1, 12)?;
        let (week, s) = tzset_num(s.strip_prefix('.')?, 1, 5)?;
        let (day, s) = tzset_num(s.strip_prefix('.')?, 0, 6)?;
        (Rule::MonthWeekDay { mon, week, day }, s)
    } else {
        let (d, s) = tzset_num(s, 0, 365)?;
        (Rule::Doy(d), s)
    };
    match s.strip_prefix('/') {
        None => Some(((r, 2 * 3600), s)),
        Some(rest) => {
            let (t, s) = tzset_offset(rest)?;
            Some(((r, t), s))
        }
    }
}

fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

fn days_in(mon: i64, year: i64) -> i64 {
    match mon {
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

const DAYS_BEFORE: [i64; 13] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365];

fn tzrule_time(year: i64, (r, time): (Rule, i64), off: i64) -> i64 {
    let s = match r {
        Rule::Julian(day) => {
            let mut s = (day - 1) * 86_400;
            if is_leap(year) && day >= 60 {
                s += 86_400;
            }
            s
        }
        Rule::Doy(day) => day * 86_400,
        Rule::MonthWeekDay { mon, week, day } => {
            let m1 = (mon + 9) % 12 + 1;
            let mut yy0 = year;
            if mon <= 2 {
                yy0 -= 1;
            }
            let yy1 = yy0 / 100;
            let yy2 = yy0 % 100;
            let mut dow = ((26 * m1 - 2) / 10 + 1 + yy2 + yy2 / 4 + yy1 / 4 - 2 * yy1) % 7;
            if dow < 0 {
                dow += 7;
            }
            let mut d = day - dow;
            if d < 0 {
                d += 7;
            }
            for _ in 1..week {
                if d + 7 >= days_in(mon, year) {
                    break;
                }
                d += 7;
            }
            d += DAYS_BEFORE
                .get(usize::try_from(mon - 1).unwrap_or(0))
                .copied()
                .unwrap_or(0);
            if is_leap(year) && mon > 2 {
                d += 1;
            }
            d * 86_400
        }
    };
    s + time - off
}

/// Go's `tzset`: the offset the POSIX TZ string `s` gives at `sec` (`None`: invalid).
fn tzset(s: &str, _last_tx: i64, sec: i64) -> Option<i32> {
    let (_, s) = tzset_name(s)?;
    let (std_off, s) = tzset_offset(s)?;
    let std_off = -std_off;
    if s.is_empty() || s.starts_with(',') {
        return i32::try_from(std_off).ok();
    }
    let (_, s) = tzset_name(s)?;
    let (dst_off, s) = if s.is_empty() || s.starts_with(',') {
        (std_off + 3600, s)
    } else {
        let (o, s) = tzset_offset(s)?;
        (-o, s)
    };
    let s = if s.is_empty() { ",M3.2.0,M11.1.0" } else { s };
    let s = s.strip_prefix(',').or_else(|| s.strip_prefix(';'))?;
    let (start_rule, s) = tzset_rule(s)?;
    let s = s.strip_prefix(',')?;
    let (end_rule, s) = tzset_rule(s)?;
    if !s.is_empty() {
        return None;
    }
    let days = sec.div_euclid(86_400);
    let (year, _, _) = civil_from_days(days);
    let yday = days - days_from_civil(year, 1, 1) + 1;
    let ysec = (yday - 1) * 86_400 + sec.rem_euclid(86_400);
    let mut start = tzrule_time(year, start_rule, std_off);
    let mut end = tzrule_time(year, end_rule, dst_off);
    let (mut so, mut doff) = (std_off, dst_off);
    if end < start {
        std::mem::swap(&mut start, &mut end);
        std::mem::swap(&mut so, &mut doff);
    }
    let o = if ysec < start || ysec >= end {
        so
    } else {
        doff
    };
    i32::try_from(o).ok()
}

/// The UTC offset (seconds east) of Go's `time.Local` at unix seconds `secs`.
pub fn local_offset_at(secs: i64) -> Result<i32> {
    local_offset(secs)
}

/// `t.Format(time.RFC3339)` for unix seconds `secs` in Go's `time.Local` (`TZ`,
/// `/etc/localtime`, the system zoneinfo directories).
pub fn format_local_rfc3339(secs: i64) -> Result<String> {
    Ok(rfc3339(secs, local_offset(secs)?))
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

#[cfg(test)]
mod local_tests {
    /// Zones the zoneinfo directories lack come from Go's embedded tzdata (an unknown name
    /// is UTC, as in Go's `initLocal`).
    #[test]
    fn unknown_and_embedded_zones() {
        assert_eq!(
            super::local_offset_tz(Some("No/Such_Zone".into()), 0),
            Ok(0)
        );
        assert_eq!(super::local_offset_tz(Some("UTC".into()), 0), Ok(0));
        assert_eq!(super::local_offset_tz(Some(String::new()), 0), Ok(0));
    }
}
