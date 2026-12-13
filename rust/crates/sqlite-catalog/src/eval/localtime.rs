//! `localtime_r` as the C library of tbls' Go build (glibc) computes it, for date.c's
//! `localtime` and `utc` modifiers: the zone comes from `TZ` (unset: `/etc/localtime`;
//! empty: UTC; `:name` or `name`: a TZif file, absolute or under `$TZDIR` /
//! `/usr/share/zoneinfo`, else a POSIX TZ string), TZif version 1-4 data with the footer's
//! POSIX rule after the last transition. Read once per process, as glibc's `tzset` does for
//! an unchanged `TZ`.
//!
//! On Windows the C runtime's `localtime` honours a `TZ` variable in the same POSIX form; the
//! system time zone without `TZ` is read through `GetTimeZoneInformation` by the C runtime,
//! which this pure reader does not call: there it answers UTC (see the crate README).

use std::sync::OnceLock;

/// The broken-down local time date.c reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tm {
    pub year: i32,
    /// 1-12.
    pub mon: i32,
    pub mday: i32,
    pub hour: i32,
    pub min: i32,
    pub sec: i32,
}

/// A POSIX TZ rule (`std offset [dst [offset] [,start[/time],end[/time]]]`), offsets in
/// seconds east of UTC.
#[derive(Debug, Clone, PartialEq)]
struct Rule {
    std_off: i64,
    dst: Option<Dst>,
}

#[derive(Debug, Clone, PartialEq)]
struct Dst {
    off: i64,
    start: (Date, i64),
    end: (Date, i64),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Date {
    /// Jn: day 1..365, February 29 never counted.
    Julian1(i64),
    /// n: day 0..365, February 29 counted.
    Julian0(i64),
    /// Mm.w.d.
    Month(i64, i64, i64),
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Zone {
    /// Transition times and the index of the type in force from then on.
    trans: Vec<(i64, usize)>,
    /// (utoff, isdst) of each local time type.
    types: Vec<(i64, bool)>,
    footer: Option<Rule>,
}

fn zone() -> &'static Zone {
    static Z: OnceLock<Zone> = OnceLock::new();
    Z.get_or_init(|| {
        load(
            std::env::var_os("TZ")
                .as_ref()
                .map(|s| s.to_string_lossy().into_owned()),
        )
    })
}

/// glibc's `tzset_internal` + `__tzfile_read`.
fn load(tz: Option<String>) -> Zone {
    let utc = Zone {
        types: vec![(0, false)],
        ..Zone::default()
    };
    let name = match tz.as_deref() {
        None => "/etc/localtime".to_string(),
        Some("") => return utc,
        Some(t) => t.strip_prefix(':').unwrap_or(t).to_string(),
    };
    if name.is_empty() {
        return utc;
    }
    if !cfg!(windows) {
        let path = if name.starts_with('/') {
            std::path::PathBuf::from(&name)
        } else {
            let dir = std::env::var_os("TZDIR")
                .filter(|d| !d.is_empty())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| std::path::PathBuf::from("/usr/share/zoneinfo"));
            dir.join(&name)
        };
        if let Ok(data) = std::fs::read(&path)
            && let Some(z) = parse_tzif(&data)
        {
            return z;
        }
    }
    match parse_rule(name.as_bytes()) {
        Some(r) => Zone {
            types: vec![(r.std_off, false)],
            footer: Some(r),
            ..Zone::default()
        },
        None => utc,
    }
}

fn be32(b: &[u8], at: usize) -> Option<i64> {
    let s = b.get(at..at + 4)?;
    let a: [u8; 4] = s.try_into().ok()?;
    Some(i64::from(i32::from_be_bytes(a)))
}

fn be64(b: &[u8], at: usize) -> Option<i64> {
    let s = b.get(at..at + 8)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(i64::from_be_bytes(a))
}

/// A TZif file (RFC 8536): the 64-bit block of version 2+ files, else the 32-bit one.
fn parse_tzif(d: &[u8]) -> Option<Zone> {
    if d.get(..4)? != b"TZif" {
        return None;
    }
    let version = *d.get(4)?;
    let counts = |at: usize| -> Option<[usize; 6]> {
        let mut c = [0usize; 6];
        for (k, slot) in c.iter_mut().enumerate() {
            *slot = usize::try_from(be32(d, at + 20 + 4 * k)?).ok()?;
        }
        Some(c)
    };
    // isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt
    let c1 = counts(0)?;
    let len1 = 44 + c1[3] * 5 + c1[4] * 6 + c1[5] + c1[2] * 8 + c1[1] + c1[0];
    let (base, c, tsize) = if version >= b'2' {
        let c2 = counts(len1)?;
        (len1 + 44, c2, 8usize)
    } else {
        (44, c1, 4usize)
    };
    let [isut, isstd, leap, timecnt, typecnt, charcnt] = c;
    let mut trans = Vec::with_capacity(timecnt);
    let idx_at = base + timecnt * tsize;
    for k in 0..timecnt {
        let t = if tsize == 8 {
            be64(d, base + k * 8)?
        } else {
            be32(d, base + k * 4)?
        };
        let ti = usize::from(*d.get(idx_at + k)?);
        trans.push((t, ti));
    }
    let types_at = idx_at + timecnt;
    let mut types = Vec::with_capacity(typecnt);
    for k in 0..typecnt {
        let off = be32(d, types_at + k * 6)?;
        let isdst = *d.get(types_at + k * 6 + 4)? != 0;
        types.push((off, isdst));
    }
    if types.is_empty() || trans.iter().any(|&(_, i)| i >= types.len()) {
        return None;
    }
    let mut footer = None;
    if version >= b'2' {
        let end = types_at + typecnt * 6 + charcnt + leap * (tsize + 4) + isstd + isut;
        if d.get(end) == Some(&b'\n')
            && let Some(rest) = d.get(end + 1..)
            && let Some(nl) = rest.iter().position(|&c| c == b'\n')
        {
            footer = rest.get(..nl).and_then(parse_rule);
        }
    }
    Some(Zone {
        trans,
        types,
        footer,
    })
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

impl P<'_> {
    fn peek(&self) -> u8 {
        self.s.get(self.i).copied().unwrap_or(0)
    }

    fn name(&mut self) -> Option<()> {
        if self.peek() == b'<' {
            self.i += 1;
            let st = self.i;
            while self.peek() != b'>' {
                if self.peek() == 0 {
                    return None;
                }
                self.i += 1;
            }
            if self.i - st < 3 {
                return None;
            }
            self.i += 1;
        } else {
            let st = self.i;
            while self.peek().is_ascii_alphabetic() {
                self.i += 1;
            }
            if self.i - st < 3 {
                return None;
            }
        }
        Some(())
    }

    fn num(&mut self) -> Option<i64> {
        let st = self.i;
        let mut v = 0i64;
        while self.peek().is_ascii_digit() {
            v = v * 10 + i64::from(self.peek() - b'0');
            self.i += 1;
        }
        if self.i == st { None } else { Some(v) }
    }

    /// `[+-]hh[:mm[:ss]]` in seconds.
    fn hms(&mut self) -> Option<i64> {
        let neg = match self.peek() {
            b'-' => {
                self.i += 1;
                true
            }
            b'+' => {
                self.i += 1;
                false
            }
            _ => false,
        };
        let h = self.num()?;
        let mut t = h * 3600;
        if self.peek() == b':' {
            self.i += 1;
            t += self.num()? * 60;
            if self.peek() == b':' {
                self.i += 1;
                t += self.num()?;
            }
        }
        Some(if neg { -t } else { t })
    }

    fn date(&mut self) -> Option<(Date, i64)> {
        let d = match self.peek() {
            b'J' => {
                self.i += 1;
                Date::Julian1(self.num()?)
            }
            b'M' => {
                self.i += 1;
                let m = self.num()?;
                if self.peek() != b'.' {
                    return None;
                }
                self.i += 1;
                let w = self.num()?;
                if self.peek() != b'.' {
                    return None;
                }
                self.i += 1;
                let wd = self.num()?;
                Date::Month(m, w, wd)
            }
            _ => Date::Julian0(self.num()?),
        };
        let t = if self.peek() == b'/' {
            self.i += 1;
            self.hms()?
        } else {
            7200
        };
        Some((d, t))
    }
}

/// glibc's `__tzset_parse_tz`.
fn parse_rule(s: &[u8]) -> Option<Rule> {
    let mut p = P { s, i: 0 };
    p.name()?;
    let std_off = -p.hms()?;
    if p.peek() == 0 {
        return Some(Rule { std_off, dst: None });
    }
    p.name()?;
    let off = match p.peek() {
        b',' | 0 => std_off + 3600,
        _ => -p.hms()?,
    };
    let (start, end) = if p.peek() == b',' {
        p.i += 1;
        let a = p.date()?;
        if p.peek() != b',' {
            return None;
        }
        p.i += 1;
        let b = p.date()?;
        (a, b)
    } else {
        // glibc's default rules (the US rules of `posixrules`).
        ((Date::Month(3, 2, 0), 7200), (Date::Month(11, 1, 0), 7200))
    };
    Some(Rule {
        std_off,
        dst: Some(Dst { off, start, end }),
    })
}

fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// Days since 1970-01-01 of a civil date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// glibc's `compute_change`: seconds since the epoch (local wall clock of the rule date,
/// before applying the offset) of a rule date in year `y`.
fn rule_day(y: i64, d: Date) -> i64 {
    let jan1 = days_from_civil(y, 1, 1);
    match d {
        Date::Julian1(n) => {
            let mut day = jan1 + n - 1;
            if is_leap(y) && n >= 60 {
                day += 1;
            }
            day
        }
        Date::Julian0(n) => jan1 + n,
        Date::Month(m, w, wd) => {
            let first = days_from_civil(y, m, 1);
            // 1970-01-01 was a Thursday (4).
            let dow = (first + 4).rem_euclid(7);
            let mut day = first + (wd - dow).rem_euclid(7) + (w - 1) * 7;
            let mdays = [
                31,
                if is_leap(y) { 29 } else { 28 },
                31,
                30,
                31,
                30,
                31,
                31,
                30,
                31,
                30,
                31,
            ];
            let last = first
                + mdays
                    .get(usize::try_from(m - 1).unwrap_or(0))
                    .copied()
                    .unwrap_or(31)
                - 1;
            while day > last {
                day -= 7;
            }
            day
        }
    }
}

/// UTC offset of `t` under a POSIX rule.
fn rule_offset(r: &Rule, t: i64) -> i64 {
    let Some(dst) = &r.dst else {
        return r.std_off;
    };
    let y = civil_from_days((t + r.std_off).div_euclid(86400)).0;
    let start = rule_day(y, dst.start.0) * 86400 + dst.start.1 - r.std_off;
    let end = rule_day(y, dst.end.0) * 86400 + dst.end.1 - dst.off;
    let in_dst = if start < end {
        t >= start && t < end
    } else {
        !(t >= end && t < start)
    };
    if in_dst { dst.off } else { r.std_off }
}

fn offset(z: &Zone, t: i64) -> i64 {
    match z.trans.last() {
        None => match &z.footer {
            Some(r) => rule_offset(r, t),
            None => z.types.first().map(|x| x.0).unwrap_or(0),
        },
        Some(&(last, li)) => {
            if t >= last {
                if let Some(r) = &z.footer {
                    return rule_offset(r, t);
                }
                return z.types.get(li).map(|x| x.0).unwrap_or(0);
            }
            if z.trans.first().is_some_and(|&(t0, _)| t < t0) {
                // Before the first transition: the first standard-time type.
                return z
                    .types
                    .iter()
                    .find(|x| !x.1)
                    .or(z.types.first())
                    .map(|x| x.0)
                    .unwrap_or(0);
            }
            let k = z.trans.partition_point(|&(tt, _)| tt <= t);
            let ti = z.trans.get(k.saturating_sub(1)).map(|x| x.1).unwrap_or(0);
            z.types.get(ti).map(|x| x.0).unwrap_or(0)
        }
    }
}

/// `localtime_r(&t)`.
pub fn localtime(t: i64) -> Tm {
    let z = zone();
    let lt = t + offset(z, t);
    let days = lt.div_euclid(86400);
    let secs = lt.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    Tm {
        year: i32::try_from(y).unwrap_or(i32::MAX),
        mon: m as i32,
        mday: d as i32,
        hour: (secs / 3600) as i32,
        min: (secs / 60 % 60) as i32,
        sec: (secs % 60) as i32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_rules() {
        let Some(r) = parse_rule(b"EST5EDT,M3.2.0,M11.1.0") else {
            unreachable!("rule")
        };
        // 2024-07-01 12:00 UTC is EDT (-4h); 2024-01-01 is EST (-5h).
        assert_eq!(rule_offset(&r, 1_719_835_200), -4 * 3600);
        assert_eq!(rule_offset(&r, 1_704_110_400), -5 * 3600);
        let Some(r) = parse_rule(b"<+0330>-3:30") else {
            unreachable!("rule")
        };
        assert_eq!(rule_offset(&r, 0), 12600);
        // Southern hemisphere (DST across the new year).
        let Some(r) = parse_rule(b"AEST-10AEDT,M10.1.0,M4.1.0/3") else {
            unreachable!("rule")
        };
        assert_eq!(rule_offset(&r, 1_704_110_400), 11 * 3600);
        assert_eq!(rule_offset(&r, 1_719_835_200), 10 * 3600);
        assert!(parse_rule(b"X5").is_none());
    }

    #[test]
    fn utc_for_empty_tz() {
        assert_eq!(offset(&load(Some(String::new())), 1_700_000_000), 0);
    }

    #[test]
    fn zoneinfo_files() {
        let Ok(d) = std::fs::read("/usr/share/zoneinfo/America/New_York") else {
            return;
        };
        let Some(z) = parse_tzif(&d) else {
            unreachable!("tzif")
        };
        assert_eq!(offset(&z, 1_719_835_200), -4 * 3600);
        assert_eq!(offset(&z, 1_704_110_400), -5 * 3600);
        // Beyond the table: the footer rule.
        assert_eq!(offset(&z, 4_102_444_800 + 180 * 86400), -4 * 3600);
    }
}
