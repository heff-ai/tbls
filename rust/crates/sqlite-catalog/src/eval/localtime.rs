//! `localtime_r` as the C library of tbls' Go build (glibc) computes it, for date.c's
//! `localtime` and `utc` modifiers: the zone comes from `TZ` (unset: `/etc/localtime`;
//! empty: UTC; `:name` or `name`: a TZif file, absolute or under `$TZDIR` /
//! `/usr/share/zoneinfo`, else a POSIX TZ string), TZif version 1-4 data with the footer's
//! POSIX rule after the last transition. Read once per process, as glibc's `tzset` does for
//! an unchanged `TZ`.
//!
//! On Windows go-sqlite3 (MinGW) calls the Microsoft C runtime's `localtime`, whose rules are
//! reproduced in [`crt`]: `TZ` in the CRT's own form (`tzn[+|-]hh[:mm[:ss]][dzn]`, US
//! daylight-saving rules), else the system zone from `GetTimeZoneInformation` (read by
//! `gosys::wintz`, the current year's transition rules applied to every year, as `_isindst`
//! does).

// On Windows the C runtime's rules (`crt`) replace glibc's.
#![cfg_attr(windows, allow(dead_code))]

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

/// `localtime_r(&t)` (Windows: the C runtime's `localtime`).
#[cfg(windows)]
pub fn localtime(t: i64) -> Tm {
    static Z: OnceLock<crt::Zone> = OnceLock::new();
    let z = Z.get_or_init(|| {
        let tz = std::env::var_os("TZ").map(|s| s.to_string_lossy().into_owned());
        crt::Zone::new(
            tz.as_deref(),
            gosys::wintz::time_zone_information().map(crt::Tzi::from),
        )
    });
    z.localtime(t)
}

/// `localtime_r(&t)`.
#[cfg(not(windows))]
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

/// The Microsoft C runtime's `_tzset` / `localtime` / `_isindst` / `cvtdate` (msvcrt, which
/// MinGW builds of go-sqlite3 link), as pure functions of `TZ` and the system zone record
/// (used on Windows; tested everywhere).
#[cfg_attr(not(windows), allow(dead_code))]
pub mod crt {
    use super::{Tm, civil_from_days, days_from_civil};

    /// A transition date of `TIME_ZONE_INFORMATION` (see `gosys::wintz::TransitionDate`).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Date {
        pub year: u16,
        pub month: u16,
        pub day_of_week: u16,
        pub day: u16,
        pub hour: u16,
        pub minute: u16,
        pub second: u16,
        pub milliseconds: u16,
    }

    /// `TIME_ZONE_INFORMATION` without names (minutes).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Tzi {
        pub bias: i32,
        pub standard_date: Date,
        pub standard_bias: i32,
        pub daylight_date: Date,
        pub daylight_bias: i32,
    }

    #[cfg(windows)]
    impl From<gosys::wintz::TimeZoneInformation> for Tzi {
        fn from(z: gosys::wintz::TimeZoneInformation) -> Tzi {
            let d = |x: gosys::wintz::TransitionDate| Date {
                year: x.year,
                month: x.month,
                day_of_week: x.day_of_week,
                day: x.day,
                hour: x.hour,
                minute: x.minute,
                second: x.second,
                milliseconds: x.milliseconds,
            };
            Tzi {
                bias: z.bias,
                standard_date: d(z.standard_date),
                standard_bias: z.standard_bias,
                daylight_date: d(z.daylight_date),
                daylight_bias: z.daylight_bias,
            }
        }
    }

    /// `_timezone`, `_daylight`, `_dstbias` and where `_isindst` takes its rules from.
    #[derive(Debug, Clone, PartialEq)]
    pub struct Zone {
        /// Seconds west of UTC (`_timezone`).
        pub timezone: i64,
        pub daylight: bool,
        /// Seconds (`_dstbias`, normally -3600).
        pub dstbias: i64,
        /// The system zone record (`tzapiused`); None: the US rules.
        pub tzi: Option<Tzi>,
    }

    /// `_MAX__TIME64_T` (3000-12-31 23:59:59 UTC).
    const MAX_TIME64: i64 = 32_535_215_999;
    const DAY: i64 = 86_400;

    /// C's `atol` on a 32-bit `long`: whitespace, a sign, digits (wrapping).
    fn atol(s: &[u8]) -> i32 {
        let mut i = 0;
        while s
            .get(i)
            .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'))
        {
            i += 1;
        }
        let mut neg = false;
        if let Some(&c) = s.get(i)
            && (c == b'+' || c == b'-')
        {
            neg = c == b'-';
            i += 1;
        }
        let mut v: i32 = 0;
        while let Some(&c) = s.get(i).filter(|c| c.is_ascii_digit()) {
            v = v.wrapping_mul(10).wrapping_add(i32::from(c - b'0'));
            i += 1;
        }
        if neg { v.wrapping_neg() } else { v }
    }

    impl Zone {
        /// `_tzset`: a non-empty `TZ` is parsed the CRT's way; otherwise the system zone
        /// (`GetTimeZoneInformation`); if that failed, the CRT's defaults (PST8PDT).
        pub fn new(tz: Option<&str>, system: Option<Tzi>) -> Zone {
            if let Some(tz) = tz.filter(|t| !t.is_empty()) {
                let b = tz.as_bytes();
                // The first (up to) three letters are the standard zone name.
                let mut i = b.len().min(3);
                let mut neg = false;
                if b.get(i) == Some(&b'-') {
                    neg = true;
                    i += 1;
                }
                let rest = b.get(i..).unwrap_or_default();
                let mut tzsec: i32 = atol(rest).wrapping_mul(3600);
                while b.get(i).is_some_and(|&c| c == b'+' || c.is_ascii_digit()) {
                    i += 1;
                }
                if b.get(i) == Some(&b':') {
                    i += 1;
                    tzsec =
                        tzsec.wrapping_add(atol(b.get(i..).unwrap_or_default()).wrapping_mul(60));
                    while b.get(i).is_some_and(u8::is_ascii_digit) {
                        i += 1;
                    }
                    if b.get(i) == Some(&b':') {
                        i += 1;
                        tzsec = tzsec.wrapping_add(atol(b.get(i..).unwrap_or_default()));
                        while b.get(i).is_some_and(u8::is_ascii_digit) {
                            i += 1;
                        }
                    }
                }
                if neg {
                    tzsec = tzsec.wrapping_neg();
                }
                return Zone {
                    timezone: i64::from(tzsec),
                    daylight: b.get(i).is_some_and(|&c| c != 0),
                    dstbias: -3600,
                    tzi: None,
                };
            }
            match system {
                Some(z) => {
                    let mut timezone = i64::from(z.bias) * 60;
                    if z.standard_date.month != 0 {
                        timezone += i64::from(z.standard_bias) * 60;
                    }
                    let daylight = z.daylight_date.month != 0 && z.daylight_bias != 0;
                    Zone {
                        timezone,
                        daylight,
                        dstbias: if daylight {
                            i64::from(z.daylight_bias - z.standard_bias) * 60
                        } else {
                            0
                        },
                        tzi: Some(z),
                    }
                }
                None => Zone {
                    timezone: 8 * 3600,
                    daylight: true,
                    dstbias: -3600,
                    tzi: None,
                },
            }
        }

        /// `_localtime64` (the time is between 1970 and 2038: SQLite's `toLocaltime` moves
        /// other years into that range first).
        pub fn localtime(&self, t: i64) -> Tm {
            if t > 3 * DAY && t < MAX_TIME64 - 3 * DAY {
                let mut lt = t - self.timezone;
                if self.daylight && self.isindst(&gmtime(lt)) {
                    lt -= self.dstbias;
                }
                return gmtime(lt).0;
            }
            // Within three days of the epoch (or the maximum): the DST test reads the UTC
            // fields, then the offset is added to them.
            let off = if self.daylight && self.isindst(&gmtime(t)) {
                -(self.timezone + self.dstbias)
            } else {
                -self.timezone
            };
            gmtime(t + off).0
        }

        /// `_isindst` for broken-down standard local time `(tm, tm_year - 1900, tm_yday)`.
        fn isindst(&self, g: &(Tm, i64, i64)) -> bool {
            let (tm, year, yday) = (g.0, g.1, g.2);
            let (start, end) = match &self.tzi {
                Some(z) => {
                    let d = z.daylight_date;
                    let s = z.standard_date;
                    let start = if d.year == 0 {
                        cvtdate(
                            true,
                            true,
                            year,
                            d.month,
                            d.day,
                            d.day_of_week,
                            0,
                            d,
                            self.dstbias,
                        )
                    } else {
                        cvtdate(true, false, year, d.month, 0, 0, d.day, d, self.dstbias)
                    };
                    let end = if s.year == 0 {
                        cvtdate(
                            false,
                            true,
                            year,
                            s.month,
                            s.day,
                            s.day_of_week,
                            0,
                            s,
                            self.dstbias,
                        )
                    } else {
                        cvtdate(false, false, year, s.month, 0, 0, s.day, s, self.dstbias)
                    };
                    (start, end)
                }
                None => {
                    // The US rules of the CRT.
                    let (sm, sw, em, ew) = if year > 106 {
                        (3, 2, 11, 1)
                    } else if year > 86 {
                        (4, 1, 10, 5)
                    } else {
                        (4, 5, 10, 5)
                    };
                    let at2 = Date {
                        hour: 2,
                        ..Date::default()
                    };
                    (
                        cvtdate(true, true, year, sm, sw, 0, 0, at2, self.dstbias),
                        cvtdate(false, true, year, em, ew, 0, 0, at2, self.dstbias),
                    )
                }
            };
            if start.0 < end.0 {
                if yday < start.0 || yday > end.0 {
                    return false;
                }
                if yday > start.0 && yday < end.0 {
                    return true;
                }
            } else {
                if yday < end.0 || yday > start.0 {
                    return true;
                }
                if yday > end.0 && yday < start.0 {
                    return false;
                }
            }
            let ms =
                1000 * (i64::from(tm.sec) + 60 * i64::from(tm.min) + 3600 * i64::from(tm.hour));
            if yday == start.0 {
                ms >= start.1
            } else {
                ms < end.1
            }
        }
    }

    fn is_leap(year: i64) -> bool {
        year & 3 == 0
    }

    /// `_days[]` / `_lpdays[]`: the year day (0-based) of the last day of each month, -1 first.
    fn days(year: i64, month: usize) -> i64 {
        const DAYS: [i64; 13] = [-1, 30, 58, 89, 119, 150, 180, 211, 242, 272, 303, 333, 364];
        const LPDAYS: [i64; 13] = [-1, 30, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365];
        let t = if is_leap(year) { &LPDAYS } else { &DAYS };
        t.get(month).copied().unwrap_or(-1)
    }

    /// `cvtdate`: the year day and millisecond of a transition (`start`: of DST; the end
    /// is converted to standard time with `_dstbias`). `year` is `tm_year` (years since 1900).
    #[allow(clippy::too_many_arguments)]
    fn cvtdate(
        start: bool,
        day_in_month: bool,
        year: i64,
        month: u16,
        week: u16,
        dayofweek: u16,
        date: u16,
        at: Date,
        dstbias: i64,
    ) -> (i64, i64) {
        let month = usize::from(month.clamp(1, 12));
        let mut yday;
        if day_in_month {
            yday = 1 + days(year, month - 1);
            // The weekday of the first of the month (1970-01-01 was a Thursday).
            let first = days_from_civil(year + 1900, month as i64, 1);
            let monthdow = (first + 4).rem_euclid(7);
            let (dow, week) = (i64::from(dayofweek), i64::from(week));
            if monthdow <= dow {
                yday += (dow - monthdow) + (week - 1) * 7;
            } else {
                yday += (dow - monthdow) + week * 7;
            }
            if week == 5 && yday > days(year, month) {
                yday -= 7;
            }
        } else {
            yday = days(year, month - 1) + i64::from(date);
        }
        let mut ms = i64::from(at.milliseconds)
            + 1000 * (i64::from(at.second) + 60 * (i64::from(at.minute) + 60 * i64::from(at.hour)));
        if !start {
            ms += dstbias * 1000;
            if ms < 0 {
                ms += DAY * 1000;
                yday -= 1;
            } else if ms >= DAY * 1000 {
                ms -= DAY * 1000;
                yday += 1;
            }
        }
        (yday, ms)
    }

    /// `_gmtime64`: the fields, `tm_year` and `tm_yday`.
    fn gmtime(t: i64) -> (Tm, i64, i64) {
        let days = t.div_euclid(DAY);
        let secs = t.rem_euclid(DAY);
        let (y, m, d) = civil_from_days(days);
        let yday = days - days_from_civil(y, 1, 1);
        (
            Tm {
                year: i32::try_from(y).unwrap_or(i32::MAX),
                mon: m as i32,
                mday: d as i32,
                hour: (secs / 3600) as i32,
                min: (secs / 60 % 60) as i32,
                sec: (secs % 60) as i32,
            },
            y - 1900,
            yday,
        )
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

#[cfg(test)]
mod crt_tests {
    use super::crt::{Date, Tzi, Zone};
    use super::*;

    fn dim(month: u16, week: u16, hour: u16) -> Date {
        Date {
            month,
            day: week,
            hour,
            ..Date::default()
        }
    }

    /// Windows' "Eastern Standard Time", "W. Europe Standard Time", "AUS Eastern Standard
    /// Time" and "Tokyo Standard Time" (registry TZI values of current Windows releases).
    fn zones() -> Vec<(&'static str, Tzi)> {
        vec![
            (
                "America/New_York",
                Tzi {
                    bias: 300,
                    standard_date: dim(11, 1, 2),
                    standard_bias: 0,
                    daylight_date: dim(3, 2, 2),
                    daylight_bias: -60,
                },
            ),
            (
                "Europe/Berlin",
                Tzi {
                    bias: -60,
                    standard_date: dim(10, 5, 3),
                    standard_bias: 0,
                    daylight_date: dim(3, 5, 2),
                    daylight_bias: -60,
                },
            ),
            (
                "Australia/Sydney",
                Tzi {
                    bias: -600,
                    standard_date: dim(4, 1, 3),
                    standard_bias: 0,
                    daylight_date: dim(10, 1, 2),
                    daylight_bias: -60,
                },
            ),
            (
                "Asia/Tokyo",
                Tzi {
                    bias: -540,
                    ..Tzi::default()
                },
            ),
        ]
    }

    fn glibc(z: &super::Zone, t: i64) -> Tm {
        let lt = t + offset(z, t);
        let (y, m, d) = civil_from_days(lt.div_euclid(86400));
        let secs = lt.rem_euclid(86400);
        Tm {
            year: y as i32,
            mon: m as i32,
            mday: d as i32,
            hour: (secs / 3600) as i32,
            min: (secs / 60 % 60) as i32,
            sec: (secs % 60) as i32,
        }
    }

    /// Every half hour around each transition of 2008-2037 and every day at 12:00: the C
    /// runtime's rules over Windows' zone records give what the tz database gives for the
    /// same zones (whose current rules they are).
    #[test]
    fn system_zone_matches_tzdb_for_current_rules() {
        for (name, tzi) in zones() {
            let Ok(d) = std::fs::read(format!("/usr/share/zoneinfo/{name}")) else {
                continue;
            };
            let Some(tz) = parse_tzif(&d) else {
                unreachable!("tzif")
            };
            let crt = Zone::new(None, Some(tzi));
            let start = days_from_civil(2008, 1, 1) * 86400;
            let end = days_from_civil(2038, 1, 1) * 86400;
            let mut t = start;
            let mut n = 0;
            while t < end {
                let near = offset(&tz, t) != offset(&tz, t + 2 * 86400)
                    || offset(&tz, t) != offset(&tz, t - 2 * 86400);
                let step = if near { 1800 } else { 86400 };
                assert_eq!(crt.localtime(t), glibc(&tz, t), "{name} at {t}");
                n += 1;
                t += step;
            }
            assert!(n > 10_000);
        }
    }

    /// `TZ` in the C runtime's form gets the CRT's US rules: for EST5EDT they are the rules
    /// America/New_York had from 1976 on (last Sunday of April until 1986, first Sunday of
    /// April until 2006, then March/November).
    #[test]
    fn tz_variable_uses_the_us_rules() {
        let crt = Zone::new(Some("EST5EDT"), None);
        assert_eq!(
            (crt.timezone, crt.daylight, crt.dstbias),
            (18000, true, -3600)
        );
        let Ok(d) = std::fs::read("/usr/share/zoneinfo/America/New_York") else {
            return;
        };
        let Some(tz) = parse_tzif(&d) else {
            unreachable!("tzif")
        };
        let mut t = days_from_civil(1976, 1, 1) * 86400;
        let end = days_from_civil(2038, 1, 1) * 86400;
        while t < end {
            assert_eq!(crt.localtime(t), glibc(&tz, t), "EST5EDT at {t}");
            t += 3600 * 7 + 1800;
        }
    }

    #[test]
    fn tz_variable_forms() {
        let z = |s: &str| {
            let z = Zone::new(Some(s), None);
            (z.timezone, z.daylight)
        };
        assert_eq!(z("GMT0"), (0, false));
        assert_eq!(z("UTC"), (0, false));
        assert_eq!(z("PST8PDT"), (28800, true));
        assert_eq!(z("IST-5:30"), (-19800, false));
        assert_eq!(z("XYZ+3:15:20"), (11720, false));
        assert_eq!(z("JST-9"), (-32400, false));
        // POSIX rule text after the DST name is ignored (US rules apply).
        assert_eq!(z("CET-1CEST,M3.5.0,M10.5.0/3"), (-3600, true));
        // A tz database name: three letters, no number, the rest is a DST name.
        assert_eq!(z(":America/New_York"), (0, true));
        assert_eq!(z("A"), (0, false));
        assert_eq!(z("EST 5"), (18000, true));
        // Empty TZ: the system zone; none readable: the CRT's PST8PDT defaults.
        assert_eq!(Zone::new(Some(""), None), Zone::new(None, None));
        let d = Zone::new(None, None);
        assert_eq!((d.timezone, d.daylight, d.dstbias), (28800, true, -3600));
    }

    #[test]
    fn near_the_epoch_and_absolute_dates() {
        // UTC+10 with DST from Oct to Apr: 1970-01-01 00:00 UTC reads 11:00 local.
        let syd = Zone::new(
            None,
            Some(Tzi {
                bias: -600,
                standard_date: dim(4, 1, 3),
                daylight_date: dim(10, 1, 2),
                daylight_bias: -60,
                ..Tzi::default()
            }),
        );
        let tm = syd.localtime(0);
        assert_eq!((tm.year, tm.mon, tm.mday, tm.hour), (1970, 1, 1, 11));
        // West of UTC: the day before.
        let ny = Zone::new(Some("EST5EDT"), None);
        let tm = ny.localtime(3600);
        assert_eq!((tm.year, tm.mon, tm.mday, tm.hour), (1969, 12, 31, 20));
        // An absolute transition date (wYear != 0) applies to every year: DST from March 1
        // 00:00 to October 1 00:00 (DST time).
        let abs = Zone::new(
            None,
            Some(Tzi {
                bias: 0,
                daylight_date: Date {
                    year: 2020,
                    month: 3,
                    day: 1,
                    ..Date::default()
                },
                standard_date: Date {
                    year: 2020,
                    month: 10,
                    day: 1,
                    ..Date::default()
                },
                daylight_bias: -60,
                ..Tzi::default()
            }),
        );
        let t = days_from_civil(2031, 6, 1) * 86400;
        assert_eq!(abs.localtime(t).hour, 1);
        let t = days_from_civil(2031, 2, 28) * 86400 + 23 * 3600;
        assert_eq!(abs.localtime(t).hour, 23);
        let t = days_from_civil(2031, 3, 1) * 86400;
        assert_eq!(abs.localtime(t).hour, 1);
        // "Adjust for daylight saving time automatically" off: DaylightDate.wMonth == 0.
        let off = Zone::new(
            None,
            Some(Tzi {
                bias: 300,
                daylight_bias: -60,
                ..Tzi::default()
            }),
        );
        assert!(!off.daylight);
        assert_eq!(off.localtime(days_from_civil(2030, 7, 1) * 86400).hour, 19);
    }
}
